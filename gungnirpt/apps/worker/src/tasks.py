"""Celery tasks — the worker entry points.

The API enqueues ``execute_pending`` after writing an execution row
in the ``pending`` state. The worker pulls the job, asks the adapter
to launch the container, uploads stdout to MinIO, and pushes a
sanitize job to Redis for the sanitizer service to pick up.

This module deliberately uses the synchronous SQLAlchemy session
(Celery is sync) and ``redis.Redis`` rather than the async clients
used in the API. The API and worker share the database schema; they
do not share session objects.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone

import redis as redis_sync
from minio import Minio
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from .adapters import DockerAdapter, DockerAdapterError
from .celery_app import celery_app
from .config import get_settings
from .scope_iptables import materialize_rules

log = logging.getLogger("gungnirpt.worker.tasks")

_settings = get_settings()

# Sync engine for Celery workers. asyncpg cannot run inside celery's
# sync worker loop without an event-loop bridge; we use psycopg-like
# postgresql:// URLs via SQLAlchemy 2.0 sync API.
_sync_engine = create_engine(
    _settings.database_url.replace("postgresql+asyncpg://", "postgresql+psycopg://"),
    pool_pre_ping=True,
)


def _minio() -> Minio:
    return Minio(
        endpoint=f"{_settings.MINIO_HOST}:{_settings.MINIO_PORT}",
        access_key=_settings.MINIO_ROOT_USER,
        secret_key=_settings.MINIO_ROOT_PASSWORD.get_secret_value(),
        secure=False,
    )


def _redis() -> redis_sync.Redis:
    return redis_sync.Redis(
        host=_settings.REDIS_HOST,
        port=_settings.REDIS_PORT,
        decode_responses=True,
    )


# ---------------------------------------------------------------------------
# Helpers (sync DB)
# ---------------------------------------------------------------------------


def _load_execution(session: Session, execution_id: uuid.UUID) -> dict:
    row = session.execute(
        text(
            "SELECT id, engagement_id, scope_id, adapter, tool, action, target, "
            "       risk_level, status, isolation_profile, image_digest "
            "FROM executions WHERE id = :id"
        ),
        {"id": execution_id},
    ).mappings().first()
    if row is None:
        raise RuntimeError(f"execution {execution_id} not found")
    return dict(row)


def _load_approved_scopes(session: Session, engagement_id: uuid.UUID) -> list[dict]:
    rows = session.execute(
        text(
            "SELECT type, value FROM scopes "
            "WHERE engagement_id = :eng AND approved = true"
        ),
        {"eng": engagement_id},
    ).mappings().all()
    return [dict(r) for r in rows]


def _update_execution_status(
    session: Session,
    *,
    execution_id: uuid.UUID,
    status: str,
    container_id: str | None = None,
    iptables_rules: list[dict] | None = None,
    started_at_iso: str | None = None,
    completed_at_iso: str | None = None,
) -> None:
    session.execute(
        text(
            "UPDATE executions SET "
            "  status = :status, "
            "  container_id = COALESCE(:cid, container_id), "
            "  iptables_rules = COALESCE(:ipt::jsonb, iptables_rules), "
            "  started_at = COALESCE(:started, started_at), "
            "  completed_at = COALESCE(:completed, completed_at) "
            "WHERE id = :id"
        ),
        {
            "status": status,
            "cid": container_id,
            "ipt": json.dumps(iptables_rules) if iptables_rules else None,
            "started": started_at_iso,
            "completed": completed_at_iso,
            "id": execution_id,
        },
    )


# Tool image table — Phase 0 stub. The signed-manifest registry in
# Phase 5 supersedes this. For now, recognized tools map to a hard-
# coded image:digest pair used only in local dev.
_TOOL_IMAGE_FALLBACK: dict[str, tuple[str, str]] = {
    "nmap": (
        "instrumentisto/nmap:7.94",
        # The digest must be discovered at manifest signing time.
        # For local dev we accept the empty digest as a signal that
        # we should pull the tag (insecure — replaced in Phase 5).
        "",
    ),
    "nuclei": ("projectdiscovery/nuclei:latest", ""),
}


def _build_command(tool: str, action: str, target: str) -> list[str]:
    """Map a (tool, action) pair to a concrete argv.

    This is the worker-side counterpart of the API's risk classifier:
    if a (tool, action) is not represented here, the worker cannot
    safely execute it and returns a failure. Spec §0 rule 1.
    """
    if tool == "nmap":
        if action == "ping_sweep":
            return ["nmap", "-sn", target]
        if action == "port_scan":
            return ["nmap", "-sS", "-T3", target]
        if action == "service_scan":
            return ["nmap", "-sV", "-T3", target]
    if tool == "nuclei":
        if action == "template_scan":
            return ["nuclei", "-target", target, "-json"]
    raise RuntimeError(f"no command mapping for ({tool}, {action})")


# ---------------------------------------------------------------------------
# Celery task
# ---------------------------------------------------------------------------


@celery_app.task(name="gungnirpt.execute_pending", bind=True, max_retries=0)
def execute_pending(self, execution_id_str: str) -> dict:
    """Run a pending execution end-to-end.

    Returns a small JSON summary that Celery stores in the result
    backend so the API / a future UI can poll for terminal status.
    """
    execution_id = uuid.UUID(execution_id_str)
    log.info("execute_pending start execution=%s", execution_id)

    with Session(_sync_engine, autoflush=False, autocommit=False) as session:
        execution = _load_execution(session, execution_id)
        if execution["status"] not in ("pending", "approved"):
            log.warning("execute_pending refused: execution=%s status=%s",
                        execution_id, execution["status"])
            return {"status": execution["status"], "skipped": True}

        # 1. Compute iptables rules from approved scope at JOB START TIME.
        scopes = _load_approved_scopes(session, execution["engagement_id"])
        rules = materialize_rules(scopes=scopes)
        rules_serializable = [r.to_dict() for r in rules]

        # 2. Flip to 'running' before launch.
        started_iso = datetime.now(timezone.utc).isoformat()
        _update_execution_status(
            session,
            execution_id=execution_id,
            status="running",
            iptables_rules=rules_serializable,
            started_at_iso=started_iso,
        )
        session.commit()

        # 3. Resolve image + digest. Phase 5 reads from tool_manifests;
        #    Phase 0 uses the local fallback table.
        tool = execution["tool"]
        action = execution["action"]
        target = execution["target"]
        image, digest = _TOOL_IMAGE_FALLBACK.get(tool, (None, ""))
        if image is None:
            _update_execution_status(
                session, execution_id=execution_id, status="failed",
                completed_at_iso=datetime.now(timezone.utc).isoformat(),
            )
            session.commit()
            raise RuntimeError(f"no image registered for tool {tool!r}")

        try:
            command = _build_command(tool, action, target)
        except RuntimeError as exc:
            _update_execution_status(
                session, execution_id=execution_id, status="failed",
                completed_at_iso=datetime.now(timezone.utc).isoformat(),
            )
            session.commit()
            raise

        # 4. Launch via the adapter.
        adapter = DockerAdapter(network_prefix=_settings.DOCKER_NETWORK_PREFIX)
        try:
            result = adapter.run(
                execution_id=execution_id,
                image=image,
                image_digest=digest or "sha256:" + "0" * 64,  # placeholder for local dev
                command=command,
                isolation_profile=execution["isolation_profile"] or "B",
            )
        except DockerAdapterError as exc:
            log.exception("docker adapter failed execution=%s", execution_id)
            _update_execution_status(
                session, execution_id=execution_id, status="failed",
                completed_at_iso=datetime.now(timezone.utc).isoformat(),
            )
            session.commit()
            return {"status": "failed", "error": str(exc)}

        # 5. Upload raw stdout to MinIO.
        raw_key = f"executions/{execution_id}/stdout.bin"
        mc = _minio()
        mc.put_object(
            bucket_name=_settings.MINIO_BUCKET_RAW_OUTPUT,
            object_name=raw_key,
            data=__import__("io").BytesIO(result.stdout),
            length=len(result.stdout),
            content_type="application/octet-stream",
        )
        log.info(
            "execute_pending uploaded raw output execution=%s bytes=%d key=%s",
            execution_id, len(result.stdout), raw_key,
        )

        # 6. Update execution row with container/completion data. We do
        #    NOT flip to 'completed' here — the sanitizer's callback
        #    does that, so the status only goes to 'completed' once the
        #    output is sanitized. The intermediate state is 'running'.
        _update_execution_status(
            session,
            execution_id=execution_id,
            status="running",  # remain 'running' until sanitizer callback
            container_id=result.container_id,
            completed_at_iso=result.completed_at_iso,
        )
        session.commit()

        # 7. Enqueue sanitize job.
        job_envelope = {
            "execution_id": str(execution_id),
            "tool": tool,
            "raw_output_ref": raw_key,
            "exit_code": result.exit_code,
        }
        r = _redis()
        r.rpush(_settings.SANITIZE_QUEUE, json.dumps(job_envelope))
        log.info("execute_pending enqueued sanitize execution=%s", execution_id)

        return {
            "status": "running_awaiting_sanitize",
            "container_id": result.container_id,
            "exit_code": result.exit_code,
            "raw_output_ref": raw_key,
        }
