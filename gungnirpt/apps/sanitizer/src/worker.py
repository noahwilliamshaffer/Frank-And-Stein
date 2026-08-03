"""Sanitizer worker loop.

Reads sanitize jobs from a Redis list. Each job is a small JSON
envelope referencing the raw output object in MinIO, the execution
id, and the tool used. The worker:
1. Downloads the raw bytes from MinIO.
2. Picks the right parser (nmap_xml, nuclei_jsonl).
3. Runs sanitize() which truncates + scans for injection patterns.
4. Posts the result back to the API's internal endpoint with the
   shared-secret header.

The worker process runs as a non-root user (uid 10002, set in the
Dockerfile) and never talks to the database directly.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import logging
import signal
import sys
import time
from typing import Any

import httpx
import orjson
import redis
from minio import Minio

from . import SANITIZER_VERSION
from .config import get_settings
from .parsers import parse_nmap_xml, parse_nuclei_jsonl
from .sanitizer import sanitize

log = logging.getLogger("gungnirpt.sanitizer")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

_PARSERS: dict[str, Any] = {
    "nmap": parse_nmap_xml,
    "nuclei": parse_nuclei_jsonl,
}

_running = True


def _handle_sigterm(_signum: int, _frame: object) -> None:
    global _running
    log.info("SIGTERM received, finishing current job then exiting")
    _running = False


signal.signal(signal.SIGTERM, _handle_sigterm)
signal.signal(signal.SIGINT, _handle_sigterm)


def _make_minio() -> Minio:
    s = get_settings()
    return Minio(
        endpoint=f"{s.MINIO_HOST}:{s.MINIO_PORT}",
        access_key=s.MINIO_ROOT_USER,
        secret_key=s.MINIO_ROOT_PASSWORD.get_secret_value(),
        secure=False,
    )


def _download_object(mc: Minio, bucket: str, key: str) -> bytes:
    resp = mc.get_object(bucket, key)
    try:
        return resp.read()
    finally:
        resp.close()
        resp.release_conn()


def _process_job(*, job: dict[str, Any], mc: Minio, http: httpx.Client) -> None:
    """One sanitize job: download, parse, sanitize, POST result."""
    s = get_settings()
    execution_id = job["execution_id"]
    tool = job.get("tool", "").lower()
    raw_output_ref = job["raw_output_ref"]  # e.g. "executions/<id>/output.xml"

    parser = _PARSERS.get(tool)
    if parser is None:
        log.warning("execution=%s no parser for tool=%r — passing empty result", execution_id, tool)
        parsed: dict[str, Any] = {"_no_parser": True, "tool": tool}
        raw = ""
    else:
        raw_bytes = _download_object(mc, s.MINIO_BUCKET_RAW_OUTPUT, raw_output_ref)
        try:
            raw = raw_bytes.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            raw = raw_bytes.decode("latin-1", errors="replace")
        try:
            parsed = parser(raw)
        except Exception:  # noqa: BLE001
            log.exception("parser %r raised for execution=%s", tool, execution_id)
            parsed = {"_parse_error": True}

    result = sanitize(raw=raw, parsed=parsed)

    payload = {
        "execution_id": execution_id,
        "raw_output_ref": raw_output_ref,
        "sanitizer_version": SANITIZER_VERSION,
        "parsed_json": result.parsed_json,
        "injection_flags": result.injection_flags,
        "is_safe": result.is_safe,
        "truncated_fields": result.truncated_fields,
    }
    response = http.post(
        f"{s.API_BASE_URL}/api/v1/internal/sanitized-output",
        json=payload,
        headers={"X-Internal-Secret": s.INTERNAL_SECRET.get_secret_value()},
        timeout=15.0,
    )
    if response.status_code >= 400:
        log.error(
            "internal callback failed execution=%s status=%s body=%s",
            execution_id, response.status_code, response.text[:400],
        )
        # On 5xx push the job back onto the queue for retry.
        if response.status_code >= 500:
            r = redis.Redis(host=s.REDIS_HOST, port=s.REDIS_PORT, decode_responses=True)
            r.rpush(s.SANITIZE_QUEUE, orjson.dumps(job).decode("utf-8"))
        return

    log.info(
        "sanitized execution=%s flags=%d safe=%s truncated=%d",
        execution_id, len(result.injection_flags), result.is_safe, len(result.truncated_fields),
    )


def run() -> int:
    s = get_settings()
    log.info("sanitizer starting (api=%s queue=%s)", s.API_BASE_URL, s.SANITIZE_QUEUE)

    r = redis.Redis(host=s.REDIS_HOST, port=s.REDIS_PORT, decode_responses=True)
    mc = _make_minio()

    with httpx.Client() as http:
        while _running:
            popped = r.blpop([s.SANITIZE_QUEUE], timeout=int(s.POLL_INTERVAL_SECONDS))
            if not popped:
                continue
            _, raw_job = popped
            try:
                job = orjson.loads(raw_job)
            except orjson.JSONDecodeError:
                log.exception("malformed job dropped: %r", raw_job[:200])
                continue
            try:
                _process_job(job=job, mc=mc, http=http)
            except Exception:  # noqa: BLE001
                log.exception("job failed: %s", job.get("execution_id"))
                # Brief backoff so a poison pill doesn't hot-loop.
                time.sleep(0.5)

    log.info("sanitizer exiting cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(run())
