"""Evidence service — upload, hash, store, generate presigned URLs.

Per spec §7 evidence is uploaded by pentesters and retrieved by
members via presigned URLs rather than direct exposure. Storage:
MinIO under the configured ``MINIO_BUCKET_EVIDENCE`` bucket; the DB
row holds ``storage_key`` + ``storage_hash`` so altered files can be
detected.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import get_settings
from src.models.finding import Evidence, Finding
from src.models.identity import User
from src.services import audit_chain, provenance
from src.services.engagement import require_member
from src.storage import minio as minio_storage

ALLOWED_TYPES: frozenset[str] = frozenset({
    "screenshot", "log", "request_response", "file", "note",
})
MAX_BYTES = 50 * 1024 * 1024  # 50 MB per spec §12 test_evidence


async def upload_evidence(
    session: AsyncSession,
    *,
    user: User,
    finding_id: uuid.UUID,
    evidence_type: str,
    filename: str | None,
    description: str | None,
    data: bytes,
    ip_address: str | None,
) -> Evidence:
    if evidence_type not in ALLOWED_TYPES:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"evidence type {evidence_type!r} is not allowed",
        )
    if len(data) > MAX_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"evidence file exceeds {MAX_BYTES} bytes",
        )

    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    await require_member(session, engagement_id=finding.engagement_id, user=user)

    settings = get_settings()
    # Object key: scope by engagement so an admin can sweep an engagement
    # by prefix during retention/cleanup. Include the evidence UUID so
    # retries from the same client don't overwrite each other.
    evidence_id = uuid.uuid4()
    safe_filename = (filename or "evidence").replace("/", "_")
    storage_key = (
        f"engagements/{finding.engagement_id}/findings/{finding.id}/"
        f"{evidence_id}/{safe_filename}"
    )

    # MinIO SDK is sync; run in threadpool so we don't block the event loop.
    storage_key, storage_hash = await run_in_threadpool(
        minio_storage.upload_bytes,
        bucket=settings.MINIO_BUCKET_EVIDENCE,
        key=storage_key,
        data=data,
    )

    evidence = Evidence(
        id=evidence_id,
        finding_id=finding_id,
        type=evidence_type,
        storage_key=storage_key,
        storage_hash=storage_hash,
        filename=filename,
        description=description,
        verification_state="unverified",
        uploaded_by=user.id,
    )
    session.add(evidence)
    await session.flush()

    prov = await provenance.create(
        session,
        artifact_type="evidence",
        artifact_id=evidence.id,
        origin="human_created",
    )
    evidence.provenance_id = prov.id

    await audit_chain.append(
        session,
        action="evidence.uploaded",
        user_id=user.id,
        engagement_id=finding.engagement_id,
        resource_type="evidence",
        resource_id=evidence.id,
        details={
            "finding_id": str(finding_id),
            "type": evidence_type,
            "filename": filename,
            "bytes": len(data),
            "sha256": storage_hash,
        },
        ip_address=ip_address,
    )
    await session.flush()
    return evidence


async def list_with_urls(
    session: AsyncSession,
    *,
    user: User,
    finding_id: uuid.UUID,
    expires_seconds: int = 900,
) -> list[tuple[Evidence, str, int]]:
    """Return ``(evidence, presigned_url, expires_in_s)`` tuples for a finding."""
    from sqlalchemy import select

    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    await require_member(session, engagement_id=finding.engagement_id, user=user)

    rows = list(
        await session.scalars(
            select(Evidence).where(Evidence.finding_id == finding_id)
        )
    )
    settings = get_settings()
    out: list[tuple[Evidence, str, int]] = []
    for ev in rows:
        url = await run_in_threadpool(
            minio_storage.presigned_get_url,
            bucket=settings.MINIO_BUCKET_EVIDENCE,
            key=ev.storage_key,
            expires_seconds=expires_seconds,
        )
        out.append((ev, url, expires_seconds))
    return out
