"""``/api/v1/engagements/{id}/findings`` and ``/api/v1/findings/{id}`` routes.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from fastapi import File, Form
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.finding import Evidence, Finding
from src.models.identity import ROLE_PENTESTER, User
from src.schemas.finding import (
    EvidenceOut,
    EvidenceWithUrl,
    FindingCreate,
    FindingOut,
    FindingUpdate,
    VerificationTransition,
)
from src.services.auth import get_current_user, require_role
from src.services.engagement import require_member
from src.services.evidence import list_with_urls, upload_evidence
from src.services.finding import (
    create_finding,
    update_finding,
    verify_finding,
)

# Two prefixes so routes match the spec §7 surface.
engagement_router = APIRouter(prefix="/api/v1/engagements", tags=["findings"])
finding_router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# ---- engagement-scoped --------------------------------------------------


@engagement_router.get(
    "/{engagement_id}/findings",
    response_model=list[FindingOut],
)
async def list_findings_route(
    engagement_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> list[Finding]:
    await require_member(session, engagement_id=engagement_id, user=user)
    rows = await session.scalars(
        select(Finding)
        .where(Finding.engagement_id == engagement_id)
        .order_by(Finding.created_at.desc())
    )
    return list(rows)


@engagement_router.post(
    "/{engagement_id}/findings",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_finding_route(
    engagement_id: uuid.UUID,
    body: FindingCreate,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Finding:
    finding = await create_finding(
        session,
        creator=user,
        engagement_id=engagement_id,
        title=body.title,
        description=body.description,
        severity=body.severity,
        cvss_score=body.cvss_score,
        cve_ids=body.cve_ids,
        remediation=body.remediation,
        source_execution_id=body.source_execution_id,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(finding)
    return finding


# ---- per-finding --------------------------------------------------------


@finding_router.get("/{finding_id}", response_model=FindingOut)
async def get_finding_route(
    finding_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> Finding:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    await require_member(session, engagement_id=finding.engagement_id, user=user)
    return finding


@finding_router.patch("/{finding_id}", response_model=FindingOut)
async def update_finding_route(
    finding_id: uuid.UUID,
    body: FindingUpdate,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Finding:
    patch = body.model_dump(exclude_unset=True)
    finding = await update_finding(
        session,
        user=user,
        finding_id=finding_id,
        patch=patch,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(finding)
    return finding


@finding_router.post("/{finding_id}/verify", response_model=FindingOut)
async def verify_finding_route(
    finding_id: uuid.UUID,
    body: VerificationTransition,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Finding:
    finding = await verify_finding(
        session,
        user=user,
        finding_id=finding_id,
        new_state=body.state,
        notes=body.notes,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(finding)
    return finding


# ---- evidence -----------------------------------------------------------


@finding_router.post(
    "/{finding_id}/evidence",
    response_model=EvidenceOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_evidence_route(
    finding_id: uuid.UUID,
    request: Request,
    type: str = Form(...),  # noqa: A002
    description: str | None = Form(default=None),
    upload: UploadFile = File(...),
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Evidence:
    data = await upload.read()
    evidence = await upload_evidence(
        session,
        user=user,
        finding_id=finding_id,
        evidence_type=type,
        filename=upload.filename,
        description=description,
        data=data,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(evidence)
    return evidence


@finding_router.get(
    "/{finding_id}/evidence",
    response_model=list[EvidenceWithUrl],
)
async def list_evidence_route(
    finding_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> list[EvidenceWithUrl]:
    items = await list_with_urls(session, user=user, finding_id=finding_id)
    return [
        EvidenceWithUrl(
            id=ev.id,
            finding_id=ev.finding_id,
            type=ev.type,  # type: ignore[arg-type]
            storage_key=ev.storage_key,
            storage_hash=ev.storage_hash,
            filename=ev.filename,
            description=ev.description,
            verification_state=ev.verification_state,  # type: ignore[arg-type]
            provenance_id=ev.provenance_id,
            uploaded_by=ev.uploaded_by,
            created_at=ev.created_at,
            download_url=url,
            download_url_expires_in_seconds=expires,
        )
        for ev, url, expires in items
    ]


@finding_router.post("/evidence/{evidence_id}/verify", response_model=EvidenceOut)
async def verify_evidence_route(
    evidence_id: uuid.UUID,
    body: VerificationTransition,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Evidence:
    from src.services import audit_chain, provenance as prov_svc

    evidence = await session.get(Evidence, evidence_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail="evidence not found")
    finding = await session.get(Finding, evidence.finding_id)
    assert finding is not None
    await require_member(session, engagement_id=finding.engagement_id, user=user)

    # Reuse the same transition table as findings.
    from src.services.finding import _ALLOWED_TRANSITIONS

    allowed = _ALLOWED_TRANSITIONS.get(evidence.verification_state, set())
    if body.state not in allowed:
        raise HTTPException(
            status_code=409,
            detail=f"evidence transition {evidence.verification_state!r} -> {body.state!r} not allowed",
        )

    previous = evidence.verification_state
    evidence.verification_state = body.state

    if body.state == "human_confirmed" and evidence.provenance_id is not None:
        await prov_svc.mark_verified(
            session, provenance_id=evidence.provenance_id, verifier_id=user.id
        )

    await audit_chain.append(
        session,
        action="evidence.verified",
        user_id=user.id,
        engagement_id=finding.engagement_id,
        resource_type="evidence",
        resource_id=evidence.id,
        details={"from": previous, "to": body.state, "notes": body.notes},
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(evidence)
    return evidence
