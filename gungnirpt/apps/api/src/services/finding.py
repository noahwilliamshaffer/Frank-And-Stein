"""Finding service — create, update, and verification-state transitions.

Verification state machine per spec §9:
- unverified (default) -> any
- tool_observed | ai_suggested -> human_confirmed
- human_confirmed -> terminal (no downgrade)
- client_reported set only by team_lead+

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.engagement import Engagement
from src.models.finding import Finding
from src.models.identity import ROLE_TEAM_LEAD, User, role_at_least
from src.services import audit_chain, provenance
from src.services.engagement import require_member


# State machine: keys are current state, values are allowed next states.
_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "unverified": {
        "tool_observed",
        "ai_suggested",
        "human_confirmed",
        "client_reported",
    },
    "tool_observed": {"human_confirmed", "false_positive_not_a_state"},
    "ai_suggested": {"human_confirmed"},
    "human_confirmed": set(),  # terminal
    "client_reported": {"human_confirmed"},
}
# Filter out the placeholder used above to make a set comprehension safe.
for _k, _v in _ALLOWED_TRANSITIONS.items():
    _v.discard("false_positive_not_a_state")


async def create_finding(
    session: AsyncSession,
    *,
    creator: User,
    engagement_id: uuid.UUID,
    title: str,
    description: str | None,
    severity: str,
    cvss_score: float | None,
    cve_ids: list[str],
    remediation: str | None,
    source_execution_id: uuid.UUID | None,
    ip_address: str | None,
) -> Finding:
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    await require_member(session, engagement_id=engagement_id, user=creator)

    finding = Finding(
        engagement_id=engagement_id,
        title=title,
        description=description,
        severity=severity,
        status="open",
        verification_state="unverified",
        cvss_score=cvss_score,
        cve_ids=cve_ids,
        remediation=remediation,
        created_by=creator.id,
        source_execution_id=source_execution_id,
    )
    session.add(finding)
    await session.flush()

    # Provenance — human-created if no source execution, otherwise
    # tool_derived linking back to the execution that found it.
    prov_origin = "tool_derived" if source_execution_id else "human_created"
    prov = await provenance.create(
        session,
        artifact_type="finding",
        artifact_id=finding.id,
        origin=prov_origin,
        source_execution_id=source_execution_id,
    )
    finding.provenance_id = prov.id

    await audit_chain.append(
        session,
        action="finding.created",
        user_id=creator.id,
        engagement_id=engagement_id,
        resource_type="finding",
        resource_id=finding.id,
        details={"title": title, "severity": severity},
        ip_address=ip_address,
    )
    await session.flush()
    return finding


async def update_finding(
    session: AsyncSession,
    *,
    user: User,
    finding_id: uuid.UUID,
    patch: dict,
    ip_address: str | None,
) -> Finding:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    await require_member(session, engagement_id=finding.engagement_id, user=user)

    changed: dict = {}
    for field, value in patch.items():
        if value is None:
            continue
        if getattr(finding, field) != value:
            changed[field] = {"from": getattr(finding, field), "to": value}
            setattr(finding, field, value)

    if changed:
        await audit_chain.append(
            session,
            action="finding.updated",
            user_id=user.id,
            engagement_id=finding.engagement_id,
            resource_type="finding",
            resource_id=finding.id,
            details={"changed": list(changed.keys())},
            ip_address=ip_address,
        )
    await session.flush()
    return finding


async def verify_finding(
    session: AsyncSession,
    *,
    user: User,
    finding_id: uuid.UUID,
    new_state: str,
    notes: str | None,
    ip_address: str | None,
) -> Finding:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    await require_member(session, engagement_id=finding.engagement_id, user=user)

    current = finding.verification_state
    allowed = _ALLOWED_TRANSITIONS.get(current, set())
    if new_state not in allowed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"verification transition {current!r} -> {new_state!r} is not allowed; "
                f"valid next states: {sorted(allowed)}"
            ),
        )

    # client_reported can only be set by team_lead+ (spec §9).
    if new_state == "client_reported" and not role_at_least(user.role, ROLE_TEAM_LEAD):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="only team_lead or admin can mark a finding client_reported",
        )

    finding.verification_state = new_state

    # If advancing to human_confirmed, also flip the provenance record's
    # is_verified flag (without mutating the artifact itself).
    if new_state == "human_confirmed" and finding.provenance_id is not None:
        await provenance.mark_verified(
            session, provenance_id=finding.provenance_id, verifier_id=user.id
        )

    await audit_chain.append(
        session,
        action="finding.verified",
        user_id=user.id,
        engagement_id=finding.engagement_id,
        resource_type="finding",
        resource_id=finding.id,
        details={"from": current, "to": new_state, "notes": notes},
        ip_address=ip_address,
    )
    await session.flush()
    return finding
