"""Execution dispatch service — the five-gate authorization pipeline.

Per spec §8 the API runs these checks in order before any container
is launched:

    1. Membership   — caller is a member of the engagement
    2. Scope        — target matches an approved scope entry
    3. Approval     — R4/R5 require an approved approval row tied to
                       this engagement
    4. Policy       — capabilities and isolation profile evaluated,
                       policy_decisions row written (Phase 0 stub)
    5. Manifest     — signature + image digest verified (Phase 0 stub)

The actual container launch happens in the worker. This service ends
by writing a ``pending`` ``Execution`` row, an ``audit_chain`` entry,
and (in a future commit) enqueueing the Celery task. Phase 0 leaves
the enqueue as a stub so the dispatch logic + tests are independent
of Celery/Docker availability.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.approval import Approval
from src.models.engagement import Engagement
from src.models.execution import (
    Execution,
    RISK_REQUIRES_APPROVAL,
    TERMINAL_STATUSES,
)
from src.models.identity import User
from src.services import audit_chain
from src.services.engagement import require_member
from src.services.risk import Classification, classify_action
from src.services.scope import validate_target


async def request_execution(
    session: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    requester: User,
    adapter: str,
    tool: str,
    action: str,
    target: str,
    approval_id: uuid.UUID | None,
    ip_address: str | None,
) -> Execution:
    """Run the five gates and persist a ``pending`` execution row.

    Raises HTTPException with the appropriate status code if any gate
    fails. On success the new row is flushed (not yet committed) so
    the caller can do additional work in the same transaction.
    """
    # 0. The engagement must exist.
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    if engagement.status != "active":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"engagement status is {engagement.status!r}; not 'active'",
        )

    # 1. Membership gate.
    await require_member(session, engagement_id=engagement_id, user=requester)

    # ----- Classify risk before scope/approval checks so the response
    #       carries the assigned risk if we end up denying. -----
    classification: Classification = classify_action(tool, action)

    # 2. Scope gate.
    scope = await validate_target(
        session, engagement_id=engagement_id, target=target
    )
    if scope is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "out_of_scope",
                "message": f"target {target!r} is not in the approved scope",
                "risk_level": classification.risk_level,
            },
        )

    # 3. Approval gate (R4/R5 only).
    if classification.risk_level in RISK_REQUIRES_APPROVAL:
        if approval_id is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "approval_required",
                    "message": (
                        f"action ({tool}, {action}) is risk {classification.risk_level} "
                        "and requires an approved approval"
                    ),
                    "risk_level": classification.risk_level,
                },
            )
        approval = await session.get(Approval, approval_id)
        if approval is None:
            raise HTTPException(status_code=403, detail="approval not found")
        if approval.engagement_id != engagement_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="approval belongs to a different engagement",
            )
        if approval.status != "approved":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"approval status is {approval.status!r}; not 'approved'",
            )
        if approval.risk_level != classification.risk_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"approval risk {approval.risk_level!r} does not match "
                    f"classified risk {classification.risk_level!r}"
                ),
            )

    # 4. Policy gate (Phase 0 stub — full engine in Phase 5).
    #    For Phase 0 we accept the classification's defaults and write
    #    a single "allow" row to policy_decisions later when the worker
    #    consumes the job. The execution row records the capability set
    #    and isolation profile so the eventual worker has a known target.
    capability_set = _default_capabilities_for_risk(classification.risk_level)

    # 5. Manifest gate (Phase 0 stub — manifest registry lands later).
    image_digest = None  # populated by the worker before launch

    # All gates passed → persist the execution.
    execution = Execution(
        engagement_id=engagement_id,
        scope_id=scope.id,
        adapter=adapter,
        tool=tool,
        action=action,
        target=target,
        risk_level=classification.risk_level,
        status="pending",
        requested_by=requester.id,
        approval_id=approval_id,
        capability_set=capability_set,
        isolation_profile=classification.isolation_profile,
        image_digest=image_digest,
    )
    session.add(execution)
    await session.flush()

    # Write the tamper-evident audit-chain entry. The standard audit_logs
    # row is added by the AuditMiddleware after the HTTP response.
    await audit_chain.append(
        session,
        action="execution.requested",
        user_id=requester.id,
        engagement_id=engagement_id,
        resource_type="execution",
        resource_id=execution.id,
        details={
            "tool": tool,
            "action": action,
            "target": target,
            "risk_level": classification.risk_level,
            "isolation_profile": classification.isolation_profile,
            "scope_id": str(scope.id),
            "approval_id": str(approval_id) if approval_id else None,
            "warning_flag": classification.warning_flag,
        },
        ip_address=ip_address,
    )

    return execution


def _default_capabilities_for_risk(risk_level: str) -> list[str]:
    """Phase 0 capability defaults per spec §6.

    The full policy engine in Phase 5 supersedes this table; for now
    we encode the unambiguous minimums so the execution row carries a
    meaningful capability set from the moment it's written.
    """
    return {
        "R0": ["fs:read:output"],
        "R1": ["fs:read:output"],
        "R2": ["fs:read:output", "net:outbound:internet"],
        "R3": ["fs:read:output", "net:outbound:internet"],
        "R4": [
            "fs:read:output",
            "net:outbound:internet",
            "cred:ephemeral",
        ],
        "R5": [
            "fs:read:output",
            "net:outbound:internet",
            "cred:ephemeral",
            "shell:exec",
        ],
    }[risk_level]


async def cancel_execution(
    session: AsyncSession,
    *,
    execution_id: uuid.UUID,
    requester: User,
    ip_address: str | None,
) -> Execution:
    execution = await session.get(Execution, execution_id)
    if execution is None:
        raise HTTPException(status_code=404, detail="execution not found")

    await require_member(
        session, engagement_id=execution.engagement_id, user=requester
    )

    if execution.status in TERMINAL_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"execution is already in terminal state {execution.status!r}",
        )

    execution.status = "cancelled"
    execution.completed_at = datetime.now(timezone.utc)

    await audit_chain.append(
        session,
        action="execution.cancelled",
        user_id=requester.id,
        engagement_id=execution.engagement_id,
        resource_type="execution",
        resource_id=execution.id,
        details={"previous_status": execution.status},
        ip_address=ip_address,
    )
    await session.flush()
    return execution
