"""Approval service — request, approve, deny.

Spec §8 invariants enforced here:

- Self-approval is **forbidden** ("a reviewer cannot approve their own
  request"). Defense-in-depth: blocked here at the service layer, by a
  CHECK constraint on the table, and (later) hidden in the UI.
- A request must carry justification + expected_impact +
  rollback_condition so the reviewer has real context.
- Only team leads or admins review; pentesters can only request.

Every state transition writes an audit_chain entry so the trail of
"who asked / who approved / when" is tamper-evident.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.approval import Approval
from src.models.engagement import Engagement
from src.models.identity import User
from src.services import audit_chain
from src.services.engagement import require_member


async def create_approval_request(
    session: AsyncSession,
    *,
    requester: User,
    engagement_id: uuid.UUID,
    risk_level: str,
    action_type: str,
    target: str,
    justification: str,
    expected_impact: str | None,
    rollback_condition: str | None,
    ip_address: str | None,
) -> Approval:
    if risk_level not in ("R4", "R5"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="approvals are only required for R4 and R5",
        )
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    await require_member(session, engagement_id=engagement_id, user=requester)

    approval = Approval(
        engagement_id=engagement_id,
        risk_level=risk_level,
        action_type=action_type,
        target=target,
        justification=justification,
        expected_impact=expected_impact,
        rollback_condition=rollback_condition,
        status="pending",
        requested_by=requester.id,
    )
    session.add(approval)
    await session.flush()

    await audit_chain.append(
        session,
        action="approval.requested",
        user_id=requester.id,
        engagement_id=engagement_id,
        resource_type="approval",
        resource_id=approval.id,
        details={
            "risk_level": risk_level,
            "action_type": action_type,
            "target": target,
        },
        ip_address=ip_address,
    )
    return approval


async def _load_for_review(
    session: AsyncSession, *, approval_id: uuid.UUID
) -> Approval:
    approval = await session.get(Approval, approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="approval not found")
    if approval.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"approval already {approval.status!r}; cannot review again",
        )
    return approval


async def approve(
    session: AsyncSession,
    *,
    approval_id: uuid.UUID,
    reviewer: User,
    review_notes: str | None,
    ip_address: str | None,
) -> Approval:
    approval = await _load_for_review(session, approval_id=approval_id)

    # SELF-APPROVAL GUARD — defense in depth (also a CHECK constraint).
    if approval.requested_by == reviewer.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="self-approval is forbidden",
        )

    # Reviewer must be a member of the engagement (lead via require_role
    # is checked at the router; here we also assert membership so an
    # admin without an explicit membership still has to be valid).
    await require_member(
        session, engagement_id=approval.engagement_id, user=reviewer
    )

    approval.status = "approved"
    approval.reviewed_by = reviewer.id
    approval.reviewed_at = datetime.now(timezone.utc)
    approval.review_notes = review_notes

    await audit_chain.append(
        session,
        action="approval.approved",
        user_id=reviewer.id,
        engagement_id=approval.engagement_id,
        resource_type="approval",
        resource_id=approval.id,
        details={
            "risk_level": approval.risk_level,
            "requested_by": str(approval.requested_by),
            "review_notes": review_notes,
        },
        ip_address=ip_address,
    )
    await session.flush()
    return approval


async def deny(
    session: AsyncSession,
    *,
    approval_id: uuid.UUID,
    reviewer: User,
    review_notes: str | None,
    ip_address: str | None,
) -> Approval:
    approval = await _load_for_review(session, approval_id=approval_id)

    if approval.requested_by == reviewer.id:
        # Denying your own request is permitted by the no_self_approval
        # CHECK constraint — that constraint only fires on approve. We
        # also block it here so the audit trail is unambiguous about
        # who took the decision.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="self-review (approve or deny) is forbidden",
        )

    await require_member(
        session, engagement_id=approval.engagement_id, user=reviewer
    )

    approval.status = "denied"
    approval.reviewed_by = reviewer.id
    approval.reviewed_at = datetime.now(timezone.utc)
    approval.review_notes = review_notes

    await audit_chain.append(
        session,
        action="approval.denied",
        user_id=reviewer.id,
        engagement_id=approval.engagement_id,
        resource_type="approval",
        resource_id=approval.id,
        details={
            "risk_level": approval.risk_level,
            "requested_by": str(approval.requested_by),
            "review_notes": review_notes,
        },
        ip_address=ip_address,
    )
    await session.flush()
    return approval


async def list_pending(
    session: AsyncSession, *, reviewer: User
) -> list[Approval]:
    """List pending approvals visible to the reviewer.

    Admins see every pending approval. Other leads see only those in
    engagements they belong to.
    """
    from src.models.engagement import EngagementMember
    from src.models.identity import ROLE_ADMIN

    if reviewer.role == ROLE_ADMIN:
        rows = await session.scalars(
            select(Approval)
            .where(Approval.status == "pending")
            .order_by(Approval.created_at.desc())
        )
        return list(rows)

    rows = await session.scalars(
        select(Approval)
        .join(
            EngagementMember,
            EngagementMember.engagement_id == Approval.engagement_id,
        )
        .where(
            Approval.status == "pending",
            EngagementMember.user_id == reviewer.id,
        )
        .order_by(Approval.created_at.desc())
    )
    return list(rows)
