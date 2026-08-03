"""Engagement service — creation, membership, and access checks.

The membership check is the second of the five execution gates from
spec §8: a valid token with the right role is not enough; the caller
must also be a member of the engagement. Spec §7 explicitly notes
this: "Every route enforces role AND, for engagement-scoped data,
membership."

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.engagement import (
    ENG_ROLE_LEAD,
    Engagement,
    EngagementMember,
)
from src.models.identity import ROLE_ADMIN, User


async def create_engagement(
    session: AsyncSession,
    *,
    creator: User,
    name: str,
    client_name: str | None,
    description: str | None,
) -> Engagement:
    """Create an engagement and auto-add the creator as a lead member.

    Spec §12: "create auto-adds creator as lead member".
    """
    engagement = Engagement(
        name=name,
        client_name=client_name,
        description=description,
        status="active",
        created_by=creator.id,
    )
    session.add(engagement)
    await session.flush()

    member = EngagementMember(
        engagement_id=engagement.id,
        user_id=creator.id,
        role=ENG_ROLE_LEAD,
    )
    session.add(member)
    await session.flush()

    return engagement


async def is_member(
    session: AsyncSession, *, engagement_id: uuid.UUID, user_id: uuid.UUID
) -> EngagementMember | None:
    """Return the membership row if ``user_id`` is in ``engagement_id``."""
    return await session.scalar(
        select(EngagementMember).where(
            EngagementMember.engagement_id == engagement_id,
            EngagementMember.user_id == user_id,
        )
    )


async def require_member(
    session: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    user: User,
) -> EngagementMember:
    """Assert ``user`` is a member of ``engagement_id``.

    Admins bypass the membership requirement — spec §7 grants admin
    "everything: all engagements". For all other roles the membership
    check is strict.
    """
    if user.role == ROLE_ADMIN:
        # Return a synthetic-ish membership for downstream code that
        # wants to know what role the user holds in this engagement.
        member = await is_member(
            session, engagement_id=engagement_id, user_id=user.id
        )
        if member is not None:
            return member
        # Admins without an explicit membership are treated as lead
        # for the duration of the request.
        return EngagementMember(
            engagement_id=engagement_id,
            user_id=user.id,
            role=ENG_ROLE_LEAD,
        )

    member = await is_member(
        session, engagement_id=engagement_id, user_id=user.id
    )
    if member is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not a member of this engagement",
        )
    return member


async def require_engagement_role(
    session: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    user: User,
    minimum: str,
) -> EngagementMember:
    """Membership check + per-engagement role floor (lead/member/viewer)."""
    order = {"viewer": 0, "member": 1, "lead": 2}
    if minimum not in order:
        raise ValueError(f"unknown engagement role {minimum!r}")
    member = await require_member(session, engagement_id=engagement_id, user=user)
    if order.get(member.role, -1) < order[minimum]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"requires engagement role '{minimum}' or higher",
        )
    return member


async def list_engagements_for(
    session: AsyncSession, *, user: User
) -> list[Engagement]:
    """List engagements visible to ``user``.

    Admins see everything. Everyone else sees only engagements they
    are a member of (spec §12: "admin sees all, pentester sees only
    member engagements").
    """
    if user.role == ROLE_ADMIN:
        rows = await session.scalars(
            select(Engagement).order_by(Engagement.created_at.desc())
        )
        return list(rows)

    rows = await session.scalars(
        select(Engagement)
        .join(EngagementMember, EngagementMember.engagement_id == Engagement.id)
        .where(EngagementMember.user_id == user.id)
        .order_by(Engagement.created_at.desc())
    )
    return list(rows)
