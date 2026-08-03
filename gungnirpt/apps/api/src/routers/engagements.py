"""``/api/v1/engagements/*`` and ``/api/v1/engagements/{id}/scope/*`` routes.

Implements the engagement and scope endpoints from spec §7. Every
engagement-scoped route enforces both role and engagement membership.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.engagement import (
    ENG_ROLE_LEAD,
    ENG_ROLE_MEMBER,
    Engagement,
    EngagementMember,
    Scope,
)
from src.models.identity import (
    ROLE_PENTESTER,
    ROLE_TEAM_LEAD,
    User,
)
from src.schemas.engagement import (
    EngagementCreate,
    EngagementOut,
    EngagementUpdate,
    MemberAddRequest,
    MemberOut,
    ScopeCreate,
    ScopeOut,
)
from src.services.auth import get_current_user, require_role
from src.services.engagement import (
    create_engagement,
    list_engagements_for,
    require_engagement_role,
    require_member,
)

router = APIRouter(prefix="/api/v1/engagements", tags=["engagements"])


# ---- engagements --------------------------------------------------------


@router.post(
    "",
    response_model=EngagementOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_engagement_route(
    body: EngagementCreate,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Engagement:
    engagement = await create_engagement(
        session,
        creator=user,
        name=body.name,
        client_name=body.client_name,
        description=body.description,
    )
    await session.commit()
    await session.refresh(engagement)
    return engagement


@router.get("", response_model=list[EngagementOut])
async def list_engagements_route(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> list[Engagement]:
    return await list_engagements_for(session, user=user)


@router.get("/{engagement_id}", response_model=EngagementOut)
async def get_engagement_route(
    engagement_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> Engagement:
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    await require_member(session, engagement_id=engagement_id, user=user)
    return engagement


@router.patch("/{engagement_id}", response_model=EngagementOut)
async def update_engagement_route(
    engagement_id: uuid.UUID,
    body: EngagementUpdate,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Engagement:
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    await require_engagement_role(
        session, engagement_id=engagement_id, user=user, minimum=ENG_ROLE_LEAD
    )
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(engagement, field, value)
    await session.commit()
    await session.refresh(engagement)
    return engagement


# ---- members ------------------------------------------------------------


@router.post(
    "/{engagement_id}/members",
    response_model=MemberOut,
    status_code=status.HTTP_201_CREATED,
)
async def add_member_route(
    engagement_id: uuid.UUID,
    body: MemberAddRequest,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> EngagementMember:
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    await require_engagement_role(
        session, engagement_id=engagement_id, user=user, minimum=ENG_ROLE_LEAD
    )

    if body.user_id is not None:
        target = await session.get(User, body.user_id)
    else:
        target = await session.scalar(select(User).where(User.email == body.email))
    if target is None:
        raise HTTPException(status_code=404, detail="user not found")

    member = EngagementMember(
        engagement_id=engagement_id,
        user_id=target.id,
        role=body.role,
    )
    session.add(member)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(status_code=409, detail="user already a member") from exc
    await session.refresh(member)
    return member


@router.get("/{engagement_id}/members", response_model=list[MemberOut])
async def list_members_route(
    engagement_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> list[EngagementMember]:
    await require_member(session, engagement_id=engagement_id, user=user)
    rows = await session.scalars(
        select(EngagementMember).where(EngagementMember.engagement_id == engagement_id)
    )
    return list(rows)


# ---- scope --------------------------------------------------------------


@router.post(
    "/{engagement_id}/scope",
    response_model=ScopeOut,
    status_code=status.HTTP_201_CREATED,
)
async def add_scope_route(
    engagement_id: uuid.UUID,
    body: ScopeCreate,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Scope:
    engagement = await session.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    await require_engagement_role(
        session, engagement_id=engagement_id, user=user, minimum=ENG_ROLE_LEAD
    )
    scope = Scope(
        engagement_id=engagement_id,
        type=body.type,
        value=body.value,
        approved=False,  # spec §12: "add creates unapproved"
        notes=body.notes,
    )
    session.add(scope)
    await session.commit()
    await session.refresh(scope)
    return scope


@router.get("/{engagement_id}/scope", response_model=list[ScopeOut])
async def list_scope_route(
    engagement_id: uuid.UUID,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> list[Scope]:
    await require_member(session, engagement_id=engagement_id, user=user)
    rows = await session.scalars(
        select(Scope).where(Scope.engagement_id == engagement_id)
    )
    return list(rows)


@router.post(
    "/{engagement_id}/scope/{scope_id}/approve",
    response_model=ScopeOut,
)
async def approve_scope_route(
    engagement_id: uuid.UUID,
    scope_id: uuid.UUID,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Scope:
    await require_engagement_role(
        session, engagement_id=engagement_id, user=user, minimum=ENG_ROLE_LEAD
    )
    scope = await session.get(Scope, scope_id)
    if scope is None or scope.engagement_id != engagement_id:
        raise HTTPException(status_code=404, detail="scope not found")
    scope.approved = True
    scope.approved_by = user.id
    scope.approved_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(scope)
    return scope


@router.delete(
    "/{engagement_id}/scope/{scope_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_scope_route(
    engagement_id: uuid.UUID,
    scope_id: uuid.UUID,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> None:
    await require_engagement_role(
        session, engagement_id=engagement_id, user=user, minimum=ENG_ROLE_LEAD
    )
    scope = await session.get(Scope, scope_id)
    if scope is None or scope.engagement_id != engagement_id:
        raise HTTPException(status_code=404, detail="scope not found")
    await session.delete(scope)
    await session.commit()
