"""``/api/v1/approvals`` routes.

Endpoints per spec §7:
- POST /api/v1/approvals                pentester+ (any member can ask)
- POST /api/v1/approvals/{id}/approve   team_lead+   self-approval blocked
- POST /api/v1/approvals/{id}/deny      team_lead+   self-review blocked
- GET  /api/v1/approvals                team_lead+

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.approval import Approval
from src.models.identity import ROLE_PENTESTER, ROLE_TEAM_LEAD, User
from src.schemas.approval import ApprovalCreate, ApprovalOut, ApprovalReview
from src.services.approval import (
    approve,
    create_approval_request,
    deny,
    list_pending,
)
from src.services.auth import require_role

router = APIRouter(prefix="/api/v1/approvals", tags=["approvals"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post(
    "",
    response_model=ApprovalOut,
    status_code=status.HTTP_201_CREATED,
)
async def request_approval_route(
    body: ApprovalCreate,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Approval:
    approval = await create_approval_request(
        session,
        requester=user,
        engagement_id=body.engagement_id,
        risk_level=body.risk_level,
        action_type=body.action_type,
        target=body.target,
        justification=body.justification,
        expected_impact=body.expected_impact,
        rollback_condition=body.rollback_condition,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(approval)
    return approval


@router.post("/{approval_id}/approve", response_model=ApprovalOut)
async def approve_route(
    approval_id: uuid.UUID,
    body: ApprovalReview,
    request: Request,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Approval:
    approval = await approve(
        session,
        approval_id=approval_id,
        reviewer=user,
        review_notes=body.review_notes,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(approval)
    return approval


@router.post("/{approval_id}/deny", response_model=ApprovalOut)
async def deny_route(
    approval_id: uuid.UUID,
    body: ApprovalReview,
    request: Request,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Approval:
    approval = await deny(
        session,
        approval_id=approval_id,
        reviewer=user,
        review_notes=body.review_notes,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(approval)
    return approval


@router.get("", response_model=list[ApprovalOut])
async def list_approvals_route(
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> list[Approval]:
    return await list_pending(session, reviewer=user)
