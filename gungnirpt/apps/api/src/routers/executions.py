"""``/api/v1/engagements/{id}/executions`` and ``/api/v1/executions/{id}`` routes.

Per spec §7 the route surface for executions is split: creation lives
under the parent engagement, and per-execution operations live under
``/executions/{id}``.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.execution import Execution
from src.models.identity import ROLE_PENTESTER, User
from src.schemas.execution import ExecutionCreate, ExecutionOut
from src.services.auth import get_current_user, require_role
from src.services.engagement import require_member
from src.services.execution import cancel_execution, request_execution

# Two routers because the URL surface splits.
engagement_router = APIRouter(prefix="/api/v1/engagements", tags=["executions"])
execution_router = APIRouter(prefix="/api/v1/executions", tags=["executions"])


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@engagement_router.post(
    "/{engagement_id}/executions",
    response_model=ExecutionOut,
    status_code=status.HTTP_201_CREATED,
)
async def request_execution_route(
    engagement_id: uuid.UUID,
    body: ExecutionCreate,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Execution:
    execution = await request_execution(
        session,
        engagement_id=engagement_id,
        requester=user,
        adapter=body.adapter,
        tool=body.tool,
        action=body.action,
        target=body.target,
        approval_id=body.approval_id,
        ip_address=_client_ip(request),
    )
    await session.commit()
    await session.refresh(execution)
    return execution


@execution_router.get("/{execution_id}", response_model=ExecutionOut)
async def get_execution_route(
    execution_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> Execution:
    execution = await session.get(Execution, execution_id)
    if execution is None:
        raise HTTPException(status_code=404, detail="execution not found")
    await require_member(
        session, engagement_id=execution.engagement_id, user=user
    )
    return execution


@execution_router.post(
    "/{execution_id}/cancel",
    response_model=ExecutionOut,
)
async def cancel_execution_route(
    execution_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> Execution:
    execution = await cancel_execution(
        session,
        execution_id=execution_id,
        requester=user,
        ip_address=_client_ip(request),
    )
    await session.commit()
    await session.refresh(execution)
    return execution
