"""``/api/v1/audit/verify`` — replay the tamper-evident audit chain.

Admin only per spec §7. Replays from the optional ``from_id`` to
``to_id`` (inclusive) recomputing each entry's hash against its
previous, returning ``valid``, ``checked``, and (if invalid) the id
where the break occurred.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.identity import ROLE_ADMIN, User
from src.schemas.execution import AuditVerifyResponse
from src.services import audit_chain
from src.services.auth import require_role

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("/verify", response_model=AuditVerifyResponse)
async def verify_audit_chain_route(
    from_id: int | None = Query(default=None, ge=1),
    to_id: int | None = Query(default=None, ge=1),
    _admin: User = Depends(require_role(ROLE_ADMIN)),
    session: AsyncSession = Depends(get_db),
) -> AuditVerifyResponse:
    result = await audit_chain.verify(session, from_id=from_id, to_id=to_id)
    return AuditVerifyResponse(**result)
