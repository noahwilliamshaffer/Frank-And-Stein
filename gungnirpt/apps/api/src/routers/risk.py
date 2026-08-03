"""``/api/v1/risk/*`` routes.

Two endpoints from spec §7:
- GET  /api/v1/risk/policy            — any authenticated user
- POST /api/v1/risk/classify-action   — any authenticated user

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from src.models.identity import User
from src.schemas.execution import RiskClassifyRequest, RiskClassifyResponse
from src.services.auth import get_current_user
from src.services.risk import classify_action, get_risk_policy

router = APIRouter(prefix="/api/v1/risk", tags=["risk"])


@router.get("/policy")
async def risk_policy_route(_user: User = Depends(get_current_user)) -> dict:
    return get_risk_policy()


@router.post("/classify-action", response_model=RiskClassifyResponse)
async def classify_action_route(
    body: RiskClassifyRequest,
    _user: User = Depends(get_current_user),
) -> RiskClassifyResponse:
    c = classify_action(body.tool, body.action)
    return RiskClassifyResponse(
        tool=body.tool,
        action=body.action,
        risk_level=c.risk_level,  # type: ignore[arg-type]
        isolation_profile=c.isolation_profile,  # type: ignore[arg-type]
        requires_approval=c.requires_approval,
        warning_flag=c.warning_flag,
        reason=c.reason,
    )
