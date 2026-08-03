"""``/api/v1/ai/*`` routes (spec §7).

All three endpoints are restricted to pentester+ and only ever
produce content with origin='ai_generated' and verification_state
'ai_suggested'. Operator triggers each call — the AI never runs on
its own.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.identity import ROLE_PENTESTER, User
from src.schemas.ai import (
    BuildContextBundleRequest,
    BuildContextBundleResponse,
    GenerateHypothesesRequest,
    GenerateHypothesesResponse,
    HypothesisItem,
    SummarizeFindingRequest,
    SummarizeFindingResponse,
)
from src.services.ai import (
    REASONING_DEPTH_CAP,
    build_context_bundle,
    generate_hypotheses,
    summarize_finding,
)
from src.services.auth import require_role

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/summarize-finding", response_model=SummarizeFindingResponse)
async def summarize_finding_route(
    body: SummarizeFindingRequest,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> SummarizeFindingResponse:
    finding, summary, refs, prov = await summarize_finding(
        session,
        user=user,
        finding_id=body.finding_id,
        ip_address=_ip(request),
    )
    await session.commit()
    return SummarizeFindingResponse(
        finding_id=finding.id,
        summary=summary,
        evidence_refs=refs,
        provenance_id=prov.id,
        verification_state="ai_suggested",
    )


@router.post("/generate-hypotheses", response_model=GenerateHypothesesResponse)
async def generate_hypotheses_route(
    body: GenerateHypothesesRequest,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> GenerateHypothesesResponse:
    bundle, raw_hypotheses = await generate_hypotheses(
        session,
        user=user,
        engagement_id=body.engagement_id,
        operator_task=body.operator_task,
        ip_address=_ip(request),
    )
    await session.commit()
    return GenerateHypothesesResponse(
        engagement_id=body.engagement_id,
        hypotheses=[HypothesisItem(**h) for h in raw_hypotheses],
        context_bundle_id=bundle.id,
    )


@router.post("/build-context-bundle", response_model=BuildContextBundleResponse)
async def build_context_bundle_route(
    body: BuildContextBundleRequest,
    request: Request,
    user: User = Depends(require_role(ROLE_PENTESTER)),
    session: AsyncSession = Depends(get_db),
) -> BuildContextBundleResponse:
    bundle, payload = await build_context_bundle(
        session,
        user=user,
        engagement_id=body.engagement_id,
        operator_task=body.operator_task,
        asset_ids=body.asset_ids,
        finding_ids=body.finding_ids,
        evidence_ids=body.evidence_ids,
        ip_address=_ip(request),
    )
    await session.commit()
    meta = payload["_meta"]
    return BuildContextBundleResponse(
        id=bundle.id,
        engagement_id=bundle.engagement_id,
        operator_task=bundle.operator_task,
        scope_summary=bundle.scope_summary,
        asset_ids=list(bundle.asset_ids),
        finding_ids=list(bundle.finding_ids),
        evidence_ids=list(bundle.evidence_ids),
        execution_ids=list(bundle.execution_ids),
        approval_history=bundle.approval_history if isinstance(bundle.approval_history, list) else None,
        risk_constraints=bundle.risk_constraints,
        contamination_depth=int(meta["contamination_depth"]),
        bundle_blocked=bool(meta["bundle_blocked"]),
        bundle_blocked_reason=meta["bundle_blocked_reason"],
        created_at=bundle.created_at,
    )
