"""AI request/response schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class SummarizeFindingRequest(BaseModel):
    finding_id: uuid.UUID


class SummarizeFindingResponse(BaseModel):
    finding_id: uuid.UUID
    summary: str
    evidence_refs: list[uuid.UUID]  # evidence IDs the AI cited
    provenance_id: uuid.UUID
    verification_state: str = "ai_suggested"


class HypothesisItem(BaseModel):
    title: str
    description: str
    evidence_refs: list[uuid.UUID] = Field(default_factory=list)
    risk_level: str  # R0..R5
    requires_approval: bool
    safe_next_step: str


class GenerateHypothesesRequest(BaseModel):
    engagement_id: uuid.UUID
    operator_task: str = Field(min_length=10, max_length=2000)


class GenerateHypothesesResponse(BaseModel):
    engagement_id: uuid.UUID
    hypotheses: list[HypothesisItem]
    context_bundle_id: uuid.UUID


class BuildContextBundleRequest(BaseModel):
    engagement_id: uuid.UUID
    operator_task: str = Field(min_length=10, max_length=2000)
    asset_ids: list[uuid.UUID] = Field(default_factory=list)
    finding_ids: list[uuid.UUID] = Field(default_factory=list)
    evidence_ids: list[uuid.UUID] = Field(default_factory=list)


class BuildContextBundleResponse(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    operator_task: str
    scope_summary: str | None
    asset_ids: list[uuid.UUID]
    finding_ids: list[uuid.UUID]
    evidence_ids: list[uuid.UUID]
    execution_ids: list[uuid.UUID]
    approval_history: list[dict[str, Any]] | None
    risk_constraints: str | None
    contamination_depth: int
    bundle_blocked: bool
    bundle_blocked_reason: str | None
    created_at: datetime
