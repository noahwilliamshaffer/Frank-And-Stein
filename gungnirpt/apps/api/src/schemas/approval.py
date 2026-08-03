"""Approval request and review schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

RiskLevelHigh = Literal["R4", "R5"]
ApprovalStatusLiteral = Literal["pending", "approved", "denied"]


class ApprovalCreate(BaseModel):
    """Body for POST /api/v1/approvals.

    All four narrative fields (justification, expected_impact,
    rollback_condition) are exposed to the reviewer so they can make
    a real decision. Per spec §8 the request must carry enough context
    for "a reviewer to make a real decision."
    """

    engagement_id: uuid.UUID
    risk_level: RiskLevelHigh
    action_type: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=2000)
    justification: str = Field(min_length=10, max_length=4000)
    expected_impact: str | None = Field(default=None, max_length=4000)
    rollback_condition: str | None = Field(default=None, max_length=4000)


class ApprovalReview(BaseModel):
    """Body for POST /api/v1/approvals/{id}/approve and /deny."""

    review_notes: str | None = Field(default=None, max_length=4000)


class ApprovalOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    engagement_id: uuid.UUID
    execution_id: uuid.UUID | None
    risk_level: RiskLevelHigh
    action_type: str
    target: str
    justification: str
    expected_impact: str | None
    rollback_condition: str | None
    status: ApprovalStatusLiteral
    requested_by: uuid.UUID
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None
    review_notes: str | None
    created_at: datetime
