"""Execution request/response schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from src.models.execution import ADAPTERS, EXECUTION_STATUSES, RISK_LEVELS

# Literal types for Pydantic / OpenAPI generation.
AdapterLiteral = Literal["docker", "kubernetes", "redamon", "mythic", "sliver", "custom"]
RiskLiteral = Literal["R0", "R1", "R2", "R3", "R4", "R5"]
StatusLiteral = Literal[
    "pending", "approved", "running", "completed",
    "completed_flagged", "failed", "cancelled",
]


class ExecutionCreate(BaseModel):
    adapter: AdapterLiteral = "docker"
    tool: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=2000)
    # Only required for R4/R5; optional for everything else.
    approval_id: uuid.UUID | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)


class ExecutionOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    engagement_id: uuid.UUID
    scope_id: uuid.UUID | None
    adapter: AdapterLiteral
    tool: str
    action: str
    target: str
    risk_level: RiskLiteral
    status: StatusLiteral
    requested_by: uuid.UUID
    approval_id: uuid.UUID | None
    container_id: str | None
    image_digest: str | None
    isolation_profile: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class RiskClassifyRequest(BaseModel):
    tool: str = Field(min_length=1)
    action: str = Field(min_length=1)


class RiskClassifyResponse(BaseModel):
    tool: str
    action: str
    risk_level: RiskLiteral
    isolation_profile: Literal["A", "B", "C", "D"]
    requires_approval: bool
    warning_flag: bool
    reason: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    checked: int
    break_at: int | None
    break_reason: str | None


# Sanity check: keep schemas in sync with model constants.
assert set(EXECUTION_STATUSES) == set(StatusLiteral.__args__)  # type: ignore[attr-defined]
assert set(RISK_LEVELS) == set(RiskLiteral.__args__)  # type: ignore[attr-defined]
assert set(ADAPTERS) == set(AdapterLiteral.__args__)  # type: ignore[attr-defined]
