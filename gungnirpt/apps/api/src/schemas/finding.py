"""Finding and evidence schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

SeverityLiteral = Literal["info", "low", "medium", "high", "critical"]
FindingStatusLiteral = Literal["open", "confirmed", "false_positive", "remediated"]
VerificationLiteral = Literal[
    "unverified",
    "tool_observed",
    "ai_suggested",
    "human_confirmed",
    "client_reported",
]
EvidenceTypeLiteral = Literal["screenshot", "log", "request_response", "file", "note"]


class FindingCreate(BaseModel):
    title: str = Field(min_length=1, max_length=400)
    description: str | None = Field(default=None, max_length=20000)
    severity: SeverityLiteral = "info"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cve_ids: list[str] = Field(default_factory=list)
    remediation: str | None = Field(default=None, max_length=20000)
    source_execution_id: uuid.UUID | None = None


class FindingUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=400)
    description: str | None = Field(default=None, max_length=20000)
    severity: SeverityLiteral | None = None
    status: FindingStatusLiteral | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cve_ids: list[str] | None = None
    remediation: str | None = Field(default=None, max_length=20000)


class FindingOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    engagement_id: uuid.UUID
    title: str
    description: str | None
    severity: SeverityLiteral
    status: FindingStatusLiteral
    verification_state: VerificationLiteral
    cvss_score: float | None
    cve_ids: list[str]
    remediation: str | None
    ai_summary: str | None
    ai_summary_verified: bool
    created_by: uuid.UUID | None
    source_execution_id: uuid.UUID | None
    provenance_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class VerificationTransition(BaseModel):
    """Body for POST /findings/{id}/verify and /evidence/{id}/verify."""

    state: VerificationLiteral
    notes: str | None = Field(default=None, max_length=4000)


class EvidenceOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    finding_id: uuid.UUID
    type: EvidenceTypeLiteral
    storage_key: str
    storage_hash: str
    filename: str | None
    description: str | None
    verification_state: VerificationLiteral
    provenance_id: uuid.UUID | None
    uploaded_by: uuid.UUID | None
    created_at: datetime


class EvidenceWithUrl(EvidenceOut):
    """Like EvidenceOut but with a short-lived presigned download URL."""

    download_url: str
    download_url_expires_in_seconds: int
