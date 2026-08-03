"""Report request/response schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class ReportGenerateRequest(BaseModel):
    """Body for POST /api/v1/engagements/{id}/reports.

    ``acknowledge_unverified`` is required if any included finding has
    a verification_state other than human_confirmed or client_reported,
    or has an unverified AI summary. The UI is responsible for showing
    the warnings before flipping this flag.
    """

    acknowledge_unverified: bool = False
    include_drafts: bool = False  # include status='open' findings as drafts
    title: str | None = Field(default=None, max_length=400)


class ReportOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    engagement_id: uuid.UUID
    storage_key: str
    storage_hash: str
    finding_count: int | None
    generated_by: uuid.UUID | None
    provenance_id: uuid.UUID | None
    created_at: datetime


class ReportExportResponse(BaseModel):
    report_id: uuid.UUID
    download_url: str
    expires_in_seconds: int
    storage_hash: str
