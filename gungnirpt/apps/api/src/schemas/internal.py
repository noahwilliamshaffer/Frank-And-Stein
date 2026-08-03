"""Schemas for internal (service-to-service) endpoints.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field


class SanitizedOutputIn(BaseModel):
    """Body for POST /api/v1/internal/sanitized-output.

    Sent by the sanitizer worker after it processes one raw tool
    output. Authenticated by the shared INTERNAL_SECRET header.
    """

    execution_id: uuid.UUID
    raw_output_ref: str = Field(min_length=1, max_length=2000)
    sanitizer_version: str = Field(min_length=1, max_length=100)
    parsed_json: dict[str, Any]
    injection_flags: list[dict[str, Any]] = Field(default_factory=list)
    is_safe: bool
    truncated_fields: list[str] = Field(default_factory=list)


class SanitizedOutputAck(BaseModel):
    sanitized_output_id: uuid.UUID
    execution_status: str
    flagged: bool
