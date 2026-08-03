"""Engagement, scope, and membership request/response schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field

ScopeType = Literal["domain", "ip", "cidr", "url", "asn"]
EngagementStatus = Literal["active", "paused", "completed", "archived"]
EngagementRole = Literal["lead", "member", "viewer"]


class EngagementCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    client_name: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=4000)


class EngagementUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    client_name: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    status: EngagementStatus | None = None


class EngagementOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    name: str
    client_name: str | None
    description: str | None
    status: EngagementStatus
    created_by: uuid.UUID
    created_at: datetime
    updated_at: datetime


class MemberAddRequest(BaseModel):
    user_id: uuid.UUID | None = None
    email: EmailStr | None = None
    role: EngagementRole

    def model_post_init(self, _ctx) -> None:  # type: ignore[override]
        if self.user_id is None and self.email is None:
            raise ValueError("either user_id or email is required")


class MemberOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    engagement_id: uuid.UUID
    user_id: uuid.UUID
    role: EngagementRole
    added_at: datetime


class ScopeCreate(BaseModel):
    type: ScopeType
    value: str = Field(min_length=1, max_length=2000)
    notes: str | None = Field(default=None, max_length=4000)


class ScopeOut(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    engagement_id: uuid.UUID
    type: ScopeType
    value: str
    approved: bool
    approved_by: uuid.UUID | None
    approved_at: datetime | None
    notes: str | None
    created_at: datetime
