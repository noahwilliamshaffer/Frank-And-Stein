"""Auth request / response schemas.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field


class TokenResponse(BaseModel):
    """OAuth2-style response returned by ``/auth/login``."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds until exp


class UserPublic(BaseModel):
    """User shape returned by ``/auth/me`` and ``/auth/register``."""

    model_config = {"from_attributes": True}

    id: uuid.UUID
    email: EmailStr
    role: str
    is_active: bool
    created_at: datetime


class RegisterRequest(BaseModel):
    """Admin-only ``/auth/register`` body."""

    email: EmailStr
    # Per spec §0 there is no explicit minimum, but bcrypt cannot
    # handle more than 72 bytes and a sane minimum guards weak choices.
    password: str = Field(min_length=12, max_length=72)
    role: str = Field(pattern="^(admin|team_lead|pentester|viewer)$")
