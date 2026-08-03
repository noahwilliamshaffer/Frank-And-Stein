"""Engagement, EngagementMember, Scope, Asset.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, TimestampNullable, UUIDPK

# Engagement membership roles (distinct from User.role — these are
# scoped per-engagement). Spec §3 uses lead / member / viewer.
ENG_ROLE_LEAD = "lead"
ENG_ROLE_MEMBER = "member"
ENG_ROLE_VIEWER = "viewer"

ENGAGEMENT_STATUSES = ("active", "paused", "completed", "archived")
SCOPE_TYPES = ("domain", "ip", "cidr", "url", "asn")
ASSET_TYPES = ("host", "domain", "service", "url", "user", "credential", "cloud_role")


class Engagement(Base):
    __tablename__ = "engagements"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'paused', 'completed', 'archived')",
            name="engagements_status_check",
        ),
    )

    id: Mapped[UUIDPK]
    name: Mapped[str] = mapped_column(String, nullable=False)
    client_name: Mapped[str | None] = mapped_column(String, nullable=True)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="active")
    created_by: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    created_at: Mapped[TimestampDefault]
    updated_at: Mapped[TimestampDefault]


class EngagementMember(Base):
    __tablename__ = "engagement_members"
    __table_args__ = (
        UniqueConstraint("engagement_id", "user_id", name="uq_engagement_member"),
        CheckConstraint(
            "role IN ('lead', 'member', 'viewer')",
            name="engagement_members_role_check",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    role: Mapped[str] = mapped_column(String, nullable=False)
    added_at: Mapped[TimestampDefault]


class Scope(Base):
    __tablename__ = "scopes"
    __table_args__ = (
        CheckConstraint(
            "type IN ('domain', 'ip', 'cidr', 'url', 'asn')",
            name="scopes_type_check",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String, nullable=False)
    value: Mapped[str] = mapped_column(String, nullable=False)
    approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    approved_at: Mapped[TimestampNullable]
    notes: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[TimestampDefault]


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(
            "type IN ('host', 'domain', 'service', 'url', 'user', 'credential', 'cloud_role')",
            name="assets_type_check",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String, nullable=False)
    value: Mapped[str] = mapped_column(String, nullable=False)
    asset_metadata: Mapped[dict | None] = mapped_column(
        "metadata", JSONB, nullable=True
    )
    provenance_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact_provenance.id"),
        nullable=True,
    )
    discovered_at: Mapped[TimestampDefault]
