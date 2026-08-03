"""ToolManifest and ManifestVerificationLog.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, TimestampNullable, UUIDPK


class ToolManifest(Base):
    __tablename__ = "tool_manifests"
    __table_args__ = (
        CheckConstraint(
            "isolation_profile IN ('A', 'B', 'C', 'D')",
            name="tool_manifests_isolation_check",
        ),
        CheckConstraint(
            "network_policy IN ('none', 'scope_allowlist', 'explicit_allowlist')",
            name="tool_manifests_network_policy_check",
        ),
        CheckConstraint(
            "risk_level_minimum IN ('R0', 'R1', 'R2', 'R3', 'R4', 'R5')",
            name="tool_manifests_risk_check",
        ),
    )

    id: Mapped[UUIDPK]
    tool: Mapped[str] = mapped_column(String, nullable=False)
    version: Mapped[str] = mapped_column(String, nullable=False)
    image: Mapped[str] = mapped_column(String, nullable=False)
    image_digest: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    author: Mapped[str] = mapped_column(String, nullable=False)
    signed_at: Mapped[TimestampDefault]
    signature: Mapped[str] = mapped_column(String, nullable=False)
    public_key_id: Mapped[str] = mapped_column(String, nullable=False)
    capabilities_required: Mapped[dict | list] = mapped_column(JSONB, nullable=False)
    isolation_profile: Mapped[str] = mapped_column(String, nullable=False)
    max_runtime_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    output_paths: Mapped[list[str]] = mapped_column(
        ARRAY(String), nullable=False, default=list
    )
    network_policy: Mapped[str] = mapped_column(String, nullable=False)
    data_classifications: Mapped[list[str]] = mapped_column(
        ARRAY(String), nullable=False, default=list
    )
    risk_level_minimum: Mapped[str] = mapped_column(String, nullable=False)
    trusted_by: Mapped[list[str]] = mapped_column(
        ARRAY(String), nullable=False, default=list
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[TimestampDefault]
    revoked_at: Mapped[TimestampNullable]
    revocation_reason: Mapped[str | None] = mapped_column(String, nullable=True)


class ManifestVerificationLog(Base):
    __tablename__ = "manifest_verification_log"
    __table_args__ = (
        CheckConstraint(
            "result IN ('pass', 'fail')",
            name="manifest_verification_result_check",
        ),
    )

    id: Mapped[UUIDPK]
    manifest_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tool_manifests.id"),
        nullable=False,
    )
    execution_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("executions.id"), nullable=True
    )
    verified_at: Mapped[TimestampDefault]
    result: Mapped[str] = mapped_column(String, nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(String, nullable=True)
