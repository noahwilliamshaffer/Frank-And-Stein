"""Execution, ExecutionLog, SanitizedToolOutput.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, TimestampNullable, UUIDPK

# Risk levels, in order.
RISK_LEVELS = ("R0", "R1", "R2", "R3", "R4", "R5")
RISK_REQUIRES_APPROVAL = frozenset({"R4", "R5"})

# Execution lifecycle states.
EXECUTION_STATUSES = (
    "pending",
    "approved",
    "running",
    "completed",
    "completed_flagged",
    "failed",
    "cancelled",
)
TERMINAL_STATUSES = frozenset(
    {"completed", "completed_flagged", "failed", "cancelled"}
)

ADAPTERS = ("docker", "kubernetes", "redamon", "mythic", "sliver", "custom")
ISOLATION_PROFILES = ("A", "B", "C", "D")


class Execution(Base):
    __tablename__ = "executions"
    __table_args__ = (
        CheckConstraint(
            "adapter IN ('docker', 'kubernetes', 'redamon', 'mythic', 'sliver', 'custom')",
            name="executions_adapter_check",
        ),
        CheckConstraint(
            "risk_level IN ('R0', 'R1', 'R2', 'R3', 'R4', 'R5')",
            name="executions_risk_check",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'running', 'completed', "
            "'completed_flagged', 'failed', 'cancelled')",
            name="executions_status_check",
        ),
        CheckConstraint(
            "isolation_profile IS NULL OR isolation_profile IN ('A', 'B', 'C', 'D')",
            name="executions_isolation_check",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    scope_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("scopes.id"), nullable=True
    )
    adapter: Mapped[str] = mapped_column(String, nullable=False)
    tool: Mapped[str] = mapped_column(String, nullable=False)
    action: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    risk_level: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    requested_by: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    approval_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("approvals.id"), nullable=True
    )
    container_id: Mapped[str | None] = mapped_column(String, nullable=True)
    image_digest: Mapped[str | None] = mapped_column(String, nullable=True)
    iptables_rules: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    capability_set: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    isolation_profile: Mapped[str | None] = mapped_column(String, nullable=True)
    manifest_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("tool_manifests.id"), nullable=True
    )
    started_at: Mapped[TimestampNullable]
    completed_at: Mapped[TimestampNullable]
    created_at: Mapped[TimestampDefault]


class ExecutionLog(Base):
    __tablename__ = "execution_logs"

    id: Mapped[UUIDPK]
    execution_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("executions.id", ondelete="CASCADE"),
        nullable=False,
    )
    level: Mapped[str] = mapped_column(String, nullable=False, default="info")
    message: Mapped[str] = mapped_column(String, nullable=False)
    raw_output: Mapped[str | None] = mapped_column(String, nullable=True)
    logged_at: Mapped[TimestampDefault]


class SanitizedToolOutput(Base):
    __tablename__ = "sanitized_tool_outputs"

    id: Mapped[UUIDPK]
    execution_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("executions.id", ondelete="CASCADE"),
        nullable=False,
    )
    raw_output_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    parsed_json: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    sanitizer_version: Mapped[str] = mapped_column(String, nullable=False)
    injection_flags: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    is_safe: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    provenance_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact_provenance.id"),
        nullable=True,
    )
    created_at: Mapped[TimestampDefault]
