"""Policy tables: global, org, engagement, capability rules, and decisions.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, UUIDPK


class GlobalPolicy(Base):
    __tablename__ = "global_policy"

    id: Mapped[UUIDPK]
    key: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    value: Mapped[dict | list] = mapped_column(JSONB, nullable=False)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    updated_at: Mapped[TimestampDefault]


class OrgPolicy(Base):
    __tablename__ = "org_policy"

    id: Mapped[UUIDPK]
    policy_name: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    rules: Mapped[dict | list] = mapped_column(JSONB, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[TimestampDefault]


class EngagementPolicy(Base):
    __tablename__ = "engagement_policy"
    __table_args__ = (
        CheckConstraint(
            "egress_policy IN ('scope_only', 'explicit_allowlist', 'none')",
            name="engagement_policy_egress_check",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    require_approval_r2: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    require_approval_r3: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    require_dual_approval_r4: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    max_concurrent_executions: Mapped[int] = mapped_column(
        Integer, nullable=False, default=5
    )
    allowed_tools: Mapped[list[str]] = mapped_column(
        ARRAY(String), nullable=False, default=list
    )
    allowed_adapters: Mapped[list[str]] = mapped_column(
        ARRAY(String), nullable=False, default=list
    )
    egress_policy: Mapped[str] = mapped_column(
        String, nullable=False, default="scope_only"
    )
    custom_rules: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    updated_at: Mapped[TimestampDefault]


class CapabilityRule(Base):
    __tablename__ = "capability_rules"
    __table_args__ = (
        CheckConstraint(
            "risk_level_minimum IS NULL OR "
            "risk_level_minimum IN ('R0', 'R1', 'R2', 'R3', 'R4', 'R5')",
            name="capability_rules_risk_check",
        ),
    )

    id: Mapped[UUIDPK]
    capability: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    risk_level_minimum: Mapped[str | None] = mapped_column(String, nullable=True)
    requires_approval: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    is_globally_denied: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[TimestampDefault]


class PolicyDecision(Base):
    """Append-only policy decision record. DB trigger blocks UPDATE/DELETE."""

    __tablename__ = "policy_decisions"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('allow', 'deny', 'escalate')",
            name="policy_decisions_decision_check",
        ),
    )

    id: Mapped[UUIDPK]
    execution_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("executions.id", ondelete="CASCADE"),
        nullable=False,
    )
    decision: Mapped[str] = mapped_column(String, nullable=False)
    decision_reason: Mapped[str] = mapped_column(String, nullable=False)
    rules_evaluated: Mapped[dict | list] = mapped_column(JSONB, nullable=False)
    deciding_rule: Mapped[str] = mapped_column(String, nullable=False)
    decided_at: Mapped[TimestampDefault]
