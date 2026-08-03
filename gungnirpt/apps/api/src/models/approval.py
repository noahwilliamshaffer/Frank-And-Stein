"""Approval — requests for R4/R5 actions.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import CheckConstraint, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, TimestampNullable, UUIDPK

APPROVAL_STATUSES = ("pending", "approved", "denied")


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint(
            "risk_level IN ('R4', 'R5')", name="approvals_risk_check"
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'denied')",
            name="approvals_status_check",
        ),
        CheckConstraint(
            "reviewed_by IS NULL OR reviewed_by <> requested_by",
            name="no_self_approval",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    # FK to executions added in init.sql via ALTER TABLE to break the cycle.
    execution_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    risk_level: Mapped[str] = mapped_column(String, nullable=False)
    action_type: Mapped[str] = mapped_column(String, nullable=False)
    target: Mapped[str] = mapped_column(String, nullable=False)
    justification: Mapped[str] = mapped_column(String, nullable=False)
    expected_impact: Mapped[str | None] = mapped_column(String, nullable=True)
    rollback_condition: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, default="pending")
    requested_by: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    reviewed_at: Mapped[TimestampNullable]
    review_notes: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[TimestampDefault]
