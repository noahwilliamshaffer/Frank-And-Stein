"""Finding, FindingAsset (join), Evidence.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Numeric, String
from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, UUIDPK

SEVERITIES = ("info", "low", "medium", "high", "critical")
FINDING_STATUSES = ("open", "confirmed", "false_positive", "remediated")
VERIFICATION_STATES = (
    "unverified",
    "tool_observed",
    "ai_suggested",
    "human_confirmed",
    "client_reported",
)
EVIDENCE_TYPES = ("screenshot", "log", "request_response", "file", "note")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="findings_severity_check",
        ),
        CheckConstraint(
            "status IN ('open', 'confirmed', 'false_positive', 'remediated')",
            name="findings_status_check",
        ),
        CheckConstraint(
            "verification_state IN ('unverified', 'tool_observed', 'ai_suggested', "
            "'human_confirmed', 'client_reported')",
            name="findings_verification_state_check",
        ),
    )

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    severity: Mapped[str] = mapped_column(String, nullable=False, default="info")
    status: Mapped[str] = mapped_column(String, nullable=False, default="open")
    verification_state: Mapped[str] = mapped_column(
        String, nullable=False, default="unverified"
    )
    cvss_score: Mapped[float | None] = mapped_column(Numeric(4, 1), nullable=True)
    cve_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String), nullable=False, default=list
    )
    remediation: Mapped[str | None] = mapped_column(String, nullable=True)
    ai_summary: Mapped[str | None] = mapped_column(String, nullable=True)
    ai_summary_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    source_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("executions.id"), nullable=True
    )
    provenance_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact_provenance.id"),
        nullable=True,
    )
    created_at: Mapped[TimestampDefault]
    updated_at: Mapped[TimestampDefault]


class FindingAsset(Base):
    __tablename__ = "finding_assets"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        primary_key=True,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        primary_key=True,
    )


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        CheckConstraint(
            "type IN ('screenshot', 'log', 'request_response', 'file', 'note')",
            name="evidence_type_check",
        ),
        CheckConstraint(
            "verification_state IN ('unverified', 'tool_observed', 'ai_suggested', "
            "'human_confirmed', 'client_reported')",
            name="evidence_verification_state_check",
        ),
    )

    id: Mapped[UUIDPK]
    finding_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String, nullable=False)
    storage_key: Mapped[str] = mapped_column(String, nullable=False)
    storage_hash: Mapped[str] = mapped_column(String, nullable=False)
    filename: Mapped[str | None] = mapped_column(String, nullable=True)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    verification_state: Mapped[str] = mapped_column(
        String, nullable=False, default="unverified"
    )
    provenance_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact_provenance.id"),
        nullable=True,
    )
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[TimestampDefault]
