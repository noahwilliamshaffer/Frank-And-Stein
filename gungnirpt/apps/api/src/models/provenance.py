"""ArtifactProvenance — lineage record for every artifact.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, String
from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, TimestampNullable, UUIDPK

ARTIFACT_TYPES = (
    "raw_output",
    "sanitized_output",
    "finding",
    "ai_summary",
    "evidence",
    "report_section",
    "asset",
)

ORIGINS = (
    "tool_derived",
    "human_created",
    "ai_generated",
    "sanitized",
    "transformed",
    "verified",
)


class ArtifactProvenance(Base):
    __tablename__ = "artifact_provenance"
    __table_args__ = (
        CheckConstraint(
            "artifact_type IN ('raw_output', 'sanitized_output', 'finding', "
            "'ai_summary', 'evidence', 'report_section', 'asset')",
            name="artifact_provenance_type_check",
        ),
        CheckConstraint(
            "origin IN ('tool_derived', 'human_created', 'ai_generated', "
            "'sanitized', 'transformed', 'verified')",
            name="artifact_provenance_origin_check",
        ),
    )

    id: Mapped[UUIDPK]
    artifact_type: Mapped[str] = mapped_column(String, nullable=False)
    artifact_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), nullable=False
    )
    origin: Mapped[str] = mapped_column(String, nullable=False)
    source_tool: Mapped[str | None] = mapped_column(String, nullable=True)
    # FK to executions defined in init.sql ALTER TABLE.
    source_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    source_agent: Mapped[str | None] = mapped_column(String, nullable=True)
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact_provenance.id"),
        nullable=True,
    )
    provenance_chain: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PG_UUID(as_uuid=True)), nullable=False, default=list
    )
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verified_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    verified_at: Mapped[TimestampNullable]
    created_at: Mapped[TimestampDefault]
