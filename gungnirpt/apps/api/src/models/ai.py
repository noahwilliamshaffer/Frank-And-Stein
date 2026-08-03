"""AIContextBundle and Report.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, UUIDPK


class AIContextBundle(Base):
    __tablename__ = "ai_context_bundles"

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    operator_task: Mapped[str] = mapped_column(String, nullable=False)
    scope_summary: Mapped[str | None] = mapped_column(String, nullable=True)
    asset_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PG_UUID(as_uuid=True)), nullable=False, default=list
    )
    finding_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PG_UUID(as_uuid=True)), nullable=False, default=list
    )
    evidence_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PG_UUID(as_uuid=True)), nullable=False, default=list
    )
    execution_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PG_UUID(as_uuid=True)), nullable=False, default=list
    )
    graph_snapshot: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    approval_history: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    risk_constraints: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[TimestampDefault]


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    storage_key: Mapped[str] = mapped_column(String, nullable=False)
    storage_hash: Mapped[str] = mapped_column(String, nullable=False)
    finding_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    generated_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    provenance_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("artifact_provenance.id"),
        nullable=True,
    )
    created_at: Mapped[TimestampDefault]
