"""AuditLog (standard), AuditChain (tamper-evident), ExecutionAuditSnapshot.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import BigInteger, ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, UUIDPK


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[UUIDPK]
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("engagements.id"), nullable=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    action: Mapped[str] = mapped_column(String, nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    details: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String, nullable=True)
    logged_at: Mapped[TimestampDefault]


class AuditChain(Base):
    """Tamper-evident, append-only audit chain.

    A BEFORE UPDATE OR DELETE trigger on this table raises an exception;
    rows can never change. Tampering is detectable on replay by
    recomputing each ``entry_hash`` from the previous hash and the
    entry contents, starting from the genesis hash
    ``SHA-256('GUNGNIRPT_GENESIS')``.

    See ``src/services/audit_chain.py`` for the append+verify logic.
    """

    __tablename__ = "audit_chain"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    entry_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), unique=True, nullable=False
    )
    previous_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("audit_chain.id"), nullable=True
    )
    previous_hash: Mapped[str] = mapped_column(String, nullable=False)
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    action: Mapped[str] = mapped_column(String, nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    details: Mapped[dict | list | None] = mapped_column(JSONB, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String, nullable=True)
    entry_hash: Mapped[str] = mapped_column(String, nullable=False)
    logged_at: Mapped[TimestampDefault]


class ExecutionAuditSnapshot(Base):
    """Self-contained snapshot of an execution at completion time.

    Deliberately has NO foreign key to ``executions.id`` so the snapshot
    survives even if the execution row is deleted.
    """

    __tablename__ = "execution_audit_snapshots"

    id: Mapped[UUIDPK]
    execution_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), nullable=False
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), nullable=False
    )
    snapshot_data: Mapped[dict] = mapped_column(JSONB, nullable=False)
    snapshot_hash: Mapped[str] = mapped_column(String, nullable=False)
    chained_to: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("audit_chain.id"), nullable=True
    )
    created_at: Mapped[TimestampDefault]
