"""CredentialLease — short-lived credentials, metadata only.

Per spec §3: "Never store the credential value. Only type and issuer
and lease metadata. Revoke immediately on job end."

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, TimestampNullable, UUIDPK

CREDENTIAL_TYPES = (
    "ssh_key",
    "api_token",
    "password",
    "session_cookie",
    "certificate",
    "other",
)
REVOCATION_STATUSES = ("active", "revoked", "expired", "revocation_failed")


class CredentialLease(Base):
    __tablename__ = "credential_leases"
    __table_args__ = (
        CheckConstraint(
            "credential_type IN ('ssh_key', 'api_token', 'password', "
            "'session_cookie', 'certificate', 'other')",
            name="credential_leases_type_check",
        ),
        CheckConstraint(
            "revocation_status IN ('active', 'revoked', 'expired', 'revocation_failed')",
            name="credential_leases_status_check",
        ),
    )

    id: Mapped[UUIDPK]
    execution_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("executions.id"), nullable=True
    )
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("engagements.id"), nullable=True
    )
    credential_type: Mapped[str] = mapped_column(String, nullable=False)
    issuer: Mapped[str] = mapped_column(String, nullable=False)
    vault_lease_id: Mapped[str | None] = mapped_column(String, nullable=True)
    ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    issued_at: Mapped[TimestampDefault]
    expires_at: Mapped[TimestampNullable]
    revoked_at: Mapped[TimestampNullable]
    revocation_status: Mapped[str] = mapped_column(
        String, nullable=False, default="active"
    )
    revocation_error: Mapped[str | None] = mapped_column(String, nullable=True)
    job_completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
