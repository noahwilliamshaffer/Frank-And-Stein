"""``users`` table model.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from sqlalchemy import Boolean, CheckConstraint, String
from sqlalchemy.dialects.postgresql import CITEXT
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base

from ._types import TimestampDefault, UUIDPK

# Role constants — keep in sync with the CHECK constraint in init.sql.
ROLE_ADMIN = "admin"
ROLE_TEAM_LEAD = "team_lead"
ROLE_PENTESTER = "pentester"
ROLE_VIEWER = "viewer"
VALID_ROLES = frozenset({ROLE_ADMIN, ROLE_TEAM_LEAD, ROLE_PENTESTER, ROLE_VIEWER})

# Ordered from highest privilege to lowest. ``role_at_least`` uses this.
ROLE_ORDER: dict[str, int] = {
    ROLE_ADMIN: 3,
    ROLE_TEAM_LEAD: 2,
    ROLE_PENTESTER: 1,
    ROLE_VIEWER: 0,
}


def role_at_least(actual: str, minimum: str) -> bool:
    """Return True if ``actual`` is at least as privileged as ``minimum``."""
    return ROLE_ORDER.get(actual, -1) >= ROLE_ORDER[minimum]


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('admin', 'team_lead', 'pentester', 'viewer')",
            name="users_role_check",
        ),
    )

    id: Mapped[UUIDPK]
    email: Mapped[str] = mapped_column(CITEXT, unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[str] = mapped_column(String, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[TimestampDefault]
    updated_at: Mapped[TimestampDefault]

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"<User id={self.id} email={self.email!r} role={self.role!r}>"
