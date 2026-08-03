"""SQLAlchemy declarative base.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Common declarative base for every model.

    All ORM-mapped classes inherit from this. Keeping a single Base
    means Alembic and ``Base.metadata.create_all`` see every table in
    one registry.
    """
