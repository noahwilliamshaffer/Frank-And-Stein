"""Async SQLAlchemy engine and per-request session dependency.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from src.config import get_settings

_settings = get_settings()

engine = create_async_engine(
    _settings.database_url,
    echo=False,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=10,
    pool_recycle=1800,
)

async_session_maker = async_sessionmaker(
    engine,
    expire_on_commit=False,
    autoflush=False,
    class_=AsyncSession,
)


async def get_db() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency that yields a session and ensures cleanup.

    The session is closed in a ``finally`` block whether the request
    succeeds or raises. Transactions are not auto-committed; routes
    must call ``await session.commit()`` explicitly.
    """
    async with async_session_maker() as session:
        try:
            yield session
        finally:
            await session.close()
