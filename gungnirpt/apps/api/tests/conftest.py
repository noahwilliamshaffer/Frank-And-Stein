"""Shared pytest fixtures.

Each test runs against a real Postgres (the compose stack) inside a
nested transaction that rolls back at the end, so tests do not leak
state into each other. This is the canonical pattern for testing
SQLAlchemy + Postgres apps; in-memory SQLite cannot honor the
Postgres-specific features used in this schema (citext, JSONB
defaults, ARRAY columns, triggers, gen_random_uuid).

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.config import get_settings
from src.db.session import get_db
from src.main import app
from src.models.identity import (
    ROLE_ADMIN,
    ROLE_PENTESTER,
    ROLE_TEAM_LEAD,
    ROLE_VIEWER,
    User,
)
from src.services.auth import hash_password, issue_access_token


@pytest.fixture(scope="session")
def event_loop():
    """Session-scoped event loop so async fixtures live across tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    """One AsyncSession per test, rolled back at the end.

    We use SAVEPOINT semantics: a single outer transaction is begun,
    nested savepoints are auto-restarted by SQLAlchemy on commit, and
    the outer transaction is rolled back when the test finishes. Result:
    no test commits anything to the database permanently.
    """
    settings = get_settings()
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    conn = await engine.connect()
    trans = await conn.begin()
    session = async_sessionmaker(bind=conn, expire_on_commit=False)()
    try:
        yield session
    finally:
        await session.close()
        await trans.rollback()
        await conn.close()
        await engine.dispose()


@pytest_asyncio.fixture
async def client(db_session: AsyncSession) -> AsyncIterator[AsyncClient]:
    """HTTPX client wired to the FastAPI app with the test session."""

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


async def _make_user(
    session: AsyncSession, *, email: str, role: str, password: str = "test-password-123!", active: bool = True
) -> User:
    user = User(
        email=email,
        password_hash=hash_password(password),
        role=role,
        is_active=active,
    )
    session.add(user)
    await session.flush()
    return user


@pytest_asyncio.fixture
async def admin_user(db_session: AsyncSession) -> User:
    return await _make_user(
        db_session,
        email=f"admin-{uuid.uuid4().hex[:8]}@test.lockridgesecurity.com",
        role=ROLE_ADMIN,
    )


@pytest_asyncio.fixture
async def team_lead_user(db_session: AsyncSession) -> User:
    return await _make_user(
        db_session,
        email=f"lead-{uuid.uuid4().hex[:8]}@test.lockridgesecurity.com",
        role=ROLE_TEAM_LEAD,
    )


@pytest_asyncio.fixture
async def pentester_user(db_session: AsyncSession) -> User:
    return await _make_user(
        db_session,
        email=f"pen-{uuid.uuid4().hex[:8]}@test.lockridgesecurity.com",
        role=ROLE_PENTESTER,
    )


@pytest_asyncio.fixture
async def viewer_user(db_session: AsyncSession) -> User:
    return await _make_user(
        db_session,
        email=f"viewer-{uuid.uuid4().hex[:8]}@test.lockridgesecurity.com",
        role=ROLE_VIEWER,
    )


def auth_headers_for(user: User) -> dict[str, str]:
    """Mint a Bearer header for ``user`` without going through /login."""
    token, _ = issue_access_token(user.id, user.role)
    return {"Authorization": f"Bearer {token}"}
