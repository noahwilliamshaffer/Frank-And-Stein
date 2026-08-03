"""Auth acceptance tests covering spec §12 ``test_auth`` criteria.

Each test name encodes the spec assertion it covers.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import time

import pytest
from httpx import AsyncClient
from jose import jwt
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import get_settings
from src.models.identity import ROLE_PENTESTER, User
from src.services.auth import hash_password

from .conftest import auth_headers_for

pytestmark = pytest.mark.asyncio


# ---- /auth/login ---------------------------------------------------------


async def test_login_with_valid_credentials_returns_jwt(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        email="valid@test.lockridgesecurity.com",
        password_hash=hash_password("correct-password-123!"),
        role=ROLE_PENTESTER,
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()

    response = await client.post(
        "/api/v1/auth/login",
        data={"username": "valid@test.lockridgesecurity.com", "password": "correct-password-123!"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    # Token must decode with our secret and carry the user id.
    settings = get_settings()
    payload = jwt.decode(
        body["access_token"],
        settings.JWT_SECRET.get_secret_value(),
        algorithms=[settings.JWT_ALGORITHM],
    )
    assert payload["sub"] == str(user.id)
    assert payload["role"] == ROLE_PENTESTER


async def test_login_with_wrong_password_returns_401(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        email="wrongpw@test.lockridgesecurity.com",
        password_hash=hash_password("correct-password-123!"),
        role=ROLE_PENTESTER,
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()

    response = await client.post(
        "/api/v1/auth/login",
        data={"username": "wrongpw@test.lockridgesecurity.com", "password": "wrong"},
    )
    assert response.status_code == 401


async def test_login_with_inactive_user_returns_403(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        email="inactive@test.lockridgesecurity.com",
        password_hash=hash_password("correct-password-123!"),
        role=ROLE_PENTESTER,
        is_active=False,
    )
    db_session.add(user)
    await db_session.flush()

    response = await client.post(
        "/api/v1/auth/login",
        data={
            "username": "inactive@test.lockridgesecurity.com",
            "password": "correct-password-123!",
        },
    )
    assert response.status_code == 403


async def test_login_with_unknown_email_returns_401(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/auth/login",
        data={"username": "nobody@test.lockridgesecurity.com", "password": "x"},
    )
    assert response.status_code == 401


# ---- /auth/me ------------------------------------------------------------


async def test_me_with_valid_token_returns_user(
    client: AsyncClient, pentester_user: User
) -> None:
    response = await client.get("/api/v1/auth/me", headers=auth_headers_for(pentester_user))
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == str(pentester_user.id)
    assert body["email"] == pentester_user.email
    assert body["role"] == ROLE_PENTESTER


async def test_me_without_token_returns_401(client: AsyncClient) -> None:
    response = await client.get("/api/v1/auth/me")
    assert response.status_code == 401


async def test_me_with_expired_token_returns_401(
    client: AsyncClient, pentester_user: User
) -> None:
    """Hand-craft a token whose exp is in the past."""
    settings = get_settings()
    expired = jwt.encode(
        {
            "sub": str(pentester_user.id),
            "role": pentester_user.role,
            "iat": int(time.time()) - 3600,
            "exp": int(time.time()) - 60,
        },
        settings.JWT_SECRET.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}
    )
    assert response.status_code == 401


async def test_me_with_malformed_token_returns_401(client: AsyncClient) -> None:
    response = await client.get(
        "/api/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"}
    )
    assert response.status_code == 401


# ---- /auth/register ------------------------------------------------------


async def test_admin_can_register_new_user(
    client: AsyncClient, admin_user: User
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        headers=auth_headers_for(admin_user),
        json={
            "email": "new-pentester@test.lockridgesecurity.com",
            "password": "another-strong-pass-456!",
            "role": "pentester",
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "new-pentester@test.lockridgesecurity.com"
    assert body["role"] == "pentester"
    assert body["is_active"] is True


async def test_pentester_cannot_register_returns_403(
    client: AsyncClient, pentester_user: User
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        headers=auth_headers_for(pentester_user),
        json={
            "email": "should-fail@test.lockridgesecurity.com",
            "password": "another-strong-pass-456!",
            "role": "viewer",
        },
    )
    assert response.status_code == 403


async def test_register_without_token_returns_401(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "anon@test.lockridgesecurity.com",
            "password": "another-strong-pass-456!",
            "role": "viewer",
        },
    )
    assert response.status_code == 401


async def test_register_duplicate_email_returns_409(
    client: AsyncClient, admin_user: User, pentester_user: User
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        headers=auth_headers_for(admin_user),
        json={
            "email": pentester_user.email,
            "password": "another-strong-pass-456!",
            "role": "pentester",
        },
    )
    assert response.status_code == 409


async def test_register_invalid_role_returns_422(
    client: AsyncClient, admin_user: User
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        headers=auth_headers_for(admin_user),
        json={
            "email": "x@test.lockridgesecurity.com",
            "password": "another-strong-pass-456!",
            "role": "superadmin",  # not in the enum
        },
    )
    assert response.status_code == 422


async def test_register_short_password_returns_422(
    client: AsyncClient, admin_user: User
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        headers=auth_headers_for(admin_user),
        json={
            "email": "x2@test.lockridgesecurity.com",
            "password": "short",  # under 12 chars
            "role": "viewer",
        },
    )
    assert response.status_code == 422


# ---- Rate limiting -------------------------------------------------------
#
# Spec §12: "11th login in 60s returns 429". This is enforced by the
# rate-limit middleware against Redis. The test is marked with a
# skip-if-no-redis pattern because the middleware needs Redis live.
# Once docker compose is up the test exercises the real path.


@pytest.mark.slow
async def test_eleventh_login_in_60s_returns_429(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = User(
        email="ratelimit@test.lockridgesecurity.com",
        password_hash=hash_password("correct-password-123!"),
        role=ROLE_PENTESTER,
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()

    body = {"username": "ratelimit@test.lockridgesecurity.com", "password": "x"}
    # Auth tier is RATE_LIMIT_AUTH_PER_MINUTE (default 10). The 11th
    # call in the same minute must trip the limiter.
    seen_429 = False
    for _ in range(12):
        r = await client.post("/api/v1/auth/login", data=body)
        if r.status_code == 429:
            seen_429 = True
            assert "Retry-After" in r.headers
            break
    assert seen_429, "rate limit middleware did not return 429"
