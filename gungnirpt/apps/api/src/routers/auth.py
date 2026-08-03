"""``/api/v1/auth/*`` routes.

Endpoints (spec §7):
- POST /auth/login    — public, OAuth2 password form, returns JWT
- GET  /auth/me       — any authenticated user
- POST /auth/register — admin only

The auth endpoints are rate-limited at the stricter "auth" tier
(``RATE_LIMIT_AUTH_PER_MINUTE``) by the rate-limit middleware so the
spec §12 "11th login in 60s -> 429" test passes.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.identity import ROLE_ADMIN, User
from src.schemas.auth import RegisterRequest, TokenResponse, UserPublic
from src.services.auth import (
    get_current_user,
    hash_password,
    issue_access_token,
    require_role,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Issue a JWT in exchange for valid credentials",
)
async def login(
    form: OAuth2PasswordRequestForm = Depends(),
    session: AsyncSession = Depends(get_db),
) -> TokenResponse:
    user = await session.scalar(select(User).where(User.email == form.username))

    # Order matters: distinguish "wrong credentials" (401) from "valid
    # credentials but inactive account" (403). The spec §12 tests
    # cover both transitions.
    if user is None or not verify_password(form.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="account is inactive",
        )

    token, expires_in = issue_access_token(user.id, user.role)
    return TokenResponse(access_token=token, expires_in=expires_in)


@router.get(
    "/me",
    response_model=UserPublic,
    summary="Return the currently authenticated user",
)
async def me(current: User = Depends(get_current_user)) -> User:
    return current


@router.post(
    "/register",
    response_model=UserPublic,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new user (admin only)",
)
async def register(
    body: RegisterRequest,
    _admin: User = Depends(require_role(ROLE_ADMIN)),
    session: AsyncSession = Depends(get_db),
) -> User:
    user = User(
        email=body.email,
        password_hash=hash_password(body.password),
        role=body.role,
        is_active=True,
    )
    session.add(user)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="email already registered",
        ) from exc
    await session.refresh(user)
    return user
