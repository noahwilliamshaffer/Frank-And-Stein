"""Authentication service: password hashing, JWT issuance, dependencies.

Implements spec §7 auth endpoints and the role hierarchy used by every
other router. Critical safety invariants:

- Passwords are stored as bcrypt hashes; raw passwords never touch
  any persistent layer.
- JWT secret is loaded from env at startup and fails fast if shorter
  than 64 chars (configured in ``Settings``).
- ``get_current_user`` is the only blessed way to identify a caller
  on protected endpoints; it sets ``request.state.user_id`` for the
  rate limiter and audit middleware to use.
- Inactive users authenticate as 403, not 401, so the client can
  distinguish "wrong creds" from "account disabled".

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import get_settings
from src.db.session import get_db
from src.models.identity import (
    ROLE_ORDER,
    User,
    VALID_ROLES,
)

# bcrypt rounds: passlib default is 12. We accept the default — higher
# values make legitimate logins noticeably slower without meaningfully
# raising attacker cost compared to other system constraints.
_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# OAuth2PasswordBearer is used by FastAPI's docs UI to render an
# Authorize button. ``tokenUrl`` points at the login endpoint.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------


def hash_password(plaintext: str) -> str:
    """Hash a plaintext password with bcrypt.

    Bcrypt has a 72-byte input limit; longer passwords silently
    truncate. The register schema caps at 72 to make this explicit.
    """
    return _pwd_context.hash(plaintext)


def verify_password(plaintext: str, stored_hash: str) -> bool:
    """Constant-time verify of a plaintext password against the hash."""
    try:
        return _pwd_context.verify(plaintext, stored_hash)
    except ValueError:
        # Corrupt hash on disk -> verification fails closed.
        return False


# ---------------------------------------------------------------------------
# JWT issuance and decoding
# ---------------------------------------------------------------------------


def issue_access_token(user_id: uuid.UUID, role: str) -> tuple[str, int]:
    """Mint a JWT for ``user_id``.

    Returns ``(token, expires_in_seconds)``. Claims:
        sub  — user id as string
        role — user role (also enforced server-side; the claim is for
               the frontend's convenience and is NEVER trusted alone)
        iat, exp — standard
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.JWT_SECRET.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )
    return token, settings.JWT_EXPIRE_MINUTES * 60


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT. Raises ``JWTError`` on any problem."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.JWT_SECRET.get_secret_value(),
        algorithms=[settings.JWT_ALGORITHM],
    )


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------


_credentials_error = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="invalid or missing credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


async def get_current_user(
    request: Request,
    token: str | None = Depends(oauth2_scheme),
    session: AsyncSession = Depends(get_db),
) -> User:
    """Resolve the calling user from a Bearer token.

    Sets ``request.state.user_id`` so the rate limiter buckets by user
    and the audit middleware records who acted. Inactive users return
    403; absent/invalid tokens return 401.
    """
    if not token:
        raise _credentials_error
    try:
        payload = decode_access_token(token)
        user_id_raw = payload.get("sub")
        if user_id_raw is None:
            raise _credentials_error
        user_id = uuid.UUID(user_id_raw)
    except (JWTError, ValueError) as exc:
        raise _credentials_error from exc

    user = await session.scalar(select(User).where(User.id == user_id))
    if user is None:
        raise _credentials_error
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="account is inactive",
        )

    request.state.user_id = str(user.id)
    request.state.user_role = user.role
    return user


def require_role(minimum: str):
    """Build a dependency that requires the caller's role to be ``>= minimum``.

    Usage::

        @router.post("/...", dependencies=[Depends(require_role("team_lead"))])

    Or as a value dep when you need the user::

        user: User = Depends(require_role("pentester"))
    """
    if minimum not in VALID_ROLES:
        raise ValueError(f"unknown role {minimum!r}")

    async def _dep(user: User = Depends(get_current_user)) -> User:
        if ROLE_ORDER[user.role] < ROLE_ORDER[minimum]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"requires role {minimum!r} or higher",
            )
        return user

    _dep.__name__ = f"require_role_{minimum}"
    return _dep
