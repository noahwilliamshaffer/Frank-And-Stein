"""Internal-secret authentication for service-to-service endpoints.

Per spec §0 rule 10: "Internal service calls use the internal-secret
header, never a user JWT." This dependency rejects any call to an
internal endpoint that does not present the correct shared secret.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, status

from src.config import get_settings

INTERNAL_HEADER_NAME = "X-Internal-Secret"


async def require_internal_secret(
    x_internal_secret: str | None = Header(default=None, alias=INTERNAL_HEADER_NAME),
) -> None:
    """FastAPI dependency for internal endpoints.

    Compares in constant time so a timing-side-channel cannot leak the
    secret one byte at a time.
    """
    settings = get_settings()
    expected = settings.INTERNAL_SECRET.get_secret_value()
    if x_internal_secret is None or not hmac.compare_digest(x_internal_secret, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="invalid or missing internal secret",
        )
