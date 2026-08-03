"""Redis-backed sliding-window rate limiter.

Implements the per-endpoint, per user/IP limiter required by spec §1
and §7. The window is rolling: each request adds a timestamped entry
to a Redis sorted set, then the set is trimmed and counted.

Two limit tiers:
- default: ``RATE_LIMIT_DEFAULT_PER_MINUTE`` (applies to everything)
- auth:    ``RATE_LIMIT_AUTH_PER_MINUTE`` (stricter, applies to
           authentication endpoints to enforce the spec §12 test
           "11th login in 60s returns 429")

Returns HTTP 429 with a ``Retry-After`` header on limit breach.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

import redis.asyncio as redis
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from src.config import get_settings

_settings = get_settings()

# A single connection pool reused across requests.
_redis: redis.Redis | None = None


def _get_redis() -> redis.Redis:
    global _redis
    if _redis is None:
        _redis = redis.from_url(_settings.redis_url, decode_responses=True)
    return _redis


# Paths under these prefixes are checked against the stricter "auth" tier.
_AUTH_PREFIXES = ("/api/v1/auth/login", "/api/v1/auth/register")


def _select_limit(path: str) -> int:
    for prefix in _AUTH_PREFIXES:
        if path.startswith(prefix):
            return _settings.RATE_LIMIT_AUTH_PER_MINUTE
    return _settings.RATE_LIMIT_DEFAULT_PER_MINUTE


def _client_key(request: Request) -> str:
    """Identify the caller for rate-limit bucketing.

    Prefers an authenticated user id (set on ``request.state.user_id``
    by the auth dependency) so an attacker cannot bypass the limit by
    rotating IPs after login. Falls back to remote address.
    """
    user_id = getattr(request.state, "user_id", None)
    if user_id:
        return f"u:{user_id}"
    if request.client is not None:
        return f"ip:{request.client.host}"
    return "ip:unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window rate limiter middleware."""

    WINDOW_SECONDS = 60

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # Skip rate limiting for the healthcheck so probes don't burn budget.
        if request.url.path in ("/healthz", "/readyz"):
            return await call_next(request)

        limit = _select_limit(request.url.path)
        key = f"ratelimit:{_client_key(request)}:{request.url.path}"
        now_ms = int(time.time() * 1000)
        window_start_ms = now_ms - self.WINDOW_SECONDS * 1000

        client = _get_redis()
        async with client.pipeline(transaction=True) as pipe:
            pipe.zremrangebyscore(key, 0, window_start_ms)
            pipe.zadd(key, {f"{now_ms}:{request.url.path}": now_ms})
            pipe.zcard(key)
            pipe.expire(key, self.WINDOW_SECONDS + 5)
            _, _, count, _ = await pipe.execute()

        if count > limit:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "rate limit exceeded",
                    "limit": limit,
                    "window_seconds": self.WINDOW_SECONDS,
                },
                headers={"Retry-After": str(self.WINDOW_SECONDS)},
            )

        return await call_next(request)
