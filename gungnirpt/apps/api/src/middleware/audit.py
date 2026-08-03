"""Request-level audit middleware.

Writes an ``audit_logs`` row for every mutating request (POST, PATCH,
PUT, DELETE) that completed with a 2xx response. The tamper-evident
``audit_chain`` is written by service-layer code at meaningful business
events (approval granted, scope approved, execution dispatched, etc.),
not by this middleware — see ``src/services/audit_chain.py``.

This middleware is intentionally minimal: it catches what the service
layer did not, and provides a coarse trail of HTTP activity.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from src.db.session import async_session_maker
from src.models.audit import AuditLog

log = logging.getLogger(__name__)

_MUTATING_METHODS = frozenset({"POST", "PATCH", "PUT", "DELETE"})


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)

        if request.method not in _MUTATING_METHODS:
            return response
        if not (200 <= response.status_code < 300):
            return response
        # Skip the internal sanitizer endpoint; it writes its own
        # audit_chain entries via the service layer.
        if request.url.path.startswith("/api/v1/internal/"):
            return response

        user_id = getattr(request.state, "user_id", None)
        try:
            async with async_session_maker() as session:
                session.add(
                    AuditLog(
                        engagement_id=None,
                        user_id=user_id,
                        action=f"http.{request.method} {request.url.path}",
                        resource_type=None,
                        resource_id=None,
                        details={
                            "status_code": response.status_code,
                            "query": dict(request.query_params),
                        },
                        ip_address=request.client.host if request.client else None,
                    )
                )
                await session.commit()
        except Exception:  # noqa: BLE001
            # Audit failures must not break the response. They are logged
            # so they can be investigated, but the user's request stands.
            log.exception("audit log write failed for %s %s", request.method, request.url.path)

        return response
