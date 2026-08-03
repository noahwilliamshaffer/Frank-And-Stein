"""GungnirPT API entry point.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src import __version__
from src.config import get_settings
from src.middleware.audit import AuditMiddleware
from src.middleware.rate_limit import RateLimitMiddleware
from src.routers import (
    ai,
    approvals,
    audit,
    auth,
    engagements,
    executions,
    findings,
    health,
    internal,
    reports,
    risk,
)


# Import models so all tables register with Base.metadata. We don't
# call create_all (init.sql does that on first boot), but it's useful
# to fail fast on import errors here rather than mid-request.
from src import models  # noqa: F401


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """App lifecycle hook.

    Phase 0 doesn't need to do much at startup — Postgres init.sql
    creates the schema, MinIO bucket-init is a separate compose service,
    and the Neo4j init.cypher is loaded on first connect. Reserved for
    future eager warmups (Redis ping, Neo4j connect, MinIO list buckets).
    """
    settings = get_settings()
    log = logging.getLogger("gungnirpt.api")
    log.info(
        "gungnirpt-api v%s starting (db=%s redis=%s)",
        __version__,
        f"{settings.POSTGRES_HOST}:{settings.POSTGRES_PORT}/{settings.POSTGRES_DB}",
        f"{settings.REDIS_HOST}:{settings.REDIS_PORT}",
    )
    yield
    log.info("gungnirpt-api shutting down")


def create_app() -> FastAPI:
    settings = get_settings()
    _setup_logging(settings.API_LOG_LEVEL)

    app = FastAPI(
        title="GungnirPT API",
        version=__version__,
        description=(
            "AI-native offensive security orchestration platform for "
            "authorized penetration testing. © 2026 Noah Shaffer / "
            "LockridgeSecurity."
        ),
        lifespan=lifespan,
    )

    # CORS — strictly the configured origins, no wildcards in production.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # Rate limiting runs *before* audit so we don't audit-log a rejected
    # request that never reached the routes.
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(AuditMiddleware)

    # Routers.
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(engagements.router)
    app.include_router(executions.engagement_router)
    app.include_router(executions.execution_router)
    app.include_router(approvals.router)
    app.include_router(findings.engagement_router)
    app.include_router(findings.finding_router)
    app.include_router(reports.engagement_router)
    app.include_router(reports.report_router)
    app.include_router(ai.router)
    app.include_router(risk.router)
    app.include_router(audit.router)
    app.include_router(internal.router)

    return app


app = create_app()
