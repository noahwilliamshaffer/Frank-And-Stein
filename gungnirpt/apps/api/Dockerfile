# GungnirPT API service image.
# Python 3.12 per spec §1.
#
# (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.

FROM python:3.12-slim AS base

# Don't write .pyc; unbuffered stdout for log streaming.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Build-time system deps. libpq is for asyncpg's libpq-free build; we
# still want curl for healthcheck and tini for clean signal handling.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        tini \
    && rm -rf /var/lib/apt/lists/*

# Create the application user (non-root). Spec §0 rule 9 applies to
# tool containers, but we hold the same posture for the API too.
RUN groupadd --gid 10001 gungnir \
    && useradd --uid 10001 --gid gungnir --shell /usr/sbin/nologin --create-home gungnir

WORKDIR /app

# Dependency layer — copy lockfile first so code changes don't bust it.
COPY pyproject.toml ./
RUN pip install --upgrade pip \
    && pip install \
        'fastapi[standard]>=0.115,<0.120' \
        'uvicorn[standard]>=0.32,<0.40' \
        'sqlalchemy[asyncio]>=2.0,<2.1' \
        'asyncpg>=0.30,<0.31' \
        'pydantic>=2.9,<3' \
        'pydantic-settings>=2.6,<3' \
        'python-jose[cryptography]>=3.3,<4' \
        'passlib[bcrypt]>=1.7,<2' \
        'python-multipart>=0.0.20,<0.1' \
        'redis>=5.2,<6' \
        'httpx>=0.28,<0.29' \
        'anthropic>=0.40,<1' \
        'minio>=7.2,<8' \
        'neo4j>=5.27,<6' \
        'docker>=7.1,<8' \
        'orjson>=3.10,<4'

COPY src ./src
COPY scripts ./scripts

# Drop root.
USER gungnir

EXPOSE 8000

# Healthcheck hits /healthz which is unauthenticated by design.
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=5 \
    CMD curl -fsS http://localhost:8000/healthz || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
