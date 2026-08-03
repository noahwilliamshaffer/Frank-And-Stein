# GungnirPT worker image.
#
# The worker pulls execution jobs off Celery / Redis, asks the Docker
# adapter to launch the per-job tool container, captures the raw output
# to MinIO, and enqueues the sanitize job.
#
# The worker holds a Docker socket bind-mount so it can create
# resource-limited, capability-dropped containers on a per-job network.
# It still runs as a non-root user (uid 10003) — the Docker daemon is
# the privileged piece, not the worker process itself.
#
# (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini iptables \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10003 worker \
    && useradd --uid 10003 --gid worker --shell /usr/sbin/nologin --create-home worker

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --upgrade pip \
    && pip install \
        'celery[redis]>=5.4,<6' \
        'pydantic>=2.9,<3' \
        'pydantic-settings>=2.6,<3' \
        'sqlalchemy[asyncio]>=2.0,<2.1' \
        'asyncpg>=0.30,<0.31' \
        'redis>=5.2,<6' \
        'httpx>=0.28,<0.29' \
        'minio>=7.2,<8' \
        'docker>=7.1,<8' \
        'orjson>=3.10,<4'

COPY src ./src

USER worker

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["celery", "-A", "src.celery_app", "worker", "--loglevel=info", "--concurrency=4"]
