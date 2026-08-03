# GungnirPT sanitizer service image.
#
# The sanitizer reads raw tool output from MinIO/Redis, scrubs control
# characters, detects prompt-injection patterns, parses an allowlisted
# subset of fields, and posts the structured result back to the API
# via the internal-secret endpoint.
#
# Per spec §6 the sanitizer runs on its own Docker network: it can
# reach Redis (queue) and the API (internal endpoint) but NOT the
# database, Neo4j, or MinIO bytes directly through the same channels
# as the API. It downloads its own MinIO objects.
#
# (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10002 sanitizer \
    && useradd --uid 10002 --gid sanitizer --shell /usr/sbin/nologin --create-home sanitizer

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --upgrade pip \
    && pip install \
        'pydantic>=2.9,<3' \
        'pydantic-settings>=2.6,<3' \
        'redis>=5.2,<6' \
        'httpx>=0.28,<0.29' \
        'minio>=7.2,<8' \
        'orjson>=3.10,<4' \
        'defusedxml>=0.7,<0.8'

COPY src ./src

USER sanitizer

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "src.worker"]
