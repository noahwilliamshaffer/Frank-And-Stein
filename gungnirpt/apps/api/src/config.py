"""Runtime configuration loaded from environment variables.

Source of truth for valid values is ``gungnirpt/.env.example``.
Validation happens at process start; a missing or malformed required
secret crashes the API immediately rather than at first use.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # ---- Postgres ----
    POSTGRES_HOST: str = "postgres"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "gungnirpt"
    POSTGRES_USER: str = "gungnirpt"
    POSTGRES_PASSWORD: SecretStr

    # ---- Redis ----
    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379

    # ---- Neo4j ----
    NEO4J_HOST: str = "neo4j"
    NEO4J_BOLT_PORT: int = 7687
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: SecretStr

    # ---- MinIO ----
    MINIO_HOST: str = "minio"
    MINIO_PORT: int = 9000
    MINIO_ROOT_USER: str = "gungnirpt"
    MINIO_ROOT_PASSWORD: SecretStr
    MINIO_BUCKET_RAW_OUTPUT: str = "raw-output"
    MINIO_BUCKET_EVIDENCE: str = "evidence"
    MINIO_BUCKET_REPORTS: str = "reports"

    # ---- JWT ----
    JWT_SECRET: SecretStr = Field(..., min_length=64)
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 480

    # ---- Internal service auth ----
    INTERNAL_SECRET: SecretStr = Field(..., min_length=32)

    # ---- Anthropic ----
    ANTHROPIC_API_KEY: SecretStr | None = None
    ANTHROPIC_MODEL: str = "claude-sonnet-4-5"

    # ---- API ----
    API_HOST: str = "0.0.0.0"  # noqa: S104 — intentional inside container
    API_PORT: int = 8000
    API_LOG_LEVEL: str = "info"
    API_CORS_ORIGINS: str = "http://localhost:3000"

    # ---- Rate limiting ----
    RATE_LIMIT_DEFAULT_PER_MINUTE: int = 60
    RATE_LIMIT_AUTH_PER_MINUTE: int = 10

    # ---- Docker adapter ----
    DOCKER_SOCKET: str = "/var/run/docker.sock"
    DOCKER_NETWORK_PREFIX: str = "gungnirpt-job-"

    # ---- Derived ----
    @property
    def database_url(self) -> str:
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:"
            f"{self.POSTGRES_PASSWORD.get_secret_value()}@"
            f"{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    @property
    def redis_url(self) -> str:
        return f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/0"

    @property
    def neo4j_url(self) -> str:
        return f"bolt://{self.NEO4J_HOST}:{self.NEO4J_BOLT_PORT}"

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.API_CORS_ORIGINS.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached settings accessor.

    Cached because instantiating ``Settings`` parses env vars; we want
    that to happen exactly once per process. Tests can override fields
    via the env or by clearing this cache.
    """
    return Settings()  # type: ignore[call-arg]
