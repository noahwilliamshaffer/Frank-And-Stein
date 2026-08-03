"""Worker runtime configuration.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379

    POSTGRES_HOST: str = "postgres"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "gungnirpt"
    POSTGRES_USER: str = "gungnirpt"
    POSTGRES_PASSWORD: SecretStr

    MINIO_HOST: str = "minio"
    MINIO_PORT: int = 9000
    MINIO_ROOT_USER: str = "gungnirpt"
    MINIO_ROOT_PASSWORD: SecretStr
    MINIO_BUCKET_RAW_OUTPUT: str = "raw-output"

    DOCKER_SOCKET: str = "/var/run/docker.sock"
    DOCKER_NETWORK_PREFIX: str = "gungnirpt-job-"

    SANITIZE_QUEUE: str = "gungnirpt:sanitize:queue"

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


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
