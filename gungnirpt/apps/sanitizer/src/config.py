"""Sanitizer runtime configuration.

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

    MINIO_HOST: str = "minio"
    MINIO_PORT: int = 9000
    MINIO_ROOT_USER: str = "gungnirpt"
    MINIO_ROOT_PASSWORD: SecretStr
    MINIO_BUCKET_RAW_OUTPUT: str = "raw-output"

    INTERNAL_SECRET: SecretStr
    # The API base URL the sanitizer posts back to. Inside docker-compose
    # the service is reachable as http://api:8000. Outside compose, set
    # this to where the API actually lives.
    API_BASE_URL: str = "http://api:8000"

    # Queue name on Redis used by the API to enqueue sanitize jobs.
    SANITIZE_QUEUE: str = "gungnirpt:sanitize:queue"
    # Sleep when the queue is empty before polling again.
    POLL_INTERVAL_SECONDS: float = 1.0


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
