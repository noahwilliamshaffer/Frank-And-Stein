"""MinIO client and helpers.

MinIO is the S3-compatible object store used for raw tool output,
evidence files, and generated reports (spec §1). The relational
database stores a key + content hash for each object; the bytes
themselves live here.

Per spec §6 networking:
- The API uses MinIO to upload evidence and download for presigned URLs.
- The worker uses MinIO to push raw tool output.
- Tool containers cannot reach MinIO directly.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import hashlib
import io
from datetime import timedelta
from functools import lru_cache

from minio import Minio

from src.config import get_settings


@lru_cache(maxsize=1)
def get_minio_client() -> Minio:
    settings = get_settings()
    # secure=False because intra-cluster MinIO is plain HTTP; a TLS
    # termination layer (or MinIO's own TLS) is added in production.
    return Minio(
        endpoint=f"{settings.MINIO_HOST}:{settings.MINIO_PORT}",
        access_key=settings.MINIO_ROOT_USER,
        secret_key=settings.MINIO_ROOT_PASSWORD.get_secret_value(),
        secure=False,
    )


def sha256_hex(data: bytes) -> str:
    """Return SHA-256 hex of bytes. Used to fingerprint stored objects."""
    return hashlib.sha256(data).hexdigest()


def upload_bytes(
    *,
    bucket: str,
    key: str,
    data: bytes,
    content_type: str = "application/octet-stream",
) -> tuple[str, str]:
    """Upload ``data`` to ``bucket/key``. Returns ``(key, sha256_hex)``.

    Synchronous because the MinIO Python SDK is sync. FastAPI runs
    this in a threadpool via the ``run_in_threadpool`` helper on the
    services layer; we keep the wrapper simple.
    """
    client = get_minio_client()
    digest = sha256_hex(data)
    client.put_object(
        bucket_name=bucket,
        object_name=key,
        data=io.BytesIO(data),
        length=len(data),
        content_type=content_type,
        metadata={"sha256": digest},
    )
    return key, digest


def presigned_get_url(*, bucket: str, key: str, expires_seconds: int = 900) -> str:
    """Generate a presigned download URL that expires.

    Default 15-minute expiry per spec §7 "members retrieve evidence
    through temporary signed links rather than direct exposure".
    """
    client = get_minio_client()
    return client.presigned_get_object(
        bucket_name=bucket,
        object_name=key,
        expires=timedelta(seconds=expires_seconds),
    )


def delete_object(*, bucket: str, key: str) -> None:
    client = get_minio_client()
    client.remove_object(bucket, key)
