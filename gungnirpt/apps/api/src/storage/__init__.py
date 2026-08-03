"""Object storage clients (MinIO / S3).

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from .minio import get_minio_client, upload_bytes

__all__ = ["get_minio_client", "upload_bytes"]
