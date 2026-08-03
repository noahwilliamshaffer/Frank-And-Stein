"""Execution adapters.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from .docker_adapter import DockerAdapter, DockerAdapterError

__all__ = ["DockerAdapter", "DockerAdapterError"]
