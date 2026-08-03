"""Docker execution adapter — Phase 0 backend.

Implements the spec §11 adapter contract for the local Docker engine.
Every container launched here is:
- non-root (the tool image's USER directive plus an explicit
  ``user="65534:65534"`` fallback)
- given the bundle's resource limits (memory, CPU quota, pids)
- run with ``read_only=True`` rootfs (a tmpfs at /tmp for scratch)
- attached only to its per-job network, NOT the backend network
- pinned to the manifest's image digest, not a mutable tag
- killed at the bundle's timeout

This module deliberately keeps the SQL writes OUT of the adapter:
the worker layer above is responsible for persisting status changes
and the audit-chain entries. The adapter only handles the container
lifecycle and the bytes.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import io
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any

import docker  # type: ignore[import-untyped]
from docker.errors import DockerException  # type: ignore[import-untyped]

from ..isolation import IsolationBundle, get_profile

log = logging.getLogger("gungnirpt.worker.docker")


class DockerAdapterError(Exception):
    """Raised on any failure inside the Docker adapter."""


@dataclass(slots=True)
class RunResult:
    container_id: str | None
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    started_at_iso: str | None = None
    completed_at_iso: str | None = None
    error_message: str | None = None
    iptables_rules_applied: list[dict[str, Any]] = field(default_factory=list)


class DockerAdapter:
    """Thin wrapper around the Docker SDK with the spec safety posture baked in."""

    def __init__(self, *, network_prefix: str = "gungnirpt-job-"):
        self._client: docker.DockerClient | None = None
        self._network_prefix = network_prefix

    @property
    def client(self) -> docker.DockerClient:
        if self._client is None:
            try:
                self._client = docker.from_env()
            except DockerException as exc:
                raise DockerAdapterError(f"could not connect to Docker daemon: {exc}") from exc
        return self._client

    # --- networks --------------------------------------------------------

    def create_job_network(self, execution_id: uuid.UUID) -> str:
        """Create an isolated bridge network for one job. Returns network name."""
        name = f"{self._network_prefix}{execution_id}"
        try:
            self.client.networks.create(
                name=name,
                driver="bridge",
                internal=False,  # iptables-controlled egress
                check_duplicate=True,
                attachable=False,
            )
        except DockerException as exc:
            raise DockerAdapterError(f"could not create job network {name!r}: {exc}") from exc
        return name

    def remove_job_network(self, network_name: str) -> None:
        try:
            net = self.client.networks.get(network_name)
            net.remove()
        except DockerException:
            log.warning("network %s already removed or not found", network_name)

    # --- container lifecycle --------------------------------------------

    def run(
        self,
        *,
        execution_id: uuid.UUID,
        image: str,
        image_digest: str,
        command: list[str],
        isolation_profile: str,
        environment: dict[str, str] | None = None,
        labels: dict[str, str] | None = None,
    ) -> RunResult:
        """Launch the tool container, wait for it to finish, return stdout/stderr.

        ``image`` should be the manifest-declared image name; ``image_digest``
        is the pinned digest verified at dispatch. We use the digest as the
        pull reference so the running image cannot drift from what was
        approved.
        """
        from datetime import datetime, timezone

        bundle: IsolationBundle = get_profile(isolation_profile)
        run_result = RunResult(container_id=None, exit_code=None, stdout=b"", stderr=b"")

        # Pin to digest. If the image:tag was 'nmap:7.94' and the digest
        # is 'sha256:abcd...', we pull 'nmap@sha256:abcd...' instead.
        pinned_image_ref = f"{image.split(':', 1)[0]}@{image_digest}"

        # Build a per-job network for profiles B/C/D; A is netns=none.
        network: str | None = None
        if bundle.network_mode == "none":
            network_kwargs: dict[str, Any] = {"network_disabled": True}
        else:
            network = self.create_job_network(execution_id)
            network_kwargs = {"network": network}

        container = None
        try:
            run_result.started_at_iso = datetime.now(timezone.utc).isoformat()
            container = self.client.containers.run(
                image=pinned_image_ref,
                command=command,
                detach=True,
                user="65534:65534",
                read_only=bundle.read_only_root,
                tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},
                mem_limit=bundle.mem_limit,
                cpu_quota=bundle.cpu_quota_us,
                cpu_period=bundle.cpu_period_us,
                pids_limit=bundle.pids_limit,
                cap_drop=list(bundle.drop_capabilities),
                cap_add=list(bundle.add_capabilities),
                security_opt=["no-new-privileges:true"],
                environment=environment or {},
                labels={
                    **(labels or {}),
                    "gungnirpt.execution_id": str(execution_id),
                    "gungnirpt.isolation_profile": isolation_profile,
                },
                **network_kwargs,
            )
            run_result.container_id = container.id

            # Wait with a hard timeout. The bundle's timeout is the wall
            # clock cap; we kill the container if it overruns.
            try:
                result = container.wait(timeout=bundle.timeout_seconds)
                run_result.exit_code = int(result.get("StatusCode", -1))
            except Exception as exc:  # noqa: BLE001
                log.warning("execution %s timed out or wait failed: %s", execution_id, exc)
                try:
                    container.kill()
                except DockerException:
                    pass
                run_result.exit_code = -1
                run_result.error_message = f"timeout or wait failure: {exc}"

            # Collect logs. Container is stopped at this point so logs
            # are complete.
            try:
                run_result.stdout = container.logs(stdout=True, stderr=False) or b""
                run_result.stderr = container.logs(stdout=False, stderr=True) or b""
            except DockerException as exc:
                run_result.error_message = (run_result.error_message or "") + f" log fetch failed: {exc}"

            run_result.completed_at_iso = datetime.now(timezone.utc).isoformat()
            return run_result

        except DockerException as exc:
            raise DockerAdapterError(f"docker run failed: {exc}") from exc
        finally:
            # Always clean up the container and the per-job network.
            if container is not None:
                try:
                    container.remove(force=True)
                except DockerException:
                    log.warning("could not remove container %s", run_result.container_id)
            if network is not None:
                self.remove_job_network(network)


def stream_bytes_to_minio(
    *,
    minio_client,
    bucket: str,
    key: str,
    data: bytes,
    content_type: str = "application/octet-stream",
) -> str:
    """Push captured stdout/stderr bytes to MinIO. Returns the storage key."""
    minio_client.put_object(
        bucket_name=bucket,
        object_name=key,
        data=io.BytesIO(data),
        length=len(data),
        content_type=content_type,
    )
    return key
