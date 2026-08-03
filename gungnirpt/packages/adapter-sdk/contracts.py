"""Execution adapter contracts.

Every execution backend — Docker (Phase 0), Kubernetes (Phase 3),
RedAmon / Mythic / Sliver / custom (later) — implements the same
contract defined here. The API constructs an ``ExecutionRequest``;
the worker hands it to the adapter; the adapter returns an
``ExecutionResult``.

Keeping the shape in one place means a new backend can be added
without touching API or worker code that lives on either side of it.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums (kept in sync with the Postgres CHECK constraints in init.sql)
# ---------------------------------------------------------------------------


class RiskLevel(str, Enum):
    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"
    R5 = "R5"

    @property
    def requires_approval(self) -> bool:
        return self in (RiskLevel.R4, RiskLevel.R5)


class IsolationProfile(str, Enum):
    A = "A"  # passive: no egress, read-only fs, 128 MB, 60 s
    B = "B"  # active recon: egress to approved targets, 256 MB, 300 s
    C = "C"  # exploit validation: scoped + ephemeral creds, 512 MB, 600 s
    D = "D"  # high-risk: air-gapped + logging proxy, 1 GB, 1800 s


class AdapterKind(str, Enum):
    DOCKER = "docker"
    KUBERNETES = "kubernetes"
    REDAMON = "redamon"
    MYTHIC = "mythic"
    SLIVER = "sliver"
    CUSTOM = "custom"


class ExecutionStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_FLAGGED = "completed_flagged"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in (
            ExecutionStatus.COMPLETED,
            ExecutionStatus.COMPLETED_FLAGGED,
            ExecutionStatus.FAILED,
            ExecutionStatus.CANCELLED,
        )


# ---------------------------------------------------------------------------
# Wire shapes
# ---------------------------------------------------------------------------


class ExecutionRequest(BaseModel):
    """What the API hands to the worker via Celery / Temporal.

    Spec §8: dispatch only happens *after* membership, scope, approval,
    policy, and manifest gates all pass. By the time an
    ``ExecutionRequest`` reaches the worker, the work is authorized.
    """

    execution_id: uuid.UUID
    engagement_id: uuid.UUID

    adapter: AdapterKind
    tool: str
    action: str
    target: str

    risk_level: RiskLevel
    isolation_profile: IsolationProfile
    capability_set: list[str] = Field(default_factory=list)

    # The exact image digest to pull, verified against the signed
    # manifest at dispatch. Workers must not resolve tags themselves.
    image: str
    image_digest: str

    # Per-job iptables rules, materialized from the approved scope at
    # dispatch time (after resolving domains to current IPs).
    iptables_rules: list[dict[str, Any]] = Field(default_factory=list)

    # Optional ephemeral credential lease id; the value is fetched from
    # Vault by the worker right before launch, never carried in the
    # request itself.
    credential_lease_id: uuid.UUID | None = None

    # Tool-specific arguments. Validated against the manifest's allowed
    # arg schema before the adapter sees them.
    arguments: dict[str, Any] = Field(default_factory=dict)

    requested_by: uuid.UUID
    requested_at: datetime


class ExecutionResult(BaseModel):
    """What the adapter returns after the job finishes (or fails)."""

    execution_id: uuid.UUID
    status: ExecutionStatus

    container_id: str | None = None
    exit_code: int | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None

    # Object-storage reference to the raw tool output. The sanitizer
    # picks it up from here. The bytes never go through the API.
    raw_output_storage_key: str | None = None
    raw_output_hash: str | None = None

    error_message: str | None = None
