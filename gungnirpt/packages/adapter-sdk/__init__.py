"""GungnirPT adapter SDK.

Shared execution contracts used by both the API and the worker. Spec §2
puts this package outside ``apps/`` so neither side owns it and the
shape of an ExecutionRequest / ExecutionResult is a single source of
truth.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from .contracts import (
    AdapterKind,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
    IsolationProfile,
    RiskLevel,
)

__all__ = [
    "AdapterKind",
    "ExecutionRequest",
    "ExecutionResult",
    "ExecutionStatus",
    "IsolationProfile",
    "RiskLevel",
]
