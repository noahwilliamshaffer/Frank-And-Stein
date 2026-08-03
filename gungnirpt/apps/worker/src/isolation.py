"""Isolation-profile resource bundles (spec §6).

Each profile bundles the concrete container restrictions: capability
set, memory cap, CPU share, timeout, network policy, filesystem
options. The worker materializes these into Docker SDK arguments.

These constants are the source of truth and MUST be kept in sync
with ``apps/api/src/services/risk.py::DEFAULT_ISOLATION`` and with
the spec §6 narrative.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class IsolationBundle:
    profile: str  # 'A' | 'B' | 'C' | 'D'
    mem_limit: str  # docker mem_limit syntax, e.g. '256m'
    cpu_quota_us: int  # microseconds per period
    cpu_period_us: int  # period in microseconds (100_000 = 100ms)
    timeout_seconds: int
    network_mode: str  # 'none' for A, 'bridge'/per-job for B/C/D
    read_only_root: bool
    drop_capabilities: tuple[str, ...]
    add_capabilities: tuple[str, ...]
    pids_limit: int  # max processes in the container


# A: passive recon. No egress. Read-only root. 128 MB. 25% CPU. 60 s.
PROFILE_A = IsolationBundle(
    profile="A",
    mem_limit="128m",
    cpu_quota_us=25_000,
    cpu_period_us=100_000,
    timeout_seconds=60,
    network_mode="none",
    read_only_root=True,
    drop_capabilities=("ALL",),
    add_capabilities=(),
    pids_limit=64,
)

# B: active recon. Scoped egress (iptables enforced). 256 MB. 50% CPU. 300 s.
PROFILE_B = IsolationBundle(
    profile="B",
    mem_limit="256m",
    cpu_quota_us=50_000,
    cpu_period_us=100_000,
    timeout_seconds=300,
    network_mode="per_job",  # worker creates a per-job bridge with iptables
    read_only_root=True,
    drop_capabilities=("ALL",),
    add_capabilities=(),
    pids_limit=128,
)

# C: exploit validation. Scoped egress + ephemeral creds + isolated netns.
#    512 MB. 75% CPU. 600 s.
PROFILE_C = IsolationBundle(
    profile="C",
    mem_limit="512m",
    cpu_quota_us=75_000,
    cpu_period_us=100_000,
    timeout_seconds=600,
    network_mode="per_job",
    read_only_root=True,
    drop_capabilities=("ALL",),
    add_capabilities=(),
    pids_limit=256,
)

# D: high risk. Air-gapped from other containers, egress through logging
#    proxy only. Hard kill at timeout — no grace.
#    1 GB. Dedicated CPU. 1800 s.
PROFILE_D = IsolationBundle(
    profile="D",
    mem_limit="1g",
    cpu_quota_us=100_000,
    cpu_period_us=100_000,
    timeout_seconds=1800,
    network_mode="per_job_proxy",  # worker creates an isolated net with proxy egress only
    read_only_root=True,
    drop_capabilities=("ALL",),
    add_capabilities=(),
    pids_limit=512,
)


PROFILES: dict[str, IsolationBundle] = {
    "A": PROFILE_A,
    "B": PROFILE_B,
    "C": PROFILE_C,
    "D": PROFILE_D,
}


def get_profile(name: str) -> IsolationBundle:
    if name not in PROFILES:
        raise ValueError(f"unknown isolation profile {name!r}")
    return PROFILES[name]
