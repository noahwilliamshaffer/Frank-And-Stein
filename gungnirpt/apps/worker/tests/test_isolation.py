"""Isolation profile invariants.

These test that the four profiles match the spec §6 narrative without
requiring Docker to be running.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import pytest

from src.isolation import (
    PROFILE_A,
    PROFILE_B,
    PROFILE_C,
    PROFILE_D,
    PROFILES,
    get_profile,
)


def test_all_four_profiles_present() -> None:
    assert set(PROFILES) == {"A", "B", "C", "D"}


def test_profile_a_has_no_network_egress() -> None:
    assert PROFILE_A.network_mode == "none"


def test_profile_a_resource_limits() -> None:
    assert PROFILE_A.mem_limit == "128m"
    # 25% CPU = 25_000 microseconds per 100_000 period
    assert PROFILE_A.cpu_quota_us == 25_000
    assert PROFILE_A.cpu_period_us == 100_000
    assert PROFILE_A.timeout_seconds == 60


def test_profile_b_resource_limits() -> None:
    assert PROFILE_B.mem_limit == "256m"
    assert PROFILE_B.cpu_quota_us == 50_000
    assert PROFILE_B.timeout_seconds == 300


def test_profile_c_resource_limits() -> None:
    assert PROFILE_C.mem_limit == "512m"
    assert PROFILE_C.cpu_quota_us == 75_000
    assert PROFILE_C.timeout_seconds == 600


def test_profile_d_resource_limits() -> None:
    assert PROFILE_D.mem_limit == "1g"
    assert PROFILE_D.cpu_quota_us == 100_000
    assert PROFILE_D.timeout_seconds == 1800


def test_all_profiles_drop_all_capabilities() -> None:
    for p in PROFILES.values():
        assert "ALL" in p.drop_capabilities


def test_all_profiles_add_no_extra_capabilities() -> None:
    for p in PROFILES.values():
        assert p.add_capabilities == ()


def test_all_profiles_use_read_only_root() -> None:
    for p in PROFILES.values():
        assert p.read_only_root is True


def test_get_profile_returns_matching_bundle() -> None:
    assert get_profile("A") is PROFILE_A
    assert get_profile("B") is PROFILE_B
    assert get_profile("C") is PROFILE_C
    assert get_profile("D") is PROFILE_D


def test_get_profile_rejects_unknown() -> None:
    with pytest.raises(ValueError):
        get_profile("Z")
