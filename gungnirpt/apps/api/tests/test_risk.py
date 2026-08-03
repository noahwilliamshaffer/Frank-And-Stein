"""Risk classification tests — pure function, no DB required.

Covers every (tool, action) pair in spec §5, plus the unknown-action
fallback to R2 with warning_flag=True.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import pytest

from src.services.risk import classify_action, get_risk_policy


@pytest.mark.parametrize(
    ("tool", "action", "expected_risk"),
    [
        ("nmap", "ping_sweep", "R2"),
        ("nmap", "port_scan", "R2"),
        ("nmap", "service_scan", "R2"),
        ("nuclei", "template_scan", "R3"),
        ("generic", "whois", "R1"),
        ("generic", "passive_dns", "R1"),
        ("generic", "subdomain_enum_passive", "R1"),
        ("generic", "subdomain_enum_active", "R2"),
        ("generic", "screenshot", "R2"),
        ("generic", "exploit_validate", "R4"),
        ("generic", "credential_spray", "R5"),
        ("generic", "privilege_escalation", "R5"),
        ("generic", "lateral_movement", "R5"),
        ("generic", "destructive_test", "R5"),
    ],
)
def test_known_action_classifies_to_spec_risk(
    tool: str, action: str, expected_risk: str
) -> None:
    c = classify_action(tool, action)
    assert c.risk_level == expected_risk
    assert c.warning_flag is False


def test_unknown_action_defaults_to_r2_with_warning() -> None:
    c = classify_action("fictional-tool", "made-up-action")
    assert c.risk_level == "R2"
    assert c.warning_flag is True


def test_r4_and_r5_require_approval() -> None:
    assert classify_action("generic", "exploit_validate").requires_approval is True
    assert classify_action("generic", "credential_spray").requires_approval is True


def test_r0_through_r3_do_not_require_approval() -> None:
    assert classify_action("nmap", "port_scan").requires_approval is False
    assert classify_action("nuclei", "template_scan").requires_approval is False
    assert classify_action("generic", "whois").requires_approval is False


def test_classify_is_case_insensitive() -> None:
    a = classify_action("NMAP", "Port_Scan")
    b = classify_action("nmap", "port_scan")
    assert a.risk_level == b.risk_level


def test_default_isolation_profile_matches_spec() -> None:
    assert classify_action("generic", "whois").isolation_profile == "A"  # R1
    assert classify_action("nmap", "port_scan").isolation_profile == "B"  # R2
    assert classify_action("nuclei", "template_scan").isolation_profile == "B"  # R3
    assert classify_action("generic", "exploit_validate").isolation_profile == "C"  # R4
    assert classify_action("generic", "destructive_test").isolation_profile == "D"  # R5


def test_get_risk_policy_returns_full_table() -> None:
    policy = get_risk_policy()
    assert policy["default_for_unknown"] == "R2"
    # 14 entries in spec §5
    assert len(policy["actions"]) == 14
    profiles = {row["risk_level"]: row["isolation_profile"] for row in policy["isolation_profiles"]}
    assert profiles == {"R0": "A", "R1": "A", "R2": "B", "R3": "B", "R4": "C", "R5": "D"}
