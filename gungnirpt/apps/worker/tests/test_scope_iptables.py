"""Scope-to-iptables materialization tests.

These exercise the resolver-injection seam (so we don't make real DNS
queries during tests) and cover the IP / CIDR / domain / URL paths.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from src.scope_iptables import materialize_rules


def _fake_resolver(name: str) -> list[str]:
    table = {
        "example.com": ["93.184.216.34"],
        "multi.example.com": ["10.0.0.1", "10.0.0.2"],
    }
    return table.get(name, [])


def test_ip_scope_produces_single_accept_then_catchall() -> None:
    rules = materialize_rules(scopes=[{"type": "ip", "value": "10.0.0.5"}])
    # 1 ACCEPT + 1 DROP catch-all
    assert len(rules) == 2
    assert rules[0].action == "ACCEPT"
    assert rules[0].destination == "10.0.0.5"
    assert rules[-1].action == "DROP"
    assert rules[-1].destination == "0.0.0.0/0"


def test_cidr_scope_produces_accept_with_cidr() -> None:
    rules = materialize_rules(scopes=[{"type": "cidr", "value": "10.0.0.0/24"}])
    assert rules[0].action == "ACCEPT"
    assert rules[0].destination == "10.0.0.0/24"


def test_domain_scope_resolves_via_injected_resolver() -> None:
    rules = materialize_rules(
        scopes=[{"type": "domain", "value": "example.com"}],
        resolver=_fake_resolver,
    )
    # one ACCEPT (the resolved ip) + one DROP
    accepts = [r for r in rules if r.action == "ACCEPT"]
    assert len(accepts) == 1
    assert accepts[0].destination == "93.184.216.34"


def test_domain_with_multiple_ips_produces_multiple_accepts() -> None:
    rules = materialize_rules(
        scopes=[{"type": "domain", "value": "multi.example.com"}],
        resolver=_fake_resolver,
    )
    accepts = [r for r in rules if r.action == "ACCEPT"]
    assert {r.destination for r in accepts} == {"10.0.0.1", "10.0.0.2"}


def test_url_scope_extracts_host_then_resolves() -> None:
    rules = materialize_rules(
        scopes=[{"type": "url", "value": "https://example.com/admin"}],
        resolver=_fake_resolver,
    )
    accepts = [r for r in rules if r.action == "ACCEPT"]
    assert len(accepts) == 1
    assert accepts[0].destination == "93.184.216.34"


def test_unresolvable_domain_produces_only_catchall_drop() -> None:
    rules = materialize_rules(
        scopes=[{"type": "domain", "value": "unresolvable.invalid"}],
        resolver=_fake_resolver,
    )
    # No ACCEPT rule -> only the catch-all DROP remains.
    assert len(rules) == 1
    assert rules[0].action == "DROP"


def test_invalid_ip_skipped_not_inserted() -> None:
    rules = materialize_rules(scopes=[{"type": "ip", "value": "not-an-ip"}])
    assert len(rules) == 1
    assert rules[0].action == "DROP"


def test_invalid_cidr_skipped() -> None:
    rules = materialize_rules(scopes=[{"type": "cidr", "value": "999.999.0.0/24"}])
    assert len(rules) == 1
    assert rules[0].action == "DROP"


def test_catchall_drop_is_always_last() -> None:
    rules = materialize_rules(
        scopes=[
            {"type": "ip", "value": "10.0.0.1"},
            {"type": "cidr", "value": "192.168.0.0/24"},
            {"type": "domain", "value": "example.com"},
        ],
        resolver=_fake_resolver,
    )
    assert rules[-1].action == "DROP"
    assert rules[-1].destination == "0.0.0.0/0"
    # And nothing follows it.
    assert all(r.action == "ACCEPT" for r in rules[:-1])
