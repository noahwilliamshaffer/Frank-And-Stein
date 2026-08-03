"""Unit tests for the scope-validation service.

These exercise the pure-function matching logic (domain/subdomain, IP,
CIDR, URL normalization) without hitting the database. The DB-backed
``validate_target`` is covered in ``test_engagements.py``.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from src.services.scope import _domain_matches, _ip_matches, _normalize_target


class TestNormalizeTarget:
    def test_plain_ipv4(self) -> None:
        assert _normalize_target("192.168.1.1") == ("ip", "192.168.1.1")

    def test_plain_ipv6(self) -> None:
        assert _normalize_target("2001:db8::1") == ("ip", "2001:db8::1")

    def test_plain_domain_lowercased(self) -> None:
        assert _normalize_target("Example.COM") == ("domain", "example.com")

    def test_subdomain(self) -> None:
        assert _normalize_target("api.example.com") == ("domain", "api.example.com")

    def test_https_url_reduced_to_host(self) -> None:
        assert _normalize_target("https://api.example.com/admin") == ("domain", "api.example.com")

    def test_url_with_port_keeps_only_host(self) -> None:
        assert _normalize_target("http://10.0.0.1:8080/x") == ("ip", "10.0.0.1")


class TestDomainMatches:
    def test_exact_match(self) -> None:
        assert _domain_matches("example.com", "example.com")

    def test_subdomain_match(self) -> None:
        assert _domain_matches("example.com", "api.example.com")
        assert _domain_matches("example.com", "deeply.nested.api.example.com")

    def test_sibling_does_not_match(self) -> None:
        assert not _domain_matches("example.com", "evilexample.com")
        assert not _domain_matches("example.com", "example.com.evil.io")

    def test_case_insensitive(self) -> None:
        assert _domain_matches("EXAMPLE.com", "api.example.COM")


class TestIPMatches:
    def test_exact_ipv4(self) -> None:
        assert _ip_matches("ip", "10.0.0.1", "10.0.0.1")
        assert not _ip_matches("ip", "10.0.0.1", "10.0.0.2")

    def test_cidr_contains(self) -> None:
        assert _ip_matches("cidr", "10.0.0.0/24", "10.0.0.55")
        assert not _ip_matches("cidr", "10.0.0.0/24", "10.0.1.1")

    def test_cidr_ipv6(self) -> None:
        assert _ip_matches("cidr", "2001:db8::/32", "2001:db8:abcd::1")
        assert not _ip_matches("cidr", "2001:db8::/32", "2001:db9::1")

    def test_invalid_target_does_not_match(self) -> None:
        assert not _ip_matches("ip", "10.0.0.1", "not-an-ip")
