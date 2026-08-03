"""Scope service — the first authorization gate in the execution pipeline.

Implements scope validation per spec §8 step 2: "match against
approved scope (domain/subdomain/IP/CIDR/URL). Fail to 403 if no
match." Domains and subdomains are matched, IPs are matched against
exact IPs and CIDR ranges, URLs are normalized to host then matched
against domain entries.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import ipaddress
import uuid
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.engagement import Scope


def _normalize_target(target: str) -> tuple[str, str | None]:
    """Return ``(kind, normalized)`` where kind is 'ip' or 'domain'.

    URLs are reduced to their hostname; bare hostnames pass through;
    bare IPs are detected. Returns ``(kind, None)`` on input we cannot
    classify, which short-circuits to a deny.
    """
    candidate = target.strip()
    # URL form
    if "://" in candidate:
        parsed = urlparse(candidate)
        host = parsed.hostname
        if host is None:
            return ("domain", None)
        candidate = host

    # IP literal?
    try:
        ipaddress.ip_address(candidate)
        return ("ip", candidate)
    except ValueError:
        pass

    # Otherwise treat as a domain name (lowercase).
    return ("domain", candidate.lower())


def _domain_matches(scope_value: str, target_domain: str) -> bool:
    """True if ``target_domain`` is ``scope_value`` or a subdomain of it."""
    scope_value = scope_value.lower().strip(".")
    target_domain = target_domain.strip(".")
    if target_domain == scope_value:
        return True
    return target_domain.endswith("." + scope_value)


def _ip_matches(scope_type: str, scope_value: str, target_ip: str) -> bool:
    """True if ``target_ip`` falls under ``scope_value`` (IP or CIDR)."""
    try:
        addr = ipaddress.ip_address(target_ip)
    except ValueError:
        return False

    if scope_type == "ip":
        try:
            return addr == ipaddress.ip_address(scope_value)
        except ValueError:
            return False
    if scope_type == "cidr":
        try:
            return addr in ipaddress.ip_network(scope_value, strict=False)
        except ValueError:
            return False
    return False


async def validate_target(
    session: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    target: str,
) -> Scope | None:
    """Return the matching approved Scope row, or None if out of scope.

    Only APPROVED scopes are considered. A scope row that is created
    but not yet approved by a lead does not authorize anything.
    """
    rows = await session.scalars(
        select(Scope).where(
            Scope.engagement_id == engagement_id,
            Scope.approved.is_(True),
        )
    )
    scopes = list(rows)
    kind, normalized = _normalize_target(target)
    if normalized is None:
        return None

    for s in scopes:
        if kind == "ip":
            if _ip_matches(s.type, s.value, normalized):
                return s
        else:  # kind == "domain"
            if s.type == "domain" and _domain_matches(s.value, normalized):
                return s
            if s.type == "url":
                # Allow scoping by URL — extract host and match like a domain.
                host = urlparse(s.value).hostname
                if host and _domain_matches(host, normalized):
                    return s
    return None
