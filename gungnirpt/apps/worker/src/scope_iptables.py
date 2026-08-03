"""Materialize iptables rules from an approved scope.

Spec §16: "generate accept rules for each resolved target and a drop
rule for everything else, applies the rules to the container's network
namespace before the tool process starts."

This module produces a list of rule dicts (declarative; the adapter
turns them into actual iptables invocations or NetworkPolicy YAML).
Domains are resolved to current IPs AT JOB START TIME, not at scope
approval time, because DNS changes between approval and execution
must not silently re-scope the run.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

from urllib.parse import urlparse


@dataclass(slots=True, frozen=True)
class IptablesRule:
    action: str          # 'ACCEPT' | 'DROP'
    chain: str           # 'OUTPUT' | 'FORWARD'
    destination: str     # IP or CIDR
    protocol: str = "tcp"
    port: int | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, str | int | None]:
        return {
            "action": self.action,
            "chain": self.chain,
            "destination": self.destination,
            "protocol": self.protocol,
            "port": self.port,
            "reason": self.reason,
        }


def _resolve_domain(name: str) -> list[str]:
    """Resolve a domain name to a list of A / AAAA addresses.

    Errors are swallowed and return ``[]`` — the caller treats an
    unresolvable domain as "no allow rules added", which falls through
    to the catch-all DROP and blocks the request.
    """
    try:
        info = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    seen: set[str] = set()
    for entry in info:
        ip = entry[4][0]
        if ip not in seen:
            seen.add(ip)
    return list(seen)


def materialize_rules(
    *,
    scopes: list[dict],
    resolver=_resolve_domain,
) -> list[IptablesRule]:
    """Turn a list of approved scope dicts into a deterministic rule list.

    Each scope dict has keys: ``type`` (domain | ip | cidr | url),
    ``value`` (string).

    Output order: every ACCEPT rule, then a single catch-all DROP at
    the end. The adapter applies the rules to the OUTPUT chain so the
    container can only egress to approved destinations.
    """
    rules: list[IptablesRule] = []

    for s in scopes:
        kind = s["type"]
        value = s["value"]
        if kind == "ip":
            try:
                ipaddress.ip_address(value)
            except ValueError:
                continue
            rules.append(
                IptablesRule(
                    action="ACCEPT",
                    chain="OUTPUT",
                    destination=value,
                    reason=f"scope ip {value}",
                )
            )
        elif kind == "cidr":
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
            rules.append(
                IptablesRule(
                    action="ACCEPT",
                    chain="OUTPUT",
                    destination=value,
                    reason=f"scope cidr {value}",
                )
            )
        elif kind in ("domain", "url"):
            # Pull host out of URL form if needed.
            host = value
            if "://" in value:
                host = urlparse(value).hostname or value
            ips = resolver(host)
            for ip in ips:
                rules.append(
                    IptablesRule(
                        action="ACCEPT",
                        chain="OUTPUT",
                        destination=ip,
                        reason=f"scope {kind} {host} -> {ip}",
                    )
                )

    # Catch-all DROP. Keep it last so ACCEPTs are matched first.
    rules.append(
        IptablesRule(
            action="DROP",
            chain="OUTPUT",
            destination="0.0.0.0/0",
            reason="catch-all deny for out-of-scope egress",
        )
    )
    return rules
