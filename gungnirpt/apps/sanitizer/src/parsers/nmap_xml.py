"""Nmap XML parser — allowlisted fields only.

Spec §8 sanitizer requires using ``ElementTree`` (we use the safer
``defusedxml`` shim) and parsing **only** allowlisted fields, never
echoing the raw XML.

Fields we extract per host:
- address (IPv4/IPv6)
- hostname (if present)
- status: up | down
- ports:
    - portid (int)
    - protocol (tcp/udp/sctp)
    - state (open / closed / filtered / open|filtered ...)
    - service.name (e.g. http, ssh)
    - service.product (e.g. nginx)
    - service.version

Everything else in the XML is intentionally dropped.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from typing import Any

from defusedxml import ElementTree as ET  # type: ignore[import-untyped]


def parse_nmap_xml(raw: str) -> dict[str, Any]:
    """Return a dict of ``{"hosts": [...]}`` with allowlisted fields only."""
    if not raw.strip():
        return {"hosts": []}
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return {"hosts": [], "parse_error": f"{type(exc).__name__}: {exc}"}

    hosts: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        host: dict[str, Any] = {}

        # Address: nmap can list multiple (e.g. ipv4 + mac); we keep the
        # first ipv4 if present, else ipv6, else the first address tag.
        addrs = host_el.findall("address")
        v4 = next((a for a in addrs if a.attrib.get("addrtype") == "ipv4"), None)
        v6 = next((a for a in addrs if a.attrib.get("addrtype") == "ipv6"), None)
        chosen = v4 or v6 or (addrs[0] if addrs else None)
        if chosen is not None:
            host["address"] = chosen.attrib.get("addr")
            host["address_type"] = chosen.attrib.get("addrtype")

        # Hostname: first <hostname>name attr
        hn = host_el.find("hostnames/hostname")
        if hn is not None and "name" in hn.attrib:
            host["hostname"] = hn.attrib["name"]

        # Status
        status = host_el.find("status")
        if status is not None:
            host["status"] = status.attrib.get("state")

        # Ports
        ports: list[dict[str, Any]] = []
        for port_el in host_el.findall("ports/port"):
            try:
                portid = int(port_el.attrib.get("portid", "0"))
            except ValueError:
                continue
            port: dict[str, Any] = {
                "portid": portid,
                "protocol": port_el.attrib.get("protocol"),
            }
            state = port_el.find("state")
            if state is not None:
                port["state"] = state.attrib.get("state")
            service = port_el.find("service")
            if service is not None:
                port["service"] = {
                    "name": service.attrib.get("name"),
                    "product": service.attrib.get("product"),
                    "version": service.attrib.get("version"),
                }
            ports.append(port)
        if ports:
            host["ports"] = ports

        if host:
            hosts.append(host)

    return {"hosts": hosts}
