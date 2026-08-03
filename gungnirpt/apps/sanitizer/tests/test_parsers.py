"""Parser tests — Nmap XML and Nuclei JSONL allowlist enforcement.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from src.parsers.nmap_xml import parse_nmap_xml
from src.parsers.nuclei_jsonl import parse_nuclei_jsonl


# ---- Nmap ---------------------------------------------------------------


SAMPLE_NMAP_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV example.com">
  <host>
    <status state="up"/>
    <address addr="93.184.216.34" addrtype="ipv4"/>
    <hostnames><hostname name="example.com" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0" extrainfo="dropped"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_nmap_parser_returns_allowlisted_host_fields() -> None:
    out = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert len(out["hosts"]) == 1
    h = out["hosts"][0]
    assert h["address"] == "93.184.216.34"
    assert h["address_type"] == "ipv4"
    assert h["hostname"] == "example.com"
    assert h["status"] == "up"


def test_nmap_parser_keeps_only_allowlisted_port_fields() -> None:
    out = parse_nmap_xml(SAMPLE_NMAP_XML)
    p80 = out["hosts"][0]["ports"][0]
    assert p80["portid"] == 80
    assert p80["protocol"] == "tcp"
    assert p80["state"] == "open"
    assert p80["service"]["name"] == "http"
    assert p80["service"]["product"] == "nginx"
    assert p80["service"]["version"] == "1.18.0"
    # Crucially, the "reason" and "extrainfo" attrs are not echoed.
    assert "reason" not in p80
    assert "extrainfo" not in p80["service"]


def test_nmap_parser_handles_empty_input() -> None:
    assert parse_nmap_xml("") == {"hosts": []}


def test_nmap_parser_returns_error_on_malformed_xml() -> None:
    out = parse_nmap_xml("<not-xml")
    assert out["hosts"] == []
    assert "parse_error" in out


# ---- Nuclei -------------------------------------------------------------


SAMPLE_NUCLEI_JSONL = """\
{"template-id":"http-missing-security-headers","info":{"name":"Missing X-Frame-Options","severity":"info","tags":["misconfig","headers"],"classification":{"cve-id":["CVE-2021-XXXX"]}},"matched-at":"https://example.com/","type":"http","host":"example.com","extra-garbage":"hidden","request":"<should be dropped>"}
{"template-id":"ssh-banner","info":{"name":"SSH Banner Disclosure","severity":"low"},"matched-at":"10.0.0.5:22","type":"tcp","host":"10.0.0.5"}
"""


def test_nuclei_parser_extracts_findings_with_allowlisted_fields() -> None:
    out = parse_nuclei_jsonl(SAMPLE_NUCLEI_JSONL)
    assert len(out["findings"]) == 2
    f0 = out["findings"][0]
    assert f0["template_id"] == "http-missing-security-headers"
    assert f0["matched_at"] == "https://example.com/"
    assert f0["type"] == "http"
    assert f0["host"] == "example.com"
    assert f0["info"]["name"] == "Missing X-Frame-Options"
    assert f0["info"]["severity"] == "info"
    assert "headers" in f0["info"]["tags"]
    assert f0["info"]["classification"]["cve_id"] == ["CVE-2021-XXXX"]
    # Non-allowlisted fields must be stripped, not echoed.
    assert "extra-garbage" not in f0
    assert "request" not in f0


def test_nuclei_parser_skips_blank_lines() -> None:
    text = "\n\n" + SAMPLE_NUCLEI_JSONL.splitlines()[0] + "\n\n"
    out = parse_nuclei_jsonl(text)
    assert len(out["findings"]) == 1


def test_nuclei_parser_records_malformed_lines_but_continues() -> None:
    text = '{"template-id":"ok","info":{"severity":"info"}}\nnot-json-here\n{"template-id":"also-ok","info":{"severity":"low"}}'
    out = parse_nuclei_jsonl(text)
    assert len(out["findings"]) == 2
    assert out["parse_errors"]
    assert "line 2" in out["parse_errors"][0]
