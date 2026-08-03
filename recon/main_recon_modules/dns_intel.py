"""
Recon Module - Passive DNS Intelligence

Collects A / NS / MX / TXT / CAA records plus SPF/DMARC policy, SaaS-vendor
fingerprints (from TXT verification records), and ASN / BGP-range / AS-name for the
resolved IP. This is passive intelligence about the target's own DNS: it complements
domain_recon (subdomain discovery) and whois_recon (registration) with the *email
security posture* and *third-party vendor footprint* they do not cover.

Resolution goes over DNS-over-HTTPS (dns.google/resolve) so no local resolver config
is required. The record parsers, vendor table and takeover fingerprints are pure and
deterministic; only the DoH fetch touches the network.

Ported into the RedAmon recon pipeline from the eBruno-Sec/MISC "apolaki" agent
(agent/dns_recon.py, itself adapted from OLYMPUS HERMES). The original async httpx
fetch was reimplemented synchronously with `requests` to match the recon pipeline.
"""

import re
import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "output"

DOH_URL = "https://dns.google/resolve"
_RTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


# ── deterministic parsers ────────────────────────────────────────
def _unquote_txt(data: str) -> str:
    return (data or "").strip().strip('"').replace('" "', "")


def parse_spf(txts: list) -> str:
    for t in txts:
        v = _unquote_txt(t)
        if v.lower().startswith("v=spf1"):
            return v
    return ""


def parse_dmarc(txts: list) -> str:
    for t in txts:
        v = _unquote_txt(t)
        if v.lower().startswith("v=dmarc1"):
            return v
    return ""


# vendor fingerprints keyed off TXT verification records
VENDOR_TXT_PATTERNS = {
    "stripe-verification": "Stripe",
    "google-site-verification": "Google Workspace",
    "atlassian-domain-verification": "Atlassian",
    "docusign": "DocuSign",
    "facebook-domain-verification": "Meta/Facebook",
    "MS=": "Microsoft 365",
    "adobe-idp-site-verification": "Adobe",
    "zoom-verify": "Zoom",
    "okta-verification": "Okta",
    "amazonses": "Amazon SES",
    "sendgrid": "SendGrid",
    "mailgun": "Mailgun",
}


def vendors_from_txt(txts: list) -> list:
    found = []
    for t in txts:
        v = _unquote_txt(t)
        for pat, name in VENDOR_TXT_PATTERNS.items():
            if pat.lower() in v.lower() and name not in found:
                found.append(name)
    return found


# ── subdomain takeover fingerprints (curated from can-i-take-over-xyz) ──
TAKEOVER_FINGERPRINTS = [
    {"service": "GitHub Pages", "cname": ("github.io", "githubusercontent"),
     "body": ("There isn't a GitHub Pages site here", "For root URLs (like http://example.com/) you must provide an index.html"),
     "severity": "CRITICAL"},
    {"service": "Amazon S3", "cname": ("amazonaws.com", "s3.amazonaws"),
     "body": ("NoSuchBucket", "The specified bucket does not exist"), "severity": "CRITICAL"},
    {"service": "Heroku", "cname": ("herokuapp.com", "herokudns.com"),
     "body": ("No such app", "There's nothing here, yet.", "herokucdn.com/error-pages/no-such-app.html"),
     "severity": "CRITICAL"},
    {"service": "Fastly", "cname": ("fastly.net",),
     "body": ("Fastly error: unknown domain",), "severity": "CRITICAL"},
    {"service": "Shopify", "cname": ("myshopify.com",),
     "body": ("Sorry, this shop is currently unavailable", "Only one step left!"), "severity": "HIGH"},
    {"service": "Surge.sh", "cname": ("surge.sh",),
     "body": ("project not found",), "severity": "CRITICAL"},
    {"service": "Zendesk", "cname": ("zendesk.com",),
     "body": ("Help Center Closed",), "severity": "HIGH"},
    {"service": "Pantheon", "cname": ("pantheonsite.io",),
     "body": ("The gods are wise", "404 error unknown site"), "severity": "HIGH"},
    {"service": "Tumblr", "cname": ("domains.tumblr.com",),
     "body": ("Whatever you were looking for doesn't currently exist at this address",), "severity": "HIGH"},
    {"service": "Ghost", "cname": ("ghost.io",),
     "body": ("The thing you were looking for is no longer here",), "severity": "HIGH"},
    {"service": "Cargo", "cname": ("cargocollective.com",),
     "body": ("404 Not Found",), "severity": "MEDIUM"},
    {"service": "Netlify", "cname": ("netlify.app", "netlify.com"),
     "body": ("Not Found - Request ID",), "severity": "HIGH"},
]


def match_takeover(subdomain: str, cname: str, status: int, body: str):
    """Return a takeover candidate if a dangling-CNAME provider fingerprint hits.

    A hit needs BOTH the CNAME pointing at a known provider AND the provider's
    'unclaimed' error signature in the response body (or a 404 with the provider
    CNAME). Pure and deterministic - the caller does the fetch.
    """
    cl = (cname or "").lower()
    bl = (body or "").lower()
    for fp in TAKEOVER_FINGERPRINTS:
        if not any(c in cl for c in fp["cname"]):
            continue
        body_hit = any(sig.lower() in bl for sig in fp["body"])
        if body_hit:
            return {"subdomain": subdomain, "service": fp["service"], "cname": cname,
                    "severity": fp["severity"],
                    "reason": f"CNAME -> {fp['service']} ({cname}); response shows unclaimed-resource signature"}
        if status == 404:
            return {"subdomain": subdomain, "service": fp["service"], "cname": cname,
                    "severity": "HIGH",
                    "reason": f"CNAME -> {fp['service']} ({cname}); 404 (possible dangling record, verify manually)"}
    return None


def is_junk_host(host: str) -> bool:
    """True for hosts that are DNS/parsing ARTIFACTS, not real scan targets: an SOA RNAME
    (the zone's email contact, e.g. hostmaster.example.com) misread as a subdomain, or a name
    mangled by re-querying an RNAME as a host. Conservative on purpose: a plausible real
    subdomain (www / mail / mx1 / api / admin) is NEVER flagged."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return True
    labels = h.split(".")
    for i in range(len(labels) - 1):          # a repeated CONSECUTIVE label = a re-query artifact
        if labels[i] and labels[i] == labels[i + 1]:
            return True
    return labels[0] in ("hostmaster", "postmaster", "dnsadmin", "dnsmaster", "dns-admin")


def parse_cymru_asn(txt: str) -> dict:
    """Parse a Team Cymru origin TXT record: 'ASN | BGP prefix | CC | RIR | date'."""
    parts = [p.strip() for p in (txt or "").strip('"').split("|")]
    if len(parts) < 2:
        return {}
    return {"asn": parts[0], "prefix": parts[1],
            "country": parts[2] if len(parts) > 2 else "",
            "registry": parts[3] if len(parts) > 3 else ""}


def parse_cymru_asname(txt: str) -> str:
    """Parse 'ASN | CC | RIR | date | AS-NAME' -> the AS name."""
    parts = [p.strip() for p in (txt or "").strip('"').split("|")]
    return parts[-1] if parts else ""


# ── synchronous DoH fetch + aggregation ──────────────────────────
def doh(name: str, rtype: str, timeout: int = 12) -> list:
    """Query dns.google over HTTPS; return the list of answer `data` strings."""
    try:
        import requests
    except Exception:
        return []
    t = _RTYPE.get(rtype.upper(), 1)
    try:
        r = requests.get(DOH_URL, params={"name": name, "type": t}, timeout=timeout,
                         headers={"accept": "application/dns-json"})
        data = r.json()
    except Exception:
        return []
    return [a.get("data", "") for a in (data.get("Answer") or []) if a.get("type") == t]


def resolve_cname(host: str) -> str:
    ans = doh(host, "CNAME")
    return (ans[0].rstrip(".") if ans else "")


def gather_dns(domain: str) -> dict:
    """Collect A/NS/MX/TXT/CAA + SPF/DMARC + vendors for a registrable domain."""
    domain = (domain or "").lstrip("*.").split(":")[0]
    a = doh(domain, "A")
    ns = doh(domain, "NS")
    mx = doh(domain, "MX")
    txt = doh(domain, "TXT")
    caa = doh(domain, "CAA")
    dmarc_txt = doh("_dmarc." + domain, "TXT")
    return {
        "dns": {"a": a, "ns": ns, "mx": mx, "txt": txt},
        "email": {"spf": parse_spf(txt), "dmarc": parse_dmarc(dmarc_txt)},
        "caa_records": caa,
        "vendors": vendors_from_txt(txt),
    }


def asn_lookup(ip: str) -> dict:
    """IP -> ASN + BGP prefix (CIDR range) + AS name, via Team Cymru over DoH."""
    octets = ip.split(".")
    if len(octets) != 4:
        return {}
    rev = ".".join(reversed(octets)) + ".origin.asn.cymru.com"
    txt = doh(rev, "TXT")
    info = parse_cymru_asn(txt[0]) if txt else {}
    if info.get("asn"):
        asn = info["asn"].split()[0]
        name_txt = doh(f"AS{asn}.asn.cymru.com", "TXT")
        if name_txt:
            info["as_name"] = parse_cymru_asname(name_txt[0])
    return info


def ip_intel(domain: str) -> dict:
    """Resolve a domain to its IP(s) and enrich the primary IP with ASN/range/org."""
    domain = (domain or "").lstrip("*.").split(":")[0]
    a = doh(domain, "A")
    ips = [x for x in a if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", x)]
    out = {"domain": domain, "ips": ips, "asn": {}}
    if ips:
        out["asn"] = asn_lookup(ips[0])
    return out


def run_dns_intel(domain: str, save_output: bool = True, settings: Optional[dict] = None) -> dict:
    """
    Main entry: gather passive DNS intelligence for a domain.

    Args:
        domain: Registrable domain (e.g. "example.com").
        save_output: Write JSON report to the output folder.
        settings: Settings dict from project_settings.get_settings() (optional).
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings(
                "DnsIntel", settings, keys=[],
                extra_lines=[f"Resolver: DNS-over-HTTPS ({DOH_URL})"],
            )
        except Exception:
            pass

    clean = (domain or "").lstrip("*.").split(":")[0]
    dns_data = gather_dns(clean)
    ip_data = ip_intel(clean)

    result = {
        "metadata": {
            "scan_type": "dns_intel",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": clean,
            "resolver": "doh:dns.google",
        },
        "dns_intel": {
            **dns_data,
            "ip_intel": ip_data,
        },
    }

    spf = dns_data["email"]["spf"] or "(none)"
    dmarc = dns_data["email"]["dmarc"] or "(none)"
    vendors = ", ".join(dns_data["vendors"]) or "(none detected)"
    print(f"[✓][DnsIntel] {clean}: SPF={'yes' if dns_data['email']['spf'] else 'MISSING'} "
          f"DMARC={'yes' if dns_data['email']['dmarc'] else 'MISSING'}")
    print(f"[✓][DnsIntel] SaaS vendors from TXT: {vendors}")
    if ip_data["asn"].get("asn"):
        print(f"[✓][DnsIntel] Primary IP ASN: {ip_data['asn'].get('asn')} "
              f"{ip_data['asn'].get('as_name', '')} ({ip_data['asn'].get('prefix', '')})")

    if save_output and clean:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        filepath = OUTPUT_DIR / f"dns_intel_{clean}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][DnsIntel] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Passive DNS intelligence (SPF/DMARC/CAA/vendors/ASN).")
    parser.add_argument("domain", help="Registrable domain (e.g. example.com)")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    run_dns_intel(args.domain, save_output=not args.no_save)


if __name__ == "__main__":
    main()
