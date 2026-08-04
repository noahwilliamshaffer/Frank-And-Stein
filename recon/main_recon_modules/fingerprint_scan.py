"""
Recon Module - Binary-Free Tech-Stack Fingerprinting

Identifies server software/versions, languages, frameworks, and CMSs from a single HTTP
response — response headers, Set-Cookie names, and HTML/JS signatures. Binary-free (a
native complement to Wappalyzer/whatweb): pure regex signatures, no external tool. Precise
version banners are flagged as a low-severity information disclosure worth a CVE lookup.

The signature tables and matchers are pure/deterministic; the runner performs one read-only
GET. Ported into the RedAmon recon pipeline from the eBruno-Sec/MISC "apolaki" agent
(agent/fingerprint.py, from Bug Bounty Bootcamp Ch 5). Complements the pipeline's existing
Wappalyzer-based detection with cookie-name + version-disclosure signals.
"""

import re
import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

OUTPUT_DIR = Path(__file__).parent / "output"

# ── header value -> technology ───────────────────────────────────
_SERVER_VER = re.compile(r"([A-Za-z][\w\-]*)/([\d.]+)")


def _from_headers(h: dict) -> list:
    out = []
    server = h.get("server", "")
    if server:
        m = _SERVER_VER.search(server)
        out.append({"name": m.group(1) if m else server, "version": m.group(2) if m else "",
                    "source": "Server header", "category": "server"})
    xp = h.get("x-powered-by", "")
    if xp:
        m = _SERVER_VER.search(xp)
        out.append({"name": m.group(1) if m else xp, "version": m.group(2) if m else "",
                    "source": "X-Powered-By", "category": "language"})
    for hdr, name, cat in (
        ("x-generator", "", "cms"), ("x-drupal-cache", "Drupal", "cms"),
        ("x-drupal-dynamic-cache", "Drupal", "cms"), ("x-aspnet-version", "ASP.NET", "framework"),
        ("x-aspnetmvc-version", "ASP.NET MVC", "framework"), ("x-shopify-stage", "Shopify", "cms"),
        ("x-vercel-id", "Vercel", "hosting"), ("x-served-by", "", "cdn"),
        ("x-shopid", "Shopify", "cms"), ("x-turbo-charged-by", "LiteSpeed", "server")):
        v = h.get(hdr, "")
        if v:
            nm = name or v
            mm = _SERVER_VER.search(v)
            out.append({"name": nm if not mm else mm.group(1), "version": mm.group(2) if mm else "",
                        "source": hdr, "category": cat})
    return out


# ── Set-Cookie name -> technology ────────────────────────────────
_COOKIE_TECH = [
    (re.compile(r"\bPHPSESSID\b", re.I), "PHP", "language"),
    (re.compile(r"\bJSESSIONID\b", re.I), "Java/JSP", "language"),
    (re.compile(r"ASP\.NET_SessionId|\.ASPXAUTH", re.I), "ASP.NET", "framework"),
    (re.compile(r"\blaravel_session\b|XSRF-TOKEN", re.I), "Laravel", "framework"),
    (re.compile(r"\bconnect\.sid\b", re.I), "Express/Node.js", "framework"),
    (re.compile(r"\bcsrftoken\b|\bsessionid\b.*django", re.I), "Django", "framework"),
    (re.compile(r"\b_rails_session\b|\b_session_id\b", re.I), "Ruby on Rails", "framework"),
    (re.compile(r"wordpress_|wp-settings|wordpress_logged_in", re.I), "WordPress", "cms"),
    (re.compile(r"\bci_session\b", re.I), "CodeIgniter", "framework"),
]


def _from_cookies(set_cookie: str) -> list:
    out = []
    for rx, name, cat in _COOKIE_TECH:
        if rx.search(set_cookie or ""):
            out.append({"name": name, "version": "", "source": "Set-Cookie", "category": cat})
    return out


# ── HTML / JS body signatures ────────────────────────────────────
_META_GEN = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_POWERED = re.compile(r"(?:powered by|built with|running)\s+([A-Za-z][\w .\-]{2,30})", re.I)
_JS_LIB = [
    (re.compile(r"jquery[-.](\d+\.\d+(?:\.\d+)?)", re.I), "jQuery", "js-lib"),
    (re.compile(r"bootstrap[-.](\d+\.\d+(?:\.\d+)?)", re.I), "Bootstrap", "js-lib"),
    (re.compile(r"angular[.-](\d+\.\d+(?:\.\d+)?)", re.I), "AngularJS", "js-lib"),
    (re.compile(r"vue(?:@|[.-])(\d+\.\d+(?:\.\d+)?)", re.I), "Vue.js", "js-lib"),
    (re.compile(r"react(?:-dom)?[.@-](\d+\.\d+(?:\.\d+)?)", re.I), "React", "js-lib"),
]
_BODY_SIG = [
    (re.compile(r"wp-content|wp-includes|/wp-json", re.I), "WordPress", "cms"),
    (re.compile(r"Drupal\.settings|/sites/(?:all|default)/", re.I), "Drupal", "cms"),
    (re.compile(r"/media/jui/|Joomla!|/templates/system/", re.I), "Joomla", "cms"),
    (re.compile(r"__NEXT_DATA__|/_next/static", re.I), "Next.js", "framework"),
    (re.compile(r"__NUXT__|/_nuxt/", re.I), "Nuxt.js", "framework"),
    (re.compile(r"ng-version=|ng-app\b", re.I), "Angular", "framework"),
    (re.compile(r"data-reactroot|react(?:-dom)?\.production", re.I), "React", "js-lib"),
    (re.compile(r"csrf-param.+authenticity_token", re.I | re.S), "Ruby on Rails", "framework"),
    (re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.I), "Shopify", "cms"),
    (re.compile(r"static\.wixstatic\.com|X-Wix-", re.I), "Wix", "cms"),
]


def _from_body(body: str) -> list:
    out = []
    m = _META_GEN.search(body or "")
    if m:
        gen = m.group(1)
        vm = _SERVER_VER.search(gen) or re.search(r"([A-Za-z][\w ]+?)\s+([\d.]+)", gen)
        out.append({"name": vm.group(1).strip() if vm else gen, "version": vm.group(2) if vm else "",
                    "source": "meta generator", "category": "cms"})
    for rx, name, cat in _BODY_SIG:
        if rx.search(body or ""):
            out.append({"name": name, "version": "", "source": "HTML signature", "category": cat})
    for rx, name, cat in _JS_LIB:
        mm = rx.search(body or "")
        if mm:
            out.append({"name": name, "version": mm.group(1), "source": "script src", "category": cat})
    for m in list(_POWERED.finditer(body or ""))[:3]:
        out.append({"name": m.group(1).strip(), "version": "", "source": "powered-by text", "category": "generic"})
    return out


def _dedup(techs: list) -> list:
    versioned = {t["name"].lower() for t in techs if t.get("version")}
    seen, out = set(), []
    for t in techs:
        name = t["name"].lower()
        if not t.get("version") and name in versioned:
            continue
        key = (name, t.get("version", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


def fingerprint(headers: dict, set_cookie: str, body: str) -> list:
    """Return a deduped list of {name, version, source, category} technologies."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    techs = _from_headers(h) + _from_cookies(set_cookie or h.get("set-cookie", "")) + _from_body(body or "")
    return _dedup([t for t in techs if t.get("name")])


def version_disclosures(techs: list) -> list:
    """Techs that leak a precise version — worth a CVE lookup (low-sev finding)."""
    return [t for t in techs if t.get("version")]


def _disclosure_finding(tech: dict, target: str) -> dict:
    return {
        "title": f"Version disclosure: {tech['name']} {tech['version']}",
        "severity": "low", "target": target, "confidence": "confirmed",
        "family": "info_disclosure", "cwe": "CWE-200",
        "description": (f"The target discloses a precise version of {tech['name']} "
                        f"({tech['version']}) via {tech['source']}. Cross-reference this exact "
                        "version against known CVEs."),
        "impact": "A precise version banner lets an attacker target known CVEs for that release.",
        "evidence": f"{tech['name']} {tech['version']} ({tech['source']})",
        "tags": ["information-disclosure", "version-disclosure", tech.get("category", "generic")],
    }


# ── read-only transport (runner) ─────────────────────────────────
def _target_url(target: str) -> str:
    t = (target or "").strip()
    if not re.match(r"^\w+://", t):
        t = "https://" + t
    return t


def _fetch(url: str, timeout: int = 12):
    try:
        import requests
    except Exception:
        return {}, "", ""
    for u in (url, url.replace("https://", "http://", 1)):
        try:
            r = requests.get(u, timeout=timeout, allow_redirects=True, verify=False,
                             headers={"User-Agent": "RedAmon-Fingerprint/1.0"})
            body = ""
            try:
                body = r.text[:60000]
            except Exception:
                body = ""
            # collect all Set-Cookie headers
            set_cookie = "; ".join(v for k, v in r.headers.items() if k.lower() == "set-cookie") \
                or r.headers.get("Set-Cookie", "")
            return dict(r.headers), set_cookie, body
        except Exception:
            continue
    return {}, "", ""


def run_fingerprint_scan(target: str, save_output: bool = True, settings: Optional[dict] = None) -> dict:
    """
    Fingerprint the target's tech stack from a single HTTP response.

    Args:
        target: Domain / URL / host.
        save_output: Write JSON report to the output folder.
        settings: Settings dict from project_settings.get_settings() (optional).
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings("Fingerprint", settings, keys=[],
                                     extra_lines=["Mode: one read-only GET, regex signatures (binary-free)"])
        except Exception:
            pass

    url = _target_url(target)
    host = urlparse(url).netloc
    headers, set_cookie, body = _fetch(url)
    techs = fingerprint(headers, set_cookie, body)
    disclosures = version_disclosures(techs)
    findings = [_disclosure_finding(t, url) for t in disclosures]

    result = {
        "metadata": {
            "scan_type": "fingerprint",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": host,
        },
        "fingerprint": {
            "technologies": techs,
            "technology_count": len(techs),
            "version_disclosures": disclosures,
            "findings": findings,
        },
    }

    names = ", ".join(sorted({t["name"] + (f" {t['version']}" if t.get("version") else "") for t in techs})) or "(none)"
    print(f"[✓][Fingerprint] {host}: {len(techs)} technolog(ies): {names}")
    if findings:
        print(f"[✓][Fingerprint] {len(findings)} version-disclosure finding(s)")

    if save_output and host:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        filepath = OUTPUT_DIR / f"fingerprint_{host}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][Fingerprint] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Binary-free tech-stack fingerprinting from one HTTP response.")
    parser.add_argument("target", help="Domain / URL / host (e.g. example.com)")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    run_fingerprint_scan(args.target, save_output=not args.no_save)


if __name__ == "__main__":
    main()
