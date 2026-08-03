"""
Recon Module - GitHub Code-Search Reconnaissance (leaked-secret hunting)

Queries github.com's code-search API (never the target) for the org's domain, name,
and secret dorks, then scans the returned code fragments for hardcoded credentials.
This is *broad* discovery across all of public GitHub for references to the target,
and is complementary to the repo/org-deep-scan performed by ../../github_secret_hunt:
that tool walks a KNOWN org's repos, gists and commit history; this one finds files
*anywhere* on GitHub that mention the target domain.

Authentication is the OPERATOR's own read-only Personal Access Token (GITHUB_TOKEN /
BBH_GITHUB_TOKEN), used only to lift GitHub's rate limit - not the target's. No scopes
are required (public read). Secret samples are redacted in the output.

The dork builder, response parser and hit classifier are pure/deterministic and unit
tested; run_github_recon does the authenticated fetch + pacing. Ported into the RedAmon
recon pipeline from the eBruno-Sec/MISC "apolaki" agent (agent/github_recon.py); the
apolaki `codereview.scan_secrets` dependency was replaced with a self-contained
high-signal secret scanner so the module has no cross-package imports.
"""

import os
import re
import json
import time
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "output"

_SEV_RANK = {"info": 0, "informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ── self-contained high-signal secret scanner ────────────────────
# (type, severity, compiled regex). Curated for precision over recall; matches are
# redacted before they ever appear in output.
_SECRET_PATTERNS = [
    ("AWS Access Key ID", "high", re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}")),
    ("AWS Secret Access Key", "critical",
     re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?")),
    ("Private Key Block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Google API Key", "high", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Slack Token", "high", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("Stripe Secret Key", "critical", re.compile(r"sk_live_[0-9A-Za-z]{24,}")),
    ("GitHub Token", "high", re.compile(r"gh[opsu]_[0-9A-Za-z]{36,}")),
    ("Slack Webhook", "medium", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Za-z_/]{20,}")),
    ("JSON Web Token", "low", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Generic API Key / Secret", "medium",
     re.compile(r"(?i)(?:api[_-]?key|secret|passwd|password|token)\s*[=:]\s*['\"]([^'\"\s]{8,})['\"]")),
    ("Database Connection URI", "high",
     re.compile(r"(?i)(?:jdbc:|mongodb(?:\+srv)?://|postgres://|mysql://)[^\s'\"]{6,}")),
]


def _redact(match: str) -> str:
    """Show only enough of a secret to recognise it; mask the middle."""
    m = (match or "").strip()
    if len(m) <= 8:
        return m[:2] + "****"
    return f"{m[:4]}...{m[-4:]} ({len(m)} chars)"


def scan_secrets(text: str) -> list:
    """Return [{'type','severity','match'(redacted)}] for secrets found in a code fragment."""
    out = []
    for stype, sev, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text or ""):
            # prefer a capture group (the secret value) over the whole match when present
            val = m.group(1) if m.groups() else m.group(0)
            out.append({"type": stype, "severity": sev, "match": _redact(val)})
    return out


# ── pure dork builder / parser / classifier ──────────────────────
def build_dorks(domain: str, org: str = "", extra: list = None) -> list:
    """GitHub code-search queries pairing the target with secret indicators."""
    domain = (domain or "").lstrip("*.").strip()
    org = (org or domain.split(".")[0]).strip()
    dorks = [
        f'"{domain}" password', f'"{domain}" api_key', f'"{domain}" secret',
        f'"{domain}" aws_access_key_id', f'"{domain}" filename:.env',
        f'"{domain}" filename:.git-credentials', f'"{domain}" extension:sql',
        f'"{domain}" BEGIN RSA PRIVATE KEY', f'"{domain}" authorization bearer',
        f'"{domain}" jdbc:', f'"{domain}" filename:.npmrc _auth',
    ]
    if org and org.lower() != domain.lower():
        dorks += [f'org:{org} password', f'"{org}" filename:.env']
    for t in (extra or []):
        dorks.append(f'"{domain}" {t}')
    return list(dict.fromkeys(dorks))


# dork qualifiers that mark a hit as a sensitive file even without a secret match
_SENSITIVE_Q = ("filename:.env", "filename:.git", "extension:sql", "private key",
                "filename:config", "filename:.npmrc", "jdbc:", "aws_access_key_id")


def parse_code_search(data: dict) -> list:
    """Turn a GitHub /search/code response into items with text-match fragments."""
    out = []
    for it in (data or {}).get("items", []):
        frags = [tm["fragment"] for tm in (it.get("text_matches") or []) if tm.get("fragment")]
        out.append({
            "repo": (it.get("repository") or {}).get("full_name", "") or "",
            "path": it.get("path", "") or "",
            "url": it.get("html_url", "") or "",
            "fragments": frags,
        })
    return out


def classify_hit(item: dict, domain: str, query: str):
    """A finding when a fragment carries a secret, or the hit is in a sensitive
    file; otherwise None (a bare domain mention is not a finding)."""
    secrets = []
    for frag in item.get("fragments", []):
        secrets += scan_secrets(frag)
    if secrets:
        return secret_finding(item, domain, secrets)
    if any(q in (query or "").lower() for q in _SENSITIVE_Q):
        return lead_finding(item, domain, query)
    return None


def secret_finding(item: dict, domain: str, secrets: list) -> dict:
    worst = max(secrets, key=lambda s: _SEV_RANK.get(s["severity"], 0))
    kinds = ", ".join(sorted({s["type"] for s in secrets}))
    where = f"{item['repo']}/{item['path']}".strip("/")
    return {
        "title": f"Leaked secret on public GitHub ({worst['type']})",
        "severity": worst["severity"], "target": item.get("url") or f"github:{where}",
        "description": (f"A public GitHub file referencing {domain} appears to contain a secret ({kinds}) in "
                        f"{where}. Redacted sample: {worst['match']}."),
        "impact": "Exposed credentials/keys granting access to the org's systems, cloud, or third-party services.",
        "reproduction_steps": [f"Open {item.get('url') or where}",
                               f"Locate the {worst['type']} ({worst['match']})",
                               "Verify the secret is active and belongs to the target before reporting; do not use it without authorization"],
        "evidence": f"{where} - {kinds}: {worst['match']}", "cwe": "CWE-540",
        "family": "info_disclosure", "tags": ["github-recon", "secret-leak"], "confidence": "candidate",
    }


def lead_finding(item: dict, domain: str, query: str) -> dict:
    where = f"{item['repo']}/{item['path']}".strip("/")
    return {
        "title": f"Sensitive file referencing {domain} on public GitHub",
        "severity": "low", "target": item.get("url") or f"github:{where}",
        "description": (f"A sensitive file ({item['path']}) in the public repo {item['repo']} references {domain} "
                        f"(dork: {query}). Review it for hardcoded config, internal hostnames, or credentials."),
        "impact": "Potential disclosure of internal configuration, endpoints, or credentials.",
        "reproduction_steps": [f"Open {item.get('url') or where}", "Review the file for secrets / internal detail"],
        "evidence": f"{where} (dork: {query})", "cwe": "CWE-200",
        "family": "info_disclosure", "tags": ["github-recon"], "confidence": "candidate",
    }


# ── authenticated fetch + pacing ─────────────────────────────────
def run_github_recon(domain: str, org: str = "", extra_terms: list = None,
                     token: Optional[str] = None, max_dorks: int = 14,
                     save_output: bool = True, settings: Optional[dict] = None) -> dict:
    """
    Search public GitHub for files referencing the target and scan them for secrets.

    Requires a read-only GitHub Personal Access Token (the OPERATOR's own) to lift the
    API rate limit. Set GITHUB_TOKEN or BBH_GITHUB_TOKEN, or pass token=... / put
    GITHUB_TOKEN in settings. Without a token the run is skipped gracefully.
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings(
                "GithubRecon", settings,
                keys=[("GITHUB_TOKEN", "Auth"), ("GITHUB_RECON_DELAY", "Pacing")],
                redact=["GITHUB_TOKEN"],
            )
        except Exception:
            pass

    domain = (domain or "").lstrip("*.")
    token = token or (settings or {}).get("GITHUB_TOKEN") \
        or os.getenv("BBH_GITHUB_TOKEN") or os.getenv("GITHUB_TOKEN")

    result = {
        "metadata": {
            "scan_type": "github_recon",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": domain,
        },
        "github_recon": {"skipped": False, "dorks": 0, "hits": 0, "findings": []},
    }

    if not token:
        print("[!][GithubRecon] Skipped - set GITHUB_TOKEN (your own read-only GitHub PAT) to enable")
        result["github_recon"]["skipped"] = True
        result["github_recon"]["skip_reason"] = "no GITHUB_TOKEN / BBH_GITHUB_TOKEN"
        if save_output and domain:
            _save(result, domain)
        return result

    try:
        import requests
    except Exception:
        print("[!][GithubRecon] Skipped - 'requests' not available")
        result["github_recon"]["skipped"] = True
        result["github_recon"]["skip_reason"] = "requests not installed"
        if save_output and domain:
            _save(result, domain)
        return result

    base = os.getenv("BBH_GITHUB_API", "https://api.github.com").rstrip("/")
    delay = float((settings or {}).get("GITHUB_RECON_DELAY", os.getenv("BBH_GITHUB_DELAY", "2")))
    dorks = build_dorks(domain, org, extra_terms)[:max_dorks]
    headers = {"User-Agent": "RedAmon-GithubRecon/1.0", "Authorization": f"Bearer {token}",
               "Accept": "application/vnd.github.text-match+json"}

    findings, seen, hits_total, rate_limited = [], set(), 0, False
    for i, q in enumerate(dorks):
        try:
            r = requests.get(f"{base}/search/code", params={"q": q, "per_page": 10},
                             headers=headers, timeout=20)
        except Exception:
            continue
        if r.status_code in (403, 429):     # rate limited - stop politely
            rate_limited = True
            break
        if r.status_code != 200:
            continue
        try:
            items = parse_code_search(r.json())
        except Exception:
            items = []
        hits_total += len(items)
        for it in items:
            key = (it["repo"], it["path"])
            if key in seen:
                continue
            seen.add(key)
            f = classify_hit(it, domain, q)
            if f:
                findings.append(f)
        if i < len(dorks) - 1 and delay > 0:
            time.sleep(delay)

    result["github_recon"].update({
        "dorks": len(dorks), "hits": hits_total, "findings": findings,
        "rate_limited": rate_limited,
    })
    note = " (rate-limited, partial)" if rate_limited else ""
    print(f"[✓][GithubRecon] {domain}: {len(dorks)} dorks, {hits_total} hits, "
          f"{len(findings)} secret/lead finding(s){note}")

    if save_output and domain:
        _save(result, domain)
    return result


def _save(result: dict, domain: str) -> str:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    filepath = OUTPUT_DIR / f"github_recon_{domain}.json"
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"[✓][GithubRecon] Report saved to: {filepath}")
    return str(filepath)


def main():
    parser = argparse.ArgumentParser(
        description="GitHub code-search recon for leaked secrets referencing a target domain.")
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--org", default="", help="GitHub org name (defaults to the domain's first label)")
    parser.add_argument("--extra", nargs="*", default=None, help="Extra search terms to pair with the domain")
    parser.add_argument("--token", default=None, help="GitHub PAT (else GITHUB_TOKEN / BBH_GITHUB_TOKEN env)")
    parser.add_argument("--max-dorks", type=int, default=14, help="Max dork queries to run")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    run_github_recon(args.domain, org=args.org, extra_terms=args.extra, token=args.token,
                     max_dorks=args.max_dorks, save_output=not args.no_save)


if __name__ == "__main__":
    main()
