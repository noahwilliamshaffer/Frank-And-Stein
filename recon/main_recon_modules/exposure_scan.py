"""
Recon Module - Information-Disclosure / Exposed-File Detection

Probes a curated set of high-value files that leak source, secrets, or internal detail:
version-control directories (.git/.svn), environment/config files (.env, wp-config
backups, .aws/credentials), server diagnostics (phpinfo, server-status), credential
stores (.htpasswd), and database dumps.

The point of difference from generic content discovery: each check has a strong CONTENT
validator (a signature a genuinely-exposed file carries), so a catch-all SPA that answers
200 for everything cannot produce a false positive — the signature (`[core]` for a git
config, `KEY=value` for a dotenv, `Bud1` for a .DS_Store) has to actually be in the body.
A confirmed .git/HEAD or .git/config additionally yields a "source recoverable" escalation.

Also harvests browsable directory listings (uploads/backup folders) for sensitive files,
including a poison-null-byte extension-bypass for files a naive allowlist blocks.

The checks, signatures, and parsers are pure/deterministic; the runner performs the
scope-limited, read-only HTTP requests. Ported into the RedAmon recon pipeline from the
eBruno-Sec/MISC "apolaki" agent (agent/exposure_tool.py, from Bug Bounty Bootcamp Ch 21).
All requests are read-only GETs against the authorized target; nothing is written.
"""

import re
import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

OUTPUT_DIR = Path(__file__).parent / "output"

# family -> CWE for the finding
_CWE = {"git_exposure": "CWE-527", "config_exposure": "CWE-538", "info_disclosure": "CWE-200",
        "credential_exposure": "CWE-538", "backup_exposure": "CWE-530"}

# Each check: path, human name, severity, family, and content signatures (the body must
# match at least one). Signatures are chosen to be absent from normal HTML/JSON pages.
EXPOSURE_CHECKS = [
    {"path": ".git/HEAD", "name": "Exposed .git/HEAD", "severity": "high", "family": "git_exposure",
     "sig": [r"^\s*ref:\s*refs/(?:heads|tags)/"]},
    {"path": ".git/config", "name": "Exposed .git/config", "severity": "high", "family": "git_exposure",
     "sig": [r"\[core\]", r"\[remote\s", r"\[branch\s"]},
    {"path": ".git/logs/HEAD", "name": "Exposed .git/logs/HEAD", "severity": "high", "family": "git_exposure",
     "sig": [r"[0-9a-f]{40}\s+[0-9a-f]{40}\s"]},
    {"path": ".svn/entries", "name": "Exposed .svn/entries", "severity": "high", "family": "git_exposure",
     "sig": [r"svn://", r"has-props", r"^\d+\s*\ndir"]},
    {"path": ".env", "name": "Exposed .env file", "severity": "critical", "family": "config_exposure",
     "sig": [r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=", r"APP_KEY\s*=", r"DB_PASSWORD\s*=", r"SECRET"]},
    {"path": "wp-config.php.bak", "name": "Exposed wp-config backup", "severity": "critical", "family": "backup_exposure",
     "sig": [r"DB_PASSWORD", r"DB_NAME", r"AUTH_KEY", r"\$table_prefix"]},
    {"path": "config.php.bak", "name": "Exposed PHP config backup", "severity": "high", "family": "backup_exposure",
     "sig": [r"<\?php", r"password", r"mysqli?_connect"]},
    {"path": ".aws/credentials", "name": "Exposed AWS credentials", "severity": "critical", "family": "credential_exposure",
     "sig": [r"aws_access_key_id", r"aws_secret_access_key"]},
    {"path": ".htpasswd", "name": "Exposed .htpasswd", "severity": "high", "family": "credential_exposure",
     "sig": [r":\$apr1\$", r":\$2[aby]\$", r":\{SHA\}", r":\$6\$"]},
    {"path": "phpinfo.php", "name": "Exposed phpinfo()", "severity": "medium", "family": "info_disclosure",
     "sig": [r"phpinfo\(\)", r">PHP Version\s*<", r"php\.ini"]},
    {"path": "server-status", "name": "Exposed Apache server-status", "severity": "medium", "family": "info_disclosure",
     "sig": [r"Apache Server Status", r"Server uptime", r"requests/sec"]},
    {"path": "backup.sql", "name": "Exposed SQL dump", "severity": "high", "family": "backup_exposure",
     "sig": [r"INSERT INTO", r"CREATE TABLE", r"-- MySQL dump", r"DROP TABLE IF EXISTS"]},
    {"path": ".DS_Store", "name": "Exposed .DS_Store", "severity": "low", "family": "info_disclosure",
     "sig": [r"Bud1"]},
    {"path": "docker-compose.yml", "name": "Exposed docker-compose.yml", "severity": "low", "family": "info_disclosure",
     "sig": [r"(?m)^services:", r"(?m)^\s+image:\s", r"(?m)^version:\s"]},
    {"path": ".git/index", "name": "Exposed .git/index", "severity": "high", "family": "git_exposure",
     "sig": [r"^DIRC"]},
]


def paths() -> list:
    return [c["path"] for c in EXPOSURE_CHECKS]


def _matches(sigs: list, body: str) -> str:
    for s in sigs:
        if re.search(s, body or "", re.I | re.M):
            return s
    return ""


def classify(check: dict, status: int, body: str, content_type: str = "",
             baseline_body: str = ""):
    """Return a finding when a check's file is genuinely exposed.

    Requires a 2xx status, a signature match in the body, and — as a guard against
    catch-all 200 pages — a body that differs from the not-found baseline."""
    if not (200 <= (status or 0) < 300):
        return None
    if baseline_body and (body or "") == baseline_body:
        return None
    matched = _matches(check["sig"], body or "")
    if not matched:
        return None
    return exposure_finding(check, matched)


def exposure_finding(check: dict, matched: str) -> dict:
    fam = check["family"]
    return {
        "title": check["name"], "severity": check["severity"],
        "target": check["path"],   # runner fills the absolute URL
        "description": (f"{check['name']} is publicly readable and its content matches the expected signature "
                        f"(/{check['path']}). This leaks {'source and history' if fam == 'git_exposure' else 'sensitive configuration/credentials' if fam in ('config_exposure', 'credential_exposure', 'backup_exposure') else 'internal information'}."),
        "impact": ("Recover application source and secrets" if fam in ("git_exposure", "backup_exposure")
                   else "Disclose credentials / secret keys enabling further compromise" if fam in ("config_exposure", "credential_exposure")
                   else "Leak internal configuration/version detail useful for further attacks"),
        "reproduction_steps": [f"Request /{check['path']}",
                               f"Observe the exposed content (signature '{matched}' present)"],
        "evidence": f"signature: {matched}", "cwe": _CWE.get(fam, "CWE-200"),
        "family": fam, "tags": ["information-disclosure", fam.replace("_", "-")], "confidence": "confirmed",
    }


def git_reconstruct_finding(confirmed_git: list) -> dict:
    files = ", ".join(sorted({c for c in confirmed_git}))
    return {
        "title": "Exposed .git repository — full source recoverable", "severity": "high",
        "target": ".git/",
        "description": (f"A browsable .git directory is exposed ({files}). With .git/config/HEAD/index readable, the "
                        "entire repository — source code, history, and any committed secrets — can be reconstructed "
                        "with git-dumper or by walking the object store."),
        "impact": "Full source-code and commit-history disclosure, including secrets ever committed.",
        "reproduction_steps": ["Confirm /.git/HEAD and /.git/config are readable",
                               "Run git-dumper (or fetch .git/index + objects) to reconstruct the repo",
                               "grep the history for credentials/keys"],
        "evidence": f"exposed: {files}", "cwe": "CWE-527", "family": "git_exposure",
        "tags": ["information-disclosure", "git-exposure", "source-disclosure"], "confidence": "confirmed",
    }


# ── Exposed-directory harvest + poison-null-byte bypass ──────────────────────────
DIR_CANDIDATES = ["ftp", "uploads", "upload", "files", "file", "backup", "backups",
                  "download", "downloads", "data", "public", "static", "encryptionkeys",
                  "attachments", "documents", "media"]

_HARVEST_EXT = (".bak", ".old", ".backup", ".zip", ".tar", ".gz", ".sql", ".db", ".sqlite",
                ".kdbx", ".pyc", ".key", ".pem", ".p12", ".pfx", ".yml", ".yaml", ".md",
                ".conf", ".config", ".ini", ".env", ".json", ".log", ".gg", ".txt", ".csv")
_NULLBYTE_APPEND = (".md", ".txt", ".pdf")
_HREF = re.compile(r'href=["\']([^"\']+)["\']', re.I)


def looks_like_listing(html: str) -> bool:
    """Heuristic: does this HTML look like a browsable directory index (file links)?"""
    if not html:
        return False
    if re.search(r"index of\s*/|directory listing", html, re.I):
        return True
    files = [h for h in _HREF.findall(html) if "." in h.rsplit("/", 1)[-1]]
    return len(files) >= 3


def parse_listing(html: str) -> list:
    """Extract file paths (with extensions) from a directory-index page."""
    out, seen = [], set()
    for h in _HREF.findall(html or ""):
        h = h.strip()
        if h.startswith(("http://", "https://", "mailto:", "#", "?", "..")):
            continue
        leaf = h.rsplit("/", 1)[-1]
        if "." not in leaf or leaf in (".", ".."):
            continue
        p = h.lstrip("/")
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out[:100]


def nullbyte_variants(path: str) -> list:
    """Poison-null-byte bypass candidates for a blocked file: append an allowlisted
    extension after an encoded null byte so the filter sees `.md` but the OS opens the
    real file. Tries the double-encoded (%2500) and single (%00) forms."""
    out = []
    for enc in ("%2500", "%00"):
        for ext in _NULLBYTE_APPEND:
            out.append(path + enc + ext)
    return out


def is_harvestable(path: str) -> bool:
    leaf = path.rsplit("/", 1)[-1].lower()
    return leaf.endswith(_HARVEST_EXT)


_SENSITIVE_SIG = re.compile(
    r"confidential|do not distribute|BEGIN (?:RSA|EC|OPENSSH|PRIVATE)|password|passwd|"
    r"secret|api[_-]?key|\"name\":\s*\"|coupon|salary|acquisition|kdbx|private key|"
    r"aws_access_key|-----BEGIN", re.I)


def harvest_finding(url: str, path: str, via_nullbyte: bool, snippet: str) -> dict:
    how = "a poison-null-byte extension bypass" if via_nullbyte else "direct request"
    return {
        "title": f"Exposed sensitive file: {path.rsplit('/', 1)[-1]}"
                 + (" (null-byte bypass)" if via_nullbyte else ""),
        "severity": "high", "target": url, "family": "backup_exposure",
        "description": (f"A sensitive file in a browsable directory was retrieved via {how}. "
                        "Exposed backup/source/key/document files leak confidential data and "
                        "often credentials or source history."),
        "impact": "Disclosure of confidential documents, source backups, or secret keys.",
        "reproduction_steps": [f"Request {url}", "Observe the sensitive file content is served"]
                              + (["(the plain path is blocked; the null byte defeats the extension allowlist)"]
                                 if via_nullbyte else []),
        "evidence": (snippet or "")[:300], "cwe": "CWE-552",
        "family": "backup_exposure", "tags": ["information-disclosure", "exposed-file"]
                  + (["poison-null-byte"] if via_nullbyte else []),
        "confidence": "confirmed",
    }


# ── scope-limited, read-only transport (runner) ──────────────────────────────
def _base_url(target: str) -> str:
    t = (target or "").strip()
    if not re.match(r"^\w+://", t):
        t = "https://" + t
    return t.rstrip("/") + "/"


def _get(url: str, timeout: int = 12):
    """Read-only GET → (status, body, content_type). (0, '', '') on failure."""
    try:
        import requests
    except Exception:
        return 0, "", ""
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=False, verify=False,
                         headers={"User-Agent": "RedAmon-Exposure/1.0"})
        body = ""
        try:
            body = r.text[:20000]
        except Exception:
            body = ""
        return r.status_code, body, r.headers.get("Content-Type", "")
    except Exception:
        return 0, "", ""


def run_exposure_scan(target: str, harvest: bool = True, save_output: bool = True,
                      settings: Optional[dict] = None) -> dict:
    """
    Probe the target for exposed high-value files and browsable directories.

    Args:
        target: Domain / URL / host.
        harvest: Also crawl candidate directories for a listing and harvest sensitive files.
        save_output: Write JSON report to the output folder.
        settings: Settings dict from project_settings.get_settings() (optional).
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings("Exposure", settings, keys=[],
                                     extra_lines=[f"Directory harvest: {harvest}",
                                                  "Mode: read-only GET, content-validated (no exploitation)"])
        except Exception:
            pass

    base = _base_url(target)
    host = urlparse(base).netloc

    # not-found baseline to defeat catch-all 200 SPAs
    import uuid
    bstatus, baseline_body, _ = _get(base + "redamon-404-" + uuid.uuid4().hex[:8])
    baseline = baseline_body if 200 <= (bstatus or 0) < 300 else ""

    findings, confirmed_git = [], []
    for check in EXPOSURE_CHECKS:
        status, body, ctype = _get(base + check["path"])
        f = classify(check, status, body, ctype, baseline)
        if f:
            f["target"] = base + check["path"]
            findings.append(f)
            if check["family"] == "git_exposure":
                confirmed_git.append(check["path"])

    if len([c for c in confirmed_git if c in (".git/HEAD", ".git/config", ".git/index")]) >= 2:
        findings.append(git_reconstruct_finding(confirmed_git))

    harvested = []
    if harvest:
        for d in DIR_CANDIDATES:
            dir_url = base + d + "/"
            status, body, _ = _get(dir_url)
            if not (200 <= (status or 0) < 300) or not looks_like_listing(body):
                continue
            for rel in parse_listing(body):
                if not is_harvestable(rel):
                    continue
                file_url = dir_url + rel.split("/")[-1]
                fstatus, fbody, _ = _get(file_url)
                if 200 <= (fstatus or 0) < 300 and _SENSITIVE_SIG.search(fbody or ""):
                    fnd = harvest_finding(file_url, rel, False, fbody)
                    findings.append(fnd)
                    harvested.append(file_url)
                elif fstatus == 403:
                    # try a bounded poison-null-byte bypass for a blocked file
                    for cand in nullbyte_variants(dir_url + rel.split("/")[-1])[:4]:
                        ns, nb, _ = _get(cand)
                        if 200 <= (ns or 0) < 300 and _SENSITIVE_SIG.search(nb or ""):
                            findings.append(harvest_finding(cand, rel, True, nb))
                            harvested.append(cand)
                            break

    result = {
        "metadata": {
            "scan_type": "exposure_scan",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": host,
            "checks_run": len(EXPOSURE_CHECKS),
            "harvest": bool(harvest),
        },
        "exposure_scan": {
            "findings": findings,
            "finding_count": len(findings),
            "confirmed_git_files": confirmed_git,
            "harvested_files": harvested,
        },
    }

    print(f"[✓][Exposure] {host}: {len(EXPOSURE_CHECKS)} checks, {len(findings)} exposure finding(s)")
    for f in findings:
        print(f"    [{f['severity'].upper()}] {f['title']}")

    if save_output and host:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        filepath = OUTPUT_DIR / f"exposure_scan_{host}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][Exposure] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Content-validated exposed-file / info-disclosure detection.")
    parser.add_argument("target", help="Domain / URL / host (e.g. example.com)")
    parser.add_argument("--no-harvest", action="store_true", help="Skip directory-listing harvest")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    run_exposure_scan(args.target, harvest=not args.no_harvest, save_output=not args.no_save)


if __name__ == "__main__":
    main()
