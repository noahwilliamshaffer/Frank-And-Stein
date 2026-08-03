"""
Recon Module - Cloud Provider + Object-Storage Fingerprinting

Identifies AWS / Azure / GCP / Cloudflare / Fastly from HTTP response headers, CNAMEs,
and IP-org hints, and recognizes public object-storage URLs (S3 / Azure Blob / GCS / R2).
The fingerprint tables are pure and deterministic; the optional runner performs a single
read-only HTTP request and a CNAME lookup to collect the signals. No cloud API calls and
no credentials are ever used - the module only classifies signals a normal client sees.

Ported into the RedAmon recon pipeline from the eBruno-Sec/MISC "apolaki" agent
(agent/cloud_intel.py). The apolaki graph-ingest helper was dropped in favour of the
standard recon JSON-report output.
"""

import re
import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "output"

# response-header substrings that identify a provider (checked case-insensitively as "k: v")
_HEADER_SIGNS = [
    ("aws", ("x-amz-", "x-amzn-", "server: amazons3", "x-amz-request-id", "x-amz-cf-id")),
    ("cloudflare", ("cf-ray", "cf-cache-status", "server: cloudflare")),
    ("azure", ("x-azure-", "x-ms-request-id", "x-msedge-ref", "server: microsoft-azure")),
    ("gcp", ("x-goog-", "server: gse", "via: 1.1 google", "x-cloud-trace-context")),
    ("fastly", ("x-served-by", "x-fastly-request-id")),
]

# CNAME / IP-org substrings that identify a provider
_CNAME_SIGNS = [
    ("aws", ("amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "awsglobalaccelerator.com", "amazon")),
    ("azure", ("azurewebsites.net", "azureedge.net", "blob.core.windows.net", "cloudapp.azure.com",
               "trafficmanager.net", "microsoft")),
    ("gcp", ("googleusercontent.com", "appspot.com", "storage.googleapis.com", "run.app", "google")),
    ("cloudflare", ("cloudflare.net", "cdn.cloudflare.net", "cloudflare")),
]

# public object-storage URL shapes
_STORAGE_RX = re.compile(
    r"(?:https?://)?("
    r"[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.amazonaws\.com"      # bucket.s3-region.amazonaws.com
    r"|[a-z0-9.-]+\.s3\.amazonaws\.com"                    # bucket.s3.amazonaws.com
    r"|s3[.-][a-z0-9-]*\.amazonaws\.com/[a-z0-9._-]+"      # s3.amazonaws.com/bucket
    r"|[a-z0-9-]+\.blob\.core\.windows\.net"               # account.blob.core.windows.net
    r"|storage\.googleapis\.com/[a-z0-9._-]+"              # GCS
    r"|[a-z0-9.-]+\.r2\.cloudflarestorage\.com"            # Cloudflare R2
    r")", re.I)

_PROVIDERS = {"aws", "azure", "gcp", "cloudflare", "fastly"}


def fingerprint_provider(headers: dict = None, cname: str = "", ip_org: str = "") -> str:
    """Best cloud-provider guess from headers (strongest), then CNAME / IP-org. 'unknown' if none."""
    blob = " ".join("%s: %s" % (str(k).lower(), str(v).lower()) for k, v in (headers or {}).items())
    for prov, signs in _HEADER_SIGNS:
        if any(s in blob for s in signs):
            return prov
    low = (cname or "").lower() + " " + (ip_org or "").lower()
    for prov, signs in _CNAME_SIGNS:
        if any(s in low for s in signs):
            return prov
    return "unknown"


def storage_bucket(url: str) -> str:
    """Return the public object-storage host/path if the URL is one (S3/Blob/GCS/R2), else None."""
    m = _STORAGE_RX.search(url or "")
    return m.group(1) if m else None


def analyze(url: str = "", headers: dict = None, cname: str = "", ip_org: str = "") -> dict:
    """One deterministic cloud verdict for a host: {provider, is_cloud, storage_bucket, signals}."""
    provider = fingerprint_provider(headers, cname, ip_org)
    bucket = storage_bucket(url) or storage_bucket(cname)
    return {"provider": provider, "is_cloud": provider in _PROVIDERS or bool(bucket),
            "storage_bucket": bucket,
            "signals": [s for s in ("headers" if headers else "", "cname" if cname else "") if s]}


def storage_exposure(status, body: str = "") -> tuple:
    """Deterministic public-storage-listing oracle: a 200 carrying a bucket-listing XML signature
    (S3 ListBucketResult / Azure EnumerationResults / GCS) means the bucket is publicly LISTABLE
    without auth. Returns (exposed, evidence). Read-only signal - no credentials, no writes."""
    try:
        code = int(status or 0)
    except Exception:
        code = 0
    if code != 200:
        return False, ""
    b = (body or "")[:4000]
    for sig in ("<ListBucketResult", "<EnumerationResults", "<Contents>", "<Blob>", "<Blob "):
        if sig in b:
            return True, "public bucket-listing signature '%s' returned with HTTP 200 (no auth)" % sig
    return False, ""


# ── live signal collection (optional; read-only) ─────────────────
def _clean_host(target: str) -> str:
    t = re.sub(r"^\w+://", "", (target or "").strip()).split("/")[0]
    return t.split(":")[0].lstrip("*.").lower()


def _resolve_cname(host: str) -> str:
    """Best-effort CNAME lookup (dnspython). Empty string on failure."""
    try:
        import dns.resolver
        ans = dns.resolver.resolve(host, "CNAME")
        return str(ans[0].target).rstrip(".") if ans else ""
    except Exception:
        return ""


def _fetch_headers(host: str, timeout: int = 12) -> tuple:
    """Single read-only GET (https then http) to collect response headers + body sample."""
    try:
        import requests
    except Exception:
        return {}, 0, ""
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}", timeout=timeout, allow_redirects=True,
                             verify=False, headers={"User-Agent": "RedAmon-CloudIntel/1.0"})
            body = ""
            try:
                body = r.text[:4000]
            except Exception:
                body = ""
            return dict(r.headers), r.status_code, body
        except Exception:
            continue
    return {}, 0, ""


def run_cloud_intel(target: str, save_output: bool = True, probe: bool = True,
                    settings: Optional[dict] = None) -> dict:
    """
    Fingerprint the cloud provider + object storage for a target.

    Args:
        target: Domain / URL / host.
        save_output: Write JSON report to the output folder.
        probe: If True, perform one read-only HTTP request + CNAME lookup to gather signals.
               If False, only static URL-shape analysis is done.
        settings: Settings dict from project_settings.get_settings() (optional).
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings(
                "CloudIntel", settings, keys=[],
                extra_lines=[f"Probe (single read-only request): {probe}"],
            )
        except Exception:
            pass

    host = _clean_host(target)
    headers, status, body, cname = {}, 0, "", ""
    if probe and host:
        headers, status, body = _fetch_headers(host)
        cname = _resolve_cname(host)

    verdict = analyze(url=target, headers=headers, cname=cname)
    exposed, evidence = storage_exposure(status, body) if verdict.get("storage_bucket") else (False, "")

    result = {
        "metadata": {
            "scan_type": "cloud_intel",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": host,
            "probed": bool(probe and host),
        },
        "cloud_data": {
            "provider": verdict["provider"],
            "is_cloud": verdict["is_cloud"],
            "storage_bucket": verdict["storage_bucket"],
            "storage_publicly_listable": exposed,
            "storage_evidence": evidence,
            "cname": cname,
            "http_status": status,
            "signals": verdict["signals"],
        },
    }

    if verdict["is_cloud"]:
        bkt = f", storage bucket: {verdict['storage_bucket']}" if verdict["storage_bucket"] else ""
        print(f"[✓][CloudIntel] {host} -> provider: {verdict['provider']}{bkt}")
        if exposed:
            print(f"[!][CloudIntel] Public bucket listing detected: {evidence}")
    else:
        print(f"[✓][CloudIntel] {host} -> no cloud provider fingerprinted")

    if save_output and host:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        filepath = OUTPUT_DIR / f"cloud_intel_{host}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][CloudIntel] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Cloud provider + object-storage fingerprinting.")
    parser.add_argument("target", help="Domain / URL / host (e.g. example.com)")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    parser.add_argument("--no-probe", action="store_true",
                        help="Do not perform any network request (static URL-shape analysis only)")
    args = parser.parse_args()
    run_cloud_intel(args.target, save_output=not args.no_save, probe=not args.no_probe)


if __name__ == "__main__":
    main()
