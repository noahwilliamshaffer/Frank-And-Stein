"""
Partial-recon wrappers for the passive-intelligence modules ported from the
eBruno-Sec/MISC "apolaki" agent:

  - run_dorks           -> main_recon_modules/dorks.py         (Dorks)
  - run_cloud_intel     -> main_recon_modules/cloud_intel.py   (CloudIntel)
  - run_dns_intel       -> main_recon_modules/dns_intel.py     (DnsIntel)
  - run_github_recon    -> main_recon_modules/github_recon.py  (GithubRecon)

These are passive / read-only recon signals. Unlike the active scanners, their output
shapes are not modelled by the existing Neo4j graph-builders, so each wrapper runs the
underlying tool and persists a structured JSON report to the module's output folder
(the same run_* functions the full pipeline can call directly). Config is passed via the
PARTIAL_RECON_CONFIG JSON file, exactly like the other partial tools.
"""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def _load_settings() -> dict:
    """Best-effort settings load (partial runs may execute outside the full app)."""
    try:
        from recon.project_settings import get_settings
        return get_settings()
    except Exception as e:
        print(f"[!][Partial Recon] Could not load project settings ({e}); using defaults")
        return {}


def _target(config: dict) -> str:
    return config.get("domain") or config.get("target") or ""


def _banner(title: str, target: str) -> None:
    print(f"\n{'=' * 50}")
    print(f"[*][Partial Recon] {title}")
    print(f"[*][Partial Recon] Target: {target}")
    print(f"{'=' * 50}\n")


def run_dorks(config: dict) -> None:
    """Generate passive search-operator dork queries for the target (offline)."""
    from recon.main_recon_modules.dorks import run_dork_generation
    target = _target(config)
    _banner("Passive Dork Generation", target)
    settings = _load_settings()
    run_dork_generation(target, save_output=True, settings=settings)
    print("\n[+][Partial Recon] Dork generation completed successfully")


def run_cloud_intel(config: dict) -> None:
    """Fingerprint the cloud provider + object storage for the target."""
    from recon.main_recon_modules.cloud_intel import run_cloud_intel as _run
    target = _target(config)
    _banner("Cloud Provider / Storage Fingerprinting", target)
    settings = _load_settings()
    probe = config.get("probe", True)
    _run(target, save_output=True, probe=probe, settings=settings)
    print("\n[+][Partial Recon] Cloud intel completed successfully")


def run_dns_intel(config: dict) -> None:
    """Collect passive DNS intelligence (SPF/DMARC/CAA/vendors/ASN) for the target."""
    from recon.main_recon_modules.dns_intel import run_dns_intel as _run
    target = _target(config)
    _banner("Passive DNS Intelligence", target)
    settings = _load_settings()
    _run(target, save_output=True, settings=settings)
    print("\n[+][Partial Recon] DNS intel completed successfully")


def run_github_recon(config: dict) -> None:
    """Search public GitHub for files referencing the target and scan for leaked secrets."""
    from recon.main_recon_modules.github_recon import run_github_recon as _run
    target = _target(config)
    _banner("GitHub Code-Search Recon", target)
    settings = _load_settings()
    _run(
        target,
        org=config.get("org", ""),
        extra_terms=config.get("extra_terms"),
        token=config.get("github_token") or os.getenv("GITHUB_TOKEN"),
        max_dorks=int(config.get("max_dorks", 14)),
        save_output=True,
        settings=settings,
    )
    print("\n[+][Partial Recon] GitHub recon completed successfully")


def run_dependency_intel(config: dict) -> None:
    """Fingerprint served JS libraries for the target and map versions to known CVEs."""
    from recon.main_recon_modules.dependency_intel import run_dependency_intel as _run
    target = _target(config)
    _banner("Dependency (SCA) Intelligence", target)
    settings = _load_settings()
    _run(target, js_urls=config.get("js_urls"), save_output=True, settings=settings)
    print("\n[+][Partial Recon] Dependency intel completed successfully")


def run_sourcemap_intel(config: dict) -> None:
    """Discover and analyse source maps for the target's served JS bundles."""
    from recon.main_recon_modules.sourcemap_intel import run_sourcemap_intel as _run
    target = _target(config)
    _banner("Source-Map Discovery + Analysis", target)
    settings = _load_settings()
    _run(target, js_urls=config.get("js_urls"), save_output=True, settings=settings)
    print("\n[+][Partial Recon] Source-map intel completed successfully")


def run_exposure_scan(config: dict) -> None:
    """Probe the target for exposed high-value files and browsable directories (active)."""
    from recon.main_recon_modules.exposure_scan import run_exposure_scan as _run
    target = _target(config)
    _banner("Exposed-File / Info-Disclosure Scan", target)
    settings = _load_settings()
    _run(target, harvest=config.get("harvest", True), save_output=True, settings=settings)
    print("\n[+][Partial Recon] Exposure scan completed successfully")


def run_fingerprint_scan(config: dict) -> None:
    """Fingerprint the target's tech stack from a single HTTP response."""
    from recon.main_recon_modules.fingerprint_scan import run_fingerprint_scan as _run
    target = _target(config)
    _banner("Tech-Stack Fingerprint", target)
    settings = _load_settings()
    _run(target, save_output=True, settings=settings)
    print("\n[+][Partial Recon] Fingerprint completed successfully")


def run_playbook(config: dict) -> None:
    """Build an advisory rule-based test playbook for the target's attack surface."""
    from recon.main_recon_modules.playbook import run_playbook as _run
    target = _target(config)
    _banner("Advisory Test-Playbook (Round Table)", target)
    settings = _load_settings()
    _run(target, recon=config.get("recon"), combined_result=config.get("combined_result"),
         save_output=True, settings=settings)
    print("\n[+][Partial Recon] Playbook completed successfully")


def run_cloud_iam(config: dict) -> None:
    """Analyze a supplied IaC document for cloud IAM misconfiguration (offline)."""
    from recon.main_recon_modules.cloud_iam import run_cloud_iam as _run
    _banner("Cloud IAM Analysis (IaC)", config.get("provider", "aws"))
    settings = _load_settings()
    _run(
        iac_doc=config.get("iac") or config.get("iac_doc"),
        iac_path=config.get("iac_path"),
        provider=config.get("provider", "aws"),
        save_output=True,
        settings=settings,
    )
    print("\n[+][Partial Recon] Cloud IAM analysis completed successfully")
