"""
Recon Module - Advisory Test-Playbook Engine (Round Table)

For every attack surface the recon phase uncovers, emit a structured *test playbook* a
human pentester can execute by hand — what to test, where, how (ordered steps), recommended
payloads, confidence, tools, step-by-step cURL, and WSTG/PortSwigger references. It is 100%
rule-based (no AI, no exploitation), distilled from OWASP WSTG, the PortSwigger Web Security
Academy, and PayloadsAllTheThings — a perfect fit for GungnirPT's "the AI suggests and
explains; it never takes dangerous action" posture.

The rule engine itself is ported verbatim from the eBruno-Sec/MISC "apolaki" agent
(agent/guidance.py + agent/remediation.py, the brain of Round Table) into
main_recon_modules/playbook_engine.py + main_recon_modules/playbook_remediation.py (kept in
this light package so the engine imports without the heavier recon.helpers dependencies).
This module is the pipeline adapter + runner: it shapes RedAmon recon output (or live DNS
signals for a bare domain) into the engine's recon-context, runs it, and saves the playbook.
"""

import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path

OUTPUT_DIR = Path(__file__).parent / "output"


def _clean_domain(target: str) -> str:
    import re
    t = re.sub(r"^\w+://", "", (target or "").strip()).split("/")[0]
    return t.split(":")[0].lstrip("*.").lower()


def _first(d: dict, *paths):
    """Return the first non-empty value found at any of the given nested key-paths."""
    for path in paths:
        cur = d
        ok = True
        for k in path:
            if isinstance(cur, dict) and k in cur:
                cur = cur[k]
            else:
                ok = False
                break
        if ok and cur:
            return cur
    return None


def build_recon_context(combined_result: dict, target: str = "") -> dict:
    """
    Best-effort adapter: shape RedAmon recon output into the playbook engine's recon
    context. Defensive — unmapped signals stay empty and the corresponding rules simply
    emit nothing (the engine tolerates a partial context). Only populates `email`/`caa`
    when the data is actually present, so it never invents a "missing SPF/DMARC" card.
    """
    cr = combined_result or {}
    domain = _clean_domain(target) or _clean_domain(str(_first(cr, ["metadata", "target_domain"],
                                                               ["target"], ["domain"]) or ""))
    ctx: dict = {"target": domain, "domain": domain}

    # email (SPF/DMARC) + CAA — from the ported dns_intel result if present
    email = _first(cr, ["dns_intel", "dns_intel", "email"], ["dns_intel", "email"], ["email"])
    if isinstance(email, dict):
        ctx["email"] = {"spf": email.get("spf", ""), "dmarc": email.get("dmarc", "")}
    caa = _first(cr, ["dns_intel", "dns_intel", "caa_records"], ["dns_intel", "caa_records"], ["caa_records"])
    if caa is not None:
        ctx["caa_records"] = caa

    # nuclei findings
    nuclei = _first(cr, ["nuclei"], ["vuln_scan", "nuclei"], ["vulnerabilities", "nuclei"])
    if isinstance(nuclei, list):
        ctx["nuclei"] = nuclei

    # subdomain-takeover candidates
    tk = _first(cr, ["takeover_candidates"], ["subdomain_takeover", "candidates"],
                ["subdomain_takeover", "findings"])
    if isinstance(tk, list):
        ctx["takeover_candidates"] = tk

    # discovered urls / live hosts / nmap / http (pass through when present)
    for key, paths in (
        ("urls", (["urls"], ["resource_enum", "urls"])),
        ("live_hosts", (["live_hosts"], ["http_probe", "live_hosts"])),
        ("nmap", (["nmap"], ["nmap_scan", "results"])),
        ("http", (["http"], ["http_probe", "results"])),
        ("dir_bust", (["dir_bust"], ["resource_enum", "ffuf"])),
    ):
        v = _first(cr, *paths)
        if v is not None:
            ctx[key] = v
    return ctx


def _gather_domain_signals(domain: str) -> dict:
    """For a bare-domain run with no recon context, gather the accurate domain-level
    signals (SPF/DMARC + CAA) via the ported dns_intel so the email/CAA cards are real,
    not assumed. Everything requiring full recon (nuclei/urls/params) stays empty."""
    ctx = {"target": domain, "domain": domain}
    try:
        from recon.main_recon_modules.dns_intel import gather_dns
        dns = gather_dns(domain)
        ctx["email"] = dns.get("email", {})
        ctx["caa_records"] = dns.get("caa_records", [])
    except Exception:
        pass
    return ctx


def run_playbook(target: str = "", recon: Optional[dict] = None,
                 combined_result: Optional[dict] = None, save_output: bool = True,
                 settings: Optional[dict] = None) -> dict:
    """
    Build a structured test playbook for the target's attack surface.

    Resolution order for the recon context:
      1. explicit `recon` dict (already in engine shape) — fully accurate,
      2. `combined_result` from the pipeline — mapped via build_recon_context,
      3. bare `target` — accurate domain-level signals gathered via dns_intel.
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings("Playbook", settings, keys=[],
                                     extra_lines=["Mode: 100% rule-based advisory (no exploitation)"])
        except Exception:
            pass

    from recon.main_recon_modules import playbook_engine as engine

    if recon is not None:
        ctx = recon
    elif combined_result is not None:
        ctx = build_recon_context(combined_result, target)
    else:
        ctx = _gather_domain_signals(_clean_domain(target))

    domain = ctx.get("domain") or ctx.get("target") or _clean_domain(target)

    guidance = engine.build_guidance(ctx)
    consolidated = engine.consolidate(guidance)
    stats = engine.guidance_stats(guidance)

    result = {
        "metadata": {
            "scan_type": "playbook",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": domain,
        },
        "playbook": {
            "cards": guidance,
            "consolidated": consolidated,
            "stats": stats,
            "card_count": len(guidance),
        },
    }

    print(f"[✓][Playbook] {domain}: {len(guidance)} test-playbook card(s) "
          f"({len(consolidated)} consolidated)")
    for c in consolidated[:10]:
        print(f"    [{c.get('severity', 'INFO')}] {c.get('title', '')}")

    if save_output and domain:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        filepath = OUTPUT_DIR / f"playbook_{domain}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][Playbook] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Advisory rule-based test-playbook engine (Round Table). No exploitation.")
    parser.add_argument("target", help="Target domain (e.g. example.com)")
    parser.add_argument("--recon-file", default=None,
                        help="Path to a JSON recon-context file (engine shape); else domain signals are gathered")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    recon = None
    if args.recon_file:
        try:
            with open(args.recon_file, "r", encoding="utf-8") as fh:
                recon = json.load(fh)
        except Exception as e:
            print(f"[!][Playbook] Could not read recon file: {e}")
    run_playbook(args.target, recon=recon, save_output=not args.no_save)


if __name__ == "__main__":
    main()
