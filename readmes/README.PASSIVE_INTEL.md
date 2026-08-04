# Passive-Intelligence Recon Modules

Four passive / read-only reconnaissance modules ported into the RedAmon recon pipeline
from the [`eBruno-Sec/MISC`](https://github.com/eBruno-Sec/MISC) **apolaki** autonomous
pentesting agent. They add recon capabilities the base pipeline did not have, following
the same module conventions as the rest of `recon/main_recon_modules/` (a `run_*` entry
function, a `settings` parameter, JSON reports written to `output/`, and a standalone
CLI).

All four are **passive against the target**: `dorks` performs no network I/O at all;
`dns_intel` resolves only over DNS-over-HTTPS; `cloud_intel` makes at most one read-only
HTTP request; `github_recon` queries `github.com` (never the target) and redacts any
secret samples it surfaces. Use them only against authorized scope.

| Module | tool_id | Network | What it adds over the base pipeline |
|---|---|---|---|
| `dorks.py` | `Dorks` | none (offline) | Scoped search-operator query generation (no equivalent existed) |
| `cloud_intel.py` | `CloudIntel` | 1 read-only HTTP + CNAME | Cloud provider + public object-storage fingerprinting (base had only CDN ranges / takeover) |
| `dns_intel.py` | `DnsIntel` | DoH only | SaaS-vendor fingerprints, CAA/MX/NS, SPF/DMARC policy, ASN/BGP range (base only flagged *missing* SPF/DMARC) |
| `github_recon.py` | `GithubRecon` | github.com code search | Broad leaked-secret discovery across all public GitHub (distinct from `github_secret_hunt`, which deep-scans one known org) |
| `dependency_intel.py` | `DependencyIntel` | read-only GET of served JS | SCA: fingerprint served JS libraries by exact version → map to known CVEs (guardrailed: no version ⇒ no CVE; capped at MEDIUM until reachability proven) |
| `sourcemap_intel.py` | `SourceMap` | read-only GET of served JS + `.map` | Recover original pre-minification source from `*.js.map` (`sourcesContent`): hidden routes, internal endpoints, feature flags, secret leads |
| `exposure_scan.py` | `Exposure` | read-only GETs of curated paths (active) | Content-validated exposed-file detection (.git/.env/.aws/backups/phpinfo), `.git` source-recovery escalation, browsable-directory harvest, poison-null-byte extension bypass |
| `cloud_iam.py` | `CloudIam` | none (offline IaC analysis) | IAM misconfig analysis of a supplied Terraform/CloudFormation/Azure/GCP IaC document: wildcard/admin actions, public resources, privilege-escalation paths, firewalls open to 0.0.0.0/0, admin-without-2FA |
| `fingerprint_scan.py` | `Fingerprint` | one read-only GET | Binary-free tech-stack fingerprinting from headers / Set-Cookie names / HTML+JS signatures; flags precise version banners as a low-sev disclosure (CVE-lookup pointer). Complements the pipeline's Wappalyzer detection |
| `playbook.py` (+ `playbook_engine.py`, `playbook_remediation.py`) | `Playbook` | none (rule engine) | **Round Table advisory engine** — 100% rule-based (no AI, no exploitation). For every surface recon uncovers, emits a structured test playbook: what/where/how/payloads/confidence/tools/step-by-step cURL/WSTG+PortSwigger refs. Runs last over the full recon (or a supplied context) |

> **`Playbook` is advisory, not exploitation** — it emits *what a human should test and how*,
> distilled from OWASP WSTG / PortSwigger / PayloadsAllTheThings. This is the ideal fit for
> GungnirPT's "the AI suggests and explains; it never takes dangerous action" posture. The
> rule engine (`guidance.py`) + fix snippets (`remediation.py`) are ported verbatim into
> `recon/main_recon_modules/`; `playbook.py` is the pipeline adapter (shapes recon output into the
> engine's context, or gathers accurate SPF/DMARC/CAA signals for a bare domain so it never
> invents a "missing" finding). In a full scan it runs as **GROUP 9**, last, over the
> complete result. A richer card **viewer** in the webapp is a tracked fast-follow (the JSON
> cards render in the report today).

> **`CloudIam` needs an IaC document, not a target domain** — it analyzes a Terraform plan
> JSON / CloudFormation template / Azure role JSON / GCP IAM policy. The module + CLI +
> partial-recon (`iac` / `iac_path` in the run config) are complete; the remaining UI piece
> is a **document-upload/paste input in the partial-recon modal** (a new surface, tracked in
> the integration plan). Without a document supplied it degrades gracefully to a "no IaC
> document supplied" result. Live cloud-account collectors (AWS/Azure/GCP/Linode SDKs) need
> operator credentials and are intentionally not part of this port.

> `DependencyIntel` and `SourceMap` are Phase 1 items #1–2 from
> [README.APOLAKI_INTEGRATION.md](README.APOLAKI_INTEGRATION.md). Their runners
> self-discover the target's served JS bundles when no explicit `js_urls` are given, so
> they work from just a domain.

## Provenance / attribution

These modules are adapted from the following files in `eBruno-Sec/MISC` (`apolaki/agent/`):
`dorks.py`, `cloud_intel.py`, `dns_recon.py`, and `github_recon.py`. The pure /
deterministic cores (dork templates, DNS record parsers, cloud fingerprint tables,
GitHub dork builder / parser / classifier) are preserved; the apolaki-specific glue was
replaced to fit this pipeline:

- the async `httpx` DoH fetch in `dns_recon.py` was reimplemented synchronously with
  `requests` and the module renamed `dns_intel.py` (to avoid colliding with the existing
  `domain_recon.py`);
- the apolaki asset-graph ingest helper in `cloud_intel.py` was dropped in favour of the
  standard JSON report;
- `github_recon.py`'s dependency on apolaki's `codereview.scan_secrets` was replaced with
  a self-contained, high-signal secret scanner so the module has no cross-package imports.

## Usage

### Standalone (CLI)

```bash
# Passive dork queries (offline) — also prints markdown with --markdown
python recon/main_recon_modules/dorks.py example.com --markdown

# Cloud provider / storage fingerprint (one read-only HTTP request + CNAME lookup)
python recon/main_recon_modules/cloud_intel.py example.com
python recon/main_recon_modules/cloud_intel.py example.com --no-probe   # static only

# Passive DNS intelligence (DoH)
python recon/main_recon_modules/dns_intel.py example.com

# GitHub code-search recon (needs your own read-only PAT)
export GITHUB_TOKEN=ghp_xxx   # or BBH_GITHUB_TOKEN
python recon/main_recon_modules/github_recon.py example.com --org exampleorg
```

Each writes a JSON report to `recon/main_recon_modules/output/<module>_<target>.json`.
Pass `--no-save` to skip the file.

### Via Partial Recon

Set `PARTIAL_RECON_CONFIG` to a JSON file and invoke `recon/partial_recon.py`. The
config `tool_id` selects the module; `domain` (or `target`) is the target:

```json
{ "tool_id": "DnsIntel", "domain": "example.com" }
```

`GithubRecon` also accepts `org`, `extra_terms`, `github_token`, and `max_dorks`;
`CloudIntel` accepts `probe` (default `true`).

### Via the webapp (Workflow View)

All four appear as nodes in the project **Workflow View** (OSINT group) with an
enable toggle and an on-demand **Run** (partial-recon) button, exactly like the other
passive tools. The per-tool enable flags are Prisma `Project` columns
(`dorksEnabled`, `cloudIntelEnabled`, `dnsIntelEnabled`, `githubReconEnabled`, all
default `false`) added by migration
`20260803120000_add_passive_intel_toggles`, mapped to the Python settings
(`DORKS_ENABLED`, `CLOUD_INTEL_ENABLED`, `DNS_INTEL_ENABLED`, `GITHUB_RECON_ENABLED`)
in `recon/project_settings.py`.

### In the full pipeline

When their `*_ENABLED` flags are on, the four modules also run automatically during a
full domain scan, in **GROUP 3c — Passive Intelligence** of `run_domain_recon()`
(`recon/main.py`), right after the GROUP 3b OSINT enrichment. They execute in parallel,
each writes its own JSON report, and a summary is merged into the recon result. Like
GROUP 3b, they are gated by their own flags rather than by `SCAN_MODULES`, and all flags
default to `false`, so existing scans are unaffected until you opt in.

Because they are **domain-scoped**, they run only in the domain-recon path — they are
not part of the bare-IP recon path (`run_ip_recon()`), which has no registrable domain
to work from. They remain launchable on demand from the UI and the orchestrator API.

No graph builders model these tools' output yet, so they are not queued for Neo4j graph
updates (their findings live in the JSON reports and the merged recon result).

## GitHub recon — token & rate limits

`github_recon` requires the **operator's own** read-only GitHub Personal Access Token
(no scopes needed for public read) purely to lift GitHub's code-search rate limit. Set
`GITHUB_TOKEN` or `BBH_GITHUB_TOKEN`, or pass `--token` / `github_token` in the partial
config. Without a token the module skips gracefully. Requests are paced
(`GITHUB_RECON_DELAY`, default 2s) and stop politely on HTTP 403/429.

## Tests

Pure-logic unit tests live in
[`recon/tests/test_passive_intel_ported.py`](../recon/tests/test_passive_intel_ported.py):

```bash
python -m pytest recon/tests/test_passive_intel_ported.py -q
```
