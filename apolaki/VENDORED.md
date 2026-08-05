# Vendored subsystem — apolaki

This directory is the **eBruno-Sec/MISC `apolaki`** tool, vendored wholesale into
Frank-And-Stein as a self-contained subsystem. It is **not** re-implemented — it is the
upstream tool, bundled so all of its capabilities are available immediately.

- **Source:** https://github.com/eBruno-Sec/MISC (`apolaki/`)
- **What it is:** an AI-powered web-application security-testing platform — an LLM ReAct
  loop driving a full recon-to-report pipeline (autonomous hunt, exploit tooling, browser
  DAST, request workbench, cross-role access checks, rule-based playbooks, persistent
  findings/evidence).
- **Guardrails (kept intact):** hard scope enforcement at the tool-wrapper level, a
  human-in-the-loop approval gate before intrusive probing, and three assessment modes
  (Passive / Active / Full). These are **not** modified — apolaki runs with its own
  authorized-testing-safe guardrails exactly as upstream ships them.

## How it relates to GungnirPT

apolaki runs as its **own stack with its own UI** (`http://localhost:8000`), *alongside*
GungnirPT — it is a bundled subsystem, not merged into GungnirPT's recon pipeline / Neo4j
graph / Workflow View. (Individual apolaki capabilities are being *natively* ported into
the GungnirPT pipeline separately — see `readmes/README.APOLAKI_INTEGRATION.md` and
`readmes/README.PASSIVE_INTEL.md`. This bundle gives you the full tool now; the native
merge is the longer-term integration.)

Its compose is kept **self-contained here** (not merged into the top-level
`docker-compose.yml`) on purpose: apolaki bundles its own lab targets (juice-shop, dvwa,
bwapp, mutillidae, webgoat) and sidecars (ZAP, headless-chrome, mitmproxy) that would
otherwise collide with services the main GungnirPT stack already runs.

## Run it

```bash
cd apolaki
cp .env.example .env        # add your LLM provider API key
docker compose up -d agent  # the apolaki brain/UI on http://localhost:8000
# optional heavier capabilities (opt-in profiles):
#   docker compose --profile dast up -d zap
#   docker compose --profile browser up -d headless-chrome
#   docker compose --profile proxy up -d mitmproxy
#   docker compose --profile labs up -d            # vulnerable practice targets
```

Or use the upstream one-command installer: `cd apolaki && ./install.sh`.

See `apolaki/README.md` and `apolaki/QUICKSTART.md` for full upstream documentation.
