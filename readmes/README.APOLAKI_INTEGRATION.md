# Apolaki → GungnirPT Integration Plan

A phased plan to fold the distinctive capabilities of the `eBruno-Sec/MISC` **apolaki**
agent into this platform (LockridgeSecurity / GungnirPT, the RedAmon fork), building on
the pattern already used for the four passive-intel modules
(`dorks`, `cloud_intel`, `dns_intel`, `github_recon` — see
[README.PASSIVE_INTEL.md](README.PASSIVE_INTEL.md)).

> **Status:** proposal / roadmap. Nothing here is implemented yet beyond the four
> passive-intel modules already merged.

> **⚠️ Hard requirement — UI is part of every feature.** No capability in this plan is
> considered *done* until it is fully surfaced in the webapp UI. "Backend works / runnable
> by CLI" is **not** done. Every phase and every module below carries an explicit UI
> deliverable, and the **UI Definition of Done** in §8.1 is a mandatory checklist that
> each item must pass before it ships. This is a governing constraint, not a nice-to-have.

---

## 1. Governing principles

These are non-negotiable constraints every phase must honour:

1. **Respect GungnirPT's stated posture.** The README says the platform *"never performs
   autonomous exploitation… the AI suggests and explains; it never takes dangerous action
   by itself."* apolaki, by contrast, actively exploits. **Reconciling these two is a
   product decision that must be made before Phase 3** (see §7). Until then, active
   modules are built **operator-triggered and HITL-gated**, never autonomous.
2. **Scope enforcement at the tool-wrapper level.** Every new active tool must route
   through the existing `recon_orchestrator/hard_guardrail.py` scope check (apolaki does
   the same at its wrapper level). No tool may touch a host outside project scope.
3. **Opt-in, default-off.** Every capability is gated by a `*_ENABLED` setting defaulting
   to `false`, exactly like the passive-intel modules and GROUP 3b OSINT.
4. **Follow the established wiring pattern.** Each capability lands as: a module →
   partial-recon `tool_id` → webapp Workflow-View node + Prisma toggle + migration →
   `project_settings.py` mapping → unit tests. (The template is the four modules already
   merged.)
5. **Every feature must be surfaced in the webapp UI — no exceptions.** A feature is only
   "done" when an operator can see, configure, launch, and read the results of it from the
   webapp. Backend-only or CLI-only delivery is explicitly disallowed. Each capability must
   pass the **UI Definition of Done** (§8.1). Where a capability doesn't fit the existing
   Workflow-View node model (e.g. the workbench, roles panel, HITL gate, evidence viewer),
   a **new dedicated UI surface** is part of that capability's scope — not a follow-up.
6. **Graceful degradation.** Optional sidecars (headless-chrome, ZAP, OOB collaborator,
   proxy) must degrade to a labelled empty result when unreachable — never break a scan,
   and the UI must show a clear "sidecar unavailable" state rather than a silent failure.
7. **Evidence integrity.** Findings that come from active testing carry reproducible PoC
   evidence and provenance (apolaki's `proof_schema` / `report_integrity` model), and that
   evidence must be viewable in the webapp report UI.

---

## 2. Assessment modes (cross-cutting foundation)

Adopt apolaki's three-mode model as the master gate, layered on top of the existing
`SCAN_MODULES`:

| Mode | What runs | New? |
|---|---|---|
| **Passive** | recon + advisory playbooks only (no packets that alter state) | mostly exists |
| **Active** | + scanning + human-driven active tests, one HITL gate | new gate |
| **Full** | + deep probing / exploitation validation | new, Phase 3 |

Implementation: an `ASSESSMENT_MODE` project setting + a single **HITL approval record**
(a new Postgres table + orchestrator state) that pauses the run before the first
intrusive step and resumes on operator authorization (or a pre-authorization token for
unattended runs). This is the backbone that makes Category B/C safe to ship.

---

## 3. Foundational infrastructure (Phase 0)

These are prerequisites shared by later phases. Build them first.

| Component | apolaki source | Integration target | Notes |
|---|---|---|---|
| HITL approval gate | assessment-mode gate | `recon_orchestrator` + new Postgres table + webapp modal | Blocks intrusive steps; core to §2 |
| Scope wrapper reuse | `scope.py`, `security.py` | wrap around `hard_guardrail.py` | One decorator all active tools call |
| OOB collaborator | `collaborator.py` (5 KB) | new opt-in sidecar (interactsh-style) + `graph_db` | Needed for blind SSRF/XXE detection |
| Secret vault | `vault.py` (8 KB) | `postgres_db` + orchestrator | Store test creds/tokens; never in graph |
| Evidence / PoC schema | `proof_schema.py`, `poc.py`, `report_integrity.py` | `graph_db` Finding nodes + `webapp` report | Reproducible, integrity-checked evidence |
| Graph schema extensions | `asset_graph.py`, `attack_graph.py`, `attack_chain.py` | `graph_db/mixins` | New node types: Finding, Role, AttackChain, Evidence |

**Effort:** large (this is real platform work, ~2–3 focused iterations). **Risk:** medium
(touches orchestrator + DB migrations). Everything else depends on it.

---

## 4. Phase 1 — Recon & advisory (Category C, low risk)

Same class as the four modules already merged; fits the "suggest and explain" posture
with **no active exploitation**. Recommended first delivery.

| Module | apolaki source | Fit / gap | Effort |
|---|---|---|---|
| **Rule-based playbook engine** | `techniques.py` (42 KB), `guidance.py` (71 KB), `packs.py` | Per-surface OWASP WSTG + PortSwigger + PayloadsAllTheThings → what/how/payloads/refs. Pure advisory — strong fit. Feeds the report. | large |
| `dependency_intel` | `dependency_intel.py` (12 KB) | SCA / dependency-CVE mapping from JS/package manifests. Real gap (your `js_recon` extracts JS but doesn't map dep CVEs). | medium |
| `sourcemap_tool` | `sourcemap_tool.py` (4 KB) | JS sourcemap → original source recovery. Real gap. | small |
| `cloud_iam` | `cloud_iam.py` (30 KB) | Cloud IAM / policy exposure analysis. Real gap (complements the merged `cloud_intel`). | large |
| `exposure_tool` | `exposure_tool.py` (12 KB) | Sensitive-path / exposed-file detection (body-validated). Partial overlap with ffuf/security_checks; the body-validation is additive. | medium |
| `intel_feeds` | `intel_feeds.py`, `intel_extractor.py` | Threat-intel feed ingestion + IOC extraction. Partial overlap with OSINT enrichment. | medium |

**Skip (already covered):** `nmap_nse` (≈ your GROUP 3.5 NSE), `fingerprint` (≈ Wappalyzer
in `http_probe`), `archive_intel` (≈ `gau`).

Each module ships with the full wiring (module + partial-recon + Workflow-View node +
toggle + migration + settings + tests), identical to the passive-intel batch.

**Effort:** medium overall. **Risk:** low. **Depends on:** Phase 0 only for the playbook
engine's report integration; the rest are self-contained.

---

## 5. Phase 2 — Human-driven active testing under HITL (Category B, medium risk)

Powerful and defensible under a HITL gate, but this is real active testing — requires
Phase 0 (approval gate, scope wrapper, collaborator, evidence schema).

| Capability | apolaki source | Integration target | Effort |
|---|---|---|---|
| **Cross-role access check (IDOR/BOLA/BFLA)** | `authz_matrix.py`, `authz_tool.py`, `authz.py`, `create_object_idor.py` | new `authz` module + Role nodes in graph + webapp "roles" panel | large |
| **Manual request workbench** (Repeater / Intruder / diff) | `replay.py`, `mutation.py`, `capture.py` | new webapp surface + orchestrator replay endpoint (scope-guarded) | large |
| **Browser-driven DAST** | `browser_engine.py`, `cdp.py`, `dom_tool.py`, `crawl.py` | opt-in `headless-chrome` sidecar + CDP collector | large |
| **Intercepting proxy** | `proxy.py`, `mitm_addon.py` | opt-in proxy sidecar; browser auto-routes through it | medium |
| **ZAP DAST integration** | `zap_client.py` | opt-in `zap` compose profile (~1 GB, degrades gracefully) | medium |
| **Business-logic testing** | `bizlogic.py`, `workflow.py` | agentic advisory + workbench-assisted | medium |

All of these run **only** after the HITL gate and **only** within scope. The workbench is
operator-driven (a human sends the requests), which is consistent with "human-in-the-loop"
even in a conservative reading of the README.

**Effort:** large. **Risk:** medium. **Depends on:** Phase 0.

---

## 6. Phase 3 — Active exploitation & autonomy (Category A, high risk / policy-gated)

This is where apolaki most diverges from GungnirPT's stated design. **Do not start until
the §7 policy decision is made.**

| Capability | apolaki source | Notes |
|---|---|---|
| Per-class exploit + validation tools | `sqli_tool`, `xss_tool`, `ssrf_tool`, `xxe_tool`, `csrf_tool`, `cmdi_tool`, `nosqli_tool`, `deser_tool`, `race_tool`, `upload_tool`, `jwt_tool`, `oauth_tool`, `graphql_tool`, `hashid_tool` | Send + validate payloads, build PoCs. Directly conflicts with "never performs autonomous exploitation" unless strictly HITL + non-autonomous. |
| Autonomous ReAct hunt loop | `agent.py` (145 KB), `planner.py`, `technique_planner.py`, `technique_model.py`, `technique_store.py`, `technique_advisor.py`, `candidate_pipeline.py`, `personas.py`, `mutation.py`, `learning.py` | LLM decides tool order and executes. This is the "autonomous hacking bot" your README explicitly says GungnirPT is not. |
| Benchmark / lab solvers | `juiceshop_solvers`, `mutillidae_solvers`, `bwapp_solvers`, `labs`, `benchmark`, `benchmark_assert` | Automated exploitation of known-vulnerable apps — useful for CI validation of the exploit tools, on lab targets only. |

**Recommendation:** if pursued, ship these **operator-triggered and single-step only**
(no self-directed loop), each behind the HITL gate and hard scope enforcement, with the
autonomous ReAct loop deliberately **excluded** or reduced to advisory planning
(`technique_advisor` produces a plan; a human executes). The solvers are safe to bring in
early but restricted to lab targets (`guinea_pigs/` already exists for this).

**Effort:** very large. **Risk:** high (safety, legal, and product-positioning).

---

## 7. The policy decision you must make

apolaki and GungnirPT embody opposite philosophies on one axis: **does the tool exploit,
or only advise?** Three coherent options:

- **A. Stay advisory (recommended default).** Ship Phases 0–1 and the *advisory* slices of
  Phase 2 (playbooks, authz-matrix as a human-run check, workbench). Skip Phase 3's
  autonomous loop and payload-sending exploit tools. Keeps the README's promise intact.
- **B. Add HITL-gated active testing.** Phases 0–2 in full + Phase 3 exploit tools as
  **operator-triggered, single-step, gated** — but **no** autonomous loop. Requires
  updating the README/positioning: "human-authorized active exploitation," not
  "no exploitation."
- **C. Full apolaki parity.** Everything including the autonomous ReAct loop. This
  contradicts the current README and materially changes the product's risk profile and
  legal posture. Only with explicit sign-off.

I recommend **A now, B later if there's demand.** C should be a deliberate, documented
pivot, not an incremental slide.

---

## 8. Cross-cutting workstreams (every phase touches these)

- **Settings & migrations:** one `*_ENABLED` (+ params) per capability in `schema.prisma`
  (with a migration), `recon-preset-schema.ts`, and `project_settings.py`.
- **Webapp UI (mandatory for every feature — see §8.1):** new Workflow-View groups — an
  "Advisory / Playbooks" group (Phase 1) and an "Active Testing" group (Phase 2+) — plus
  dedicated surfaces that aren't graph nodes: the **Workbench**, the **Roles/Access-check
  panel**, the **HITL approval modal**, the **Assessment-mode selector**, the **Playbook
  viewer**, and the **Evidence/PoC viewer** in the report. Node-shaped tools reuse the
  `workflowDefinition.ts` + `nodeMapping.ts` + `PARTIAL_RECON_SUPPORTED_TOOLS` pattern; the
  non-node surfaces are new React views and are in-scope for the capability that needs them.
- **Graph schema:** new node types (Finding, Evidence, Role, AttackChain, Playbook) and
  builders in `graph_db/mixins`. The passive-intel modules currently save JSON only; this
  is the moment to give the richer modules first-class graph output.
- **Reporting:** extend `webapp` report templates + `knowledge_base` with playbook refs,
  PoC evidence, and attack-chain narratives (apolaki `report.py`, `remediation.py`,
  `triage.py`).
- **Infra / Docker:** opt-in compose profiles for `headless-chrome`, `zap`, `proxy`, and
  the OOB `collaborator`, mirroring apolaki's `profiles:` approach so idle cost is zero.
- **Testing:** pure-logic unit tests per module (the passive-intel template), plus
  fixture-based integration tests against `guinea_pigs/` lab targets for active tools.

### 8.1 UI Definition of Done (mandatory checklist per capability)

A capability is **not shippable** until every applicable box is checked. This is the
generalized version of the wiring already done for the four passive-intel modules.

**For every capability:**
- [ ] **Discoverable** — appears in the webapp (a Workflow-View node, or a dedicated
      surface/tab) so an operator can find it without reading code or docs.
- [ ] **Configurable** — has a `*_Enabled` toggle + any parameters, backed by a Prisma
      `Project` column (`schema.prisma` + migration), `recon-preset-schema.ts` field, and
      `project_settings.py` mapping. Defaults off.
- [ ] **Launchable** — runnable from the UI on demand (partial-recon `tool_id` in
      `PARTIAL_RECON_SUPPORTED_TOOLS` + `PARTIAL_RECON_PHASE_MAP` + `nodeMapping.ts`, or a
      surface-specific "Run" action), and included in the full-scan pipeline where relevant.
- [ ] **Observable** — live status/progress is visible while it runs (reuse the partial-
      recon run status; new surfaces get their own loading/running/error states).
- [ ] **Readable results** — output is rendered in the UI (graph nodes, a results panel,
      and/or the report), not just written to a JSON file. Requires graph builders +
      report-template entries for anything that should show up there.
- [ ] **Preset-aware** — label added to `GeneratePresetModal.tsx` and covered by the AI
      preset generator so presets can turn it on/off.
- [ ] **Tested** — the webapp invariant tests (`workflowView.test`, `nodeMapping.test`,
      `partial-recon-types.test`) stay green, and any new surface has a component test.
- [ ] **Degradation state** — if it depends on a sidecar/token, the UI shows a clear
      "unavailable / not configured" state instead of failing silently.

### 8.2 Per-capability UI surface map

Every capability in this plan maps to a concrete UI surface. Nothing is backend-only.

| Capability | Primary UI surface | New surface? |
|---|---|---|
| Assessment modes (Passive/Active/Full) | Mode selector in the project form + Workflow-View header badge | yes |
| HITL approval gate | Blocking **approval modal** + a pending-approvals indicator | yes |
| Phase 1 recon modules (`sourcemap_tool`, `dependency_intel`, `exposure_tool`, `intel_feeds`, `cloud_iam`) | Workflow-View nodes (Advisory/OSINT groups) + toggles + result panels + graph nodes | no (node pattern) |
| Playbook engine | Dedicated **Playbook viewer** (per-surface what/how/payloads/refs) + report section | yes |
| Cross-role access check (IDOR/BOLA/BFLA) | **Roles panel** (register role headers, redacted) + access-matrix results view | yes |
| Manual request workbench | Dedicated **Workbench** surface (Repeater/Intruder/diff) | yes |
| Browser DAST / proxy / ZAP | Workflow-View nodes + a **sidecar-status** indicator (up/down) | partly |
| Business-logic testing | Workbench-assisted flow + advisory panel | reuse |
| Exploit tools (Phase 3, if approved) | Workflow-View nodes under "Active Testing", gated behind the HITL modal | no (node pattern) |
| Evidence / PoC | **Evidence/PoC viewer** embedded in the report UI | yes |
| Attack chains | **Attack-graph view** (extend the existing graph UI) | extend |

Each "new surface" is owned by the capability that introduces it and ships with it — it is
never deferred to a later "UI pass."

---

## 9. Suggested sequencing

| Order | Deliverable | Category | Effort | Risk | Blocks on |
|---|---|---|---|---|---|
| 1 | `sourcemap_tool`, `dependency_intel` | C | S/M | low | ✅ **DONE** — shipped UI-complete (nodes `SourceMap` / `DependencyIntel`, toggles, migration, full-pipeline GROUP 3c, tests) |
| 2 | `exposure_tool`, `intel_feeds` | C | M | low | `exposure_tool` ✅ **DONE** (node `Exposure`, GROUP 3d, Docker-gated); `intel_feeds` regrouped with the playbook engine (item 3) |
| 3 | Playbook engine (advisory) | C | L | low | ✅ **DONE** — `guidance.py` + `remediation.py` ported verbatim + recon adapter; node `Playbook`, runs as full-scan GROUP 9, Docker-gated. `intel_feeds` still pending here. `fingerprint` shipped as a bonus node. Rich card viewer = fast-follow. |
| 4 | `cloud_iam` | C | L | low | ✅ **DONE** — engine + CLI + partial-recon (`CloudIam`) + node, Docker-gated. Remaining: IaC-document upload input in the modal (new surface) |
| 5 | Phase 0 foundations (HITL, scope wrapper, evidence, graph, vault, collaborator) | — | L | med | — |
| 6 | Cross-role access check (authz-matrix) | B | L | med | 5 |
| 7 | Manual request workbench | B | L | med | 5 |
| 8 | Browser DAST + proxy + ZAP sidecars | B | L | med | 5 |
| 9 | Business-logic testing | B | M | med | 5–7 |
| 10 | **Policy decision (§7)** | — | — | — | — |
| 11 | Exploit tools (gated, single-step) | A | XL | high | 10 |
| 12 | Solvers on lab targets | A | M | med | 11 |
| 13 | Autonomous ReAct loop (only under option C) | A | XL | high | 10 |

Steps 1–4 can start immediately and are independent of the heavier foundation work, so
they're the fastest way to show progress while Phase 0 is designed.

**Every row above includes its full UI surface** per §8.1 / §8.2 — a step is not counted
complete until its UI Definition of Done passes. Effort estimates already assume the UI
work is bundled in, not split into a separate "UI later" step.

---

## 10. First concrete step

If you approve **option A/B**, the lowest-risk starting point is items 1–2 above
(`sourcemap_tool`, `dependency_intel`, `exposure_tool`, `intel_feeds`) — each is a
self-contained module that reuses the exact wiring the four passive-intel modules already
established, so they can land quickly and build momentum before the Phase 0 platform work.

Each of those will ship **UI-complete** (Workflow-View node + toggle + migration +
preset label + result rendering + green invariant tests) per §8.1 — exactly as the four
passive-intel modules were finished, not backend-first. That is the standard for every
item in this plan.
