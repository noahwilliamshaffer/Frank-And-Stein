# 01 — Architecture

## Shape of the system

GungnirPT is a vertical stack of layers. A request flows down through
them, work happens at the bottom, results flow back up.

```
                  ┌─────────────────────────────┐
                  │   Frontend (Next.js 14)     │  operator command center
                  └──────────────┬──────────────┘
                                 │  HTTPS
                  ┌──────────────▼──────────────┐
                  │   API gateway (FastAPI)     │  authn / RBAC / validation
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Core services             │  engagements, scope, findings,
                  │                             │  evidence, approvals, AI, reports
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Workflow engine           │  Celery (Phase 0-3)
                  │                             │  → Temporal (Phase 4+)
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Authorization gates       │  scope validator,
                  │                             │  policy engine, approval check
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Execution adapter         │  single doorway for all execution
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Execution backends        │  Docker (Phase 0),
                  │                             │  Kubernetes (Phase 3),
                  │                             │  RedAmon / Mythic / Sliver / custom
                  └──────────────┬──────────────┘
                                 │  raw output
                  ┌──────────────▼──────────────┐
                  │   Parser + sanitizer        │  strip control chars,
                  │                             │  detect injection patterns,
                  │                             │  parse allowlisted fields
                  └──────────────┬──────────────┘
                                 │  structured, labeled data
        ┌────────────────────────┼────────────────────────┐
        ▼                        ▼                        ▼
  ┌───────────┐           ┌──────────────┐         ┌───────────┐
  │ Postgres  │           │   Neo4j      │         │   MinIO   │
  │ (ops data)│           │ (attack-graph)│        │ (objects) │
  └───────────┘           └──────────────┘         └───────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Context orchestration     │  scoped bundles for AI
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   AI / agent layer          │  Anthropic Claude
                  └──────────────┬──────────────┘
                                 │
                  ┌──────────────▼──────────────┐
                  │   Reporting + UI feedback   │
                  └─────────────────────────────┘
```

The shape to remember: request comes down from the browser, passes the
gates, executes in isolation, comes back as raw output, gets sanitized
into structured data, gets stored with provenance, and only then becomes
available as carefully bounded context for the AI and for reports.

## Networks (Docker phase)

Three network classes are in play:

1. **`gungnirpt-backend`** — long-lived services: `api`, `worker`,
   `postgres`, `redis`, `neo4j`, `minio`. Only services that need each
   other are on this network.

2. **`gungnirpt-sanitizer`** — `sanitizer` + `redis` only. The
   sanitizer cannot reach `postgres`, `neo4j`, or `minio` directly. It
   reads jobs from Redis and posts results back through the API's
   internal-secret endpoint.

3. **Per-job tool networks** — created by the worker for each
   execution, scoped to that job's approved targets via iptables.
   Destroyed after the job ends. Tool containers attach only to their
   per-job network and cannot reach the API, the worker, or the
   databases. MinIO is reachable by the worker for upload, not by tool
   containers themselves.

## Authorization gates (in order)

Every execution request passes these checks before anything dangerous
happens, and the order matters:

1. **Membership check** — the requesting user must be a member of the
   engagement. A valid token with the right role is not enough.
2. **Scope validation** — the target must match an approved scope
   entry (domain, IP, CIDR, URL, or ASN).
3. **Approval check** — if the action is R4 or R5, an approved
   approval record matching this engagement must exist.
4. **Policy evaluation** — capabilities and isolation profile computed,
   layered policies applied in fixed precedence (globally-denied →
   global → org → engagement → risk defaults → role defaults). A
   `policy_decisions` row is written.
5. **Manifest verification** — tool manifest signature checked, image
   digest pinned and verified.

Only after all five gates pass does the worker dispatch the job.

## Provenance and verification

Every artifact carries a provenance record. Origins are a fixed
vocabulary: `tool_derived`, `human_created`, `ai_generated`,
`sanitized`, `transformed`, `verified`. `parent_id` links to the source
artifact. The full chain back to the original raw output is walkable.

Provenance is immutable: when an artifact is superseded, a new record
is created pointing at the old as parent — the old one is never edited.

Verification state on findings and evidence:
- `unverified` (default) can move to any state
- `tool_observed` and `ai_suggested` can advance to `human_confirmed`
- `human_confirmed` is terminal (cannot silently downgrade)
- `client_reported` is set by lead/admin only
- `ai_suggested` content cannot enter a client-facing report until
  `human_confirmed`

The UI shows a colored provenance badge on every finding and evidence
item: green for `human_confirmed`, yellow for `tool_observed`, orange
for `ai_suggested`, red for `unverified`.
