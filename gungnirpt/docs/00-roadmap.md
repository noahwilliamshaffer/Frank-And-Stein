# 00 — Roadmap

GungnirPT is built in phases. Each phase delivers a coherent slice and
respects every non-negotiable rule (see `05-rules-card.md`) from the
first commit.

## Phase 0 — Foundation (current)

- Authentication and role-based access control (admin, team_lead, pentester, viewer)
- Engagement management with membership enforcement
- Mandatory scope enforcement across domain, IP, CIDR, URL, ASN
- Docker execution adapter
- Nmap and Nuclei tool support
- Sanitizer pipeline with injection-pattern detection
- Findings + evidence with MinIO object storage
- Approvals with self-approval guard
- AI summaries and hypotheses (structured context only)
- Markdown report generation
- Risk classification R0–R5 with deterministic action mapping
- Redis-backed sliding-window rate limiting
- Audit logging (standard) and audit chain (tamper-evident)
- Internal sanitizer endpoint with shared-secret auth
- PostgreSQL schema initialized
- Neo4j initialized (write layer ships in Phase 2)

## Phase 1 — MVP polish

Full frontend across every screen. Alembic migrations replace the
init.sql script. Verification states tracked on findings and evidence.
Provenance recorded on every artifact. Lineage viewer in the UI.
AI contamination controls including depth tracking and unverified
labeling. Seed script. Full test suite. PDF export. Passive subdomain
discovery.

## Phase 2 — Attack-graph moat

Neo4j write layer with all ingestion functions. Graph UI. Graph-aware
AI that cites paths. Entity correlation so the same host or service
across multiple scans is one node. Confidence scoring on edges.
Attack-path ranking by shortest path. Time-based graph snapshots.

## Phase 3 — Adapter expansion + isolation

Kubernetes adapter with NetworkPolicies per job. Cluster resource
quotas. RedAmon adapter stub. Custom runner SDK. Per-job iptables in
Docker. Full implementation of all four isolation profiles A/B/C/D.

## Phase 4 — Durable workflow engine

Temporal integration. Long workflows migrate off Celery to durable,
resumable Temporal state. Fan-out and fan-in over target lists.
Signal handling for pause, resume, abort, and operator decisions.
Workflow state visible in the UI. Step-level idempotency.

## Phase 5 — Execution trust model

Policy engine extracted as a standalone service. Capability-based
permissions enforced at dispatch. Signed tool manifests with a
revocation-capable registry. HashiCorp Vault integration for
ephemeral credentials with auto-revoke. Profile D air-gapping with
logging-proxy packet capture. Tamper-evident audit hash chain wired
end-to-end. Execution audit snapshots. Credential lifecycle tracking.

## Phase 6 — Enterprise

Single sign-on (SAML/OIDC). Multi-tenant support. Advanced RBAC with
custom roles and per-engagement overrides. Client portal for scoped
report delivery. Immutable evidence policies. Per-organization
credential isolation.

## Phase 7 — Bounded autonomous operations

Agents with bounded memory: one invocation = one engagement, no shared
memory, no carried history, context discarded after, depth cap
enforced. Event-driven orchestration. Operator supervision layer.
Structured agent playbooks. Continuous monitoring workflows.
Real-time correlation. Operator notified only when human judgment is
genuinely required.
