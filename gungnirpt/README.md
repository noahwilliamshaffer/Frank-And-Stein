# GungnirPT

> AI-native offensive security orchestration platform for authorized
> penetration testing. Internal product name for the LockridgeSecurity
> Pentesting Tool.

This subtree contains the new GungnirPT codebase being built fresh per
the GungnirPT build specification. It is layered on top of the upstream
RedAmon fork at the repository root; over time, redamon components are
migrated, replaced, or trimmed as the GungnirPT layout becomes the
canonical surface.

## Layout (per spec §2)

```
gungnirpt/
  docker-compose.yml          full local stack (postgres, redis, neo4j, minio, api, worker, sanitizer, frontend)
  .env.example                required environment variables
  apps/
    api/                      FastAPI backend (Python 3.12, async SQLAlchemy 2.0)
    ai-service/               Claude integration (structured context only, never raw output)
    context-service/          context bundle assembly for AI
    sanitizer/                tool-output sanitizer pipeline
    worker/                   Celery worker (Phase 0-3) -> Temporal (Phase 4+)
    frontend/                 Next.js 14 App Router
  packages/
    adapter-sdk/              execution contracts shared by API and worker
  infra/
    db/postgres/init.sql      authoritative schema (spec §3)
    db/neo4j/init.cypher      attack-graph constraints + indexes (spec §4)
    docker/tool-images/       per-tool container images (nmap, nuclei, ...)
    k8s/                      Kubernetes manifests (Phase 3+)
  scripts/                    seed.py, alembic_init.sh, dev utilities
  temporal/                   workflow definitions (Phase 4+)
  docs/                       architecture + reference docs
  tests/                      cross-service integration tests
```

## Build phase

Currently in **Phase 0** (foundation): auth, engagements, scope, Docker
adapter, Nmap + Nuclei, sanitizer with injection detection, findings +
evidence, approvals, AI summaries, Markdown reports, risk classification,
rate limiting, audit logging.

See `docs/00-roadmap.md` for the full phase plan.

## Quick start

```bash
cd gungnirpt
cp .env.example .env
# edit .env: set JWT_SECRET, INTERNAL_SECRET, passwords (see docs/03-local-setup.md)
docker compose up --build
```

First boot creates schemas. Run `scripts/seed.py` to create the admin
user and a demo engagement.

## The unbreakable rules

These come directly from the GungnirPT spec §0 and are non-negotiable.
See `docs/05-rules-card.md` for the full list. The short version:

1. All tool execution goes through the adapter interface; tools never
   run on the host.
2. Scope is validated before every execution.
3. R4 and R5 actions require an approved approval record.
4. AI recommends, humans approve, the worker executes.
5. Raw tool output is untrusted; it passes through the sanitizer
   before any AI context use.
6. AI output is a suggestion, never truth, until a human verifies it.
7. AI reasoning depth is capped at 2; no recursive AI-on-AI without
   provenance labels.
8. Every mutating action writes an append-only audit-chain entry.
9. Tool containers run non-root, drop all capabilities, are
   resource-limited, and have scoped egress only.
10. Internal service calls use the internal-secret header, never a
    user JWT.
11. Credentials are ephemeral. Credential values never appear in logs,
    audit records, or output.
12. Every artifact has a provenance record.
13. Human verification state is tracked on every finding and evidence
    item.
14. Tool manifests are signed; image digests are pinned.

---

&copy; 2026 Noah Shaffer / LockridgeSecurity. MIT License.
