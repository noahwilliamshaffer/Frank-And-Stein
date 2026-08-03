# 02 — Stack

Exact technology versions and the role each piece plays.

| Layer | Technology | Phase | Role |
|---|---|---|---|
| Backend API | FastAPI on Python 3.12, async SQLAlchemy 2.0 | 0 | Front door for everything except the browser pages themselves. Receives requests, checks auth, validates input, routes to services. |
| Auth | JWT (python-jose), bcrypt (passlib) | 0 | Stateless login sessions, password hashing. |
| Background work | Celery 5 + Redis | 0–3 | Runs tool executions after the request is accepted, so long scans do not block the web request. |
| Durable workflows | Temporal | 4+ | Multi-hour workflows that must survive restarts. Checkpoints state at every step. |
| Rate limiting | Redis sliding-window middleware | 0 | Per-endpoint, per user/IP. Prevents flooding. |
| Relational DB | PostgreSQL 16 | 0 | Operational data: users, engagements, scope, executions, findings, evidence refs, approvals, audit, policy. |
| Attack graph | Neo4j 5 + APOC | 0 init, 2 write layer | Hosts, services, vulns, credentials, findings, relationships. Reasoning over connections. |
| Object storage | MinIO (S3-compatible) | 0 | Raw tool output, evidence files, packet captures, generated reports. DB stores key + hash, not bytes. |
| AI | Anthropic Claude | 0 | Receives structured context bundles only, never raw output. |
| Execution backend | Docker SDK | 0 | First execution backend. Per-job containers with capability drops, resource limits, scoped egress. |
| Execution backend | Kubernetes | 3+ | Production scaling. NetworkPolicy per job. |
| Secret manager | HashiCorp Vault | 5+ | Short-lived credentials with auto-revoke. |
| Shared SDK | `packages/adapter-sdk` | 0 | Execution contracts shared by API and worker. Single source of truth for execution request/result shape. |
| Frontend | Next.js 14 App Router, React 18, TypeScript strict, Tailwind, shadcn/ui, Zustand, SWR, React Hook Form + Zod, Axios | 0 base, 1 polish | Operator command center. Server components for initial load, client components for interactivity. |
| Migrations | Alembic | 1+ | Schema changes after first boot. The first boot uses `infra/db/postgres/init.sql`. |
| Testing | pytest, pytest-asyncio, httpx | 0+ | Async API tests, contract tests, end-to-end safety tests. |

## Why these choices

- **FastAPI + async SQLAlchemy** because a single Python process handles
  many concurrent requests with low overhead, and a long DB call does
  not pin a worker.
- **Celery first, Temporal later** because Celery is more than adequate
  for the short, single-tool jobs of the early phases. The migration to
  Temporal happens when workflows grow long and dependent.
- **Postgres + Neo4j together** because operational data and graph
  reasoning are different problems. Postgres is the source of truth for
  every artifact id; Neo4j is the lens for path-finding and correlation.
- **MinIO for objects** because raw scan output and evidence files do
  not belong in a relational database. The DB tracks key + hash; the
  bytes live in MinIO.
- **Anthropic Claude with structured context only** because tool output
  may be attacker-controlled, and "raw text fed to LLM" is the canonical
  prompt-injection vector. The platform refuses to do that.
- **Docker first, Kubernetes later** because Docker Compose is enough
  to run a real, fully-isolated execution stack on one machine for the
  early phases. Kubernetes ships when scaling demands it.
