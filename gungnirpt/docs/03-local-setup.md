# 03 — Local setup

Get GungnirPT running on your laptop end-to-end.

## Prerequisites

- Docker Desktop ≥ 24 (Compose v2)
- ~6 GB free RAM (Postgres + Neo4j + MinIO + Redis + API + worker + sanitizer + frontend)
- ~10 GB free disk
- A free Anthropic API key (for AI features; the rest works without it)

## First boot

```bash
cd gungnirpt

# Copy the env template and fill in secrets.
cp .env.example .env

# Generate strong secrets (Linux / WSL / Git Bash):
#   JWT_SECRET     -> openssl rand -hex 64
#   INTERNAL_SECRET -> openssl rand -hex 32
#   POSTGRES_PASSWORD, NEO4J_PASSWORD, MINIO_ROOT_PASSWORD -> openssl rand -hex 32
# Update .env with the generated values. Make sure NEO4J_AUTH is
# kept in sync with NEO4J_PASSWORD (format: neo4j/<password>).

docker compose up --build
```

On first boot:

1. `postgres` initializes from `infra/db/postgres/init.sql` (every spec §3 table).
2. `neo4j` comes up; constraints and indexes are loaded via the mounted
   `infra/db/neo4j/init.cypher` when the API first connects.
3. `minio-init` creates the `raw-output`, `evidence`, and `reports` buckets.
4. `api` becomes available at `http://localhost:8000`.
5. `frontend` becomes available at `http://localhost:3000`.

## Create the first admin

After first boot, run the seed script to create an admin user:

```bash
docker compose exec api python -m scripts.seed \
    --admin-email you@lockridgesecurity.com \
    --admin-password 'change-me-on-first-login'
```

The seed script is idempotent (safe to run more than once).

## Day-to-day

```bash
# Start everything
docker compose up -d

# Tail API logs
docker compose logs -f api worker

# Open a Postgres shell
docker compose exec postgres psql -U $POSTGRES_USER $POSTGRES_DB

# Open a Neo4j browser
# http://localhost:7474   (user: neo4j, password: from .env)

# MinIO console
# http://localhost:9001

# Stop everything (keeps volumes)
docker compose down

# Reset everything (DESTROYS data)
docker compose down -v
```

## Running tests

```bash
docker compose exec api pytest -v
docker compose exec worker pytest -v
```

The full test suite enforces the spec §12 acceptance criteria. CI runs
the same commands against the same images.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `postgres` keeps restarting | Bad `POSTGRES_PASSWORD` in `.env`, or the volume is from a previous run with a different password. `docker compose down -v` to reset. |
| `neo4j` fails health check | `NEO4J_AUTH` does not match `NEO4J_PASSWORD`. They must be kept in sync. |
| `api` cannot reach `postgres` | The `depends_on: condition: service_healthy` should prevent this; if it persists, check `docker compose logs postgres` for init errors. |
| `worker` cannot launch tool containers | The Docker socket bind-mount may be missing on the host. Check `docker-compose.yml` and that `/var/run/docker.sock` exists. |
| AI endpoints return 500 | `ANTHROPIC_API_KEY` is unset or invalid. Non-AI endpoints work fine without it. |
