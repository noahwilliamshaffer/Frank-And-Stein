# 04 — Database schema

The authoritative schema lives in `infra/db/postgres/init.sql`. This
document is a plain-English guide to what each table is for and the
non-obvious decisions baked into the SQL.

## Identity and access

- **`users`** — one row per account. Email is unique and
  case-insensitive (`citext`). `role` is one of `admin`, `team_lead`,
  `pentester`, `viewer`. `password_hash` holds the bcrypt hash; raw
  passwords never appear here or anywhere else.
- **`engagement_members`** — the join between users and engagements.
  The `UNIQUE(engagement_id, user_id)` constraint guarantees each
  user appears at most once per engagement.

## Scope and assets

- **`scopes`** — authorized targets for an engagement. An entry counts
  as in-scope only once `approved = true`. The `type` constraint
  enforces the five categories: `domain`, `ip`, `cidr`, `url`, `asn`.
- **`assets`** — things discovered during the engagement. Includes a
  pointer to `artifact_provenance` so each discovery is traceable
  back to the execution that found it.

## Execution

- **`executions`** — central record of every tool run. The `adapter`
  column carries one of the supported backends; redamon is one of six
  options (`docker`, `kubernetes`, `redamon`, `mythic`, `sliver`,
  `custom`) and is not foundational. `status` walks the lifecycle
  `pending → approved → running → (completed | completed_flagged |
  failed | cancelled)`. `completed_flagged` is the terminal state
  reached when the sanitizer raised injection flags on the output.
- **`execution_logs`** — line-by-line log output of a run.
- **`sanitized_tool_outputs`** — the cleaned, parsed, structured form
  of a tool's output. Kept distinct from `execution_logs` because the
  raw and the sanitized are different artifacts with different trust
  levels.

## Findings and evidence

- **`findings`** — each security issue. Carries `severity` and
  `status` and, crucially, `verification_state`, which is the human
  judgment overlay on the artifact.
- **`evidence`** — proof attached to findings. Stores `storage_key`
  and `storage_hash` so the file can be retrieved from MinIO and
  proven unaltered.

## Approvals

- **`approvals`** — every request for an R4 or R5 action. The
  `no_self_approval` check constraint enforces in the database
  itself that `reviewed_by ≠ requested_by`, defense-in-depth on top
  of the UI and API checks.

## Audit

Two audit structures coexist by design:

- **`audit_logs`** — fast, ordinary "who did what" history.
- **`audit_chain`** — tamper-evident, append-only. Each row stores the
  previous row's hash; each row's `entry_hash` is computed from the
  previous hash plus its own contents. A `BEFORE UPDATE OR DELETE`
  trigger on the table raises an exception, so rows cannot be modified
  silently. Tampering is detectable by replaying the chain from the
  genesis value `SHA-256('GUNGNIRPT_GENESIS')`.

- **`execution_audit_snapshots`** — self-contained snapshots of each
  execution at the moment it completed. Deliberately has **no**
  foreign key to `executions(id)` so the snapshot survives even if
  the underlying execution row is removed.

## Provenance

- **`artifact_provenance`** — every artifact carries a row here.
  `origin` is a fixed vocabulary. `parent_id` links to the artifact
  it came from. `provenance_chain` is the full UUID array from raw
  origin to this artifact. Provenance is immutable; new records
  supersede old ones.

## Credentials

- **`credential_leases`** — tracks short-lived credentials by **type
  and issuer only**. The credential value is never written to the
  database. Vault holds the value; Postgres holds the lease metadata.

## Tool manifests and policy

- **`tool_manifests`** — registry of approved tool images. Each row
  includes the pinned `image_digest` and an ECDSA signature over a
  canonical JSON of all other fields. Verified at execution dispatch.
- **`manifest_verification_log`** — every verification attempt is
  recorded for audit replay.
- **`global_policy`** / **`org_policy`** / **`engagement_policy`** /
  **`capability_rules`** — the layered policy structure evaluated in
  fixed precedence at execution dispatch.
- **`policy_decisions`** — append-only, same trigger pattern as
  `audit_chain`. Every execution writes one row.

## Triggers and defenses

- `audit_chain` and `policy_decisions` use `BEFORE UPDATE OR DELETE`
  triggers that always `RAISE EXCEPTION`. The chain integrity is
  enforced by the database itself, not just by application code.
- `approvals.no_self_approval` is a check constraint, not just an
  application rule.
- `users.email` is `citext`, so case differences cannot create
  duplicate accounts.
- `touch_updated_at()` keeps `updated_at` columns honest without the
  application needing to remember.
