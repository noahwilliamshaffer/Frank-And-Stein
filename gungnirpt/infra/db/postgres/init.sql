-- GungnirPT Postgres schema (authoritative).
--
-- Implements every table defined in the GungnirPT build specification §3.
-- This file is loaded by docker-entrypoint-initdb.d at first boot.
-- After first boot, all further schema changes must go through Alembic.
--
-- (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS "citext";     -- case-insensitive email

-- =========================================================================
-- USERS / ENGAGEMENTS / MEMBERSHIP
-- =========================================================================

CREATE TABLE users (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    email           CITEXT      NOT NULL UNIQUE,
    password_hash   TEXT        NOT NULL,
    role            TEXT        NOT NULL
                                CHECK (role IN ('admin', 'team_lead', 'pentester', 'viewer')),
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_users_role ON users(role);

CREATE TABLE engagements (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT        NOT NULL,
    client_name     TEXT,
    description     TEXT,
    status          TEXT        NOT NULL DEFAULT 'active'
                                CHECK (status IN ('active', 'paused', 'completed', 'archived')),
    created_by      UUID        NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_engagements_status ON engagements(status);
CREATE INDEX idx_engagements_created_by ON engagements(created_by);

CREATE TABLE engagement_members (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    user_id         UUID        NOT NULL REFERENCES users(id),
    role            TEXT        NOT NULL
                                CHECK (role IN ('lead', 'member', 'viewer')),
    added_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, user_id)
);
CREATE INDEX idx_engagement_members_user ON engagement_members(user_id);

-- =========================================================================
-- SCOPE / ASSETS
-- =========================================================================

CREATE TABLE scopes (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    type            TEXT        NOT NULL
                                CHECK (type IN ('domain', 'ip', 'cidr', 'url', 'asn')),
    value           TEXT        NOT NULL,
    approved        BOOLEAN     NOT NULL DEFAULT FALSE,
    approved_by     UUID        REFERENCES users(id),
    approved_at     TIMESTAMPTZ,
    notes           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_scopes_engagement ON scopes(engagement_id);
CREATE INDEX idx_scopes_approved ON scopes(engagement_id, approved);

-- artifact_provenance is referenced from many tables; forward-declare it
-- here so foreign keys can be added cleanly below.
CREATE TABLE artifact_provenance (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    artifact_type           TEXT        NOT NULL
                                        CHECK (artifact_type IN (
                                            'raw_output', 'sanitized_output', 'finding',
                                            'ai_summary', 'evidence', 'report_section', 'asset'
                                        )),
    artifact_id             UUID        NOT NULL,
    origin                  TEXT        NOT NULL
                                        CHECK (origin IN (
                                            'tool_derived', 'human_created', 'ai_generated',
                                            'sanitized', 'transformed', 'verified'
                                        )),
    source_tool             TEXT,
    source_execution_id     UUID,   -- FK added after executions table created
    source_agent            TEXT,
    parent_id               UUID        REFERENCES artifact_provenance(id),
    provenance_chain        UUID[]      NOT NULL DEFAULT '{}',
    is_verified             BOOLEAN     NOT NULL DEFAULT FALSE,
    verified_by             UUID        REFERENCES users(id),
    verified_at             TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_provenance_artifact ON artifact_provenance(artifact_type, artifact_id);
CREATE INDEX idx_provenance_parent ON artifact_provenance(parent_id);

CREATE TABLE assets (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    type            TEXT        NOT NULL
                                CHECK (type IN ('host', 'domain', 'service', 'url', 'user', 'credential', 'cloud_role')),
    value           TEXT        NOT NULL,
    metadata        JSONB,
    provenance_id   UUID        REFERENCES artifact_provenance(id),
    discovered_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_assets_engagement_type ON assets(engagement_id, type);

-- =========================================================================
-- TOOL MANIFESTS  (referenced by executions; defined first)
-- =========================================================================

CREATE TABLE tool_manifests (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tool                    TEXT        NOT NULL,
    version                 TEXT        NOT NULL,
    image                   TEXT        NOT NULL,
    image_digest            TEXT        NOT NULL UNIQUE,
    author                  TEXT        NOT NULL,
    signed_at               TIMESTAMPTZ NOT NULL,
    signature               TEXT        NOT NULL,
    public_key_id           TEXT        NOT NULL,
    capabilities_required   JSONB       NOT NULL,
    isolation_profile       TEXT        NOT NULL CHECK (isolation_profile IN ('A', 'B', 'C', 'D')),
    max_runtime_seconds     INT         NOT NULL,
    output_paths            TEXT[]      NOT NULL DEFAULT '{}',
    network_policy          TEXT        NOT NULL
                                        CHECK (network_policy IN ('none', 'scope_allowlist', 'explicit_allowlist')),
    data_classifications    TEXT[]      NOT NULL DEFAULT '{}',
    risk_level_minimum      TEXT        NOT NULL CHECK (risk_level_minimum IN ('R0','R1','R2','R3','R4','R5')),
    trusted_by              TEXT[]      NOT NULL DEFAULT '{}',
    is_active               BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at              TIMESTAMPTZ,
    revocation_reason       TEXT
);
CREATE INDEX idx_tool_manifests_tool ON tool_manifests(tool, version);
CREATE INDEX idx_tool_manifests_active ON tool_manifests(is_active) WHERE is_active = TRUE;

-- =========================================================================
-- APPROVALS  (forward-declared; referenced by executions and vice versa)
-- =========================================================================

CREATE TABLE approvals (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id       UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    execution_id        UUID,   -- FK added after executions created
    risk_level          TEXT        NOT NULL CHECK (risk_level IN ('R4', 'R5')),
    action_type         TEXT        NOT NULL,
    target              TEXT        NOT NULL,
    justification       TEXT        NOT NULL,
    expected_impact     TEXT,
    rollback_condition  TEXT,
    status              TEXT        NOT NULL DEFAULT 'pending'
                                    CHECK (status IN ('pending', 'approved', 'denied')),
    requested_by        UUID        NOT NULL REFERENCES users(id),
    reviewed_by         UUID        REFERENCES users(id),
    reviewed_at         TIMESTAMPTZ,
    review_notes        TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Self-approval forbidden at app layer. Enforced at DB layer too:
    CONSTRAINT no_self_approval CHECK (reviewed_by IS NULL OR reviewed_by <> requested_by)
);
CREATE INDEX idx_approvals_status ON approvals(status);
CREATE INDEX idx_approvals_engagement ON approvals(engagement_id);

-- =========================================================================
-- EXECUTIONS
-- =========================================================================

CREATE TABLE executions (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id       UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    scope_id            UUID        REFERENCES scopes(id),
    adapter             TEXT        NOT NULL
                                    CHECK (adapter IN ('docker', 'kubernetes', 'redamon', 'mythic', 'sliver', 'custom')),
    tool                TEXT        NOT NULL,
    action              TEXT        NOT NULL,
    target              TEXT        NOT NULL,
    risk_level          TEXT        NOT NULL CHECK (risk_level IN ('R0','R1','R2','R3','R4','R5')),
    status              TEXT        NOT NULL DEFAULT 'pending'
                                    CHECK (status IN ('pending', 'approved', 'running',
                                                      'completed', 'completed_flagged',
                                                      'failed', 'cancelled')),
    requested_by        UUID        NOT NULL REFERENCES users(id),
    approval_id         UUID        REFERENCES approvals(id),
    container_id        TEXT,
    image_digest        TEXT,
    iptables_rules      JSONB,
    capability_set      JSONB,
    isolation_profile   TEXT        CHECK (isolation_profile IN ('A', 'B', 'C', 'D')),
    manifest_id         UUID        REFERENCES tool_manifests(id),
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_executions_engagement_status ON executions(engagement_id, status);
CREATE INDEX idx_executions_status ON executions(status);
CREATE INDEX idx_executions_created_at ON executions(created_at DESC);

-- Now add the deferred FKs that point at executions.
ALTER TABLE artifact_provenance
    ADD CONSTRAINT fk_provenance_source_exec
    FOREIGN KEY (source_execution_id) REFERENCES executions(id);

ALTER TABLE approvals
    ADD CONSTRAINT fk_approvals_execution
    FOREIGN KEY (execution_id) REFERENCES executions(id);

CREATE TABLE execution_logs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id    UUID        NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
    level           TEXT        NOT NULL DEFAULT 'info',
    message         TEXT        NOT NULL,
    raw_output      TEXT,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_execution_logs_exec ON execution_logs(execution_id, logged_at);

CREATE TABLE sanitized_tool_outputs (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id        UUID        NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
    raw_output_ref      TEXT,
    parsed_json         JSONB,
    sanitizer_version   TEXT        NOT NULL,
    injection_flags     JSONB       NOT NULL DEFAULT '[]'::jsonb,
    is_safe             BOOLEAN     NOT NULL DEFAULT TRUE,
    provenance_id       UUID        REFERENCES artifact_provenance(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_sanitized_exec ON sanitized_tool_outputs(execution_id);
CREATE INDEX idx_sanitized_unsafe ON sanitized_tool_outputs(is_safe) WHERE is_safe = FALSE;

-- =========================================================================
-- FINDINGS / EVIDENCE
-- =========================================================================

CREATE TABLE findings (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id           UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title                   TEXT        NOT NULL,
    description             TEXT,
    severity                TEXT        NOT NULL DEFAULT 'info'
                                        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status                  TEXT        NOT NULL DEFAULT 'open'
                                        CHECK (status IN ('open', 'confirmed', 'false_positive', 'remediated')),
    verification_state      TEXT        NOT NULL DEFAULT 'unverified'
                                        CHECK (verification_state IN (
                                            'unverified', 'tool_observed', 'ai_suggested',
                                            'human_confirmed', 'client_reported'
                                        )),
    cvss_score              NUMERIC(4,1),
    cve_ids                 TEXT[]      NOT NULL DEFAULT '{}',
    remediation             TEXT,
    ai_summary              TEXT,
    ai_summary_verified     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_by              UUID        REFERENCES users(id),
    source_execution_id     UUID        REFERENCES executions(id),
    provenance_id           UUID        REFERENCES artifact_provenance(id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_findings_engagement_severity ON findings(engagement_id, severity);
CREATE INDEX idx_findings_engagement_state ON findings(engagement_id, verification_state);

CREATE TABLE finding_assets (
    finding_id  UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    asset_id    UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, asset_id)
);

CREATE TABLE evidence (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id          UUID        NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    type                TEXT        NOT NULL
                                    CHECK (type IN ('screenshot', 'log', 'request_response', 'file', 'note')),
    storage_key         TEXT        NOT NULL,
    storage_hash        TEXT        NOT NULL,
    filename            TEXT,
    description         TEXT,
    verification_state  TEXT        NOT NULL DEFAULT 'unverified'
                                    CHECK (verification_state IN (
                                        'unverified', 'tool_observed', 'ai_suggested',
                                        'human_confirmed', 'client_reported'
                                    )),
    provenance_id       UUID        REFERENCES artifact_provenance(id),
    uploaded_by         UUID        REFERENCES users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_evidence_finding ON evidence(finding_id);

-- =========================================================================
-- AI CONTEXT BUNDLES / REPORTS
-- =========================================================================

CREATE TABLE ai_context_bundles (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id       UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    operator_task       TEXT        NOT NULL,
    scope_summary       TEXT,
    asset_ids           UUID[]      NOT NULL DEFAULT '{}',
    finding_ids         UUID[]      NOT NULL DEFAULT '{}',
    evidence_ids        UUID[]      NOT NULL DEFAULT '{}',
    execution_ids       UUID[]      NOT NULL DEFAULT '{}',
    graph_snapshot      JSONB,
    approval_history    JSONB,
    risk_constraints    TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_ai_bundles_engagement ON ai_context_bundles(engagement_id);

CREATE TABLE reports (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID        NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    storage_key     TEXT        NOT NULL,
    storage_hash    TEXT        NOT NULL,
    finding_count   INT,
    generated_by    UUID        REFERENCES users(id),
    provenance_id   UUID        REFERENCES artifact_provenance(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_reports_engagement ON reports(engagement_id);

-- =========================================================================
-- AUDIT LOGS (standard) + AUDIT CHAIN (tamper-evident, append-only)
-- =========================================================================

CREATE TABLE audit_logs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   UUID        REFERENCES engagements(id),
    user_id         UUID        REFERENCES users(id),
    action          TEXT        NOT NULL,
    resource_type   TEXT,
    resource_id     UUID,
    details         JSONB,
    ip_address      TEXT,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_logs_engagement_time ON audit_logs(engagement_id, logged_at DESC);
CREATE INDEX idx_audit_logs_user_time ON audit_logs(user_id, logged_at DESC);

-- audit_chain: tamper-evident append-only hash chain.
-- entry_hash = SHA-256( previous_hash || entry_id || logged_at(ISO) ||
--                       action || coalesce(resource_id,'') ||
--                       sorted-keys JSON of details )
-- Genesis previous_hash = SHA-256( 'GUNGNIRPT_GENESIS' ).
-- A BEFORE UPDATE OR DELETE trigger raises an exception so rows can
-- never change, making tampering detectable on replay.
CREATE TABLE audit_chain (
    id              BIGSERIAL   PRIMARY KEY,
    entry_id        UUID        NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    previous_id     BIGINT      REFERENCES audit_chain(id),
    previous_hash   TEXT        NOT NULL,
    engagement_id   UUID,
    user_id         UUID,
    action          TEXT        NOT NULL,
    resource_type   TEXT,
    resource_id     UUID,
    details         JSONB,
    ip_address      TEXT,
    entry_hash      TEXT        NOT NULL,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_chain_engagement ON audit_chain(engagement_id, id);
CREATE INDEX idx_audit_chain_logged ON audit_chain(logged_at DESC);

CREATE OR REPLACE FUNCTION audit_chain_block_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_chain is append-only; % is forbidden', TG_OP
        USING ERRCODE = '55006';   -- object_not_in_prerequisite_state
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_chain_no_update
    BEFORE UPDATE ON audit_chain
    FOR EACH ROW EXECUTE FUNCTION audit_chain_block_mutation();

CREATE TRIGGER trg_audit_chain_no_delete
    BEFORE DELETE ON audit_chain
    FOR EACH ROW EXECUTE FUNCTION audit_chain_block_mutation();

CREATE TABLE execution_audit_snapshots (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id    UUID        NOT NULL,   -- NO FK: must survive execution row deletion
    engagement_id   UUID        NOT NULL,
    snapshot_data   JSONB       NOT NULL,
    snapshot_hash   TEXT        NOT NULL,
    chained_to      BIGINT      REFERENCES audit_chain(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_exec_snapshots_exec ON execution_audit_snapshots(execution_id);

-- =========================================================================
-- CREDENTIAL LEASES (ephemeral, metadata only — never store values)
-- =========================================================================

CREATE TABLE credential_leases (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id        UUID        REFERENCES executions(id),
    engagement_id       UUID        REFERENCES engagements(id),
    credential_type     TEXT        NOT NULL
                                    CHECK (credential_type IN ('ssh_key', 'api_token', 'password',
                                                              'session_cookie', 'certificate', 'other')),
    issuer              TEXT        NOT NULL,
    vault_lease_id      TEXT,
    ttl_seconds         INT         NOT NULL,
    issued_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    revocation_status   TEXT        NOT NULL DEFAULT 'active'
                                    CHECK (revocation_status IN ('active', 'revoked', 'expired', 'revocation_failed')),
    revocation_error    TEXT,
    job_completed       BOOLEAN     NOT NULL DEFAULT FALSE
);
CREATE INDEX idx_cred_leases_status ON credential_leases(revocation_status);
CREATE INDEX idx_cred_leases_expires ON credential_leases(expires_at) WHERE revocation_status = 'active';

-- =========================================================================
-- MANIFEST VERIFICATION LOG
-- =========================================================================

CREATE TABLE manifest_verification_log (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    manifest_id     UUID        NOT NULL REFERENCES tool_manifests(id),
    execution_id    UUID        REFERENCES executions(id),
    verified_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    result          TEXT        NOT NULL CHECK (result IN ('pass', 'fail')),
    failure_reason  TEXT
);
CREATE INDEX idx_manifest_verif_log_manifest ON manifest_verification_log(manifest_id, verified_at DESC);

-- =========================================================================
-- POLICY TABLES
-- =========================================================================

CREATE TABLE global_policy (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    key         TEXT        NOT NULL UNIQUE,
    value       JSONB       NOT NULL,
    description TEXT,
    updated_by  UUID        REFERENCES users(id),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE org_policy (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_name     TEXT        NOT NULL,
    description     TEXT,
    rules           JSONB       NOT NULL,
    priority        INT         NOT NULL,
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_by      UUID        REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_org_policy_priority ON org_policy(priority DESC) WHERE is_active = TRUE;

CREATE TABLE engagement_policy (
    id                          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id               UUID        NOT NULL UNIQUE REFERENCES engagements(id) ON DELETE CASCADE,
    require_approval_r2         BOOLEAN     NOT NULL DEFAULT FALSE,
    require_approval_r3         BOOLEAN     NOT NULL DEFAULT FALSE,
    require_dual_approval_r4    BOOLEAN     NOT NULL DEFAULT FALSE,
    max_concurrent_executions   INT         NOT NULL DEFAULT 5,
    allowed_tools               TEXT[]      NOT NULL DEFAULT '{}',
    allowed_adapters            TEXT[]      NOT NULL DEFAULT '{}',
    egress_policy               TEXT        NOT NULL DEFAULT 'scope_only'
                                            CHECK (egress_policy IN ('scope_only', 'explicit_allowlist', 'none')),
    custom_rules                JSONB,
    updated_by                  UUID        REFERENCES users(id),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE capability_rules (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    capability              TEXT        NOT NULL,
    risk_level_minimum      TEXT        CHECK (risk_level_minimum IN ('R0','R1','R2','R3','R4','R5')),
    requires_approval       BOOLEAN     NOT NULL DEFAULT FALSE,
    is_globally_denied      BOOLEAN     NOT NULL DEFAULT FALSE,
    description             TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX idx_capability_rules_capability ON capability_rules(capability);

-- policy_decisions: append-only, same trigger pattern as audit_chain.
CREATE TABLE policy_decisions (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id        UUID        NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
    decision            TEXT        NOT NULL CHECK (decision IN ('allow', 'deny', 'escalate')),
    decision_reason     TEXT        NOT NULL,
    rules_evaluated     JSONB       NOT NULL,
    deciding_rule       TEXT        NOT NULL,
    decided_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_policy_decisions_exec ON policy_decisions(execution_id);

CREATE OR REPLACE FUNCTION policy_decisions_block_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'policy_decisions is append-only; % is forbidden', TG_OP
        USING ERRCODE = '55006';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_policy_decisions_no_update
    BEFORE UPDATE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION policy_decisions_block_mutation();

CREATE TRIGGER trg_policy_decisions_no_delete
    BEFORE DELETE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION policy_decisions_block_mutation();

-- =========================================================================
-- TRIGGER: updated_at maintenance
-- =========================================================================

CREATE OR REPLACE FUNCTION touch_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated_at         BEFORE UPDATE ON users        FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER trg_engagements_updated_at   BEFORE UPDATE ON engagements  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER trg_findings_updated_at      BEFORE UPDATE ON findings     FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
