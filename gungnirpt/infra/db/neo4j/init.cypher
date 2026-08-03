// GungnirPT Neo4j attack-graph initialization.
//
// Creates uniqueness constraints and lookup indexes for every node type
// defined in the GungnirPT build specification §4. The graph write layer
// itself ships in Phase 2; this file initializes the database so it is
// ready when that phase begins.
//
// Run automatically on first boot via the cypher-shell entrypoint, or
// manually with:  cypher-shell -u neo4j -p <pw> -f init.cypher
//
// (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.

// --- Uniqueness constraints (one node per id, scoped where appropriate) ---

CREATE CONSTRAINT engagement_id_unique IF NOT EXISTS
    FOR (n:Engagement) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT host_id_unique IF NOT EXISTS
    FOR (n:Host) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT domain_id_unique IF NOT EXISTS
    FOR (n:Domain) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT service_id_unique IF NOT EXISTS
    FOR (n:Service) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT user_id_unique IF NOT EXISTS
    FOR (n:User) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT credential_id_unique IF NOT EXISTS
    FOR (n:Credential) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT vulnerability_id_unique IF NOT EXISTS
    FOR (n:Vulnerability) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT finding_id_unique IF NOT EXISTS
    FOR (n:Finding) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT evidence_id_unique IF NOT EXISTS
    FOR (n:Evidence) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT execution_id_unique IF NOT EXISTS
    FOR (n:Execution) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT approval_id_unique IF NOT EXISTS
    FOR (n:Approval) REQUIRE n.id IS UNIQUE;

CREATE CONSTRAINT cloudrole_id_unique IF NOT EXISTS
    FOR (n:CloudRole) REQUIRE n.id IS UNIQUE;

// --- Correlation keys (used by MERGE during ingestion) ---
//
// Per spec §4 entity correlation rules:
//   - Host is the same node if IP matches within engagement
//   - Service is the same if host IP + port + protocol match
//   - Vulnerability is the same if CVE id matches globally, or
//     template_id matches within engagement
//
// We back these with composite indexes for fast MERGE.

CREATE INDEX host_ip_engagement IF NOT EXISTS
    FOR (n:Host) ON (n.ip, n.engagement_id);

CREATE INDEX domain_name_engagement IF NOT EXISTS
    FOR (n:Domain) ON (n.name, n.engagement_id);

CREATE INDEX service_key IF NOT EXISTS
    FOR (n:Service) ON (n.host_ip, n.port, n.protocol, n.engagement_id);

CREATE INDEX vulnerability_cve IF NOT EXISTS
    FOR (n:Vulnerability) ON (n.cve_id);

CREATE INDEX vulnerability_template_engagement IF NOT EXISTS
    FOR (n:Vulnerability) ON (n.template_id, n.engagement_id);

// --- Query indexes (used by the UI, hypothesis ranking, etc.) ---

CREATE INDEX finding_severity IF NOT EXISTS
    FOR (n:Finding) ON (n.severity);

CREATE INDEX finding_verification_state IF NOT EXISTS
    FOR (n:Finding) ON (n.verification_state);

CREATE INDEX finding_engagement IF NOT EXISTS
    FOR (n:Finding) ON (n.engagement_id);

CREATE INDEX service_port IF NOT EXISTS
    FOR (n:Service) ON (n.port);

CREATE INDEX execution_engagement_status IF NOT EXISTS
    FOR (n:Execution) ON (n.engagement_id, n.status);
