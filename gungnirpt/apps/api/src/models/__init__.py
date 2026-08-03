"""SQLAlchemy ORM models for every table in ``infra/db/postgres/init.sql``.

Importing this package imports every model, ensuring all tables are
registered against ``Base.metadata`` for Alembic and for any tooling
that walks the metadata.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from .ai import AIContextBundle, Report
from .approval import Approval
from .audit import AuditChain, AuditLog, ExecutionAuditSnapshot
from .credential import CredentialLease
from .engagement import Asset, Engagement, EngagementMember, Scope
from .execution import Execution, ExecutionLog, SanitizedToolOutput
from .finding import Evidence, Finding, FindingAsset
from .identity import User
from .manifest import ManifestVerificationLog, ToolManifest
from .policy import (
    CapabilityRule,
    EngagementPolicy,
    GlobalPolicy,
    OrgPolicy,
    PolicyDecision,
)
from .provenance import ArtifactProvenance

__all__ = [
    "AIContextBundle",
    "Approval",
    "ArtifactProvenance",
    "Asset",
    "AuditChain",
    "AuditLog",
    "CapabilityRule",
    "CredentialLease",
    "Engagement",
    "EngagementMember",
    "EngagementPolicy",
    "Evidence",
    "Execution",
    "ExecutionAuditSnapshot",
    "ExecutionLog",
    "Finding",
    "FindingAsset",
    "GlobalPolicy",
    "ManifestVerificationLog",
    "OrgPolicy",
    "PolicyDecision",
    "Report",
    "SanitizedToolOutput",
    "Scope",
    "ToolManifest",
    "User",
]
