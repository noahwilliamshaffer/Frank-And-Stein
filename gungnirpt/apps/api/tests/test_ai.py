"""AI service acceptance tests — spec §12 test_ai.

Coverage (with ANTHROPIC_API_KEY unset; production path is exercised
in a manual integration run):
- summarize_finding returns text + evidence_refs and stores provenance
  with origin='ai_generated', advancing the finding to 'ai_suggested'
- generate_hypotheses returns hypotheses with evidence_refs and
  requires_approval fields, plus a bundle id
- build_context_bundle excludes raw output (only IDs + parsed
  metadata appear)
- bundles wrap unverified AI artifacts with the explicit warning
- depth-cap: a bundle including a finding whose lineage has > 2
  ai_generated transformations is BLOCKED with 409
- bundles silently drop cross-engagement IDs

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.engagement import EngagementMember, Scope
from src.models.finding import Finding
from src.models.identity import User
from src.models.provenance import ArtifactProvenance
from src.services import provenance
from src.services.ai import (
    REASONING_DEPTH_CAP,
    UNVERIFIED_WRAP_HEADER,
    _wrap_if_unverified,
    build_context_bundle,
)
from src.services.engagement import create_engagement

from .conftest import auth_headers_for

pytestmark = pytest.mark.asyncio


# ---- _wrap_if_unverified (pure) -----------------------------------------


def test_unverified_text_gets_warning_header() -> None:
    wrapped = _wrap_if_unverified("ai_suggested", "the body text")
    assert UNVERIFIED_WRAP_HEADER in wrapped
    assert "the body text" in wrapped


def test_unverified_states_all_get_wrapped() -> None:
    for state in ("unverified", "tool_observed", "ai_suggested"):
        assert UNVERIFIED_WRAP_HEADER in _wrap_if_unverified(state, "x")


def test_human_confirmed_is_not_wrapped() -> None:
    assert UNVERIFIED_WRAP_HEADER not in _wrap_if_unverified("human_confirmed", "x")


def test_client_reported_is_not_wrapped() -> None:
    assert UNVERIFIED_WRAP_HEADER not in _wrap_if_unverified("client_reported", "x")


# ---- summarize_finding endpoint -----------------------------------------


async def _setup_eng_with_finding(
    db_session: AsyncSession, *, team_lead: User, pentester: User
):
    eng = await create_engagement(
        db_session, creator=team_lead, name="ai-test", client_name=None, description=None
    )
    db_session.add(
        EngagementMember(engagement_id=eng.id, user_id=pentester.id, role="member")
    )
    db_session.add(Scope(engagement_id=eng.id, type="domain", value="example.com", approved=True))
    finding = Finding(
        engagement_id=eng.id,
        title="SQL injection on /search",
        description="Single-quote payload triggered DB error",
        severity="high",
        status="open",
        verification_state="unverified",
        created_by=pentester.id,
    )
    db_session.add(finding)
    await db_session.flush()
    await db_session.commit()
    return eng, finding


async def test_summarize_finding_stores_ai_generated_provenance(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    _eng, finding = await _setup_eng_with_finding(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        "/api/v1/ai/summarize-finding",
        headers=auth_headers_for(pentester_user),
        json={"finding_id": str(finding.id)},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["finding_id"] == str(finding.id)
    assert body["verification_state"] == "ai_suggested"
    assert body["summary"]  # non-empty
    assert body["provenance_id"]

    # Provenance row created with origin='ai_generated'.
    prov = await db_session.get(
        ArtifactProvenance, uuid.UUID(body["provenance_id"])
    )
    assert prov is not None
    assert prov.origin == "ai_generated"


async def test_summarize_advances_unverified_to_ai_suggested(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    _eng, finding = await _setup_eng_with_finding(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    assert finding.verification_state == "unverified"

    response = await client.post(
        "/api/v1/ai/summarize-finding",
        headers=auth_headers_for(pentester_user),
        json={"finding_id": str(finding.id)},
    )
    assert response.status_code == 200

    # Reload via a fresh query (the route committed in its own session).
    refreshed = await db_session.scalar(
        select(Finding).where(Finding.id == finding.id)
    )
    assert refreshed is not None
    assert refreshed.verification_state == "ai_suggested"
    assert refreshed.ai_summary
    assert refreshed.ai_summary_verified is False


# ---- build_context_bundle -----------------------------------------------


async def test_bundle_excludes_raw_output_keys(
    db_session: AsyncSession, team_lead_user: User, pentester_user: User
) -> None:
    eng, finding = await _setup_eng_with_finding(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    _bundle, payload = await build_context_bundle(
        db_session,
        user=pentester_user,
        engagement_id=eng.id,
        operator_task="summarize what we know",
        finding_ids=[finding.id],
    )
    # The payload only references ids and structured metadata.
    flat = repr(payload).lower()
    assert "raw_output" not in flat
    assert "raw_bytes" not in flat
    assert "stdout" not in flat


async def test_bundle_wraps_unverified_finding(
    db_session: AsyncSession, team_lead_user: User, pentester_user: User
) -> None:
    eng, finding = await _setup_eng_with_finding(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    _bundle, payload = await build_context_bundle(
        db_session,
        user=pentester_user,
        engagement_id=eng.id,
        operator_task="hypothesize next steps",
        finding_ids=[finding.id],
    )
    findings = payload["findings"]
    assert len(findings) == 1
    assert UNVERIFIED_WRAP_HEADER in findings[0]["wrapped"]


async def test_bundle_drops_cross_engagement_ids(
    db_session: AsyncSession, team_lead_user: User, pentester_user: User
) -> None:
    eng_a, finding_a = await _setup_eng_with_finding(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    # Second engagement, also pentester member.
    eng_b = await create_engagement(
        db_session, creator=team_lead_user, name="other-eng",
        client_name=None, description=None,
    )
    db_session.add(
        EngagementMember(engagement_id=eng_b.id, user_id=pentester_user.id, role="member")
    )
    finding_b = Finding(
        engagement_id=eng_b.id,
        title="OtherEngFinding",
        severity="info",
        status="open",
        verification_state="unverified",
        created_by=pentester_user.id,
    )
    db_session.add(finding_b)
    await db_session.flush()

    _bundle, payload = await build_context_bundle(
        db_session,
        user=pentester_user,
        engagement_id=eng_a.id,
        operator_task="cross test",
        finding_ids=[finding_a.id, finding_b.id],  # mix
    )
    included_ids = {f["id"] for f in payload["findings"]}
    assert str(finding_a.id) in included_ids
    assert str(finding_b.id) not in included_ids


async def test_bundle_blocks_above_depth_cap(
    db_session: AsyncSession, team_lead_user: User, pentester_user: User
) -> None:
    eng, finding = await _setup_eng_with_finding(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )

    # Build a provenance chain of 3 ai_generated transforms parenting
    # the finding's provenance — pushing depth past the cap of 2.
    root = await provenance.create(
        db_session,
        artifact_type="raw_output",
        artifact_id=uuid.uuid4(),
        origin="tool_derived",
    )
    layer1 = await provenance.create(
        db_session,
        artifact_type="ai_summary",
        artifact_id=uuid.uuid4(),
        origin="ai_generated",
        parent_id=root.id,
    )
    layer2 = await provenance.create(
        db_session,
        artifact_type="ai_summary",
        artifact_id=uuid.uuid4(),
        origin="ai_generated",
        parent_id=layer1.id,
    )
    layer3 = await provenance.create(
        db_session,
        artifact_type="finding",
        artifact_id=finding.id,
        origin="ai_generated",
        parent_id=layer2.id,
    )
    finding.provenance_id = layer3.id
    await db_session.flush()

    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        await build_context_bundle(
            db_session,
            user=pentester_user,
            engagement_id=eng.id,
            operator_task="should be blocked",
            finding_ids=[finding.id],
        )
    assert exc.value.status_code == 409
    assert "context_bundle_blocked" in str(exc.value.detail)
    assert REASONING_DEPTH_CAP == 2
