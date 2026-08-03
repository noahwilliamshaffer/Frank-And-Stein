"""Finding acceptance tests — spec §12 test_findings.

Coverage:
- pentester member creates finding -> 201, provenance written
- non-member create -> 403
- non-member list -> 403
- verification transitions follow the state machine
- ai_suggested -> human_confirmed advance works
- human_confirmed is terminal (no downgrade)
- client_reported requires team_lead+

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.engagement import EngagementMember
from src.models.finding import Finding
from src.models.identity import User
from src.services.engagement import create_engagement

from .conftest import auth_headers_for

pytestmark = pytest.mark.asyncio


async def _setup_eng(
    db_session: AsyncSession,
    *,
    creator: User,
    pentester: User | None = None,
):
    eng = await create_engagement(
        db_session, creator=creator, name="findings-test",
        client_name=None, description=None,
    )
    if pentester is not None:
        db_session.add(
            EngagementMember(
                engagement_id=eng.id, user_id=pentester.id, role="member"
            )
        )
    await db_session.flush()
    await db_session.commit()
    return eng


async def test_member_creates_finding(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        f"/api/v1/engagements/{eng.id}/findings",
        headers=auth_headers_for(pentester_user),
        json={
            "title": "Exposed admin panel",
            "description": "/admin reachable without auth",
            "severity": "high",
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["severity"] == "high"
    assert body["status"] == "open"
    assert body["verification_state"] == "unverified"
    assert body["provenance_id"] is not None


async def test_non_member_create_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    # team_lead's engagement, pentester is NOT a member.
    eng = await _setup_eng(db_session, creator=team_lead_user, pentester=None)
    response = await client.post(
        f"/api/v1/engagements/{eng.id}/findings",
        headers=auth_headers_for(pentester_user),
        json={"title": "x", "description": "x", "severity": "info"},
    )
    assert response.status_code == 403


async def test_non_member_list_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng(db_session, creator=team_lead_user, pentester=None)
    response = await client.get(
        f"/api/v1/engagements/{eng.id}/findings",
        headers=auth_headers_for(pentester_user),
    )
    assert response.status_code == 403


async def test_advance_to_human_confirmed(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    finding = Finding(
        engagement_id=eng.id,
        title="t",
        severity="info",
        status="open",
        verification_state="ai_suggested",
        created_by=pentester_user.id,
    )
    db_session.add(finding)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/findings/{finding.id}/verify",
        headers=auth_headers_for(pentester_user),
        json={"state": "human_confirmed", "notes": "verified by reproduction"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verification_state"] == "human_confirmed"


async def test_human_confirmed_is_terminal(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    finding = Finding(
        engagement_id=eng.id,
        title="terminal",
        severity="info",
        status="open",
        verification_state="human_confirmed",
        created_by=pentester_user.id,
    )
    db_session.add(finding)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/findings/{finding.id}/verify",
        headers=auth_headers_for(pentester_user),
        json={"state": "tool_observed"},
    )
    assert response.status_code == 409


async def test_client_reported_requires_lead(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    finding = Finding(
        engagement_id=eng.id,
        title="for-client",
        severity="info",
        status="open",
        verification_state="unverified",
        created_by=pentester_user.id,
    )
    db_session.add(finding)
    await db_session.flush()
    await db_session.commit()

    # Pentester cannot set client_reported.
    response = await client.post(
        f"/api/v1/findings/{finding.id}/verify",
        headers=auth_headers_for(pentester_user),
        json={"state": "client_reported"},
    )
    assert response.status_code == 403

    # Team lead can.
    response = await client.post(
        f"/api/v1/findings/{finding.id}/verify",
        headers=auth_headers_for(team_lead_user),
        json={"state": "client_reported"},
    )
    # team_lead is the engagement creator -> member -> allowed.
    assert response.status_code == 200


async def test_patch_finding_updates_fields(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    finding = Finding(
        engagement_id=eng.id,
        title="original",
        severity="info",
        status="open",
        verification_state="unverified",
        created_by=pentester_user.id,
    )
    db_session.add(finding)
    await db_session.flush()
    await db_session.commit()

    response = await client.patch(
        f"/api/v1/findings/{finding.id}",
        headers=auth_headers_for(pentester_user),
        json={"severity": "critical", "remediation": "Apply patch X"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["severity"] == "critical"
    assert body["remediation"] == "Apply patch X"
