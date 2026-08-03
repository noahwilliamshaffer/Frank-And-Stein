"""Execution dispatch tests — the five-gate authorization pipeline.

Covers the spec §12 test_executions assertions:
- unapproved scope -> 403
- out-of-scope target -> 403
- R4 without approval_id -> 403
- R4 with pending approval -> 403
- R4 with denied approval -> 403
- R4 with approval from another engagement -> 403
- R2 with approved scope -> 201 pending
- cancel sets cancelled
- viewer cannot create

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.approval import Approval
from src.models.engagement import EngagementMember, Scope
from src.models.execution import Execution
from src.models.identity import User
from src.services.engagement import create_engagement

from .conftest import auth_headers_for

pytestmark = pytest.mark.asyncio


async def _setup_engagement_with_scope(
    db_session: AsyncSession,
    *,
    team_lead: User,
    pentester: User | None = None,
    scope_type: str = "domain",
    scope_value: str = "example.com",
    scope_approved: bool = True,
):
    eng = await create_engagement(
        db_session,
        creator=team_lead,
        name="exec-test",
        client_name=None,
        description=None,
    )
    scope = Scope(
        engagement_id=eng.id,
        type=scope_type,
        value=scope_value,
        approved=scope_approved,
    )
    db_session.add(scope)
    if pentester is not None:
        db_session.add(
            EngagementMember(
                engagement_id=eng.id, user_id=pentester.id, role="member"
            )
        )
    await db_session.flush()
    await db_session.commit()
    return eng, scope


# ---- happy path ---------------------------------------------------------


async def test_r2_with_approved_scope_creates_pending(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "nmap",
            "action": "port_scan",
            "target": "api.example.com",
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["risk_level"] == "R2"
    assert body["status"] == "pending"
    assert body["isolation_profile"] == "B"
    assert body["approval_id"] is None


# ---- scope gate ---------------------------------------------------------


async def test_out_of_scope_target_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "nmap",
            "action": "port_scan",
            "target": "evil.com",
        },
    )
    assert response.status_code == 403
    assert "out_of_scope" in str(response.json())


async def test_unapproved_scope_does_not_authorize(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session,
        team_lead=team_lead_user,
        pentester=pentester_user,
        scope_approved=False,
    )
    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "nmap",
            "action": "port_scan",
            "target": "example.com",
        },
    )
    assert response.status_code == 403


# ---- approval gate ------------------------------------------------------


async def test_r4_without_approval_id_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "generic",
            "action": "exploit_validate",
            "target": "api.example.com",
        },
    )
    assert response.status_code == 403
    assert "approval_required" in str(response.json())


async def test_r4_with_pending_approval_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="testing",
        status="pending",  # NOT approved
        requested_by=pentester_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "generic",
            "action": "exploit_validate",
            "target": "api.example.com",
            "approval_id": str(approval.id),
        },
    )
    assert response.status_code == 403


async def test_r4_with_denied_approval_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="testing",
        status="denied",
        requested_by=pentester_user.id,
        reviewed_by=team_lead_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "generic",
            "action": "exploit_validate",
            "target": "api.example.com",
            "approval_id": str(approval.id),
        },
    )
    assert response.status_code == 403


async def test_r4_with_approval_from_other_engagement_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng1, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    eng2 = await create_engagement(
        db_session,
        creator=team_lead_user,
        name="other-engagement",
        client_name=None,
        description=None,
    )
    # Approval belongs to eng2, not eng1.
    approval = Approval(
        engagement_id=eng2.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="testing",
        status="approved",
        requested_by=pentester_user.id,
        reviewed_by=team_lead_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng1.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "generic",
            "action": "exploit_validate",
            "target": "api.example.com",
            "approval_id": str(approval.id),
        },
    )
    assert response.status_code == 403


async def test_r4_with_valid_approval_creates_pending(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="testing",
        status="approved",
        requested_by=pentester_user.id,
        reviewed_by=team_lead_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "generic",
            "action": "exploit_validate",
            "target": "api.example.com",
            "approval_id": str(approval.id),
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["risk_level"] == "R4"
    assert body["isolation_profile"] == "C"
    assert body["approval_id"] == str(approval.id)


# ---- role + membership --------------------------------------------------


async def test_viewer_cannot_create_execution(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    viewer_user: User,
) -> None:
    eng, _ = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user
    )
    db_session.add(
        EngagementMember(
            engagement_id=eng.id, user_id=viewer_user.id, role="viewer"
        )
    )
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(viewer_user),
        json={
            "adapter": "docker",
            "tool": "nmap",
            "action": "port_scan",
            "target": "example.com",
        },
    )
    assert response.status_code == 403


# ---- cancel -------------------------------------------------------------


async def test_cancel_sets_status_cancelled(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng, scope = await _setup_engagement_with_scope(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    execution = Execution(
        engagement_id=eng.id,
        scope_id=scope.id,
        adapter="docker",
        tool="nmap",
        action="port_scan",
        target="api.example.com",
        risk_level="R2",
        status="pending",
        requested_by=pentester_user.id,
        isolation_profile="B",
    )
    db_session.add(execution)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/executions/{execution.id}/cancel",
        headers=auth_headers_for(pentester_user),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "cancelled"
    assert body["completed_at"] is not None
