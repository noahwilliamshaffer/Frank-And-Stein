"""Approval acceptance tests covering spec §12 test_approvals.

Coverage:
- request creates pending
- self-approval -> 403 (defense-in-depth: also a DB CHECK)
- approve by another lead -> status='approved' + reviewed_by + reviewed_at
- deny by another lead -> status='denied'
- approved approval allows R4 execution to dispatch
- non-pending approval cannot be reviewed again -> 409

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.approval import Approval
from src.models.engagement import EngagementMember, Scope
from src.models.identity import User
from src.services.engagement import create_engagement

from .conftest import auth_headers_for

pytestmark = pytest.mark.asyncio


async def _setup_eng_with_lead(
    db_session: AsyncSession,
    *,
    creator: User,
    pentester: User | None = None,
    second_lead: User | None = None,
):
    eng = await create_engagement(
        db_session,
        creator=creator,
        name="approval-test",
        client_name=None,
        description=None,
    )
    if pentester is not None:
        db_session.add(
            EngagementMember(
                engagement_id=eng.id, user_id=pentester.id, role="member"
            )
        )
    if second_lead is not None:
        db_session.add(
            EngagementMember(
                engagement_id=eng.id, user_id=second_lead.id, role="lead"
            )
        )
    db_session.add(
        Scope(engagement_id=eng.id, type="domain", value="example.com", approved=True)
    )
    await db_session.flush()
    await db_session.commit()
    return eng


async def test_pentester_creates_pending_approval(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        "/api/v1/approvals",
        headers=auth_headers_for(pentester_user),
        json={
            "engagement_id": str(eng.id),
            "risk_level": "R4",
            "action_type": "exploit_validate",
            "target": "api.example.com",
            "justification": "PoC needed to confirm RCE on test endpoint",
            "expected_impact": "single test request, no persistence",
            "rollback_condition": "abort if response time > 5s",
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "pending"
    assert body["risk_level"] == "R4"
    assert body["reviewed_by"] is None


async def test_self_approval_returns_403(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
) -> None:
    eng = await _setup_eng_with_lead(db_session, creator=team_lead_user)
    # Team lead requests their own approval...
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="self request",
        status="pending",
        requested_by=team_lead_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    # ...and tries to approve it themselves.
    response = await client.post(
        f"/api/v1/approvals/{approval.id}/approve",
        headers=auth_headers_for(team_lead_user),
        json={"review_notes": "obviously fine"},
    )
    assert response.status_code == 403
    assert "self-approval" in response.json()["detail"].lower()


async def test_approve_by_other_lead_sets_approved(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
    admin_user: User,
) -> None:
    # Use admin as the "other lead" so we have two distinct privileged users.
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="for the test",
        status="pending",
        requested_by=pentester_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/approvals/{approval.id}/approve",
        headers=auth_headers_for(admin_user),
        json={"review_notes": "ok by me"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "approved"
    assert body["reviewed_by"] == str(admin_user.id)
    assert body["reviewed_at"] is not None
    assert body["review_notes"] == "ok by me"


async def test_deny_sets_status_denied(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
    admin_user: User,
) -> None:
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="for the test",
        status="pending",
        requested_by=pentester_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/approvals/{approval.id}/deny",
        headers=auth_headers_for(admin_user),
        json={"review_notes": "scope too broad"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "denied"
    assert body["reviewed_by"] == str(admin_user.id)


async def test_approved_approval_enables_r4_execution(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
    admin_user: User,
) -> None:
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )

    # Step 1: pentester requests
    r1 = await client.post(
        "/api/v1/approvals",
        headers=auth_headers_for(pentester_user),
        json={
            "engagement_id": str(eng.id),
            "risk_level": "R4",
            "action_type": "exploit_validate",
            "target": "api.example.com",
            "justification": "PoC for CVE-2025-XXXX",
        },
    )
    assert r1.status_code == 201
    approval_id = r1.json()["id"]

    # Step 2: admin approves
    r2 = await client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        headers=auth_headers_for(admin_user),
        json={"review_notes": "go"},
    )
    assert r2.status_code == 200

    # Step 3: pentester now successfully dispatches the R4 execution
    r3 = await client.post(
        f"/api/v1/engagements/{eng.id}/executions",
        headers=auth_headers_for(pentester_user),
        json={
            "adapter": "docker",
            "tool": "generic",
            "action": "exploit_validate",
            "target": "api.example.com",
            "approval_id": approval_id,
        },
    )
    assert r3.status_code == 201
    body = r3.json()
    assert body["risk_level"] == "R4"
    assert body["isolation_profile"] == "C"
    assert body["status"] == "pending"


async def test_cannot_approve_already_approved(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
    admin_user: User,
) -> None:
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="for the test",
        status="approved",
        requested_by=pentester_user.id,
        reviewed_by=team_lead_user.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/approvals/{approval.id}/approve",
        headers=auth_headers_for(admin_user),
        json={},
    )
    assert response.status_code == 409


async def test_pentester_cannot_approve(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    other_pen = User(
        email="other-pen@test.lockridgesecurity.com",
        password_hash="x",
        role="pentester",
        is_active=True,
    )
    db_session.add(other_pen)
    await db_session.flush()
    approval = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="api.example.com",
        justification="for the test",
        status="pending",
        requested_by=other_pen.id,
    )
    db_session.add(approval)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/approvals/{approval.id}/approve",
        headers=auth_headers_for(pentester_user),
        json={},
    )
    assert response.status_code == 403


async def test_list_returns_only_pending(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    eng = await _setup_eng_with_lead(
        db_session, creator=team_lead_user, pentester=pentester_user
    )
    pending = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="t1",
        justification="x",
        status="pending",
        requested_by=pentester_user.id,
    )
    approved = Approval(
        engagement_id=eng.id,
        risk_level="R4",
        action_type="exploit_validate",
        target="t2",
        justification="x",
        status="approved",
        requested_by=pentester_user.id,
        reviewed_by=team_lead_user.id,
    )
    db_session.add_all([pending, approved])
    await db_session.flush()
    await db_session.commit()

    response = await client.get(
        "/api/v1/approvals", headers=auth_headers_for(team_lead_user)
    )
    assert response.status_code == 200
    ids = {a["id"] for a in response.json()}
    assert str(pending.id) in ids
    assert str(approved.id) not in ids
