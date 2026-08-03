"""Engagement, membership, and scope acceptance tests.

Covers spec §12 test_engagements and test_scope assertions:
- creator becomes lead member
- non-members get 403
- admins see all engagements; pentesters see only theirs
- viewers cannot PATCH
- scope entries start unapproved
- only lead+ approves a scope entry
- delete removes a scope entry
- target validation against approved scope (domain / subdomain / IP / CIDR / URL)

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.engagement import Engagement, EngagementMember, Scope
from src.models.identity import User
from src.services.engagement import create_engagement
from src.services.scope import validate_target

from .conftest import auth_headers_for

pytestmark = pytest.mark.asyncio


# ---- /engagements --------------------------------------------------------


async def test_create_engagement_auto_adds_creator_as_lead(
    client: AsyncClient, team_lead_user: User, db_session: AsyncSession
) -> None:
    response = await client.post(
        "/api/v1/engagements",
        headers=auth_headers_for(team_lead_user),
        json={"name": "Test engagement", "client_name": "Acme Corp"},
    )
    assert response.status_code == 201
    body = response.json()
    eng_id = body["id"]

    # Creator should appear in engagement_members as a lead.
    member = await db_session.scalar(
        select(EngagementMember).where(
            EngagementMember.engagement_id == eng_id,
            EngagementMember.user_id == team_lead_user.id,
        )
    )
    assert member is not None
    assert member.role == "lead"


async def test_pentester_cannot_create_engagement(
    client: AsyncClient, pentester_user: User
) -> None:
    response = await client.post(
        "/api/v1/engagements",
        headers=auth_headers_for(pentester_user),
        json={"name": "Should fail"},
    )
    assert response.status_code == 403


async def test_non_member_get_returns_403(
    client: AsyncClient,
    team_lead_user: User,
    pentester_user: User,
    db_session: AsyncSession,
) -> None:
    eng = await create_engagement(
        db_session,
        creator=team_lead_user,
        name="Private",
        client_name=None,
        description=None,
    )
    await db_session.flush()

    response = await client.get(
        f"/api/v1/engagements/{eng.id}",
        headers=auth_headers_for(pentester_user),
    )
    assert response.status_code == 403


async def test_admin_sees_all_engagements(
    client: AsyncClient,
    team_lead_user: User,
    admin_user: User,
    db_session: AsyncSession,
) -> None:
    await create_engagement(
        db_session, creator=team_lead_user, name="A", client_name=None, description=None
    )
    await create_engagement(
        db_session, creator=team_lead_user, name="B", client_name=None, description=None
    )
    await db_session.flush()

    response = await client.get(
        "/api/v1/engagements", headers=auth_headers_for(admin_user)
    )
    assert response.status_code == 200
    names = {e["name"] for e in response.json()}
    assert {"A", "B"}.issubset(names)


async def test_pentester_sees_only_member_engagements(
    client: AsyncClient,
    team_lead_user: User,
    pentester_user: User,
    db_session: AsyncSession,
) -> None:
    visible = await create_engagement(
        db_session, creator=team_lead_user, name="visible", client_name=None, description=None
    )
    hidden = await create_engagement(
        db_session, creator=team_lead_user, name="hidden", client_name=None, description=None
    )
    db_session.add(
        EngagementMember(
            engagement_id=visible.id, user_id=pentester_user.id, role="member"
        )
    )
    await db_session.flush()

    response = await client.get(
        "/api/v1/engagements", headers=auth_headers_for(pentester_user)
    )
    assert response.status_code == 200
    ids = {e["id"] for e in response.json()}
    assert str(visible.id) in ids
    assert str(hidden.id) not in ids


async def test_viewer_cannot_patch(
    client: AsyncClient,
    team_lead_user: User,
    viewer_user: User,
    db_session: AsyncSession,
) -> None:
    eng = await create_engagement(
        db_session, creator=team_lead_user, name="orig", client_name=None, description=None
    )
    db_session.add(
        EngagementMember(
            engagement_id=eng.id, user_id=viewer_user.id, role="viewer"
        )
    )
    await db_session.flush()

    response = await client.patch(
        f"/api/v1/engagements/{eng.id}",
        headers=auth_headers_for(viewer_user),
        json={"name": "rewritten"},
    )
    # role gate stops them before membership check
    assert response.status_code == 403


# ---- /engagements/{id}/scope --------------------------------------------


async def test_add_scope_creates_unapproved(
    client: AsyncClient, team_lead_user: User, db_session: AsyncSession
) -> None:
    eng = await create_engagement(
        db_session, creator=team_lead_user, name="scope-test", client_name=None, description=None
    )
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/scope",
        headers=auth_headers_for(team_lead_user),
        json={"type": "domain", "value": "example.com"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["approved"] is False
    assert body["approved_by"] is None


async def test_approve_scope_sets_approved_true(
    client: AsyncClient, team_lead_user: User, db_session: AsyncSession
) -> None:
    eng = await create_engagement(
        db_session, creator=team_lead_user, name="approve-test", client_name=None, description=None
    )
    scope = Scope(engagement_id=eng.id, type="ip", value="10.0.0.1", approved=False)
    db_session.add(scope)
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/scope/{scope.id}/approve",
        headers=auth_headers_for(team_lead_user),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["approved"] is True
    assert body["approved_by"] == str(team_lead_user.id)


async def test_pentester_cannot_approve_scope(
    client: AsyncClient,
    team_lead_user: User,
    pentester_user: User,
    db_session: AsyncSession,
) -> None:
    eng = await create_engagement(
        db_session, creator=team_lead_user, name="no-approve", client_name=None, description=None
    )
    scope = Scope(engagement_id=eng.id, type="ip", value="10.0.0.1", approved=False)
    db_session.add_all(
        [
            scope,
            EngagementMember(
                engagement_id=eng.id, user_id=pentester_user.id, role="member"
            ),
        ]
    )
    await db_session.flush()
    await db_session.commit()

    response = await client.post(
        f"/api/v1/engagements/{eng.id}/scope/{scope.id}/approve",
        headers=auth_headers_for(pentester_user),
    )
    assert response.status_code == 403


async def test_delete_scope_removes_it(
    client: AsyncClient, team_lead_user: User, db_session: AsyncSession
) -> None:
    eng = await create_engagement(
        db_session, creator=team_lead_user, name="del-test", client_name=None, description=None
    )
    scope = Scope(engagement_id=eng.id, type="ip", value="10.0.0.5", approved=True)
    db_session.add(scope)
    await db_session.flush()
    await db_session.commit()

    response = await client.delete(
        f"/api/v1/engagements/{eng.id}/scope/{scope.id}",
        headers=auth_headers_for(team_lead_user),
    )
    assert response.status_code == 204

    gone = await db_session.get(Scope, scope.id)
    # SQLAlchemy may still return the stale identity-map object; force-reload
    if gone is not None:
        await db_session.refresh(gone, attribute_names=["id"])
    assert (
        await db_session.scalar(select(Scope).where(Scope.id == scope.id))
    ) is None


# ---- scope.validate_target ----------------------------------------------


async def test_validate_target_matches_approved_domain(
    db_session: AsyncSession, team_lead_user: User
) -> None:
    eng = await create_engagement(
        db_session,
        creator=team_lead_user,
        name="validate-test",
        client_name=None,
        description=None,
    )
    db_session.add(
        Scope(engagement_id=eng.id, type="domain", value="example.com", approved=True)
    )
    await db_session.flush()

    match = await validate_target(
        db_session, engagement_id=eng.id, target="api.example.com"
    )
    assert match is not None
    assert match.value == "example.com"


async def test_validate_target_rejects_out_of_scope(
    db_session: AsyncSession, team_lead_user: User
) -> None:
    eng = await create_engagement(
        db_session,
        creator=team_lead_user,
        name="validate-test-2",
        client_name=None,
        description=None,
    )
    db_session.add(
        Scope(engagement_id=eng.id, type="domain", value="example.com", approved=True)
    )
    await db_session.flush()

    assert await validate_target(
        db_session, engagement_id=eng.id, target="evil.com"
    ) is None


async def test_validate_target_ignores_unapproved_scope(
    db_session: AsyncSession, team_lead_user: User
) -> None:
    eng = await create_engagement(
        db_session,
        creator=team_lead_user,
        name="validate-test-3",
        client_name=None,
        description=None,
    )
    db_session.add(
        Scope(engagement_id=eng.id, type="domain", value="example.com", approved=False)
    )
    await db_session.flush()

    # Even though example.com is listed, it is not approved.
    assert await validate_target(
        db_session, engagement_id=eng.id, target="example.com"
    ) is None


async def test_validate_target_cidr(
    db_session: AsyncSession, team_lead_user: User
) -> None:
    eng = await create_engagement(
        db_session,
        creator=team_lead_user,
        name="validate-cidr",
        client_name=None,
        description=None,
    )
    db_session.add(
        Scope(engagement_id=eng.id, type="cidr", value="10.0.0.0/24", approved=True)
    )
    await db_session.flush()

    assert await validate_target(
        db_session, engagement_id=eng.id, target="10.0.0.55"
    ) is not None
    assert await validate_target(
        db_session, engagement_id=eng.id, target="10.0.1.1"
    ) is None
