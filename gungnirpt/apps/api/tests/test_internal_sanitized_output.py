"""Internal sanitized-output endpoint tests.

Coverage:
- missing X-Internal-Secret -> 403
- wrong X-Internal-Secret -> 403
- valid call writes sanitized_tool_outputs and flips execution to 'completed'
- valid call with injection_flags non-empty flips status to 'completed_flagged'
- unknown execution_id -> 404

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import get_settings
from src.models.engagement import EngagementMember, Scope
from src.models.execution import Execution, SanitizedToolOutput
from src.models.identity import User
from src.services.engagement import create_engagement

pytestmark = pytest.mark.asyncio


async def _make_execution(
    db_session: AsyncSession,
    *,
    team_lead: User,
    pentester: User,
) -> Execution:
    eng = await create_engagement(
        db_session, creator=team_lead, name="san-test", client_name=None, description=None
    )
    scope = Scope(engagement_id=eng.id, type="domain", value="example.com", approved=True)
    db_session.add(scope)
    db_session.add(
        EngagementMember(engagement_id=eng.id, user_id=pentester.id, role="member")
    )
    execution = Execution(
        engagement_id=eng.id,
        scope_id=None,
        adapter="docker",
        tool="nmap",
        action="port_scan",
        target="api.example.com",
        risk_level="R2",
        status="running",
        requested_by=pentester.id,
        isolation_profile="B",
    )
    db_session.add(execution)
    await db_session.flush()
    await db_session.commit()
    return execution


def _internal_headers() -> dict[str, str]:
    return {
        "X-Internal-Secret": get_settings().INTERNAL_SECRET.get_secret_value()
    }


def _payload(execution_id: uuid.UUID, *, flags: bool = False) -> dict:
    return {
        "execution_id": str(execution_id),
        "raw_output_ref": "executions/abc/output.xml",
        "sanitizer_version": "sanitizer-test",
        "parsed_json": {"hosts": [{"address": "10.0.0.1"}]},
        "injection_flags": (
            [{"category": "instruction_override", "pattern": "ignore", "excerpt": "..."}]
            if flags else []
        ),
        "is_safe": not flags,
        "truncated_fields": [],
    }


async def test_missing_secret_returns_403(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/internal/sanitized-output",
        json=_payload(uuid.uuid4()),
    )
    assert response.status_code == 403


async def test_wrong_secret_returns_403(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/internal/sanitized-output",
        json=_payload(uuid.uuid4()),
        headers={"X-Internal-Secret": "definitely-wrong"},
    )
    assert response.status_code == 403


async def test_unknown_execution_returns_404(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/internal/sanitized-output",
        json=_payload(uuid.uuid4()),
        headers=_internal_headers(),
    )
    assert response.status_code == 404


async def test_clean_output_flips_status_to_completed(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    execution = await _make_execution(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        "/api/v1/internal/sanitized-output",
        json=_payload(execution.id, flags=False),
        headers=_internal_headers(),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["execution_status"] == "completed"
    assert body["flagged"] is False
    # The sanitized row was written.
    from sqlalchemy import select

    stored = await db_session.scalar(
        select(SanitizedToolOutput).where(
            SanitizedToolOutput.execution_id == execution.id
        )
    )
    assert stored is not None
    assert stored.is_safe is True


async def test_flagged_output_marks_execution_completed_flagged(
    client: AsyncClient,
    db_session: AsyncSession,
    team_lead_user: User,
    pentester_user: User,
) -> None:
    execution = await _make_execution(
        db_session, team_lead=team_lead_user, pentester=pentester_user
    )
    response = await client.post(
        "/api/v1/internal/sanitized-output",
        json=_payload(execution.id, flags=True),
        headers=_internal_headers(),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["execution_status"] == "completed_flagged"
    assert body["flagged"] is True
