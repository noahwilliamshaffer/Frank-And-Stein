"""Provenance service tests.

Coverage:
- create() builds provenance_chain = parent_chain + [self.id]
- root artifact (no parent) gets chain = [self.id]
- walk_to_root returns the full lineage in order
- mark_verified flips is_verified once and is idempotent thereafter

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.identity import User
from src.services import provenance

pytestmark = pytest.mark.asyncio


async def test_root_artifact_chain_is_self(db_session: AsyncSession) -> None:
    artifact_id = uuid.uuid4()
    row = await provenance.create(
        db_session,
        artifact_type="raw_output",
        artifact_id=artifact_id,
        origin="tool_derived",
        source_tool="nmap",
    )
    assert row.provenance_chain == [row.id]
    assert row.parent_id is None


async def test_derived_artifact_chain_extends_parent(
    db_session: AsyncSession,
) -> None:
    root_id = uuid.uuid4()
    root = await provenance.create(
        db_session,
        artifact_type="raw_output",
        artifact_id=root_id,
        origin="tool_derived",
    )

    sanitized_id = uuid.uuid4()
    sanitized = await provenance.create(
        db_session,
        artifact_type="sanitized_output",
        artifact_id=sanitized_id,
        origin="sanitized",
        parent_id=root.id,
    )
    assert sanitized.provenance_chain == [root.id, sanitized.id]

    finding_id = uuid.uuid4()
    finding = await provenance.create(
        db_session,
        artifact_type="finding",
        artifact_id=finding_id,
        origin="transformed",
        parent_id=sanitized.id,
    )
    assert finding.provenance_chain == [root.id, sanitized.id, finding.id]


async def test_walk_to_root_returns_full_lineage(
    db_session: AsyncSession,
) -> None:
    raw = await provenance.create(
        db_session,
        artifact_type="raw_output",
        artifact_id=uuid.uuid4(),
        origin="tool_derived",
    )
    sanitized = await provenance.create(
        db_session,
        artifact_type="sanitized_output",
        artifact_id=uuid.uuid4(),
        origin="sanitized",
        parent_id=raw.id,
    )
    summary = await provenance.create(
        db_session,
        artifact_type="ai_summary",
        artifact_id=uuid.uuid4(),
        origin="ai_generated",
        parent_id=sanitized.id,
    )

    lineage = await provenance.walk_to_root(
        db_session, provenance_id=summary.id
    )
    assert [r.id for r in lineage] == [raw.id, sanitized.id, summary.id]


async def test_mark_verified_flips_flag_and_is_idempotent(
    db_session: AsyncSession, pentester_user: User
) -> None:
    row = await provenance.create(
        db_session,
        artifact_type="finding",
        artifact_id=uuid.uuid4(),
        origin="human_created",
    )
    assert row.is_verified is False

    updated = await provenance.mark_verified(
        db_session, provenance_id=row.id, verifier_id=pentester_user.id
    )
    assert updated.is_verified is True
    assert updated.verified_by == pentester_user.id
    assert updated.verified_at is not None

    # Calling again should not error and should not change the verifier.
    again = await provenance.mark_verified(
        db_session, provenance_id=row.id, verifier_id=uuid.uuid4()
    )
    assert again.verified_by == pentester_user.id  # original verifier sticks


async def test_invalid_artifact_type_rejected(db_session: AsyncSession) -> None:
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        await provenance.create(
            db_session,
            artifact_type="not_a_real_type",
            artifact_id=uuid.uuid4(),
            origin="tool_derived",
        )
    assert exc.value.status_code == 400


async def test_invalid_origin_rejected(db_session: AsyncSession) -> None:
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        await provenance.create(
            db_session,
            artifact_type="finding",
            artifact_id=uuid.uuid4(),
            origin="not_a_real_origin",
        )
    assert exc.value.status_code == 400
