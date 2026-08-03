"""Audit-chain tests.

Verifies:
- the pure ``compute_entry_hash`` is deterministic and order-sensitive
- ``append`` chains rows correctly from the genesis hash forward
- ``verify`` returns valid=True for an untampered chain
- ``verify`` detects a row whose hash does not match its inputs
- the DB-level trigger blocks UPDATE and DELETE on ``audit_chain``

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.audit import AuditChain
from src.services import audit_chain

pytestmark = pytest.mark.asyncio


# ---- pure function -------------------------------------------------------


def test_compute_entry_hash_is_deterministic() -> None:
    args = {
        "previous_hash": "0" * 64,
        "entry_id": uuid.UUID("00000000-0000-0000-0000-000000000001"),
        "logged_at": datetime(2026, 5, 26, 12, 0, 0, tzinfo=timezone.utc),
        "action": "test.action",
        "resource_id": uuid.UUID("00000000-0000-0000-0000-000000000002"),
        "details": {"key": "value", "n": 1},
    }
    h1 = audit_chain.compute_entry_hash(**args)  # type: ignore[arg-type]
    h2 = audit_chain.compute_entry_hash(**args)  # type: ignore[arg-type]
    assert h1 == h2
    assert len(h1) == 64  # SHA-256 hex


def test_compute_entry_hash_changes_when_action_changes() -> None:
    base = {
        "previous_hash": "0" * 64,
        "entry_id": uuid.UUID("00000000-0000-0000-0000-000000000001"),
        "logged_at": datetime(2026, 5, 26, 12, 0, 0, tzinfo=timezone.utc),
        "resource_id": None,
        "details": None,
    }
    h1 = audit_chain.compute_entry_hash(action="A", **base)  # type: ignore[arg-type]
    h2 = audit_chain.compute_entry_hash(action="B", **base)  # type: ignore[arg-type]
    assert h1 != h2


def test_details_canonicalization_is_order_independent() -> None:
    args = {
        "previous_hash": "0" * 64,
        "entry_id": uuid.UUID("00000000-0000-0000-0000-000000000001"),
        "logged_at": datetime(2026, 5, 26, 12, 0, 0, tzinfo=timezone.utc),
        "action": "x",
        "resource_id": None,
    }
    h1 = audit_chain.compute_entry_hash(details={"a": 1, "b": 2}, **args)  # type: ignore[arg-type]
    h2 = audit_chain.compute_entry_hash(details={"b": 2, "a": 1}, **args)  # type: ignore[arg-type]
    assert h1 == h2  # sorted keys


# ---- append + verify (DB-backed) ----------------------------------------


async def test_first_append_uses_genesis_previous_hash(db_session: AsyncSession) -> None:
    row = await audit_chain.append(
        db_session,
        action="bootstrap",
        details={"step": "first"},
    )
    assert row.previous_hash == audit_chain.genesis_hash()
    assert row.previous_id is None
    assert len(row.entry_hash) == 64


async def test_second_append_links_to_first(db_session: AsyncSession) -> None:
    first = await audit_chain.append(db_session, action="one")
    second = await audit_chain.append(db_session, action="two")
    assert second.previous_id == first.id
    assert second.previous_hash == first.entry_hash


async def test_verify_returns_valid_for_untampered_chain(
    db_session: AsyncSession,
) -> None:
    for n in range(3):
        await audit_chain.append(db_session, action=f"step-{n}")
    result = await audit_chain.verify(db_session)
    assert result["valid"] is True
    assert result["checked"] == 3
    assert result["break_at"] is None


async def test_verify_detects_tampered_entry_hash(
    db_session: AsyncSession,
) -> None:
    rows = []
    for n in range(3):
        rows.append(await audit_chain.append(db_session, action=f"step-{n}"))

    # Tamper with the middle row's entry_hash. We bypass the trigger by
    # using DISABLE TRIGGER, which only superuser can do in production;
    # in tests we have superuser, so this works to simulate tampering.
    middle_id = rows[1].id
    await db_session.execute(
        text("ALTER TABLE audit_chain DISABLE TRIGGER trg_audit_chain_no_update")
    )
    await db_session.execute(
        update(AuditChain).where(AuditChain.id == middle_id).values(entry_hash="0" * 64)
    )
    await db_session.execute(
        text("ALTER TABLE audit_chain ENABLE TRIGGER trg_audit_chain_no_update")
    )

    result = await audit_chain.verify(db_session)
    assert result["valid"] is False
    # Verifier may flag the tampered row OR the next row that no longer
    # chains to it. Both are correct detections.
    assert result["break_at"] in (middle_id, rows[2].id)


async def test_trigger_blocks_update(db_session: AsyncSession) -> None:
    row = await audit_chain.append(db_session, action="immutable")
    with pytest.raises(DBAPIError):
        await db_session.execute(
            update(AuditChain).where(AuditChain.id == row.id).values(action="changed")
        )
    # The exception leaves the session in a bad state; roll back so the
    # transactional fixture can clean up.
    await db_session.rollback()


async def test_trigger_blocks_delete(db_session: AsyncSession) -> None:
    row = await audit_chain.append(db_session, action="immutable-2")
    with pytest.raises(DBAPIError):
        await db_session.execute(
            text("DELETE FROM audit_chain WHERE id = :id").bindparams(id=row.id)
        )
    await db_session.rollback()


async def test_verify_empty_chain_is_valid(db_session: AsyncSession) -> None:
    # No rows appended at all.
    result = await audit_chain.verify(db_session)
    assert result["valid"] is True
    assert result["checked"] == 0
