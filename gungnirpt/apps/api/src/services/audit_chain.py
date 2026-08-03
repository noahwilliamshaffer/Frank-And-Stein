"""Tamper-evident audit chain service.

Spec §3:
    entry_hash = SHA-256( previous_hash || entry_id || logged_at_iso
                          || action || coalesce(resource_id, '')
                          || sorted-keys JSON of details )
    First record's previous_hash = SHA-256( 'GUNGNIRPT_GENESIS' ).

A BEFORE UPDATE OR DELETE trigger on ``audit_chain`` prevents rows
from changing once written. The chain integrity is verified by
replaying from the genesis hash and recomputing every entry's
expected ``entry_hash``.

Thread-safety: append acquires a row-level lock on the latest entry
via ``SELECT ... FOR UPDATE`` so two concurrent appends produce a
linear chain rather than a fork.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.audit import AuditChain

GENESIS_PREFIX = "GUNGNIRPT_GENESIS"


def genesis_hash() -> str:
    return hashlib.sha256(GENESIS_PREFIX.encode("utf-8")).hexdigest()


def _canonical_details(details: dict[str, Any] | list | None) -> str:
    """JSON encode details with sorted keys and no whitespace."""
    if details is None:
        return ""
    return json.dumps(details, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(
    *,
    previous_hash: str,
    entry_id: uuid.UUID,
    logged_at: datetime,
    action: str,
    resource_id: uuid.UUID | None,
    details: dict[str, Any] | list | None,
) -> str:
    """Pure function: SHA-256 the canonical concatenation."""
    iso = logged_at.astimezone(timezone.utc).isoformat()
    parts = [
        previous_hash,
        str(entry_id),
        iso,
        action,
        str(resource_id) if resource_id is not None else "",
        _canonical_details(details),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


async def append(
    session: AsyncSession,
    *,
    action: str,
    user_id: uuid.UUID | None = None,
    engagement_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | None = None,
    details: dict[str, Any] | list | None = None,
    ip_address: str | None = None,
) -> AuditChain:
    """Append a new audit-chain entry, linked to the previous tail.

    Returns the newly-inserted ``AuditChain`` row (already flushed).
    The caller is responsible for commit/rollback as part of the
    enclosing transaction.
    """
    # Lock the current tail so concurrent appends serialize. We use a
    # table-level advisory lock to avoid waiting on empty-table cases.
    await session.execute(text("LOCK TABLE audit_chain IN EXCLUSIVE MODE"))

    tail = await session.scalar(
        select(AuditChain).order_by(AuditChain.id.desc()).limit(1)
    )
    if tail is None:
        previous_hash = genesis_hash()
        previous_id = None
    else:
        previous_hash = tail.entry_hash
        previous_id = tail.id

    entry_id = uuid.uuid4()
    logged_at = datetime.now(timezone.utc)
    entry_hash = compute_entry_hash(
        previous_hash=previous_hash,
        entry_id=entry_id,
        logged_at=logged_at,
        action=action,
        resource_id=resource_id,
        details=details,
    )

    row = AuditChain(
        entry_id=entry_id,
        previous_id=previous_id,
        previous_hash=previous_hash,
        engagement_id=engagement_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
        ip_address=ip_address,
        entry_hash=entry_hash,
        logged_at=logged_at,
    )
    session.add(row)
    await session.flush()
    return row


async def verify(
    session: AsyncSession,
    *,
    from_id: int | None = None,
    to_id: int | None = None,
) -> dict[str, Any]:
    """Replay the chain and recompute each entry's hash.

    Returns a dict suitable for ``GET /api/v1/audit/verify``:
        {
            "valid": bool,
            "checked": int,
            "break_at": int | None,
            "break_reason": str | None
        }
    """
    stmt = select(AuditChain).order_by(AuditChain.id.asc())
    if from_id is not None:
        stmt = stmt.where(AuditChain.id >= from_id)
    if to_id is not None:
        stmt = stmt.where(AuditChain.id <= to_id)
    rows = list(await session.scalars(stmt))

    checked = 0
    # If we are verifying from the start, the expected previous_hash
    # for the first row is the genesis. If we are verifying a slice,
    # the first row's previous_hash must match the prior entry's
    # entry_hash (or genesis if from_id == 1).
    if rows and (from_id is None or from_id == 1):
        expected_previous = genesis_hash()
    elif rows:
        prev = await session.scalar(
            select(AuditChain).where(AuditChain.id == rows[0].previous_id)
        )
        if prev is None:
            return {
                "valid": False,
                "checked": 0,
                "break_at": rows[0].id,
                "break_reason": "previous entry not found",
            }
        expected_previous = prev.entry_hash
    else:
        return {"valid": True, "checked": 0, "break_at": None, "break_reason": None}

    for row in rows:
        if row.previous_hash != expected_previous:
            return {
                "valid": False,
                "checked": checked,
                "break_at": row.id,
                "break_reason": (
                    f"previous_hash {row.previous_hash[:12]}... does not match "
                    f"expected {expected_previous[:12]}..."
                ),
            }
        recomputed = compute_entry_hash(
            previous_hash=row.previous_hash,
            entry_id=row.entry_id,
            logged_at=row.logged_at,
            action=row.action,
            resource_id=row.resource_id,
            details=row.details,
        )
        if recomputed != row.entry_hash:
            return {
                "valid": False,
                "checked": checked,
                "break_at": row.id,
                "break_reason": "entry_hash does not match recomputed value",
            }
        expected_previous = row.entry_hash
        checked += 1

    return {"valid": True, "checked": checked, "break_at": None, "break_reason": None}
