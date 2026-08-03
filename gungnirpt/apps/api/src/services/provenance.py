"""Artifact-provenance service.

Spec §9: "Every artifact gets a provenance record on create or
transform. Provenance is immutable; supersede by creating a new
artifact pointing at the old as parent, never edit the old."

This module provides:
- ``create`` — write a new provenance row, computing the
  ``provenance_chain`` by walking ``parent_id`` and appending self.
- ``walk_to_root`` — traverse parent links back to the originating
  artifact (used by the lineage viewer and AI trust decisions).
- ``mark_verified`` — set ``is_verified=True`` on an existing row
  without mutating its other fields (verification is recorded; the
  artifact itself is unchanged).

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.provenance import ARTIFACT_TYPES, ORIGINS, ArtifactProvenance


async def create(
    session: AsyncSession,
    *,
    artifact_type: str,
    artifact_id: uuid.UUID,
    origin: str,
    source_tool: str | None = None,
    source_execution_id: uuid.UUID | None = None,
    source_agent: str | None = None,
    parent_id: uuid.UUID | None = None,
) -> ArtifactProvenance:
    """Insert a provenance record. Computes the provenance_chain.

    The chain is the array of UUIDs from the root artifact down to
    this one. For a root artifact (no parent) the chain is ``[self_id]``.
    For a derived artifact the chain is ``parent_chain + [self_id]``.
    """
    if artifact_type not in ARTIFACT_TYPES:
        raise HTTPException(status_code=400, detail=f"invalid artifact_type {artifact_type!r}")
    if origin not in ORIGINS:
        raise HTTPException(status_code=400, detail=f"invalid origin {origin!r}")

    parent_chain: list[uuid.UUID] = []
    if parent_id is not None:
        parent = await session.get(ArtifactProvenance, parent_id)
        if parent is None:
            raise HTTPException(status_code=404, detail="parent provenance not found")
        parent_chain = list(parent.provenance_chain) if parent.provenance_chain else []

    row = ArtifactProvenance(
        artifact_type=artifact_type,
        artifact_id=artifact_id,
        origin=origin,
        source_tool=source_tool,
        source_execution_id=source_execution_id,
        source_agent=source_agent,
        parent_id=parent_id,
        provenance_chain=[],  # set after flush so we have own id
    )
    session.add(row)
    await session.flush()
    row.provenance_chain = parent_chain + [row.id]
    await session.flush()
    return row


async def walk_to_root(
    session: AsyncSession, *, provenance_id: uuid.UUID
) -> list[ArtifactProvenance]:
    """Return the lineage from root to this artifact (inclusive)."""
    row = await session.get(ArtifactProvenance, provenance_id)
    if row is None:
        return []
    lineage: list[ArtifactProvenance] = []
    if row.provenance_chain:
        chain_ids = list(row.provenance_chain)
        rows = await session.scalars(
            select(ArtifactProvenance).where(ArtifactProvenance.id.in_(chain_ids))
        )
        by_id = {r.id: r for r in rows}
        for cid in chain_ids:
            if cid in by_id:
                lineage.append(by_id[cid])
    return lineage


async def mark_verified(
    session: AsyncSession,
    *,
    provenance_id: uuid.UUID,
    verifier_id: uuid.UUID,
) -> ArtifactProvenance:
    """Flip ``is_verified=True`` and stamp the verifier.

    Provenance records are otherwise immutable; this is the only field
    that may be updated, and it cannot be unset (spec §9: terminal).
    """
    row = await session.get(ArtifactProvenance, provenance_id)
    if row is None:
        raise HTTPException(status_code=404, detail="provenance not found")
    if row.is_verified:
        return row
    row.is_verified = True
    row.verified_by = verifier_id
    row.verified_at = datetime.now(timezone.utc)
    await session.flush()
    return row
