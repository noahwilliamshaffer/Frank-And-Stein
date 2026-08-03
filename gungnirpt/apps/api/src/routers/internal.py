"""``/api/v1/internal/*`` — service-to-service endpoints.

These routes authenticate with the shared ``INTERNAL_SECRET`` header,
never with a user JWT (spec §0 rule 10). They are not exposed via
CORS / browser callers; in production they should be reachable only
on the backend network.

Currently:
- POST /api/v1/internal/sanitized-output — the sanitizer worker posts
  its result here. If ``injection_flags`` is non-empty the execution
  flips to ``completed_flagged``.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.middleware.internal_secret import require_internal_secret
from src.models.execution import Execution, TERMINAL_STATUSES
from src.models.execution import SanitizedToolOutput
from src.schemas.internal import SanitizedOutputAck, SanitizedOutputIn
from src.services import audit_chain, provenance

router = APIRouter(
    prefix="/api/v1/internal",
    tags=["internal"],
    dependencies=[Depends(require_internal_secret)],
)


@router.post(
    "/sanitized-output",
    response_model=SanitizedOutputAck,
    status_code=status.HTTP_201_CREATED,
)
async def receive_sanitized_output_route(
    body: SanitizedOutputIn,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> SanitizedOutputAck:
    execution = await session.get(Execution, body.execution_id)
    if execution is None:
        raise HTTPException(
            status_code=404, detail=f"execution {body.execution_id} not found"
        )

    # Write provenance for the raw_output → sanitized_output transform.
    # The raw output's provenance row may not yet exist (the worker is
    # responsible for creating it when it stores the bytes). If it
    # doesn't exist, we create a fresh sanitized lineage without a
    # parent — this is documented as a normal state, not an error.
    sanitized_prov = await provenance.create(
        session,
        artifact_type="sanitized_output",
        artifact_id=body.execution_id,  # we reuse the execution id as the artifact id
        origin="sanitized",
        source_execution_id=body.execution_id,
        source_agent=body.sanitizer_version,
    )

    sanitized = SanitizedToolOutput(
        execution_id=body.execution_id,
        raw_output_ref=body.raw_output_ref,
        parsed_json=body.parsed_json,
        sanitizer_version=body.sanitizer_version,
        injection_flags=body.injection_flags,
        is_safe=body.is_safe,
        provenance_id=sanitized_prov.id,
    )
    session.add(sanitized)
    await session.flush()

    flagged = bool(body.injection_flags)

    # Flip execution status. Per spec:
    # - if injection flags present -> completed_flagged + alert
    # - else -> completed
    # We do NOT overwrite an already-terminal status (e.g. cancelled).
    if execution.status not in TERMINAL_STATUSES:
        execution.status = "completed_flagged" if flagged else "completed"

    await audit_chain.append(
        session,
        action="sanitized_output.received" + (".flagged" if flagged else ""),
        engagement_id=execution.engagement_id,
        resource_type="execution",
        resource_id=execution.id,
        details={
            "raw_output_ref": body.raw_output_ref,
            "sanitizer_version": body.sanitizer_version,
            "is_safe": body.is_safe,
            "injection_flag_count": len(body.injection_flags),
            "truncated_field_count": len(body.truncated_fields),
        },
        ip_address=request.client.host if request.client else None,
    )

    await session.commit()
    await session.refresh(sanitized)
    await session.refresh(execution)

    return SanitizedOutputAck(
        sanitized_output_id=sanitized.id,
        execution_status=execution.status,
        flagged=flagged,
    )
