"""``/api/v1/engagements/{id}/reports`` and ``/api/v1/reports/{id}/export``.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.ai import Report
from src.models.identity import ROLE_TEAM_LEAD, User
from src.schemas.report import (
    ReportExportResponse,
    ReportGenerateRequest,
    ReportOut,
)
from src.services.auth import require_role
from src.services.report import export_url, generate_report

engagement_router = APIRouter(prefix="/api/v1/engagements", tags=["reports"])
report_router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@engagement_router.post(
    "/{engagement_id}/reports",
    response_model=ReportOut,
    status_code=status.HTTP_201_CREATED,
)
async def generate_report_route(
    engagement_id: uuid.UUID,
    body: ReportGenerateRequest,
    request: Request,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> Report:
    report = await generate_report(
        session,
        user=user,
        engagement_id=engagement_id,
        acknowledge_unverified=body.acknowledge_unverified,
        title=body.title,
        include_drafts=body.include_drafts,
        ip_address=_ip(request),
    )
    await session.commit()
    await session.refresh(report)
    return report


@report_router.post(
    "/{report_id}/export",
    response_model=ReportExportResponse,
)
async def export_report_route(
    report_id: uuid.UUID,
    user: User = Depends(require_role(ROLE_TEAM_LEAD)),
    session: AsyncSession = Depends(get_db),
) -> ReportExportResponse:
    report, url, expires = await export_url(
        session, user=user, report_id=report_id
    )
    return ReportExportResponse(
        report_id=report.id,
        download_url=url,
        expires_in_seconds=expires,
        storage_hash=report.storage_hash,
    )
