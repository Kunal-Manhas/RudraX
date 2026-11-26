import asyncio
from hashlib import sha256
import ipaddress
import re
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.app.core.config import settings
from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.report import InvestigationReport
from backend.app.models.sample import Sample
from backend.app.services.report_ai import provider_configuration
from backend.app.services.report_evidence import prepare_snapshot
from backend.app.services.report_jobs import ReportCapacityError, enqueue_report, find_latest


router = APIRouter(prefix="/analyses", tags=["Investigation reports"])
HEADERS = {"Cache-Control": "private, no-store"}
MAX_REQUEST_BYTES = 2048


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    external: bool = False
    consent: bool = False
    regeneration: UUID | None = None


def owner_digest(x_report_access: str | None = Header(default=None)) -> str:
    if not x_report_access or not re.fullmatch(r"[a-f0-9]{64}", x_report_access):
        raise HTTPException(401, "A report access key is required.")
    return sha256(x_report_access.encode()).hexdigest()


def serialize(row: InvestigationReport, *, cached: bool = False) -> dict:
    return {
        "id": row.id, "analysis_id": row.analysis_id, "status": row.status,
        "provider": row.provider, "model": row.model, "error_code": row.error_code,
        "created_at": row.created_at.isoformat(),
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "cached": cached, "usage": row.usage, "report": row.document,
    }


async def request_body(request: Request) -> ReportRequest:
    buffer = bytearray()
    try:
        async with asyncio.timeout(10):
            async for chunk in request.stream():
                if len(buffer) + len(chunk) > MAX_REQUEST_BYTES:
                    raise HTTPException(413, "Report request exceeds its size limit.")
                buffer.extend(chunk)
    except TimeoutError as exc:
        raise HTTPException(408, "Report request timed out.") from exc
    try:
        return ReportRequest.model_validate_json(buffer)
    except ValidationError as exc:
        raise HTTPException(400, "Invalid report request.") from exc


def local_external_allowed(request: Request) -> bool:
    if settings.profile == "cloud":
        return True
    try:
        return bool(request.client and ipaddress.ip_address(request.client.host).is_loopback)
    except ValueError:
        return False


def create_report(db, analysis_id, owner, params, permitted):
    analysis = db.get(Analysis, str(analysis_id))
    if not analysis or analysis.analysis_type != "static":
        raise HTTPException(404, "Static analysis not found.")
    sample = db.get(Sample, analysis.sample_id)
    if not sample:
        raise HTTPException(404, "Sample not found.")
    if params.external and not params.consent:
        raise HTTPException(403, "Explicit evidence-sharing consent is required.")

    config = provider_configuration() if params.external and permitted else None
    reason = "provider_unavailable" if params.external and not config else None
    snapshot = prepare_snapshot(db, analysis, sample)
    try:
        row, reused = enqueue_report(
            db, analysis.id, owner, snapshot, config, reason,
            str(params.regeneration) if params.regeneration else None,
        )
    except ReportCapacityError as exc:
        raise HTTPException(429, "Report storage limit reached. The existing investigation report is still available.") from exc
    result = serialize(row, cached=reused)
    db.commit()
    return result


@router.post("/{analysis_id}/investigation-reports")
async def request_report(
    analysis_id: UUID, request: Request, owner: str = Depends(owner_digest), db: Session = Depends(get_db),
):
    params = await request_body(request)
    result = await run_in_threadpool(create_report, db, analysis_id, owner, params, local_external_allowed(request))
    if result["status"] == "pending":
        request.app.state.cloud_wake.set()
    return JSONResponse(result, status_code=202 if result["status"] in ("pending", "processing") else 200,
                        headers=HEADERS)


@router.get("/{analysis_id}/investigation-reports/latest")
def get_latest(analysis_id: UUID, request: Request, owner: str = Depends(owner_digest), db: Session = Depends(get_db)):
    row = find_latest(db, str(analysis_id), owner)
    config = provider_configuration() if local_external_allowed(request) else None
    return JSONResponse({
        "availability": {"status": "available" if config else "unavailable",
                         "provider": config["provider"] if config else None,
                         "model": config["model"] if config else None},
        "job": serialize(row, cached=True) if row else None,
    }, headers=HEADERS)


@router.get("/{analysis_id}/investigation-reports/{report_id}")
def get_report(
    analysis_id: UUID, report_id: UUID, owner: str = Depends(owner_digest), db: Session = Depends(get_db),
):
    row = db.scalar(select(InvestigationReport).where(
        InvestigationReport.id == str(report_id), InvestigationReport.analysis_id == str(analysis_id),
        InvestigationReport.owner_digest == owner,
    ))
    if not row:
        raise HTTPException(404, "Report not found.")
    return JSONResponse(serialize(row, cached=True), headers=HEADERS)
