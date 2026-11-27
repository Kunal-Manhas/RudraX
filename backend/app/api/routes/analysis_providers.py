from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from backend.app.core.config import settings
from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.models.sample import Sample
from backend.app.services.cloud_jobs import CloudCapacityError, latest_cloud_analysis, queue_external
from backend.app.services.providers import ProviderError
from backend.app.services.provider_quota import reserve_provider
from backend.app.services.dynamic_adapter import DynamicAdapter, selected_dynamic_adapter
from backend.app.services.virustotal import get_file_report, normalize_report
from correlation.behavior_risk_scoring import assess_external_behavior


router = APIRouter(prefix="/analyses", tags=["Analysis providers"])


def find_sample(analysis_id: UUID, db: Session) -> tuple[Analysis, Sample]:
    analysis = db.get(Analysis, str(analysis_id))
    sample = db.get(Sample, analysis.sample_id) if analysis else None
    if sample is None:
        raise HTTPException(404, "Analysis or sample not found.")
    return analysis, sample


def cached_reputation(sample: Sample) -> dict | None:
    checked = sample.hash_reputation_at
    if checked and sample.hash_reputation:
        checked = checked if checked.tzinfo else checked.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - checked < timedelta(hours=24):
            return {**sample.hash_reputation, "checked_at": checked, "cached": True}
    return None


@router.get("/{analysis_id}/reputation")
def get_reputation(analysis_id: UUID, db: Session = Depends(get_db)):
    _, sample = find_sample(analysis_id, db)
    available = settings.threat_intel_provider == "virustotal" and settings.virustotal_api_key
    return cached_reputation(sample) or {"status": "not_requested" if available else "unavailable"}


@router.post("/{analysis_id}/reputation")
def lookup_reputation(analysis_id: UUID, db: Session = Depends(get_db)):
    _, sample = find_sample(analysis_id, db)
    if cached := cached_reputation(sample):
        return cached
    digest = sample.sha256
    if settings.threat_intel_provider != "virustotal" or not settings.virustotal_api_key:
        return {"status": "unavailable", "error_code": "unavailable"}
    if not reserve_provider(db, "virustotal"):
        return {"status": "failed", "error_code": "daily_or_minute_quota"}
    db.commit()
    try:
        report = normalize_report(get_file_report(digest))
    except ProviderError as exc:
        return {"status": "unavailable" if exc.code == "unavailable" else "failed", "error_code": exc.code}
    except ValueError:
        return {"status": "failed", "error_code": "invalid_hash"}
    _, sample = find_sample(analysis_id, db)
    if report.get("sha256") != digest:
        return {"status": "failed", "error_code": "identity_mismatch"}
    result = {"status": "unknown" if report.get("found") is False else "completed", "reputation": report}
    checked = datetime.now(timezone.utc)
    sample.hash_reputation = result
    sample.hash_reputation_at = checked
    db.commit()
    return {**result, "checked_at": checked, "cached": False}


@router.get("/{analysis_id}/external")
def get_external(analysis_id: UUID, db: Session = Depends(get_db)):
    _, sample = find_sample(analysis_id, db)
    adapter = selected_dynamic_adapter()
    provider = adapter.provider if adapter else None
    analysis = latest_cloud_analysis(db, sample.id, "dynamic", mode="external", provider=provider)
    if analysis is None:
        availability = adapter.availability() if adapter else "disabled"
        available = availability == "available"
        eligible = available and sample.sha256 in adapter.approved_hashes
        return {"status": "not_requested" if available else "unavailable", "eligible": eligible,
                "provider": provider, "availability": availability, "consent": adapter.consent if eligible else None}

    job = db.get(CloudJob, analysis.id)
    evidence = analysis.result_data
    return {
        "id": analysis.id, "status": analysis.status, "error_code": job.error_code,
        "provider_sample_id": job.external_task_id, "evidence": evidence,
        "provider": job.external_provider or "triage",
        "risk": assess_external_behavior(analysis.status, evidence),
    }


def admit_external(db: Session, analysis_id: UUID, payload: bytes, adapter: DynamicAdapter) -> str:
    analysis, sample = find_sample(analysis_id, db)
    if analysis.analysis_type != "static" or analysis.status != "completed":
        raise HTTPException(409, "Complete static analysis before requesting external analysis.")
    if not adapter.fixture_approved(payload, sample.sha256):
        raise HTTPException(403, "The file does not match an approved demonstration fixture.")
    try:
        job_analysis = queue_external(db, sample.id, payload, adapter.provider)
    except CloudCapacityError as exc:
        raise HTTPException(429, "Cloud demo capacity reached.") from exc
    identifier = job_analysis.id
    db.commit()
    return identifier


@router.post("/{analysis_id}/external", status_code=202)
async def submit_external(
    analysis_id: UUID,
    request: Request,
    file: UploadFile = File(...),
    consent: str = Form(...),
    db: Session = Depends(get_db),
):
    adapter = selected_dynamic_adapter()
    if not adapter or await run_in_threadpool(adapter.availability) != "available":
        raise HTTPException(503, "External analysis is unavailable.")
    if consent != adapter.consent:
        raise HTTPException(403, "Explicit consent to public sandbox submission is required.")
    payload = await file.read(settings.max_upload_bytes + 1)
    if len(payload) > settings.max_upload_bytes:
        raise HTTPException(413, "Fixture exceeds the upload limit.")
    identifier = await run_in_threadpool(admit_external, db, analysis_id, payload, adapter)
    request.app.state.cloud_wake.set()
    return {"id": identifier}
