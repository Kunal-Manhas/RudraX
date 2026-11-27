import asyncio
from datetime import datetime, timedelta, timezone
import logging
import json
from uuid import uuid4

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.session import SessionLocal
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.models.sample import Sample
from backend.app.services.ioc_persistence import persist_extracted_iocs
from backend.app.services.lightweight_static import LightweightStaticProvider
from backend.app.services.providers import ProviderError, StaticAnalysisProvider
from backend.app.services.provider_quota import reserve_provider
from backend.app.services.dynamic_adapter import dynamic_adapter


logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 2
EXTERNAL_DEADLINE = timedelta(minutes=20)
POLL_DELAY = 20


class CloudCapacityError(Exception):
    pass


def _lock(db: Session, key: int) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})


def lock_admission(db: Session) -> None:
    _lock(db, 69021801)


def latest_cloud_analysis(
    db: Session, sample_id: str, analysis_type: str = "static", *, mode: str | None = None,
    provider: str | None = None,
) -> Analysis | None:
    query = select(Analysis).join(CloudJob).where(
        Analysis.sample_id == sample_id, Analysis.analysis_type == analysis_type, Analysis.execution_mode == mode,
    )
    if provider:
        provider_match = CloudJob.external_provider == provider
        query = query.where(or_(provider_match, CloudJob.external_provider.is_(None))
                            if provider == "triage" else provider_match)
    return db.scalar(query.order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(1))


def queue_static(db: Session, sample_id: str, payload: bytes) -> None:
    _queue_job(db, sample_id, payload)


def queue_external(db: Session, sample_id: str, payload: bytes, provider: str = "triage") -> Analysis:
    lock_admission(db)
    existing = latest_cloud_analysis(db, sample_id, "dynamic", mode="external", provider=provider)
    return existing or _queue_job(db, sample_id, payload, external_provider=provider)


def _queue_job(db: Session, sample_id: str, payload: bytes, *, external_provider: str | None = None) -> Analysis:
    # Admission is shared by all workspaces, even on a scoped request session.
    jobs = CloudJob.__table__
    count, active = db.execute(select(
        func.count(), func.count(jobs.c.available_at),
    )).one()
    if count >= settings.cloud_result_limit or active >= settings.cloud_queue_limit:
        raise CloudCapacityError
    now = _now()
    analysis = Analysis(
        sample_id=sample_id, analysis_type="dynamic" if external_provider else "static",
        execution_mode="external" if external_provider else None, status="queued", created_at=now,
    )
    db.add(analysis)
    db.flush()
    db.add(CloudJob(analysis_id=analysis.id, payload=payload, available_at=now,
                    consent_at=now if external_provider else None, external_provider=external_provider))
    return analysis


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _finish(job: CloudJob, analysis: Analysis, status: str, code: str | None = None) -> None:
    job.available_at = job.claim_token = job.payload = None
    job.error_code = code
    analysis.status = status
    analysis.completed_at = _now()


def _claim(db: Session):
    _lock(db, 69021802)
    now = _now()
    # Serialize claims and enforce a single live worker slot across processes.
    live = db.scalar(select(func.min(CloudJob.available_at)).where(
        CloudJob.claim_token.is_not(None), CloudJob.available_at > now,
    ))
    if live is not None:
        return None, _delay(live, now)
    while job := db.scalar(
        select(CloudJob).where(CloudJob.available_at <= now)
        .order_by(CloudJob.available_at, CloudJob.analysis_id)
        .limit(1).with_for_update(skip_locked=True)
    ):
        analysis = db.get(Analysis, job.analysis_id)
        provider = (job.external_provider or "triage") if analysis.execution_mode == "external" else None
        adapter = None
        if provider:
            error = external_claim_error(job, analysis, now)
            if error:
                _finish(job, analysis, "failed", error)
                db.flush()
                continue
            adapter = dynamic_adapter(provider)
            if not reserve_provider(db, provider, count=2 if job.external_task_id else 1):
                _finish(job, analysis, "failed", "daily_quota")
                db.flush()
                continue
        elif job.attempts >= MAX_ATTEMPTS or not job.payload:
            _finish(job, analysis, "failed", "interrupted")
            db.flush()
            continue
        sample = db.get(Sample, analysis.sample_id)
        if not adapter:
            job.attempts += 1
        job.claim_token = str(uuid4())
        operation_budget = (
            2 * (adapter.timeout + 8) if adapter else settings.job_timeout_seconds + (
                settings.advanced_static_timeout_seconds if settings.advanced_static_enabled else 0
            )
        )
        job.available_at = now + timedelta(seconds=operation_budget + 30)
        analysis.status = "running"
        analysis.started_at = analysis.started_at or now
        if adapter:
            payload = None
            if not job.external_task_id:
                payload = job.payload
                # Fence the non-idempotent POST and erase its bytes before making the request.
                job.submission_started = now
                job.payload = None
            return (job.analysis_id, job.claim_token, payload,
                    {"external": True, "provider": provider,
                     "sample_id": job.external_task_id, "sha256": sample.sha256}), 0
        return (
            job.analysis_id, job.claim_token, job.payload,
            {"original_filename": sample.filename, "file_type": sample.file_type,
             "mime_type": sample.mime_type},
        ), 0
    next_run = db.scalar(select(func.min(CloudJob.available_at)))
    return None, _delay(next_run, now) if next_run else None


def external_claim_error(job: CloudJob, analysis: Analysis, now: datetime) -> str | None:
    created = analysis.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    if now >= created + EXTERNAL_DEADLINE:
        return "terminal_timeout"
    try:
        configured = dynamic_adapter(job.external_provider or "triage").configured()
    except ProviderError:
        return "unavailable"
    if not configured or not job.consent_at:
        return "unavailable"
    if not job.external_task_id and (job.submission_started or not job.payload):
        return "submission_uncertain"
    return None


def _delay(when: datetime, now: datetime) -> float:
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.25, (when - now).total_seconds())


def process_next(provider: StaticAnalysisProvider | None = None) -> float | None:
    with SessionLocal.begin() as db:
        task, delay = _claim(db)
    if not task:
        return delay

    analysis_id, token, payload, metadata = task
    if metadata.get("external"):
        process_external(analysis_id, token, payload, metadata)
        return 0
    result = error = None
    try:
        result = (provider or LightweightStaticProvider()).analyze(payload, metadata)
        if not isinstance(result, dict):
            raise ProviderError("Static provider returned invalid output.")
    except ProviderError as exc:
        error = exc
    except Exception:
        logger.warning("Cloud static provider failed.")
        error = ProviderError("Static analysis failed.")

    with SessionLocal.begin() as db:
        job = db.scalar(select(CloudJob).where(
            CloudJob.analysis_id == analysis_id, CloudJob.claim_token == token,
        ).with_for_update())
        if job is None:
            return 0
        analysis = db.get(Analysis, analysis_id)
        if error and error.retryable and job.attempts < MAX_ATTEMPTS:
            job.available_at = _now() + timedelta(seconds=5 * job.attempts)
            job.claim_token = None
            job.error_code = error.code
            analysis.status = "queued"
        elif error:
            _finish(job, analysis, "failed", error.code)
        else:
            analysis.result_data = result
            persist_extracted_iocs(db, analysis_id, result.get("iocs", {}))
            _finish(job, analysis, "completed")
    return 0


def process_external(analysis_id: str, token: str, payload: bytes | None, metadata: dict) -> None:
    external_id = metadata["sample_id"]
    digest = metadata["sha256"]
    submitting = external_id is None
    result = error = None
    try:
        adapter = dynamic_adapter(metadata["provider"])
        if submitting:
            external_id = adapter.submit(payload or b"", digest)
        else:
            result = adapter.retrieve(external_id, digest)
            if result is not None and len(json.dumps(result).encode()) > 1024 * 1024:
                raise ProviderError("Normalized report too large.", code="response_limit")
    except ProviderError as exc:
        error = exc
    except Exception:
        error = ProviderError("External analysis failed.", code="invalid_response")

    with SessionLocal.begin() as db:
        job = db.scalar(select(CloudJob).where(
            CloudJob.analysis_id == analysis_id, CloudJob.claim_token == token,
        ).with_for_update())
        if job is None:
            return
        analysis = db.get(Analysis, analysis_id)
        if error:
            if not submitting and error.retryable and job.attempts < 3:
                job.attempts += 1
                job.error_code = error.code
                next_poll = _now() + timedelta(seconds=max(60 * job.attempts, error.retry_after or 0))
                created = analysis.created_at
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                job.available_at = min(next_poll, created + EXTERNAL_DEADLINE)
                job.claim_token = None
            else:
                code = error.code
                if submitting and code in {"timeout", "provider_unavailable", "invalid_response", "response_limit"}:
                    code = "submission_uncertain"
                _finish(job, analysis, "failed", code)
        elif result is not None:
            analysis.result_data = result
            if result["evidence_verified"]:
                persist_extracted_iocs(db, analysis_id, result["iocs"])
            _finish(job, analysis, "completed")
        else:
            job.external_task_id = external_id
            job.attempts = 0
            job.error_code = None
            job.claim_token = None
            job.available_at = _now() + timedelta(seconds=POLL_DELAY)


def process_pending_work() -> float | None:
    from backend.app.services.report_jobs import process_next_report

    report_delay = process_next_report()
    if report_delay == 0 or settings.profile != "cloud":
        return report_delay
    job_delay = process_next()
    delays = [delay for delay in (report_delay, job_delay) if delay is not None]
    return min(delays) if delays else None


async def run_cloud_worker(wake: asyncio.Event, stop: asyncio.Event) -> None:
    while not stop.is_set():
        wake.clear()
        try:
            delay = await asyncio.to_thread(process_pending_work)
        except Exception:
            # Do not print connection strings, input, provider responses or SQL parameters.
            logger.warning("Cloud job storage temporarily unavailable.")
            delay = 30
        if delay == 0:
            continue
        try:
            await asyncio.wait_for(wake.wait(), timeout=delay)
        except TimeoutError:
            pass
