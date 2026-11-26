import asyncio
from datetime import datetime, timedelta, timezone
import logging
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.session import SessionLocal
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.models.sample import Sample
from backend.app.services.ioc_persistence import persist_extracted_iocs
from backend.app.services.lightweight_static import LightweightStaticProvider
from backend.app.services.providers import ProviderError, StaticAnalysisProvider


logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 2


class CloudCapacityError(Exception):
    pass


def _lock(db: Session, key: int) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})


def lock_admission(db: Session) -> None:
    _lock(db, 69021801)


def latest_cloud_analysis(db: Session, sample_id: str) -> Analysis | None:
    return db.scalar(
        select(Analysis).join(CloudJob).where(Analysis.sample_id == sample_id)
        .order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(1)
    )


def queue_static(db: Session, sample_id: str, payload: bytes) -> None:
    count, active = db.execute(select(
        func.count(), func.count(CloudJob.available_at),
    )).one()
    if count >= settings.cloud_result_limit or active >= settings.cloud_queue_limit:
        raise CloudCapacityError
    now = _now()
    analysis = Analysis(sample_id=sample_id, analysis_type="static", status="queued", created_at=now)
    db.add(analysis)
    db.flush()
    db.add(CloudJob(analysis_id=analysis.id, payload=payload, available_at=now))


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
        if job.attempts >= MAX_ATTEMPTS or not job.payload:
            _finish(job, analysis, "failed", "interrupted")
            db.flush()
            continue
        sample = db.get(Sample, analysis.sample_id)
        job.attempts += 1
        job.claim_token = str(uuid4())
        job.available_at = now + timedelta(seconds=settings.job_timeout_seconds + 30)
        analysis.status = "running"
        analysis.started_at = now
        return (
            job.analysis_id, job.claim_token, job.payload,
            {"original_filename": sample.filename, "file_type": sample.file_type,
             "mime_type": sample.mime_type},
        ), 0
    next_run = db.scalar(select(func.min(CloudJob.available_at)))
    return None, _delay(next_run, now) if next_run else None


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


async def run_cloud_worker(wake: asyncio.Event, stop: asyncio.Event) -> None:
    while not stop.is_set():
        wake.clear()
        try:
            delay = await asyncio.to_thread(process_next)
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
