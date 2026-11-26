"""Durable reporting and UTC request reservations on the existing PostgreSQL worker."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.session import SessionLocal
from backend.app.models.report import InvestigationReport, ReportDailyUsage
from backend.app.schemas.investigation_report import VERSION
from backend.app.services import report_ai
from backend.app.services.report_evidence import build_document, outbound_evidence


class ReportCapacityError(Exception):
    pass


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def admission_lock(db: Session) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": 69021803})


def find_latest(db: Session, analysis_id: str, owner: str) -> InvestigationReport | None:
    return db.scalar(select(InvestigationReport).where(
        InvestigationReport.analysis_id == analysis_id,
        InvestigationReport.owner_digest == owner,
    ).order_by(InvestigationReport.created_at.desc(), InvestigationReport.id.desc()).limit(1))


def enqueue_report(
    db: Session, analysis_id: str, owner: str, snapshot: dict,
    config: dict | None, fallback_reason: str | None, regeneration: str | None,
) -> tuple[InvestigationReport, bool]:
    fingerprint = sha256(json.dumps(
        [VERSION, snapshot, config, fallback_reason, regeneration],
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode()).hexdigest()
    admission_lock(db)
    existing = db.scalar(select(InvestigationReport).where(
        InvestigationReport.analysis_id == analysis_id,
        InvestigationReport.owner_digest == owner,
        InvestigationReport.fingerprint == fingerprint,
    ))
    if existing:
        return existing, True
    if config and (latest := find_latest(db, analysis_id, owner)) and latest.status in ("pending", "processing"):
        return latest, True
    reports = InvestigationReport.__table__
    if db.scalar(select(func.count()).select_from(reports)) >= settings.ai_report_capacity:
        raise ReportCapacityError
    if config and db.scalar(select(func.count()).select_from(reports).where(
        reports.c.available_at.is_not(None)
    )) >= settings.cloud_queue_limit:
        config, fallback_reason = None, "queue_full"
    now = now_utc()
    row = InvestigationReport(
        analysis_id=analysis_id, owner_digest=owner, fingerprint=fingerprint,
        provider=config["provider"] if config else "deterministic", model=config["model"] if config else None,
        status="pending" if config else "completed", error_code=fallback_reason, request_config=config,
        created_at=now, available_at=now if config else None, completed_at=None if config else now,
        evidence=snapshot, document=build_document(snapshot, now.isoformat()),
    )
    db.add(row)
    db.flush()
    return row, False


def finalize(row: InvestigationReport, status: str, error_code: str | None = None) -> None:
    row.status, row.error_code = status, error_code
    row.available_at = row.claim_token = None
    row.completed_at = now_utc()


def claim_report(db: Session):
    admission_lock(db)
    now = now_utc()
    for stale in db.scalars(select(InvestigationReport).where(
        InvestigationReport.status == "processing", InvestigationReport.available_at <= now,
    ).with_for_update()).all():
        # A reservation may already have reached the provider. Keep the fallback and avoid a repeat call.
        finalize(stale, "failed", "interrupted")
    active = db.scalar(select(func.min(InvestigationReport.available_at)).where(
        InvestigationReport.status == "processing", InvestigationReport.available_at > now,
    ))
    if active:
        return None, delay_until(active, now)

    while row := db.scalar(select(InvestigationReport).where(
        InvestigationReport.status == "pending", InvestigationReport.available_at <= now,
    ).order_by(InvestigationReport.available_at, InvestigationReport.id)
        .limit(1).with_for_update(skip_locked=True)):
        config = report_ai.provider_configuration()
        if not config or row.request_config != config:
            finalize(row, "failed", "provider_unavailable")
            db.flush()
            continue
        today = db.get(ReportDailyUsage, now.date())
        if (today.requests if today else 0) >= settings.ai_daily_request_limit:
            finalize(row, "failed", "daily_quota")
            db.flush()
            continue
        if today is None:
            today = ReportDailyUsage(day=now.date(), requests=0)
            db.add(today)
        today.requests += 1
        row.status = "processing"
        row.claim_token = str(uuid4())
        row.available_at = now + timedelta(seconds=config["timeout"] + 30)
        row.attempts += 1
        return (row.id, row.claim_token, config, row.evidence), 0
    next_run = db.scalar(select(func.min(InvestigationReport.available_at)).where(
        InvestigationReport.status == "pending",
    ))
    return None, delay_until(next_run, now) if next_run else None


def delay_until(next_run: datetime, now: datetime) -> float:
    moment = next_run if next_run.tzinfo else next_run.replace(tzinfo=timezone.utc)
    return max(0.25, (moment - now).total_seconds())


def process_next_report() -> float | None:
    with SessionLocal.begin() as db:
        task, delay = claim_report(db)
    if task is None:
        return delay
    identifier, token, config, snapshot = task
    result = document = error = None
    try:
        result = report_ai.generate(config, outbound_evidence(snapshot))
        document = build_document(snapshot, now_utc().isoformat(), config, result.selection)
    except report_ai.ReportProviderError as exc:
        error = exc
    except Exception:
        # Untrusted provider content may contain sensitive text. Do not log or return it.
        error = report_ai.ReportProviderError("invalid_response")

    with SessionLocal.begin() as db:
        row = db.scalar(select(InvestigationReport).where(
            InvestigationReport.id == identifier, InvestigationReport.claim_token == token,
        ).with_for_update())
        if row is None:
            return 0
        if result is not None:
            row.usage = result.usage
        if error and error.code == "rate_limited" and row.attempts <= config["retries"]:
            row.status, row.error_code = "pending", error.code
            row.claim_token = None
            row.available_at = now_utc() + timedelta(seconds=error.retry_after)
        elif error:
            finalize(row, "failed", error.code)
        else:
            row.document = document
            finalize(row, "completed")
    return 0
