from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC
from backend.app.models.sample import Sample
from backend.app.services.cloud_jobs import lock_admission
from backend.app.services.demo_fixtures import DEMO_BEHAVIOR, FIXTURES, FIXTURE_NAMES, fixture_catalog, fixture_download
from backend.app.services.providers import provider_availability
from backend.app.services.static_results import load_static_result
from correlation.risk_scoring import calculate_risk


router = APIRouter(tags=["Investigation workspace"])
RISK_WINDOW = 12


@router.get("/workspace")
def dashboard(db: Session = Depends(get_db)):
    statuses = dict(db.execute(select(Analysis.status, func.count()).group_by(Analysis.status)).all())
    analyzed = db.scalar(select(func.count(func.distinct(Analysis.sample_id))).where(
        Analysis.status == "completed", Analysis.analysis_type == "static",
    )) or 0
    categories = dict(db.execute(select(IOC.ioc_type, func.count()).group_by(IOC.ioc_type)).all())
    recent = db.execute(
        select(Analysis.id, Analysis.analysis_type, Analysis.execution_mode, Analysis.status,
               Analysis.created_at, Sample.filename)
        .join(Sample, Sample.id == Analysis.sample_id)
        .order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(10)
    ).all()
    completed = db.scalars(select(Analysis).where(
        Analysis.status == "completed", Analysis.analysis_type == "static",
    ).order_by(Analysis.created_at.desc(), Analysis.id.desc()).limit(RISK_WINDOW)).all()
    distribution = {key: 0 for key in ("minimal", "low", "medium", "high", "critical")}
    root = Path(settings.result_storage_path).resolve()
    for analysis in completed:
        try:
            if analysis.result_path:
                path = Path(analysis.result_path).resolve()
                if not path.is_relative_to(root) or path.stat().st_size > 1024 * 1024:
                    continue
            severity = calculate_risk(load_static_result(analysis, root)).get("severity")
            if severity in distribution:
                distribution[severity] += 1
        except (HTTPException, OSError, TypeError, ValueError):
            continue
    return {
        "profile": settings.profile,
        "analyzed_samples": analyzed, "analysis_status": statuses,
        "ioc_categories": categories, "risk_distribution": distribution,
        "risk_coverage": {"scored": sum(distribution.values()), "considered": len(completed), "limit": RISK_WINDOW},
        "recent": [dict(item._mapping) for item in recent],
        "providers": provider_availability(),
        "upload_limit": settings.max_upload_bytes,
    }


@router.get("/demo/fixtures")
def demo_fixtures(expanded: bool = False):
    from backend.app.services.lightweight_static import private_parser_ready

    policy = settings.cloud_upload_mode if settings.profile == "cloud" else "local"
    fixtures = fixture_catalog(settings.max_upload_bytes) if expanded else FIXTURES
    return {"fixtures": fixtures, "upload_limit": settings.max_upload_bytes, "profile": settings.profile,
            "upload_mode": policy,
            "private_parser_ready": policy == "private" and settings.private_upload_allowed() and private_parser_ready()}


@router.get("/demo/fixtures/{fixture_id}/download")
def download_demo_fixture(fixture_id: str):
    try:
        fixture = fixture_download(fixture_id, settings.max_upload_bytes)
    except (OSError, ValueError):
        raise HTTPException(503, "Demo fixture is temporarily unavailable.") from None
    if fixture is None:
        raise HTTPException(404, "Demo fixture not found.")
    name, payload = fixture
    headers = {
        "Content-Disposition": f'attachment; filename="{name}"',
        "Cache-Control": "private, no-store",
    }
    if settings.profile != "cloud":
        headers["X-Content-Type-Options"] = "nosniff"
    return Response(payload, media_type="application/octet-stream", headers=headers)


@router.post("/analyses/{analysis_id}/demo-behavior")
def demo_behavior(analysis_id: UUID, db: Session = Depends(get_db)):
    source = db.get(Analysis, str(analysis_id))
    if source is None:
        raise HTTPException(404, "Analysis not found.")
    sample = db.get(Sample, source.sample_id)
    if source.analysis_type != "static" or source.status != "completed" or sample.sha256 not in FIXTURE_NAMES:
        raise HTTPException(409, "Complete a built-in demo fixture's static analysis first.")
    lock_admission(db)
    existing = db.scalar(select(Analysis).where(
        Analysis.sample_id == sample.id, Analysis.execution_mode == "synthetic",
        Analysis.result_path.is_(None), Analysis.status == "completed",
        Analysis.result_data.is_not(None),
    ).limit(1))
    if existing:
        return {"id": existing.id, "status": existing.status}
    now = datetime.now(timezone.utc)
    analysis = Analysis(
        sample_id=sample.id, analysis_type="dynamic", execution_mode="synthetic",
        status="completed", result_data={
            **DEMO_BEHAVIOR, "files": [{"operation": "read", "path": FIXTURE_NAMES[sample.sha256]}],
        }, started_at=now, completed_at=now,
    )
    db.add(analysis)
    db.flush()
    identifier = analysis.id
    db.commit()
    return {"id": identifier, "status": "completed"}
