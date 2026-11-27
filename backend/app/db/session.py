from fastapi import Request
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker, with_loader_criteria

from backend.app.core.config import settings
from backend.app.db.tls import verified_tls_args


pool_options = {}
if settings.profile == "cloud":
    pool_options = {
        "pool_size": 2,
        "max_overflow": 0,
        "pool_timeout": 5,
        "hide_parameters": True,
        "connect_args": {
            "connect_timeout": 5,
            "prepare_threshold": None,
            **verified_tls_args(settings.database_url),
        },
    }

engine = create_engine(settings.database_url, pool_pre_ping=True, **pool_options)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    pass


@event.listens_for(Session, "do_orm_execute")
def limit_to_workspace(execution):
    digest = execution.session.info.get("workspace_digest")
    if not digest or not execution.is_select:
        return

    from backend.app.models.analysis import Analysis
    from backend.app.models.cloud import CloudJob
    from backend.app.models.ioc import IOC
    from backend.app.models.report import InvestigationReport
    from backend.app.models.sample import Sample

    samples = Sample.__table__.c
    analyses = Analysis.__table__.c
    owned_samples = select(samples.id).where(samples.workspace_digest == digest)
    owned_analyses = select(analyses.id).where(analyses.sample_id.in_(owned_samples))
    execution.statement = execution.statement.options(
        with_loader_criteria(Sample, Sample.workspace_digest == digest, include_aliases=True),
        with_loader_criteria(Analysis, Analysis.sample_id.in_(owned_samples), include_aliases=True),
        with_loader_criteria(IOC, IOC.analysis_id.in_(owned_analyses), include_aliases=True),
        with_loader_criteria(CloudJob, CloudJob.analysis_id.in_(owned_analyses), include_aliases=True),
        with_loader_criteria(InvestigationReport, InvestigationReport.analysis_id.in_(owned_analyses), include_aliases=True),
    )


def get_db(request: Request):
    db = SessionLocal(info={"workspace_digest": request.scope.get("workspace_digest")})
    try:
        yield db
    finally:
        db.close()