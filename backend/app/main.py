
import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.core.cloud_http import CloudHTTP
from backend.app.db.session import engine
from backend.app.services.cloud_jobs import run_cloud_worker
from backend.app.services.providers import provider_availability

from backend.app.api.routes.analyses import router as analyses_router
from backend.app.api.routes.analysis_providers import router as providers_router
from backend.app.api.routes.investigation_reports import router as investigation_router
from backend.app.api.routes.iocs import router as iocs_router
from backend.app.api.routes.workspace import router as workspace_router
from backend.app.api.routes.samples import router as samples_router
from backend.app.api.routes.comparisons import router as comparisons_router
from backend.app.core.config import settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.profile != "cloud" and not settings.ai_reporting_enabled:
        yield
        return

    wake, stop = asyncio.Event(), asyncio.Event()
    app.state.cloud_wake = wake
    worker = asyncio.create_task(run_cloud_worker(wake, stop))
    try:
        yield
    finally:
        stop.set()
        wake.set()
        await worker


app = FastAPI(
    lifespan=lifespan,
    docs_url=None if settings.profile == "cloud" else "/docs",
    redoc_url=None if settings.profile == "cloud" else "/redoc",
    openapi_url=None if settings.profile == "cloud" else "/openapi.json",
    title=settings.app_name,
    description="AI-Powered Malware Analysis & Threat Intelligence Platform",
    version="0.1.0",
)

app.add_middleware(CloudHTTP)
if settings.profile == "cloud":
    @app.exception_handler(SQLAlchemyError)
    async def cloud_database_error(_request, _exc):
        return JSONResponse({"detail": "Database temporarily unavailable."}, status_code=503)

if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Report-Access", "X-Workspace-Access"],
    )


@app.get("/ready")
def readiness():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            connection.execute(text("SELECT id FROM investigation_reports LIMIT 0"))
            connection.execute(text("SELECT workspace_digest, hash_reputation_at FROM samples LIMIT 0"))
            connection.execute(text("SELECT provider FROM provider_usage LIMIT 0"))
            if settings.profile == "cloud":
                connection.execute(text("SELECT consent_at, submission_started, external_provider FROM cloud_jobs LIMIT 0"))
                connection.execute(text("SELECT result_data FROM analyses LIMIT 0"))
    except SQLAlchemyError as exc:
        raise HTTPException(503, "Database or required schema unavailable.") from exc
    return {"status": "ready"}


@app.get("/api/v1/capabilities")
def capabilities():
    return {"profile": settings.profile, "providers": provider_availability()}


# Register API routes.
app.include_router(providers_router, prefix="/api/v1")
app.include_router(workspace_router, prefix="/api/v1")
app.include_router(investigation_router, prefix="/api/v1")
app.include_router(
    samples_router,
    prefix="/api/v1",
)

app.include_router(
    analyses_router,
    prefix="/api/v1",
)

app.include_router(
    iocs_router,
    prefix="/api/v1",
)

app.include_router(
    comparisons_router,
    prefix="/api/v1",
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.app_env,
        "version": "0.1.0",
    }
