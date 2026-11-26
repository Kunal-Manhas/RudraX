
from fastapi import FastAPI

from backend.app.api.routes.analyses import router as analyses_router
from backend.app.api.routes.iocs import router as iocs_router
from backend.app.api.routes.samples import router as samples_router
from backend.app.api.routes.comparisons import router as comparisons_router
from backend.app.core.config import settings


app = FastAPI(
    title=settings.app_name,
    description="Automated malware analysis platform",
    version="0.1.0",
)

# Register API routes.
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
