import os

from fastapi import Request

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# Apply test settings before importing the app or constructing its engine.
os.environ.update(
    APP_ENV="test",
    DEBUG="false",
    DATABASE_URL="sqlite://",
    REDIS_URL="redis://127.0.0.1:1/0",
    VIRUSTOTAL_API_KEY="test-placeholder",
)

from backend.app.db.base import Base
from backend.app.db.session import get_db
from backend.app.main import app
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC
from backend.app.models.sample import Sample


@pytest.fixture
def test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    Base.metadata.create_all(bind=engine)

    db = TestingSessionLocal()

    sample = Sample(
        id="11111111-1111-4111-8111-111111111111",
        filename="test-sample.exe",
        size=1024,
        md5="a" * 32,
        sha1="b" * 40,
        sha256="c" * 64,
        file_type="PE32",
        mime_type="application/x-dosexec",
        storage_path="test-sample.exe",
    )

    analysis = Analysis(
        id="22222222-2222-4222-8222-222222222222",
        sample_id=sample.id,
        analysis_type="static",
        status="completed",
    )

    supported_ioc = IOC(
        id="33333333-3333-4333-8333-333333333333",
        analysis_id=analysis.id,
        ioc_type="domains",
        value="example.test",
        normalized_value="example.test",
        enrichment_status="pending",
    )

    unsupported_ioc = IOC(
        id="44444444-4444-4444-8444-444444444444",
        analysis_id=analysis.id,
        ioc_type="file_paths",
        value="C:\\Windows\\Temp\\test.exe",
        normalized_value="c:\\windows\\temp\\test.exe",
        enrichment_status="pending",
    )

    db.add_all([
        sample,
        analysis,
        supported_ioc,
        unsupported_ioc,
    ])
    db.commit()

    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def client(test_db, monkeypatch):
    def override_get_db(request: Request):
        digest = request.scope.get("workspace_digest")
        with Session(bind=test_db.bind, info={"workspace_digest": digest}) as db:
            yield db
        test_db.expire_all()

    app.dependency_overrides[get_db] = override_get_db
    # Each client needs its own upload slot and request budget.
    monkeypatch.setattr(app, "middleware_stack", None)

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
