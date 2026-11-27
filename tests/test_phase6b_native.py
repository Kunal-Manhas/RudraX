"""Linux-only proof using actual parser wheels and compiled inert fixtures."""

from hashlib import sha256
import os
from pathlib import Path
from shutil import which
from subprocess import run
import sys

import pytest
from pydantic import SecretStr

from backend.app.core.config import settings
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.models.sample import Sample
from backend.app.services import cloud_jobs, lightweight_static
from backend.app.services.report_evidence import outbound_evidence, prepare_snapshot
from test_cloud_profile import PRIVATE_HEADERS, UPLOAD, cloud


@pytest.mark.skipif(sys.platform != "linux", reason="Native parser isolation requires Linux.")
def test_private_compiled_executables_use_native_parsers(cloud, test_db, tmp_path, monkeypatch):
    compilers = ("gcc", "x86_64-w64-mingw32-gcc-posix")
    supplied = os.environ.get("RUDRAX_PHASE6B_WINDOWS_FIXTURES")
    if not which(compilers[0]) or not (which(compilers[1]) or supplied):
        pytest.skip("Harmless fixture compilers are unavailable.")
    for name, value in {
        "app_env": "test", "cloud_upload_mode": "private", "database_url": "postgresql+psycopg://127.0.0.1/phase6b",
        "private_upload_token": SecretStr(PRIVATE_HEADERS["Authorization"][7:]), "upload_limit_bytes": 2 * 1024 * 1024,
        "advanced_static_enabled": True, "advanced_static_components": ["capstone", "lief", "yara"],
    }.items():
        monkeypatch.setattr(settings, name, value)
    probes = lightweight_static.advanced_static_availability()
    assert probes["components"] == {"capstone": "available", "lief": "available", "yara": "available"}
    fixture = Path(__file__).parent / "fixtures" / "phase6b_harmless.c"
    for compiler, name, kind, options in [
        (compilers[0], "fixture.elf", "ELF", ["-rdynamic"]),
        (compilers[1], "fixture.exe", "PE", []),
        (compilers[1], "fixture.dll", "PE", ["-shared"]),
    ]:
        output = tmp_path / name
        if kind == "PE" and supplied:
            output.write_bytes((Path(supplied) / name).read_bytes())
        else:
            run([compiler, *options, str(fixture), "-o", str(output)], check=True, timeout=40)
        payload = output.read_bytes()
        upload = cloud.post(UPLOAD, headers=PRIVATE_HEADERS, files={"file": (name, payload)})
        assert upload.status_code == 201
        sample = upload.json()["sample"]
        assert sample["sha256"] == sha256(payload).hexdigest()
        assert cloud_jobs.process_next() == 0
        started = cloud.post("/api/v1/analyses/", params={"sample_id": sample["id"]}, headers=PRIVATE_HEADERS)
        job = started.json()["analysis"]["id"]
        response = cloud.get("/api/v1/analyses/" + job + "/static", headers=PRIVATE_HEADERS)
        assert response.status_code == 200
        result = response.json()["result"]
        assert result["hashes"]["sha256"] == sample["sha256"]
        advanced = result["advanced_static"]
        assert (advanced["format"], advanced["architecture"], advanced["status"]) == (kind, "x64", "completed")
        decoded = advanced["evidence"]["capstone"]
        assert 0 < decoded["instructions"] <= 256 and decoded["bytes_sampled"] <= 4096
        assert "Rudrax_Harmless_Validation_Marker" in advanced["evidence"]["yara"]["matches"]
        if kind == "ELF":
            assert "fixture_value" in advanced["evidence"]["lief"]["exports"]
            assert any(section["name"] == ".text" for section in advanced["evidence"]["lief"]["sections"])
        else:
            assert result["pe"]["architecture"] == "x64" and result["pe"]["imports"]
        assert test_db.get(CloudJob, job).payload is None
        analysis = test_db.get(Analysis, job)
        snapshot = prepare_snapshot(test_db, analysis, test_db.get(Sample, sample["id"]))
        outbound = str(outbound_evidence(snapshot))
        assert "advanced_static" in outbound and "RUDRAX_PHASE6B" not in outbound and "fixture_value" not in outbound
        report = cloud.post(
            "/api/v1/analyses/" + job + "/investigation-reports",
            headers={**PRIVATE_HEADERS, "X-Report-Access": "c" * 64}, json={},
        )
        assert report.status_code == 200
        document = report.json()["report"]
        assert document["source"] == "deterministic"
        section = next(item for item in document["sections"] if item["title"] == "Static analysis")
        assert any("Lightweight passive evidence for " + kind + " x64" in line for line in section["lines"])
        assert "advanced_static" in section["evidence_refs"]


@pytest.mark.skipif(sys.platform != "linux", reason="Native parser isolation requires Linux.")
def test_native_isolation_denies_network_exec_and_large_allocations():
    code = """
import os,socket
from backend.app.workers.static_limits import restrict_parser
restrict_parser()
try:
    socket.socket()
except PermissionError:
    pass
else:
    raise SystemExit(1)
try:
    os.execl('/usr/bin/true', 'true')
except PermissionError:
    pass
else:
    raise SystemExit(2)
try:
    bytearray(300 * 1024 * 1024)
except MemoryError:
    raise SystemExit(0)
raise SystemExit(3)
"""
    run([sys.executable, "-c", code], check=True, timeout=8)
