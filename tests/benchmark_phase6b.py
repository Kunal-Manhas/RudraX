"""Render-shaped local HTTP benchmark for inert fixtures and passive parsers only."""

import json
import os
from pathlib import Path
from hashlib import sha256
import socket
from subprocess import run
import threading
from tempfile import TemporaryDirectory
from time import monotonic, sleep


CGROUP = Path("/sys/fs/cgroup")
LIMIT = 512 * 1024 * 1024


def cpu_microseconds():
    return int(dict(line.split() for line in (CGROUP / "cpu.stat").read_text().splitlines())["usage_usec"])


def memory_mib():
    return round(int((CGROUP / "memory.current").read_text().strip()) / 2**20, 2)


def main():
    quota, period = (CGROUP / "cpu.max").read_text().split()
    assert int(quota) * 10 == int(period) and int((CGROUP / "memory.max").read_text()) == LIMIT
    with TemporaryDirectory(prefix="rudrax-phase6b-benchmark-") as directory:
        root = Path(directory)
        os.environ.update(
            PROFILE="local", APP_ENV="test", DEBUG="false", DATABASE_URL=f"sqlite:///{root / 'data.db'}",
            REDIS_URL="redis://127.0.0.1:1/0", THREAT_INTEL_PROVIDER="disabled", DYNAMIC_PROVIDER="disabled",
            AI_PROVIDER="disabled", AI_REPORTING_ENABLED="false", PYTHONDONTWRITEBYTECODE="1",
        )
        benchmark(root, quota, period)


def benchmark(root, quota, period):
    import requests
    from pydantic import SecretStr
    from sqlalchemy import select
    import uvicorn

    from backend.app.core.config import settings
    from backend.app.db.base import Base
    from backend.app.db.session import SessionLocal, engine
    from backend.app.main import app
    from backend.app.models.cloud import CloudJob
    from backend.app.services.lightweight_static import advanced_static_availability

    fixtures = Path(__file__).parent / "fixtures" / "phase6b_harmless.c"
    compile_options = (("gcc", "fixture.elf", ["-rdynamic"]),
                       ("x86_64-w64-mingw32-gcc-posix", "fixture.exe", []),
                       ("x86_64-w64-mingw32-gcc-posix", "fixture.dll", ["-shared"]))
    payloads = {}
    for compiler, name, flags in compile_options:
        artifact = root / name
        supplied = os.environ.get("RUDRAX_PHASE6B_WINDOWS_FIXTURES")
        if supplied and name.endswith((".exe", ".dll")):
            artifact.write_bytes((Path(supplied) / name).read_bytes())
        else:
            run([compiler, *flags, str(fixtures), "-o", str(artifact)], check=True, timeout=60)
        payloads[name] = artifact.read_bytes()

    # SQLite is confined to this harness. Disposable PostgreSQL migration checks run separately.
    settings.profile = "cloud"
    settings.cloud_upload_mode = "private"
    settings.database_url = "postgresql+psycopg://127.0.0.1/benchmark_boundary_only"
    settings.private_upload_token = SecretStr("local-benchmark-only-" * 2)
    settings.advanced_static_enabled = True
    Base.metadata.create_all(engine)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    headers = {"Authorization": "Bearer " + settings.private_upload_token.get_secret_value(),
               "X-Workspace-Access": "a" * 64}
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, limit_concurrency=12))
    server_thread = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
    server_thread.start()
    stop = threading.Event()
    api_samples = []
    api_errors = []
    measurements = []

    def call(path, method="GET", **kwargs):
        return requests.request(method, origin + path, timeout=20, **kwargs)

    def health_sampler():
        while not stop.is_set():
            start = monotonic()
            try:
                if call("/health").status_code != 200:
                    api_errors.append("status")
                api_samples.append(round((monotonic() - start) * 1000, 2))
                measurements.append(memory_mib())
            except requests.RequestException:
                api_errors.append("connection")
            stop.wait(0.20)

    def process(name):
        payload = payloads[name]
        start = monotonic()
        answer = call("/api/v1/samples/upload", "POST", headers=headers, files={"file": (name, payload)})
        assert answer.status_code in (201, 409), answer.status_code
        metadata = answer.json().get("detail", answer.json())["sample"]
        assert metadata["sha256"] == sha256(payload).hexdigest()
        queued = call("/api/v1/analyses/", "POST", headers=headers, params={"sample_id": metadata["id"]})
        assert queued.status_code == 201
        identity = queued.json()["analysis"]["id"]
        for _ in range(90):
            status = call("/api/v1/analyses/" + identity, headers=headers).json()["status"]
            assert status != "failed"
            if status == "completed":
                result = call("/api/v1/analyses/" + identity + "/static", headers=headers).json()["result"]
                return result, round(monotonic() - start, 3)
            sleep(0.7)
        raise RuntimeError("Fixture job exceeded its benchmark deadline.")

    sampler = None
    try:
        for _ in range(40):
            try:
                if call("/ready").status_code == 200:
                    break
            except requests.RequestException:
                sleep(0.2)
        else:
            raise RuntimeError("Benchmark server did not become ready.")
        readiness = advanced_static_availability()
        assert readiness["components"] == {"capstone": "available", "lief": "available", "yara": "available"}, readiness
        cfg = call("/api/v1/demo/fixtures", headers=headers).json()
        assert cfg["upload_mode"] == "private" and cfg["private_parser_ready"]
        baseline_memory = memory_mib()

        # Hold one multipart request open to check upload admission without a load test.
        with socket.create_connection(("127.0.0.1", port), timeout=4) as conn:
            prefix = ("POST /api/v1/samples/upload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      f"Authorization: {headers['Authorization']}\r\nX-Workspace-Access: {'a' * 64}\r\n"
                      "Content-Type: multipart/form-data; boundary=rudrax-bench\r\nContent-Length: 128\r\n\r\n-")
            conn.sendall(prefix.encode())
            sleep(0.25)
            overlap = call("/api/v1/samples/upload", "POST", headers=headers,
                           files={"file": ("fixture.elf", payloads["fixture.elf"])})
            assert overlap.status_code == 429 and "in progress" in overlap.json()["detail"]
            assert call("/health").status_code == 200
        sleep(0.15)

        sampler = threading.Thread(target=health_sampler)
        sampler.start()
        start = monotonic()
        cpu_before = cpu_microseconds()
        times = {}
        isolation_before = int((CGROUP / "memory.events").read_text().split("oom_kill ", 1)[1].splitlines()[0])
        for name in payloads:
            result, elapsed = process(name)
            evidence = result["advanced_static"]
            if evidence["status"] != "completed":
                print(json.dumps({"fixture": name, "elapsed_s": elapsed, "advanced_status": evidence["status"],
                                  "error_code": evidence.get("error_code"), "components": evidence.get("components")},
                                 sort_keys=True), flush=True)
                raise RuntimeError("Advanced providers did not complete under the benchmark limits.")
            assert "Rudrax_Harmless_Validation_Marker" in evidence["evidence"]["yara"]["matches"]
            times[name] = {"elapsed_s": elapsed, "instructions": evidence["evidence"]["capstone"]["instructions"]}
        configured_timeout = settings.advanced_static_timeout_seconds
        settings.advanced_static_timeout_seconds = 0.01  # Inject an expired deadline to verify isolation and recovery.
        timed_out, timeout_elapsed = process("fixture.elf")
        assert timed_out["advanced_static"]["error_code"] == "timeout" and timed_out["hashes"]
        settings.advanced_static_timeout_seconds = configured_timeout
        recovered, recovery_elapsed = process("fixture.elf")
        assert recovered["advanced_static"]["status"] == "completed"
        isolation_after = int((CGROUP / "memory.events").read_text().split("oom_kill ", 1)[1].splitlines()[0])
        assert isolation_after == isolation_before
        cpu = (cpu_microseconds() - cpu_before) / 1_000_000
        wall = monotonic() - start
        with SessionLocal() as db:
            assert db.scalars(select(CloudJob).where(CloudJob.payload.is_not(None))).first() is None
        assert api_samples and not api_errors
        ordered = sorted(api_samples)
        report = {"cpu_quota": f"{quota}/{period}", "memory_limit_mib": 512,
                  "baseline_memory_mib": baseline_memory, "peak_sampled_memory_mib": max(measurements),
                  "cpu_seconds": round(cpu, 3), "wall_seconds": round(wall, 3), "average_cores": round(cpu / wall, 4),
                  "fixtures": times, "timeout_fallback_s": timeout_elapsed, "next_success_s": recovery_elapsed,
                  "concurrent_upload": 429, "health_samples": len(ordered),
                  "health_p95_ms": ordered[int(0.95 * (len(ordered) - 1))], "health_max_ms": ordered[-1],
                  "oom_kills": isolation_after - isolation_before}
        print(json.dumps(report, sort_keys=True), flush=True)
    finally:
        stop.set()
        if sampler:
            sampler.join(21)
        server.should_exit = True
        server_thread.join(20)
        sock.close()
        engine.dispose()


if __name__ == "__main__":
    main()
