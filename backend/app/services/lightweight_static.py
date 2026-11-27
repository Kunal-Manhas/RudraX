import json
import os
from functools import lru_cache
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock
from time import monotonic

from backend.app.core.config import settings
from backend.app.services.providers import ProviderError


OUTPUT_LIMIT = 1024 * 1024
PRIVATE_FORMATS = {"PE": "private-sample.exe", "ELF": "private-sample.elf"}
_probe_lock = Lock()


def _run_parser(task: str, directory: Path, metadata: dict, timeout: int) -> dict:
    output = directory / "result.json"
    try:
        with output.open("wb") as stream:
            run = subprocess.run(
                [sys.executable, "-m", "backend.app.workers.static_task", task, str(directory / "sample.bin")],
                input=json.dumps(metadata).encode(), stdout=stream, stderr=subprocess.DEVNULL,
                timeout=timeout,
                env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR")
                     if key in os.environ},
            )
    except subprocess.TimeoutExpired:
        raise ProviderError("Static parser timed out.", code="timeout", retryable=True) from None
    except OSError:
        raise ProviderError("Static parser unavailable.", code="unavailable", retryable=True) from None

    if run.returncode == 3 or output.stat().st_size > OUTPUT_LIMIT:
        raise ProviderError("Static result exceeded its size budget.", code="result_limit")
    if run.returncode == 4:
        raise ProviderError("Static parser restrictions unavailable.", code="isolation_unavailable")
    if run.returncode < 0:
        raise ProviderError("Static parser exceeded its resource budget.", code="resource_limit")
    if run.returncode:
        raise ProviderError("Static analysis failed.")
    try:
        result = json.loads(output.read_bytes())
        if isinstance(result, dict):
            return result
    except (ValueError, RecursionError):
        pass
    raise ProviderError("Static parser returned invalid output.", code="invalid_response")


@lru_cache(maxsize=8)
def _probe(components: tuple[str, ...], _interval: int) -> dict | None:
    if sys.platform != "linux":
        return None
    try:
        with TemporaryDirectory(prefix="rudrax-parser-probe-") as directory:
            return _run_parser("probe", Path(directory), {"components": components}, 22)
    except (OSError, ProviderError):
        return None


def _probe_status(components: tuple[str, ...]) -> dict | None:
    with _probe_lock:
        return _probe(components, int(monotonic()) // 300)


def private_parser_ready() -> bool:
    return _probe_status(()) is not None


def advanced_static_availability() -> dict:
    names = tuple(dict.fromkeys(settings.advanced_static_components))
    if settings.profile != "cloud" or not settings.advanced_static_enabled or not names:
        return {"provider": "lightweight_advanced_static", "status": "disabled"}
    checks = _probe_status(names) or {}
    components = {name: "available" if checks.get(name) == "available" else "unavailable" for name in names}
    return {"provider": "lightweight_advanced_static", "components": components,
            "status": "available" if "available" in components.values() else "unavailable"}


class LightweightStaticProvider:
    def analyze(self, payload: bytes, metadata: dict) -> dict:
        filename = metadata.get("original_filename")
        private = filename in PRIVATE_FORMATS.values() or (
            settings.cloud_upload_mode == "private" and metadata.get("file_type") in PRIVATE_FORMATS
        )
        with TemporaryDirectory(prefix="malware-static-") as folder:
            directory = Path(folder)
            sample = directory / "sample.bin"
            sample.write_bytes(payload)
            sample.chmod(0o400)
            result = _run_parser("private" if private else "baseline", directory, metadata, settings.job_timeout_seconds)
            if not settings.advanced_static_enabled or not settings.advanced_static_components:
                return result
            if metadata.get("file_type") not in PRIVATE_FORMATS:
                return result
            names = tuple(dict.fromkeys(settings.advanced_static_components))
            try:
                # A native parser failure leaves the validated baseline result intact.
                advanced = _run_parser("advanced", directory, {"components": names},
                                       settings.advanced_static_timeout_seconds)
                if advanced.get("schema_version") != 1 or advanced.get("source") != "lightweight_advanced_static":
                    raise ProviderError("Invalid advanced result.", code="invalid_response")
                advanced["sample_sha256"] = result["hashes"]["sha256"]
                if len(json.dumps(result).encode()) + len(json.dumps(advanced).encode()) >= OUTPUT_LIMIT - 80:
                    raise ProviderError("Advanced result exceeded its budget.", code="result_limit")
                result["advanced_static"] = advanced
            except ProviderError as exc:
                result["advanced_static"] = {"source": "lightweight_advanced_static", "status": "unavailable",
                                             "error_code": exc.code}
            return result
