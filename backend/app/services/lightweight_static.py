import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from backend.app.core.config import settings
from backend.app.services.providers import ProviderError


class LightweightStaticProvider:
    def analyze(self, payload: bytes, metadata: dict) -> dict:
        try:
            with TemporaryDirectory(prefix="malware-static-") as directory:
                sample = Path(directory) / "sample.bin"
                sample.write_bytes(payload)
                # The Python analyzer reads the artifact as data. Only this module is executed.
                run = subprocess.run(
                    [sys.executable, "-m", "backend.app.workers.static_task", str(sample)],
                    input=json.dumps(metadata).encode(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=settings.job_timeout_seconds,
                    env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR")
                         if key in os.environ},
                )
        except subprocess.TimeoutExpired as exc:
            raise ProviderError("Static analysis timed out.", code="timeout", retryable=True) from exc
        except OSError as exc:
            raise ProviderError("Static analysis unavailable.", code="unavailable", retryable=True) from exc

        if run.returncode == 3:
            raise ProviderError("Static result exceeded its size budget.", code="result_limit")
        if run.returncode:
            raise ProviderError("Static analysis failed.")
        return json.loads(run.stdout)
