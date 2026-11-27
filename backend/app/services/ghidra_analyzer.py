"""Run stock Ghidra headless through a bounded local Docker worker."""

from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from shutil import which
from subprocess import DEVNULL, PIPE, TimeoutExpired, run
from tempfile import TemporaryDirectory, NamedTemporaryFile
from time import monotonic
from uuid import uuid4

from backend.app.core.config import settings


MAX_SAMPLE_BYTES = 20 * 1024 * 1024
MAX_EVIDENCE_BYTES = 512 * 1024
TIMEOUT = 100
SCRIPTS = Path(__file__).resolve().parent / "ghidra_scripts"
PINNED_IMAGE = re.compile(r"(?:[A-Za-z0-9._/:\-]+@)?sha256:[0-9a-f]{64}")
WORKER_SCRIPT = (
    "mkdir -p /work/home /work/project; "
    "if /bin/bash /ghidra/support/analyzeHeadless /work/project project "
    "-import /input/artifact.bin -scriptPath /scripts -max-cpu 1 "
    "-postScript ExportAnalysis.java -deleteProject "
    ">/work/launcher.log 2>&1; then head -c 524289 /work/evidence.json; else exit 10; fi"
)


def _docker() -> list[str]:
    executable = which("docker")
    if not executable:
        raise RuntimeError("The local Docker CLI is unavailable.")
    endpoint = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"
    return [executable, "--host", endpoint]


def _docker_environment() -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "USERPROFILE", "HOME", "TEMP", "TMP", "LOCALAPPDATA"}
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


@lru_cache(maxsize=4)
def _local_image_ready(image: str, _interval: int) -> bool:
    try:
        inspected = run(
            [*_docker(), "image", "inspect", "--format",
             '{{.Os}} {{index .Config.Labels "org.rudrax.ghidra-worker"}}', image],
            stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL, timeout=3, env=_docker_environment(),
        )
        return inspected.returncode == 0 and inspected.stdout.strip() == b"linux 1"
    except (OSError, RuntimeError, TimeoutExpired):
        return False


def ghidra_availability() -> str:
    image = settings.ghidra_container_image
    if settings.profile != "local" or not PINNED_IMAGE.fullmatch(image):
        return "unavailable"
    return "available" if _local_image_ready(image, int(monotonic()) // 30) else "unavailable"


def _mount(source: Path, target: str) -> str:
    if "," in str(source):
        raise RuntimeError("The Ghidra worker mount path contains an unsupported character.")
    return f"type=bind,source={source},target={target},readonly"


def read_ghidra_evidence(path: Path) -> dict:
    with path.open("rb") as stream:
        data = stream.read(MAX_EVIDENCE_BYTES + 1)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError("Ghidra evidence exceeded its size limit.")
    evidence = json.loads(data)
    if not isinstance(evidence, dict):
        raise ValueError("Ghidra evidence is not an object.")
    return evidence


def analyze_with_ghidra(sample_path: str, analysis_id: str, result_dir: str, *, expected_sha256: str) -> str:
    if ghidra_availability() != "available":
        raise RuntimeError("The isolated Ghidra worker is unavailable.")
    sample = Path(sample_path).resolve()
    output_dir = Path(result_dir).resolve()
    if (not sample.is_relative_to(Path(settings.sample_storage_path).resolve())
            or not output_dir.is_relative_to(Path(settings.result_storage_path).resolve())):
        raise RuntimeError("Ghidra paths must stay inside the configured storage roots.")
    with sample.open("rb") as source:
        payload = source.read(min(settings.max_upload_bytes, MAX_SAMPLE_BYTES) + 1)
    if not payload or len(payload) > min(settings.max_upload_bytes, MAX_SAMPLE_BYTES):
        raise RuntimeError("The sample is outside the Ghidra worker size limit.")
    if sha256(payload).hexdigest() != expected_sha256:
        raise RuntimeError("The Ghidra sample did not match the stored hash.")

    docker = _docker()
    env = _docker_environment()
    name = f"rudrax-ghidra-{uuid4().hex}"
    with TemporaryDirectory(prefix="rudrax-ghidra-") as workspace:
        directory = Path(workspace).resolve()
        artifact = directory / "artifact.bin"
        artifact.write_bytes(payload)
        arguments = [
            *docker, "run", "--rm", "--name", name, "--pull=never", "--log-driver=none",
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=65532:65532", "--cpus=1", "--memory=2g", "--memory-swap=2g", "--pids-limit=128",
            "--tmpfs", "/work:rw,size=384m,mode=1777", "--tmpfs", "/tmp:rw,size=128m,mode=1777",
            "--mount", _mount(artifact, "/input/artifact.bin"),
            "--mount", _mount(SCRIPTS, "/scripts"), "--env", "HOME=/work/home",
            "--env", "GHIDRA_HEADLESS_MAXMEM=768m", "--env", "GHIDRA_EXPORT_PATH=/work/evidence.json",
            "--entrypoint", "/bin/sh", settings.ghidra_container_image, "-ec", WORKER_SCRIPT,
        ]
        try:
            completed = run(arguments, stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL, timeout=TIMEOUT, env=env)
        except TimeoutExpired:
            raise RuntimeError("The Ghidra worker exceeded its time limit.") from None
        except OSError:
            raise RuntimeError("The Ghidra worker could not be started.") from None
        finally:
            # A timed-out Docker client can leave its container running.
            try:
                run([*docker, "rm", "-f", name], stdin=DEVNULL, stdout=DEVNULL, stderr=DEVNULL, timeout=10, env=env)
            except (OSError, TimeoutExpired):
                raise RuntimeError("Could not confirm Ghidra container cleanup.") from None

    if completed.returncode or not 0 < len(completed.stdout) <= MAX_EVIDENCE_BYTES:
        raise RuntimeError("Ghidra did not produce bounded evidence.")
    try:
        evidence = json.loads(completed.stdout)
    except (ValueError, RecursionError):
        raise RuntimeError("Ghidra returned invalid evidence.") from None
    if (not isinstance(evidence, dict) or evidence.get("schema_version") != 1
            or any(not isinstance(evidence.get(field), list) for field in ("functions", "imports", "exports", "strings"))):
        raise RuntimeError("Ghidra returned unsupported evidence.")

    evidence["provenance"] = {"provider": "ghidra", "mode": "passive_static", "sha256": expected_sha256,
                              "analysis_id": analysis_id, "sample_executed": False}
    serialized = json.dumps(evidence, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(serialized) > MAX_EVIDENCE_BYTES:
        raise RuntimeError("Normalized Ghidra evidence exceeded its size limit.")
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "ghidra_evidence.json"
    with NamedTemporaryFile(dir=output_dir, delete=False) as temporary:
        staging = Path(temporary.name)
        try:
            temporary.write(serialized)
            temporary.close()
            staging.replace(output)
        finally:
            staging.unlink(missing_ok=True)
    return str(output)
