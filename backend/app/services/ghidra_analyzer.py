
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from backend.app.core.config import settings


def analyze_with_ghidra(
    sample_path: str,
    analysis_id: str,
    result_dir: str,
) -> str:
    """Run Ghidra and export static evidence to JSON."""

    ghidra_path = settings.ghidra_headless_path

    if not ghidra_path:
        raise RuntimeError("Ghidra headless path is not configured.")

    ghidra_executable = Path(ghidra_path)
    sample = Path(sample_path).resolve()
    output_dir = Path(result_dir).resolve()

    if not ghidra_executable.is_file():
        raise FileNotFoundError(
            f"Ghidra launcher not found: {ghidra_executable}"
        )

    if not sample.is_file():
        raise FileNotFoundError(f"Sample file not found: {sample}")

    script_path = (
        Path(__file__).resolve().parent
        / "ghidra_scripts"
        / "ExportAnalysis.py"
    )

    if not script_path.is_file():
        raise FileNotFoundError(
            f"Ghidra export script not found: {script_path}"
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    project_dir = output_dir / "ghidra_project"
    project_dir.mkdir(parents=True, exist_ok=True)

    project_name = f"analysis_{analysis_id.replace('-', '_')}"
    evidence_path = output_dir / "ghidra_evidence.json"
    log_path = output_dir / "ghidra_analysis.json"

    env = os.environ.copy()
    env["GHIDRA_EXPORT_PATH"] = str(evidence_path)

    ghidra_install_dir = ghidra_executable.parents[4]

    command = [
        sys.executable,
        str(ghidra_executable),
        str(ghidra_install_dir),
        "-H",
        str(project_dir),
        project_name,
        "-import",
        str(sample),
        "-scriptPath",
        str(script_path.parent),
        "-analysisTimeoutPerFile",
        "300",
        "-max-cpu",
        "2",
        "-postScript",
        script_path.name,
    ]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Ghidra analysis exceeded the 10-minute timeout."
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Could not launch Ghidra: {exc}") from exc

    log_result = {
        "source": "Ghidra",
        "analysis_id": analysis_id,
        "sample_path": str(sample),
        "project_path": str(project_dir),
        "return_code": completed.returncode,
        "success": completed.returncode == 0,
        "evidence_path": str(evidence_path),
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }

    log_path.write_text(
        json.dumps(log_result, indent=2),
        encoding="utf-8",
    )

    if completed.returncode != 0:
        raise RuntimeError(
            f"Ghidra exited with code {completed.returncode}. "
            f"See {log_path} for details."
        )

    if not evidence_path.is_file():
        raise RuntimeError(
            "Ghidra finished, but the evidence JSON was not created. "
            f"Check {log_path} for details."
        )

    return str(evidence_path)