
from __future__ import annotations

import json
import redis

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from backend.app.core.redis import redis_client
from backend.app.core.config import settings
from backend.app.db.session import SessionLocal

from backend.app.models.analysis import Analysis
from backend.app.models.sample import Sample
from backend.app.models.ioc import IOC

from backend.app.services.job_queue import ANALYSIS_QUEUE

from backend.app.services.static_analyzer import (
    analyze_file,
    save_result,
)

from backend.app.services.virustotal import (
    get_file_report,
    normalize_report,
)

from backend.app.services.ghidra_analyzer import (
    analyze_with_ghidra,
)

from sandbox.manager.controller import SandboxController
from sandbox.manager.docker_lifecycle import (
    DockerSandboxLifecycle,
)


# =========================================================
# IOC PERSISTENCE
# =========================================================

def persist_extracted_iocs(
    db,
    analysis_id: str,
    extracted_iocs: dict,
) -> int:
    """
    Persist extracted IOCs for an analysis.

    This function only stores indicators.
    It does NOT contact external services.
    """

    if not isinstance(extracted_iocs, dict):
        return 0

    supported_types = {
        "urls",
        "ips",
        "domains",
        "file_paths",
        "registry_keys",
        "commands",
        "emails",
    }

    existing_rows = db.execute(
        select(
            IOC.ioc_type,
            IOC.normalized_value,
        ).where(
            IOC.analysis_id == analysis_id
        )
    ).all()

    existing = {
        (ioc_type, normalized_value)
        for ioc_type, normalized_value in existing_rows
    }

    records = []

    for ioc_type, values in extracted_iocs.items():

        if ioc_type not in supported_types:
            continue

        if not isinstance(values, list):
            continue

        for value in values:

            if not isinstance(value, str):
                continue

            value = value.strip()

            if not value:
                continue

            normalized_value = value.casefold()

            identity = (
                ioc_type,
                normalized_value,
            )

            if identity in existing:
                continue

            records.append(
                IOC(
                    analysis_id=analysis_id,
                    ioc_type=ioc_type,
                    value=value,
                    normalized_value=normalized_value,
                    enrichment_status="pending",
                )
            )

            existing.add(identity)

    if records:
        db.add_all(records)
        db.flush()

    print(
        f"[IOC] Persisted {len(records)} new indicators "
        f"for analysis {analysis_id}"
    )

    return len(records)


# =========================================================
# ANALYSIS PROCESSOR
# =========================================================

def process_analysis(analysis_id: str) -> None:

    db = SessionLocal()

    try:

        analysis = db.scalar(
            select(Analysis).where(
                Analysis.id == analysis_id
            )
        )

        if analysis is None:
            print(
                f"[ERROR] Analysis not found: "
                f"{analysis_id}"
            )
            return

        print(
            f"[INFO] Processing analysis: "
            f"{analysis_id}"
        )

        # -------------------------------------------------
        # Dynamic execution safety validation
        # -------------------------------------------------

        if analysis.analysis_type == "dynamic":

            if analysis.execution_mode != "synthetic":
                raise RuntimeError(
                    "Dynamic analysis rejected. "
                    "This worker currently supports "
                    "synthetic mode only. "
                    f"Received execution mode: "
                    f"{analysis.execution_mode!r}"
                )

            print(
                "[SAFETY] Synthetic Test Mode confirmed."
            )

            print(
                "[SAFETY] Real sample execution is disabled."
            )

        analysis.status = "running"
        analysis.started_at = datetime.now(
            timezone.utc
        )

        db.commit()

        sample = db.scalar(
            select(Sample).where(
                Sample.id == analysis.sample_id
            )
        )

        if sample is None:
            raise RuntimeError(
                f"Sample not found: "
                f"{analysis.sample_id}"
            )

        print(
            f"[INFO] Sample: "
            f"{sample.filename}"
        )

        print(
            f"[INFO] SHA-256: "
            f"{sample.sha256}"
        )

        # -------------------------------------------------
        # STATIC ANALYSIS
        # -------------------------------------------------

        if analysis.analysis_type == "static":

            print(
                "[INFO] Running static analysis..."
            )

            result = analyze_file(
                path=sample.storage_path,
                original_filename=sample.filename,
                file_type=sample.file_type,
                mime_type=sample.mime_type,
            )

            result_directory = (
                Path(settings.result_storage_path)
                / analysis.id
            )

            result_path = (
                result_directory
                / "static_analysis.json"
            )

            result_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

            save_result(
                result=result,
                output_path=str(result_path),
            )

            analysis.result_path = str(
                result_path
            )

            print(
                f"[INFO] Static result saved: "
                f"{result_path}"
            )

            # -------------------------------------------------
            # PERSIST EXTRACTED IOCs
            # -------------------------------------------------

            ioc_count = persist_extracted_iocs(
                db=db,
                analysis_id=analysis.id,
                extracted_iocs=result.get("iocs", {}),
            )

            print(
                f"[INFO] IOC persistence completed: "
                f"{ioc_count} new indicators"
            )

        # -------------------------------------------------
        # VIRUSTOTAL ANALYSIS
        # -------------------------------------------------

        elif analysis.analysis_type == "virustotal":

            print(
                "[INFO] Running VirusTotal "
                "hash lookup..."
            )

            raw_report = get_file_report(
                sample.sha256
            )

            result = normalize_report(
                raw_report
            )

            result_directory = (
                Path(settings.result_storage_path)
                / analysis.id
            )

            result_path = (
                result_directory
                / "virustotal.json"
            )

            result_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

            save_result(
                result=result,
                output_path=str(result_path),
            )

            analysis.result_path = str(
                result_path
            )

            print(
                f"[INFO] VirusTotal result saved: "
                f"{result_path}"
            )

        # -------------------------------------------------
        # GHIDRA ANALYSIS
        # -------------------------------------------------

        elif analysis.analysis_type == "ghidra":

            print(
                "[INFO] Running Ghidra "
                "headless analysis..."
            )

            result_dir = (
                Path(
                    settings.result_storage_path
                ).resolve()
                / str(analysis.id)
            )

            result_dir.mkdir(
                parents=True,
                exist_ok=True,
            )

            result_path = analyze_with_ghidra(
                sample_path=sample.storage_path,
                analysis_id=str(analysis.id),
                result_dir=str(result_dir),
            )

            analysis.result_path = str(
                result_path
            )

        # -------------------------------------------------
        # SYNTHETIC DYNAMIC ANALYSIS
        # -------------------------------------------------

        elif analysis.analysis_type == "dynamic":

            print(
                "[INFO] Running synthetic sandbox "
                "behavior analysis..."
            )

            print(
                "[INFO] Sandbox environment: "
                "Alpine Linux 3.20"
            )

            print(
                "[INFO] Uploaded sample will be "
                "transferred but NOT executed."
            )

            lifecycle = DockerSandboxLifecycle(
                timeout_seconds=30
            )

            controller = SandboxController(
                lifecycle=lifecycle
            )

            # Harmless synthetic test.
            # The uploaded sample is NOT executed.
            synthetic_command = [
                "sh",
                "-c",
                (
                    "sleep 2; "
                    "echo TEST > "
                    "/sandbox/process_file_test.txt"
                ),
            ]

            sandbox_result = controller.run(
                sample_path=sample.storage_path,
                analysis_id=str(analysis.id),
                command=synthetic_command,
                timeout=10,
            )

            if sandbox_result.status.value != "completed":
                raise RuntimeError(
                    sandbox_result.error
                    or "Synthetic sandbox execution failed."
                )

            behavior_report_path = (
                Path(
                    settings.result_storage_path
                ).resolve()
                / str(analysis.id)
                / "behavior_report.json"
            )

            if not behavior_report_path.is_file():
                raise RuntimeError(
                    "Sandbox completed but "
                    "behavior report was not created."
                )

            # -------------------------------------------------
            # Label the report as synthetic evidence
            # -------------------------------------------------

            with behavior_report_path.open(
                "r",
                encoding="utf-8",
            ) as file:
                behavior_report = json.load(file)

            if not isinstance(behavior_report, dict):
                raise RuntimeError(
                    "Invalid behavior report format."
                )

            execution_metadata = {
                "execution_mode": "synthetic",
                "execution_type": "synthetic_test",
                "environment": "Alpine Linux 3.20",
                "sample_transferred": True,
                "sample_executed": False,
                "real_malware_execution": False,
                "description": (
                    "This report contains synthetic sandbox "
                    "test activity. The uploaded sample was "
                    "transferred into the sandbox but was "
                    "not executed."
                ),
                "test_command": synthetic_command,
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
            }

            behavior_report["execution_metadata"] = (
                execution_metadata
            )

            behavior_report["execution_mode"] = "synthetic"
            behavior_report["sample_executed"] = False
            behavior_report["real_malware_execution"] = False

            with behavior_report_path.open(
                "w",
                encoding="utf-8",
            ) as file:
                json.dump(
                    behavior_report,
                    file,
                    indent=4,
                )

            analysis.result_path = str(
                behavior_report_path
            )

            print(
                "[INFO] Synthetic behavior report saved: "
                f"{behavior_report_path}"
            )

            print(
                "[INFO] Report labelled as "
                "SYNTHETIC TEST EVIDENCE."
            )

        # -------------------------------------------------
        # UNSUPPORTED ANALYSIS TYPE
        # -------------------------------------------------

        else:

            raise RuntimeError(
                f"Analysis type "
                f"'{analysis.analysis_type}' "
                "is not implemented yet."
            )

        # -------------------------------------------------
        # MARK ANALYSIS COMPLETED
        # -------------------------------------------------

        analysis.status = "completed"

        analysis.completed_at = datetime.now(
            timezone.utc
        )

        db.commit()

        print(
            f"[SUCCESS] Analysis completed: "
            f"{analysis_id}"
        )

    except Exception as exc:

        db.rollback()

        analysis = db.scalar(
            select(Analysis).where(
                Analysis.id == analysis_id
            )
        )

        if analysis is not None:

            analysis.status = "failed"

            db.commit()

        print(
            f"[ERROR] Analysis failed: "
            f"{analysis_id}"
        )

        print(
            f"[ERROR] {exc}"
        )

    finally:

        db.close()


# =========================================================
# REDIS WORKER
# =========================================================

def run_worker() -> None:

    print(
        "[WORKER] Analysis worker started."
    )

    print(
        f"[WORKER] Waiting on queue: "
        f"{ANALYSIS_QUEUE}"
    )

    while True:

        try:

            result = redis_client.blpop(
                ANALYSIS_QUEUE,
                timeout=5,
            )

        except redis.exceptions.TimeoutError:
            continue

        if result is None:
            continue

        _, analysis_id = result

        process_analysis(analysis_id)


if __name__ == "__main__":
    run_worker()
