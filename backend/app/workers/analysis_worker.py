import redis

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from backend.app.core.redis import redis_client
from backend.app.core.config import settings
from backend.app.db.session import SessionLocal
from backend.app.models.analysis import Analysis
from backend.app.models.sample import Sample
from backend.app.services.job_queue import ANALYSIS_QUEUE
from backend.app.services.static_analyzer import analyze_file, save_result
from backend.app.services.virustotal import (
    get_file_report,
    normalize_report,
)
from backend.app.services.ghidra_analyzer import analyze_with_ghidra

def process_analysis(analysis_id: str) -> None:
    db = SessionLocal()

    
    
    try:
        analysis = db.scalar(
            select(Analysis).where(Analysis.id == analysis_id)
        )

        if analysis is None:
            print(f"[ERROR] Analysis not found: {analysis_id}")
            return

        print(f"[INFO] Processing analysis: {analysis_id}")

        analysis.status = "running"
        analysis.started_at = datetime.now(timezone.utc)

        db.commit()

        sample = db.scalar(
            select(Sample).where(Sample.id == analysis.sample_id)
        )

        if sample is None:
            raise RuntimeError(
                f"Sample not found: {analysis.sample_id}"
            )

        print(f"[INFO] Sample: {sample.filename}")
        print(f"[INFO] SHA-256: {sample.sha256}")

        if analysis.analysis_type == "static":
            print("[INFO] Running static analysis...")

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

            result_path = result_directory / "static_analysis.json"

            result_directory.mkdir(parents=True, exist_ok=True)

            save_result(
                result=result,
                output_path=str(result_path),
            )

            analysis.result_path = str(result_path)

            print(f"[INFO] Static result saved: {result_path}")

        
        elif analysis.analysis_type == "virustotal":
            print("[INFO] Running VirusTotal hash lookup...")

            raw_report = get_file_report(sample.sha256)
            result = normalize_report(raw_report)

            result_directory = (
                Path(settings.result_storage_path)
                / analysis.id
            )

            result_path = result_directory / "virustotal.json"

            result_directory.mkdir(parents=True, exist_ok=True)
             
            save_result(
                result=result,
                output_path=str(result_path),
            )

            analysis.result_path = str(result_path)

            print(f"[INFO] VirusTotal result saved: {result_path}")
        
        elif analysis.analysis_type == "ghidra":
            print("[INFO] Running Ghidra headless analysis...")

            result_dir = (
                Path(settings.result_storage_path).resolve()
                / str(analysis.id)
            )
            result_dir.mkdir(parents=True, exist_ok=True)

            result_path = analyze_with_ghidra(
                sample_path=sample.storage_path,
                analysis_id=str(analysis.id),
                result_dir=str(result_dir),
            )

            analysis.result_path = str(result_path)




        else:
            raise RuntimeError(
                f"Analysis type '{analysis.analysis_type}' "
                "is not implemented yet."
            )

        analysis.status = "completed"
        analysis.completed_at = datetime.now(timezone.utc)

        db.commit()

        print(f"[SUCCESS] Analysis completed: {analysis_id}")

    except Exception as exc:
        db.rollback()

        analysis = db.scalar(
            select(Analysis).where(Analysis.id == analysis_id)
        )

        if analysis is not None:
            analysis.status = "failed"
            db.commit()

        print(f"[ERROR] Analysis failed: {analysis_id}")
        print(f"[ERROR] {exc}")

    finally:
        db.close()


def run_worker() -> None:
    print("[WORKER] Analysis worker started.")
    print(f"[WORKER] Waiting on queue: {ANALYSIS_QUEUE}")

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