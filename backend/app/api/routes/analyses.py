from uuid import UUID, uuid4
import json
from pathlib import Path

from backend.app.core.config import settings
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.cloud import CloudJob
from backend.app.services.cloud_jobs import latest_cloud_analysis
from backend.app.services.demo_fixtures import FIXTURE_NAMES
from backend.app.services.ghidra_analyzer import ghidra_availability, read_ghidra_evidence
from backend.app.services.static_results import load_static_result
from backend.app.models.sample import Sample
from backend.app.models.ioc import IOC

from backend.app.services.job_queue import enqueue_analysis

from correlation.behavior_risk_scoring import (
    assess_external_behavior,
    calculate_behavior_risk,
    has_verified_behavior_evidence,
    unassessed_behavior_risk,
)
from correlation.report_generator import (
    build_analysis_report,
    build_threat_intelligence_summary,
)
from correlation.risk_scoring import calculate_risk

router = APIRouter(
    prefix="/analyses",
    tags=["Analyses"],
)


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_analysis(
    sample_id: UUID,
    analysis_type: str = "static",
    execution_mode: str | None = None,
    db: Session = Depends(get_db),
):
    sample = db.scalar(
        select(Sample).where(Sample.id == str(sample_id))
    )

    if sample is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sample not found.",
        )

    allowed_types = {
        "static",
        "virustotal",
        "ghidra",
        "dynamic",
    }

    if analysis_type not in allowed_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": "Unsupported analysis type.",
                "allowed_types": sorted(allowed_types),
            },
        )

    # Execution modes are only applicable to dynamic analysis.
    if analysis_type == "dynamic":
        if execution_mode is None:
            execution_mode = "synthetic"

        if execution_mode not in {"synthetic", "real"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "message": "Invalid execution mode.",
                    "allowed_modes": ["synthetic", "real"],
                },
            )

        # Real execution remains disabled until the isolated
        # Windows VM environment has been configured and validated.
        if execution_mode == "real":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Real malware execution is currently disabled. "
                    "The Windows sandbox environment has not been validated."
                ),
            )

    elif execution_mode is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Execution mode can only be specified for dynamic analysis."
            ),
        )

    if settings.profile == "cloud":
        if analysis_type != "static":
            raise HTTPException(503, detail="This analysis provider is unavailable in cloud mode.")
        analysis = latest_cloud_analysis(db, sample.id)
        if analysis is None:
            raise HTTPException(409, detail="Upload this sample in cloud mode to queue static analysis.")
        return analysis_created(analysis)

    # Ghidra is intended for compiled binaries.
    # Reject obvious source-code and text files before
    # creating a Ghidra analysis job.
    if analysis_type == "ghidra":
        source_extensions = {
            ".c",
            ".cc",
            ".cpp",
            ".cxx",
            ".h",
            ".hpp",
            ".py",
            ".js",
            ".jsx",
            ".ts",
            ".tsx",
            ".java",
            ".go",
            ".rs",
            ".php",
            ".rb",
            ".sh",
            ".ps1",
            ".bat",
            ".cmd",
            ".txt",
            ".md",
        }

        filename = sample.filename.lower()

        if any(
            filename.endswith(extension)
            for extension in source_extensions
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "message": (
                        "Ghidra analysis is only available "
                        "for compiled binaries."
                    ),
                    "filename": sample.filename,
                    "reason": (
                        "The uploaded sample appears to be "
                        "source code or a text file."
                    ),
                },
            )
        if ghidra_availability() != "available":
            raise HTTPException(503, detail="The isolated Ghidra worker is unavailable.")

    analysis = Analysis(
        id=str(uuid4()),
        sample_id=sample.id,
        analysis_type=analysis_type,
        execution_mode=execution_mode,
        status="queued",
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # Add the analysis job to Redis.
    enqueue_analysis(analysis.id)
    return analysis_created(analysis)


def analysis_created(analysis: Analysis) -> dict:
    return {
        "message": "Analysis created.",
        "analysis": {
            "id": analysis.id,
            "sample_id": analysis.sample_id,
            "analysis_type": analysis.analysis_type,
            "execution_mode": analysis.execution_mode,
            "status": analysis.status,
            "created_at": analysis.created_at,
        },
    }


@router.get("/{analysis_id}/evidence")
def get_analysis_evidence(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    if analysis.analysis_type != "ghidra":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Evidence endpoint is only for Ghidra analyses.",
        )

    if analysis.status != "completed" or not analysis.result_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Analysis is not completed or evidence is unavailable.",
        )

    results_root = Path(
        settings.result_storage_path
    ).resolve()

    evidence_path = Path(
        analysis.result_path
    ).resolve()

    # Prevent paths outside the configured results directory.
    if not evidence_path.is_relative_to(results_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid evidence path.",
        )

    if evidence_path.name != "ghidra_evidence.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Ghidra evidence file not found.",
        )

    if not evidence_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Ghidra evidence file is missing.",
        )

    try:
        evidence = read_ghidra_evidence(evidence_path)
    except (OSError, ValueError, RecursionError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not read Ghidra evidence.",
        )

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "evidence": evidence,
    }


@router.get("/{analysis_id}/behavior")
def get_analysis_behavior(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    """
    Return the behavior report generated by a dynamic
    sandbox analysis.
    """

    analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    if analysis.analysis_type != "dynamic":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Behavior endpoint is only for "
                "dynamic analyses."
            ),
        )

    if analysis.execution_mode == "synthetic" and analysis.status == "completed" and analysis.result_data:
        return {"analysis_id": analysis.id, "status": analysis.status, "behavior": analysis.result_data}

    if analysis.execution_mode == "external":
        if analysis.status != "completed" or not analysis.result_data:
            raise HTTPException(409, "External evidence is unavailable.")
        return {"analysis_id": analysis.id, "status": analysis.status, "behavior": analysis.result_data}

    if analysis.status != "completed" or not analysis.result_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Analysis is not completed or "
                "behavior report is unavailable."
            ),
        )

    results_root = Path(
        settings.result_storage_path
    ).resolve()

    behavior_path = Path(
        analysis.result_path
    ).resolve()

    # Prevent paths outside the configured results directory.
    if not behavior_path.is_relative_to(results_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid behavior report path.",
        )

    if behavior_path.name != "behavior_report.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Behavior report not found.",
        )

    if not behavior_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Behavior report file is missing.",
        )

    try:
        with behavior_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            behavior = json.load(file)

    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not read behavior report.",
        )

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "behavior": behavior,
    }


@router.get("/{analysis_id}/behavior-risk")
def get_analysis_behavior_risk(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    """Return a risk assessment only for verified dynamic evidence."""

    analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    if analysis.analysis_type != "dynamic":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Behavior risk assessment is only "
                "available for dynamic analyses."
            ),
        )

    if analysis.execution_mode == "synthetic" and analysis.status == "completed" and analysis.result_data:
        return {"analysis_id": analysis.id, "status": analysis.status,
                "risk": unassessed_behavior_risk(synthetic=True)}

    if analysis.execution_mode == "external":
        return {"analysis_id": analysis.id, "status": analysis.status,
                "risk": assess_external_behavior(analysis.status, analysis.result_data)}

    if analysis.status != "completed" or not analysis.result_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Analysis is not completed or "
                "behavior report is unavailable."
            ),
        )

    results_root = Path(
        settings.result_storage_path
    ).resolve()

    behavior_path = Path(
        analysis.result_path
    ).resolve()

    # Prevent paths outside the configured results directory.
    if not behavior_path.is_relative_to(results_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid behavior report path.",
        )

    if behavior_path.name != "behavior_report.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Behavior report not found.",
        )

    if not behavior_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Behavior report file is missing.",
        )

    try:
        with behavior_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            behavior_report = json.load(file)

    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not read behavior report.",
        )

    if has_verified_behavior_evidence(analysis.execution_mode, behavior_report):
        risk = calculate_behavior_risk(behavior_report)
    else:
        synthetic = analysis.execution_mode == "synthetic" or (
            isinstance(behavior_report, dict)
            and (
                behavior_report.get("execution_mode") == "synthetic"
                or behavior_report.get("execution_type") == "synthetic_test"
            )
        )
        risk = unassessed_behavior_risk(synthetic=synthetic)

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "risk": risk,
    }


@router.get("/{analysis_id}")
def get_analysis(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    job = db.get(CloudJob, analysis.id) if settings.profile == "cloud" else None
    return {
        "id": analysis.id,
        "sample_id": analysis.sample_id,
        "analysis_type": analysis.analysis_type,
        "execution_mode": analysis.execution_mode,
        "status": analysis.status,
        "result_path": analysis.result_path,
        **({"attempts": job.attempts, "error_code": job.error_code,
            "evidence_type": "static" if analysis.status == "completed" else None} if job else {}),
        "started_at": analysis.started_at,
        "completed_at": analysis.completed_at,
        "created_at": analysis.created_at,
    }


@router.get("/{analysis_id}/static")
def get_static_analysis(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    if analysis.analysis_type != "static":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Static endpoint is only for static analyses.",
        )

    result = load_static_result(analysis, Path(settings.result_storage_path).resolve())
    hashes = result.get("hashes")
    digest = hashes.get("sha256") if isinstance(hashes, dict) else None

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "result": result,
        "synthetic_demo_available": isinstance(digest, str) and digest in FIXTURE_NAMES,
    }


@router.get("/{analysis_id}/risk")
def get_analysis_risk(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    if analysis.analysis_type != "static":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Risk assessment is currently based on static analyses.",
        )

    static_result = load_static_result(analysis, Path(settings.result_storage_path).resolve())

    risk = calculate_risk(static_result)

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "risk": risk,
    }



@router.get("/{analysis_id}/report")
def get_analysis_report(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    analysis = db.scalar(
        select(Analysis).where(
            Analysis.id == str(analysis_id)
        )
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    # Load the uploaded sample metadata.
    sample = db.scalar(
        select(Sample).where(
            Sample.id == analysis.sample_id
        )
    )

    if sample is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Associated sample not found.",
        )

    sample_metadata = {
        "filename": sample.filename,
        "size": sample.size,
        "md5": sample.md5,
        "sha1": sample.sha1,
        "sha256": sample.sha256,
        "file_type": sample.file_type,
        "mime_type": sample.mime_type,
    }

    # STATIC INVESTIGATION REPORT
    if analysis.analysis_type == "static":
        static_result = load_static_result(analysis, Path(settings.result_storage_path).resolve())

        # Calculate the existing static-analysis risk score.
        risk_result = calculate_risk(
            static_result
        )

        # Retrieve IOC records already persisted in the database.
        # This does not trigger any VirusTotal API requests.
        ioc_records = db.scalars(
            select(IOC)
            .where(IOC.analysis_id == analysis.id)
            .order_by(IOC.created_at.asc())
        ).all()

        # Convert database IOC records into dictionaries.
        ioc_data = [
            {
                "ioc_type": ioc.ioc_type,
                "value": ioc.value,
                "enrichment_status": ioc.enrichment_status,
                "enrichment_source": ioc.enrichment_source,
                "enrichment_data": ioc.enrichment_data,
                "last_enriched_at": ioc.last_enriched_at,
            }
            for ioc in ioc_records
        ]

        # Build the VirusTotal threat-intelligence summary.
        threat_intelligence = build_threat_intelligence_summary(
            ioc_data
        )

        # Generate the complete static investigation report.
        report = build_analysis_report(
            static_result=static_result,
            risk_result=risk_result,
            threat_intelligence=threat_intelligence,
            sample_metadata=sample_metadata,
        )

    elif analysis.execution_mode == "external":
        if analysis.status != "completed" or not analysis.result_data:
            raise HTTPException(409, "External evidence is unavailable.")
        report = {
            "report_type": "external_dynamic",
            "sample": sample_metadata,
            "evidence": analysis.result_data,
            "risk": assess_external_behavior(analysis.status, analysis.result_data),
        }

    elif analysis.execution_mode == "synthetic" and analysis.status == "completed" and analysis.result_data:
        report = build_analysis_report(dynamic_result=analysis.result_data, sample_metadata=sample_metadata)

    # SYNTHETIC DYNAMIC INVESTIGATION REPORT
    elif analysis.analysis_type == "dynamic":

        if analysis.status != "completed" or not analysis.result_path:
            raise HTTPException(409, "Analysis is not completed or result is unavailable.")
        result_path = Path(analysis.result_path).resolve()
        if not result_path.is_relative_to(Path(settings.result_storage_path).resolve()):
            raise HTTPException(403, "Invalid result path.")

        if analysis.execution_mode != "synthetic":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Investigation reports are only available "
                    "for synthetic sandbox analyses."
                ),
            )

        if result_path.name != "behavior_report.json":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Synthetic behavior report not found.",
            )

        if not result_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Synthetic behavior report file is missing.",
            )

        try:
            with result_path.open(
                "r",
                encoding="utf-8",
            ) as file:
                dynamic_result = json.load(file)

        except (OSError, json.JSONDecodeError):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Could not read synthetic behavior report.",
            )

        if not isinstance(dynamic_result, dict):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Invalid synthetic behavior report format.",
            )

        # Verify that the stored report identifies itself
        # as synthetic and confirms that the sample was
        # not executed.
        if (
            dynamic_result.get("execution_mode") != "synthetic"
            or dynamic_result.get("sample_executed") is not False
            or dynamic_result.get("real_malware_execution") is not False
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Behavior report does not contain the "
                    "required synthetic execution safeguards."
                ),
            )

        report = build_analysis_report(
            dynamic_result=dynamic_result,
            sample_metadata=sample_metadata,
        )

    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Investigation reports are only supported "
                "for static and synthetic dynamic analyses."
            ),
        )

    return {
        "analysis_id": analysis.id,
        "analysis_type": analysis.analysis_type,
        "execution_mode": analysis.execution_mode,
        "status": analysis.status,
        "report": report,
    }
