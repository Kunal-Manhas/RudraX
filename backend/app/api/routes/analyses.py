from uuid import UUID, uuid4
import json
from pathlib import Path

from backend.app.core.config import settings
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.sample import Sample
from backend.app.services.job_queue import enqueue_analysis
from correlation.report_generator import build_analysis_report
from correlation.risk_scoring import calculate_risk


router = APIRouter(
    prefix="/analyses",
    tags=["Analyses"],
)


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_analysis(
    sample_id: UUID,
    analysis_type: str = "static",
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

    analysis = Analysis(
        id=str(uuid4()),
        sample_id=sample.id,
        analysis_type=analysis_type,
        status="queued",
    )

    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # Add the analysis job to Redis.
    enqueue_analysis(analysis.id)

    return {
        "message": "Analysis created.",
        "analysis": {
            "id": analysis.id,
            "sample_id": analysis.sample_id,
            "analysis_type": analysis.analysis_type,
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
        with evidence_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            evidence = json.load(file)

    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not read Ghidra evidence.",
        )

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "evidence": evidence,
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

    return {
        "id": analysis.id,
        "sample_id": analysis.sample_id,
        "analysis_type": analysis.analysis_type,
        "status": analysis.status,
        "result_path": analysis.result_path,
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

    if analysis.status != "completed" or not analysis.result_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Analysis is not completed or result is unavailable.",
        )

    results_root = Path(
        settings.result_storage_path
    ).resolve()

    result_path = Path(
        analysis.result_path
    ).resolve()

    # Prevent paths outside the configured results directory.
    if not result_path.is_relative_to(results_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid result path.",
        )

    if result_path.name != "static_analysis.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Static analysis result not found.",
        )

    if not result_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Static analysis result file is missing.",
        )

    try:
        with result_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            result = json.load(file)

    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not read static analysis result.",
        )

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "result": result,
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

    if analysis.status != "completed" or not analysis.result_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Analysis is not completed or result is unavailable.",
        )

    results_root = Path(
        settings.result_storage_path
    ).resolve()

    result_path = Path(
        analysis.result_path
    ).resolve()

    if not result_path.is_relative_to(results_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid result path.",
        )

    if result_path.name != "static_analysis.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Static analysis result not found.",
        )

    if not result_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Static analysis result file is missing.",
        )

    try:
        with result_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            static_result = json.load(file)

    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not read static analysis result.",
        )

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

    if analysis.analysis_type != "static":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Investigation reports are currently "
                "based on static analyses."
            ),
        )

    if (
        analysis.status != "completed"
        or not analysis.result_path
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Analysis is not completed or "
                "result is unavailable."
            ),
        )

    results_root = (
        Path(settings.result_storage_path)
        .resolve()
    )

    result_path = (
        Path(analysis.result_path)
        .resolve()
    )

    if not result_path.is_relative_to(
        results_root
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid result path.",
        )

    if result_path.name != "static_analysis.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Static analysis result not found.",
        )

    if not result_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "Static analysis result file "
                "is missing."
            ),
        )

    try:
        with result_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            static_result = json.load(file)

    except (
        OSError,
        json.JSONDecodeError,
    ):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=(
                "Could not read static analysis "
                "result."
            ),
        )

    risk_result = calculate_risk(
        static_result
    )

    report = build_analysis_report(
        static_result=static_result,
        risk_result=risk_result,
    )

    return {
        "analysis_id": analysis.id,
        "status": analysis.status,
        "report": report,
    }