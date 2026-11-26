from pathlib import Path
import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC
from backend.app.models.sample import Sample
from correlation.risk_scoring import calculate_risk


router = APIRouter(
    prefix="/comparisons",
    tags=["Comparisons"],
)


def _get_results_root() -> Path:
    return Path(settings.result_storage_path).resolve()


def _load_static_result(analysis: Analysis) -> dict:
    if not analysis.result_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Analysis {analysis.id} has no result file.",
        )

    results_root = _get_results_root()
    result_path = Path(analysis.result_path).resolve()

    # Keep comparison reads inside the configured results directory.
    if not result_path.is_relative_to(results_root):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Analysis {analysis.id} has an invalid result path.",
        )

    if result_path.name != "static_analysis.json":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Static result for analysis {analysis.id} was not found.",
        )

    if not result_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Static result file for analysis {analysis.id} is missing.",
        )

    try:
        with result_path.open("r", encoding="utf-8") as file:
            result = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Could not read static result for analysis {analysis.id}.",
        ) from exc

    if not isinstance(result, dict):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Static result for analysis {analysis.id} has an invalid format.",
        )

    return result


def _diff_records(before: list[dict], after: list[dict], identity_fields: tuple[str, ...]) -> dict:
    def key_for(item: dict):
        values = tuple(str(item.get(field, "")) for field in identity_fields)
        if any(values):
            return values
        return (json.dumps(item, sort_keys=True, default=str),)

    before_map = {key_for(item): item for item in before}
    after_map = {key_for(item): item for item in after}

    before_keys = set(before_map)
    after_keys = set(after_map)

    added = [after_map[key] for key in sorted(after_keys - before_keys)]
    removed = [before_map[key] for key in sorted(before_keys - after_keys)]
    unchanged = []
    changed = []

    for key in sorted(before_keys & after_keys):
        old_item = before_map[key]
        new_item = after_map[key]
        if old_item == new_item:
            unchanged.append(new_item)
        else:
            changed.append({"before": old_item, "after": new_item})

    return {
        "added": added,
        "removed": removed,
        "unchanged": unchanged,
        "changed": changed,
    }


def _load_iocs(db: Session, analysis_id: str) -> list[dict]:
    records = db.scalars(
        select(IOC)
        .where(IOC.analysis_id == analysis_id)
        .order_by(IOC.ioc_type.asc(), IOC.normalized_value.asc())
    ).all()

    return [
        {
            "ioc_type": record.ioc_type,
            "value": record.value,
            "normalized_value": record.normalized_value,
        }
        for record in records
    ]


def _diff_iocs(before: list[dict], after: list[dict]) -> dict:
    def key_for(item: dict):
        return (item["ioc_type"], item["normalized_value"])

    before_map = {key_for(item): item for item in before}
    after_map = {key_for(item): item for item in after}
    before_keys = set(before_map)
    after_keys = set(after_map)

    return {
        "added": [after_map[key] for key in sorted(after_keys - before_keys)],
        "removed": [before_map[key] for key in sorted(before_keys - after_keys)],
        "unchanged": [after_map[key] for key in sorted(before_keys & after_keys)],
    }


@router.get("/analyses")
def compare_analyses(
    baseline_id: UUID,
    current_id: UUID,
    db: Session = Depends(get_db),
):
    """Compare two completed static analyses of the same SHA-256 sample.

    This endpoint reads existing result JSON and persisted IOC rows only.
    It does not enqueue work, execute a sample, or contact VirusTotal.
    """
    baseline_key = str(baseline_id)
    current_key = str(current_id)

    if baseline_key == current_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Choose two different analysis IDs.",
        )

    analyses = db.scalars(
        select(Analysis).where(Analysis.id.in_([baseline_key, current_key]))
    ).all()
    analysis_map = {analysis.id: analysis for analysis in analyses}

    baseline = analysis_map.get(baseline_key)
    current = analysis_map.get(current_key)
    if baseline is None or current is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or both analysis IDs were not found.",
        )

    for label, analysis in (("Baseline", baseline), ("Current", current)):
        if analysis.analysis_type != "static":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"{label} analysis must be a static analysis.",
            )
        if analysis.status != "completed" or not analysis.result_path:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{label} analysis must be completed and have a result file.",
            )

    sample_ids = {baseline.sample_id, current.sample_id}
    samples = db.scalars(
        select(Sample).where(Sample.id.in_(sample_ids))
    ).all()
    sample_map = {sample.id: sample for sample in samples}
    baseline_sample = sample_map.get(baseline.sample_id)
    current_sample = sample_map.get(current.sample_id)

    if baseline_sample is None or current_sample is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The sample associated with an analysis could not be found.",
        )

    if baseline_sample.sha256.lower() != current_sample.sha256.lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="These analyses belong to different samples. SHA-256 hashes must match.",
        )

    baseline_result = _load_static_result(baseline)
    current_result = _load_static_result(current)
    baseline_risk = calculate_risk(baseline_result)
    current_risk = calculate_risk(current_result)

    baseline_iocs = _load_iocs(db, baseline.id)
    current_iocs = _load_iocs(db, current.id)
    ioc_changes = _diff_iocs(baseline_iocs, current_iocs)

    baseline_findings = baseline_risk.get("findings", []) if isinstance(baseline_risk, dict) else []
    current_findings = current_risk.get("findings", []) if isinstance(current_risk, dict) else []
    baseline_correlations = baseline_risk.get("correlations", []) if isinstance(baseline_risk, dict) else []
    current_correlations = current_risk.get("correlations", []) if isinstance(current_risk, dict) else []

    baseline_score = baseline_risk.get("score") if isinstance(baseline_risk, dict) else None
    current_score = current_risk.get("score") if isinstance(current_risk, dict) else None
    score_delta = (
        current_score - baseline_score
        if isinstance(current_score, (int, float)) and isinstance(baseline_score, (int, float))
        else None
    )

    return {
        "sample": {
            "filename": current_sample.filename,
            "size": current_sample.size,
            "sha256": current_sample.sha256,
            "file_type": current_sample.file_type,
            "mime_type": current_sample.mime_type,
        },
        "baseline": {
            "analysis_id": baseline.id,
            "analysis_type": baseline.analysis_type,
            "status": baseline.status,
            "created_at": baseline.created_at,
            "completed_at": baseline.completed_at,
            "risk": baseline_risk,
            "ioc_count": len(baseline_iocs),
            "finding_count": len(baseline_findings),
            "correlation_count": len(baseline_correlations),
        },
        "current": {
            "analysis_id": current.id,
            "analysis_type": current.analysis_type,
            "status": current.status,
            "created_at": current.created_at,
            "completed_at": current.completed_at,
            "risk": current_risk,
            "ioc_count": len(current_iocs),
            "finding_count": len(current_findings),
            "correlation_count": len(current_correlations),
        },
        "changes": {
            "risk_score_delta": score_delta,
            "iocs": ioc_changes,
            "findings": _diff_records(
                baseline_findings,
                current_findings,
                ("category", "indicator"),
            ),
            "correlations": _diff_records(
                baseline_correlations,
                current_correlations,
                ("name", "behavior", "rule"),
            ),
        },
        "comparison_scope": {
            "same_sha256_verified": True,
            "analysis_type": "static",
            "virus_total_requested": False,
            "sample_executed": False,
        },
    }

@router.get("/samples/{analysis_id}/related")
def find_related_samples(
    analysis_id: UUID,
    limit: int = 20,
    db: Session = Depends(get_db),
):
    """Find other samples with exact shared, persisted static-analysis IOCs.

    This endpoint only reads completed static analyses and persisted IOC rows.
    It does not execute samples, call VirusTotal, or infer malware-family identity.
    """
    if limit < 1 or limit > 100:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Limit must be between 1 and 100.",
        )

    source_analysis = db.scalar(
        select(Analysis).where(Analysis.id == str(analysis_id))
    )
    if source_analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )
    if source_analysis.analysis_type != "static":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cross-sample IOC correlation currently supports static analyses only.",
        )
    if source_analysis.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Source analysis must be completed before correlation.",
        )

    source_sample = db.scalar(
        select(Sample).where(Sample.id == source_analysis.sample_id)
    )
    if source_sample is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The sample associated with this analysis could not be found.",
        )

    source_records = db.scalars(
        select(IOC)
        .where(IOC.analysis_id == source_analysis.id)
        .order_by(IOC.ioc_type.asc(), IOC.normalized_value.asc())
    ).all()

    # Match by both IOC type and normalized value. A domain and a URL containing
    # the same text are not treated as the same indicator.
    source_indicators = {}
    for record in source_records:
        ioc_type = (record.ioc_type or "").strip().casefold()
        normalized_value = (record.normalized_value or "").strip().casefold()
        if not ioc_type or not normalized_value:
            continue
        key = (ioc_type, normalized_value)
        source_indicators.setdefault(
            key,
            {
                "ioc_type": record.ioc_type,
                "value": record.value,
                "normalized_value": normalized_value,
            },
        )

    if not source_indicators:
        return {
            "source": {
                "analysis_id": source_analysis.id,
                "sample": {
                    "filename": source_sample.filename,
                    "sha256": source_sample.sha256,
                },
                "ioc_count": 0,
            },
            "total_related_samples": 0,
            "returned": 0,
            "limit": limit,
            "results": [],
            "scope": {
                "analysis_type": "static",
                "match_basis": "ioc_type_and_normalized_value",
                "different_sha256_only": True,
                "virus_total_requested": False,
                "sample_execution_performed": False,
                "malware_family_attribution": False,
            },
            "message": "The source analysis contains no persisted IOCs to correlate.",
        }

    source_types = sorted({key[0] for key in source_indicators})
    candidate_rows = db.execute(
        select(IOC, Analysis, Sample)
        .join(Analysis, IOC.analysis_id == Analysis.id)
        .join(Sample, Analysis.sample_id == Sample.id)
        .where(
            Analysis.analysis_type == "static",
            Analysis.status == "completed",
            Analysis.id != source_analysis.id,
            Sample.id != source_sample.id,
            IOC.ioc_type.in_(source_types),
        )
        .order_by(Sample.filename.asc(), Analysis.created_at.desc())
    ).all()

    # Collapse repeated findings from multiple runs of the same sample. One
    # indicator contributes once per candidate sample, while all supporting
    # analysis IDs are retained as provenance.
    grouped = {}
    source_sha256 = (source_sample.sha256 or "").casefold()
    for record, candidate_analysis, candidate_sample in candidate_rows:
        candidate_sha256 = (candidate_sample.sha256 or "").casefold()
        if not candidate_sha256 or candidate_sha256 == source_sha256:
            continue

        key = (
            (record.ioc_type or "").strip().casefold(),
            (record.normalized_value or "").strip().casefold(),
        )
        if key not in source_indicators:
            continue

        candidate = grouped.setdefault(
            candidate_sample.id,
            {
                "sample": {
                    "sample_id": candidate_sample.id,
                    "filename": candidate_sample.filename,
                    "size": candidate_sample.size,
                    "sha256": candidate_sample.sha256,
                    "file_type": candidate_sample.file_type,
                    "mime_type": candidate_sample.mime_type,
                },
                "matched_iocs": {},
                "matched_analysis_ids": set(),
            },
        )
        candidate["matched_iocs"].setdefault(key, source_indicators[key])
        candidate["matched_analysis_ids"].add(candidate_analysis.id)

    results = []
    for candidate in grouped.values():
        matched_iocs = sorted(
            candidate["matched_iocs"].values(),
            key=lambda item: (item["ioc_type"], item["normalized_value"]),
        )
        results.append(
            {
                "sample": candidate["sample"],
                "shared_ioc_count": len(matched_iocs),
                "shared_ioc_types": sorted({item["ioc_type"] for item in matched_iocs}),
                "shared_iocs": [
                    {"ioc_type": item["ioc_type"], "value": item["value"]}
                    for item in matched_iocs
                ],
                "matched_analysis_ids": sorted(candidate["matched_analysis_ids"]),
            }
        )

    results.sort(
        key=lambda item: (
            -item["shared_ioc_count"],
            item["sample"]["filename"].casefold(),
            item["sample"]["sha256"].casefold(),
        )
    )

    total_related_samples = len(results)
    limited_results = results[:limit]
    return {
        "source": {
            "analysis_id": source_analysis.id,
            "sample": {
                "filename": source_sample.filename,
                "sha256": source_sample.sha256,
            },
            "ioc_count": len(source_indicators),
        },
        "total_related_samples": total_related_samples,
        "returned": len(limited_results),
        "limit": limit,
        "results": limited_results,
        "scope": {
            "analysis_type": "static",
            "match_basis": "ioc_type_and_normalized_value",
            "different_sha256_only": True,
            "virus_total_requested": False,
            "sample_execution_performed": False,
            "malware_family_attribution": False,
        },
        "message": (
            "Shared indicators are investigation leads. They do not, by themselves, "
            "prove that samples belong to the same malware family or campaign."
        ),
    }
