import json
from pathlib import Path

from fastapi import HTTPException

from backend.app.models.analysis import Analysis


def require_static_result(analysis: Analysis) -> None:
    if analysis.status != "completed":
        raise HTTPException(409, "Analysis is not completed or result is unavailable.")
    if not analysis.result_path and analysis.result_data is None:
        raise HTTPException(409, "Analysis is not completed or result is unavailable.")


def load_static_result(analysis: Analysis, results_root: Path) -> dict:
    require_static_result(analysis)
    if not analysis.result_path:
        result = analysis.result_data
    else:
        path = Path(analysis.result_path).resolve()
        if not path.is_relative_to(results_root):
            raise HTTPException(403, "Invalid result path.")
        if path.name != "static_analysis.json" or not path.is_file():
            raise HTTPException(404, "Static analysis result not found.")
        try:
            with path.open(encoding="utf-8") as file:
                result = json.load(file)
        except (OSError, json.JSONDecodeError) as exc:
            raise HTTPException(500, "Could not read static analysis result.") from exc
    if not isinstance(result, dict):
        raise HTTPException(500, "Invalid static analysis result format.")
    return result
