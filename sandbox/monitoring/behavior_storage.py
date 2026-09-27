from __future__ import annotations

import json
from pathlib import Path

from sandbox.monitoring.behavior_report import BehaviorReport


class BehaviorStorage:
    """
    Persist unified sandbox behavior reports as JSON.
    """

    def __init__(
        self,
        results_root: str = "storage/results",
    ) -> None:
        self.results_root = Path(
            results_root
        ).resolve()

    def save(
        self,
        analysis_id: str,
        report: BehaviorReport,
    ) -> Path:
        """
        Save a behavior report to:

            storage/results/<analysis_id>/behavior_report.json
        """

        output_dir = (
            self.results_root / analysis_id
        )

        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = (
            output_dir / "behavior_report.json"
        )

        with output_path.open(
            "w",
            encoding="utf-8",
        ) as file:
            json.dump(
                report.to_dict(),
                file,
                indent=2,
                ensure_ascii=False,
            )

        return output_path

    def load(
        self,
        analysis_id: str,
    ) -> dict:
        """
        Load a previously saved behavior report.
        """

        output_path = (
            self.results_root
            / analysis_id
            / "behavior_report.json"
        )

        if not output_path.is_file():
            raise FileNotFoundError(
                f"Behavior report does not exist: "
                f"{output_path}"
            )

        with output_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            return json.load(file)