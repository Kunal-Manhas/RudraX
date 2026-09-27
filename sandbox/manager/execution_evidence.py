from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class ExecutionEvidence:
    """
    Structured evidence collected from one sandbox command execution.
    """

    command: list[str]
    start_time: datetime
    end_time: datetime
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    metadata: dict[str, Any] = field(
        default_factory=dict
    )

    @property
    def duration_seconds(self) -> float:
        """
        Return execution duration in seconds.
        """

        return (
            self.end_time - self.start_time
        ).total_seconds()

    def to_dict(self) -> dict[str, Any]:
        """
        Convert execution evidence into a
        JSON-serializable dictionary.
        """

        return {
            "command": self.command,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration_seconds": self.duration_seconds,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "metadata": self.metadata,
        }