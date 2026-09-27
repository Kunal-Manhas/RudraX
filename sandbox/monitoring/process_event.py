from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass
class ProcessEvent:
    """
    Represents one observed process inside
    the sandbox.
    """

    pid: int
    ppid: int
    command: str
    timestamp: datetime

    def to_dict(self) -> dict[str, Any]:
        """
        Convert the process event into a
        JSON-serializable dictionary.
        """

        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "command": self.command,
            "timestamp": self.timestamp.isoformat(),
        }