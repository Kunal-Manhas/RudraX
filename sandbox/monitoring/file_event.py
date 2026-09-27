from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass
class FileEvent:
    """
    Represents one observed filesystem event
    inside the sandbox.
    """

    path: str
    event_type: str
    timestamp: datetime

    def to_dict(self) -> dict[str, Any]:
        """
        Convert the file event into a
        JSON-serializable dictionary.
        """

        return {
            "path": self.path,
            "event_type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
        }