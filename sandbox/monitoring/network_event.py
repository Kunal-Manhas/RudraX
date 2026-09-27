from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass
class NetworkEvent:
    """
    Represents one observed network event
    associated with sandbox execution.
    """

    event_type: str
    destination: str | None
    port: int | None
    protocol: str | None
    timestamp: datetime

    def to_dict(self) -> dict[str, Any]:
        """
        Convert the network event into a
        JSON-serializable dictionary.
        """

        return {
            "event_type": self.event_type,
            "destination": self.destination,
            "port": self.port,
            "protocol": self.protocol,
            "timestamp": self.timestamp.isoformat(),
        }