from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sandbox.manager.execution_evidence import (
    ExecutionEvidence,
)
from sandbox.monitoring.file_event import FileEvent
from sandbox.monitoring.network_event import NetworkEvent
from sandbox.monitoring.process_event import ProcessEvent


@dataclass
class BehaviorReport:
    """
    Unified behavioral evidence collected from
    one sandbox analysis.
    """

    execution: list[ExecutionEvidence] = field(
        default_factory=list
    )
    processes: list[ProcessEvent] = field(
        default_factory=list
    )
    files: list[FileEvent] = field(
        default_factory=list
    )
    network: list[NetworkEvent] = field(
        default_factory=list
    )

    def to_dict(self) -> dict[str, Any]:
        """
        Convert the complete behavioral report
        into a JSON-serializable dictionary.
        """

        return {
            "execution": [
                evidence.to_dict()
                for evidence in self.execution
            ],
            "processes": [
                event.to_dict()
                for event in self.processes
            ],
            "files": [
                event.to_dict()
                for event in self.files
            ],
            "network": [
                event.to_dict()
                for event in self.network
            ],
        }