from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sandbox.monitoring.file_event import FileEvent
from sandbox.monitoring.network_event import NetworkEvent
from sandbox.monitoring.process_event import ProcessEvent


@dataclass
class BehaviorCorrelation:
    """
    Represents a higher-level behavior derived from
    multiple sandbox evidence sources.
    """

    behavior: str
    severity: str
    description: str
    evidence: list[dict[str, Any]] = field(
        default_factory=list
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "behavior": self.behavior,
            "severity": self.severity,
            "description": self.description,
            "evidence": self.evidence,
        }


class BehaviorCorrelator:
    """
    Correlates raw sandbox observations into
    higher-level behavioral findings.

    Correlations are evidence-based and do not
    determine whether a sample is malicious.
    """

    def correlate(
        self,
        processes: list[ProcessEvent],
        files: list[FileEvent],
        network: list[NetworkEvent],
    ) -> list[BehaviorCorrelation]:
        correlations: list[BehaviorCorrelation] = []

        correlations.extend(
            self._correlate_process_file_activity(
                processes,
                files,
            )
        )

        correlations.extend(
            self._correlate_process_network_activity(
                processes,
                network,
            )
        )

        return correlations

    def _correlate_process_file_activity(
        self,
        processes: list[ProcessEvent],
        files: list[FileEvent],
    ) -> list[BehaviorCorrelation]:
        if not processes or not files:
            return []

        process_evidence = [
            {
                "pid": process.pid,
                "ppid": process.ppid,
                "command": process.command,
                "timestamp": (
                    process.timestamp.isoformat()
                ),
            }
            for process in processes
        ]

        file_evidence = [
            {
                "path": event.path,
                "event_type": event.event_type,
                "timestamp": (
                    event.timestamp.isoformat()
                ),
            }
            for event in files
        ]

        return [
            BehaviorCorrelation(
                behavior="process_file_activity",
                severity="informational",
                description=(
                    "A process was observed during an "
                    "execution that also produced "
                    "filesystem activity."
                ),
                evidence=[
                    {
                        "type": "processes",
                        "items": process_evidence,
                    },
                    {
                        "type": "files",
                        "items": file_evidence,
                    },
                ],
            )
        ]

    def _correlate_process_network_activity(
        self,
        processes: list[ProcessEvent],
        network: list[NetworkEvent],
    ) -> list[BehaviorCorrelation]:
        if not processes or not network:
            return []

        process_evidence = [
            {
                "pid": process.pid,
                "ppid": process.ppid,
                "command": process.command,
                "timestamp": (
                    process.timestamp.isoformat()
                ),
            }
            for process in processes
        ]

        network_evidence = [
            event.to_dict()
            for event in network
        ]

        return [
            BehaviorCorrelation(
                behavior="process_network_activity",
                severity="informational",
                description=(
                    "A process was observed during an "
                    "execution that also produced "
                    "network-related evidence."
                ),
                evidence=[
                    {
                        "type": "processes",
                        "items": process_evidence,
                    },
                    {
                        "type": "network",
                        "items": network_evidence,
                    },
                ],
            )
        ]