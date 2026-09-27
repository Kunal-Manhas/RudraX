from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sandbox.monitoring.event_correlation import (
    DEFAULT_TIME_WINDOW_SECONDS,
    events_are_temporally_related,
)
from sandbox.monitoring.file_event import FileEvent
from sandbox.monitoring.network_event import NetworkEvent
from sandbox.monitoring.process_event import ProcessEvent


PROCESS_FILE_CONFIDENCE = 0.50
PROCESS_NETWORK_CONFIDENCE = 0.50
PROCESS_FILE_NETWORK_CONFIDENCE = 0.80


@dataclass
class BehaviorCorrelation:
    """
    Represents a higher-level behavior derived from
    multiple sandbox evidence sources.

    Confidence represents the strength of the
    observed correlation pattern. It is not a
    probability that the sample is malicious.
    """

    behavior: str
    severity: str
    description: str
    confidence: float = 0.0
    evidence: list[dict[str, Any]] = field(
        default_factory=list
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "behavior": self.behavior,
            "severity": self.severity,
            "description": self.description,
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


class BehaviorCorrelator:
    """
    Correlates raw sandbox observations into
    higher-level behavioral findings.

    Correlations are evidence-based and do not
    determine whether a sample is malicious.

    Events are correlated only when their timestamps
    fall within the configured time window.
    """

    def __init__(
        self,
        time_window_seconds: float = (
            DEFAULT_TIME_WINDOW_SECONDS
        ),
    ) -> None:
        if time_window_seconds < 0:
            raise ValueError(
                "Time window cannot be negative."
            )

        self.time_window_seconds = (
            time_window_seconds
        )

    @staticmethod
    def _time_difference_seconds(
        first_timestamp,
        second_timestamp,
    ) -> float:
        """
        Return the absolute time difference between
        two event timestamps in seconds.
        """

        return round(
            abs(
                (
                    first_timestamp
                    - second_timestamp
                ).total_seconds()
            ),
            3,
        )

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

        correlations.extend(
            self._correlate_process_file_network_activity(
                processes,
                files,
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

        related_pairs: list[dict[str, Any]] = []

        for process in processes:
            for file_event in files:
                if not events_are_temporally_related(
                    process.timestamp,
                    file_event.timestamp,
                    self.time_window_seconds,
                ):
                    continue

                time_difference = (
                    self._time_difference_seconds(
                        process.timestamp,
                        file_event.timestamp,
                    )
                )

                related_pairs.append(
                    {
                        "relationship": "process -> file",
                        "process": {
                            "pid": process.pid,
                            "ppid": process.ppid,
                            "command": process.command,
                            "timestamp": (
                                process.timestamp.isoformat()
                            ),
                        },
                        "file": {
                            "path": file_event.path,
                            "event_type": (
                                file_event.event_type
                            ),
                            "timestamp": (
                                file_event.timestamp.isoformat()
                            ),
                        },
                        "time_difference_seconds": (
                            time_difference
                        ),
                        "time_window_seconds": (
                            self.time_window_seconds
                        ),
                        "event_count": 2,
                    }
                )

        if not related_pairs:
            return []

        return [
            BehaviorCorrelation(
                behavior="process_file_activity",
                severity="informational",
                description=(
                    "A process and filesystem event "
                    "were observed within the configured "
                    "temporal correlation window."
                ),
                confidence=PROCESS_FILE_CONFIDENCE,
                evidence=related_pairs,
            )
        ]

    def _correlate_process_network_activity(
        self,
        processes: list[ProcessEvent],
        network: list[NetworkEvent],
    ) -> list[BehaviorCorrelation]:
        if not processes or not network:
            return []

        related_pairs: list[dict[str, Any]] = []

        for process in processes:
            for network_event in network:
                if not events_are_temporally_related(
                    process.timestamp,
                    network_event.timestamp,
                    self.time_window_seconds,
                ):
                    continue

                time_difference = (
                    self._time_difference_seconds(
                        process.timestamp,
                        network_event.timestamp,
                    )
                )

                related_pairs.append(
                    {
                        "relationship": "process -> network",
                        "process": {
                            "pid": process.pid,
                            "ppid": process.ppid,
                            "command": process.command,
                            "timestamp": (
                                process.timestamp.isoformat()
                            ),
                        },
                        "network": (
                            network_event.to_dict()
                        ),
                        "time_difference_seconds": (
                            time_difference
                        ),
                        "time_window_seconds": (
                            self.time_window_seconds
                        ),
                        "event_count": 2,
                    }
                )

        if not related_pairs:
            return []

        return [
            BehaviorCorrelation(
                behavior="process_network_activity",
                severity="informational",
                description=(
                    "A process and network event "
                    "were observed within the configured "
                    "temporal correlation window."
                ),
                confidence=PROCESS_NETWORK_CONFIDENCE,
                evidence=related_pairs,
            )
        ]

    def _correlate_process_file_network_activity(
        self,
        processes: list[ProcessEvent],
        files: list[FileEvent],
        network: list[NetworkEvent],
    ) -> list[BehaviorCorrelation]:
        """
        Correlate process, file, and network events
        into one higher-level behavioral chain.

        A chain is created only when:
        - the process is temporally related to the file
        - the file is temporally related to the network event
        """

        if not processes or not files or not network:
            return []

        chains: list[dict[str, Any]] = []

        for process in processes:
            for file_event in files:
                if not events_are_temporally_related(
                    process.timestamp,
                    file_event.timestamp,
                    self.time_window_seconds,
                ):
                    continue

                process_file_difference = (
                    self._time_difference_seconds(
                        process.timestamp,
                        file_event.timestamp,
                    )
                )

                for network_event in network:
                    if not events_are_temporally_related(
                        file_event.timestamp,
                        network_event.timestamp,
                        self.time_window_seconds,
                    ):
                        continue

                    file_network_difference = (
                        self._time_difference_seconds(
                            file_event.timestamp,
                            network_event.timestamp,
                        )
                    )

                    chains.append(
                        {
                            "relationship": (
                                "process -> file -> network"
                            ),
                            "process": {
                                "pid": process.pid,
                                "ppid": process.ppid,
                                "command": process.command,
                                "timestamp": (
                                    process.timestamp.isoformat()
                                ),
                            },
                            "file": {
                                "path": file_event.path,
                                "event_type": (
                                    file_event.event_type
                                ),
                                "timestamp": (
                                    file_event.timestamp.isoformat()
                                ),
                            },
                            "network": (
                                network_event.to_dict()
                            ),
                            "time_differences_seconds": {
                                "process_to_file": (
                                    process_file_difference
                                ),
                                "file_to_network": (
                                    file_network_difference
                                ),
                            },
                            "time_window_seconds": (
                                self.time_window_seconds
                            ),
                            "event_count": 3,
                        }
                    )

        if not chains:
            return []

        return [
            BehaviorCorrelation(
                behavior="process_file_network_activity",
                severity="informational",
                description=(
                    "A process, filesystem event, and "
                    "network event formed a temporally "
                    "related behavioral chain."
                ),
                confidence=(
                    PROCESS_FILE_NETWORK_CONFIDENCE
                ),
                evidence=chains,
            )
        ]