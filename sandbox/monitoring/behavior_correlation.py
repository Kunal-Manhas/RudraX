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
        return round(
            abs(
                (
                    first_timestamp
                    - second_timestamp
                ).total_seconds()
            ),
            3,
        )

    @staticmethod
    def _is_infrastructure_process(
        process: ProcessEvent,
    ) -> bool:
        """
        Identify processes created by the current
        sandbox runtime rather than sample activity.

        Infrastructure processes remain available in
        raw process evidence but are excluded from
        behavioral correlations.
        """

        command = process.command.strip()

        if process.pid == 1:
            return True

        if command == "runc init":
            return True

        if command.startswith(
            "{runc:"
        ) and "runc init" in command:
            return True

        return False

    @classmethod
    def _filter_behavior_processes(
        cls,
        processes: list[ProcessEvent],
    ) -> list[ProcessEvent]:
        return [
            process
            for process in processes
            if not cls._is_infrastructure_process(
                process
            )
        ]

    @staticmethod
    def _deduplicate_process_file_pairs(
        pairs: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Deduplicate process -> file observations.

        Multiple process observations can represent the
        same PID interacting with the same file during
        one execution. Keep the observation with the
        smallest temporal distance to the file event.
        """

        best_pairs: dict[
            tuple[int, str, str],
            dict[str, Any],
        ] = {}

        for pair in pairs:
            process = pair.get(
                "process",
                {},
            )

            file_data = pair.get(
                "file",
                {},
            )

            key = (
                int(process.get("pid", -1)),
                str(
                    file_data.get(
                        "path",
                        "",
                    )
                ),
                str(
                    file_data.get(
                        "event_type",
                        "",
                    )
                ),
            )

            existing = best_pairs.get(key)

            if existing is None:
                best_pairs[key] = pair
                continue

            current_difference = float(
                pair.get(
                    "time_difference_seconds",
                    float("inf"),
                )
            )

            existing_difference = float(
                existing.get(
                    "time_difference_seconds",
                    float("inf"),
                )
            )

            if current_difference < existing_difference:
                best_pairs[key] = pair

        return list(
            best_pairs.values()
        )

    @staticmethod
    def _deduplicate_process_network_pairs(
        pairs: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Deduplicate process -> network observations.

        Multiple observations of the same PID and network
        destination are represented by the closest
        temporal observation.
        """

        best_pairs: dict[
            tuple[int, str | None, int | None, str | None],
            dict[str, Any],
        ] = {}

        for pair in pairs:
            process = pair.get(
                "process",
                {},
            )

            network = pair.get(
                "network",
                {},
            )

            key = (
                int(process.get("pid", -1)),
                network.get("destination"),
                network.get("port"),
                network.get("protocol"),
            )

            existing = best_pairs.get(key)

            if existing is None:
                best_pairs[key] = pair
                continue

            current_difference = float(
                pair.get(
                    "time_difference_seconds",
                    float("inf"),
                )
            )

            existing_difference = float(
                existing.get(
                    "time_difference_seconds",
                    float("inf"),
                )
            )

            if current_difference < existing_difference:
                best_pairs[key] = pair

        return list(
            best_pairs.values()
        )

    @staticmethod
    def _deduplicate_process_file_network_chains(
        chains: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Deduplicate process -> file -> network chains
        using process PID, file path, network destination,
        port, and protocol as the relationship identity.
        """

        best_chains: dict[
            tuple[
                int,
                str,
                str,
                str | None,
                int | None,
                str | None,
            ],
            dict[str, Any],
        ] = {}

        for chain in chains:
            process = chain.get(
                "process",
                {},
            )

            file_data = chain.get(
                "file",
                {},
            )

            network = chain.get(
                "network",
                {},
            )

            key = (
                int(process.get("pid", -1)),
                str(
                    file_data.get(
                        "path",
                        "",
                    )
                ),
                str(
                    file_data.get(
                        "event_type",
                        "",
                    )
                ),
                network.get("destination"),
                network.get("port"),
                network.get("protocol"),
            )

            existing = best_chains.get(key)

            if existing is None:
                best_chains[key] = chain
                continue

            current_differences = chain.get(
                "time_differences_seconds",
                {},
            )

            existing_differences = existing.get(
                "time_differences_seconds",
                {},
            )

            current_total = (
                float(
                    current_differences.get(
                        "process_to_file",
                        float("inf"),
                    )
                )
                + float(
                    current_differences.get(
                        "file_to_network",
                        float("inf"),
                    )
                )
            )

            existing_total = (
                float(
                    existing_differences.get(
                        "process_to_file",
                        float("inf"),
                    )
                )
                + float(
                    existing_differences.get(
                        "file_to_network",
                        float("inf"),
                    )
                )
            )

            if current_total < existing_total:
                best_chains[key] = chain

        return list(
            best_chains.values()
        )

    def correlate(
        self,
        processes: list[ProcessEvent],
        files: list[FileEvent],
        network: list[NetworkEvent],
    ) -> list[BehaviorCorrelation]:
        correlations: list[BehaviorCorrelation] = []

        behavior_processes = (
            self._filter_behavior_processes(
                processes
            )
        )

        correlations.extend(
            self._correlate_process_file_activity(
                behavior_processes,
                files,
            )
        )

        correlations.extend(
            self._correlate_process_network_activity(
                behavior_processes,
                network,
            )
        )

        correlations.extend(
            self._correlate_process_file_network_activity(
                behavior_processes,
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

        related_pairs = (
            self._deduplicate_process_file_pairs(
                related_pairs
            )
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

        related_pairs = (
            self._deduplicate_process_network_pairs(
                related_pairs
            )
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

        chains = (
            self._deduplicate_process_file_network_chains(
                chains
            )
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