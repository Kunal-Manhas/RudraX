from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sandbox.manager.execution_evidence import ExecutionEvidence
from sandbox.monitoring.behavior_correlation import (
    BehaviorCorrelator,
)
from sandbox.monitoring.file_event import FileEvent
from sandbox.monitoring.network_event import NetworkEvent
from sandbox.monitoring.process_event import ProcessEvent
from sandbox.monitoring.process_tree import ProcessTreeBuilder


@dataclass
class BehaviorReport:
    execution: list[ExecutionEvidence] = field(
        default_factory=list
    )
    processes: list[ProcessEvent] = field(
        default_factory=list
    )
    process_tree: list[dict[str, Any]] = field(
        default_factory=list
    )
    files: list[FileEvent] = field(
        default_factory=list
    )
    network: list[NetworkEvent] = field(
        default_factory=list
    )
    correlations: list[dict[str, Any]] = field(
        default_factory=list
    )

    def to_dict(self) -> dict[str, Any]:
        process_tree = self.process_tree

        if not process_tree and self.processes:
            process_tree = ProcessTreeBuilder().build(
                self.processes
            )

        correlations = self.correlations

        if not correlations:
            correlator = BehaviorCorrelator()

            generated_correlations = (
                correlator.correlate(
                    processes=self.processes,
                    files=self.files,
                    network=self.network,
                )
            )

            correlations = [
                correlation.to_dict()
                for correlation
                in generated_correlations
            ]

        return {
            "execution": [
                event.to_dict()
                for event in self.execution
            ],
            "processes": [
                event.to_dict()
                for event in self.processes
            ],
            "process_tree": process_tree,
            "files": [
                event.to_dict()
                for event in self.files
            ],
            "network": [
                event.to_dict()
                for event in self.network
            ],
            "correlations": correlations,
        }