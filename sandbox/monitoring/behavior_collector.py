from __future__ import annotations

from sandbox.manager.execution_evidence import (
    ExecutionEvidence,
)
from sandbox.manager.lifecycle import SandboxResult
from sandbox.monitoring.behavior_report import BehaviorReport
from sandbox.monitoring.file_event import FileEvent
from sandbox.monitoring.file_monitor import FileMonitor
from sandbox.monitoring.network_monitor import NetworkMonitor
from sandbox.monitoring.process_event import ProcessEvent
from sandbox.monitoring.process_monitor import ProcessMonitor


class BehaviorCollector:
    """
    Coordinates sandbox monitoring components and
    produces a unified BehaviorReport.
    """

    def __init__(self) -> None:
        self.process_monitor = ProcessMonitor()
        self.file_monitor = FileMonitor()
        self.network_monitor = NetworkMonitor()

    def collect(
        self,
        container_name: str,
        sandbox_result: SandboxResult | None = None,
        network_events: list[dict] | None = None,
        file_events: list[FileEvent] | None = None,
        process_events: list[ProcessEvent] | None = None,
    ) -> BehaviorReport:
        """
        Collect process, filesystem, network, and
        execution evidence.

        sandbox_result provides execution evidence
        produced by the sandbox lifecycle.

        file_events and process_events can contain
        activity detected during sandbox execution.
        """

        if process_events is None:
            processes = self.process_monitor.collect(
                container_name
            )
        else:
            processes = process_events

        if file_events is None:
            files = self.file_monitor.collect(
                container_name
            )
        else:
            files = file_events

        network = self.network_monitor.collect(
            network_events or []
        )

        executions: list[ExecutionEvidence] = []

        if (
            sandbox_result is not None
            and sandbox_result.execution_evidence
            is not None
        ):
            executions.append(
                sandbox_result.execution_evidence
            )

        return BehaviorReport(
            execution=executions,
            processes=processes,
            files=files,
            network=network,
        )