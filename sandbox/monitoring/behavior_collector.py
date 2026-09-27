from __future__ import annotations

import threading

from sandbox.manager.execution_evidence import (
    ExecutionEvidence,
)
from sandbox.manager.lifecycle import SandboxResult
from sandbox.manager.docker_lifecycle import (
    DockerSandboxLifecycle,
)
from sandbox.monitoring.behavior_report import (
    BehaviorReport,
)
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

    def collect_during_execution(
        self,
        sandbox: DockerSandboxLifecycle,
        sandbox_id: str,
        command: list[str],
        timeout: int = 10,
        interval: float = 0.25,
        network_events: list[dict] | None = None,
    ) -> BehaviorReport:
        """
        Execute a command while continuously collecting
        process and filesystem activity.

        The sandbox must already be running.

        The filesystem baseline is captured before the
        monitoring threads start so files created
        immediately after execution begins are detected
        as creation events.
        """

        if not command:
            raise ValueError(
                "Command cannot be empty."
            )

        if timeout <= 0:
            raise ValueError(
                "Timeout must be greater than zero."
            )

        if interval <= 0:
            raise ValueError(
                "Interval must be greater than zero."
            )

        container_name = (
            sandbox.get_container_name(
                sandbox_id
            )
        )

        # Capture the filesystem state before starting
        # the monitoring threads and before execution.
        file_baseline = self.file_monitor.snapshot(
            container_name
        )

        stop_event = threading.Event()

        process_holder: dict[
            str,
            list[ProcessEvent],
        ] = {}

        file_holder: dict[
            str,
            list[FileEvent],
        ] = {}

        monitor_error: dict[
            str,
            Exception,
        ] = {}

        def monitor_processes() -> None:
            try:
                process_holder["processes"] = (
                    self.process_monitor.collect_during(
                        container_name=container_name,
                        stop_event=stop_event,
                        interval=interval,
                    )
                )
            except Exception as exc:
                monitor_error[
                    "process"
                ] = exc

        def monitor_files() -> None:
            try:
                file_holder["files"] = (
                    self.file_monitor.collect_during(
                        container_name=container_name,
                        stop_event=stop_event,
                        interval=interval,
                        baseline=file_baseline,
                    )
                )
            except Exception as exc:
                monitor_error[
                    "file"
                ] = exc

        process_thread = threading.Thread(
            target=monitor_processes,
            name=(
                "sandbox-process-monitor-"
                f"{sandbox_id}"
            ),
            daemon=True,
        )

        file_thread = threading.Thread(
            target=monitor_files,
            name=(
                "sandbox-file-monitor-"
                f"{sandbox_id}"
            ),
            daemon=True,
        )

        process_thread.start()
        file_thread.start()

        try:
            execution = sandbox.execute_command(
                sandbox_id=sandbox_id,
                command=command,
                timeout=timeout,
            )
        finally:
            stop_event.set()

            process_thread.join(
                timeout=max(
                    2.0,
                    interval * 4,
                )
            )

            file_thread.join(
                timeout=max(
                    2.0,
                    interval * 4,
                )
            )

        if "process" in monitor_error:
            raise RuntimeError(
                "Process monitoring failed."
            ) from monitor_error["process"]

        if "file" in monitor_error:
            raise RuntimeError(
                "File monitoring failed."
            ) from monitor_error["file"]

        processes = process_holder.get(
            "processes",
            [],
        )

        files = file_holder.get(
            "files",
            [],
        )

        network = self.network_monitor.collect(
            network_events or []
        )

        executions: list[ExecutionEvidence] = []

        if execution.execution_evidence is not None:
            executions.append(
                execution.execution_evidence
            )

        return BehaviorReport(
            execution=executions,
            processes=processes,
            files=files,
            network=network,
        )
