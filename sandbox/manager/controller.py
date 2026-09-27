from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime

from sandbox.manager.execution_evidence import ExecutionEvidence
from sandbox.manager.lifecycle import (
    SandboxLifecycle,
    SandboxResult,
    SandboxStatus,
)
from sandbox.monitoring.behavior_collector import BehaviorCollector
from sandbox.monitoring.behavior_report import BehaviorReport
from sandbox.monitoring.behavior_storage import BehaviorStorage
from sandbox.monitoring.process_event import ProcessEvent


MAX_COMMAND_ARGUMENTS = 16
MAX_ARGUMENT_LENGTH = 4096
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 60


@dataclass
class SandboxController:
    lifecycle: SandboxLifecycle
    behavior_collector: BehaviorCollector | None = None
    behavior_storage: BehaviorStorage | None = None

    def __post_init__(self) -> None:
        if self.behavior_collector is None:
            self.behavior_collector = BehaviorCollector()

        if self.behavior_storage is None:
            self.behavior_storage = BehaviorStorage()

    def create(self, sample_path: str) -> str:
        return self.lifecycle.create(sample_path)

    def start(self, sandbox_id: str) -> None:
        self.lifecycle.start(sandbox_id)

    def copy_sample(
        self,
        sandbox_id: str,
        sample_path: str,
    ) -> None:
        copy_method = getattr(
            self.lifecycle,
            "copy_sample",
            None,
        )

        if copy_method is None:
            raise RuntimeError(
                "Sandbox lifecycle does not support "
                "sample transfer."
            )

        copy_method(
            sandbox_id,
            sample_path,
        )

    @staticmethod
    def _validate_execution(
        command: list[str],
        timeout: int,
    ) -> None:
        if not isinstance(command, list):
            raise ValueError(
                "Command must be a list of strings."
            )

        if not command:
            raise ValueError(
                "Command cannot be empty."
            )

        if len(command) > MAX_COMMAND_ARGUMENTS:
            raise ValueError(
                "Command cannot contain more than "
                f"{MAX_COMMAND_ARGUMENTS} arguments."
            )

        for argument in command:
            if not isinstance(argument, str):
                raise ValueError(
                    "Every command argument must "
                    "be a string."
                )

            if len(argument) > MAX_ARGUMENT_LENGTH:
                raise ValueError(
                    "Command arguments cannot exceed "
                    f"{MAX_ARGUMENT_LENGTH} characters."
                )

        if not isinstance(timeout, int):
            raise ValueError(
                "Timeout must be an integer."
            )

        if not (
            MIN_TIMEOUT_SECONDS
            <= timeout
            <= MAX_TIMEOUT_SECONDS
        ):
            raise ValueError(
                "Timeout must be between "
                f"{MIN_TIMEOUT_SECONDS} and "
                f"{MAX_TIMEOUT_SECONDS} seconds."
            )

    def execute(
        self,
        sandbox_id: str,
        command: list[str] | None = None,
        timeout: int = 10,
    ) -> SandboxResult:
        if command is None:
            return self.lifecycle.execute(
                sandbox_id
            )

        self._validate_execution(
            command,
            timeout,
        )

        execute_sample = getattr(
            self.lifecycle,
            "execute_sample",
            None,
        )

        if execute_sample is None:
            raise RuntimeError(
                "Sandbox lifecycle does not support "
                "configurable execution."
            )

        return execute_sample(
            sandbox_id,
            command,
            timeout=timeout,
        )

    def stop(self, sandbox_id: str) -> None:
        self.lifecycle.stop(sandbox_id)

    def destroy(self, sandbox_id: str) -> None:
        self.lifecycle.destroy(sandbox_id)

    def collect_behavior(
        self,
        sandbox_id: str,
        container_name: str,
        execution: ExecutionEvidence | None = None,
        network_events: list[dict] | None = None,
        file_events: list | None = None,
        process_events: list[ProcessEvent] | None = None,
    ) -> BehaviorReport:
        if self.behavior_collector is None:
            raise RuntimeError(
                "Behavior collector is not initialized."
            )

        return self.behavior_collector.collect(
            container_name=container_name,
            execution=execution,
            network_events=network_events,
            file_events=file_events,
            process_events=process_events,
        )

    def save_behavior(
        self,
        analysis_id: str,
        report: BehaviorReport,
    ):
        if self.behavior_storage is None:
            raise RuntimeError(
                "Behavior storage is not initialized."
            )

        return self.behavior_storage.save(
            analysis_id,
            report,
        )

    def run(
        self,
        sample_path: str,
        analysis_id: str | None = None,
        network_events: list[dict] | None = None,
        command: list[str] | None = None,
        timeout: int = 10,
    ) -> SandboxResult:
        sandbox_id = self.create(
            sample_path
        )

        process_stop_event = threading.Event()

        monitor_thread: threading.Thread | None = None

        try:
            self.start(
                sandbox_id
            )

            self.copy_sample(
                sandbox_id,
                sample_path,
            )

            container_name = self._get_container_name(
                sandbox_id
            )

            if self.behavior_collector is None:
                raise RuntimeError(
                    "Behavior collector is not initialized."
                )

            file_monitor = (
                self.behavior_collector.file_monitor
            )

            process_monitor = (
                self.behavior_collector.process_monitor
            )

            files_before = file_monitor.snapshot(
                container_name
            )

            processes_before = process_monitor.collect(
                container_name
            )

            live_processes: list[ProcessEvent] = []
            monitor_error: list[Exception] = []

            def monitor_processes() -> None:
                try:
                    observed = (
                        process_monitor.collect_during(
                            container_name,
                            process_stop_event,
                            interval=0.25,
                        )
                    )

                    live_processes.extend(
                        observed
                    )

                except Exception as exc:
                    monitor_error.append(
                        exc
                    )

            monitor_thread = threading.Thread(
                target=monitor_processes,
                name="sandbox-process-monitor",
                daemon=True,
            )

            monitor_thread.start()

            result = self.execute(
                sandbox_id,
                command=command,
                timeout=timeout,
            )

            process_stop_event.set()

            monitor_thread.join(
                timeout=3
            )

            if monitor_thread.is_alive():
                return SandboxResult(
                    sandbox_id=sandbox_id,
                    status=SandboxStatus.FAILED,
                    error=(
                        "Process monitoring thread "
                        "did not stop cleanly."
                    ),
                )

            if monitor_error:
                return SandboxResult(
                    sandbox_id=sandbox_id,
                    status=SandboxStatus.FAILED,
                    error=(
                        "Process monitoring failed: "
                        f"{monitor_error[0]}"
                    ),
                )

            if result.status != SandboxStatus.COMPLETED:
                return result

            files_after = file_monitor.snapshot(
                container_name
            )

            processes_after = process_monitor.collect(
                container_name
            )

            file_events = file_monitor.compare(
                files_before,
                files_after,
            )

            process_events = (
                self._merge_process_events(
                    processes_before,
                    processes_after,
                    live_processes,
                )
            )

            execution_evidence = None

            if result.result:
                evidence_data = result.result.get(
                    "execution_evidence"
                )

                if isinstance(
                    evidence_data,
                    dict,
                ):
                    execution_evidence = (
                        self._build_execution_evidence(
                            evidence_data
                        )
                    )

            behavior_report = (
                self.collect_behavior(
                    sandbox_id=sandbox_id,
                    container_name=container_name,
                    execution=execution_evidence,
                    network_events=network_events,
                    file_events=file_events,
                    process_events=process_events,
                )
            )

            if analysis_id is not None:
                behavior_path = (
                    self.save_behavior(
                        analysis_id=analysis_id,
                        report=behavior_report,
                    )
                )

                if result.result is None:
                    result.result = {}

                result.result[
                    "behavior_report_path"
                ] = str(
                    behavior_path
                )

            if result.result is None:
                result.result = {}

            result.result[
                "behavior_report"
            ] = behavior_report.to_dict()

            return result

        except Exception as exc:
            return SandboxResult(
                sandbox_id=sandbox_id,
                status=SandboxStatus.FAILED,
                error=str(exc),
            )

        finally:
            process_stop_event.set()

            if monitor_thread is not None:
                monitor_thread.join(
                    timeout=3
                )

            try:
                self.stop(
                    sandbox_id
                )
            finally:
                self.destroy(
                    sandbox_id
                )

    @staticmethod
    def _merge_process_events(
        before: list[ProcessEvent],
        after: list[ProcessEvent],
        observed: list[ProcessEvent],
    ) -> list[ProcessEvent]:
        before_pids = {
            process.pid
            for process in before
        }

        merged: dict[
            tuple[int, str],
            ProcessEvent,
        ] = {}

        for process in observed:
            if process.pid in before_pids:
                continue

            merged[
                (
                    process.pid,
                    process.command,
                )
            ] = process

        for process in after:
            if process.pid in before_pids:
                continue

            merged[
                (
                    process.pid,
                    process.command,
                )
            ] = process

        return list(
            merged.values()
        )

    def _get_container_name(
        self,
        sandbox_id: str,
    ) -> str:
        get_container = getattr(
            self.lifecycle,
            "_get_container",
            None,
        )

        if get_container is None:
            raise RuntimeError(
                "Sandbox lifecycle does not expose "
                "container lookup."
            )

        return get_container(
            sandbox_id
        )

    @staticmethod
    def _build_execution_evidence(
        evidence_data: dict,
    ) -> ExecutionEvidence:
        return ExecutionEvidence(
            command=evidence_data.get(
                "command",
                [],
            ),
            start_time=datetime.fromisoformat(
                evidence_data["start_time"]
            ),
            end_time=datetime.fromisoformat(
                evidence_data["end_time"]
            ),
            exit_code=evidence_data.get(
                "exit_code"
            ),
            stdout=evidence_data.get(
                "stdout",
                "",
            ),
            stderr=evidence_data.get(
                "stderr",
                "",
            ),
            timed_out=evidence_data.get(
                "timed_out",
                False,
            ),
            metadata=evidence_data.get(
                "metadata",
                {},
            ),
        )