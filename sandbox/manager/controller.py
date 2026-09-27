from __future__ import annotations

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

    def create(
        self,
        sample_path: str,
    ) -> str:
        return self.lifecycle.create(
            sample_path
        )

    def start(
        self,
        sandbox_id: str,
    ) -> None:
        self.lifecycle.start(
            sandbox_id
        )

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
                f"Command cannot contain more than "
                f"{MAX_COMMAND_ARGUMENTS} arguments."
            )

        for argument in command:
            if not isinstance(argument, str):
                raise ValueError(
                    "Every command argument must be "
                    "a string."
                )

            if len(argument) > MAX_ARGUMENT_LENGTH:
                raise ValueError(
                    f"Command arguments cannot exceed "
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
                f"Timeout must be between "
                f"{MIN_TIMEOUT_SECONDS} and "
                f"{MAX_TIMEOUT_SECONDS} seconds."
            )

    def execute(
        self,
        sandbox_id: str,
        command: list[str] | None = None,
        timeout: int = 10,
    ) -> SandboxResult:
        """
        Execute the sandbox using either the lifecycle's
        default command or a validated configurable command.
        """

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

    def stop(
        self,
        sandbox_id: str,
    ) -> None:
        self.lifecycle.stop(
            sandbox_id
        )

    def destroy(
        self,
        sandbox_id: str,
    ) -> None:
        self.lifecycle.destroy(
            sandbox_id
        )

    def collect_behavior(
        self,
        sandbox_id: str,
        container_name: str,
        execution: ExecutionEvidence | None = None,
        network_events: list[dict] | None = None,
        file_events=None,
        process_events=None,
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

        try:
            self.start(
                sandbox_id
            )

            self.copy_sample(
                sandbox_id,
                sample_path,
            )

            container_name = (
                self._get_container_name(
                    sandbox_id
                )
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

            files_before = (
                file_monitor.snapshot(
                    container_name
                )
            )

            processes_before = (
                process_monitor.collect(
                    container_name
                )
            )

            result = self.execute(
                sandbox_id,
                command=command,
                timeout=timeout,
            )

            if result.status != SandboxStatus.COMPLETED:
                return result

            files_after = (
                file_monitor.snapshot(
                    container_name
                )
            )

            processes_after = (
                process_monitor.collect(
                    container_name
                )
            )

            file_events = (
                file_monitor.compare(
                    files_before,
                    files_after,
                )
            )

            process_events = (
                process_monitor.compare(
                    processes_before,
                    processes_after,
                )
            )

            execution_evidence = None

            if result.result:
                evidence_data = (
                    result.result.get(
                        "execution_evidence"
                    )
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
            try:
                self.stop(
                    sandbox_id
                )
            finally:
                self.destroy(
                    sandbox_id
                )

    def _get_container_name(
        self,
        sandbox_id: str,
    ) -> str:
        lifecycle = self.lifecycle

        containers = getattr(
            lifecycle,
            "_containers",
            {},
        )

        try:
            return containers[
                sandbox_id
            ]
        except KeyError as exc:
            raise RuntimeError(
                "Container name could not be resolved."
            ) from exc

    @staticmethod
    def _build_execution_evidence(
        data: dict,
    ) -> ExecutionEvidence:
        return ExecutionEvidence(
            command=data.get(
                "command",
                [],
            ),
            start_time=datetime.fromisoformat(
                data["start_time"]
            ),
            end_time=datetime.fromisoformat(
                data["end_time"]
            ),
            exit_code=data.get(
                "exit_code"
            ),
            stdout=data.get(
                "stdout",
                "",
            ),
            stderr=data.get(
                "stderr",
                "",
            ),
            timed_out=data.get(
                "timed_out",
                False,
            ),
            metadata=data.get(
                "metadata",
                {},
            ),
        )