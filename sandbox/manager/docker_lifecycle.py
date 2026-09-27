from __future__ import annotations

import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sandbox.manager.execution_evidence import ExecutionEvidence
from sandbox.manager.lifecycle import (
    SandboxLifecycle,
    SandboxResult,
    SandboxStatus,
)


class DockerSandboxLifecycle(SandboxLifecycle):
    IMAGE = "alpine:3.20"
    DEFAULT_TIMEOUT_SECONDS = 120

    def __init__(
        self,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError(
                "timeout_seconds must be greater than zero."
            )

        self.timeout_seconds = timeout_seconds
        self._containers: dict[str, str] = {}
        self._sandbox_dirs: dict[str, Path] = {}

    def create(self, sample_path: str) -> str:
        sample = Path(sample_path).resolve()

        if not sample.is_file():
            raise FileNotFoundError(
                f"Sample does not exist: {sample}"
            )

        sandbox_id = str(uuid.uuid4())

        container_name = (
            f"malware-analysis-sandbox-{sandbox_id}"
        )

        sandbox_dir = (
            Path.cwd()
            / "storage"
            / "sandbox"
            / sandbox_id
        )

        sandbox_dir.mkdir(
            parents=True,
            exist_ok=False,
        )

        command = [
            "docker",
            "create",
            "--name",
            container_name,
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--mount",
            (
                f"type=bind,"
                f"source={sandbox_dir},"
                f"target=/sandbox"
            ),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            self.IMAGE,
            "sleep",
            str(self.timeout_seconds),
        ]

        try:
            subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
            )
        except Exception:
            shutil.rmtree(
                sandbox_dir,
                ignore_errors=True,
            )
            raise

        self._containers[sandbox_id] = container_name
        self._sandbox_dirs[sandbox_id] = sandbox_dir

        return sandbox_id

    def start(self, sandbox_id: str) -> None:
        container_name = self._get_container(
            sandbox_id
        )

        subprocess.run(
            [
                "docker",
                "start",
                container_name,
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    def copy_sample(
        self,
        sandbox_id: str,
        sample_path: str,
    ) -> None:
        sandbox_dir = self._get_sandbox_dir(
            sandbox_id
        )

        sample = Path(sample_path).resolve()

        if not sample.is_file():
            raise FileNotFoundError(
                f"Sample does not exist: {sample}"
            )

        destination = sandbox_dir / "sample"

        shutil.copy2(
            sample,
            destination,
        )

    def execute_command(
        self,
        sandbox_id: str,
        command: list[str],
        timeout: int = 10,
    ) -> SandboxResult:
        if not command:
            raise ValueError(
                "Command cannot be empty."
            )

        if timeout <= 0:
            raise ValueError(
                "Timeout must be greater than zero."
            )

        container_name = self._get_container(
            sandbox_id
        )

        start_time = datetime.now(
            timezone.utc
        )

        timed_out = False
        exit_code: int | None = None
        stdout = ""
        stderr = ""

        try:
            completed = subprocess.run(
                [
                    "docker",
                    "exec",
                    container_name,
                    *command,
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            exit_code = completed.returncode
            stdout = completed.stdout.strip()
            stderr = completed.stderr.strip()

        except subprocess.TimeoutExpired as exc:
            timed_out = True

            if exc.stdout:
                stdout = (
                    exc.stdout.decode(
                        errors="replace"
                    )
                    if isinstance(
                        exc.stdout,
                        bytes,
                    )
                    else str(exc.stdout)
                ).strip()

            if exc.stderr:
                stderr = (
                    exc.stderr.decode(
                        errors="replace"
                    )
                    if isinstance(
                        exc.stderr,
                        bytes,
                    )
                    else str(exc.stderr)
                ).strip()

        end_time = datetime.now(
            timezone.utc
        )

        evidence = ExecutionEvidence(
            command=command,
            start_time=start_time,
            end_time=end_time,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
        )

        if timed_out:
            status = SandboxStatus.FAILED
            error = (
                f"Command timed out after "
                f"{timeout} seconds."
            )

        elif exit_code == 0:
            status = SandboxStatus.COMPLETED
            error = None

        else:
            status = SandboxStatus.FAILED
            error = (
                stderr
                or "Sandbox command failed."
            )

        return SandboxResult(
            sandbox_id=sandbox_id,
            status=status,
            exit_code=exit_code,
            result={
                "execution_evidence":
                    evidence.to_dict()
            },
            error=error,
            execution_evidence=evidence,
        )

    def execute_sample(
        self,
        sandbox_id: str,
        command: list[str],
        timeout: int = 10,
    ) -> SandboxResult:
        """
        Execute a validated command inside the sandbox.

        This method keeps command execution separate from
        the default sandbox lifecycle execution.
        """
        return self.execute_command(
            sandbox_id,
            command,
            timeout=timeout,
        )

    def execute(
        self,
        sandbox_id: str,
    ) -> SandboxResult:
        return self.execute_command(
            sandbox_id,
            [
                "sh",
                "-c",
                "echo SANDBOX_FILE_TEST > /sandbox/test_output.txt",
            ],
        )

    def stop(self, sandbox_id: str) -> None:
        container_name = self._get_container(
            sandbox_id
        )

        subprocess.run(
            [
                "docker",
                "stop",
                "-t",
                "2",
                container_name,
            ],
            check=False,
            capture_output=True,
            text=True,
        )

    def destroy(self, sandbox_id: str) -> None:
        container_name = self._get_container(
            sandbox_id
        )

        subprocess.run(
            [
                "docker",
                "rm",
                "-f",
                container_name,
            ],
            check=False,
            capture_output=True,
            text=True,
        )

        sandbox_dir = self._sandbox_dirs.pop(
            sandbox_id,
            None,
        )

        if sandbox_dir is not None:
            shutil.rmtree(
                sandbox_dir,
                ignore_errors=True,
            )

        self._containers.pop(
            sandbox_id,
            None,
        )

    def get_container_name(
        self,
        sandbox_id: str,
    ) -> str:
        """
        Return the Docker container name associated
        with a sandbox ID.

        Monitoring components use this name when
        communicating with the Docker runtime.
        """
        return self._get_container(sandbox_id)

    def _get_container(
        self,
        sandbox_id: str,
    ) -> str:
        try:
            return self._containers[sandbox_id]
        except KeyError as exc:
            raise ValueError(
                f"Unknown sandbox ID: {sandbox_id}"
            ) from exc

    def _get_sandbox_dir(
        self,
        sandbox_id: str,
    ) -> Path:
        try:
            return self._sandbox_dirs[
                sandbox_id
            ]
        except KeyError as exc:
            raise ValueError(
                f"Unknown sandbox ID: {sandbox_id}"
            ) from exc