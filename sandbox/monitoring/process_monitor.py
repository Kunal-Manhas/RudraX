from __future__ import annotations

import subprocess
import threading
from datetime import datetime, timezone

from sandbox.monitoring.process_event import ProcessEvent


class ProcessMonitor:
    def collect(
        self,
        container_name: str,
    ) -> list[ProcessEvent]:
        result = subprocess.run(
            [
                "docker",
                "exec",
                container_name,
                "ps",
                "-eo",
                "pid,ppid,args",
            ],
            check=False,
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip()
                or "Unable to collect process information."
            )

        return self._parse_process_list(
            result.stdout
        )

    def collect_during(
        self,
        container_name: str,
        stop_event: threading.Event,
        interval: float = 0.25,
    ) -> list[ProcessEvent]:
        """
        Poll the container process list until
        stop_event is set.

        Returns unique processes observed while
        execution is running.
        """
        if interval <= 0:
            raise ValueError(
                "Interval must be greater than zero."
            )

        observed: dict[
            tuple[int, str],
            ProcessEvent,
        ] = {}

        while not stop_event.is_set():
            try:
                processes = self.collect(
                    container_name
                )
            except RuntimeError:
                if stop_event.is_set():
                    break
                raise

            for process in processes:
                key = (
                    process.pid,
                    process.command,
                )

                if key not in observed:
                    observed[key] = process

            stop_event.wait(interval)

        return list(observed.values())

    def _parse_process_list(
        self,
        output: str,
    ) -> list[ProcessEvent]:
        processes: list[ProcessEvent] = []

        timestamp = datetime.now(
            timezone.utc
        )

        lines = output.splitlines()

        if not lines:
            return processes

        for line in lines[1:]:
            line = line.strip()

            if not line:
                continue

            parts = line.split(
                maxsplit=2
            )

            if len(parts) < 3:
                continue

            pid, ppid, command = parts

            if command.startswith(
                "ps -eo pid,ppid,args"
            ):
                continue

            try:
                pid_value = int(pid)
                ppid_value = int(ppid)
            except ValueError:
                continue

            processes.append(
                ProcessEvent(
                    pid=pid_value,
                    ppid=ppid_value,
                    command=command,
                    timestamp=timestamp,
                )
            )

        return processes

    def compare(
        self,
        before: list[ProcessEvent],
        after: list[ProcessEvent],
    ) -> list[ProcessEvent]:
        before_pids = {
            process.pid
            for process in before
        }

        return [
            process
            for process in after
            if process.pid not in before_pids
        ]