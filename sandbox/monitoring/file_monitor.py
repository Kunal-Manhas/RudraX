from __future__ import annotations

import threading
from datetime import datetime, timezone

import subprocess

from sandbox.monitoring.file_event import FileEvent


class FileMonitor:
    """
    Observe files inside the sandbox's /sandbox directory.

    The monitor uses polling snapshots to detect filesystem
    changes during sandbox execution.
    """

    def snapshot(
        self,
        container_name: str,
    ) -> set[str]:
        """
        Capture the current set of files under /sandbox.
        """

        result = subprocess.run(
            [
                "docker",
                "exec",
                container_name,
                "sh",
                "-c",
                "find /sandbox -type f -print",
            ],
            check=False,
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip()
                or "Unable to collect filesystem information."
            )

        return {
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        }

    def compare(
        self,
        before: set[str],
        after: set[str],
    ) -> list[FileEvent]:
        """
        Compare two filesystem snapshots.

        Files appearing in the second snapshot are reported
        as created.

        Files missing from the second snapshot are reported
        as deleted.
        """

        timestamp = datetime.now(timezone.utc)

        created = after - before
        deleted = before - after

        events: list[FileEvent] = []

        for path in sorted(created):
            events.append(
                FileEvent(
                    path=path,
                    event_type="created",
                    timestamp=timestamp,
                )
            )

        for path in sorted(deleted):
            events.append(
                FileEvent(
                    path=path,
                    event_type="deleted",
                    timestamp=timestamp,
                )
            )

        return events

    def collect_during(
        self,
        container_name: str,
        stop_event: threading.Event,
        interval: float = 0.25,
        baseline: set[str] | None = None,
    ) -> list[FileEvent]:
        """
        Poll /sandbox until stop_event is set.

        Files created or deleted during execution are
        returned as timestamped FileEvent objects.

        When a baseline is supplied, it must represent
        the filesystem state captured immediately before
        execution. This prevents fast file creation from
        being mistaken for part of the initial state.
        """

        if interval <= 0:
            raise ValueError(
                "Interval must be greater than zero."
            )

        previous = (
            set(baseline)
            if baseline is not None
            else self.snapshot(container_name)
        )

        observed: dict[
            tuple[str, str],
            FileEvent,
        ] = {}

        while not stop_event.is_set():
            try:
                current = self.snapshot(
                    container_name
                )
            except RuntimeError:
                if stop_event.is_set():
                    break
                raise

            events = self.compare(
                previous,
                current,
            )

            for event in events:
                key = (
                    event.path,
                    event.event_type,
                )

                if key not in observed:
                    observed[key] = event

            previous = current

            stop_event.wait(interval)

        return list(observed.values())

    def collect(
        self,
        container_name: str,
    ) -> list[FileEvent]:
        """
        Collect the current files as 'present' events.

        This method is retained for compatibility with
        the existing monitor interface.
        """

        files = self.snapshot(container_name)

        timestamp = datetime.now(timezone.utc)

        return [
            FileEvent(
                path=path,
                event_type="present",
                timestamp=timestamp,
            )
            for path in sorted(files)
        ]
