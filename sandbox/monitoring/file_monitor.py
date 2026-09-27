from __future__ import annotations

import subprocess
from datetime import datetime, timezone

from sandbox.monitoring.file_event import FileEvent


class FileMonitor:
    """
    Observe files inside the sandbox's /sandbox directory.

    This implementation uses polling snapshots to detect
    filesystem changes.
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

        Files appearing in the second snapshot are
        reported as created.

        Files missing from the second snapshot are
        reported as deleted.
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

    def collect(
        self,
        container_name: str,
    ) -> list[FileEvent]:
        """
        Collect the current files as 'present' events.

        This method is retained for compatibility with
        the earlier monitor interface.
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