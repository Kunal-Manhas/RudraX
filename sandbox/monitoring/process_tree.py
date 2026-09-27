from __future__ import annotations

from typing import Any

from sandbox.monitoring.process_event import ProcessEvent


class ProcessTreeBuilder:
    """
    Builds parent-child relationships from process
    observations.

    A PID may appear multiple times with different
    commands during sandbox execution, so observations
    are treated independently instead of assuming that
    one PID represents one immutable process record.
    """

    def build(
        self,
        processes: list[ProcessEvent],
    ) -> list[dict[str, Any]]:
        if not processes:
            return []

        nodes: list[dict[str, Any]] = [
            {
                "pid": process.pid,
                "ppid": process.ppid,
                "command": process.command,
                "timestamp": process.timestamp.isoformat(),
                "children": [],
            }
            for process in processes
        ]

        # A parent relationship is only created when the
        # parent's PID is actually represented by another
        # distinct process observation.
        parent_candidates: dict[int, list[int]] = {}

        for index, node in enumerate(nodes):
            parent_pid = node["ppid"]

            if parent_pid == 0:
                continue

            parent_indices = [
                parent_index
                for parent_index, parent in enumerate(nodes)
                if parent_index != index
                and parent["pid"] == parent_pid
                and (
                    parent["pid"] != node["pid"]
                    or parent["command"] != node["command"]
                )
            ]

            if parent_indices:
                parent_candidates[index] = parent_indices

        child_indices: set[int] = set()

        for child_index, parent_indices in parent_candidates.items():
            # Use the first matching parent observation.
            parent_index = parent_indices[0]

            nodes[parent_index]["children"].append(
                nodes[child_index]
            )

            child_indices.add(child_index)

        return [
            node
            for index, node in enumerate(nodes)
            if index not in child_indices
        ]