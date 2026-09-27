from __future__ import annotations

from datetime import datetime, timezone

from sandbox.monitoring.network_event import NetworkEvent


class NetworkMonitor:
    """
    Network monitoring interface for sandbox execution.

    The current Docker sandbox uses --network none,
    so this component does not generate network traffic.
    It provides a normalized interface for future
    network telemetry backends.
    """

    def collect(
        self,
        events: list[dict],
    ) -> list[NetworkEvent]:
        """
        Convert normalized network telemetry into
        NetworkEvent objects.
        """

        timestamp = datetime.now(timezone.utc)

        network_events: list[NetworkEvent] = []

        for event in events:
            if not isinstance(event, dict):
                continue

            network_events.append(
                NetworkEvent(
                    event_type=str(
                        event.get(
                            "event_type",
                            "unknown",
                        )
                    ),
                    destination=event.get(
                        "destination"
                    ),
                    port=event.get("port"),
                    protocol=event.get(
                        "protocol"
                    ),
                    timestamp=timestamp,
                )
            )

        return network_events