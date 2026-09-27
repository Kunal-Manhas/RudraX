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

    @staticmethod
    def _parse_timestamp(
        value: object,
    ) -> datetime:
        """
        Convert supported telemetry timestamp values
        into timezone-aware UTC datetimes.

        Missing or invalid timestamps fall back to
        the current UTC time.
        """

        if isinstance(value, datetime):
            timestamp = value

        elif isinstance(value, str):
            try:
                timestamp = datetime.fromisoformat(
                    value.replace(
                        "Z",
                        "+00:00",
                    )
                )
            except ValueError:
                return datetime.now(
                    timezone.utc
                )

        else:
            return datetime.now(
                timezone.utc
            )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )

        return timestamp.astimezone(
            timezone.utc
        )

    def collect(
        self,
        events: list[dict],
    ) -> list[NetworkEvent]:
        """
        Convert normalized network telemetry into
        NetworkEvent objects.

        If telemetry contains a timestamp, that
        timestamp is preserved. Otherwise the current
        UTC time is used.
        """

        network_events: list[NetworkEvent] = []

        for event in events:
            if not isinstance(event, dict):
                continue

            timestamp = self._parse_timestamp(
                event.get("timestamp")
            )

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
