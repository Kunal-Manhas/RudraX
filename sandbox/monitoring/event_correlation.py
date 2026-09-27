from __future__ import annotations

from datetime import datetime
from typing import Any


DEFAULT_TIME_WINDOW_SECONDS = 5.0


def events_are_temporally_related(
    first_timestamp: datetime,
    second_timestamp: datetime,
    window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
) -> bool:
    """
    Return True when two events occur within the
    configured time window.
    """

    if window_seconds < 0:
        raise ValueError(
            "Time window cannot be negative."
        )

    difference = abs(
        (
            first_timestamp
            - second_timestamp
        ).total_seconds()
    )

    return difference <= window_seconds


def filter_temporally_related_events(
    reference_timestamp: datetime,
    events: list[dict[str, Any]],
    window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """
    Return events whose timestamp falls within the
    configured window around the reference timestamp.

    Events without a valid datetime timestamp are
    ignored.
    """

    if window_seconds < 0:
        raise ValueError(
            "Time window cannot be negative."
        )

    related: list[dict[str, Any]] = []

    for event in events:
        timestamp = event.get("timestamp")

        if not isinstance(timestamp, datetime):
            continue

        if events_are_temporally_related(
            reference_timestamp,
            timestamp,
            window_seconds,
        ):
            related.append(event)

    return related