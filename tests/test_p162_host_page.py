"""The host page of the dogfood of 1.6.2: the events that an observation describes.

HHC-43: the mark of a departure stood at the time of the sweep, some hours
after the events. The route sends the window of the events now.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_analytics_api import _insert_observation


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def _hours_ago(hours: int) -> datetime:
    return (datetime.now(UTC) - timedelta(hours=hours)).replace(microsecond=0)


def _z(at: datetime) -> str:
    return at.isoformat().replace("+00:00", "Z")


def _observation(client: TestClient, **fields: Any) -> dict[str, Any]:
    seen = _insert_observation(client, spec_id="prior-rate", source="profile", **fields)
    rows = client.get("/api/v1/hunts/observations?entity=10.1.2.3").json()["observations"]
    return next(r for r in rows if r["id"] == seen)


def test_a_rate_departure_states_the_window_of_its_events(client: TestClient) -> None:
    start, end = _hours_ago(8), _hours_ago(5)
    row = _observation(
        client,
        observed_at=_hours_ago(5).replace(tzinfo=None),
        evidence_json={"window": {"start": start.isoformat(), "end": end.isoformat()}},
    )
    assert (row["event_start"], row["event_end"]) == (_z(start), _z(end))
    # The time of the sweep stays its own field.
    assert row["born_at"] != row["event_start"]


def test_an_old_rate_departure_reads_its_window_from_its_query(client: TestClient) -> None:
    start, end = _hours_ago(9), _hours_ago(6)
    row = _observation(
        client,
        observed_at=_hours_ago(6).replace(tzinfo=None),
        evidence_json={"baseline": {"dimension": "connection_rate"}},
        rerun_query=f'@timestamp:["{start.isoformat()}" TO "{end.isoformat()}"]',
    )
    assert (row["event_start"], row["event_end"]) == (_z(start), _z(end))


def test_a_window_with_an_offset_is_sent_in_utc(client: TestClient) -> None:
    row = _observation(
        client,
        evidence_json={
            "window": {"start": "2026-10-05T10:00:00-04:00", "end": "2026-10-05T13:00:00-04:00"}
        },
    )
    assert (row["event_start"], row["event_end"]) == (
        "2026-10-05T14:00:00Z",
        "2026-10-05T17:00:00Z",
    )


def test_an_observation_with_no_window_states_its_newest_event_or_nothing(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL: no window is made up for a row that holds none."""
    seen = _hours_ago(3)
    row = _observation(client, observed_at=seen.replace(tzinfo=None))
    assert row["event_start"] == row["event_end"] == _z(seen)
    bare = _observation(client, fingerprint="fp-bare")
    assert bare["event_start"] is None and bare["event_end"] is None


def test_a_catalog_hit_states_its_first_and_its_last_event(client: TestClient) -> None:
    """The adapter stores both times. The route sent the last one in both fields."""
    first, last = _hours_ago(4), _hours_ago(3)
    row = _observation(
        client,
        observed_at=last.replace(tzinfo=None),
        evidence_json={"first_seen": _z(first), "last_seen": _z(last)},
    )
    assert (row["event_start"], row["event_end"]) == (_z(first), _z(last))


@pytest.mark.parametrize("first", [None, "", "not a time"])
def test_a_catalog_hit_with_no_first_event_states_its_newest_event(
    client: TestClient, first: str | None
) -> None:
    """NEGATIVE CONTROL: half a window is no window."""
    last = _hours_ago(3)
    row = _observation(
        client,
        observed_at=last.replace(tzinfo=None),
        evidence_json={"first_seen": first, "last_seen": _z(last)},
    )
    assert row["event_start"] == row["event_end"] == _z(last)


def test_a_departure_does_not_state_the_read_window_of_its_query(client: TestClient) -> None:
    """NEGATIVE CONTROL: the query of a new port names the whole sweep, and no event time."""
    row = _observation(
        client,
        evidence_json={"baseline": {"dimension": "dest_port"}},
        rerun_query=f'@timestamp:["{_z(_hours_ago(24))}" TO "{_z(_hours_ago(0))}"]',
    )
    assert row["event_start"] is None and row["event_end"] is None
