"""The hour of a baseline states its zone (owner decision 2026-11-24).

The baseline follows the local hour of the week, in the zone of the setting
``so_timezone``. A sentence keeps that local hour and always states the zone,
in one form: "Saturday 13:00 EST". The walk of 2026-11-23 (P2) read "The
connection rate on Tuesday 07:00 is 313 per hour" under "Times in UTC", and
the hour was 5 hours from UTC. The off-hours sentence read "Active around
04:00 UTC" for a local hour.

A sentence that an older build stored has no zone, or the false label UTC. The
store keeps no zone and no history of the setting, so the read cannot know the
zone of the writer. The read states "in the local time of the analytic" for
that hour, and writes nothing to the row.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.hunting.weight import Kind
from soc_ai.hunting.wording import LOCAL_TIME, local_hour, phrase, reword_legacy_summary

# A Saturday, 18:00 UTC. New York is 5 hours behind in November.
_SATURDAY = datetime(2026, 11, 21, 18, 0, tzinfo=UTC)


# --- The one form -------------------------------------------------------------


@pytest.mark.parametrize(
    ("tz", "label"),
    [
        ("America/New_York", "Saturday 13:00 EST"),
        ("Europe/Berlin", "Saturday 19:00 CET"),
        ("UTC", "Saturday 18:00 UTC"),
        # A zone the store does not know reads as UTC, as the buckets do.
        ("Not/A_Zone", "Saturday 18:00 UTC"),
    ],
)
def test_the_label_follows_the_setting(tz: str, label: str) -> None:
    assert local_hour(_SATURDAY, tz) == label


def test_the_label_names_the_zone_of_its_date() -> None:
    july = datetime(2026, 7, 18, 18, 0, tzinfo=UTC)
    assert local_hour(july, "America/New_York") == "Saturday 14:00 EDT"


def test_the_hour_of_the_day_has_the_same_form_with_no_weekday() -> None:
    assert local_hour(_SATURDAY, "America/New_York", weekday=False) == "13:00 EST"
    assert local_hour(_SATURDAY, "UTC", weekday=False) == "18:00 UTC"


def test_an_off_hours_departure_with_no_label_states_the_local_time() -> None:
    """A departure from an older evaluator holds no label. The words say whose
    clock the hour is on, and they do not claim UTC."""
    departure = SimpleNamespace(dimension="active_hours", member="3", observed_count=7)
    text = phrase(Kind.OFF_HOURS, departure)
    assert text.startswith(f"active around 03:00 {LOCAL_TIME}. ")
    assert "UTC" not in text


def test_an_off_hours_departure_with_a_label_states_its_zone() -> None:
    departure = SimpleNamespace(
        dimension="active_hours", member="3", observed_count=7, peak_label="03:00 EST"
    )
    assert phrase(Kind.OFF_HOURS, departure).startswith("active around 03:00 EST. ")


# --- Stored sentences, at read time -------------------------------------------


_OLD_RATE = (
    "The connection rate on Tuesday 07:00 is 313 per hour. The baseline expects 0.5 per "
    "hour at that hour of the week. That is 626.0 times the expected rate. The departure "
    "lasted 2 hours. The baseline holds 1 value over 30 days."
)


def test_an_old_rate_sentence_states_the_local_time_of_the_analytic() -> None:
    assert reword_legacy_summary(_OLD_RATE) == _OLD_RATE.replace(
        "on Tuesday 07:00 is", f"on Tuesday 07:00 {LOCAL_TIME} is"
    )


def test_a_rate_sentence_with_a_zone_is_not_changed() -> None:
    """Negative control: a new sentence names its zone. The read leaves it, and a
    second pass over the read text changes nothing either."""
    new = _OLD_RATE.replace("Tuesday 07:00", "Saturday 13:00 EST")
    assert reword_legacy_summary(new) == new
    once = reword_legacy_summary(_OLD_RATE)
    assert reword_legacy_summary(once) == once
    assert once is not None
    assert once.count(LOCAL_TIME) == 1


@pytest.mark.parametrize(
    "text",
    [
        # Event times in UTC.
        "Beacon from 192.0.2.10 between 04:00 and 05:00 UTC on 2026-10-05.",
        "Events 2026-11-17 12:00 to 14:00 UTC.",
        "Logon of casey at 03:00 UTC. The baseline holds 4 values over 30 days.",
        # Other analytic types, with no hour of the week.
        "New DNS name for this host: a.example.test. 3 documents in the last 24 h",
        "The connection rate during off-hours is 129 per hour. The median is 13 per hour. "
        "That is 9.9 times the median",
        "The host log of mainsrv fell to 0 documents in 3 hours. The baseline expects 412 "
        "in those hours.",
    ],
)
def test_a_sentence_with_no_baseline_hour_is_not_touched(text: str) -> None:
    assert reword_legacy_summary(text, observed_at=_SATURDAY) == text


_OLD_OFF_HOURS = (
    "active around 03:00 UTC. This host is not normally active then. The sweep counted 7 "
    "events. The baseline holds 9 values over 30 days."
)


def test_an_old_off_hours_sentence_drops_a_false_utc() -> None:
    """The older writer named every local hour UTC. The row stores the time of
    its newest document. 08:15 UTC is not in the hour 03:00 UTC, so the label
    was false, and the hour reads in the local time of the analytic."""
    observed = datetime(2026, 11, 17, 8, 15, tzinfo=UTC)
    assert reword_legacy_summary(_OLD_OFF_HOURS, observed_at=observed) == (
        f"Active around 03:00 {LOCAL_TIME}. This host is not normally active then. "
        "The sweep counted 7 events. The baseline holds 9 values over 30 days."
    )


def test_an_old_off_hours_sentence_keeps_a_utc_that_its_row_proves() -> None:
    """Negative control: with the setting at UTC the label was true. The
    newest document falls in the hour 03:00 UTC, and the read keeps UTC."""
    observed = datetime(2026, 11, 17, 3, 15)  # the store keeps a naive UTC time
    assert reword_legacy_summary(_OLD_OFF_HOURS, observed_at=observed) == (
        "Active" + _OLD_OFF_HOURS.removeprefix("active")
    )


def test_an_old_off_hours_sentence_with_no_event_time_claims_no_zone() -> None:
    assert reword_legacy_summary(_OLD_OFF_HOURS) == (
        f"Active around 03:00 {LOCAL_TIME}" + _OLD_OFF_HOURS.removeprefix("active around 03:00 UTC")
    )


def test_the_older_comma_form_drops_a_false_utc_too() -> None:
    old = "active around 01:00 UTC, outside the hours this host is normally active"
    observed = datetime(2026, 9, 10, 6, 40, tzinfo=UTC)
    assert reword_legacy_summary(old, observed_at=observed) == (
        f"Active around 01:00 {LOCAL_TIME}, outside the hours this host is normally active"
    )


@pytest.mark.parametrize("zone", ["EST", "CET", "-05"])
def test_an_off_hours_sentence_with_a_zone_is_not_changed(zone: str) -> None:
    new = f"Active around 03:00 {zone}. This host is not normally active then."
    assert reword_legacy_summary(new, observed_at=_SATURDAY) == new
    assert reword_legacy_summary(new) == new


def test_the_oldest_hour_form_states_the_local_time() -> None:
    oldest = "active at hour 23 \u2014 outside this entity's measured hours (7 events)"
    assert reword_legacy_summary(oldest) == (
        f"Active around 23:00 {LOCAL_TIME}. This host is not normally active then (7 events)"
    )


# --- The surfaces ---------------------------------------------------------------


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    from soc_ai.main import create_app

    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app()) as test_client,
    ):
        yield test_client


def _seed(client: TestClient, *, utc_true: bool) -> int:
    """One lead on one host: an old rate sentence and an old off-hours sentence.

    ``utc_true`` names the UTC hour of the event in the off-hours sentence, as
    the older writer did with the setting at UTC. Else the sentence names the
    New York hour of the event UTC, a false label.
    """
    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation

    now = datetime.now(UTC) - timedelta(hours=1)
    event = now - timedelta(hours=2)
    hour = event.hour if utc_true else (event - timedelta(hours=5)).hour
    off_hours = f"active around {hour:02d}:00 UTC. This host is not normally active then. "
    off_hours += "The sweep counted 7 events"
    host = "192.0.2.61" if utc_true else "192.0.2.62"

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key=host,
                kind=Kind.ABOVE_BASELINE,
                spec_id="profile-connection-rate-spiked",
                fingerprint=content_fingerprint("connection_rate", "work"),
                summary=_OLD_RATE,
                evidence={"sample_ids": ["zone-doc-1"]},
                observed_at=event,
                now=now,
            )
            await record_observation(
                db,
                entity_kind="host",
                entity_key=host,
                kind=Kind.OFF_HOURS,
                spec_id="profile-activity-outside-measured-hours",
                fingerprint=content_fingerprint("active_hours", str(hour)),
                summary=off_hours,
                evidence={"sample_ids": ["zone-doc-2"]},
                observed_at=event,
                now=now,
            )
            outcome = await form_leads(db, entity_keys=[("host", host)], now=now, threshold=0.5)
            return outcome.formed[0]

    return asyncio.run(go())


def _surfaces(client: TestClient, lead_id: int, host: str) -> list[dict[str, str]]:
    """The sentences of the lead page, the Leads tab, the host page and the
    Analytics tab hits, each by observation type."""
    page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    strip = next(
        lead for lead in client.get("/api/v1/leads?status=all").json() if lead["id"] == lead_id
    )
    on_host = client.get(f"/api/v1/hunts/observations?entity={host}&days=7").json()
    hits = client.get("/api/v1/hunts/hits?days=7").json()
    kinds = {
        "profile-connection-rate-spiked": "above_baseline",
        "profile-activity-outside-measured-hours": "off_hours",
    }
    hit_rows = {
        kinds[str(h["analytic_id"])]: str(h["summary"])
        for h in hits["hits"]
        if h["entity_key"] == host
    }
    lists = (page["observations"], strip["observations"], on_host["observations"])
    return [{str(o["kind"]): str(o["summary"]) for o in rows} for rows in lists] + [hit_rows]


def test_each_surface_states_the_local_time_of_an_old_hour(client: TestClient) -> None:
    """One sentence on every surface. The rate hour and the false UTC hour read
    in the local time of the analytic."""
    lead_id = _seed(client, utc_true=False)
    for said in _surfaces(client, lead_id, "192.0.2.62"):
        assert f"on Tuesday 07:00 {LOCAL_TIME} is 313 per hour" in said["above_baseline"]
        assert re.match(rf"Active around \d\d:00 {LOCAL_TIME}\. ", said["off_hours"])
        assert "UTC" not in said["off_hours"]


def test_each_surface_keeps_a_utc_hour_that_its_row_proves(client: TestClient) -> None:
    """Negative control: each route reads the event time of the row. A UTC
    label that the event time proves stays on every surface."""
    lead_id = _seed(client, utc_true=True)
    for said in _surfaces(client, lead_id, "192.0.2.61"):
        assert re.match(r"Active around \d\d:00 UTC\. This host", said["off_hours"])
        assert LOCAL_TIME not in said["off_hours"]


# --- The hunt and the chat read the words of today (review 2026-11-25) --------


def _stored(summary: str) -> Any:
    """A stored observation of an older build: 08:20 UTC is 03:20 in New York."""
    from soc_ai.store.models import EntityObservation

    return EntityObservation(
        id=1,
        kind="off_hours",
        summary=summary,
        observed_at=datetime(2026, 11, 17, 8, 20, tzinfo=UTC),
        evidence_json={},
        document_ids=[],
        entity_kind="host",
        entity_key="192.0.2.9",
    )


_OLD_ROW_TEXT = (
    "active around 03:00 UTC. This host is not normally active then. The sweep counted 5 events."
)


def test_the_objective_of_a_lead_hunt_states_the_local_time_for_an_older_row() -> None:
    """The lead page read "03:00 in the local time of the analytic" and the
    objective of the hunt read "03:00 UTC" for one row. The model then
    searched an hour that is 5 hours from the event."""
    from soc_ai.store import leads as leads_store

    lead = SimpleNamespace(id=7, entities_json=[["host", "192.0.2.9"]], kinds_json=["off_hours"])
    objective = leads_store.objective_for(lead, [_stored(_OLD_ROW_TEXT)])
    assert "03:00 UTC" not in objective
    assert f"03:00 {LOCAL_TIME}" in objective
    evidence = leads_store.evidence_block_for([_stored(_OLD_ROW_TEXT)])
    assert "03:00 UTC" not in evidence


def test_the_objective_keeps_a_sentence_of_today() -> None:
    """NEGATIVE CONTROL: a sentence with its zone reaches the hunt as stored."""
    from soc_ai.store import leads as leads_store

    lead = SimpleNamespace(id=7, entities_json=[["host", "192.0.2.9"]], kinds_json=["off_hours"])
    today = "Active around 03:00 EST. This host is not normally active then."
    assert today in leads_store.objective_for(lead, [_stored(today)])
