"""The span that a document of a lead or of a hunt can come from.

Round 3 of review 2026-12-12. The lead page sent the time of an observation
as one point, and the hunt page sent the start of the hunt. On the range the
documents of lead 7 lay 28 h and 49.5 h before the time of their observation,
so the near window of one day missed them. :mod:`soc_ai.store.document_spans`
gives the span that the cited documents can come from.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.id_lookup import Span
from soc_ai.store import document_spans
from soc_ai.store.models import EntityObservation, Hunt, HuntEvent, Lead

from tests.test_rule_decision_selection import maker_for, seed_fp

T = datetime(2026, 10, 23, 17, 27, 41, tzinfo=UTC)
NAIVE_T = T.replace(tzinfo=None)


def _row(**fields: Any) -> EntityObservation:
    born = fields.pop("born_at", NAIVE_T + timedelta(minutes=30))
    return EntityObservation(
        entity_kind="host",
        entity_key="10.1.10.254",
        kind="above_baseline",
        spec_id="profile-connection-rate-spiked",
        fingerprint=fields.pop("fingerprint", "fp-1"),
        birth_weight=0.8,
        born_at=born,
        first_seen_at=fields.pop("first_seen_at", born),
        occurrences=fields.pop("occurrences", 1),
        source="profile",
        **fields,
    )


_RERUN = 'source.ip:"10.1.10.254" AND @timestamp:["2026-10-23T16:00:00Z" TO "2026-10-23T18:00:00Z"]'


def test_one_sighting_spans_its_event_window() -> None:
    row = _row(observed_at=NAIVE_T, rerun_query=_RERUN)
    assert document_spans.observation_span(row) == Span(
        datetime(2026, 10, 23, 16, 0, tzinfo=UTC), datetime(2026, 10, 23, 18, 0, tzinfo=UTC)
    )


def test_one_sighting_with_no_event_window_spans_one_sweep_before_its_newest_document() -> None:
    row = _row(observed_at=NAIVE_T)
    assert document_spans.observation_span(row) == Span(T - timedelta(days=1), T)


def test_an_analytic_hit_spans_its_first_and_its_last_document() -> None:
    row = _row(
        observed_at=NAIVE_T,
        evidence_json={"first_seen": "2026-10-23T09:00:00Z", "last_seen": "2026-10-23T17:27:41Z"},
    )
    assert document_spans.observation_span(row) == Span(datetime(2026, 10, 23, 9, 0, tzinfo=UTC), T)


def test_a_row_seen_on_more_sweeps_spans_back_to_its_first_sighting() -> None:
    """Lead 7: seen on 13 sweeps. A repeat keeps the ids of the earlier sightings."""
    first = NAIVE_T - timedelta(days=36)
    row = _row(observed_at=NAIVE_T, rerun_query=_RERUN, occurrences=13, first_seen_at=first)
    span = document_spans.observation_span(row)
    assert span == Span(T - timedelta(days=37), datetime(2026, 10, 23, 18, 0, tzinfo=UTC))
    # The two documents that the 1 day window missed lie inside the span.
    for at in (
        datetime(2026, 10, 22, 13, 37, tzinfo=UTC),
        datetime(2026, 10, 21, 15, 54, tzinfo=UTC),
    ):
        assert span is not None and span.start <= at <= span.end


def test_a_row_with_no_document_time_spans_one_sweep_before_its_record_time() -> None:
    row = _row(observed_at=None, born_at=NAIVE_T)
    assert document_spans.observation_span(row) == Span(T - timedelta(days=1), T)


def test_the_ids_of_an_observation_come_from_its_column_and_its_evidence() -> None:
    row = _row(document_ids=["a", "b"], evidence_json={"alert_id": "c", "sample_ids": ["b", "d"]})
    assert document_spans.observation_ids(row) == ["a", "b", "c", "d"]


@pytest.mark.parametrize(
    ("args", "window"),
    [
        ({}, timedelta(days=1)),
        ({"query": "x", "time_range_minutes": 4320}, timedelta(days=3)),
        ('{"time_range_minutes": 10080}', timedelta(days=7)),
        ({"lookback_days": 400}, timedelta(days=90)),
        ({"time_range_minutes": 10**30}, timedelta(days=90)),
        ({"time_range_minutes": True}, timedelta(days=1)),
        ({"window_minutes": 60}, timedelta(days=1)),
    ],
)
def test_the_query_window_of_a_hunt_is_the_widest_window_of_its_trace(
    args: Any, window: timedelta
) -> None:
    payloads = [{"tool_name": "t_query_events_oql", "args": args}, {"tool_name": "t_x"}]
    assert document_spans.query_window(payloads) == window


async def _hunt(maker: Any, *, lead_id: int | None = None, minutes: int | None = None) -> Hunt:
    async with maker() as db:
        hunt = Hunt(
            id="01M83R0AYD7HKYZBXVM0DKGV6X",
            objective="Find the beacon.",
            kind="lead" if lead_id else "chat",
            status="complete",
            lead_id=lead_id,
            created_at=datetime(2026, 11, 23, 8, 22, 50),
            finished_at=datetime(2026, 11, 23, 8, 40, 0),
        )
        db.add(hunt)
        if minutes is not None:
            db.add(
                HuntEvent(
                    hunt_id=hunt.id,
                    sequence=1,
                    kind="tool_call",
                    payload={
                        "tool_name": "t_query_events_oql",
                        "args": {"time_range_minutes": minutes},
                    },
                )
            )
        await db.commit()
        return hunt


@pytest.mark.asyncio
async def test_a_hunt_spans_its_query_window_before_its_start_to_its_end(
    settings_kratos: Settings,
) -> None:
    maker = await maker_for(settings_kratos)
    hunt = await _hunt(maker, minutes=4320)
    async with maker() as db:
        span = await document_spans.hunt_span(db, hunt)
    assert span == Span(
        datetime(2026, 11, 20, 8, 22, 50, tzinfo=UTC), datetime(2026, 11, 23, 8, 40, tzinfo=UTC)
    )


@pytest.mark.asyncio
async def test_a_cited_id_takes_its_store_time_then_its_observation_then_the_hunt(
    settings_kratos: Settings,
) -> None:
    """Hunt 01M83R0A cites treNCaEBEsMU7Xw70LSY, which the store times at 2026-10-05."""
    maker = await maker_for(settings_kratos)
    await seed_fp(
        maker, "treNCaEBEsMU7Xw70LSY", report_extra={"event_time": "2026-10-05T00:53:55Z"}
    )
    async with maker() as db:
        lead = Lead(status="hunting", entities_json=[["host", "10.1.10.254"]], kinds_json=[])
        db.add(lead)
        await db.commit()
        lead_id = int(lead.id)
        db.add(_row(observed_at=NAIVE_T, document_ids=["ev-lead"], lead_id=lead_id))
        await db.commit()
    hunt = await _hunt(maker, lead_id=lead_id)
    async with maker() as db:
        cited = await document_spans.cited_spans(
            db, ["treNCaEBEsMU7Xw70LSY", "ev-lead", "ev-hunt"], hunt=hunt
        )
    spans, hints = cited.of(["treNCaEBEsMU7Xw70LSY", "ev-lead", "ev-hunt"])
    stored = datetime(2026, 10, 5, 0, 53, 55, tzinfo=UTC)
    assert spans["treNCaEBEsMU7Xw70LSY"] == Span(stored, stored)
    assert spans["ev-lead"] == Span(T - timedelta(days=1), T)
    assert spans["ev-hunt"] == Span(
        datetime(2026, 11, 22, 8, 22, 50, tzinfo=UTC), datetime(2026, 11, 23, 8, 40, tzinfo=UTC)
    )
    # The store time is the time of the document itself, so it is no hint.
    assert hints == {"ev-lead", "ev-hunt"}
