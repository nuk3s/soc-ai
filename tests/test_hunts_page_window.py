"""The time filter of the Hunts page scopes each block (lab round 2026-11-22, WI1).

The hit list read a fixed 7 days and the lead tabs read every age, while the
page filter scoped the hunt list alone. ``GET /hunts/hits`` now takes the
window of the page as ``since`` and ``until``. ``GET /leads`` and
``GET /leads/count`` take the same window on the newest observation of each
lead. The negative controls pin what must not move: the default window of the
hit list, the unread shadow hits at any age, and a lead that the window must
leave out although its formation time is inside it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_analytic_hits_console import _SHIPPED, _hit, _shadow_analytic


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


def _ago(hours: float) -> datetime:
    """A stored time that many hours back from now. Relative, so no window rots."""
    return (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)


def _wire(hours: float) -> str:
    """The same time as the console sends it: ISO with the zone."""
    return (datetime.now(UTC) - timedelta(hours=hours)).isoformat()


def _hits(client: TestClient, **params: Any) -> dict[str, Any]:
    res = client.get("/api/v1/hunts/hits", params=params)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


# ---------------------------------------------------------------------------
# The hit list
# ---------------------------------------------------------------------------


def _seed_hits(client: TestClient) -> dict[str, int]:
    _shadow_analytic(client)
    return {
        "live_2h": _hit(client, spec_id=_SHIPPED, shadow=False, born_at=_ago(2)),
        "live_3d": _hit(client, spec_id=_SHIPPED, shadow=False, born_at=_ago(72)),
        "unread_10d": _hit(client, born_at=_ago(240)),
    }


def test_the_hit_list_reads_the_window_of_the_page(client: TestClient) -> None:
    ids = _seed_hits(client)
    day = _hits(client, since=_wire(24))
    listed = {h["id"] for h in day["hits"]}
    # The live hit of 3 days is outside the last 24 hours.
    assert ids["live_2h"] in listed
    assert ids["live_3d"] not in listed
    assert day["window"]["in_window"] == 1
    assert day["window"]["days"] == 1
    assert day["window"]["until"] is None
    assert abs(datetime.fromisoformat(day["window"]["since"]) - datetime.now(UTC)) < timedelta(
        hours=24, minutes=1
    )
    week = _hits(client, since=_wire(24 * 7))
    assert {ids["live_2h"], ids["live_3d"]} <= {h["id"] for h in week["hits"]}
    assert week["window"]["in_window"] == 2


def test_an_unread_shadow_hit_stays_on_the_list_at_any_age(client: TestClient) -> None:
    """NEGATIVE CONTROL. The page window does not hide a hit that Needs you counts."""
    ids = _seed_hits(client)
    day = _hits(client, since=_wire(24))
    assert ids["unread_10d"] in {h["id"] for h in day["hits"]}
    assert day["window"]["older_unread"] == 1
    assert day["counts"]["unread"] == 1


def test_a_past_window_has_an_end(client: TestClient) -> None:
    """A custom window from 4 days back to 2 days back holds the hit of 3 days only."""
    ids = _seed_hits(client)
    body = _hits(client, since=_wire(96), until=_wire(48))
    live = {h["id"] for h in body["hits"] if not h["recorded_in_shadow"]}
    assert live == {ids["live_3d"]}
    assert body["window"]["in_window"] == 1
    assert body["window"]["until"] is not None
    # The unread hit of 10 days is outside this window too, and the list holds it.
    assert body["window"]["older_unread"] == 1


def test_a_window_that_ends_before_it_starts_is_refused(client: TestClient) -> None:
    res = client.get("/api/v1/hunts/hits", params={"since": _wire(1), "until": _wire(5)})
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_window"


def test_a_window_past_the_ceiling_starts_30_days_before_its_end(client: TestClient) -> None:
    body = _hits(client, since=_wire(24 * 90))
    start = datetime.fromisoformat(body["window"]["since"])
    assert abs(datetime.now(UTC) - start - timedelta(days=30)) < timedelta(minutes=1)
    assert body["window"]["days"] == 30


def test_no_since_keeps_the_days_parameter(client: TestClient) -> None:
    """NEGATIVE CONTROL. A caller that sends no window reads the old 7 days."""
    ids = _seed_hits(client)
    body = _hits(client)
    assert body["window"]["days"] == 7
    assert {ids["live_2h"], ids["live_3d"]} <= {h["id"] for h in body["hits"]}
    start = datetime.fromisoformat(body["window"]["since"])
    assert abs(datetime.now(UTC) - start - timedelta(days=7)) < timedelta(minutes=1)


# ---------------------------------------------------------------------------
# The leads
# ---------------------------------------------------------------------------


def _lead(
    client: TestClient,
    *,
    status: str,
    formed_hours: float,
    seen_hours: float | None,
    dismissed_reason: str | None = None,
    dismissed_hours: float | None = None,
) -> int:
    """One lead, formed that many hours back, with one observation last seen then."""
    from soc_ai.store.models import EntityObservation, Lead

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            lead = Lead(
                status=status,
                entities_json=[["host", "192.0.2.10"]],
                kinds_json=["catalog_match"],
                formed_at=_ago(formed_hours),
                shadow=False,
                dismissed_reason=dismissed_reason,
                dismissed_at=_ago(dismissed_hours) if dismissed_hours is not None else None,
            )
            db.add(lead)
            await db.flush()
            if seen_hours is not None:
                db.add(
                    EntityObservation(
                        entity_kind="host",
                        entity_key="192.0.2.10",
                        kind="catalog_match",
                        spec_id=_SHIPPED,
                        fingerprint=f"lead-{lead.id}",
                        birth_weight=0.7,
                        born_at=_ago(seen_hours),
                        first_seen_at=_ago(max(seen_hours, formed_hours)),
                        source="catalog",
                        lead_id=lead.id,
                    )
                )
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def _seed_leads(client: TestClient) -> dict[str, int]:
    return {
        # Closed, last seen 2 days back.
        "closed_recent": _lead(
            client, status="dismissed", formed_hours=24 * 5, seen_hours=48, dismissed_reason="other"
        ),
        # Closed, formed 40 days back, and its observation was seen again an hour ago.
        "closed_seen_again": _lead(
            client, status="dismissed", formed_hours=24 * 40, seen_hours=1, dismissed_reason="other"
        ),
        # Closed, formed 2 days back from an observation last seen 20 days back.
        "closed_stale": _lead(
            client,
            status="dismissed",
            formed_hours=48,
            seen_hours=24 * 20,
            dismissed_reason="other",
        ),
        # Closed, with no observation row: it reads its formation time, 30 days back.
        "closed_bare": _lead(
            client,
            status="dismissed",
            formed_hours=24 * 30,
            seen_hours=None,
            dismissed_reason="other",
        ),
        # Open, last seen 30 days back.
        "open_old": _lead(client, status="open", formed_hours=24 * 30, seen_hours=24 * 30),
    }


def _ids(client: TestClient, **params: Any) -> set[int]:
    res = client.get("/api/v1/leads", params=params)
    assert res.status_code == 200, res.text
    return {int(row["id"]) for row in res.json()}


def _count(client: TestClient, **params: Any) -> dict[str, Any]:
    res = client.get("/api/v1/leads/count", params=params)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_the_closed_tab_reads_the_newest_observation_of_each_lead(client: TestClient) -> None:
    ids = _seed_leads(client)
    week = _wire(24 * 7)
    assert _ids(client, status="closed", since=week) == {
        ids["closed_recent"],
        ids["closed_seen_again"],
    }
    count = _count(client, status="closed", since=week)
    assert count["total"] == 2
    assert count["since"] is not None
    assert count["until"] is None


def test_a_lead_formed_in_the_window_from_old_observations_stays_out(client: TestClient) -> None:
    """NEGATIVE CONTROL. The window reads the newest observation, not the formation time."""
    ids = _seed_leads(client)
    assert ids["closed_stale"] not in _ids(client, status="closed", since=_wire(24 * 7))
    # A lead with no observation row reads its formation time.
    assert ids["closed_bare"] not in _ids(client, status="closed", since=_wire(24 * 7))
    assert ids["closed_bare"] in _ids(client, status="closed", since=_wire(24 * 31))


def test_a_lead_dismissed_in_the_window_shows_on_the_closed_tab(client: TestClient) -> None:
    """An analyst dismissed a lead whose observations are old. The Closed tab
    of the week lists it, and the count agrees (review 2026-12-05, hunt-3)."""
    ids = _seed_leads(client)
    fresh = _lead(
        client,
        status="dismissed",
        formed_hours=24 * 60,
        seen_hours=24 * 60,
        dismissed_reason="lab_host",
        dismissed_hours=0.1,
    )
    week = _wire(24 * 7)
    assert _ids(client, status="closed", since=week) == {
        ids["closed_recent"],
        ids["closed_seen_again"],
        fresh,
    }
    assert _count(client, status="closed", since=week)["total"] == 3
    counts = client.get("/api/v1/leads/counts", params={"since": week})
    assert counts.status_code == 200, counts.text
    assert counts.json()["counts"]["closed"]["total"] == 3
    # NEGATIVE CONTROL. A window that ends before the dismissal leaves it out.
    assert fresh not in _ids(client, status="closed", since=_wire(24 * 7), until=_wire(24))


def test_an_open_lead_with_a_dismissal_time_keeps_the_rule_of_the_newest_observation(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL. A reopened lead keeps no stale dismissal time in the
    window: only a dismissed lead reads it."""
    fresh = _lead(
        client,
        status="open",
        formed_hours=24 * 60,
        seen_hours=24 * 60,
        dismissed_hours=0.1,
    )
    assert fresh not in _ids(client, status="all", since=_wire(24 * 7))


def test_the_all_tab_takes_the_window_and_an_end(client: TestClient) -> None:
    ids = _seed_leads(client)
    assert _ids(client, status="all", since=_wire(24 * 7)) == {
        ids["closed_recent"],
        ids["closed_seen_again"],
    }
    # From 4 days back to 1 day back: the lead last seen 2 days back only.
    assert _ids(client, status="all", since=_wire(96), until=_wire(24)) == {ids["closed_recent"]}
    count = _count(client, status="all", since=_wire(96), until=_wire(24))
    assert count["total"] == 1
    assert count["until"] is not None


def test_the_entity_filter_takes_the_window(client: TestClient) -> None:
    ids = _seed_leads(client)
    found = _ids(client, status="closed", entity="192.0.2.10", since=_wire(24 * 7))
    assert found == {ids["closed_recent"], ids["closed_seen_again"]}
    assert _count(client, status="closed", entity="192.0.2.10", since=_wire(24 * 7))["total"] == 2


def test_no_window_reads_every_age(client: TestClient) -> None:
    """NEGATIVE CONTROL. The tabs of open work send no window, and keep the old lead."""
    ids = _seed_leads(client)
    assert ids["open_old"] in _ids(client, status="open")
    count = _count(client, status="all")
    assert count["total"] == 5
    assert (count["since"], count["until"]) == (None, None)


def test_a_lead_window_that_ends_before_it_starts_is_refused(client: TestClient) -> None:
    res = client.get("/api/v1/leads/count", params={"since": _wire(1), "until": _wire(5)})
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_window"
