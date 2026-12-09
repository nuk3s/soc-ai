"""One analytic shows one count for one question (lab round 2026-11-22, WI2).

One analytic read "97 hits · 56 unread · 42 machines", "15 observations · 3
leads", "15 shadow hits · 56 unread at any age", "70 observations · 38
entities" and "83 hits" on one day. The surfaces counted on two time columns,
``born_at`` and ``first_seen_at``, and some added unread rows of any age.

Every surface now reads three numbers by one rule (soc_ai.hunting.ledger):

- new: the hits first seen in the window;
- seen again: the hits first seen before the window and seen again in it;
- unread at any age: the shadow hits that nobody read.

Each count carries its window and its unit. The negative controls pin what
must not move: a hit first seen and last seen before the window is in neither
window count, and the self-healing hold keeps its own rule.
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

from tests.test_analytic_hits_console import _LOCAL, _SHIPPED, _hit, _shadow_analytic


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


def _seed(client: TestClient) -> dict[str, int]:
    """Five shadow hits of the local analytic, and two live hits of a shipped one."""
    _shadow_analytic(client)
    return {
        # New in 7 days, unread.
        "new_unread": _hit(client, first_seen_at=_ago(2), born_at=_ago(1)),
        # New in 7 days, read.
        "new_read": _hit(client, first_seen_at=_ago(72), born_at=_ago(72), read_at=_ago(70)),
        # First seen 20 days back, seen again 2 hours back, unread.
        "again_unread": _hit(client, first_seen_at=_ago(24 * 20), born_at=_ago(2)),
        # First seen 20 days back, last seen 10 days back, unread: in neither count.
        "old_unread": _hit(client, first_seen_at=_ago(24 * 20), born_at=_ago(24 * 10)),
        # First seen and last seen 40 days back, read: off every count.
        "old_read": _hit(
            client, first_seen_at=_ago(24 * 40), born_at=_ago(24 * 40), read_at=_ago(24 * 39)
        ),
        "live_new": _hit(
            client, spec_id=_SHIPPED, shadow=False, first_seen_at=_ago(3), born_at=_ago(3)
        ),
        "live_again": _hit(
            client, spec_id=_SHIPPED, shadow=False, first_seen_at=_ago(24 * 15), born_at=_ago(4)
        ),
    }


def _row(client: TestClient, analytic_id: str) -> dict[str, Any]:
    rows = client.get("/api/v1/analytics").json()["analytics"]
    found: dict[str, Any] = next(r for r in rows if r["id"] == analytic_id)
    return found


def _back(iso: str) -> timedelta:
    return datetime.now(UTC) - datetime.fromisoformat(iso.replace("Z", "+00:00"))


def test_the_analytics_row_states_the_three_counts_with_the_window_and_the_unit(
    client: TestClient,
) -> None:
    _seed(client)
    counts = _row(client, _LOCAL)["hit_counts"]
    assert counts["unit"] == "hit"
    assert (counts["new"], counts["seen_again"], counts["unread_any_age"]) == (2, 1, 3)
    assert abs(_back(counts["since"]) - timedelta(days=7)) < timedelta(minutes=1)
    assert counts["until"] is None
    live = _row(client, _SHIPPED)["hit_counts"]
    assert (live["new"], live["seen_again"], live["unread_any_age"]) == (1, 1, 0)


def test_the_hit_list_states_the_same_three_counts(client: TestClient) -> None:
    _seed(client)
    body = client.get("/api/v1/hunts/hits").json()
    window = body["window"]
    assert window["unit"] == "hit"
    # Two analytics: 2 + 1 new, 1 + 1 seen again, 3 unread at any age.
    assert (window["new"], window["seen_again"], window["unread_any_age"]) == (3, 2, 3)
    assert window["in_window"] == window["new"] + window["seen_again"]
    assert window["unread_any_age"] == body["counts"]["unread"]
    # The hit last seen 10 days back is on the list as an unread hit.
    assert window["older_unread"] == 1
    groups = {g["analytic_id"]: g for g in body["groups"]}
    assert (groups[_LOCAL]["new"], groups[_LOCAL]["seen_again"], groups[_LOCAL]["unread"]) == (
        2,
        1,
        3,
    )
    assert (groups[_SHIPPED]["new"], groups[_SHIPPED]["seen_again"]) == (1, 1)


def test_every_surface_agrees_on_one_window(client: TestClient) -> None:
    """The row of the Analytics tab and the hit list read one rule for 7 days."""
    _seed(client)
    hits = client.get("/api/v1/hunts/hits?days=7").json()
    groups = {g["analytic_id"]: g for g in hits["groups"]}
    for analytic_id in (_LOCAL, _SHIPPED):
        row = _row(client, analytic_id)["hit_counts"]
        assert (row["new"], row["seen_again"]) == (
            groups[analytic_id]["new"],
            groups[analytic_id]["seen_again"],
        ), analytic_id
    assert sum(g["new"] for g in hits["groups"]) == hits["window"]["new"]
    assert sum(g["seen_again"] for g in hits["groups"]) == hits["window"]["seen_again"]


def test_the_drawer_ledger_reads_the_rule_over_30_days(client: TestClient) -> None:
    _seed(client)
    body = client.get(f"/api/v1/analytics/{_LOCAL}").json()
    # Over 30 days four hits are new. The hit of 40 days is not.
    assert body["ledger"]["observations"] == 4
    assert body["ledger"]["seen_again"] == 0
    assert body["ledger"]["unit"] == "hit"
    assert body["hit_counts"]["new"] == 4
    assert abs(_back(body["hit_counts"]["since"]) - timedelta(days=30)) < timedelta(minutes=1)
    # The entities of the drawer add up to the count of new hits.
    assert sum(entry["count"] for entry in body["recent"]) == 4


def test_a_hit_seen_before_the_window_is_in_neither_window_count(client: TestClient) -> None:
    """NEGATIVE CONTROL. Unread at any age still counts it, the window counts do not."""
    _shadow_analytic(client)
    _hit(client, first_seen_at=_ago(24 * 20), born_at=_ago(24 * 10))
    counts = _row(client, _LOCAL)["hit_counts"]
    assert (counts["new"], counts["seen_again"], counts["unread_any_age"]) == (0, 0, 1)
    window = client.get("/api/v1/hunts/hits").json()["window"]
    assert (window["new"], window["seen_again"], window["older_unread"]) == (0, 0, 1)


def test_the_hold_keeps_its_own_rule(client: TestClient) -> None:
    """NEGATIVE CONTROL. The self-healing hold counts what it counted before."""
    from soc_ai.hunting.self_heal import count_hits

    _seed(client)
    now = datetime.now(UTC)

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await count_hits(db, _SHIPPED, since=now - timedelta(hours=24), until=now)

    # The hold counts the live hits written or refreshed in 24 hours: the new
    # hit and the hit seen again. The new count of 24 hours is 1.
    assert asyncio.run(go()) == 2
    day = client.get(
        "/api/v1/hunts/hits", params={"since": (now - timedelta(hours=24)).isoformat()}
    ).json()
    assert {g["analytic_id"]: g["new"] for g in day["groups"]}[_SHIPPED] == 1
