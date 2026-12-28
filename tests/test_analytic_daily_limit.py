"""The daily hit limit at an approval (lab round 2026-11-22, AN1).

On production the hold moved one analytic from live to shadow after each of
three approvals, after 12, 9 and 98 minutes. The limit of its file is 3, and
the analytic writes 1 to 9 new observations a day. The Approve control stated
no limit, and no control could change one.

The count rule of ``count_hits`` and its window stay as they are. The new part
is a limit the analyst sets at an approval, and the counts the API sends.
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
from soc_ai.hunting import self_heal
from soc_ai.main import create_app
from soc_ai.store import analytics as analytics_store
from soc_ai.store import grid_gaps
from soc_ai.store.models import AnalyticState, EntityObservation

from tests.test_analytic_self_heal import _ID, _T0, _db, _hits, _live, _local, _spec_text
from tests.test_self_heal_grid_gap import _gap, _rate_hits


async def _approve(db: Any, *, at: datetime, limit: int | None, by: str = "analyst2") -> None:
    await analytics_store.transition(
        db, _ID, to_status="live", by=by, why="read the hits", now=at, daily_limit=limit
    )


async def _shadow_then_live(db: Any, *, at: datetime, limit: int | None) -> None:
    """A demotion by soc-ai, then an approval."""
    await analytics_store.demote_to_shadow(
        db, _ID, reason="The analytic wrote 6 hits in 24 hours.", evidence=None, now=at
    )
    await _approve(db, at=at + timedelta(minutes=1), limit=limit)


# ── the store ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_the_approval_stores_the_limit_and_the_hand_that_set_it(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=9)
        versions = list(await analytics_store.versions(db, _ID))
        limits = await analytics_store.analyst_limits(db, [_ID])
    await engine.dispose()
    approval = versions[-1]
    assert approval.to_status == "live" and approval.who == "analyst2"
    assert analytics_store.daily_limit_of(approval) == 9
    assert approval.receipts_json["daily_limit"]["by"] == "analyst2"
    assert limits[_ID].value == 9 and limits[_ID].by == "analyst2"


@pytest.mark.asyncio
async def test_a_limit_on_any_move_but_an_approval_is_refused(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        with pytest.raises(ValueError, match="approval to live"):
            await analytics_store.transition(
                db, _ID, to_status="retired", by="analyst", why="noise", daily_limit=9
            )
        state = await db.get(AnalyticState, _ID)
    await engine.dispose()
    assert state is not None and state.status == "live"


@pytest.mark.asyncio
async def test_a_new_approval_with_no_limit_keeps_the_limit_in_force(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=9)
        await _shadow_then_live(db, at=_T0 + timedelta(hours=2), limit=None)
        limits = await analytics_store.analyst_limits(db, [_ID])
    await engine.dispose()
    assert limits[_ID].value == 9


@pytest.mark.asyncio
async def test_a_retirement_ends_the_limit_of_the_analyst(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=9)
        await analytics_store.transition(
            db, _ID, to_status="retired", by="analyst", why="rejected after review"
        )
        await analytics_store.transition(db, _ID, to_status="shadow", by="analyst", why="again")
        await _approve(db, at=_T0 + timedelta(hours=3), limit=None)
        limits = await analytics_store.analyst_limits(db, [_ID])
    await engine.dispose()
    assert _ID not in limits


def test_the_file_limit_wins_when_it_is_higher() -> None:
    raised = analytics_store.AnalystLimit(value=5, by="analyst", at=_T0)
    assert analytics_store.daily_limit_in_force(3, raised) == 5
    assert analytics_store.daily_limit_in_force(8, raised) == 8
    assert analytics_store.daily_limit_in_force(3, None) == 3


# ── the hold ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_the_hold_reads_the_limit_of_the_analyst(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=9)
        await _hits(db, 6, _T0 + timedelta(hours=5))
        result = await self_heal.run_self_heal(db, now=_T0 + timedelta(hours=6))
        state = await db.get(AnalyticState, _ID)
    await engine.dispose()
    assert _local(result.checked) == [_ID]
    assert result.demoted == []
    assert state is not None and state.status == "live"


@pytest.mark.asyncio
async def test_a_count_above_the_limit_of_the_analyst_still_demotes(
    settings_kratos: Settings,
) -> None:
    """Negative control: the raised limit is a limit."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=9)
        await _hits(db, 10, _T0 + timedelta(hours=5))
        result = await self_heal.run_self_heal(db, now=_T0 + timedelta(hours=6))
        demotion = list(await analytics_store.versions(db, _ID))[-1]
    await engine.dispose()
    assert [d.analytic_id for d in result.demoted] == [_ID]
    assert demotion.why == (
        "The analytic wrote 10 hits in 5 hours since its approval to live. "
        "Its daily hit limit is 9."
    )
    evidence = analytics_store.evidence_of(demotion)
    assert evidence is not None and evidence["breaches"][0]["budget"] == 9


@pytest.mark.asyncio
async def test_with_no_limit_of_the_analyst_the_rule_works_as_today(
    settings_kratos: Settings,
) -> None:
    """Negative control: the same six hits demote under the limit of the file."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=None)
        await _hits(db, 6, _T0 + timedelta(hours=5))
        result = await self_heal.run_self_heal(db, now=_T0 + timedelta(hours=6))
        demotion = list(await analytics_store.versions(db, _ID))[-1]
    await engine.dispose()
    assert [d.analytic_id for d in result.demoted] == [_ID]
    assert demotion.why is not None and demotion.why.endswith("Its daily hit limit is 3.")


@pytest.mark.asyncio
async def test_the_precision_floor_rule_is_unchanged_by_a_raised_limit(
    settings_kratos: Settings,
) -> None:
    """Negative control: the limit of the analyst moves the hit limit, never the floor."""
    from tests.test_analytic_self_heal import _clean

    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await _live(db, _spec_text(budget=3, floor=0.5))
        await _shadow_then_live(db, at=_T0 + timedelta(hours=1), limit=50)
        for n in range(5):
            await _clean(db, _T0 + timedelta(hours=2, minutes=n))
        result = await self_heal.run_self_heal(db, now=_T0 + timedelta(hours=6))
    await engine.dispose()
    [demotion] = result.demoted
    assert [b.rule for b in demotion.breaches] == [self_heal.RULE_PRECISION_FLOOR]


# ── the API ───────────────────────────────────────────────────────────────


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None, microsecond=0)


def _seed(client: TestClient, coro: Any) -> None:
    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await coro(db)

    asyncio.run(go())


def _held(client: TestClient, *, budget: int | None = 3) -> datetime:
    """A local analytic that soc-ai moved to shadow 2 hours ago, with hits over 7 days."""
    now = _now()

    async def go(db: Any) -> None:
        await _live(db, _spec_text(budget=budget), at=now - timedelta(days=8))
        # Day 0: 4 live rows. Day 2: 7 rows. Day 5: 2 shadow rows.
        await _hits(db, 4, now - timedelta(hours=3))
        await _hits(db, 7, now - timedelta(days=2, hours=1))
        await _hits(db, 2, now - timedelta(days=5), shadow=True)
        # A row older than the 7 days is out of every count.
        await _hits(db, 30, now - timedelta(days=8, hours=1))
        if budget is not None:
            await analytics_store.demote_to_shadow(
                db,
                _ID,
                reason="The analytic wrote 4 hits in 24 hours. Its daily hit limit is 3.",
                evidence=None,
                now=now - timedelta(hours=2),
            )
        else:
            await analytics_store.transition(
                db, _ID, to_status="retired", by="analyst", why="test the reinstate path"
            )
            await analytics_store.transition(db, _ID, to_status="shadow", by="analyst", why="again")

    _seed(client, go)
    return now


def test_the_detail_and_the_list_send_the_limit_and_the_counts(client: TestClient) -> None:
    _held(client)
    detail = client.get(f"/api/v1/analytics/{_ID}").json()
    assert detail["daily_limit"] == {
        "limit": 3,
        "file_limit": 3,
        "set_by": None,
        "set_at": None,
        "count_24h": 4,
        "largest_day_7d": 7,
    }
    assert detail["system_move_why"] == (
        "The analytic wrote 4 hits in 24 hours. Its daily hit limit is 3."
    )
    assert detail["system_move_at"] is not None
    row = next(a for a in client.get("/api/v1/analytics").json()["analytics"] if a["id"] == _ID)
    assert row["daily_limit"] == detail["daily_limit"]
    assert row["system_move_why"] == detail["system_move_why"]


def test_the_count_of_24_hours_follows_the_rule_of_the_hold(client: TestClient) -> None:
    """The 24 h count equals ``count_hits`` on live rows, a grid gap hit left out."""
    now = _now()

    async def go(db: Any) -> None:
        await _live(db, _spec_text(budget=3), at=now - timedelta(days=5))
        await _hits(db, 2, now - timedelta(hours=2))
        await _gap(db, now - timedelta(days=4), now - timedelta(hours=1))
        await _rate_hits(
            db,
            5,
            born=now - timedelta(minutes=50),
            start=now - timedelta(hours=24),
            end=now - timedelta(hours=1),
        )
        rule = await self_heal.count_hits(
            db,
            _ID,
            since=now - timedelta(hours=24),
            until=now,
            gaps=grid_gaps.windows_of(
                await grid_gaps.overlapping(db, since=now - timedelta(days=3), until=now),
                settle=grid_gaps.settle_of(client.app.state.settings),
                now=now,
            ),
        )
        assert rule == 2

    _seed(client, go)
    limit = client.get(f"/api/v1/analytics/{_ID}").json()["daily_limit"]
    assert limit["count_24h"] == 2


def test_an_approval_sets_a_higher_limit_and_the_api_names_the_analyst(
    client: TestClient,
) -> None:
    _held(client)
    res = client.post(
        f"/api/v1/analytics/{_ID}/status",
        json={"to": "live", "why": "the hits are real work", "daily_limit": 7},
    )
    assert res.status_code == 200, res.text
    detail = client.get(f"/api/v1/analytics/{_ID}").json()
    assert detail["status"] == "live"
    assert detail["daily_limit"]["limit"] == 7
    assert detail["daily_limit"]["file_limit"] == 3
    assert detail["daily_limit"]["set_by"]
    approval = detail["versions"][-1]
    assert approval["daily_limit"] == 7
    assert approval["who"] == detail["daily_limit"]["set_by"]


def test_a_limit_below_the_file_is_refused_and_nothing_moves(client: TestClient) -> None:
    _held(client)
    res = client.post(
        f"/api/v1/analytics/{_ID}/status",
        json={"to": "live", "why": "the hits are real work", "daily_limit": 2},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "daily_limit_below_file"
    assert res.json()["detail"]["hint"] == (
        "The definition of the analytic sets a daily hit limit of 3. Type 3 or more."
    )
    detail = client.get(f"/api/v1/analytics/{_ID}").json()
    assert detail["status"] == "shadow"
    assert detail["versions"][-1]["to_status"] == "shadow"


def test_a_limit_with_a_retirement_is_refused(client: TestClient) -> None:
    _held(client)
    res = client.post(
        f"/api/v1/analytics/{_ID}/status",
        json={"to": "retired", "why": "too much noise", "daily_limit": 9},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "daily_limit_needs_approval"
    assert res.json()["detail"]["hint"] == (
        "A daily hit limit is set with an approval to live. Select Approve to set it."
    )
    assert client.get(f"/api/v1/analytics/{_ID}").json()["status"] == "shadow"


def test_a_limit_on_an_analytic_with_no_limit_in_its_file_is_refused(
    client: TestClient,
) -> None:
    _held(client, budget=None)
    detail = client.get(f"/api/v1/analytics/{_ID}").json()
    assert detail["daily_limit"] is None
    res = client.post(
        f"/api/v1/analytics/{_ID}/status",
        json={"to": "live", "why": "the hits are real work", "daily_limit": 9},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "daily_limit_not_declared"
    assert res.json()["detail"]["hint"] == (
        "The definition of this analytic declares no daily hit limit. "
        "soc-ai does not move this analytic to shadow for its count."
    )
    # Control: the same approval with no limit goes through.
    ok = client.post(
        f"/api/v1/analytics/{_ID}/status", json={"to": "live", "why": "the hits are real work"}
    )
    assert ok.status_code == 200, ok.text


def test_an_approval_with_a_limit_keeps_its_receipts(client: TestClient) -> None:
    now = _held(client)

    async def receipt(db: Any) -> None:
        db.add(
            EntityObservation(
                entity_kind="host",
                entity_key="10.20.30.5",
                kind="catalog_match",
                spec_id=_ID,
                fingerprint="fp-receipt",
                birth_weight=0.5,
                born_at=now - timedelta(minutes=30),
                first_seen_at=now - timedelta(minutes=30),
                occurrences=1,
                source="catalog",
                shadow=True,
                evidence_json={"receipts": {"complete": True, "documents": 1}},
            )
        )
        await db.commit()

    _seed(client, receipt)
    res = client.post(
        f"/api/v1/analytics/{_ID}/status",
        json={"to": "live", "why": "the hits are real work", "daily_limit": 7},
    )
    assert res.status_code == 200, res.text
    approval = client.get(f"/api/v1/analytics/{_ID}").json()["versions"][-1]
    assert approval["has_receipts"] is True
    assert approval["daily_limit"] == 7


def test_the_hit_group_states_the_hold(client: TestClient) -> None:
    _held(client)
    body = client.get("/api/v1/hunts/hits?filter=all").json()
    [group] = [g for g in body["groups"] if g["analytic_id"] == _ID]
    assert group["analytic_status"] == "shadow"
    assert group["held_by_system"] == (
        "The analytic wrote 4 hits in 24 hours. Its daily hit limit is 3."
    )
