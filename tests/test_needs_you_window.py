"""The time filter of Needs you (bulk plan, decisions 45 and 46).

``GET /needs-you/items`` takes ``since``, ``until``, ``type``, ``reason``,
``limit``, ``offset`` and ``archived``. ``matching`` and ``counts_by_type``
count the items under the filter, and ``total`` stays the whole queue. A rule
item counts only its open false positives in the window, and a rule with none
in the window is no item.

Each count under a window is checked against a direct query of the store,
the readers of the Investigations list and of the rule decisions. The
negative controls: a rule whose false positives are all of last week is
absent under "older than 30 days", an investigation of last week is absent,
and a reason filter leaves out every item that is no rule. The grid is a
fake, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_meta
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
from soc_ai.config import Settings
from soc_ai.store import archive as archive_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store import notification_states
from soc_ai.store.auth import utcnow
from soc_ai.store.models import CampaignChange, Investigation
from soc_ai.webui import rule_decisions as rd
from sqlalchemy import select, update

from tests.test_campaign_facts import LEASED, OUTSIDE, seed_hosts, seed_run
from tests.test_needs_you_items_facts import _context, _escalate
from tests.test_rule_bulk_handler import seed as seed_fp
from tests.test_rule_decision_api import _client

RULE_OLD = "ET WINDOW rule-old"
RULE_MIXED = "ET WINDOW rule-mixed"
RULE_NEW = "ET WINDOW rule-new"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def run(client: TestClient, work: Any) -> Any:
    return asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def seed_waiting(client: TestClient, alert_id: str, *, days_ago: float) -> str:
    """One investigation that needs more info, with its event ``days_ago`` back."""

    async def work(maker: Any) -> str:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert_id, started_by="seed", rule_name=f"ET WAIT {alert_id}"
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(
                    status="complete",
                    verdict="needs_more_info",
                    event_at=utcnow() - timedelta(days=days_ago),
                    finished_at=utcnow(),
                )
            )
            await db.commit()
            return str(inv.id)

    found: str = run(client, work)
    return found


def seed_queue(client: TestClient) -> dict[str, Any]:
    """Three rules and three investigations of several ages."""
    fps = {
        "old-1": seed_fp(client, "old-1", RULE_OLD, days_ago=40),
        "old-2": seed_fp(client, "old-2", RULE_OLD, days_ago=60),
        "mixed-old": seed_fp(client, "mixed-old", RULE_MIXED, days_ago=45),
        "mixed-new": seed_fp(
            client,
            "mixed-new",
            RULE_MIXED,
            days_ago=2,
            reason=None,
            events=[("auto_ack", {"success": False})],
        ),
        "new-1": seed_fp(client, "new-1", RULE_NEW, days_ago=1),
    }
    runs = {
        "inv-old": seed_waiting(client, "inv-old", days_ago=50),
        "inv-older": seed_waiting(client, "inv-older", days_ago=90),
        "inv-new": seed_waiting(client, "inv-new", days_ago=3),
    }
    return {"fps": fps, "runs": runs}


def cut() -> datetime:
    return datetime.now(UTC) - timedelta(days=30)


def items(client: TestClient, **params: Any) -> dict[str, Any]:
    res = client.get("/api/v1/needs-you/items", params=params)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def store_counts(client: TestClient, *, until: datetime) -> tuple[int, dict[str, int]]:
    """The direct store queries: the waiting investigations and the false positives by rule."""
    naive = until.astimezone(UTC).replace(tzinfo=None)

    async def work(maker: Any) -> tuple[int, dict[str, int]]:
        async with maker() as db:
            page = await inv_svc.query_page(db, limit=1, needs_you_ids=[], until=naive)
            rows = await rd.open_false_positives(db, threshold=0.7, until=naive)
        return page.total, {name: len(group) for name, group in rd.by_rule(rows).items()}

    found: tuple[int, dict[str, int]] = run(client, work)
    return found


def test_the_counts_under_until_equal_a_direct_store_query(client: TestClient) -> None:
    seed_queue(client)
    whole = items(client)
    body = items(client, until=cut().isoformat())

    investigations, by_rule = store_counts(client, until=cut())
    assert investigations == 2
    assert by_rule == {RULE_OLD: 2, RULE_MIXED: 1}
    assert body["counts_by_type"]["investigation"] == investigations
    assert body["counts_by_type"]["rule"] == len(by_rule)
    assert body["matching"] == investigations + len(by_rule)
    # The rule item counts only its false positives in the window.
    rules = {i["title"]: i["count"] for i in body["items"] if i["type"] == "rule"}
    assert rules == by_rule
    # The total stays the whole queue.
    assert body["total"] == whole["total"] == 6
    assert whole["matching"] == 6


def test_a_rule_with_no_false_positive_in_the_window_is_absent(client: TestClient) -> None:
    runs = seed_queue(client)["runs"]
    body = items(client, until=cut().isoformat())
    titles = {i["title"] for i in body["items"]}
    assert RULE_NEW not in titles
    ids = {i["id"] for i in body["items"]}
    assert runs["inv-new"] not in ids
    # POSITIVE CONTROL: the rule and the investigation are there at all ages.
    every = items(client)
    assert RULE_NEW in {i["title"] for i in every["items"]}
    assert runs["inv-new"] in {i["id"] for i in every["items"]}


def test_since_keeps_the_newer_items(client: TestClient) -> None:
    seed_queue(client)
    body = items(client, since=(datetime.now(UTC) - timedelta(days=7)).isoformat())
    rules = {i["title"]: i["count"] for i in body["items"] if i["type"] == "rule"}
    assert rules == {RULE_MIXED: 1, RULE_NEW: 1}
    assert body["counts_by_type"]["investigation"] == 1


def test_a_reason_filter_keeps_the_rules_of_the_reason(client: TestClient) -> None:
    seed_queue(client)
    body = items(client, reason="auto_ack_failed")
    assert [(i["title"], i["count"]) for i in body["items"]] == [(RULE_MIXED, 1)]
    assert body["counts_by_type"] == {
        "investigation": 0,
        "rule": 1,
        "lead": 0,
        "campaign": 0,
        "alert_group": 0,
    }
    facts = body["rule_facts"]
    assert facts["rules"] == 1
    assert facts["false_positives"] == 1
    # The chips count under the window and before the reason filter.
    assert facts["reasons"]["high_stakes"] == 4
    assert facts["reasons"]["auto_ack_failed"] == 1
    assert facts["reasons"]["confident"] == 5
    failed = facts["auto_ack_failed"]
    assert failed["alerts"] == 1
    assert failed["rules"] == 1
    assert failed["first"] == failed["last"]


def test_the_type_filter_and_the_paging(client: TestClient) -> None:
    seed_queue(client)
    body = items(client, type="investigation")
    assert {i["type"] for i in body["items"]} == {"investigation"}
    assert body["matching"] == 3
    assert body["total"] == 6
    first = items(client, limit=2)
    second = items(client, limit=2, offset=2)
    assert len(first["items"]) == 2
    assert len(second["items"]) == 2
    assert not {i["id"] for i in first["items"]} & {i["id"] for i in second["items"]}
    assert first["matching"] == second["matching"] == 6


def test_the_line_of_the_older_items_states_real_counts(client: TestClient) -> None:
    seed_queue(client)
    body = items(client)
    older = body["older"]
    assert older["days"] == 30
    assert older["investigations"] == 2
    assert older["false_positives"] == 3
    # Under a window the line does not apply.
    assert items(client, until=cut().isoformat())["older"] is None


def test_the_rule_facts_state_the_top_share(client: TestClient) -> None:
    seed_queue(client)
    facts = items(client)["rule_facts"]
    assert facts["rules"] == 3
    assert facts["false_positives"] == 5
    assert facts["top_rules"] == 3
    assert facts["top_share"] == 100


def test_an_archived_investigation_is_out_and_the_archived_view_shows_it(
    client: TestClient,
) -> None:
    from soc_ai.store import archive as archive_store

    runs = seed_queue(client)["runs"]

    async def archive(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(
                db, Investigation, [runs["inv-old"]], by="t", reason="t", press_id=3
            )

    run(client, archive)
    live = items(client)
    assert runs["inv-old"] not in {i["id"] for i in live["items"]}
    assert live["total"] == 5


def test_the_count_states_housekeeping(client: TestClient) -> None:
    seed_queue(client)
    count = client.get("/api/v1/needs-you").json()
    assert count["threat_decisions"] == 3
    assert count["rules_waiting"] == 3
    assert count["housekeeping"] == count["housekeeping_decisions"] == 3


def test_a_bad_window_answers_422(client: TestClient) -> None:
    res = client.get(
        "/api/v1/needs-you/items",
        params={"since": "2026-12-10T00:00:00Z", "until": "2026-12-01T00:00:00Z"},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_window"


# ── The bell ─────────────────────────────────────────────────────────────────


def test_the_bell_leaves_out_the_rows_that_the_caller_dismissed(client: TestClient) -> None:
    async def work(maker: Any) -> str:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="bell-1", started_by="seed", rule_name="ET BELL rule"
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(status="error", finished_at=utcnow(), verdict=None)
            )
            await db.commit()
            return str(inv.id)

    run_id = run(client, work)
    rows = client.get("/api/v1/notifications").json()
    ids = [row["id"] for row in rows]
    assert f"inv-failed:{run_id}" in ids

    async def dismiss(maker: Any) -> None:
        async with maker() as db:
            await notification_states.dismiss(
                db, "anonymous", [f"inv-failed:{run_id}"], press_id=None
            )

    run(client, dismiss)
    after = [row["id"] for row in client.get("/api/v1/notifications").json()]
    assert f"inv-failed:{run_id}" not in after

    # Another operator dismissed nothing: the row stays for that operator.
    async def other(maker: Any) -> set[str]:
        async with maker() as db:
            return await notification_states.dismissed_ids(db, "analyst2")

    assert run(client, other) == set()


def test_the_bell_reads_the_window(client: TestClient) -> None:
    async def work(maker: Any) -> str:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="bell-old", started_by="seed", rule_name="ET BELL old"
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(status="error", finished_at=utcnow() - timedelta(days=3), verdict=None)
            )
            await db.commit()
            return str(inv.id)

    run_id = run(client, work)
    key = f"inv-failed:{run_id}"
    assert key not in [r["id"] for r in client.get("/api/v1/notifications").json()]
    week = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    assert key in [
        r["id"] for r in client.get("/api/v1/notifications", params={"since": week}).json()
    ]
    before = (datetime.now(UTC) - timedelta(days=5)).isoformat()
    assert key not in [
        r["id"]
        for r in client.get("/api/v1/notifications", params={"since": week, "until": before}).json()
    ]


# ── Review fixes 2026-12-15 ──────────────────────────────────────────────────


def _waiting_true_positive(client: TestClient, *, days_ago: float) -> str:
    """One true positive that waits on an escalate, with its event ``days_ago`` back."""

    async def work(maker: Any) -> str:
        async with maker() as db:
            await seed_hosts(db)
            run_id: str = await seed_run(
                db,
                "alert-tp",
                src=LEASED,
                dst=OUTSIDE,
                context=_context("alert-tp", LEASED, OUTSIDE, "High"),
                report={"recommended_actions": _escalate("alert-tp"), "impact": "succeeded"},
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == run_id)
                .values(event_at=utcnow() - timedelta(days=days_ago))
            )
            await db.commit()
            return run_id

    found: str = run(client, work)
    return found


def test_each_page_cuts_one_sorted_list(client: TestClient) -> None:
    """The type reads in its own order: an old true positive before a new question."""
    tp = _waiting_true_positive(client, days_ago=40)
    nmi = seed_waiting(client, "inv-week", days_ago=1)
    whole = [i["id"] for i in items(client, type="investigation")["items"]]
    assert whole == [nmi, tp]
    first = items(client, type="investigation", limit=1)["items"]
    second = items(client, type="investigation", limit=1, offset=1)["items"]
    assert [first[0]["id"], second[0]["id"]] == whole


def _closed_false_positive(client: TestClient, alert_id: str, *, days_ago: float) -> str:
    async def work(maker: Any) -> str:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert_id, started_by="seed", rule_name="ET FP rule"
            )
            at = utcnow() - timedelta(days=days_ago)
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(
                    status="complete",
                    verdict="false_positive",
                    finished_at=at,
                    event_at=at,
                    confidence=0.9,
                )
            )
            await db.commit()
            return str(inv.id)

    found: str = run(client, work)
    return found


def _bell(client: TestClient, **params: Any) -> list[dict[str, Any]]:
    res = client.get("/api/v1/notifications", params=params)
    assert res.status_code == 200, res.text
    found: list[dict[str, Any]] = res.json()
    return found


def _fold(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r["id"].startswith("inv-fp:")]


def test_the_false_positive_fold_states_the_window_of_the_page(client: TestClient) -> None:
    for i in range(3):
        _closed_false_positive(client, f"fp-{i}", days_ago=5)
    assert _fold(_bell(client)) == []
    week = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    (row,) = _fold(_bell(client, since=week))
    assert row["title"] == "3 false positives closed in the last 7 days"
    assert row["href"].startswith("/investigations?range=7d&")
    ten = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    (row,) = _fold(_bell(client, since=ten))
    assert row["title"] == "3 false positives closed in the last 10 days"
    assert "range=custom" in row["href"]
    assert "verdict=false_positive" in row["href"]


def test_the_fold_of_the_bell_keeps_its_24_hours(client: TestClient) -> None:
    """POSITIVE CONTROL: with no window the fold states the 24 hours of the bell."""
    for i in range(3):
        _closed_false_positive(client, f"fp-{i}", days_ago=0.01)
    (row,) = _fold(_bell(client))
    assert row["title"] == "3 false positives closed in the last 24 hours"
    assert row["href"] == "/investigations?range=24h&verdict=false_positive&clock=investigated"


def test_an_archived_false_positive_raises_no_row(client: TestClient) -> None:
    ids = [_closed_false_positive(client, f"fp-{i}", days_ago=0.01) for i in range(3)]
    assert _fold(_bell(client))

    async def archive(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(db, Investigation, ids, by="t", reason="t", press_id=7)

    run(client, archive)
    rows = _bell(client)
    assert not [r for r in rows if r["id"].startswith(("inv-fp:", "inv-done:"))]


def _failures(client: TestClient, n: int, *, start: int = 0) -> list[str]:
    async def work(maker: Any) -> list[str]:
        out = []
        async with maker() as db:
            for i in range(start, start + n):
                inv = await inv_svc.create(
                    db, alert_es_id=f"bell-{i}", started_by="seed", rule_name="ET BELL rule"
                )
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == inv.id)
                    .values(
                        status="error",
                        finished_at=utcnow() - timedelta(minutes=100 - i),
                        verdict=None,
                    )
                )
                out.append(str(inv.id))
            await db.commit()
        return out

    found: list[str] = run(client, work)
    return found


def _failed_rows(client: TestClient) -> list[dict[str, Any]]:
    return [r for r in _bell(client) if r["id"].startswith("inv-failed:")]


def test_a_dismissed_fold_of_failures_stays_hidden(client: TestClient) -> None:
    _failures(client, 3)
    (row,) = _failed_rows(client)
    assert row["title"].endswith("3 investigations failed the same way.")

    async def dismiss(maker: Any) -> None:
        async with maker() as db:
            await notification_states.dismiss(db, "anonymous", [row["id"]], press_id=None)

    run(client, dismiss)
    assert _failed_rows(client) == []
    # A new failure of the same rule raises the fold again.
    (newest,) = _failures(client, 1, start=10)
    (again,) = _failed_rows(client)
    assert again["id"] == f"inv-failed:{newest}"


def test_the_alert_groups_count_the_window_of_the_page(client: TestClient) -> None:
    seed_queue(client)
    groups = AsyncMock(return_value=UntriagedGroups(61))
    in_window = AsyncMock(return_value=UntriagedGroups(5))
    with (
        patch.object(routes_meta, "_cached_untriaged_groups", groups),
        patch.object(routes_meta, "_window_untriaged_groups", in_window),
    ):
        whole = items(client)
        day = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        windowed = items(client, since=day)
    # At all time the 61 groups of the 7 days of the badge count in the list
    # and in the chip.
    assert whole["counts_by_type"]["alert_group"] == 61
    assert whole["matching"] == 6 + 61
    # Under 24 hours the item reads the window of the page (lane D2), and its
    # groups count in the counts of the window.
    assert windowed["counts_by_type"]["alert_group"] == 5
    assert windowed["matching"] == sum(windowed["counts_by_type"].values())
    (alerts,) = [i for i in windowed["items"] if i["type"] == "alerts"]
    assert alerts["count"] == 5
    assert alerts["detail"] == "5 alert groups have no verdict in the last 24 hours."
    # The total stays the whole queue: the groups of the badge.
    assert windowed["total"] == whole["total"]


def test_the_whole_of_a_window_holds_the_groups_of_the_window(client: TestClient) -> None:
    """``matching`` is a part of ``window_total``, also when the window holds more groups.

    Under 30 days and "older than 30 days" the window counted 60 groups in
    ``matching``, and ``total`` counted the 4 groups of the 7 days. The
    header then read "62 of 6 items" (integrated review 2026-12-15).
    """
    waiting = [seed_waiting(client, f"w-{n}", days_ago=3) for n in range(2)]
    groups = AsyncMock(return_value=UntriagedGroups(4))
    in_window = AsyncMock(return_value=UntriagedGroups(60))
    with (
        patch.object(routes_meta, "_cached_untriaged_groups", groups),
        patch.object(routes_meta, "_window_untriaged_groups", in_window),
    ):
        whole = items(client)
        month = items(client, since=(datetime.now(UTC) - timedelta(days=30)).isoformat())
        older = items(client, until=(datetime.now(UTC) - timedelta(days=30)).isoformat())
    assert len(waiting) == 2
    # POSITIVE CONTROL: at all time the whole is the badge, and no window
    # whole exists.
    assert (whole["matching"], whole["total"], whole["window_total"]) == (6, 6, None)
    # The total stays the badge. The whole of the window holds the 2
    # investigations and the 60 groups of the window.
    assert (month["matching"], month["total"], month["window_total"]) == (62, 6, 62)
    assert (older["matching"], older["total"], older["window_total"]) == (60, 6, 62)


def test_until_bounds_the_campaign_changes_before_their_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Newer changes of a campaign do not fill the cap of a window that ends in the past."""

    async def seed(maker: Any) -> None:
        async with maker() as db:
            await seed_hosts(db)
            for n in (1, 2):
                await seed_run(db, f"alert-000{n}", event_hours_ago=4 - n)

    run(client, seed)
    client.get("/api/v1/campaigns")

    async def age(maker: Any) -> int:
        async with maker() as db:
            await db.execute(
                update(CampaignChange).values(created_at=utcnow() - timedelta(days=10))
            )
            campaign_id = (await db.scalars(select(CampaignChange.campaign_id))).first()
            await db.commit()
            assert campaign_id is not None
            return int(campaign_id)

    campaign_id = run(client, age)
    since = (datetime.now(UTC) - timedelta(days=20)).isoformat()
    until = (datetime.now(UTC) - timedelta(days=5)).isoformat()
    window = {"since": since, "until": until, "limit": 1}
    monkeypatch.setattr(routes_meta, "_CAMPAIGN_NOTIF_CAP", 1)
    # POSITIVE CONTROL: the old change is in the window.
    assert [r for r in _bell(client, **window) if r["id"].startswith("campaign:")]

    async def newer(maker: Any) -> None:
        async with maker() as db:
            for _ in range(4):
                db.add(
                    CampaignChange(
                        campaign_id=campaign_id,
                        type="party",
                        detail={},
                        created_at=utcnow(),
                    )
                )
            await db.commit()

    run(client, newer)
    assert [r for r in _bell(client, **window) if r["id"].startswith("campaign:")]
