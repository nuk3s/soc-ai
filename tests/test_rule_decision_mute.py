"""Mute and the rule decision are one place (RU2).

Mute wrote ``detection_override`` and hid the alert group, and no code of the
rule decisions read it. The false positives of a muted rule still became a
rule item. The one selection now leaves out a muted rule, with the mute reader
of the Alerts feed, and the page of the rule states the mute.

The negative controls: a mute that the analyst removed, a mute of another
rule, and the hold of the automatic acknowledge, which reads no mute. The
grid and the Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import detection_overrides as override_svc
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import DetectionOverride
from soc_ai.webui import rule_decisions as rd

from tests.test_rule_decision_api import (
    KEY,
    client,  # noqa: F401 - the shared fixture
    decide,
    grid,
    run,
    seed,
    writer,
)
from tests.test_rule_decision_needs_you import groups  # noqa: F401 - the shared fixture
from tests.test_rule_decision_selection import (
    OTHER_RULE,
    RULE,
    maker_for,
    seed_fp,
    select_all,
)
from tests.test_rule_decision_standing import auto_ack, ctx_for, standing


async def mute(maker: Any, rule: str = RULE) -> int:
    async with maker() as db:
        row = await override_svc.create(
            db, rule_name=rule, reason="Known update traffic.", created_by="admin1"
        )
        return int(row.id)


async def unmute(maker: Any, override_id: int) -> None:
    async with maker() as db:
        assert await override_svc.deactivate(db, override_id) is True


def rule_items(c: TestClient) -> list[str]:
    items = c.get("/api/v1/needs-you/items").json()["items"]
    return [i["title"] for i in items if i["type"] == "rule"]


@pytest.mark.asyncio
async def test_the_selection_leaves_out_a_muted_rule(settings_kratos: Settings) -> None:
    maker = await maker_for(settings_kratos)
    first = await seed_fp(maker, "ev-1")
    other = await seed_fp(maker, "ev-b1", rule=OTHER_RULE)
    assert {r.id for r in await select_all(maker)} == {first, other}

    override_id = await mute(maker)

    assert {r.id for r in await select_all(maker)} == {other}
    # A read that names the muted rule gives the same answer.
    assert await select_all(maker, rule_names=[RULE]) == []
    assert {r.id for r in await select_all(maker, rule_names=[OTHER_RULE])} == {other}

    # NEGATIVE CONTROL: a mute that the analyst removed hides nothing.
    await unmute(maker, override_id)
    assert {r.id for r in await select_all(maker)} == {first, other}


def test_a_muted_rule_gives_no_rule_item(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    seed(client, "ev-1")
    seed(client, "ev-b1", rule=OTHER_RULE)
    assert client.get("/api/v1/needs-you").json()["rules_waiting"] == 2

    override_id = run(client, mute)
    rd.invalidate(client.app.state)

    assert client.get("/api/v1/needs-you").json()["rules_waiting"] == 1
    # NEGATIVE CONTROL: the mute names one rule, and the other rule still waits.
    assert rule_items(client) == [OTHER_RULE]

    run(client, lambda maker: unmute(maker, override_id))
    rd.invalidate(client.app.state)
    assert sorted(rule_items(client)) == sorted([RULE, OTHER_RULE])


def test_the_page_of_the_rule_states_the_mute(client: TestClient) -> None:  # noqa: F811
    grid(client).add("ev-1")
    seed(client, "ev-1")
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"] is None and page["confident"]["count"] == 1

    override_id = run(client, mute)

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"]["id"] == override_id
    assert page["mute"]["by"] == "admin1" and page["mute"]["at"]
    assert page["mute"]["reason"] == "Known update traffic."
    # The selection is empty, so the page offers no acknowledge of the rule.
    assert page["confident"]["count"] == 0 and page["weak"]["count"] == 0
    assert page["plans"] == [] and page["canLeaveOpen"] is False
    refused = client.post(f"/api/v1/rule-decisions/{KEY}", json={"decision": "acknowledge"})
    assert refused.status_code == 409
    assert refused.json()["detail"]["reason"] == "rule_nothing_open"

    run(client, lambda maker: unmute(maker, override_id))
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"] is None and page["confident"]["count"] == 1


def test_the_page_counts_the_open_alerts_of_a_rule_only_when_its_type_is_known(
    client: TestClient,  # noqa: F811
) -> None:
    """A page with no open false positive reads the alert type of the rule from the store.

    "Tune rule" opens the page of any rule. A Zeek notice has its name in
    another field, so a count with the wrong type states 0 for a rule that
    holds open alerts.
    """
    unknown = rd.rule_key("ET SCAN no investigation yet")
    assert client.get(f"/api/v1/rule-decisions/{unknown}").json()["openAlerts"] is None

    grid(client).add("ev-1")
    seed(client, "ev-1")
    run(client, mute)
    # Muted: no open false positive, and the store knows the type of the rule.
    assert client.get(f"/api/v1/rule-decisions/{KEY}").json()["openAlerts"] == 1


@pytest.mark.asyncio
async def test_a_mute_changes_no_hold_of_the_automatic_acknowledge(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: a mute lifts no hold, and it ends no standing decision."""
    maker = await maker_for(settings_kratos)
    await mute(maker)

    held, write = await auto_ack(ctx_for(settings_kratos, maker))
    write.assert_not_awaited()
    assert held.payload["reason"] == "high_stakes"

    await standing(maker)
    passed, write = await auto_ack(ctx_for(settings_kratos, maker))
    write.assert_awaited_once()
    assert passed.kind == "auto_ack"


# ── The record of a mute and of an unmute (lab round 2026-11-22, EX2) ─────


async def unmute_by(maker: Any, override_id: int) -> None:
    async with maker() as db:
        assert await override_svc.deactivate(db, override_id, by="admin2") is True


def test_each_mute_and_each_unmute_is_a_line_of_the_decisions_of_the_rule(
    client: TestClient,  # noqa: F811
) -> None:
    grid(client).add("ev-1")
    seed(client, "ev-1")
    assert client.get(f"/api/v1/rule-decisions/{KEY}").json()["history"] == []

    override_id = run(client, mute)
    run(client, lambda maker: unmute_by(maker, override_id))

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    lines = [(h["decision"], h["by"], h["note"], h["state"], h["alerts"]) for h in page["history"]]
    # The newest first: the unmute, then the mute with its reason.
    assert lines == [
        ("unmute", "admin2", "", "done", 0),
        ("mute", "admin1", "Known update traffic.", "done", 0),
    ]
    assert all(h["at"] for h in page["history"])
    # NEGATIVE CONTROL: a record is no decision in force. The rule waits as before.
    assert page["standing"] is None and page["leftOpen"] is None
    assert page["mute"] is None and page["confident"]["count"] == 1
    # A second unmute of the same override writes no second line.
    run(client, lambda maker: _unmute_again(maker, override_id))
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert len(page["history"]) == 2


async def _unmute_again(maker: Any, override_id: int) -> None:
    async with maker() as db:
        assert await override_svc.deactivate(db, override_id, by="admin2") is False


def test_the_unmute_route_records_the_caller(client: TestClient) -> None:  # noqa: F811
    res = client.post(
        "/api/v1/detection-tuning/override",
        json={"rule_name": RULE, "action": "mute", "reason": "Noise."},
    )
    assert res.status_code == 200, res.text
    rm = client.post(f"/api/v1/detection-tuning/override/{res.json()['id']}/remove")
    assert rm.status_code == 200, rm.text
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert [(h["decision"], h["by"]) for h in page["history"]] == [
        ("unmute", "anonymous"),
        ("mute", "anonymous"),
    ]
    # NEGATIVE CONTROL: the decisions in force read no record.
    assert client.get("/api/v1/rule-decisions").json()["standing"] == []


# ── A mute that an older version wrote (review of the lane, X2) ───────────


async def older_mute(
    maker: Any,
    rule: str = RULE,
    *,
    active: bool = True,
    by: str = "admin0",
    reason: str = "Old noise.",
    days: int = 3,
) -> int:
    """A mute of an older version: the override, and no line of the decisions of the rule."""
    async with maker() as db:
        row = DetectionOverride(
            rule_name=rule,
            action="mute",
            reason=reason,
            created_by=by,
            active=active,
            created_at=utcnow() - timedelta(days=days),
        )
        db.add(row)
        await db.commit()
        return int(row.id)


def lines_of(client: TestClient) -> list[tuple[str, str, str]]:  # noqa: F811
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    return [(h["decision"], h["by"], h["note"]) for h in page["history"]]


def test_the_unmute_of_an_older_mute_writes_the_mute_line_from_the_override(
    client: TestClient,  # noqa: F811
) -> None:
    grid(client).add("ev-1")
    seed(client, "ev-1")
    override_id = run(client, older_mute)
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    # The page states the mute from the override, and the record holds no line.
    assert (page["mute"]["by"], page["mute"]["reason"]) == ("admin0", "Old noise.")
    assert page["history"] == []
    muted_at = page["mute"]["at"]

    run(client, lambda maker: unmute_by(maker, override_id))

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"] is None
    # The person, the time and the reason of the mute stay on the page.
    assert lines_of(client) == [("unmute", "admin2", ""), ("mute", "admin0", "Old noise.")]
    assert page["history"][1]["at"] == muted_at
    assert (page["history"][1]["state"], page["history"][1]["alerts"]) == ("done", 0)
    # The store wrote the mute line first.
    assert int(page["history"][1]["id"]) < int(page["history"][0]["id"])

    # NEGATIVE CONTROL: a mute that has its line gets no second mute line at the unmute.
    newer = run(client, mute)
    run(client, lambda maker: unmute_by(maker, newer))
    assert lines_of(client) == [
        ("unmute", "admin2", ""),
        ("mute", "admin1", "Known update traffic."),
        ("unmute", "admin2", ""),
        ("mute", "admin0", "Old noise."),
    ]


def test_an_older_mute_that_is_not_removed_gets_no_line(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: only an unmute writes the missing line, and only on its rule."""
    # An older mute that is still active, and one that an older version removed.
    run(client, older_mute)
    removed = run(client, lambda maker: older_mute(maker, active=False))
    other = run(client, lambda maker: older_mute(maker, OTHER_RULE))

    run(client, lambda maker: _unmute_again(maker, removed))
    assert lines_of(client) == []

    run(client, lambda maker: unmute_by(maker, other))
    assert lines_of(client) == []
    page = client.get(f"/api/v1/rule-decisions/{rd.rule_key(OTHER_RULE)}").json()
    assert [(h["decision"], h["by"]) for h in page["history"]] == [
        ("unmute", "admin2"),
        ("mute", "admin0"),
    ]
    assert client.get(f"/api/v1/rule-decisions/{KEY}").json()["mute"]["by"] == "admin0"


# ── A second mute of a muted rule (review of the lane, X9) ────────────────


def post_mute(client: TestClient, reason: str, rule: str = RULE) -> dict[str, Any]:  # noqa: F811
    res = client.post(
        "/api/v1/detection-tuning/override",
        json={"rule_name": rule, "action": "mute", "reason": reason},
    )
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def post_unmute(client: TestClient, override_id: int) -> int:  # noqa: F811
    return client.post(f"/api/v1/detection-tuning/override/{override_id}/remove").status_code


async def muted_names(maker: Any) -> set[str]:
    async with maker() as db:
        return await override_svc.muted_rule_names(db)


def test_a_second_mute_of_a_muted_rule_writes_no_second_line(
    client: TestClient,  # noqa: F811
) -> None:
    grid(client).add("ev-1")
    seed(client, "ev-1")
    first = post_mute(client, "first")
    # A panel that loaded before the mute still offers Mute for the rule.
    second = post_mute(client, "second")

    # The rule holds one mute. The second press answers with the mute in force.
    assert (second["id"], second["reason"]) == (first["id"], "first")
    assert lines_of(client) == [("mute", "anonymous", "first")]
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"]["id"] == first["id"]

    assert post_unmute(client, page["mute"]["id"]) == 200

    # The unmute line is true: no mute of the rule is in force.
    assert lines_of(client) == [("unmute", "anonymous", ""), ("mute", "anonymous", "first")]
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"] is None and page["confident"]["count"] == 1
    assert run(client, muted_names) == set()

    # NEGATIVE CONTROL: after the unmute, a mute is a new override with its own line.
    third = post_mute(client, "third")
    assert third["id"] != first["id"] and third["reason"] == "third"
    assert lines_of(client)[0] == ("mute", "anonymous", "third")
    # NEGATIVE CONTROL: the mute of another rule is a mute of its own.
    other = post_mute(client, "other", OTHER_RULE)
    assert other["id"] not in (first["id"], third["id"]) and other["reason"] == "other"
    assert run(client, muted_names) == {RULE, OTHER_RULE}


def test_one_unmute_ends_each_active_mute_of_the_rule(client: TestClient) -> None:  # noqa: F811
    """An older version let a second mute of a muted rule add a second active override."""
    grid(client).add("ev-1")
    seed(client, "ev-1")
    older = run(client, older_mute)
    newer = run(client, lambda maker: older_mute(maker, by="admin9", reason="Second.", days=1))
    run(client, lambda maker: older_mute(maker, OTHER_RULE))
    # The page of the rule sends the id of the newest mute.
    assert client.get(f"/api/v1/rule-decisions/{KEY}").json()["mute"]["id"] == newer

    assert post_unmute(client, newer) == 200

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["mute"] is None and page["confident"]["count"] == 1
    # One unmute line, and the mute line of each override that ended.
    assert lines_of(client) == [
        ("unmute", "anonymous", ""),
        ("mute", "admin9", "Second."),
        ("mute", "admin0", "Old noise."),
    ]
    # The older override ended with the same unmute, so it writes no second unmute line.
    assert post_unmute(client, older) == 404
    assert len(lines_of(client)) == 3
    # NEGATIVE CONTROL: the mute of another rule stays in force, with no line.
    assert run(client, muted_names) == {OTHER_RULE}
    other = client.get(f"/api/v1/rule-decisions/{rd.rule_key(OTHER_RULE)}").json()
    assert other["mute"]["by"] == "admin0" and other["history"] == []


# ── The limit of the history (review of the lane, X11) ────────────────────


async def mute_pairs(maker: Any, count: int) -> None:
    for _ in range(count):
        await unmute_by(maker, await mute(maker))


def kinds_of(client: TestClient) -> list[str]:  # noqa: F811
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    return [h["decision"] for h in page["history"]]


def test_the_mute_lines_push_no_decision_out_of_the_history(
    client: TestClient,  # noqa: F811
) -> None:
    grid(client).add("ev-1")
    seed(client, "ev-1")
    answer = decide(client, writer(client), note="Known update traffic.")
    assert answer.status_code == 202, answer.text
    decision_id = answer.json()["id"]
    assert kinds_of(client) == ["acknowledge"]

    # A mute and an unmute have no condition. Ten pairs are 20 lines.
    run(client, lambda maker: mute_pairs(maker, 10))

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    # The decision that wrote to Security Onion keeps its line, the oldest of the list.
    assert [h["decision"] for h in page["history"]] == ["unmute", "mute"] * 10 + ["acknowledge"]
    kept = page["history"][-1]
    assert (kept["id"], kept["state"], kept["alerts"]) == (decision_id, "done", 1)
    times = [h["at"] for h in page["history"]]
    assert times == sorted(times, reverse=True)

    # NEGATIVE CONTROL: the mute lines keep a limit. One more pair cuts the oldest pair.
    oldest_pair = {h["id"] for h in page["history"][-3:-1]}
    run(client, lambda maker: mute_pairs(maker, 1))
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert [h["decision"] for h in page["history"]] == ["unmute", "mute"] * 10 + ["acknowledge"]
    assert not oldest_pair & {h["id"] for h in page["history"]}


@pytest.mark.asyncio
async def test_the_history_limits_the_decisions_and_the_mute_lines_apart(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: the decisions keep their limit, and the list has one order."""
    maker = await maker_for(settings_kratos)
    limit = rd_store.HISTORY_MAX
    now = utcnow()
    async with maker() as db:
        for n in range(limit + 1):
            db.add(
                rd_store.new_decision(
                    rule_name=RULE,
                    decision=rd_store.DECISION_ACKNOWLEDGE,
                    include_weak=False,
                    note=f"decision {n}",
                    by="analyst1",
                    # One decision for each day, the newest of yesterday.
                    at=now - timedelta(days=limit + 1 - n),
                    ends_at=None,
                )
            )
        await db.commit()
    # One mute line more than the limit: two older mutes, pairs, and a mute in force.
    await unmute_by(maker, await older_mute(maker, days=9))
    await unmute_by(maker, await older_mute(maker, days=5, reason="Newer noise."))
    await mute_pairs(maker, limit // 2 - 2)
    await mute(maker)
    await unmute_by(maker, await mute(maker, OTHER_RULE))

    async with maker() as db:
        lines = await rd_store.history(db, RULE)

    decisions = [row for row in lines if row.decision not in rd_store.MUTE_RECORDS]
    records = [row for row in lines if row.decision in rd_store.MUTE_RECORDS]
    # The oldest decision is past the limit, as before the mute lines.
    assert len(decisions) == limit and "decision 0" not in {row.note for row in decisions}
    # The oldest mute line is past the limit of the mute lines.
    assert len(records) == limit
    assert "Old noise." not in {row.note for row in records}
    assert {row.rule_name for row in lines} == {RULE}
    # One list, the newest first: the mute of 5 days ago stands between two decisions.
    order = [(row.decided_at, row.id) for row in lines]
    assert order == sorted(order, reverse=True)
    at = [row.note for row in lines].index("Newer noise.")
    assert (lines[at - 1].note, lines[at + 1].note) == (
        f"decision {limit - 3}",
        f"decision {limit - 4}",
    )


# ── The record of a mute decides nothing ──────────────────────────────────


@pytest.mark.asyncio
async def test_no_deciding_reader_returns_a_line_of_the_record_of_a_mute(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: no reader that decides returns a mute line or an unmute line.

    The readers decide a hold, an acknowledge, a decision in force and the
    queue item of a rule. The record holds a mute with its unmute, and the
    unmute of an older mute with the mute line from the override.
    """
    maker = await maker_for(settings_kratos)
    first = await seed_fp(maker, "ev-1")
    await unmute_by(maker, await mute(maker))
    await unmute_by(maker, await older_mute(maker))
    now = utcnow()

    async with maker() as db:
        lines = await rd_store.history(db, RULE)
        assert [row.decision for row in lines] == ["unmute", "unmute", "mute", "mute"]
        assert await rd_store.in_force(db, RULE, now=now) is None
        assert await rd_store.standing_rows(db, now=now) == []
        assert await rd_store.left_open(db, [RULE], now=now) == {}
        assert await rd_store.left_open_rows(db, now=now) == []
        assert await rd_store.running(db, RULE, since=now - timedelta(days=30)) is None
        assert await rd_store.last_ended(db, [RULE]) == {}
        assert await rd_store.ended_rows(db) == []
        # No line has a term, so the settle step ends none, also after a long time.
        assert await rd_store.settle(db, now=now + timedelta(days=400)) == []
    assert await rd.standing_for_rules(maker, [RULE]) == {}
    # The queue item: the rule waits as a rule with no line waits.
    assert {r.id for r in await select_all(maker)} == {first}
    # The hold of the automatic acknowledge stays.
    held, write = await auto_ack(ctx_for(settings_kratos, maker))
    write.assert_not_awaited()
    assert held.payload["reason"] == "high_stakes"


def test_only_the_mute_store_reads_the_record_of_a_mute() -> None:
    """NEGATIVE CONTROL: a new reader of a mute line or an unmute line fails this test.

    The decision store names the two values. The mute store writes the lines,
    and at an unmute it reads the last one. The page of the rule lists the
    history. No other module names a value or a reader of the record.
    """
    root = Path(__file__).resolve().parents[1] / "soc_ai"
    texts = {
        str(path.relative_to(root)): path.read_text(encoding="utf-8") for path in root.rglob("*.py")
    }
    names = re.compile(r"DECISION_MUTE|DECISION_UNMUTE|MUTE_RECORDS|mute_record")
    assert {name for name, text in texts.items() if names.search(text)} == {
        "store/rule_decisions.py",
        "store/detection_overrides.py",
    }
    assert {name for name, text in texts.items() if "rd_store.history(" in text} == {
        "api/webui/routes_rule_decisions.py"
    }
