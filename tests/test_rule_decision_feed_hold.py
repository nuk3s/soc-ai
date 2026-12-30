"""A rule decision acknowledges no alert that a feed lists (answer 15 of the owner).

The unattended acknowledge holds an alert with an indicator on a blocklist or
in a MISP event. A decision on a noisy rule covers no known bad address, so
the one-time decision and the standing decision both leave the alert open. The
plan, the result and the bulk press state the count, the reason, and the way
to acknowledge one alert.

Each hold has a negative control: with no hit, the decision writes both
alerts. The grid and the write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import copy
import dataclasses
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation
from soc_ai.webui import rule_decisions as rd
from sqlalchemy import update

from tests.test_rule_decision_api import (  # noqa: F401 - the fixtures
    DST,
    KEY,
    SRC,
    WRITE_PATH,
    client,
    client_auto_ack_off,
    decide,
    decision_row,
    grid,
    run,
    seed,
    writer,
)
from tests.test_rule_decision_selection import RULE

LISTED_NAME = "listed.example.test"
OTHER_DST = "203.0.113.90"
DECISIONS = ["acknowledge", "standing"]


def _load(client: TestClient, indicator: str, kind: str = "ip") -> None:  # noqa: F811
    """Load a blocklist that lists *indicator* in the app, as a feed reload does."""
    db = BlocklistDB(loaded_sources=["test"])
    hit = BlocklistHit(indicator=indicator, indicator_type=kind, source="test", tags=())
    {"ip": db.ips, "domain": db.domains}[kind][indicator] = [hit]
    state = client.app.state  # type: ignore[attr-defined]
    state.enrichment = dataclasses.replace(state.enrichment, blocklist=db)


def _context(**records: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The stored enrichment of an investigation: both addresses, and *records*."""
    clean = {i: {"indicator": i, "indicator_type": "ip"} for i in (SRC, DST)}
    return "enriched_alert_context", {"enrichments": {**clean, **records}}


def _hit(kind: str) -> tuple[str, dict[str, Any]]:
    hits = {kind: [{"source": "test"}]}
    return _context(**{LISTED_NAME: {"indicator": LISTED_NAME, "indicator_type": "domain", **hits}})


def _written(write: Any) -> list[str]:
    return sorted(call.args[1]["alert_id"] for call in write.await_args_list)


def _two(client: TestClient) -> None:  # noqa: F811
    for alert_id in ("ev-1", "ev-sib"):
        grid(client).add(alert_id)


@pytest.mark.parametrize("decision", DECISIONS)
def test_a_decision_writes_both_alerts_with_no_feed_hit(
    client: TestClient,  # noqa: F811
    decision: str,
) -> None:
    _two(client)
    seed(client, "ev-1", events=[_context()])
    _load(client, "198.51.100.99")
    write = writer(client)
    answer = decide(client, write, decision=decision)
    assert answer.status_code == 202
    assert _written(write) == ["ev-1", "ev-sib"]
    assert decision_row(client, answer.json()["id"]).detail["held_feed"] == 0


@pytest.mark.parametrize("decision", DECISIONS)
@pytest.mark.parametrize("stored", ["blocklist_hits", "misp_hits", None])
def test_a_decision_leaves_a_listed_alert_and_its_group_open(
    client: TestClient,  # noqa: F811
    stored: str | None,
    decision: str,
) -> None:
    """The investigation stored the hit, or a feed listed the address after it."""
    _two(client)
    grid(client).add("ev-free", dst=OTHER_DST)
    seed(client, "ev-1", events=[_hit(stored) if stored else _context()])
    seed(client, "ev-free", dest_ip=OTHER_DST)
    if stored is None:
        _load(client, DST)
    write = writer(client)
    answer = decide(client, write, decision=decision, includeWeak=True)
    assert answer.status_code == 202
    assert _written(write) == ["ev-free"]
    row = decision_row(client, answer.json()["id"])
    assert (row.detail["held_feed"], row.detail["held"]) == (2, 0)

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    result = next(r for r in page["history"] if r["id"] == answer.json()["id"])
    assert result["heldFeed"] == 2
    assert result["heldFeedNote"] == rd.feed_hold_words(2)


@pytest.mark.parametrize("reason", [None, "high_stakes", "auto_ack_failed", "below_threshold"])
def test_a_stored_hit_holds_whatever_the_recorded_reason(
    client_auto_ack_off: TestClient,  # noqa: F811
    reason: str | None,
) -> None:
    """A run with the automatic acknowledge off read "checked evidence" over a hit."""
    client = client_auto_ack_off  # noqa: F811
    _two(client)
    events = [_hit("blocklist_hits")]
    if reason == "auto_ack_failed":
        events.append(("auto_ack", {"success": False}))
    seed(client, "ev-1", reason=None if reason == "auto_ack_failed" else reason, events=events)
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert (page["confident"]["count"], page["weak"]["count"]) == (0, 1)
    expected = "below_threshold" if reason == "below_threshold" else "ioc_hit"
    assert [r["code"] for r in page["weak"]["reasons"]] == [expected]
    write = writer(client)
    for weak in (False, True):
        answer = decide(client, write, includeWeak=weak)
        assert answer.status_code == 409
        assert answer.json()["detail"]["reason"] == "rule_feed_hold"
        assert answer.json()["detail"]["hint"] == rd.feed_hold_words(1)
    write.assert_not_awaited()


@pytest.mark.parametrize(
    ("record", "gaps", "reason"),
    [
        ({"errors": ["misp lookup failed: timeout"]}, {}, "ioc_unread"),
        ({}, {"network.community_id": "TimeoutError"}, "flow_unread"),
    ],
)
def test_a_stored_failed_read_is_weak_evidence(
    client_auto_ack_off: TestClient,  # noqa: F811
    record: dict[str, Any],
    gaps: dict[str, str],
    reason: str,
) -> None:
    """The analyst can still select it: soc-ai knows of no hit."""
    client = client_auto_ack_off  # noqa: F811
    grid(client).add("ev-1")
    kind, payload = _context(**{LISTED_NAME: {"indicator_type": "domain", **record}})
    seed(client, "ev-1", reason=None, events=[(kind, {**payload, "prefetch_gaps": gaps})])
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert [r["code"] for r in page["weak"]["reasons"]] == [reason]
    write = writer(client)
    assert decide(client, write).status_code == 409
    assert decide(client, write, includeWeak=True).status_code == 202
    assert _written(write) == ["ev-1"]


@pytest.mark.parametrize("decision", DECISIONS)
@pytest.mark.parametrize("alert_id", ["ev-1", "ev-sib"])
def test_a_listed_name_in_one_document_holds_that_alert_only(
    client: TestClient,  # noqa: F811
    alert_id: str,
    decision: str,
) -> None:
    _two(client)
    grid(client).docs[alert_id]["tls"] = {"client": {"server_name": LISTED_NAME}}
    seed(client, "ev-1", events=[_context()])
    _load(client, LISTED_NAME, "domain")
    plan = client.get(f"/api/v1/rule-decisions/{KEY}").json()["plans"][0]
    own, inherit = (0, 1) if alert_id == "ev-1" else (1, 0)
    assert (plan["alerts"], plan["inherit"]) == (own, inherit)
    assert (plan["heldFeed"], plan["held"]) == (1, 0)
    assert plan["heldFeedNote"] == rd.feed_hold_words(1)
    write = writer(client)
    answer = decide(client, write, decision=decision)
    assert answer.status_code == 202
    assert _written(write) == [a for a in ("ev-1", "ev-sib") if a != alert_id]
    assert decision_row(client, answer.json()["id"]).detail["held_feed"] == 1


def test_a_feed_reload_changes_the_plan_of_the_page(client: TestClient) -> None:  # noqa: F811
    """The page keeps its plan for some minutes. The new blocklist drops it."""
    _two(client)
    seed(client, "ev-1", events=[_context()])
    before = client.get(f"/api/v1/rule-decisions/{KEY}").json()["plans"][0]
    assert (before["alerts"], before["inherit"], before["heldFeed"]) == (1, 1, 0)
    assert before["heldFeedNote"] == ""
    _load(client, DST)
    after = client.get(f"/api/v1/rule-decisions/{KEY}").json()["plans"][0]
    assert (after["alerts"], after["inherit"], after["heldFeed"]) == (0, 0, 2)


def test_the_bulk_press_states_the_alerts_that_a_feed_holds(
    client: TestClient,  # noqa: F811
) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import effect_line, held_feed_words

    from tests.test_rule_bulk_handler import execute, plan_of, preview, rules_filter, wait

    _two(client)
    seed(client, "ev-1", events=[_hit("blocklist_hits")])
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["held_feed"]) == (0, 0, 1)
    assert plan["skips"] == [{"reason": "rule_feed_hold", "count": 1}]
    assert held_feed_words(1) in effect_line("acknowledge", plan, 0, {"rule": 1})

    grid(client).add("ev-free", dst=OTHER_DST)
    seed(client, "ev-free", dest_ip=OTHER_DST)
    write = writer(client)
    with patch(WRITE_PATH, write):
        started = execute(client, preview(client, **rules_filter()), "acknowledge")
        assert started.status_code == 202, started.text
        result = wait(client, started.json()["press_id"])
    assert _written(write) == ["ev-free"]
    assert (result["alerts"], result["held_feed"]) == (1, 2)
    assert result["held_feed_note"] == rd.feed_hold_words(2, rules=True)


def test_the_bulk_plan_counts_the_alerts_that_the_press_writes_and_holds(
    client: TestClient,  # noqa: F811
) -> None:
    """The label, the hold line and the result state one count each, from one plan."""
    from tests.test_rule_bulk_handler import execute, plan_of, preview, rules_filter, wait

    _two(client)
    grid(client).add("ev-listed")
    grid(client).docs["ev-listed"]["tls"] = {"client": {"server_name": LISTED_NAME}}
    seed(client, "ev-1", events=[_context()])
    clean = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (clean["alerts"], clean["held_feed"]) == (3, 0)
    # A feed that lists the name after the first count changes the plan at once.
    _load(client, LISTED_NAME, "domain")
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["held_feed"]) == (1, 2, 1)
    write = writer(client)
    with patch(WRITE_PATH, write):
        started = execute(client, answer, "acknowledge")
        result = wait(client, started.json()["press_id"])
    assert _written(write) == ["ev-1", "ev-sib"]
    assert (result["alerts"], result["held_feed"]) == (2, 1)


def test_a_press_that_writes_no_alert_states_the_alert_that_a_feed_holds(
    client: TestClient,  # noqa: F811
) -> None:
    from soc_ai.webui.chat_actions import catalog_bulk

    from tests.test_rule_bulk_handler import plan_of, preview, rules_filter

    grid(client).add("ev-1")
    grid(client).docs["ev-1"]["tls"] = {"client": {"server_name": LISTED_NAME}}
    seed(client, "ev-1", events=[_context()])
    _load(client, LISTED_NAME, "domain")
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["held_feed"]) == (1, 0, 1)
    line = catalog_bulk.effect_line("acknowledge", plan, 1, by_type={"rule": 1})
    assert catalog_bulk.NO_OPEN_ALERT_LINE not in line
    assert line.startswith("The press writes no alert.")
    assert catalog_bulk.held_feed_words(1) in line


def _later(client: TestClient, alert_id: str, status: str) -> None:  # noqa: F811
    """A later investigation of *alert_id* that gave no verdict of its own."""

    async def work(maker: Any) -> None:
        async with maker() as db:
            inv = await inv_svc.create(
                db,
                alert_es_id=alert_id,
                started_by="auto-triage",
                rule_name=RULE,
                src_ip=SRC,
                dest_ip=DST,
                kind="suricata",
            )
            if status == "fallback":
                await inv_svc.finalize(
                    db,
                    inv.id,
                    status="complete",
                    verdict="needs_more_info",
                    confidence=0.0,
                    report={"verdict": "needs_more_info", "is_fallback": True},
                )
                inv.is_fallback = True
            elif status != "running":
                await inv_svc.finalize(db, inv.id, status=status)
            await db.commit()

    run(client, work)


RECORDS: dict[str, dict[str, Any]] = {
    "suricata": {"tls": {"client": {"server_name": LISTED_NAME}}},
    "sigma": {
        "event": {"acknowledged": False, "dataset": "sigma.alert", "module": "sigma"},
        "event_data": {
            "event": {"dataset": "zeek.ssl", "module": "zeek"},
            "source": {"ip": SRC},
            "destination": {"ip": DST},
            "ssl": {"server_name": LISTED_NAME},
        },
    },
    "notice": {
        "event": {"acknowledged": False, "dataset": "zeek.notice", "module": "zeek"},
        "rule": {},
        "notice": {"note": "ATTACK::Discovery"},
        "ssl": {"server_name": LISTED_NAME},
    },
}


@pytest.mark.parametrize("listed", [True, False])
@pytest.mark.parametrize("kind", list(RECORDS))
def test_a_decision_reads_the_document_of_each_type_of_alert_record(
    client: TestClient,  # noqa: F811
    kind: str,
    listed: bool,
) -> None:
    """The name of a Zeek notice is in no rule field, so the scan of the rule misses it."""
    grid(client).add("ev-1")
    grid(client).docs["ev-1"].update(copy.deepcopy(RECORDS[kind]))
    seed(client, "ev-1", kind=kind, events=[_context()])
    _load(client, LISTED_NAME if listed else "clean.example.test", "domain")
    write = writer(client)
    answer = decide(client, write)
    assert answer.status_code == 202
    assert _written(write) == ([] if listed else ["ev-1"])
    assert decision_row(client, answer.json()["id"]).detail["held_feed"] == int(listed)


def test_a_decision_on_notices_counts_the_held_notices_with_no_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    """rv-hold-2: the plan counted the notices with an investigation only."""

    def notice(alert_id: str, dst: str = DST) -> None:
        grid(client).add(alert_id, dst=dst)
        grid(client).docs[alert_id].update(copy.deepcopy(RECORDS["notice"]))
        grid(client).docs[alert_id].pop("ssl")

    for alert_id in ("ev-1", "ev-sib"):
        notice(alert_id)
    for alert_id in ("ev-hit", "ev-hit-sib"):
        notice(alert_id, OTHER_DST)
    source = seed(client, "ev-1", kind="notice", events=[_context()])
    listed = seed(
        client,
        "ev-hit",
        kind="notice",
        reason="ioc_hit",
        dest_ip=OTHER_DST,
        events=[_hit("misp_hits")],
    )

    async def held(maker: Any) -> None:
        # The records that the sweep writes for the two siblings.
        async with maker() as db:
            for run_id, alert_id, dst in (
                (source, "ev-sib", DST),
                (listed, "ev-hit-sib", OTHER_DST),
            ):
                alert = inv_svc.HeldInheritedAlert(
                    alert_id,
                    "ioc_hit",
                    (LISTED_NAME,),
                    src_ip=SRC,
                    dest_ip=dst,
                    feeds=({"indicator": LISTED_NAME, "feeds": ["MISP"]},),
                )
                assert await inv_svc.record_inherited_alert_holds(db, run_id, "ioc_hit", [alert])
            await db.commit()

    run(client, held)
    plan = client.get(f"/api/v1/rule-decisions/{KEY}").json()["plans"][0]
    assert (plan["alerts"], plan["heldFeed"]) == (1, 3)
    write = writer(client)
    answer = decide(client, write)
    assert answer.status_code == 202
    assert _written(write) == ["ev-1"]
    assert decision_row(client, answer.json()["id"]).detail["held_feed"] == 3


def _held_notice(client: TestClient, feeds: list[str]) -> None:  # noqa: F811
    """An open false positive of a notice, and a held notice that inherits its verdict.

    ``feeds`` names the feeds of the recorded hold.
    """
    for alert_id in ("ev-1", "ev-sib"):
        grid(client).add(alert_id)
        grid(client).docs[alert_id].update(copy.deepcopy(RECORDS["notice"]))
        grid(client).docs[alert_id].pop("ssl")
    source = seed(client, "ev-1", kind="notice", events=[_context()])

    async def held(maker: Any) -> None:
        async with maker() as db:
            alert = inv_svc.HeldInheritedAlert(
                "ev-sib",
                "ioc_hit",
                (LISTED_NAME,),
                src_ip=SRC,
                dest_ip=DST,
                feeds=({"indicator": LISTED_NAME, "feeds": feeds},),
            )
            assert await inv_svc.record_inherited_alert_holds(db, source, "ioc_hit", [alert])
            await db.commit()

    run(client, held)


def _held_count(client: TestClient) -> int:  # noqa: F811
    from tests.test_rule_bulk_handler import plan_of, preview, rules_filter

    # The preview of a named rule reads the grid each time, as the press does.
    plan = plan_of(preview(client, **rules_filter(rules=[RULE])), "acknowledge")
    return int(plan["held_feed"])


@pytest.mark.parametrize("feeds", [["test"], ["MISP"]])
def test_the_count_leaves_out_a_held_notice_that_is_acknowledged_now(
    client: TestClient,  # noqa: F811
    feeds: list[str],
) -> None:
    """pv-backend-3: the record of the sweep still named the notice as held."""
    _held_notice(client, feeds)
    _load(client, LISTED_NAME, "domain")
    assert _held_count(client) == 1
    grid(client).docs["ev-sib"]["event"]["acknowledged"] = True
    assert _held_count(client) == 0


@pytest.mark.parametrize(("feeds", "after"), [(["test"], 0), (["MISP"], 1), (["test", "MISP"], 1)])
def test_the_count_leaves_out_a_held_notice_that_no_feed_lists_now(
    client: TestClient,  # noqa: F811
    feeds: list[str],
    after: int,
) -> None:
    """A reload of the blocklist ends its hit. soc-ai cannot read a MISP hit again."""
    _held_notice(client, feeds)
    _load(client, LISTED_NAME, "domain")
    assert _held_count(client) == 1
    _load(client, "clean.example.test", "domain")
    assert _held_count(client) == after


def test_a_held_notice_whose_own_document_is_listed_now_counts(
    client: TestClient,  # noqa: F811
) -> None:
    _held_notice(client, ["test"])
    grid(client).docs["ev-sib"]["ssl"] = {"server_name": "other.example.test"}
    _load(client, "clean.example.test", "domain")
    assert _held_count(client) == 0
    _load(client, "other.example.test", "domain")
    assert _held_count(client) == 1


def _archive(client: TestClient, inv_id: str) -> None:  # noqa: F811
    async def work(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == inv_id).values(archived_at=utcnow())
            )
            await db.commit()

    run(client, work)


LATER = ["running", "error", "cancelled", "fallback"]


@pytest.mark.parametrize("decision", DECISIONS)
@pytest.mark.parametrize("later", [None, *LATER, "archived"])
def test_a_listed_investigation_holds_its_group_after_a_later_attempt(
    client: TestClient,  # noqa: F811
    later: str | None,
    decision: str,
) -> None:
    """The newest complete investigation of the alert keeps its hit.

    A later attempt or an archive takes the investigation out of the open
    false positives. The hit is still a fact of the alert and of its pair.
    """
    _two(client)
    grid(client).add("ev-hit")
    listed = seed(client, "ev-hit", reason="ioc_hit", events=[_hit("misp_hits")])
    seed(client, "ev-1", events=[_context()])
    if later == "archived":
        _archive(client, listed)
    elif later is not None:
        _later(client, "ev-hit", later)
    plan = client.get(f"/api/v1/rule-decisions/{KEY}").json()["plans"][0]
    assert (plan["alerts"], plan["inherit"], plan["heldFeed"]) == (1, 0, 2)
    write = writer(client)
    answer = decide(client, write, decision=decision)
    assert answer.status_code == 202
    assert _written(write) == ["ev-1"]
    detail = decision_row(client, answer.json()["id"]).detail
    assert (detail["held_feed"], detail["held"]) == (2, 0)


def test_a_verdict_of_a_person_on_a_later_failed_one_takes_back_no_hit(
    client: TestClient,  # noqa: F811
) -> None:
    """The failed investigation read no indicator, so the hit still holds the group."""
    _two(client)
    grid(client).add("ev-hit")
    seed(client, "ev-hit", reason="ioc_hit", events=[_hit("misp_hits")])
    seed(client, "ev-1", events=[_context()])
    _later(client, "ev-hit", "error")
    failed = run(client, _newest_of_ev_hit)
    res = client.post(
        f"/api/v1/investigations/{failed}/override",
        json={"verdict": "false_positive", "rationale": "The owner confirmed the change."},
    )
    assert res.status_code == 200, res.text
    write = writer(client)
    assert decide(client, write).status_code == 202
    assert _written(write) == ["ev-1"]


async def _newest_of_ev_hit(maker: Any) -> str:
    async with maker() as db:
        return str((await inv_svc.latest_for_alerts(db, ["ev-hit"]))["ev-hit"].id)


def test_a_newer_clean_investigation_ends_the_hold_of_an_older_hit(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the newest complete investigation of the alert decides."""
    _two(client)
    seed(client, "ev-1", events=[_hit("misp_hits")])
    seed(client, "ev-1", events=[_context()])
    write = writer(client)
    assert decide(client, write).status_code == 202
    assert _written(write) == ["ev-1", "ev-sib"]


@pytest.mark.parametrize("decision", DECISIONS)
@pytest.mark.parametrize("later", [None, "running", "error", "cancelled"])
def test_a_needs_more_info_holds_its_alert_after_a_later_attempt(
    client: TestClient,  # noqa: F811
    later: str | None,
    decision: str,
) -> None:
    _two(client)
    seed(client, "ev-sib", reason=None, verdict="needs_more_info")
    if later is not None:
        _later(client, "ev-sib", later)
    seed(client, "ev-1", events=[_context()])
    write = writer(client)
    answer = decide(client, write, decision=decision)
    assert answer.status_code == 202
    assert _written(write) == ["ev-1"]
    detail = decision_row(client, answer.json()["id"]).detail
    assert (detail["held"], detail["held_feed"]) == (1, 0)


def test_the_press_reads_no_misp_result_of_an_unread_indicator(
    client: TestClient,  # noqa: F811
) -> None:
    """The limit that SAFETY_MODEL.md states: the sweep holds this alert, the press does not."""
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    _two(client)
    grid(client).docs["ev-sib"]["tls"] = {"client": {"server_name": LISTED_NAME}}
    context = _context()
    seed(client, "ev-1", events=[context])
    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": grid(client).docs["ev-sib"]})
    held = _candidate_ioc_hold(alert, context[1]["enrichments"], blocklist=None, misp_on=True)
    assert held == ("ioc_unread", [LISTED_NAME])
    write = writer(client)
    assert decide(client, write, decision="standing").status_code == 202
    assert _written(write) == ["ev-1", "ev-sib"]
