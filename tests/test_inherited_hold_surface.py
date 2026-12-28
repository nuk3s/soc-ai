"""The record and the surfaces of an inheriting alert that soc-ai leaves open.

An alert inherits a false positive, and an indicator of the alert itself is on
the blocklist that is loaded now. The sweep holds the acknowledge. Before, a
counter and one log line named the alert, and no page did (audit sem-hold-2,
walk-held-flows-4). Each test runs the real fan-out over a fake grid, and reads
the store and the routes after it. The data is synthetic.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.webui import autotriage as at
from soc_ai.webui import rule_decisions as rd
from soc_ai.webui.alerts_query import AlertEvent, AlertGroup, GroupPage
from soc_ai.webui.chat_actions.catalog_bulk import effect_line
from sqlalchemy import select, update

from tests.test_auto_ack_ioc_hold import _clean_pair_context
from tests.test_inherited_ack_verdict_hold import RULE, _coverage, _source
from tests.test_rule_bulk_handler import ORIGIN, execute, plan_of, preview, rules_filter
from tests.test_rule_decision_api import client, run, seed  # noqa: F401 - the shared fixture
from tests.test_rule_decision_needs_you import groups  # noqa: F401 - the shared fixture

BAD = "listed.example.test"
OTHER = "second.example.test"
SRC, DST = "192.0.2.41", "192.0.2.1"
KEY = rd.rule_key(RULE)


def _blocklist(*names: str) -> BlocklistDB:
    return BlocklistDB(
        domains={
            n: [BlocklistHit(indicator=n, indicator_type="domain", source="test", tags=())]
            for n in names
        },
        loaded_sources=["test"],
    )


def _doc(sni: str | None) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "@timestamp": datetime.now(UTC).isoformat(),
        "rule": {"name": RULE},
        "source": {"ip": SRC},
        "destination": {"ip": DST},
        "event": {
            "acknowledged": False,
            "severity_label": "low",
            "dataset": "suricata.alert",
            "module": "suricata",
        },
    }
    if sni:
        doc["ssl"] = {"server_name": sni}
    return doc


async def _seed_source(maker: Any, *, no_context: bool = False) -> str:
    source = await _source(
        maker,
        citations=["(tool t_query_events)"],
        events=[_coverage(1.0)],
        context=_clean_pair_context(),
        no_context=no_context,
    )
    async with maker() as db:
        await db.execute(
            update(Investigation).where(Investigation.id == source).values(src_ip=SRC, dest_ip=DST)
        )
        await db.commit()
    return source


def _sweep(
    c: TestClient, source: str, alerts: dict[str, str | None], blocklist: Any, **ctx_extra: Any
) -> Any:
    """One fan-out of *source* over *alerts* (id to SNI). Returns the status."""
    state = c.app.state  # type: ignore[attr-defined]
    state.settings.auto_ack_fp_enabled = True
    for aid, sni in alerts.items():
        state.elastic.docs[aid] = _doc(sni)
    status = at.AutoTriageStatus()
    acks = [
        at.InheritedAck(alert_es_id=a, rule_name=RULE, inherited_from=source, confidence=0.9)
        for a in alerts
    ]
    ctx = SimpleNamespace(
        auth=AsyncMock(), settings=state.settings, audit=None, blocklist=blocklist, **ctx_extra
    )

    async def go(_maker: Any) -> None:
        with patch(
            "soc_ai.tools.write_exec.execute_write_tool", AsyncMock(return_value=({}, None))
        ):
            await at._ack_inherited_fps(state, ctx, acks, status)

    run(c, go)
    return status


def _records(c: TestClient, source: str) -> list[dict[str, Any]]:
    async def go(maker: Any) -> list[dict[str, Any]]:
        async with maker() as db:
            rows = await db.scalars(
                select(InvestigationEvent.payload)
                .where(
                    InvestigationEvent.investigation_id == source,
                    InvestigationEvent.kind == inv_svc.INHERITED_HOLD_EVENT_KIND,
                )
                .order_by(InvestigationEvent.sequence)
            )
            return [dict(p) for p in rows.all()]

    return run(c, go)


def _rule_item(c: TestClient) -> dict[str, Any] | None:
    body = c.get("/api/v1/needs-you/items").json()
    assert body["unknown"] == []
    return next((i for i in body["items"] if i["type"] == "rule"), None)


def test_the_hold_leaves_one_record_that_names_the_alert_the_indicator_and_the_cause(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    status = _sweep(client, source, {"ev-1": BAD, "ev-2": None}, _blocklist(BAD))
    assert status.inherited_refused == {"ioc_hit": 1}
    (record,) = _records(client, source)
    assert record["reason"] == "ioc_hit"
    (entry,) = record["alerts"]
    assert (entry["alert_id"], entry["indicators"]) == ("ev-1", [BAD])
    assert (entry["src_ip"], entry["dest_ip"], entry["severity"]) == (SRC, DST, "low")


def test_a_sweep_that_repeats_writes_no_second_record(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    for _ in range(3):
        _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    first = _records(client, source)
    assert len(first) == 1 and len(first[0]["alerts"]) == 1
    # The time of the last write shows that the repeat wrote nothing.
    assert first[0]["last_at"] == first[0]["first_at"]
    # A second alert goes into the same record.
    _sweep(client, source, {"ev-1": BAD, "ev-2": OTHER}, _blocklist(BAD, OTHER))
    (record,) = _records(client, source)
    assert [e["alert_id"] for e in record["alerts"]] == ["ev-1", "ev-2"]


def test_the_record_and_the_rule_page_name_the_feed_of_the_hit(
    client: TestClient,  # noqa: F811
) -> None:
    """rv-hold-1: only one log line named the feed of a held sibling."""
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    (entry,) = _records(client, source)[0]["alerts"]
    assert entry["indicator_feeds"] == [{"indicator": BAD, "feeds": ["test"]}]
    (held,) = client.get(f"/api/v1/rule-decisions/{KEY}").json()["heldAlerts"]
    assert held["feeds"] == ["test"]
    assert held["note"] == (
        f"A blocklist or a MISP event lists {BAD}. Source of the hit: test. "
        "soc-ai leaves this alert open. Examine the hit before you acknowledge the alert."
    )
    # Another feed lists the indicator after a reload: the record takes it.
    other = BlocklistDB(
        domains={
            BAD: [BlocklistHit(indicator=BAD, indicator_type="domain", source="later", tags=())]
        },
        loaded_sources=["later"],
    )
    _sweep(client, source, {"ev-1": BAD}, other)
    (record,) = _records(client, source)
    assert record["alerts"][0]["indicator_feeds"] == [{"indicator": BAD, "feeds": ["later"]}]
    # The same feed again writes nothing.
    _sweep(client, source, {"ev-1": BAD}, other)
    assert _records(client, source) == [record]


def _listed_pair_context(**patch_: Any) -> dict[str, Any]:
    context = _clean_pair_context()
    context["enrichments"][DST] = {
        "indicator": DST,
        "indicator_type": "ip",
        "blocklist_hits": [],
        "misp_hits": [],
        **patch_,
    }
    return context


def _source_with(client: TestClient, context: dict[str, Any]) -> str:  # noqa: F811
    async def go(maker: Any) -> str:
        source = await _seed_source(maker)
        async with maker() as db:
            await db.execute(
                update(InvestigationEvent)
                .where(
                    InvestigationEvent.investigation_id == source,
                    InvestigationEvent.kind == "enriched_alert_context",
                )
                .values(payload=context)
            )
            await db.commit()
        return source

    return run(client, go)


def _alert_of_source(client: TestClient, source: str) -> str:  # noqa: F811
    async def go(maker: Any) -> str:
        async with maker() as db:
            row = await db.get(Investigation, source)
            return str(row.alert_es_id)

    return run(client, go)


def test_a_hit_in_the_source_records_each_alert_that_it_holds(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    """rv-flows-1: the rule stated 1 held alert while 6 alerts stayed open."""
    hit = {"indicator": DST, "indicator_type": "ip", "source": "abuse.ch ThreatFox", "tags": []}
    source = _source_with(client, _listed_pair_context(blocklist_hits=[hit]))
    own = _alert_of_source(client, source)
    ids = [f"ev-{n}" for n in range(5)]
    for _ in range(2):
        status = _sweep(client, source, dict.fromkeys([own, *ids]), _blocklist())
    assert status.inherited_refused == {"ioc_hit": 6}
    assert status.inherited_acked == 0
    (record,) = _records(client, source)
    # The own alert of the source has the record of the source.
    assert [e["alert_id"] for e in record["alerts"]] == ids
    feeds = [{"indicator": DST, "feeds": ["abuse.ch ThreatFox"]}]
    assert all(e["indicators"] == [DST] for e in record["alerts"])
    assert all(e["indicator_feeds"] == feeds for e in record["alerts"])
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    held = {a["alertId"] for a in page["heldAlerts"]}
    assert set(ids) <= held
    item = _rule_item(client)
    assert item is not None
    assert "6 alerts of this rule" in item["why"] and DST in item["why"]


def test_a_failed_read_in_the_source_records_each_alert_with_the_cause(
    client: TestClient,  # noqa: F811
) -> None:
    from soc_ai.webui import rule_decisions as rules

    context = {**_clean_pair_context(), "prefetch_gaps": {"network.community_id": "TimeoutError"}}
    source = _source_with(client, context)
    _sweep(client, source, {"ev-1": None}, _blocklist())
    (record,) = _records(client, source)
    assert (record["reason"], record["cause"]) == ("ioc_unread", "source_flow_unread")
    held = inv_svc.HeldInheritedAlert("ev-1", "ioc_unread", cause="source_flow_unread")
    assert rules.held_alert_note(held) == (
        "The investigation that gave the verdict could not read the records of its connection. "
        "soc-ai leaves this alert open. Investigate the alert."
    )


def test_a_hold_that_is_no_blocklist_fact_records_no_alert(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: a source under the threshold holds its group with no such record."""

    async def low(maker: Any) -> str:
        source = await _seed_source(maker)
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == source).values(confidence=0.2)
            )
            await db.commit()
        return source

    source = run(client, low)
    status = _sweep(client, source, {"ev-1": None}, _blocklist())
    assert status.inherited_refused == {"below_threshold": 1}
    assert _records(client, source) == []


@pytest.mark.asyncio
async def test_a_full_record_stays_at_its_size_and_settles(
    settings_kratos: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the cap the record drops the alerts that no sweep holds now. A sweep
    over more held alerts than the cap writes one time and not each time."""
    from tests.test_rule_decision_selection import maker_for

    monkeypatch.setattr(inv_svc, "_INHERITED_HOLD_MAX", 3)
    maker = await maker_for(settings_kratos)
    source = await _seed_source(maker)

    def held(*ids: str) -> list[inv_svc.HeldInheritedAlert]:
        return [inv_svc.HeldInheritedAlert(i, "ioc_hit", (BAD,)) for i in ids]

    async with maker() as db:
        write = inv_svc.record_inherited_alert_holds
        assert await write(db, source, "ioc_hit", held("a", "b"))
        assert await write(db, source, "ioc_hit", held("b", "c", "d"))
        assert not await write(db, source, "ioc_hit", held("b", "c", "d"))
        # The record is full of alerts that are still held. It says so one time.
        assert await write(db, source, "ioc_hit", held("b", "c", "d", "e"))
        assert not await write(db, source, "ioc_hit", held("b", "c", "d", "e"))
        await db.commit()
        rows = await inv_svc.held_inherited_alerts(db, window_days=7)
    assert {r.alert_es_id for r in rows} == {"b", "c", "d"}
    # The count of a full record is a lower bound, and the sentence says so.
    assert rd.held_alerts_sentence(rows).startswith("soc-ai leaves at least 3 alerts of this rule")
    assert "at least" not in rd.held_alerts_sentence(held("b", "c", "d"))


def test_the_timeline_of_a_full_record_states_a_lower_bound() -> None:
    from soc_ai.api.webui._timeline import _inherited_hold_detail

    payload = {"reason": "ioc_hit", "alerts": [{"alert_id": "a", "indicators": [BAD]}]}
    assert "at least" not in _inherited_hold_detail(payload)
    assert "leaves at least 1 alert of" in _inherited_hold_detail({**payload, "more": True})


def test_a_source_with_no_results_records_the_alerts_with_the_cause(
    client: TestClient,  # noqa: F811
) -> None:
    async def go(maker: Any) -> str:
        return await _seed_source(maker, no_context=True)

    source = run(client, go)
    _sweep(client, source, {"ev-1": None}, _blocklist())
    (record,) = _records(client, source)
    assert (record["reason"], record["cause"]) == ("ioc_unread", "source_no_results")
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["heldAlerts"][0]["note"] == (
        "The investigation that gave the verdict recorded no blocklist and MISP results. "
        "soc-ai leaves this alert open. Investigate the alert."
    )


def test_needs_you_shows_the_rule_of_a_held_alert_with_no_open_false_positive(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    # The source is acknowledged, so the rule has no open false positive.
    assert _rule_item(client) is None
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))

    item = _rule_item(client)
    assert item is not None
    assert (item["title"], item["count"], item["heldAlerts"]) == (RULE, 0, 1)
    assert item["detail"] == "1 held alert."
    assert item["why"] == (
        "soc-ai leaves 1 alert of this rule with a false positive verdict open, because a "
        f"blocklist or a MISP event lists {BAD}. Examine the hit before you acknowledge it."
    )
    assert item["action"]["label"] == "Examine the held alerts"
    assert item["verdict"] is None and item["severity"] == "low"
    assert {m["address"] for m in item["machines"]} == {SRC, DST}
    count = client.get("/api/v1/needs-you").json()
    items = client.get("/api/v1/needs-you/items").json()
    assert count["rules_waiting"] == 1
    assert count["decisions"] == items["total"]


def test_the_wait_of_a_rule_of_held_alerts_starts_at_the_alert(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    """M10: the source is 3 days old, and its alert is new. The rule waits since the alert."""
    source = run(client, _seed_source)

    async def older(maker: Any) -> None:
        async with maker() as db:
            at_ = utcnow() - timedelta(days=3)
            await db.execute(
                update(Investigation)
                .where(Investigation.id == source)
                .values(created_at=at_, finished_at=at_)
            )
            await db.commit()

    run(client, older)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    item = _rule_item(client)
    assert item is not None and item["heldAlerts"] == 1
    assert item["since"] == item["eventAt"] == item["oldestEventAt"]


def test_the_reason_filter_and_the_window_apply_to_a_held_alert(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))

    def rules(**params: Any) -> int:
        got = client.get("/api/v1/needs-you/items", params=params).json()
        return sum(1 for i in got["items"] if i["type"] == "rule")

    old = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    assert rules(reason="ioc_hit") == 1
    assert rules(reason="high_stakes") == 0
    assert rules(since=old) == 1
    assert rules(until=old) == 0


def test_a_hit_on_the_pair_takes_the_words_of_checked_evidence_away(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    seed(client, "ev-own", rule=RULE, reason="high_stakes")
    item = _rule_item(client)
    assert item is not None and "It has checked evidence." in item["why"]
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    item = _rule_item(client)
    assert item is not None
    assert item["why"].startswith("soc-ai leaves 1 alert of this rule")
    assert BAD in item["why"] and "checked evidence" not in item["why"]
    assert (item["count"], item["heldAlerts"]) == (1, 1)


@pytest.mark.parametrize("end", ["acknowledged", "gone"])
def test_an_alert_that_the_grid_closed_leaves_each_surface(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
    end: str,
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    docs = client.app.state.elastic.docs  # type: ignore[attr-defined]
    if end == "gone":
        docs.pop("ev-1")
    else:
        docs["ev-1"]["event"]["acknowledged"] = True

    async def step(_maker: Any) -> None:
        # The minute step of the app reads the grid for the held alerts too.
        assert await rd.background_step(client.app.state) is True  # type: ignore[attr-defined]

    run(client, step)
    assert _rule_item(client) is None
    assert client.get(f"/api/v1/rule-decisions/{KEY}").json()["heldAlertsTotal"] == 0


def test_leave_open_takes_a_rule_with_held_alerts_alone_out_of_the_queue(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    path = f"/api/v1/rule-decisions/{KEY}"
    source = run(client, _seed_source)
    # The control: a rule that waits for nothing refuses the decision.
    assert client.get(path).json()["canLeaveOpen"] is False
    assert client.post(path, json={"decision": "leave_open"}).status_code == 409
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    assert client.get(path).json()["canLeaveOpen"] is True
    assert client.post(path, json={"decision": "leave_open"}).status_code == 202
    assert _rule_item(client) is None
    # The alert stays open, and its row on the Alerts page keeps the reason.
    docs = client.app.state.elastic.docs  # type: ignore[attr-defined]
    assert docs["ev-1"]["event"]["acknowledged"] is False


def test_the_bulk_dismiss_takes_a_rule_with_held_alerts_alone(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    answer = preview(client, **rules_filter())
    dismiss = plan_of(answer, "dismiss")
    assert dismiss["applies"] == 1
    assert (dismiss["options"]["open_false_positives"], dismiss["options"]["held_alerts"]) == (0, 1)
    line = effect_line("dismiss", dismiss, 1, {"rule": 1})
    assert "with its 1 held alert of any age." in line
    # The control: Acknowledge and Archive act on open false positives only.
    assert [plan_of(answer, v)["applies"] for v in ("acknowledge", "archive")] == [0, 0]
    # A window that holds no event of the alert holds no work.
    old = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    window = {"until": old, "since": (datetime.now(UTC) - timedelta(days=9)).isoformat()}
    assert not any(p["applies"] for p in preview(client, **rules_filter(**window))["plans"])

    pressed = execute(client, answer, "dismiss")
    assert pressed.status_code == 200 and pressed.json()["done"] == 1
    assert _rule_item(client) is None
    undo = client.post(f"/api/v1/bulk/presses/{pressed.json()['press_id']}/undo", headers=ORIGIN)
    assert undo.json()["done"] == 1
    assert _rule_item(client) is not None


def _press(c: TestClient, path: str, body: dict[str, Any], *, ok: bool = True) -> None:
    answer = ({}, None) if ok else (None, "Security Onion refused the write")
    write = AsyncMock(return_value=answer)
    with patch("soc_ai.tools.write_exec.execute_write_tool", write):
        assert c.post(path, json=body).status_code == 200
    write.assert_awaited()


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/v1/alerts/ack-events", {"es_ids": ["ev-1"]}),
        ("/api/v1/alerts/ack-group", {"rule_name": RULE, "range": "24h"}),
    ],
)
def test_an_acknowledge_takes_the_held_alert_off_each_page_at_once(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
    path: str,
    body: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fake grid answers the group read of one rule.
    monkeypatch.setattr("tests.test_rule_decision_api.RULE", RULE)
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    assert _rule_item(client) is not None
    # The control: a write that Security Onion refuses leaves the item.
    _press(client, path, body, ok=False)
    assert _rule_item(client) is not None
    _press(client, path, body)
    assert _rule_item(client) is None


def test_the_acknowledge_of_a_later_sweep_takes_the_held_alert_off_at_once(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    """A feed that no longer lists the name releases the alert."""
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    assert _rule_item(client) is not None
    status = _sweep(client, source, {"ev-1": BAD, "ev-2": None}, _blocklist())
    assert status.inherited_acked == 2
    assert _rule_item(client) is None

    async def stored(maker: Any) -> set[str]:
        async with maker() as db:
            return set(await rd_store.states_for(db, ["ev-1", "ev-2"]))

    # The fan-out stores the state of an alert that a hold record names only.
    assert run(client, stored) == {"ev-1"}


def test_an_investigation_of_the_alert_itself_ends_the_hold_of_the_inheritance(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    seed(client, "ev-1", rule=RULE, verdict="true_positive", actions=[])
    client.app.state._rule_summary_cache = None  # type: ignore[attr-defined]
    assert _rule_item(client) is None


@pytest.mark.parametrize(
    ("verdict", "dest", "held"),
    [
        ("true_positive", DST, False),
        ("needs_more_info", DST, False),
        # The controls: the same verdict again, and a true positive on another pair.
        ("false_positive", DST, True),
        ("true_positive", "192.0.2.99", True),
    ],
)
def test_a_newer_verdict_on_the_pair_ends_the_hold_of_the_older_one(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
    verdict: str,
    dest: str,
    held: bool,
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    newer = seed(client, "ev-new", rule=RULE, verdict=verdict, reason=None, actions=[])

    async def place(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation)
                .where(Investigation.id == newer)
                .values(src_ip=SRC, dest_ip=dest, created_at=utcnow() + timedelta(seconds=1))
            )
            await db.commit()

    run(client, place)
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["heldAlertsTotal"] == (1 if held else 0)
    events = AsyncMock(return_value=[_event("ev-1")])
    with patch("soc_ai.webui.alerts_query.fetch_group_events", events):
        (row,) = client.get("/api/v1/alerts/events", params={"rule_name": RULE}).json()
    # The note of the hold and the verdict of the row agree.
    assert row["verdict"] == (verdict if dest == DST else "false_positive")
    assert (row["holdNote"] is not None) is held


def test_a_source_outside_the_inherit_window_holds_nothing(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))

    async def go(maker: Any) -> tuple[int, int]:
        async with maker() as db:
            near = await inv_svc.held_inherited_alerts(db, window_days=7)
            await db.execute(
                update(Investigation)
                .where(Investigation.id == source)
                .values(created_at=utcnow() - timedelta(days=8))
            )
            await db.commit()
            return len(near), len(await inv_svc.held_inherited_alerts(db, window_days=7))

    assert run(client, go) == (1, 0)


def _event(es_id: str, *, acknowledged: bool = False) -> AlertEvent:
    return AlertEvent(
        es_id=es_id,
        timestamp=datetime.now(UTC).isoformat(),
        src=SRC,
        dst=DST,
        severity="low",
        host="—",
        src_ip=SRC,
        dst_ip=DST,
        acknowledged=acknowledged,
    )


def test_the_alerts_row_and_its_group_state_the_hold(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD, "ev-3": BAD}, _blocklist(BAD))
    events = [_event("ev-1"), _event("ev-2"), _event("ev-3", acknowledged=True)]
    with patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=events)):
        rows = client.get("/api/v1/alerts/events", params={"rule_name": RULE}).json()
    by_id = {r["id"]: r for r in rows}
    assert by_id["ev-1"]["holdReason"] == "ioc_hit"
    assert by_id["ev-1"]["holdNote"] == (
        f"A blocklist or a MISP event lists {BAD}. Source of the hit: test. "
        "soc-ai leaves this alert open. "
        "Examine the hit before you acknowledge the alert."
    )
    # The controls: an alert with no hold, and one that a person acknowledged.
    assert by_id["ev-2"]["holdNote"] is None
    assert by_id["ev-3"]["holdNote"] is None

    group = AlertGroup(
        rule_name=RULE,
        count=3,
        severity="low",
        latest_ts=datetime.now(UTC).isoformat(),
        latest_id="ev-1",
        kind="suricata",
    )
    page = GroupPage(groups=[group], total=3, truncated=False, other_docs=0)
    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=page)):
        (row,) = client.get("/api/v1/alerts", params={"range": "24h"}).json()["groups"]
    assert (row["heldAlerts"], row["heldHit"]) == (2, True)
    assert BAD in row["heldNote"]


def test_the_timeline_of_the_source_names_the_alerts_and_the_indicator(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    body = client.get(f"/api/v1/investigations/{source}").json()
    (step,) = [s for s in body["timeline"] if "inherits this verdict open" in s["title"]]
    assert step["title"] == "Left 1 alert that inherits this verdict open"
    assert BAD in step["detail"] and "ev-1" in step["detail"]


def test_a_failed_record_stops_no_acknowledge(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    boom = AsyncMock(side_effect=RuntimeError("the store did not answer"))
    with patch.object(inv_svc, "record_inherited_alert_holds", boom):
        status = _sweep(client, source, {"ev-1": BAD, "ev-2": None}, _blocklist(BAD))
    assert status.inherited_acked == 1
    assert status.inherited_refused == {"ioc_hit": 1}


# ── An investigation with a hit and no recommended acknowledge ──────────────


def test_the_page_and_needs_you_state_the_hold_of_an_investigation_with_no_action(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    """Audit walk-held-flows-3: the page said "Acknowledge this detection to
    close it", and Needs you had no row."""
    held = [("auto_ack_skipped", {"reason": "ioc_hit", "indicators": ["203.0.113.5"]})]
    inv_id = seed(client, "ev-own", rule=RULE, reason=None, actions=[], events=held)
    client.app.state.elastic.docs["ev-own"] = _doc(None)  # type: ignore[attr-defined]

    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["actions"] == []
    assert "matched a blocklist or a MISP event" in body["ackHold"]
    item = _rule_item(client)
    assert item is not None
    assert (item["count"], item["heldAlerts"], item["acknowledges"]) == (0, 1, 0)
    assert "203.0.113.5" in item["why"]
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert [a["alertId"] for a in page["heldAlerts"]] == ["ev-own"]


def test_an_investigation_with_no_action_and_another_hold_is_no_item(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    """The control: the hold high_stakes on a run with no action keeps its place
    outside the queue, and the page still states it."""
    inv_id = seed(client, "ev-own", rule=RULE, reason="high_stakes", actions=[])
    assert _rule_item(client) is None
    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["ackHold"].startswith("soc-ai holds this acknowledge.")


def test_a_run_with_a_recommended_acknowledge_is_counted_one_time(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    seed(client, "ev-own", rule=RULE, reason="ioc_hit")
    item = _rule_item(client)
    assert item is not None and (item["count"], item["heldAlerts"]) == (1, 0)


def test_the_source_page_names_the_inheriting_alerts_that_stay_open(
    client: TestClient,  # noqa: F811
) -> None:
    source = run(client, _seed_source)
    assert client.get(f"/api/v1/investigations/{source}").json()["ackHold"] is None
    _sweep(client, source, {"ev-1": BAD}, _blocklist(BAD))
    assert BAD in client.get(f"/api/v1/investigations/{source}").json()["ackHold"]


@pytest.mark.parametrize("actions", [[], None])
def test_the_alerts_row_states_the_hold_of_the_own_investigation(
    client: TestClient,  # noqa: F811
    actions: list[Any] | None,
) -> None:
    held = [("auto_ack_skipped", {"reason": "ioc_hit", "indicators": ["203.0.113.5"]})]
    seed(client, "ev-1", rule=RULE, reason=None, actions=actions, events=held)
    with patch(
        "soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[_event("ev-1")])
    ):
        (row,) = client.get("/api/v1/alerts/events", params={"rule_name": RULE}).json()
    assert row["investigated"] is True
    assert "203.0.113.5" in row["holdNote"]
