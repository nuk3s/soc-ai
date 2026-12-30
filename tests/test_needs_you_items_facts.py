"""The prepared row of Needs you: each item states the facts of its decision (NY1).

``GET /needs-you/items`` gives each item its verdict, confidence, impact,
severity, at most three machines with the count of the rest, the time of the
newest event, why it waits and the action that waits with what it writes. A
value that soc-ai does not hold is null, never a guess.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.webui.alerts_query import GroupPage

from tests.test_campaign_facts import (
    LEASED,
    OUTSIDE,
    TARGET,
    alert_doc,
    seed_hosts,
    seed_run,
)

_NO_GROUPS = "soc_ai.webui.alerts_query.fetch_groups"
_GROUPS = "soc_ai.api.webui.routes_alerts.untriaged_group_count"

FIELDS = {
    "type",
    "id",
    "title",
    "detail",
    "since",
    "href",
    "stage",
    # The activity status of a campaign item (round 3, Q4). Null on every
    # other item.
    "campaignStatus",
    "verdict",
    "confidence",
    "impact",
    "severity",
    "machines",
    "machinesMore",
    "eventAt",
    "why",
    "action",
    # The bottom line and the actions of the row (lab round 2026-11-22, QU1).
    "headline",
    "actions",
    # The part and the age group of the item (QU2).
    "part",
    "ageGroup",
    "machinesDirected",
    "newFacts",
    # The item of a rule with open false positives (round 3, RS3). Null on
    # every other item.
    "count",
    "confident",
    "weak",
    # The floor of the alert groups item under a page window (review of lane
    # H 2026-12-15). Null on every other item.
    "floor",
    # The alerts that the row button of a rule takes: the count of its plan
    # (lane B review 2026-12-15). Null on every other item.
    "acknowledges",
    "onTruePositive",
    # The held alerts of a rule item. Null on every other item.
    "heldAlerts",
    # The oldest event of a rule (M10).
    "oldestEventAt",
    # The related objects of an investigation item (lab round 2026-11-22,
    # AC2). Null on every other item.
    "relatedCount",
    "verdictsDiffer",
    "differingVerdicts",
    "relatedGroupId",
    # The row offers "Close with no verdict" by this field (lab round
    # 2026-11-22, EX4). False on every item that does not wait by its verdict.
    "canCloseNoVerdict",
    # The row offers "Mark as handled" by this field (owner decision
    # 2026-11-23). False on every item with a step that the console writes.
    "canMarkHandled",
    # The authorization of an investigation item, for its tag (review 2
    # B4). Null on every other item.
    "authorization",
    # The short reason of the row and its label (P-08).
    "reasonShort",
    "reasonShortLabel",
    # The persons of an investigation item (P-09). Null on every other item.
    "owner",
    "ownerSince",
    "verdictChange",
}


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


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            return await work(db)

    return asyncio.run(go())


def _escalate(alert_id: str) -> list[dict[str, Any]]:
    return [
        {
            "tool_name": "escalate_to_case",
            "tool_args": {"alert_id": alert_id, "case_title": "t", "case_description": "d"},
            "rationale": "Open a case for the upload.",
        }
    ]


def _context(alert_id: str, src: str, dst: str, severity: str | None) -> dict[str, Any]:
    from soc_ai.store.auth import utcnow

    doc = alert_doc(alert_id, utcnow(), src=src, dst=dst)
    if severity is not None:
        doc["severity_label"] = severity
    return {"alert": doc}


def _items(client: TestClient, groups: UntriagedGroups = UntriagedGroups(0)) -> dict[str, Any]:
    with (
        patch(_NO_GROUPS, AsyncMock(return_value=GroupPage([], 0))),
        patch(_GROUPS, AsyncMock(return_value=groups)),
    ):
        res = client.get("/api/v1/needs-you/items")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _by_id(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in body["items"]}


def test_an_investigation_with_a_waiting_action_states_its_facts(client: TestClient) -> None:
    async def work(db: Any) -> str:
        await seed_hosts(db)
        return await seed_run(
            db,
            "alert-x1",
            src=LEASED,
            dst=OUTSIDE,
            context=_context("alert-x1", LEASED, OUTSIDE, "High"),
            report={"recommended_actions": _escalate("alert-x1"), "impact": "succeeded"},
        )

    run = _do(client, work)
    item = _by_id(_items(client))[run]
    assert set(item) == FIELDS
    assert item["verdict"] == "true_positive"
    assert item["confidence"] == pytest.approx(0.85)
    assert item["impact"] == "succeeded"
    assert item["severity"] == "high"
    # The Hosts data names the leased address. The outside address has no name.
    assert item["machines"] == [
        {"name": "laptop-1", "address": LEASED, "machineKey": "mac:l1"},
        {"name": None, "address": OUTSIDE, "machineKey": None},
    ]
    assert item["machinesMore"] == 0
    assert item["eventAt"] is not None
    assert item["why"] == "1 recommended action waits for a person."
    assert item["action"] == {
        "label": "Escalate to case",
        "writes": "Opens a case in Security Onion.",
    }


def test_a_verdict_that_needs_more_info_holds_no_impact_and_no_severity(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL. A value that soc-ai does not hold is null, never a guess."""

    async def work(db: Any) -> str:
        await seed_hosts(db)
        return await seed_run(
            db,
            "alert-m1",
            src=OUTSIDE,
            dst=OUTSIDE,
            verdict="needs_more_info",
            context=_context("alert-m1", OUTSIDE, OUTSIDE, None),
        )

    run = _do(client, work)
    item = _by_id(_items(client))[run]
    assert item["verdict"] == "needs_more_info"
    assert item["impact"] is None
    # The stored document states no severity.
    assert item["severity"] is None
    assert item["machines"] == [{"name": None, "address": OUTSIDE, "machineKey": None}]
    # The run stores no open question and its text names no gap. The row claims
    # no more than that: "states no open question" was false beside a page
    # that listed one (pilot item 5).
    assert item["why"] == "The verdict needs more info."
    assert item["action"] == ny_facts.VERDICT_ACTION.model_dump()
    # The step opens the investigation. "Override verdict" is the button of that
    # page, and the link of the row opened no dialog (panel of 1.6.2, L5).
    assert item["action"]["label"] == "Decide on the verdict"


def test_a_verdict_that_needs_more_info_states_what_soc_ai_needs(client: TestClient) -> None:
    """Round 3 part 2, P2: the 17 rows "Needs more info" of Needs you stated
    no missing fact. The row states the first open question that the
    investigation page shows, from the transcript of the run, and the count."""
    first = "Did web-1 run the downloaded file after 10:02 UTC"
    second = "Which account opened the session from 198.51.100.7?"

    async def work(db: Any) -> tuple[str, str]:
        await seed_hosts(db)
        many = await seed_run(
            db,
            "alert-q1",
            src=OUTSIDE,
            dst=OUTSIDE,
            verdict="needs_more_info",
            events=[
                {"kind": "investigation_transcript", "payload": {"open_questions": [first, second]}}
            ],
        )
        one = await seed_run(
            db,
            "alert-q2",
            src=OUTSIDE,
            dst=OUTSIDE,
            verdict="needs_more_info",
            events=[{"kind": "investigation_transcript", "payload": {"open_questions": [second]}}],
        )
        return many, one

    many, one = _do(client, work)
    items = _by_id(_items(client))
    assert items[many]["why"] == (
        f"The verdict needs more info. The first of 2 open questions: {first}."
    )
    assert items[one]["why"] == f"The verdict needs more info. Open question: {second}"
    # Negative control: a true positive with a waiting action keeps its own why.
    assert all(
        "open question" not in str(i["why"])
        for i in items.values()
        if i["verdict"] != "needs_more_info"
    )


def test_the_why_reads_the_list_that_the_investigation_page_shows() -> None:
    """The row and the page read one function, so the two state one list."""
    assert ny_facts.verdict_why([]) == "The verdict needs more info."
    assert ny_facts.verdict_why([], "The auth log would confirm a login.") == (
        "The verdict needs more info. The reasoning says: The auth log would confirm a login."
    )
    # A recorded question wins over the sentence of the reasoning.
    assert ny_facts.verdict_why(["Which host?"], "The log is missing.") == (
        "The verdict needs more info. Open question: Which host?"
    )
    assert ny_facts.verdict_why(["  ", "Which host?"]) == (
        "The verdict needs more info. Open question: Which host?"
    )


_GAP = "The auth log of web-1 would confirm a login after the scan."


def test_the_row_and_the_page_state_one_gap(client: TestClient) -> None:
    """Pilot item 5: the row said "states no open question", and the page listed one."""
    text = f"A host scanned web-1. {_GAP}"
    analyst = {
        "resolved_via": "manual",
        "resolved_by": "analyst-1",
        "resolved_at": "2026-12-01T00:00:00+00:00",
    }

    async def work(db: Any) -> dict[str, str]:
        async def nmi(alert: str, summary: str, **over: Any) -> str:
            report = {"verdict": "needs_more_info", "confidence": 0.5, "summary": summary, **over}
            return await seed_run(
                db, alert, src=OUTSIDE, dst=OUTSIDE, verdict="needs_more_info", report=report
            )

        return {
            "gap": await nmi("alert-g1", text),
            # The headline of this row is the gap itself.
            "headline": await nmi("alert-g2", _GAP),
            "question": await nmi("alert-g3", text, open_questions=["Which host?"]),
            "analyst": await nmi("alert-g4", text, resolution=analyst),
            "none": await nmi("alert-g5", "A port scan from a known scanner."),
        }

    ids = _do(client, work)
    items = _by_id(_items(client))
    page = {
        name: client.get(f"/api/v1/investigations/{run}").json()["openQuestionGap"]
        for name, run in ids.items()
    }
    assert page == {
        "gap": _GAP,
        "headline": _GAP,
        "question": None,
        "analyst": None,
        "none": None,
    }
    plain = "The verdict needs more info."
    assert items[ids["gap"]]["why"] == f"{plain} The reasoning says: {_GAP}"
    # The bottom line of the row states the sentence, so why does not repeat it.
    assert items[ids["headline"]]["headline"].startswith(_GAP)
    assert items[ids["headline"]]["why"] == plain
    assert items[ids["analyst"]]["why"] == plain
    assert items[ids["none"]]["why"] == plain


@pytest.mark.parametrize(
    ("texts", "gap"),
    [
        (
            [
                "The scan came from 10.0.0.5. "
                "The auth log of the target would confirm a login after the scan."
            ],
            "The auth log of the target would confirm a login after the scan.",
        ),
        (
            ["A port scan.", "No evidence shows a login. Nothing else."],
            "No evidence shows a login.",
        ),
        (["A port scan from a known scanner.", "It is routine."], None),
        ([None, ""], None),
        # An address stays whole, and a text with no stop gets one.
        (["The log of 10.0.0.1 is missing"], "The log of 10.0.0.1 is missing."),
    ],
)
def test_the_gap_is_the_first_sentence_that_names_one(
    texts: list[str | None], gap: str | None
) -> None:
    """The cases of the console rule that this function replaced."""
    assert _timeline.gap_sentence(*texts) == gap


def test_a_severity_outside_the_ladder_is_unknown(client: TestClient) -> None:
    """NEGATIVE CONTROL. A label that is no severity reads as null."""

    async def work(db: Any) -> str:
        return await seed_run(
            db,
            "alert-m2",
            src=OUTSIDE,
            dst=OUTSIDE,
            verdict="needs_more_info",
            context=_context("alert-m2", OUTSIDE, OUTSIDE, "loud"),
        )

    run = _do(client, work)
    assert _by_id(_items(client))[run]["severity"] is None


def test_a_campaign_states_the_worst_impact_and_its_machines(client: TestClient) -> None:
    async def work(db: Any) -> None:
        await seed_hosts(db)
        await seed_run(
            db,
            "alert-h1",
            community_id="1:sess",
            context=_context("alert-h1", "192.0.2.10", TARGET, "Medium"),
            report={"impact": "attempted"},
        )
        await seed_run(
            db,
            "alert-h2",
            event_hours_ago=1,
            context=_context("alert-h2", "192.0.2.10", TARGET, "Critical"),
            report={"impact": "succeeded"},
        )

    _do(client, work)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    item = _by_id(_items(client))[str(row["id"])]
    assert item["type"] == "campaign"
    # A campaign forms from true positives. It holds no confidence of its own.
    assert item["verdict"] == "true_positive"
    assert item["confidence"] is None
    assert item["impact"] == "succeeded"
    assert item["severity"] == "critical"
    names = {m["name"] for m in item["machines"]}
    assert names == {"web-1", "actor-a"}
    assert item["eventAt"] is not None
    # The row states the story of the campaign page, first step first. It read
    # "The campaign has no decision." before (wave 2b detail lane, E2).
    assert re.fullmatch(
        r"\d{4}-\d\d-\d\d \d\d:\d\d UTC: Attempt, from actor-a to web-1\. "
        r"In the same minute: Access, from actor-a to web-1\.",
        item["why"],
    ), item["why"]
    assert item["action"]["label"] == "Decide on the campaign"
    # The reason holds no time and no stage name (P-08).
    assert (item["reasonShort"], item["reasonShortLabel"]) == (
        "actor-a got access to web-1.",
        "why",
    )


def test_the_row_of_a_lead_states_what_soc_ai_observed(client: TestClient) -> None:
    from soc_ai.store.models import EntityObservation

    from tests.test_needs_you_count import _seed_lead

    lead = _seed_lead(client)

    async def work(db: Any) -> None:
        db.add(
            EntityObservation(
                entity_kind="host",
                entity_key="10.1.2.3",
                kind="novel_process",
                spec_id="spec",
                fingerprint="print",
                source="profile",
                summary="ws-1 ran a remote tool for the first time. It is new.",
                lead_id=lead,
            )
        )
        await db.commit()

    _do(client, work)
    item = _by_id(_items(client))[str(lead)]
    assert item["reasonShort"] == "ws-1 ran a remote tool for the first time. It is new."


def test_a_lead_states_its_machines_and_no_verdict(client: TestClient) -> None:
    from tests.test_needs_you_count import _seed_lead

    lead = str(_seed_lead(client))
    item = _by_id(_items(client))[lead]
    assert item["type"] == "lead"
    assert (item["verdict"], item["confidence"], item["impact"], item["severity"]) == (
        None,
        None,
        None,
        None,
    )
    assert item["machines"] == [{"name": None, "address": "10.1.2.3", "machineKey": None}]
    # The time of the row is the clock of the window: the newest sighting of
    # the observations, or the formation time of the lead (recheck
    # 2026-12-16, finding 19). The row read a document time, and none stood.
    assert item["eventAt"] is not None
    assert item["why"] == ny_facts.LEAD_HUNTED_WHY
    assert item["action"]["label"] == "Decide on the lead"


def test_a_lead_row_names_only_the_controls_of_its_state(client: TestClient) -> None:
    """The step of a lead row names the controls that the lead page offers.

    A hunted lead offers Read hunt, Dismiss and Hunt again. A new lead offers
    Hunt this lead and Dismiss (frontend/src/components/LeadsStrip.tsx,
    LEAD_STATE_ACTIONS). Each lead row read "Promote starts an investigation."
    and no lead offers Promote since 2026-10-07 (walk of the range
    2026-11-23, F4).
    """
    from soc_ai.store.models import Lead

    from tests.test_needs_you_count import _seed_lead

    client.app.state.settings = client.app.state.settings.model_copy(
        update={"lead_auto_hunt": False}
    )
    hunted = str(_seed_lead(client))

    async def new_lead(db: Any) -> int:
        lead = Lead(status="open", entities_json=[["host", "10.1.2.4"]], kinds_json=["x"])
        db.add(lead)
        await db.commit()
        return int(lead.id)

    fresh = str(_do(client, new_lead))
    items = _by_id(_items(client))
    assert items[hunted]["action"] == {
        "label": "Decide on the lead",
        "writes": (
            "Dismiss closes the lead in soc-ai. Hunt again starts one more hunt. "
            "Nothing goes to Security Onion."
        ),
    }
    # Negative control: a lead with no hunt offers no Hunt again, and its step
    # names the hunt that it offers.
    assert items[fresh]["action"] == {
        "label": "Hunt the lead",
        "writes": "soc-ai starts a hunt. Nothing goes to Security Onion.",
    }
    for item in (items[hunted], items[fresh]):
        assert "Promote" not in item["action"]["writes"]
    assert "Hunt again" not in items[fresh]["action"]["writes"]


def test_the_alert_groups_name_no_machine(client: TestClient) -> None:
    item = _by_id(_items(client, groups=UntriagedGroups(4, True)))["alerts"]
    assert item["verdict"] == "untriaged"
    assert item["machines"] is None
    assert item["machinesMore"] == 0
    assert item["eventAt"] is None
    assert item["why"] == "At least 4 alert groups have no verdict in the last 7 days."
    assert item["action"]["label"] == "Set a verdict on each group"


def test_a_row_names_three_machines_and_counts_the_rest() -> None:
    machines = [ny_facts.NeedsYouMachineOut(address=f"192.0.2.{n}") for n in range(1, 6)]
    shown, more = ny_facts.capped([*machines, machines[0]], more=2)
    assert [m.address for m in shown or []] == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    # Two more of the list, and two that the campaign did not list.
    assert more == 4
    assert ny_facts.capped([]) == (None, 0)


# ── The order of the list (NY2) ────────────────────────────────────────────


def _item(type_: str, id_: str, **facts: Any) -> Any:
    from soc_ai.api.webui.routes_meta import NeedsYouItemOut

    return NeedsYouItemOut(type=type_, id=id_, title=id_, detail="", href=f"/{id_}", **facts)


def _order(*items: Any) -> list[str]:
    return [i.id for i in sorted(items, key=ny_facts.order_key)]


def test_the_severity_decides_first_and_a_lead_comes_last() -> None:
    """P-05: a campaign no longer comes first. It takes the place of its severity."""
    tp, nmi = "true_positive", "needs_more_info"
    assert _order(
        _item("alerts", "alerts", verdict="untriaged", severity="critical"),
        _item("lead", "lead"),
        _item("investigation", "no-severity", verdict=nmi),
        _item("investigation", "info", verdict=tp, severity="info"),
        _item("investigation", "low", verdict=tp, severity="low"),
        _item("campaign", "camp", verdict=tp, severity="medium", impact="succeeded"),
        _item("investigation", "high-nmi", verdict=nmi, severity="high"),
        _item("investigation", "crit", verdict=nmi, severity="critical"),
    ) == ["crit", "high-nmi", "camp", "low", "info", "no-severity", "lead", "alerts"]


def test_inside_a_severity_the_impact_the_verdict_then_the_newest_event_decide() -> None:
    old, new = "2026-10-01T00:00:00+00:00", "2026-11-16T00:00:00+00:00"
    tp = "true_positive"

    def high(id_: str, **facts: Any) -> Any:
        return _item("investigation", id_, severity="high", **({"verdict": tp} | facts))

    # An impact that the item does not state sorts as unknown.
    assert _order(
        high("none", impact="none", eventAt=new),
        high("nmi", verdict="needs_more_info", eventAt=new),
        high("unstated", eventAt=old),
        high("unknown", impact="unknown", eventAt=new),
        high("attempted", impact="attempted", eventAt=old),
        high("succ-old", impact="succeeded", eventAt=old),
        high("succ-new", impact="succeeded", eventAt=new),
        _item("campaign", "camp", verdict=tp, severity="high", impact="attempted", eventAt=new),
    ) == ["succ-new", "succ-old", "camp", "attempted", "unknown", "unstated", "nmi", "none"]


def test_an_item_with_no_impact_sorts_by_severity_and_time() -> None:
    """NEGATIVE CONTROL. No impact is no reason to sort an item first or last."""
    old, new = "2026-10-01T00:00:00+00:00", "2026-11-16T00:00:00+00:00"
    items = [
        _item("lead", "no-time"),
        _item("lead", "low-new", severity="low", eventAt=new),
        _item("lead", "plain-new", eventAt=new),
        _item("lead", "high-old", severity="high", eventAt=old),
        _item("lead", "plain-old", eventAt=old),
    ]
    order = [i.id for i in sorted(items, key=ny_facts.order_key)]
    assert order == ["high-old", "low-new", "plain-new", "plain-old", "no-time"]


def test_the_list_states_the_true_positive_before_the_older_verdicts(client: TestClient) -> None:
    async def work(db: Any) -> dict[str, str]:
        await seed_hosts(db)
        return {
            "old": await seed_run(
                db,
                "alert-o1",
                src=OUTSIDE,
                dst=OUTSIDE,
                verdict="needs_more_info",
                event_hours_ago=40 * 24,
                created_minutes_ago=40 * 24 * 60,
            ),
            "new": await seed_run(
                db,
                "alert-n1",
                src=OUTSIDE,
                dst=OUTSIDE,
                verdict="needs_more_info",
                event_hours_ago=1,
            ),
            "tp": await seed_run(
                db,
                "alert-x1",
                src=LEASED,
                dst=OUTSIDE,
                event_hours_ago=5,
                report={"recommended_actions": _escalate("alert-x1"), "impact": "attempted"},
            ),
        }

    runs = _do(client, work)
    from tests.test_needs_you_count import _seed_lead

    lead = str(_seed_lead(client))
    body = _items(client, groups=UntriagedGroups(2))
    order = [i["id"] for i in body["items"]]
    # This week first (QU2). The lead formed now, and the time of its row is
    # the clock of the window (recheck 2026-12-16, finding 19). The alert
    # groups count the last 7 days.
    # A lead has no severity and comes after the investigations (P-05).
    assert order == [runs["tp"], runs["new"], lead, "alerts", runs["old"]]
    # The cap keeps the items of this week, and the total counts every item.
    with patch("soc_ai.api.webui.routes_meta.NEEDS_YOU_ITEMS_MAX", 2):
        capped = _items(client, groups=UntriagedGroups(2))
    assert [i["id"] for i in capped["items"]] == [runs["tp"], runs["new"]]
    # Three investigations, the lead and the two alert groups.
    assert capped["total"] == 6


def test_a_lead_of_a_campaign_and_a_decided_campaign_are_no_items(client: TestClient) -> None:
    """NEGATIVE CONTROL. The campaign is the item, and a decision takes it out."""
    from tests.test_campaign_lead_needs_you import _seed as seed_campaign_leads

    seeded = seed_campaign_leads(client)
    body = _items(client)
    assert {i["id"] for i in body["items"] if i["type"] == "lead"} == set()
    assert [i["id"] for i in body["items"] if i["type"] == "campaign"] == [str(seeded["campaign"])]
    res = client.post(
        f"/api/v1/campaigns/{seeded['campaign']}/close", json={"reason": "accepted_risk"}
    )
    assert res.status_code == 200, res.text
    assert [i for i in _items(client)["items"] if i["type"] == "campaign"] == []
    # Open again: the campaign waits again.
    client.post(f"/api/v1/campaigns/{seeded['campaign']}/reopen", json={})
    assert str(seeded["campaign"]) in [i["id"] for i in _items(client)["items"]]


def test_a_high_investigation_is_not_lost_behind_the_cap_of_the_list(client: TestClient) -> None:
    """P-05. The read of the investigations sorts by impact, and it kept the size of the page.

    A High attempt behind as many Medium successes as the page holds was in no page.
    """

    async def work(db: Any) -> str:
        await seed_hosts(db)
        ids = []
        for n, (severity, impact) in enumerate(
            [("medium", "succeeded"), ("medium", "succeeded"), ("high", "attempted")]
        ):
            alert = f"alert-cap{n}"
            ids.append(
                await seed_run(
                    db,
                    alert,
                    src=LEASED,
                    dst=OUTSIDE,
                    context=_context(alert, LEASED, OUTSIDE, severity),
                    report={"recommended_actions": _escalate(alert), "impact": impact},
                )
            )
        return ids[-1]

    high = _do(client, work)
    with patch("soc_ai.api.webui.routes_meta.NEEDS_YOU_ITEMS_MAX", 2):
        items = _items(client)["items"]
    assert len(items) == 2
    assert (items[0]["id"], items[0]["severity"]) == (high, "high")


# The investigations that a sweep added (panel of 1.6.2, O5). The header count
# rose while a sweep worked, and the page named no cause.


def _windowed(client: TestClient, since: str) -> dict[str, Any]:
    with (
        patch(_NO_GROUPS, AsyncMock(return_value=GroupPage([], 0))),
        patch(_GROUPS, AsyncMock(return_value=UntriagedGroups(0))),
    ):
        res = client.get("/api/v1/needs-you/items", params={"since": since})
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


async def _seed_done(
    db: Any, alert_id: str, started_by: str, *, done_hours_ago: float, **facts: Any
) -> str:
    """An investigation that finished ``done_hours_ago`` hours ago and waits."""
    from datetime import timedelta

    from soc_ai.store.auth import utcnow
    from soc_ai.store.models import Investigation

    facts.setdefault("verdict", "needs_more_info")
    run = await seed_run(db, alert_id, started_by=started_by, **facts)
    row = await db.get(Investigation, run)
    row.finished_at = utcnow() - timedelta(hours=done_hours_ago)
    await db.commit()
    return run


def test_the_list_counts_the_investigations_that_the_sweeps_added(client: TestClient) -> None:
    async def work(db: Any) -> None:
        await _seed_done(db, "sw-1", "auto-triage:scheduler", done_hours_ago=1)
        await _seed_done(db, "sw-2", "auto-triage:analyst2", done_hours_ago=23)
        # NEGATIVE CONTROLS. An investigation that an analyst started, a sweep
        # result of 25 hours, and the repeat that asks the Oracle again.
        await _seed_done(db, "an-1", "analyst2", done_hours_ago=1)
        await _seed_done(db, "old-1", "auto-triage:scheduler", done_hours_ago=25)
        await _seed_done(db, "or-1", "auto-triage:oracle-retry", done_hours_ago=1)

    _do(client, work)
    body = _items(client)
    assert body["counts_by_type"]["investigation"] == 5
    assert body["sweep_added"] == 2
    assert body["sweep_added_floor"] is False


def test_a_sweep_adds_no_item_for_an_alert_that_waited_before(client: TestClient) -> None:
    """The second verdict replaces the first: the count of the page did not rise."""

    async def work(db: Any) -> None:
        await _seed_done(db, "again", "analyst2", done_hours_ago=48, created_minutes_ago=2900)
        await _seed_done(db, "again", "auto-triage:scheduler", done_hours_ago=1)
        # NEGATIVE CONTROL. A false positive waited on nobody, so the later
        # verdict of the sweep is a new item.
        await _seed_done(
            db,
            "fresh",
            "analyst2",
            done_hours_ago=48,
            created_minutes_ago=2900,
            verdict="false_positive",
        )
        await _seed_done(db, "fresh", "auto-triage:scheduler", done_hours_ago=1)

    _do(client, work)
    body = _items(client)
    assert body["counts_by_type"]["investigation"] == 2
    assert body["sweep_added"] == 1


def test_the_sweep_count_obeys_the_window_of_the_page(client: TestClient) -> None:
    from datetime import timedelta

    from soc_ai.store.auth import utcnow

    async def work(db: Any) -> None:
        await _seed_done(db, "in-1", "auto-triage:scheduler", done_hours_ago=1)
        # The sweep finished an hour ago, and its event is 10 days old.
        await _seed_done(
            db, "out-1", "auto-triage:scheduler", done_hours_ago=1, event_hours_ago=240
        )

    _do(client, work)
    since = (utcnow() - timedelta(days=2)).isoformat() + "Z"
    assert _items(client)["sweep_added"] == 2
    assert _windowed(client, since)["sweep_added"] == 1


def test_the_sweep_count_is_a_floor_past_the_cap_of_the_read(client: TestClient) -> None:
    async def work(db: Any) -> None:
        for n in range(3):
            await _seed_done(db, f"cap-{n}", "auto-triage:scheduler", done_hours_ago=1)

    _do(client, work)
    with patch("soc_ai.api.webui.routes_meta.NEEDS_YOU_ITEMS_SCAN", 2):
        body = _items(client)
    assert (body["sweep_added"], body["sweep_added_floor"]) == (2, True)


@pytest.mark.parametrize(("waiting", "cut"), [(3, False), (5, True)])
def test_the_total_states_that_more_investigations_can_wait(
    client: TestClient, waiting: int, cut: bool
) -> None:
    """The scan of the true positives has a cap. A total at the cap is a floor.

    With 1000 true positives that waited, the answer stated a total of 500.
    """

    async def work(db: Any) -> None:
        for n in range(waiting):
            alert = f"tp-{n}"
            await seed_run(db, alert, src=OUTSIDE, dst=OUTSIDE, report={"recommended_actions": []})

    _do(client, work)
    with patch("soc_ai.api.webui.routes_meta._PENDING_ACTION_SCAN", 3):
        body = _items(client)
        leads = client.get("/api/v1/needs-you/items", params={"type": "lead"}).json()
        archived = client.get("/api/v1/needs-you/items", params={"archived": "only"}).json()
        count = client.get("/api/v1/needs-you").json()
    assert (body["total"], body["total_floor"]) == (3, cut)
    assert (body["matching"], body["matching_floor"]) == (3, cut)
    assert (count["investigations_waiting"], count["investigations_floor"]) == (3, cut)
    # The filter leaves the investigations out: its count is whole, and the total is not.
    assert (leads["matching"], leads["matching_floor"], leads["total_floor"]) == (0, False, cut)
    # The Archived view reads its own scan, and no archived investigation waits.
    assert (archived["matching"], archived["matching_floor"]) == (0, False)
    assert archived["total_floor"] is cut


def test_each_counted_investigation_is_on_a_page(client: TestClient) -> None:
    """One query gives fewer rows than the list takes. The rest stood on no page."""

    async def work(db: Any) -> None:
        for n in range(5):
            await seed_run(db, f"nmi-{n}", src=OUTSIDE, dst=OUTSIDE, verdict="needs_more_info")

    _do(client, work)
    with patch("soc_ai.store.investigations.MAX_PAGE_LIMIT", 2):
        body = _items(client)
    assert (body["matching"], body["matching_floor"]) == (5, False)
    assert len({i["id"] for i in body["items"] if i["type"] == "investigation"}) == 5


def _sweep_counts(client: TestClient) -> tuple[int, int]:
    body = _items(client)
    return body["counts_by_type"]["investigation"], body["sweep_added"]


def test_an_older_verdict_that_no_longer_waited_hides_no_new_item(client: TestClient) -> None:
    """The newest verdict before the 24 hours decides, and no older one."""

    async def work(db: Any) -> None:
        for alert, second in (("settled", "false_positive"), ("open", "needs_more_info")):
            await _seed_done(db, alert, "analyst2", done_hours_ago=72, created_minutes_ago=4400)
            await _seed_done(
                db, alert, "analyst2", done_hours_ago=48, created_minutes_ago=2900, verdict=second
            )
            await _seed_done(db, alert, "auto-triage:scheduler", done_hours_ago=1)

    _do(client, work)
    # NEGATIVE CONTROL. The alert "open" waited, so its item is not new.
    assert _sweep_counts(client) == (2, 1)


def test_a_true_positive_that_a_person_decided_did_not_wait(client: TestClient) -> None:
    async def work(db: Any) -> list[str]:
        runs = []
        for alert in ("decided", "waits"):
            runs.append(
                await _seed_done(
                    db,
                    alert,
                    "analyst2",
                    done_hours_ago=48,
                    created_minutes_ago=2900,
                    verdict="true_positive",
                    report={"recommended_actions": _escalate(alert)},
                )
            )
        return runs

    decided, _waits = _do(client, work)
    res = client.post(f"/api/v1/investigations/{decided}/actions/0/dismiss")
    assert res.status_code == 200, res.text

    async def sweep(db: Any) -> None:
        for alert in ("decided", "waits"):
            await _seed_done(db, alert, "auto-triage:scheduler", done_hours_ago=1)

    _do(client, sweep)
    # NEGATIVE CONTROL. The alert "waits" had an open action, so its item is not new.
    assert _sweep_counts(client) == (2, 1)
