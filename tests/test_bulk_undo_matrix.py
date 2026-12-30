"""The Undo of a store verb gives the earlier state back (round 2 of the bulk plan, lane 1).

The owner decided on 2026-12-19: the Undo of a bulk Dismiss restores a
campaign and a lead as if the press never happened. The dogfood found that
the toast said "Restored 5 items.", but the wait time of each campaign and
lead started again, the reason of the row changed, and the reopen of the
undo could start a campaign hunt.

The matrix covers each item type and each store verb: Dismiss and Archive,
then the Undo of the press. For each case the fields that Needs you and the
list pages show are equal before the press and after the Undo: the section,
the wait time, the reason, the order, the badge counts and the chips. The
store holds one record of each type, so the counts of the other types are
part of the check.

The change log of a campaign and the decision list of a lead keep both
records of an undone pair. Each record is marked as undone. The grid and the
Security Onion writes are fakes, and the data is synthetic.

The module carries the ``postgres`` marker: the store-postgres job runs it
on PostgreSQL too.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.auth import utcnow
from soc_ai.store.models import (
    Campaign,
    CampaignChange,
    EntityObservation,
    Hunt,
    Investigation,
    Lead,
)
from soc_ai.webui.alerts_query import GroupPage
from soc_ai.webui.rule_decisions import rule_key
from sqlalchemy import select, update

from tests.test_campaign_facts import ACTOR_2, OUTSIDE, TARGET_2, seed_hosts, seed_run
from tests.test_rule_bulk_handler import ORIGIN, grid
from tests.test_rule_decision_api import _client
from tests.test_rule_decision_selection import seed_fp

pytestmark = pytest.mark.postgres

_NO_GROUPS = "soc_ai.webui.alerts_query.fetch_groups"
RULE = "ET UNDO matrix rule"

# The keys that a page reads as a change token or as the time of the read,
# never as a fact of the store. ``updated_at`` of a lead is the token that a
# press compares (``seen``). ``when`` and ``latestRunWhen`` are ages from the
# time of the read: "42m" reads "43m" one minute later on a loaded runner.
_TOKENS = frozenset(
    {"updated_at", "generated_at", "now", "read_at", "as_of", "asOf", "when", "latestRunWhen"}
)
# The bell rows of the health of the process: the probe of the model gateway
# and the grid changes its words between two reads, whatever the store holds.
_HEALTH_ROWS = ("dep-down:",)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    # With the lead loop off, a new lead waits on the analyst: Needs you holds it.
    settings = settings_kratos.model_copy(
        update={"auto_ack_fp_enabled": True, "lead_auto_hunt": False}
    )
    with patch(_NO_GROUPS, AsyncMock(return_value=GroupPage([], 0))):
        yield from _client(settings)


def _run(client: TestClient, work: Any) -> Any:
    """Run ``work`` with one session, on the event loop of the client.

    The pool of the PostgreSQL store belongs to that loop, so each store
    read and write of the module goes through it.
    """

    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return client.portal.call(go)  # type: ignore[union-attr]


def _on_loop(client: TestClient, work: Any) -> Any:
    """Await ``work()`` on the event loop of the client."""
    return client.portal.call(work)  # type: ignore[union-attr]


def _seed_false_positive(client: TestClient, alert_id: str, *, days_ago: float) -> str:
    """One open false positive of :data:`RULE`, ``days_ago`` days back."""
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def work() -> str:
        run_id = await seed_fp(maker, alert_id, rule=RULE)
        async with maker() as db:
            await db.execute(
                update(Investigation)
                .where(Investigation.id == run_id)
                .values(event_at=utcnow() - timedelta(days=days_ago))
            )
            await db.commit()
        return run_id

    out: str = _on_loop(client, work)
    grid(client).add(alert_id)
    grid(client).docs[alert_id]["rule"]["name"] = RULE
    return out


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


# ── The store: one record of each type ─────────────────────────────────────


def _seed_campaigns(client: TestClient) -> tuple[int, int]:
    """Two campaigns. The first waits 2 days on a decision. The second opened
    again 2 days ago, after a close of 3 days ago, so its row states the
    earlier decision."""

    async def work(db: Any) -> None:
        await seed_hosts(db)
        for n in (1, 2, 3):
            await seed_run(db, f"alert-c{n}", event_hours_ago=48 + n, created_minutes_ago=40 - n)
        for n in (1, 2, 3):
            await seed_run(
                db,
                f"alert-r{n}",
                src=ACTOR_2,
                dst=TARGET_2,
                rule="ET OTHER second rule",
                event_hours_ago=60 + n,
                created_minutes_ago=40 - n,
            )

    _run(client, work)
    rows = client.get("/api/v1/campaigns").json()["rows"]
    assert len(rows) == 2, rows
    by_rule = sorted(rows, key=lambda r: r["firstEvent"])
    reopened, waiting = int(by_rule[0]["id"]), int(by_rule[1]["id"])

    async def reopen(db: Any) -> None:
        row = await db.get(Campaign, reopened)
        decided = utcnow() - timedelta(days=3)
        again = utcnow() - timedelta(days=2)
        db.add(
            CampaignChange(
                campaign_id=reopened,
                type="decided",
                detail={"decision": "closed", "reason": "test_over", "by": "casey"},
                created_at=decided,
            )
        )
        db.add(
            CampaignChange(
                campaign_id=reopened,
                type="reopened",
                detail={
                    "cause": "activity",
                    "was": {
                        "decision": "closed",
                        "reason": "test_over",
                        "note": None,
                        "by": "casey",
                        "decidedAt": decided.isoformat(),
                        "basis": {
                            "last_event": (row.first_event).isoformat(),
                            "stage": row.stage,
                            "parties": [],
                        },
                    },
                },
                created_at=again,
            )
        )
        await db.commit()

    _run(client, reopen)
    return waiting, reopened


def _seed_hunt(client: TestClient, *, hours_ago: float = 30, lead_id: int | None = None) -> str:
    """One finished hunt, ``hours_ago`` back. With ``lead_id`` it is the hunt of that lead."""
    hunt_id = f"hunt-{uuid.uuid4().hex[:12]}"

    async def work(db: Any) -> None:
        db.add(
            Hunt(
                id=hunt_id,
                objective=f"Look for beacons {hunt_id}",
                objective_hash=hunt_id,
                started_by="analyst",
                kind="lead" if lead_id is not None else "chat",
                starter="analyst",
                status="complete",
                lead_id=lead_id,
                created_at=_now() - timedelta(hours=hours_ago),
                finished_at=_now() - timedelta(hours=hours_ago - 1),
            )
        )
        if lead_id is not None:
            lead = await db.get(Lead, lead_id)
            lead.hunt_id = hunt_id
        await db.commit()

    _run(client, work)
    return hunt_id


def _seed_lead(
    client: TestClient, host: str, *, hours_ago: float, reopened_hours_ago: float | None = None
) -> int:
    """One open lead with one observation, formed ``hours_ago`` back.

    ``reopened_hours_ago``: an analyst dismissed the lead and reopened it at
    that time, so the lead waits from the reopen.
    """

    async def work(db: Any) -> int:
        at = _now() - timedelta(hours=hours_ago)
        history: list[dict[str, Any]] | None = None
        reopened: datetime | None = None
        if reopened_hours_ago is not None:
            reopened = _now() - timedelta(hours=reopened_hours_ago)
            closed = reopened - timedelta(hours=12)
            history = [
                {
                    "action": "dismissed",
                    "at": closed.isoformat(),
                    "by": "casey",
                    "reason": "benign_repeat",
                    "note": None,
                },
                {"action": "reopened", "at": reopened.isoformat(), "by": "casey"},
            ]
        lead = Lead(
            status="open",
            formed_at=at,
            updated_at=reopened or at,
            entities_json=[["host", host]],
            kinds_json=["novel_destination"],
            shadow=False,
            decisions_json=history,
            reopened_at=reopened,
        )
        db.add(lead)
        await db.flush()
        db.add(
            EntityObservation(
                entity_kind="host",
                entity_key=host,
                kind="novel_destination",
                spec_id="s",
                fingerprint=f"fp-{lead.id}",
                summary="new outbound peer",
                born_at=at,
                first_seen_at=at,
                observed_at=at,
                lead_id=lead.id,
            )
        )
        await db.commit()
        return int(lead.id)

    found: int = _run(client, work)
    return found


def _seed_investigations(client: TestClient) -> tuple[str, str]:
    """One investigation that needs more info, and one true positive with a waiting action."""

    async def work(db: Any) -> tuple[str, str]:
        nmi = await seed_run(
            db, "alert-n1", src=OUTSIDE, dst=OUTSIDE, verdict="needs_more_info", event_hours_ago=30
        )
        report = {
            "recommended_actions": [
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {
                        "alert_id": "alert-t1",
                        "case_title": "t",
                        "case_description": "d",
                    },
                    "rationale": "Open a case for the upload.",
                }
            ]
        }
        tp = await seed_run(
            db, "alert-t1", src=OUTSIDE, dst=OUTSIDE, report=report, event_hours_ago=20
        )
        return nmi, tp

    found: tuple[str, str] = _run(client, work)
    return found


def seed_store(client: TestClient) -> dict[str, Any]:
    """One record of each type that the matrix presses, beside the others."""
    waiting, reopened = _seed_campaigns(client)
    nmi, tp = _seed_investigations(client)
    for n in range(2):
        _seed_false_positive(client, f"fp-{n}", days_ago=2)
    lead = _seed_lead(client, "192.0.2.50", hours_ago=48)
    hunted = _seed_lead(client, "192.0.2.51", hours_ago=60)
    _seed_hunt(client, hours_ago=50, lead_id=hunted)
    again = _seed_lead(client, "192.0.2.52", hours_ago=96, reopened_hours_ago=48)
    _seed_hunt(client, hours_ago=80, lead_id=again)
    hunt = _seed_hunt(client)
    return {
        "campaign": waiting,
        "reopened": reopened,
        "investigation": nmi,
        "true_positive": tp,
        "rule": RULE,
        "lead": lead,
        "hunted_lead": hunted,
        "reopened_lead": again,
        "hunt": hunt,
        # The bell row of the campaign that formed.
        "notification": f"campaign:{_formed_change(client, waiting)}",
    }


def _formed_change(client: TestClient, campaign_id: int) -> int:
    async def work(db: Any) -> int:
        found = await db.scalar(
            select(CampaignChange.id).where(
                CampaignChange.campaign_id == campaign_id, CampaignChange.type == "formed"
            )
        )
        assert found is not None
        return int(found)

    out: int = _run(client, work)
    return out


# ── The pages ──────────────────────────────────────────────────────────────


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if k not in _TOKENS}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _get(client: TestClient, path: str, **params: Any) -> Any:
    res = client.get(path, params=params)
    assert res.status_code == 200, (path, res.text)
    return _clean(res.json())


def _drop_read_times(items: dict[str, Any]) -> None:
    """Take the times of the read out of one answer of ``/needs-you/items``.

    The bound of "older than 30 days" and both ends of the counts line move
    with the clock of the server. The counts line always reads 7 days here,
    so its length is a fact and its ends are not.
    """
    older = items.get("older")
    if isinstance(older, dict):
        older.pop("until", None)
    counts = items.get("alerts")
    if isinstance(counts, dict):
        since, until = (datetime.fromisoformat(counts.pop(key)) for key in ("since", "until"))
        assert until - since == timedelta(days=7), counts


# The host of each lead of :func:`seed_store`. The host page states the time
# of the last change of a lead as "Last seen" (review of the lane, finding 2).
_LEAD_HOSTS = {"lead": "192.0.2.50", "hunted_lead": "192.0.2.51", "reopened_lead": "192.0.2.52"}


def _brief_leads(hours: int) -> Any:
    """The open leads that the hunt brief lists for a window of ``hours``, in its order."""

    async def work(db: Any) -> Any:
        from soc_ai.hunting import earlier

        return await earlier._window_leads(db, _now() - timedelta(hours=hours))

    return work


def pages(client: TestClient, seeded: dict[str, Any]) -> dict[str, Any]:
    """What Needs you and the list pages show, as their routes answer it.

    The campaign page and the lead page leave out the change log and the
    decision list: the undone pair stays there by rule, and its own test
    reads it. The host page of each lead and the open leads of the hunt
    brief read the time of the last change of a lead.
    """
    # The facts of the rule items read the last health probe, and a probe
    # older than 2 minutes says nothing. One fresh probe for each read.
    state = client.app.state  # type: ignore[attr-defined]
    state._health_probe_cache = (time.monotonic(), {"es": {"ok": True}})
    out: dict[str, Any] = {
        "needs_you": _get(client, "/api/v1/needs-you"),
        "needs_you_items": _get(client, "/api/v1/needs-you/items"),
        "needs_you_archived": _get(client, "/api/v1/needs-you/items", archived="only"),
        "hunts_needs_you": _get(client, "/api/v1/hunts/needs-you"),
        "campaigns": _get(client, "/api/v1/campaigns"),
        "leads": _get(client, "/api/v1/leads", status="all", limit=200),
        "leads_needs_decision": _get(client, "/api/v1/leads", status="needs_decision"),
        "lead_counts": _get(client, "/api/v1/leads/counts"),
        "investigations": _get(client, "/api/v1/investigations"),
        "investigations_needs_you": _get(client, "/api/v1/investigations", needs_you="true"),
        "hunts": _get(client, "/api/v1/hunts"),
        "notifications": _get(client, "/api/v1/notifications"),
        "rule_decisions": _get(client, "/api/v1/rule-decisions"),
    }
    out["notifications"] = [
        row for row in out["notifications"] if not str(row.get("id", "")).startswith(_HEALTH_ROWS)
    ]
    for key in ("needs_you_items", "needs_you_archived"):
        _drop_read_times(out[key])
    for key in ("campaign", "reopened"):
        page = _get(client, f"/api/v1/campaigns/{seeded[key]}")
        page.pop("changes", None)
        out[f"campaign_page_{key}"] = page
    for key in ("lead", "hunted_lead", "reopened_lead"):
        page = _get(client, f"/api/v1/hunts/leads/{seeded[key]}")
        page.pop("decisions", None)
        out[f"lead_page_{key}"] = page
    for key, host in _LEAD_HOSTS.items():
        out[f"entity_page_{key}"] = _get(client, f"/api/v1/entity/{host}")
    # A window of 24 hours holds no lead of the seed. A window of 72 hours
    # holds the three, in the order of their last change.
    out["hunt_brief_leads"] = {f"{h}h": list(_run(client, _brief_leads(h))) for h in (24, 72)}
    return out


def _diff(before: Any, after: Any, path: str = "") -> list[str]:
    if isinstance(before, dict) and isinstance(after, dict):
        out: list[str] = []
        for key in sorted(set(before) | set(after)):
            out += _diff(before.get(key), after.get(key), f"{path}.{key}")
        return out
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        out = []
        for n, (b, a) in enumerate(zip(before, after, strict=True)):
            out += _diff(b, a, f"{path}[{n}]")
        return out
    if before != after:
        return [f"{path}: {json.dumps(before)[:200]} -> {json.dumps(after)[:200]}"]
    return []


# ── The press and the Undo ─────────────────────────────────────────────────

# The scope, the type and the reason of each press of the matrix.
CASES: dict[str, tuple[str, str, str, str]] = {
    "investigation-dismiss": ("investigations", "investigation", "investigation", "dismiss"),
    "investigation-archive": ("investigations", "investigation", "investigation", "archive"),
    "true-positive-dismiss": ("investigations", "investigation", "true_positive", "dismiss"),
    "rule-dismiss": ("needs_you", "rule", "rule", "dismiss"),
    "rule-archive": ("needs_you", "rule", "rule", "archive"),
    "campaign-dismiss": ("campaigns", "campaign", "campaign", "dismiss"),
    "reopened-campaign-dismiss": ("campaigns", "campaign", "reopened", "dismiss"),
    "campaign-archive": ("campaigns", "campaign", "campaign", "archive"),
    "lead-dismiss": ("leads", "lead", "lead", "dismiss"),
    "lead-archive": ("leads", "lead", "lead", "archive"),
    "hunted-lead-dismiss": ("leads", "lead", "hunted_lead", "dismiss"),
    "reopened-lead-dismiss": ("leads", "lead", "reopened_lead", "dismiss"),
    "reopened-lead-archive": ("leads", "lead", "reopened_lead", "archive"),
    "hunt-archive": ("hunts", "hunt", "hunt", "archive"),
    "notification-dismiss": ("notifications", "notification", "notification", "dismiss"),
}

_REASONS = {
    ("campaign", "dismiss"): "accepted_risk",
    ("lead", "dismiss"): "benign_repeat",
}


def preview(client: TestClient, scope: str, item_type: str, item_id: str) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": scope, "ids": [{"type": item_type, "id": item_id}]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def wait(client: TestClient, press: dict[str, Any]) -> dict[str, Any]:
    for _ in range(400):
        if press["state"] != "running":
            return press
        client.portal.call(asyncio.sleep, 0.02)  # type: ignore[union-attr]
        press = client.get(f"/api/v1/bulk/presses/{press['press_id']}").json()
    raise AssertionError(f"press {press['press_id']} still runs")


def press(client: TestClient, answer: dict[str, Any], item_type: str, verb: str) -> dict[str, Any]:
    plan = next(p for p in answer["plans"] if p["verb"] == verb)
    assert plan["applies"] == 1, plan
    body: dict[str, Any] = {"token": answer["token"], "verb": verb, "expected": 1}
    reason = _REASONS.get((item_type, verb), "old_no_action")
    body["reason"] = reason
    res = client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    done = wait(client, res.json())
    assert done["done"] == 1, done
    return done


def undo(client: TestClient, press_id: int) -> dict[str, Any]:
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    done = wait(client, res.json())
    assert done["done"] == 1, done
    return done


def press_and_undo(client: TestClient, case: str, seeded: dict[str, Any]) -> dict[str, Any]:
    scope, item_type, key, verb = CASES[case]
    answer = preview(client, scope, item_type, str(seeded[key]))
    pressed = press(client, answer, item_type, verb)
    return undo(client, pressed["press_id"])


@pytest.mark.parametrize("case", sorted(CASES))
def test_the_pages_after_the_undo_equal_the_pages_before_the_press(
    client: TestClient, case: str
) -> None:
    seeded = seed_store(client)
    before = pages(client, seeded)
    press_and_undo(client, case, seeded)
    after = pages(client, seeded)
    changed = _diff(before, after)
    assert not changed, "\n".join(changed)


def test_control_the_pages_tell_a_press_that_is_not_undone(client: TestClient) -> None:
    """POSITIVE CONTROL: the snapshot sees a Dismiss of a campaign that stays."""
    seeded = seed_store(client)
    before = pages(client, seeded)
    answer = preview(client, "campaigns", "campaign", str(seeded["campaign"]))
    press(client, answer, "campaign", "dismiss")
    after = pages(client, seeded)
    assert _diff(before, after) != []


def _changes(client: TestClient, campaign_id: int) -> list[CampaignChange]:
    async def work(db: Any) -> list[CampaignChange]:
        rows = await db.scalars(
            select(CampaignChange)
            .where(CampaignChange.campaign_id == campaign_id)
            .order_by(CampaignChange.id)
        )
        return list(rows.all())

    found: list[CampaignChange] = _run(client, work)
    return found


# ── The loop on: a lead waits on soc-ai, and a campaign hunt can be due ───────


def _loop(client: TestClient, on: bool) -> None:
    state = client.app.state  # type: ignore[attr-defined]
    state.settings = state.settings.model_copy(update={"lead_auto_hunt": on})


@pytest.mark.parametrize(
    "case", ["campaign-dismiss", "lead-dismiss", "hunted-lead-dismiss", "reopened-lead-dismiss"]
)
def test_with_the_lead_loop_on_the_undo_gives_the_lead_back_to_the_loop(
    client: TestClient, case: str
) -> None:
    """With the loop on, a new lead waits on soc-ai. The reopen of the undo marked
    the lead as the analyst's, so Needs you gained it and the loop left it."""
    _loop(client, True)
    seeded = seed_store(client)
    before = pages(client, seeded)
    press_and_undo(client, case, seeded)
    after = pages(client, seeded)
    changed = _diff(before, after)
    assert not changed, "\n".join(changed)


# ── The acceptance of the owner decision ────────────────────────────────────


def test_a_campaign_that_waited_2_days_waits_2_days_after_dismiss_and_undo(
    client: TestClient,
) -> None:
    seeded = seed_store(client)
    cid = seeded["campaign"]

    # The wait starts at the formation (M10): the campaign formed 2 days ago.
    async def formed(db: Any) -> None:
        at = utcnow() - timedelta(days=2, minutes=1)
        await db.execute(update(Campaign).where(Campaign.id == int(cid)).values(created_at=at))
        await db.commit()

    _run(client, formed)
    page = client.get(f"/api/v1/campaigns/{cid}").json()
    item = next(i for i in needs_you_items(client) if i["id"] == str(cid))
    waits = datetime.fromisoformat(page["waitsSince"])
    assert timedelta(days=2) <= datetime.now(UTC) - waits < timedelta(days=2, hours=6)
    # The row states the story of the campaign page (wave 2b detail lane, E2).
    story = item["why"]
    assert story.endswith(": Attempt, from actor-a to web-1."), story

    pressed_id = press_and_undo(client, "campaign-dismiss", seeded)["undo_of"]

    page = client.get(f"/api/v1/campaigns/{cid}").json()
    assert datetime.fromisoformat(page["waitsSince"]) == waits
    assert page["sinceDecision"] is None
    item = next(i for i in needs_you_items(client) if i["id"] == str(cid))
    assert item["why"] == story
    assert datetime.fromisoformat(item["since"]) == waits
    # The change log keeps the close and the reopen, both marked as undone.
    marked = [(c["type"], c["undone"]) for c in page["changes"] if c["type"] != "formed"]
    assert marked == [("reopened", True), ("decided", True)]
    reopen = page["changes"][0]["detail"]
    assert reopen["cause"] == "undo"
    assert reopen["pressId"] == pressed_id
    decided = next(c for c in page["changes"] if c["type"] == "decided")
    assert reopen["undoes"] == decided["id"]


def test_control_an_open_again_of_the_analyst_restarts_the_wait(client: TestClient) -> None:
    """POSITIVE CONTROL: a reopen with no press is a decision of the analyst."""
    seeded = seed_store(client)
    cid = seeded["campaign"]
    before = client.get(f"/api/v1/campaigns/{cid}").json()["waitsSince"]
    assert (
        client.post(f"/api/v1/campaigns/{cid}/close", json={"reason": "test_over"}).status_code
        == 200
    )
    res = client.post(f"/api/v1/campaigns/{cid}/reopen", json={"note": "Look again."})
    assert res.status_code == 200, res.text
    page = res.json()
    assert page["waitsSince"] != before
    assert not any(c["undone"] for c in page["changes"])


def needs_you_items(client: TestClient) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = client.get("/api/v1/needs-you/items").json()["items"]
    return found


def test_the_lead_decision_list_keeps_the_undone_pair(client: TestClient) -> None:
    seeded = seed_store(client)
    lead_id = seeded["reopened_lead"]
    pressed = press_and_undo(client, "reopened-lead-dismiss", seeded)
    page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    marks = [(d["action"], d["undone"]) for d in page["decisions"]]
    assert marks == [
        ("dismissed", False),
        ("reopened", False),
        ("dismissed", True),
        ("reopened", True),
    ]
    assert page["status"] == "open"

    async def work(db: Any) -> Any:
        return await db.get(Lead, lead_id)

    lead = _run(client, work)
    assert lead.decisions_json[-1]["undoes"] == 2
    assert lead.decisions_json[-1]["press_id"] == pressed["undo_of"]
    # The analyst reopened the lead 2 days ago, and that reopen stays its mark.
    assert lead.reopened_at < _now() - timedelta(hours=47)


# ── No hunt, no other work ──────────────────────────────────────────────────


def test_the_reopen_of_an_undo_starts_no_campaign_hunt(client: TestClient) -> None:
    from soc_ai.hunting import campaign_hunt

    _loop(client, True)
    seeded = seed_store(client)
    cid = seeded["campaign"]

    async def due(db: Any) -> list[tuple[int, str]]:
        return [(d.campaign_id, d.type) for d in await campaign_hunt.due_changes(db, now=_now())]

    async def hunts(db: Any) -> int:
        return len((await db.scalars(select(Hunt.id))).all())

    due_before, hunts_before = _run(client, due), _run(client, hunts)
    due_page = client.get(f"/api/v1/campaigns/{cid}").json()["huntDue"]
    press_and_undo(client, "campaign-dismiss", seeded)
    reopen = next(c for c in _changes(client, cid) if c.type == "reopened")
    assert reopen.detail["cause"] == "undo"
    assert campaign_hunt._starts_a_hunt(reopen) is False
    assert _run(client, due) == due_before
    assert client.get(f"/api/v1/campaigns/{cid}").json()["huntDue"] == due_page

    started: list[dict[str, Any]] = []

    class _Manager:
        async def start(self, state: Any, **kw: Any) -> str:
            started.append(kw)
            return "hunt-started"

    with patch("soc_ai.webui.hunt_console_manager.get_manager", return_value=_Manager()):
        _on_loop(client, lambda: campaign_hunt.start_due(client.app.state, cap=5))  # type: ignore[attr-defined]
    assert [kw.get("campaign_id") for kw in started if kw.get("campaign_id") == cid] == []
    assert _run(client, hunts) == hunts_before


def test_the_bell_states_no_line_for_the_reopen_of_an_undo(client: TestClient) -> None:
    seeded = seed_store(client)
    before = {n["id"] for n in client.get("/api/v1/notifications").json()}
    press_and_undo(client, "campaign-dismiss", seeded)
    assert {n["id"] for n in client.get("/api/v1/notifications").json()} == before


# ── The leads that the close of a campaign closed ──────────────────────────


def test_the_undo_gives_back_the_leads_that_the_close_closed_with_the_campaign(
    client: TestClient,
) -> None:
    from tests.test_campaign_lead_tags import seed_campaign

    _run_id, cid, leads = _on_loop(
        client,
        lambda: seed_campaign(client.app.state.db_sessionmaker),  # type: ignore[attr-defined]
    )
    assert len(leads) == 2, leads

    def lead_pages() -> dict[str, Any]:
        out = {
            "leads": _get(client, "/api/v1/leads", status="all", limit=200),
            "campaign": _get(client, f"/api/v1/campaigns/{cid}"),
            "needs_you": _get(client, "/api/v1/needs-you/items"),
            "counts": _get(client, "/api/v1/leads/counts"),
        }
        out["campaign"].pop("changes", None)
        _drop_read_times(out["needs_you"])
        for lead_id in leads:
            page = _get(client, f"/api/v1/hunts/leads/{lead_id}")
            page.pop("decisions", None)
            out[f"lead-{lead_id}"] = page
        return out

    before = lead_pages()
    answer = preview(client, "campaigns", "campaign", str(cid))
    pressed = press(client, answer, "campaign", "dismiss")
    closed = {
        r["id"]: r["status"] for r in client.get("/api/v1/leads", params={"status": "all"}).json()
    }
    # POSITIVE CONTROL: the close closed both leads of the campaign.
    assert {closed[i] for i in leads} == {"dismissed"}
    undo(client, pressed["press_id"])
    after = lead_pages()
    changed = _diff(before, after)
    assert not changed, "\n".join(changed)
    for lead_id in leads:
        page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
        tail = [(d["action"], d["by"], d["undone"]) for d in page["decisions"][-2:]]
        assert tail == [("dismissed", "system:campaign", True), ("reopened", "anonymous", True)]


def test_a_lead_decided_after_the_close_keeps_its_decision(client: TestClient) -> None:
    """A lead that an analyst reopened after the close is no lead of the undo."""
    from tests.test_campaign_lead_tags import seed_campaign

    _run_id, cid, leads = _on_loop(
        client,
        lambda: seed_campaign(client.app.state.db_sessionmaker),  # type: ignore[attr-defined]
    )
    pressed = press(
        client, preview(client, "campaigns", "campaign", str(cid)), "campaign", "dismiss"
    )
    kept = leads[0]
    res = client.post(f"/api/v1/hunts/leads/{kept}/reopen", headers=ORIGIN)
    assert res.status_code == 200, res.text
    res = client.post(
        f"/api/v1/hunts/leads/{kept}/dismiss", json={"reason": "duplicate"}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    undo(client, pressed["press_id"])
    statuses = {
        r["id"]: r["status"] for r in client.get("/api/v1/leads", params={"status": "all"}).json()
    }
    assert statuses[kept] == "dismissed"
    assert statuses[leads[1]] != "dismissed"


# ── The routes take the mark of an undo only from the undo of the press ─────


def test_a_reopen_that_names_a_press_with_no_undo_is_refused(client: TestClient) -> None:
    seeded = seed_store(client)
    cid = seeded["campaign"]
    pressed = press(
        client, preview(client, "campaigns", "campaign", str(cid)), "campaign", "dismiss"
    )
    # The press is not undone: no undo claim holds it.
    res = client.post(
        f"/api/v1/campaigns/{cid}/reopen",
        json={"note": "", "undo": {"pressId": pressed["press_id"]}},
    )
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "not_closed_by_press"

    async def held(db: Any) -> Any:
        return (await db.get(Campaign, cid)).decision

    assert _run(client, held) == "closed"


def test_a_reopen_that_names_the_press_of_another_close_is_refused(client: TestClient) -> None:
    """A close of the analyst after the press is no close of the press."""
    seeded = seed_store(client)
    cid = seeded["campaign"]
    pressed = press(
        client, preview(client, "campaigns", "campaign", str(cid)), "campaign", "dismiss"
    )
    assert client.post(f"/api/v1/campaigns/{cid}/reopen", json={"note": "x"}).status_code == 200
    assert (
        client.post(f"/api/v1/campaigns/{cid}/close", json={"reason": "test_over"}).status_code
        == 200
    )

    async def claim(db: Any) -> None:
        from soc_ai.store.models import BulkPress

        row = await db.get(BulkPress, pressed["press_id"])
        row.undone_at = _now()
        row.undone_by = "anonymous"
        await db.commit()

    _run(client, claim)
    res = client.post(
        f"/api/v1/campaigns/{cid}/reopen",
        json={"note": "", "undo": {"pressId": pressed["press_id"]}},
    )
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "not_closed_by_press"


def test_the_rule_page_marks_the_left_open_decision_that_the_undo_ended(
    client: TestClient,
) -> None:
    """Dogfood round 2, U-7: the record read "An analyst ended it." after the Undo."""
    seeded = seed_store(client)
    press_and_undo(client, "rule-dismiss", seeded)
    page = client.get(f"/api/v1/rule-decisions/{rule_key(RULE)}").json()
    left = [h for h in page["history"] if h["decision"] == "leave_open"]
    assert [h["endCause"] for h in left] == ["undone"]


def test_an_end_that_names_a_press_with_no_undo_is_refused(client: TestClient) -> None:
    """A request cannot mark the end of a decision of the analyst as an undo."""
    seeded = seed_store(client)
    pressed = press(
        client, preview(client, "needs_you", "rule", str(seeded["rule"])), "rule", "dismiss"
    )
    # The press is not undone: no undo claim holds it.
    res = client.post(
        f"/api/v1/rule-decisions/{rule_key(RULE)}/end",
        json={"decision": "leave_open", "undo": {"pressId": pressed["press_id"]}},
        headers=ORIGIN,
    )
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "rule_not_left_open"
    # Control: the end of the analyst ends it with the cause analyst.
    res = client.post(
        f"/api/v1/rule-decisions/{rule_key(RULE)}/end",
        json={"decision": "leave_open"},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert res.json()["endCause"] == "analyst"


def test_a_lead_reopen_that_names_a_press_of_other_leads_is_skipped(client: TestClient) -> None:
    seeded = seed_store(client)
    pressed = press(
        client, preview(client, "leads", "lead", str(seeded["lead"])), "lead", "dismiss"
    )
    other = seeded["hunted_lead"]
    res = client.post(
        f"/api/v1/hunts/leads/{other}/dismiss", json={"reason": "duplicate"}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text

    async def claim(db: Any) -> None:
        from soc_ai.store.models import BulkPress

        row = await db.get(BulkPress, pressed["press_id"])
        row.undone_at = _now()
        row.undone_by = "anonymous"
        await db.commit()

    _run(client, claim)
    res = client.post(
        "/api/v1/hunts/leads/bulk-reopen",
        json={"ids": [other], "expected": 1, "undo": {"pressId": pressed["press_id"]}},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert [s["reason"] for s in res.json()["skipped"]] == ["not_dismissed_by_press"]


# ── The record and the fold of the presses ──────────────────────────────────


@pytest.mark.parametrize("case", ["campaign-dismiss", "lead-dismiss"])
def test_the_record_and_the_fold_state_the_undo(client: TestClient, case: str) -> None:
    seeded = seed_store(client)
    undone = press_and_undo(client, case, seeded)
    pressed_id = undone["undo_of"]
    rows = {r["press_id"]: r for r in client.get("/api/v1/bulk/presses").json()["rows"]}
    assert rows[pressed_id]["undone_at"] is not None
    assert rows[pressed_id]["can_undo"] is False
    assert rows[undone["press_id"]]["verb"] == "restore"
    assert (rows[undone["press_id"]]["state"], rows[undone["press_id"]]["done"]) == ("done", 1)
    records = [
        p
        for k, p, _m in client.app.state.audit.records  # type: ignore[attr-defined]
        if k == "bulk_press_result" and p.get("undo_of") == pressed_id
    ]
    assert [(r["verb"], r["undone_verb"], r["state"], r["done"]) for r in records] == [
        ("restore", "dismiss", "done", 1)
    ]


# ── A press of the release before: its dismissal holds no status ────────────
#
# A Dismiss press of 48abb8e8 wrote no ``from_status`` on the dismissal of a
# lead, and its undo has no age limit. The review of the lane (finding 1,
# 2026-12-19) found that its Undo after the upgrade gave back ``open`` with
# ``reopened_at`` empty: a hunted lead that waited went back to the lead loop
# for a new hunt. The tests strip the keys of this release from the newest
# dismissal of each lead and keep the change token, so the undo still takes
# the lead.

_THIS_RELEASE_KEYS = ("from_status", "from_changed_at")


def _as_of_the_release_before(client: TestClient, lead_ids: list[int]) -> None:
    """Make the newest dismissal of each lead read as one that 48abb8e8 wrote."""

    async def work(db: Any) -> None:
        for lead_id in lead_ids:
            lead = await db.get(Lead, lead_id)
            history = [dict(d) for d in lead.decisions_json]
            assert history[-1]["action"] == "dismissed", history
            for key in _THIS_RELEASE_KEYS:
                history[-1].pop(key, None)
            await db.execute(
                update(Lead)
                .where(Lead.id == lead_id)
                .values(decisions_json=history, updated_at=lead.updated_at)
            )
        await db.commit()

    _run(client, work)


def _without_the_change_time(snapshot: dict[str, Any]) -> dict[str, Any]:
    """The snapshot with no reader of the time of the last change of a lead.

    A dismissal of 48abb8e8 holds no time of the last change before it. So
    after its Undo the host page and the hunt brief read the time of the
    Undo (:func:`soc_ai.store.leads.changed_at`, a limit in HUNTING.md).
    """
    out = dict(snapshot)
    out.pop("hunt_brief_leads", None)
    for key in _LEAD_HOSTS:
        page = dict(out[f"entity_page_{key}"])
        page.pop("last_seen", None)
        out[f"entity_page_{key}"] = page
    return out


async def _loop_leads(db: Any) -> list[int]:
    from soc_ai.hunting import lead_hunt

    return sorted(int(lead.id) for lead in await lead_hunt.leads_awaiting_a_hunt(db, limit=50))


async def _statuses(db: Any) -> dict[int, tuple[str, Any]]:
    rows = (await db.execute(select(Lead.id, Lead.status, Lead.reopened_at))).all()
    return {int(i): (str(s), r) for i, s, r in rows}


def _shape(client: TestClient, key: str, seeded: dict[str, Any]) -> None:
    """Give the lead of ``key`` the state of its case."""
    lead_id = seeded[key]

    async def waiting(db: Any) -> None:
        # The hunt finished and the lead waits on the analyst: the usual lead
        # on Needs you with the loop on.
        (await db.get(Lead, lead_id)).status = "hunting"
        await db.commit()

    async def did_not_run(db: Any) -> None:
        # The settle rule gave the lead back to open, and the loop may try once more.
        lead = await db.get(Lead, lead_id)
        (await db.get(Hunt, lead.hunt_id)).status = "error"
        await db.commit()

    if key == "hunted_lead":
        _run(client, waiting)
    elif key == "failed_lead":
        _run(client, did_not_run)


@pytest.mark.parametrize(
    ("key", "status"),
    [
        ("hunted_lead", "hunting"),
        ("lead", "open"),
        ("reopened_lead", "open"),
        ("failed_lead", "open"),
    ],
)
def test_the_undo_of_a_lead_press_of_the_release_before_starts_no_work(
    client: TestClient, key: str, status: str
) -> None:
    _loop(client, True)
    seeded = seed_store(client)
    if key == "failed_lead":
        seeded["failed_lead"] = seeded["hunted_lead"]
    _shape(client, key, seeded)
    lead_id = seeded[key]
    loop_before, rows_before = _run(client, _loop_leads), _run(client, _statuses)
    assert rows_before[lead_id][0] == status
    before = pages(client, seeded)
    pressed = press(client, preview(client, "leads", "lead", str(lead_id)), "lead", "dismiss")
    _as_of_the_release_before(client, [lead_id])
    undo(client, pressed["press_id"])
    assert _run(client, _loop_leads) == loop_before
    assert _run(client, _statuses) == rows_before
    after = pages(client, seeded)
    changed = _diff(_without_the_change_time(before), _without_the_change_time(after))
    assert not changed, "\n".join(changed)


def _campaign_with_a_waiting_lead(
    client: TestClient, hunt_status: str = "complete"
) -> tuple[int, list[int]]:
    """A campaign with two leads: the first has a hunt of ``hunt_status``, the second none.

    With a finished hunt the first lead waits on the analyst after its hunt.
    """
    from tests.test_campaign_lead_tags import seed_campaign

    _run_id, cid, leads = _on_loop(
        client,
        lambda: seed_campaign(client.app.state.db_sessionmaker),  # type: ignore[attr-defined]
    )
    assert len(leads) == 2, leads
    hunt_id = _seed_hunt(client, hours_ago=40, lead_id=leads[0])

    async def waiting(db: Any) -> None:
        lead = await db.get(Lead, leads[0])
        lead.status = "hunting"
        lead.hunt_id = hunt_id
        (await db.get(Hunt, hunt_id)).status = hunt_status
        await db.commit()

    _run(client, waiting)
    return cid, leads


@pytest.mark.parametrize(
    ("older", "hunt_status"), [(False, "complete"), (True, "complete"), (True, "running")]
)
def test_the_undo_of_a_campaign_close_gives_each_lead_its_status(
    client: TestClient, older: bool, hunt_status: str
) -> None:
    """``older``: the close is one of 48abb8e8, so the dismissals hold no status.

    A close of a campaign closes a lead under a running hunt too.
    """
    _loop(client, True)
    cid, leads = _campaign_with_a_waiting_lead(client, hunt_status)
    loop_before, rows_before = _run(client, _loop_leads), _run(client, _statuses)
    assert [rows_before[i][0] for i in leads] == ["hunting", "open"]
    pressed = press(
        client, preview(client, "campaigns", "campaign", str(cid)), "campaign", "dismiss"
    )
    assert {_run(client, _statuses)[i][0] for i in leads} == {"dismissed"}
    if older:
        _as_of_the_release_before(client, leads)
    undo(client, pressed["press_id"])
    assert (_run(client, _loop_leads), _run(client, _statuses)) == (loop_before, rows_before)


# ── The time of the last change of a lead ───────────────────────────────────
#
# ``updated_at`` is the change token, and the Undo moves it. The host page
# read it as "Last seen", and the hunt brief listed and ordered the open
# leads by it (review of the lane, finding 2). Both read
# :func:`soc_ai.store.leads.changed_at` now.


@pytest.mark.parametrize("case", ["lead-dismiss", "reopened-lead-dismiss"])
def test_two_presses_and_their_undos_keep_the_time_of_the_last_change(
    client: TestClient, case: str
) -> None:
    seeded = seed_store(client)
    before = pages(client, seeded)
    press_and_undo(client, case, seeded)
    press_and_undo(client, case, seeded)
    changed = _diff(before, pages(client, seeded))
    assert not changed, "\n".join(changed)


def test_control_a_change_after_the_undo_moves_the_time(client: TestClient) -> None:
    """POSITIVE CONTROL: the time skips the undone pair, and no change after it."""
    seeded = seed_store(client)
    host = _LEAD_HOSTS["lead"]
    before = _get(client, f"/api/v1/entity/{host}")["last_seen"]
    press_and_undo(client, "lead-dismiss", seeded)
    assert _get(client, f"/api/v1/entity/{host}")["last_seen"] == before
    res = client.post(
        f"/api/v1/hunts/leads/{seeded['lead']}/dismiss",
        json={"reason": "duplicate"},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    after = _get(client, f"/api/v1/entity/{host}")["last_seen"]
    assert datetime.fromisoformat(after) > datetime.fromisoformat(before)


def test_the_hunt_brief_reads_past_a_page_of_undone_leads(client: TestClient) -> None:
    """An undo of a large press must not push the leads that changed out of the brief.

    The brief reads at most 50 rows. Here 52 leads carry an undone pair with
    a last change of 5 days ago, and the Undo moved their ``updated_at`` to
    now. Eight leads changed 1 hour ago. A window of 24 hours holds the eight.
    """
    from soc_ai.hunting import earlier

    now = _now()

    async def seed(db: Any) -> list[int]:
        old = now - timedelta(days=5)
        undone = [
            Lead(
                status="open",
                formed_at=old,
                updated_at=now,
                entities_json=[["host", f"198.51.100.{n}"]],
                kinds_json=["novel_destination"],
                shadow=False,
                decisions_json=[
                    {
                        "action": "dismissed",
                        "at": (now - timedelta(minutes=5)).isoformat(),
                        "by": "casey",
                        "reason": "benign_repeat",
                        "note": None,
                        "from_status": "open",
                        "from_changed_at": old.isoformat(),
                    },
                    {
                        "action": "reopened",
                        "at": now.isoformat(),
                        "by": "casey",
                        "press_id": 1,
                        "undoes": 0,
                    },
                ],
            )
            for n in range(52)
        ]
        changed = [
            Lead(
                status="open",
                formed_at=now - timedelta(hours=2),
                updated_at=now - timedelta(hours=1, minutes=n),
                entities_json=[["host", f"203.0.113.{n}"]],
                kinds_json=["novel_destination"],
                shadow=False,
            )
            for n in range(8)
        ]
        db.add_all([*undone, *changed])
        await db.commit()
        return [int(lead.id) for lead in changed]

    expected = [str(i) for i in _run(client, seed)]

    async def brief(db: Any) -> Any:
        return await earlier._window_leads(db, now - timedelta(hours=24))

    lines, ids = _run(client, brief)
    assert ids == expected[: earlier.WINDOW_LEADS_MAX]
    assert lines[-1] == "  - 2 more open leads are not shown."


# ── The cost of the undo of a large lead press ──────────────────────────────


def test_the_undo_of_a_lead_press_reads_the_press_once_for_each_request(
    client: TestClient,
) -> None:
    """Each lead read the press row again and scanned its results (review, finding 3).

    So the undo of a press of 2,000 leads did work that grew with the square
    of the press. The route now reads the press once for each request.
    """
    from soc_ai.store.models import BulkPress
    from sqlalchemy import event

    leads = [_seed_lead(client, f"192.0.2.{60 + n}", hours_ago=48) for n in range(6)]
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "leads", "ids": [{"type": "lead", "id": str(i)} for i in leads]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    answer = res.json()
    plan = next(p for p in answer["plans"] if p["verb"] == "dismiss")
    assert plan["applies"] == len(leads), plan
    body = {
        "token": answer["token"],
        "verb": "dismiss",
        "expected": len(leads),
        "reason": "benign_repeat",
    }
    res = client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    pressed = wait(client, res.json())
    assert pressed["done"] == len(leads), pressed

    async def claim(db: Any) -> None:
        row = await db.get(BulkPress, pressed["press_id"])
        row.undone_at = _now()
        row.undone_by = "anonymous"
        await db.commit()

    _run(client, claim)
    reads: list[str] = []

    def count(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        text = " ".join(statement.split()).upper()
        if text.startswith("SELECT") and "FROM BULK_PRESSES" in text:
            reads.append(statement)

    engine = client.app.state.db_sessionmaker.kw["bind"].sync_engine  # type: ignore[attr-defined]
    event.listen(engine, "before_cursor_execute", count)
    try:
        res = client.post(
            "/api/v1/hunts/leads/bulk-reopen",
            json={"ids": leads, "expected": len(leads), "undo": {"pressId": pressed["press_id"]}},
            headers=ORIGIN,
        )
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert res.status_code == 200, res.text
    assert sorted(d["id"] for d in res.json()["done"]) == sorted(leads)
    assert len(reads) == 1, reads
