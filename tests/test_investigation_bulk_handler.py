"""The bulk verbs of investigations (plan decision 19, lane C acceptance).

* Dismiss of 19 needs-more-info investigations writes 19 clear records, each
  after its own audit record, and the undo of the press restores them.
* Dismiss of a true positive with a waiting action dismisses the action, and
  the undo restores it. A clear that a later operator made stays.
* Archive skips a running investigation.
* Acknowledge replays the execute route for each waiting acknowledge action,
  and the first refusal that each next replay meets too holds back the rest.
* "Select all that match the filter" freezes the investigations of the
  filter of the list: the count of the preview equals the count of the list.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.audit.logger import AuditWriteError
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_verbs import PressCtx
from sqlalchemy import select, update

from tests.test_campaign_facts import OUTSIDE, seed_run

ORIGIN = {"Origin": "http://testserver"}
CLEARED = inv_svc.NEEDS_YOU_CLEARED_KEY


class Audit:
    """An audit logger that keeps each record, and can refuse a mutating one."""

    def __init__(self) -> None:
        self.records: list[tuple[str, dict[str, Any], bool]] = []
        self.refuse_mutating = False

    async def log_kind(
        self, session_id: str, kind: str, payload: dict[str, Any], **kw: Any
    ) -> None:
        if kw.get("mutating") and self.refuse_mutating:
            raise AuditWriteError("the audit index did not answer")
        self.records.append((kind, payload, bool(kw.get("mutating"))))

    def kinds(self, kind: str) -> list[dict[str, Any]]:
        return [p for k, p, _m in self.records if k == kind]


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            app.state.audit = Audit()
            yield c


def _audit(client: TestClient) -> Audit:
    found: Audit = client.app.state.audit  # type: ignore[attr-defined]
    return found


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return asyncio.run(go())


def _seed_nmi(client: TestClient, n: int) -> list[str]:
    async def work(db: Any) -> list[str]:
        return [
            await seed_run(
                db,
                f"alert-n{i}",
                src=OUTSIDE,
                dst=OUTSIDE,
                verdict="needs_more_info",
                event_hours_ago=1 + i,
            )
            for i in range(n)
        ]

    found: list[str] = _do(client, work)
    return found


def _report(client: TestClient, inv_id: str) -> dict[str, Any]:
    async def work(db: Any) -> dict[str, Any]:
        row = await db.get(Investigation, inv_id)
        return dict(row.report or {}) if row is not None else {}

    found: dict[str, Any] = _do(client, work)
    return found


def _events(client: TestClient, inv_id: str, kind: str) -> list[dict[str, Any]]:
    async def work(db: Any) -> list[dict[str, Any]]:
        rows = await db.scalars(
            select(InvestigationEvent).where(
                InvestigationEvent.investigation_id == inv_id, InvestigationEvent.kind == kind
            )
        )
        return [dict(r.payload or {}) for r in rows.all()]

    found: list[dict[str, Any]] = _do(client, work)
    return found


def _preview(client: TestClient, *, ids: list[str] | None = None, flt: Any = None) -> Any:
    body: dict[str, Any] = {"scope": "investigations"}
    if ids is not None:
        body["ids"] = [{"type": "investigation", "id": i} for i in ids]
    else:
        body["filter"] = flt
    res = client.post("/api/v1/bulk/preview", json=body, headers=ORIGIN)
    assert res.status_code == 200, res.text
    return res.json()


def _plan(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == verb)


def _press(client: TestClient, answer: dict[str, Any], verb: str, **extra: Any) -> Any:
    body = {"token": answer["token"], "verb": verb, "expected": _plan(answer, verb)["applies"]}
    body.update(extra)
    res = client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    press = res.json()
    for _ in range(200):
        if press["state"] != "running":
            return press
        asyncio.run(asyncio.sleep(0.05))
        press = client.get(f"/api/v1/bulk/presses/{press['press_id']}").json()
    raise AssertionError("the press did not end")


def _undo(client: TestClient, press_id: int) -> Any:
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    return res.json()


def test_the_handler_is_registered() -> None:
    assert bulk_verbs.handler_for("investigation") is not None


# ── Dismiss ──────────────────────────────────────────────────────────────────


def test_dismiss_of_19_needs_more_info_writes_19_clear_records_and_undo_restores_them(
    client: TestClient,
) -> None:
    ids = _seed_nmi(client, 19)
    answer = _preview(client, ids=ids)
    assert _plan(answer, "dismiss")["applies"] == 19
    assert _plan(answer, "dismiss")["writes_so"] is False
    assert _plan(answer, "dismiss")["can_undo"] is True

    press = _press(client, answer, "dismiss")
    assert (press["state"], press["done"]) == ("done", 19)
    for inv_id in ids:
        assert CLEARED in _report(client, inv_id)
    cleared = _audit(client).kinds("needs_you_cleared")
    assert sorted(p["investigation_id"] for p in cleared) == sorted(ids)
    # The intent record of the press came first, then one record for each clear.
    kinds = [k for k, _p, _m in _audit(client).records]
    assert kinds.index("bulk_press_made") < kinds.index("needs_you_cleared")
    # The Needs you view of the list holds none of them now.
    listed = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()
    assert not {r["id"] for r in listed["rows"]} & set(ids)

    undo = _undo(client, press["press_id"])
    assert (undo["state"], undo["done"]) == ("done", 19)
    for inv_id in ids:
        assert CLEARED not in _report(client, inv_id)
    assert len(_audit(client).kinds("needs_you_restored")) == 19
    listed = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()
    assert set(ids) <= {r["id"] for r in listed["rows"]}


def test_dismiss_of_a_true_positive_dismisses_its_waiting_action(client: TestClient) -> None:
    async def work(db: Any) -> str:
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
        return await seed_run(db, "alert-t1", src=OUTSIDE, dst=OUTSIDE, report=report)

    inv_id: str = _do(client, work)
    answer = _preview(client, ids=[inv_id])
    assert _plan(answer, "dismiss")["applies"] == 1
    press = _press(client, answer, "dismiss")
    assert press["done"] == 1
    (dismissal,) = _events(client, inv_id, "action_dismissed")
    assert dismissal["cleared"] == _report(client, inv_id)[CLEARED]["id"]

    _undo(client, press["press_id"])
    assert len(_events(client, inv_id, "action_restored")) == 1
    assert CLEARED not in _report(client, inv_id)


def test_dismiss_of_a_true_positive_with_a_blocked_write_dismisses_it(
    client: TestClient,
) -> None:
    """Range 2026-12-21, R2C-02: the bar does the Dismiss that the row of Needs you names.

    A comment with no case waits on an escalate, so no action waits and the
    row step is "Dismiss the recommended action". The bar skipped the run
    with "The investigation does not wait in Needs you."
    """

    async def work(db: Any) -> str:
        report = {
            "recommended_actions": [
                {
                    "tool_name": "add_case_comment",
                    "tool_args": {"comment": "The host sent exploit requests."},
                    "rationale": "Note the exploit requests on the case.",
                }
            ]
        }
        return await seed_run(db, "alert-c1", src=OUTSIDE, dst=OUTSIDE, report=report)

    inv_id: str = _do(client, work)
    listed = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()
    assert inv_id in [r["id"] for r in listed["rows"]]
    answer = _preview(client, ids=[inv_id])
    plan = _plan(answer, "dismiss")
    assert (plan["applies"], plan["skips"]) == (1, [])
    press = _press(client, answer, "dismiss")
    assert press["done"] == 1
    (dismissal,) = _events(client, inv_id, "action_dismissed")
    assert dismissal["cleared"] == _report(client, inv_id)[CLEARED]["id"]
    listed = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()
    assert inv_id not in [r["id"] for r in listed["rows"]]

    _undo(client, press["press_id"])
    assert len(_events(client, inv_id, "action_restored")) == 1
    assert CLEARED not in _report(client, inv_id)
    listed = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()
    assert inv_id in [r["id"] for r in listed["rows"]]


def _seed_waiting_tp(client: TestClient, alert_id: str) -> str:
    async def work(db: Any) -> str:
        report = {
            "recommended_actions": [
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {"alert_id": alert_id, "case_title": "t", "case_description": "d"},
                    "rationale": "Open a case for the upload.",
                }
            ]
        }
        return await seed_run(db, alert_id, src=OUTSIDE, dst=OUTSIDE, report=report)

    found: str = _do(client, work)
    return found


def test_the_dismiss_plan_counts_the_true_positives_that_it_takes(client: TestClient) -> None:
    """Panel 1.6.2, M1: the effect line states the true positives of the selection."""
    nmi = _seed_nmi(client, 1)
    inv_id = _seed_waiting_tp(client, "alert-t1")
    plan = _plan(_preview(client, ids=[inv_id, *nmi]), "dismiss")
    assert plan["by_type"] == {"investigation": 2}
    assert plan["options"]["true_positives"] == 1
    # NEGATIVE CONTROL: with needs more info only, the plan has no such count.
    alone = _plan(_preview(client, ids=nmi), "dismiss")
    assert alone["by_type"] == {"investigation": 1}
    assert "true_positives" not in alone["options"]
    # NEGATIVE CONTROL: a true positive that the Dismiss skips does not count.
    _press(client, _preview(client, ids=[inv_id]), "dismiss", reason="benign")
    after = _plan(_preview(client, ids=[inv_id, *nmi]), "dismiss")
    assert (after["applies"], after["options"]) == (1, {})


@pytest.mark.parametrize(
    ("sent", "stored"),
    [
        ({"reason": "benign"}, "Benign activity"),
        ({"reason": "expected"}, "Expected activity"),
        ({"reason": "duplicate"}, "Duplicate"),
        # The reasons of a mix with campaigns or with leads.
        ({"reason": "handled_outside"}, "Handled outside soc-ai"),
        ({"reason": "lab_host"}, "Lab or test host"),
        # The words of Other, and Other with no words.
        ({"reason": "other", "note": "A drill of the red team"}, "A drill of the red team"),
        ({"reason": "other"}, "Other"),
        # In a mix of leads and campaigns the note is the note of the leads.
        (
            {
                "reason": "accepted_risk",
                "note": "A note for the leads",
                "options": {"lead_reason": "other"},
            },
            "Accepted risk",
        ),
        # A client of the API: its own words stay, and no reason keeps the default.
        ({"reason": "Closed after the review"}, "Closed after the review"),
        ({}, "Dismissed with the bulk bar"),
    ],
)
def test_a_dismiss_stores_the_words_of_its_reason(
    client: TestClient, sent: dict[str, Any], stored: str
) -> None:
    (inv_id,) = _seed_nmi(client, 1)
    press = _press(client, _preview(client, ids=[inv_id]), "dismiss", **sent)
    assert press["done"] == 1
    assert _report(client, inv_id)[CLEARED]["reason"] == stored


def test_dismiss_skips_a_finished_false_positive(client: TestClient) -> None:
    """The control: a run that does not wait in Needs you is no Dismiss target."""

    async def work(db: Any) -> str:
        return await seed_run(db, "alert-f0", src=OUTSIDE, dst=OUTSIDE, verdict="false_positive")

    inv_id: str = _do(client, work)
    answer = _preview(client, ids=[inv_id])
    plan = _plan(answer, "dismiss")
    assert plan["applies"] == 0
    assert plan["skips"] == [{"reason": "nothing_to_dismiss", "count": 1}]


def test_the_card_sample_leaves_out_an_investigation_with_nothing_to_dismiss(
    client: TestClient,
) -> None:
    """The chat card "Dismiss 3 investigations" listed 4 records."""
    waits = _seed_nmi(client, 3)

    async def work(db: Any) -> str:
        return await seed_run(db, "alert-f0", src=OUTSIDE, dst=OUTSIDE, verdict="false_positive")

    done: str = _do(client, work)

    def freeze(verb: Any) -> Any:
        return asyncio.run(
            bulk_verbs.freeze(
                client.app.state,  # type: ignore[attr-defined]
                scope="investigations",
                flt=None,
                ids=[{"type": "investigation", "id": i} for i in [done, *waits]],
                by="casey",
                source="chat",
                verb=verb,
            )
        )

    frozen = freeze("dismiss")
    assert [row["id"] for row in frozen.sample] == waits
    assert frozen.count == 4
    assert frozen.plans[0]["applies"] == 3
    # NEGATIVE CONTROL: a preview of each verb keeps the sample of the targets.
    assert [row["id"] for row in freeze(None).sample] == [done, *waits]


def test_a_refused_clear_record_stops_the_dismiss(client: TestClient) -> None:
    ids = _seed_nmi(client, 3)
    answer = _preview(client, ids=ids)
    # The intent record of the press lands, and the first clear record fails.
    real = _audit(client).log_kind

    async def refuse_clears(session_id: str, kind: str, payload: Any, **kw: Any) -> None:
        if kind == "needs_you_cleared":
            raise AuditWriteError("the audit index did not answer")
        await real(session_id, kind, payload, **kw)

    with patch.object(_audit(client), "log_kind", refuse_clears):
        press = _press(client, answer, "dismiss")
    assert press["done"] == 0
    assert len(press["failed"]) == 1
    assert press["held_back"] == 2
    for inv_id in ids:
        assert CLEARED not in _report(client, inv_id)


def test_the_undo_leaves_a_clear_that_came_after_the_press(client: TestClient) -> None:
    (inv_id,) = _seed_nmi(client, 1)
    press = _press(client, _preview(client, ids=[inv_id]), "dismiss")

    # Another operator puts it back and clears it again.
    async def again(db: Any) -> None:
        from soc_ai.webui import needs_you_clear

        await needs_you_clear.restore(db, inv_id, by="analyst-2", audit=_audit(client))
        inv = await db.get(Investigation, inv_id)
        await needs_you_clear.close_one(
            db, inv, reason="later clear", by="analyst-2", audit=_audit(client), state=None
        )

    _do(client, again)
    later = _report(client, inv_id)[CLEARED]["id"]
    undo = _undo(client, press["press_id"])
    assert undo["done"] == 0
    assert [s["reason"] for s in undo["skipped"]] == ["not_cleared"]
    assert _report(client, inv_id)[CLEARED]["id"] == later


# ── Archive ──────────────────────────────────────────────────────────────────


def test_archive_skips_a_running_investigation(client: TestClient) -> None:
    done_id, running_id = _seed_nmi(client, 2)

    async def work(db: Any) -> None:
        await db.execute(
            update(Investigation).where(Investigation.id == running_id).values(status="running")
        )
        await db.commit()

    _do(client, work)
    answer = _preview(client, ids=[done_id, running_id])
    plan = _plan(answer, "archive")
    assert plan["applies"] == 1
    assert plan["skips"] == [{"reason": "running", "count": 1}]
    press = _press(client, answer, "archive", reason="old_no_action")
    assert press["done"] == 1
    assert [(s["id"], s["reason"]) for s in press["skipped"]] == [(running_id, "running")]
    gone = client.get(
        "/api/v1/investigations", params={"archived": "only", "since": "1970-01-01T00:00:00Z"}
    ).json()
    assert [r["id"] for r in gone["rows"]] == [done_id]


def test_a_changed_investigation_is_skipped(client: TestClient) -> None:
    (inv_id,) = _seed_nmi(client, 1)
    answer = _preview(client, ids=[inv_id])

    async def work(db: Any) -> None:
        await db.execute(
            update(Investigation).where(Investigation.id == inv_id).values(verdict="false_positive")
        )
        await db.commit()

    _do(client, work)
    press = _press(client, answer, "archive", reason="old_no_action")
    assert press["done"] == 0
    assert [s["reason"] for s in press["skipped"]] == ["changed"]


# ── Acknowledge ──────────────────────────────────────────────────────────────


def _seed_ack(client: TestClient, n: int) -> list[str]:
    async def work(db: Any) -> list[str]:
        out = []
        for i in range(n):
            report = {
                "recommended_actions": [
                    {
                        "tool_name": "ack_alert",
                        "tool_args": {"alert_id": f"alert-a{i}"},
                        "rationale": "The scan is the backup job.",
                    }
                ]
            }
            out.append(
                await seed_run(
                    db,
                    f"alert-a{i}",
                    src=OUTSIDE,
                    dst=OUTSIDE,
                    verdict="false_positive",
                    report=report,
                    event_hours_ago=1 + i,
                )
            )
        return out

    found: list[str] = _do(client, work)
    return found


def test_acknowledge_replays_the_execute_route_for_each_waiting_action(
    client: TestClient,
) -> None:
    ids = _seed_ack(client, 3)
    answer = _preview(client, ids=ids)
    plan = _plan(answer, "acknowledge")
    assert plan["applies"] == 3
    assert (plan["writes_so"], plan["can_undo"]) == (True, False)
    calls: list[tuple[str, str]] = []

    async def fake_call(self: PressCtx, method: str, path: str, **_kw: Any) -> tuple[int, Any]:
        calls.append((method, path))
        return 200, {"status": "executed", "count": 4}

    with patch.object(PressCtx, "call", fake_call):
        press = _press(client, answer, "acknowledge")
    assert sorted(calls) == sorted(
        ("POST", f"/api/v1/investigations/{i}/actions/0/execute") for i in ids
    )
    assert (press["state"], press["done"], press["alerts"]) == ("done", 3, 12)
    # An Acknowledge has no undo.
    res = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert res.status_code == 409


def test_a_grid_refusal_holds_back_the_other_acknowledges(client: TestClient) -> None:
    ids = _seed_ack(client, 4)
    answer = _preview(client, ids=ids)
    calls: list[str] = []

    async def fake_call(self: PressCtx, method: str, path: str, **_kw: Any) -> tuple[int, Any]:
        calls.append(path)
        return 200, {
            "status": "error",
            "error": "Security Onion did not answer.",
            "failed_cause": "grid",
        }

    with patch.object(PressCtx, "call", fake_call):
        press = _press(client, answer, "acknowledge")
    assert len(calls) == 1
    assert len(press["failed"]) == 1
    assert press["held_back"] == 3
    assert press["state"] == "failed"
    # The press states the cause (dogfood 2026-12-16).
    assert press["cause"] == "grid"


def test_an_executed_answer_with_a_grid_cause_holds_back_the_rest(client: TestClient) -> None:
    """An answer "executed" that wrote some alerts and then met the grid cause stops the press."""
    ids = _seed_ack(client, 3)
    answer = _preview(client, ids=ids)
    calls: list[str] = []

    async def fake_call(self: PressCtx, method: str, path: str, **_kw: Any) -> tuple[int, Any]:
        calls.append(path)
        return 200, {
            "status": "executed",
            "count": 3,
            "failed": 17,
            "failed_cause": "grid",
            "detail": "soc-ai acknowledged 3 of 20 alerts.",
        }

    with patch.object(PressCtx, "call", fake_call):
        press = _press(client, answer, "acknowledge")
    assert len(calls) == 1
    assert [f["reason"] for f in press["failed"]] == ["grid"]
    assert press["held_back"] == 2
    assert press["alerts"] == 3


def _ack_tool(calls: list[str], error: Exception | None = None) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        calls.append(alert_id)
        if error is not None:
            raise error
        return {"ok": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _group_of(rule_name: str, n: int) -> list[Any]:
    from soc_ai.webui.alerts_query import AlertEvent

    return [
        AlertEvent(
            es_id=f"{rule_name}-{j}",
            timestamp="2026-12-15T08:00:00Z",
            src="192.0.2.1",
            dst="192.0.2.2",
            severity="low",
            host=f"wks-{j}",
        )
        for j in range(n)
    ]


def test_an_outage_on_the_write_of_one_alert_holds_back_the_rest(client: TestClient) -> None:
    """The real execute route: a 502 on the first write stops the press after one write."""
    from soc_ai.errors import SoApiError

    ids = _seed_ack(client, 12)
    calls: list[str] = []

    async def no_group(*_a: Any, **_k: Any) -> list[Any]:
        return []

    tool = _ack_tool(calls, SoApiError("SOC answered 502", status_code=502))
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", no_group),
        patch("soc_ai.tools.write_exec.get_tool", return_value=tool),
        patch("soc_ai.api.webui._timeline._alert_currently_acked", AsyncMock(return_value=False)),
    ):
        answer = _preview(client, ids=ids)
        assert _plan(answer, "acknowledge")["applies"] == 12
        press = _press(client, answer, "acknowledge")
    assert len(calls) == 1
    assert [f["reason"] for f in press["failed"]] == ["grid"]
    assert press["held_back"] == 11
    assert press["state"] == "failed"


def test_acknowledge_writes_the_one_alert_of_each_investigation(client: TestClient) -> None:
    """The real execute route: each replay writes the alert of its investigation only.

    The grid holds 199 open alerts of the rule of each investigation. The
    scope of the card would write each of them, outside the selection and
    the frozen window of the press.
    """
    ids = _seed_ack(client, 3)
    calls: list[str] = []

    async def big_group(*_a: Any, **kw: Any) -> list[Any]:
        return _group_of(str(kw.get("rule_name")), 199)

    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", big_group),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(calls)),
        patch("soc_ai.api.webui._timeline._alert_currently_acked", AsyncMock(return_value=False)),
    ):
        answer = _preview(client, ids=ids)
        plan = _plan(answer, "acknowledge")
        assert (plan["applies"], plan["alerts"], plan["alerts_known"]) == (3, 3, True)
        press = _press(client, answer, "acknowledge")
    assert sorted(calls) == sorted(f"alert-a{i}" for i in range(3))
    assert (press["state"], press["done"], press["alerts"]) == ("done", 3, 3)


def test_acknowledge_skips_a_run_with_no_waiting_acknowledge(client: TestClient) -> None:
    (inv_id,) = _seed_nmi(client, 1)
    plan = _plan(_preview(client, ids=[inv_id]), "acknowledge")
    assert plan["applies"] == 0
    assert plan["skips"] == [{"reason": "nothing_to_acknowledge", "count": 1}]


def test_the_replays_stop_at_the_cap(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from soc_ai.webui import bulk_writes

    monkeypatch.setattr(bulk_writes, "INNER_CALL_CAP", 2)
    ids = _seed_ack(client, 3)
    plan = _plan(_preview(client, ids=ids), "acknowledge")
    assert plan["applies"] == 2
    assert plan["skips"] == [{"reason": "over_cap", "count": 1}]


# ── The filter of the list ───────────────────────────────────────────────────


def test_select_all_that_match_freezes_the_filter_of_the_list(client: TestClient) -> None:
    nmi = _seed_nmi(client, 4)
    _seed_ack(client, 2)
    since = "1970-01-01T00:00:00Z"
    listed = client.get(
        "/api/v1/investigations", params={"verdict": "needs_more_info", "since": since}
    ).json()
    answer = _preview(client, flt={"verdicts": ["needs_more_info"], "since": since})
    assert answer["count"] == listed["total"] == 4
    assert answer["by_type"] == {"investigation": 4}
    # The Needs you view of the list, by the reason of the filter.
    view = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()
    answer = _preview(client, flt={"reasons": ["needs_you"]})
    assert answer["count"] == view["total"] == len(nmi)
    # The text of the list.
    answer = _preview(client, flt={"q": "no-such-rule-text"})
    assert answer["count"] == 0


# ── round 2 dogfood ───────────────────────────────────────────────────────────


class _AckedGrid:
    """A grid that holds some alerts acknowledged. It keeps each query it read."""

    def __init__(self, acked: set[str], *, fail: bool = False) -> None:
        self.acked = acked
        self.fail = fail
        self.queries: list[dict[str, Any]] = []

    async def search(self, index: str, query: dict[str, Any], **_kw: Any) -> Any:
        from soc_ai.so_client.elastic import EsSearchResult

        self.queries.append(query)
        if self.fail:
            raise TimeoutError("the grid did not answer")
        asked = [i for i in str(query).split("'") if i.startswith("alert-a")]
        hits = [
            {"_id": i, "_source": {"event": {"acknowledged": i in self.acked}}}
            for i in dict.fromkeys(asked)
        ]
        return EsSearchResult(total=len(hits), took_ms=1, hits=hits)


def test_the_plan_skips_an_investigation_whose_alert_the_grid_holds_acknowledged(
    client: TestClient,
) -> None:
    """Round 2 dogfood, range R2-RANGE-2. The bar counted an alert that the grid held acknowledged.

    The page of the investigation stated "Already acknowledged", and the bar
    read "Acknowledge 1 investigation, 1 alert". The press ended with
    "Acknowledged 0 of 1 alert. 1 alert got no write." and no reason. The
    plan now reads the grid state of the alerts in a narrow window.
    """
    ids = _seed_ack(client, 2)
    grid = _AckedGrid({"alert-a0"})
    client.app.state.elastic = grid  # type: ignore[attr-defined]
    plan = _plan(_preview(client, ids=ids), "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["alerts_known"]) == (1, 1, True)
    assert plan["skips"] == [{"reason": "already_acknowledged", "count": 1}]
    # One search, in the windows of the alert times: no search of every shard.
    assert len(grid.queries) == 1
    assert "range" in str(grid.queries[0])
    only = _plan(_preview(client, ids=ids[:1]), "acknowledge")
    assert (only["applies"], only["alerts"]) == (0, 0)
    calls: list[str] = []

    async def fake_call(self: PressCtx, method: str, path: str, **_kw: Any) -> tuple[int, Any]:
        calls.append(path)
        return 200, {"status": "executed", "count": 1}

    with patch.object(PressCtx, "call", fake_call):
        press = _press(client, _preview(client, ids=ids), "acknowledge")
    assert calls == [f"/api/v1/investigations/{ids[1]}/actions/0/execute"]
    (skip,) = press["skipped"]
    assert skip["reason"] == "already_acknowledged"
    assert skip["hint"] == "Security Onion holds the alert of the investigation acknowledged."


def test_control_a_grid_that_does_not_answer_keeps_the_count(client: TestClient) -> None:
    """The plan counts each alert as before, and the execute route reads it again."""
    ids = _seed_ack(client, 2)
    client.app.state.elastic = _AckedGrid({"alert-a0"}, fail=True)  # type: ignore[attr-defined]
    plan = _plan(_preview(client, ids=ids), "acknowledge")
    assert (plan["applies"], plan["alerts"]) == (2, 2)
    assert plan["skips"] == []
