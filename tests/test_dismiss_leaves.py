"""The confirm of a Dismiss states when the press takes the run out of Needs you (EX3a).

The range walk of 2026-11-22 dismissed the action of a true positive, and the
investigation left Needs you with no word on the confirm (w4). The confirm
asks ``GET /needs-you/dismiss-scope`` at the moment of the press. The answer
comes from the rule of the queue (``routes_meta.dismiss_leaves``): the run
waits now, and with the named actions dismissed it waits no more.

A flag on the loaded page was stale after the first press on that page (X3,
X7), so the page carries no such flag.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import inspect
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline, routes_meta
from soc_ai.store import investigations as inv_svc
from sqlalchemy import event, func, select

from tests.test_campaign_facts import OUTSIDE, seed_run
from tests.test_campaign_needs_you import _do, _items, _seed
from tests.test_needs_you_clear import client

__all__ = ["client"]


def _action(alert_id: str, why: str) -> dict[str, Any]:
    return {
        "tool_name": "escalate_to_case",
        "tool_args": {"alert_id": alert_id, "case_title": "t", "case_description": "d"},
        "rationale": why,
    }


def _ack(alert_id: str) -> dict[str, Any]:
    return {"tool_name": "ack_alert", "tool_args": {"alert_id": alert_id}, "rationale": "Ack."}


_COMMENT = {
    "tool_name": "add_case_comment",
    "tool_args": {"case_id": "c", "comment": "x"},
    "rationale": "Note the second upload on the case.",
}


def _run(client: TestClient, alert_id: str, actions: list[dict[str, Any]], **kw: Any) -> str:
    async def work(db: Any) -> str:
        return await seed_run(
            db,
            alert_id,
            src=OUTSIDE,
            dst=OUTSIDE,
            report={"recommended_actions": actions},
            **kw,
        )

    inv_id: str = _do(client, work)
    return inv_id


def _two(client: TestClient, alert_id: str = "alert-two") -> str:
    return _run(
        client,
        alert_id,
        [
            _action(alert_id, "Open a case for the upload."),
            _action(alert_id, "Open a case for the second upload."),
        ],
    )


def _scope(client: TestClient, *actions: tuple[str, int]) -> list[str]:
    """The investigations that one press on ``actions`` takes out of Needs you."""
    res = client.get(
        "/api/v1/needs-you/dismiss-scope",
        params=[("action", f"{inv_id}:{index}") for inv_id, index in actions],
    )
    assert res.status_code == 200, res.text
    out: list[str] = res.json()["leaves"]
    return out


def _dismiss(client: TestClient, inv_id: str, index: int, verb: str = "dismiss") -> None:
    res = client.post(f"/api/v1/investigations/{inv_id}/actions/{index}/{verb}")
    assert res.status_code == 200, res.text


def _waiting_ids(client: TestClient) -> set[str]:
    return {i["id"] for i in _items(client)["items"] if i["type"] == "investigation"}


def test_the_dismiss_of_the_last_waiting_action_takes_the_run_out(client: TestClient) -> None:
    runs = _seed(client)
    alone = runs["alone"]
    assert _scope(client, (alone, 0)) == [alone]
    # The answer states what the queue then does.
    assert alone in _waiting_ids(client)
    _dismiss(client, alone, 0)
    assert alone not in _waiting_ids(client)
    # A run that is out of Needs you leaves nothing.
    assert _scope(client, (alone, 0)) == []


def test_a_run_with_a_second_waiting_action_stays(client: TestClient) -> None:
    """NEGATIVE CONTROL: the other action still waits, so a Dismiss of one keeps the run."""
    inv_id = _two(client)
    assert _scope(client, (inv_id, 0)) == []
    assert _scope(client, (inv_id, 1)) == []
    _dismiss(client, inv_id, 1)
    assert inv_id in _waiting_ids(client)


def test_the_answer_is_true_at_the_press_after_an_earlier_press(client: TestClient) -> None:
    """X3, X7: the first Dismiss changes what the second Dismiss does."""
    inv_id = _two(client)
    assert _scope(client, (inv_id, 0)) == []
    _dismiss(client, inv_id, 1)
    # The last waiting action now takes the run out, and the read says so.
    assert _scope(client, (inv_id, 0)) == [inv_id]
    _dismiss(client, inv_id, 0)
    assert inv_id not in _waiting_ids(client)


def test_the_answer_is_true_at_the_press_after_an_undo(client: TestClient) -> None:
    """X3, X7, the other direction: an Undo makes the restored action wait again."""
    inv_id = _two(client)
    _dismiss(client, inv_id, 0)
    assert _scope(client, (inv_id, 1)) == [inv_id]
    _dismiss(client, inv_id, 0, verb="restore")
    assert _scope(client, (inv_id, 1)) == []
    _dismiss(client, inv_id, 1)
    assert inv_id in _waiting_ids(client)


def test_the_answer_is_true_at_the_press_after_an_execute(client: TestClient) -> None:
    """X3, the execute variant: an executed action waits no more."""
    inv_id = _two(client)
    assert _scope(client, (inv_id, 0)) == []
    second = _action("alert-two", "Open a case for the second upload.")

    async def executed(db: Any) -> None:
        await inv_svc.append_events(
            db,
            inv_id,
            [
                {
                    "sequence": 50,
                    "kind": "action_executed",
                    "payload": {
                        "index": 1,
                        "action_key": _timeline._action_identity(second),
                        "success": True,
                        "by": "analyst",
                    },
                }
            ],
        )

    _do(client, executed)
    assert _scope(client, (inv_id, 0)) == [inv_id]


def test_one_press_on_both_actions_takes_the_run_out(client: TestClient) -> None:
    """The bulk Dismiss names each waiting action of the row in one press."""
    inv_id = _two(client)
    other = _two(client, "alert-other")
    assert _scope(client, (inv_id, 0), (inv_id, 1)) == [inv_id]
    # NEGATIVE CONTROL: a press on one action of the other run keeps that run.
    assert _scope(client, (inv_id, 0), (inv_id, 1), (other, 0)) == [inv_id]
    assert _scope(client, (inv_id, 0), (other, 0)) == []


def test_a_run_that_a_campaign_holds_states_no_leave(client: TestClient) -> None:
    """NEGATIVE CONTROL: a run that a campaign holds waits on the campaign, not on its actions."""
    runs = _seed(client)
    assert runs["held"] not in _waiting_ids(client)
    assert _scope(client, (runs["held"], 0)) == []


def test_the_dismiss_of_a_blocked_write_takes_the_run_out(client: TestClient) -> None:
    """X4: the console cannot execute the write, and its Dismiss is the decision of the analyst."""
    blocked = {
        # A promoted lead and a promoted finding have no alert to act on.
        "lead": _run(client, "doc-lead-1", [_action("doc-lead-1", "Open a case.")], kind="lead"),
        "finding": _run(client, "doc-find-1", [_ack("doc-find-1")], finding=("hunt-x", 1)),
        # A comment needs the case that this investigation opened.
        "comment": _run(client, "alert-note", [_COMMENT]),
    }
    for name, inv_id in blocked.items():
        (action,) = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"]
        assert action["waits"] is False and action["blockedReason"], name
        assert inv_id in _waiting_ids(client), name
        assert _scope(client, (inv_id, 0)) == [inv_id], name
        # The answer states what the queue then does.
        _dismiss(client, inv_id, 0)
        assert inv_id not in _waiting_ids(client), name


def test_a_blocked_write_beside_a_waiting_action_keeps_the_run(client: TestClient) -> None:
    """NEGATIVE CONTROL: the Escalate still waits, so a Dismiss of the comment keeps the run."""
    inv_id = _run(client, "alert-mix", [_action("alert-mix", "Open a case."), _COMMENT])
    actions = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"]
    assert [a["waits"] for a in actions] == [True, False]
    assert _scope(client, (inv_id, 1)) == []
    assert _scope(client, (inv_id, 0)) == [inv_id]
    _dismiss(client, inv_id, 1)
    assert inv_id in _waiting_ids(client)


def test_a_run_outside_the_queue_states_no_leave_for_an_open_action(client: TestClient) -> None:
    """NEGATIVE CONTROL: each run holds an open action, and Needs you holds none of them.

    The rule of the queue keeps each of them out before it reads the actions.
    A read that asked only the actions would state a leave for each.
    """
    from soc_ai.store.models import Investigation

    from tests.test_authorized_activity_effects import _authorize

    runs = _seed(client)
    # A campaign holds the run, and its Escalate is blocked: the campaign opens the case.
    (held_action,) = client.get(f"/api/v1/investigations/{runs['held']}").json()["actions"]
    assert held_action["dismissed"] is False and held_action["blockedReason"]
    # A false positive with an open acknowledge waits for no one.
    benign = _run(client, "alert-fp", [_ack("alert-fp")], verdict="false_positive")
    # A newer investigation of the same alert replaced this one.
    replaced = _run(client, "alert-twice", [_COMMENT], created_minutes_ago=90.0)
    newer = _run(client, "alert-twice", [_COMMENT])
    # An authorization mark holds the run.
    marked = _run(client, "alert-auth", [_COMMENT])
    authorization_id = _authorize(client)

    async def mark(db: Any) -> None:
        inv = await db.get(Investigation, marked)
        inv.authorization_id = authorization_id
        await db.commit()

    _do(client, mark)
    waiting = _waiting_ids(client)
    for name, inv_id in (
        ("held", runs["held"]),
        ("false positive", benign),
        ("replaced", replaced),
        ("authorized", marked),
    ):
        assert inv_id not in waiting, name
        assert _scope(client, (inv_id, 0)) == [], name
    # The newer investigation is in the queue, and its Dismiss takes it out.
    assert newer in waiting
    assert _scope(client, (newer, 0)) == [newer]


def test_one_dismiss_closes_each_action_of_the_same_identity(client: TestClient) -> None:
    """X14: a stored dismissal names its action by tool name, arguments and rationale."""
    same = _action("alert-same", "Open a case.")
    inv_id = _run(client, "alert-same", [same, dict(same)])
    assert _scope(client, (inv_id, 1)) == [inv_id]
    assert _scope(client, (inv_id, 0)) == [inv_id]
    # The answer states what the queue then does.
    _dismiss(client, inv_id, 1)
    actions = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"]
    assert [a["dismissed"] for a in actions] == [True, True]
    assert inv_id not in _waiting_ids(client)


def test_an_action_of_another_identity_keeps_the_run(client: TestClient) -> None:
    """NEGATIVE CONTROL: the Dismiss closes the two equal actions, and the third still waits."""
    same = _action("alert-three", "Open a case.")
    other_args = {**same, "tool_args": {**same["tool_args"], "case_title": "second"}}
    inv_id = _run(client, "alert-three", [same, dict(same), other_args])
    assert _scope(client, (inv_id, 0)) == []
    assert _scope(client, (inv_id, 2)) == []
    assert _scope(client, (inv_id, 0), (inv_id, 2)) == [inv_id]
    _dismiss(client, inv_id, 0)
    actions = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"]
    assert [a["dismissed"] for a in actions] == [True, True, False]
    assert inv_id in _waiting_ids(client)
    # The last open action now takes the run out.
    assert _scope(client, (inv_id, 2)) == [inv_id]


def test_the_read_writes_nothing_and_the_queue_read_takes_no_what_if(client: TestClient) -> None:
    """NEGATIVE CONTROL: the what-if never reaches the real queue read."""
    from soc_ai.store.models import InvestigationEvent

    runs = _seed(client)
    alone = runs["alone"]

    async def events(db: Any) -> int:
        return int(await db.scalar(select(func.count()).select_from(InvestigationEvent)) or 0)

    before = _do(client, events)
    assert _scope(client, (alone, 0)) == [alone]
    assert _do(client, events) == before
    # The action still waits, and the page still offers it.
    assert alone in _waiting_ids(client)
    (action,) = client.get(f"/api/v1/investigations/{alone}").json()["actions"]
    assert (action["waits"], action["dismissed"]) == (True, False)
    # The functions of the real queue read hold no argument that takes an
    # action as dismissed. ``rows`` only leaves out the list rows (Y2), and
    # ``handled_marks`` only leaves out a mark of "Mark as handled" (owner
    # decision 2026-11-23). ``archived`` only reads the archived runs for the
    # Archived view of Needs you (migration 0080).
    for read, names in (
        (routes_meta.needs_you_runs, {"db", "since", "until", "state", "clock", "archived"}),
        (routes_meta.waiting_of, {"db", "runs", "state"}),
        (
            routes_meta.action_reads,
            {"db", "runs", "demo", "state", "held", "rows", "handled_marks"},
        ),
    ):
        assert set(inspect.signature(read).parameters) == names, read.__name__


def test_one_pass_serves_every_action_and_the_page_load_reads_no_queue(
    client: TestClient,
) -> None:
    """The cost: the read of the press is one pass, and the page load makes none."""
    one = _run(client, "alert-one", [_action("alert-one", "Open case 0.")])
    five = _run(client, "alert-five", [_action("alert-five", f"Open case {i}.") for i in range(5)])
    engine = client.app.state.db_engine.sync_engine
    seen: list[str] = []

    def on(_conn: Any, _cursor: Any, statement: str, *_a: Any) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            seen.append(statement)

    def selects(*actions: tuple[str, int]) -> int:
        seen.clear()
        event.listen(engine, "before_cursor_execute", on)
        try:
            _scope(client, *actions)
        finally:
            event.remove(engine, "before_cursor_execute", on)
        return len(seen)

    selects((one, 0))  # the first read fills the caches of the app
    for_one = selects((one, 0))
    for_five = selects(*[(five, index) for index in range(5)])
    assert for_one == for_five, (for_one, for_five)
    assert _scope(client, *[(five, index) for index in range(5)]) == [five]

    # A load of the investigation page reads no queue and carries no flag.
    def no_read(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the page load read the queue")

    with (
        patch("soc_ai.api.webui.routes_meta.action_reads", no_read),
        patch("soc_ai.api.webui.routes_meta.waiting_of", no_read),
    ):
        res = client.get(f"/api/v1/investigations/{five}")
    assert res.status_code == 200, res.text
    assert all("dismissLeaves" not in action for action in res.json()["actions"])


def _finding_escalate(why: str) -> dict[str, Any]:
    """The escalate of a promoted finding: it names no alert."""
    return {
        "tool_name": "escalate_to_case",
        "tool_args": {"case_title": "t", "case_description": "d"},
        "rationale": why,
    }


def _selects(client: TestClient, *actions: tuple[str, int]) -> tuple[int, list[str]]:
    """The count of SELECT statements of one scope read, and its answer."""
    engine = client.app.state.db_engine.sync_engine
    seen: list[str] = []

    def on(_conn: Any, _cursor: Any, statement: str, *_a: Any) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            seen.append(statement)

    event.listen(engine, "before_cursor_execute", on)
    try:
        leaves = _scope(client, *actions)
    finally:
        event.remove(engine, "before_cursor_execute", on)
    return len(seen), leaves


def test_one_pass_serves_every_escalate_of_a_finding_investigation(client: TestClient) -> None:
    """Y2: the scope read makes no read for each waiting escalate of a finding.

    The read of the queue rows asks the one-case record of the finding for
    each such escalate (``finding_case_blocked``, two reads). The scope reads
    no row, so 100 actions cost the reads of 1 action.
    """

    async def work(db: Any) -> tuple[str, str, list[str]]:
        async def one_run(alert_id: str, hunt: str, actions: list[dict[str, Any]]) -> str:
            return await seed_run(
                db,
                alert_id,
                src=OUTSIDE,
                dst=OUTSIDE,
                report={"recommended_actions": actions},
                finding=(hunt, 1),
            )

        one = await one_run("doc-f1", "hunt-a", [_finding_escalate("Open a case 0.")])
        hundred = await one_run(
            "doc-f100", "hunt-b", [_finding_escalate(f"Open a case {i}.") for i in range(100)]
        )
        many = [
            await one_run(f"doc-fm{i}", f"hunt-m{i}", [_finding_escalate("Open a case.")])
            for i in range(100)
        ]
        return one, hundred, many

    one, hundred, many = _do(client, work)
    (action,) = client.get(f"/api/v1/investigations/{one}").json()["actions"]
    assert action["waits"] is True, action
    _selects(client, (one, 0))  # the first read fills the caches of the app
    for_one, leaves = _selects(client, (one, 0))
    assert leaves == [one]
    for_hundred, leaves = _selects(client, *[(hundred, index) for index in range(100)])
    assert leaves == [hundred]
    for_many, leaves = _selects(client, *[(inv_id, 0) for inv_id in many])
    assert leaves == sorted(many)
    assert for_one == for_hundred == for_many, (for_one, for_hundred, for_many)


def test_the_scope_reads_the_scan_of_the_queue_with_its_cap(client: TestClient) -> None:
    """Y3: an investigation that the scan cap keeps out of Needs you states no leave.

    Needs you reads the newest true positives of its rule, at most
    ``_PENDING_ACTION_SCAN`` (``needs_you_runs``). A handled true positive
    stays in that scan, so newer ones can push an older one out.
    """
    cap = routes_meta._PENDING_ACTION_SCAN
    old = _run(
        client, "alert-old", [_action("alert-old", "Open a case.")], created_minutes_ago=600.0
    )

    async def newer(db: Any, start: int, count: int) -> None:
        for n in range(start, start + count):
            await seed_run(
                db, f"alert-new-{n}", src=OUTSIDE, dst=OUTSIDE, report={"recommended_actions": []}
            )

    def queue() -> dict[str, int]:
        """The true positives that Needs you holds, by the read of the queue."""

        async def work(db: Any) -> dict[str, int]:
            return await routes_meta.needs_you_runs(db, since=None, state=client.app.state)

        found: dict[str, int] = _do(client, work)
        return found

    # NEGATIVE CONTROL: the scan holds the older investigation and cap - 1
    # newer ones. The older one is in Needs you, and its Dismiss takes it out.
    _do(client, lambda db: newer(db, 0, cap - 1))
    assert queue()[old] == 1
    assert _scope(client, (old, 0)) == [old]

    # One more newer true positive pushes it out of the scan.
    _do(client, lambda db: newer(db, cap - 1, 1))
    held = queue()
    assert (old in held, len(held)) == (False, cap)
    assert _scope(client, (old, 0)) == []


def test_the_route_refuses_a_value_that_names_no_action(client: TestClient) -> None:
    for value in ("INV-1", "INV-1:", ":0", "INV-1:x", "INV-1:-1"):
        res = client.get("/api/v1/needs-you/dismiss-scope", params={"action": value})
        assert res.status_code == 422, (value, res.text)
        assert res.json()["detail"]["reason"] == "bad_action"
    many = [("action", f"INV-{n}:0") for n in range(routes_meta.DISMISS_SCOPE_MAX + 1)]
    res = client.get("/api/v1/needs-you/dismiss-scope", params=many)
    assert res.status_code == 422, res.text
    assert res.json()["detail"]["reason"] == "too_many_actions"
    # NEGATIVE CONTROL: no action and an unknown investigation answer with no leave.
    assert _scope(client) == []
    assert _scope(client, ("INV-unknown", 0)) == []
