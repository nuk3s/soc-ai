"""Mark as handled, and Put back in Needs you (owner decision 2026-11-23).

A true positive with no action that soc-ai can execute waited in Needs you,
and its row named "Override verdict" as the step. An analyst who agreed with
the verdict and did the work by hand had no control, and an override of a
correct verdict stored a false record. Two shapes reach that state: a
promoted finding or lead whose report recommends no action, and a stored
report whose recommended actions are text only (production on 2026-11-17).

The control "Mark as handled" stores an append-only investigation event with
the person and the time, after an audit record that fails closed. The waits
rule reads a mark that stands as one more source of "settled", so the
investigation leaves every surface at once. The verdict, the report and
Security Onion do not change. "Put back in Needs you" removes the mark.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.audit.logger import AuditWriteError
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent
from sqlalchemy import select

from tests.test_needs_you_no_card_step import _seed_lead_run
from tests.test_one_wait_rule import (
    _ACK,
    _TEXT_ONLY,
    _count,
    _items,
    _parts,
    _resolve,
    _surfaces,
)
from tests.test_threats_api import _ESCALATE, _do, _seed_campaign, _seed_hosts, _seed_run, _threats

LINE = re.compile(
    r"anonymous marked this investigation as handled at \d{4}-\d\d-\d\d \d\d:\d\d UTC\. "
    r"The verdict stays true positive\. soc-ai wrote nothing to Security Onion\."
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = AsyncMock()
            yield test_client


def _mark(client: TestClient, inv_id: str) -> Any:
    return client.post(f"/api/v1/investigations/{inv_id}/handled")


def _undo(client: TestClient, inv_id: str) -> Any:
    return client.post(f"/api/v1/investigations/{inv_id}/handled/undo")


def _page(client: TestClient, inv_id: str) -> dict[str, Any]:
    res = client.get(f"/api/v1/investigations/{inv_id}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _row(client: TestClient, inv_id: str) -> Investigation:
    async def work(db: Any) -> Investigation:
        row = await db.get(Investigation, inv_id)
        assert row is not None
        return row

    out: Investigation = _do(client, work)
    return out


def _events(client: TestClient, inv_id: str) -> list[tuple[str, dict[str, Any]]]:
    async def work(db: Any) -> list[tuple[str, dict[str, Any]]]:
        rows = await db.scalars(
            select(InvestigationEvent)
            .where(InvestigationEvent.investigation_id == inv_id)
            .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
        )
        return [(e.kind, dict(e.payload or {})) for e in rows.all()]

    out: list[tuple[str, dict[str, Any]]] = _do(client, work)
    return out


def _marks(client: TestClient, inv_id: str) -> list[str]:
    return [k for k, _p in _events(client, inv_id) if k.startswith("analyst_handled")]


def _audit_kinds(client: TestClient) -> list[str]:
    return [c.args[1] for c in client.app.state.audit.log_kind.await_args_list]


def _text_run(client: TestClient, alert_id: str = "r-text", **kw: Any) -> str:
    _seed_hosts(client)
    return _seed_run(client, alert_id, actions=[_TEXT_ONLY], **kw)


def _refused(
    client: TestClient, inv_id: str, status: int, reason: str, *, undo: bool = False
) -> None:
    """The press answers the refusal, and it writes no event and no audit record."""
    audits = len(_audit_kinds(client))
    before = _events(client, inv_id)
    res = (_undo if undo else _mark)(client, inv_id)
    assert (res.status_code, res.json()["detail"]["reason"]) == (status, reason), res.text
    assert _events(client, inv_id) == before
    assert len(_audit_kinds(client)) == audits


# ── The step and the control ──────────────────────────────────────────────


def test_a_text_only_true_positive_names_mark_as_handled(client: TestClient) -> None:
    run = _text_run(client)
    item = _items(client)[run]
    assert item["why"] == ny_facts.NO_EXECUTABLE_ACTION_WHY
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert item["action"] == {
        "label": "Mark as handled",
        "writes": (
            "soc-ai stores your name and the time. The verdict stays true positive. "
            "Nothing goes to Security Onion."
        ),
    }
    assert item["canMarkHandled"] is True
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"], page["needsYouHandled"]) == (
        True,
        False,
        None,
    )


def test_a_promoted_lead_with_no_action_names_mark_as_handled(client: TestClient) -> None:
    _seed_hosts(client)
    run = _seed_lead_run(client, 12, actions=[])
    item = _items(client)[run]
    assert item["why"] == ny_facts.NO_ACTION_WHY
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert item["canMarkHandled"] is True
    page = _page(client, run)
    assert page["writeBlockedReason"] is not None
    assert page["canMarkHandled"] is True
    res = _mark(client, run)
    assert res.status_code == 200, res.text
    assert run not in _items(client)


# ── What the mark changes ──────────────────────────────────────────────────


def test_the_mark_takes_the_item_out_of_every_count(client: TestClient) -> None:
    run = _text_run(client)
    assert _surfaces(client, run) == (True, True)
    before = _count(client)
    parts = _parts(client)
    assert (parts["waiting"], parts["handled"]) == (1, 0)

    res = _mark(client, run)
    assert res.status_code == 200, res.text

    after = _count(client)
    for key in ("investigations_waiting", "decisions", "threat_decisions"):
        assert after[key] == before[key] - 1, key
    assert after["pending_actions"] == before["pending_actions"]
    assert run not in _items(client)
    assert _surfaces(client, run) == (False, False)
    parts = _parts(client)
    assert (parts["waiting"], parts["handled"]) == (0, 1)
    assert _threats(client)["waiting"] == 0


def test_the_mark_keeps_the_verdict_and_writes_no_resolution(client: TestClient) -> None:
    run = _text_run(client)
    before = _row(client, run)
    grid = AsyncMock()
    with (
        patch("soc_ai.tools.ack_alert.ack_alert", side_effect=AssertionError) as ack,
        patch(
            "soc_ai.tools.escalate_to_case.escalate_to_case", side_effect=AssertionError
        ) as escalate,
        patch.object(client.app.state, "elastic", grid, create=True),
    ):
        assert _mark(client, run).status_code == 200
        assert _undo(client, run).status_code == 200
        assert _mark(client, run).status_code == 200
    assert (ack.call_count, escalate.call_count) == (0, 0)
    assert grid.mock_calls == []
    after = _row(client, run)
    assert (after.verdict, after.confidence, after.summary) == (
        before.verdict,
        before.confidence,
        before.summary,
    )
    assert after.report == before.report
    assert "resolution" not in (after.report or {})

    async def verdicts(db: Any) -> dict[str, Any]:
        return await inv_svc.analyst_verdicts_for_alerts(db, ["r-text"])

    assert _do(client, verdicts) == {}


def test_the_page_states_who_marked_it_and_offers_the_put_back(client: TestClient) -> None:
    run = _text_run(client)
    res = _mark(client, run)
    assert res.status_code == 200, res.text
    body = res.json()
    assert LINE.fullmatch(body["needsYouHandled"]), body
    assert body["canUndoHandled"] is True
    page = _page(client, run)
    assert page["needsYouHandled"] == body["needsYouHandled"]
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, True)
    # The drawer reads the same GET by the alert id.
    drawer = _page(client, "r-text")
    assert drawer["id"] == run
    assert drawer["needsYouHandled"] == body["needsYouHandled"]


def test_put_back_returns_the_item_with_its_step(client: TestClient) -> None:
    run = _text_run(client)
    assert _mark(client, run).status_code == 200
    res = _undo(client, run)
    assert res.status_code == 200, res.text
    assert res.json() == {"needsYouHandled": None, "canUndoHandled": False}
    item = _items(client)[run]
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert item["canMarkHandled"] is True
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"], page["needsYouHandled"]) == (
        True,
        False,
        None,
    )
    assert _marks(client, run) == ["analyst_handled", "analyst_handled_undone"]
    # A second mark after the put back stands again: the newest record wins.
    assert _mark(client, run).status_code == 200
    assert run not in _items(client)


def test_the_audit_trail_records_who_and_when(client: TestClient) -> None:
    run = _text_run(client)
    assert _mark(client, run).status_code == 200
    (call,) = client.app.state.audit.log_kind.await_args_list
    assert call.args[:2] == ("needs-you-handled", "needs_you_handled")
    payload = call.args[2]
    assert (payload["investigation_id"], payload["user"], payload["verdict"]) == (
        run,
        "anonymous",
        "true_positive",
    )
    assert payload["actions"] == ["isolate_host"]
    assert call.kwargs["mutating"] is True
    (event,) = [p for k, p in _events(client, run) if k == "analyst_handled"]
    assert event["by"] == "anonymous"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", event["at"])
    assert event["mark_id"] == payload["mark_id"]
    assert event["verdict"] == "true_positive"
    assert [a["tool_name"] for a in event["actions"]] == ["isolate_host"]

    assert _undo(client, run).status_code == 200
    assert _audit_kinds(client) == ["needs_you_handled", "needs_you_handled_undone"]
    undo_call = client.app.state.audit.log_kind.await_args_list[1]
    assert undo_call.kwargs["mutating"] is True
    assert undo_call.args[2]["mark_id"] == payload["mark_id"]
    undone = [p for k, p in _events(client, run) if k == "analyst_handled_undone"]
    assert [(p["by"], p["mark_id"]) for p in undone] == [("anonymous", payload["mark_id"])]


def test_a_failed_audit_write_changes_nothing(client: TestClient) -> None:
    run = _text_run(client)
    client.app.state.audit.log_kind.side_effect = AuditWriteError("the audit index is down")
    res = _mark(client, run)
    assert (res.status_code, res.json()["detail"]["reason"]) == (503, "mark_failed")
    assert _marks(client, run) == []
    assert run in _items(client)


def test_a_failed_store_write_states_on_the_trail_that_the_mark_did_not_happen(
    client: TestClient,
) -> None:
    run = _text_run(client)
    with patch.object(inv_svc, "append_next_events", side_effect=RuntimeError("disk full")):
        res = _mark(client, run)
    assert (res.status_code, res.json()["detail"]["reason"]) == (503, "mark_failed")
    assert _audit_kinds(client) == ["needs_you_handled", "needs_you_handled_failed"]
    assert _marks(client, run) == []
    assert run in _items(client)
    # The undo fails the same way and keeps the mark.
    assert _mark(client, run).status_code == 200
    with patch.object(inv_svc, "append_next_events", side_effect=RuntimeError("disk full")):
        res = _undo(client, run)
    assert (res.status_code, res.json()["detail"]["reason"]) == (503, "restore_failed")
    assert _audit_kinds(client)[-2:] == [
        "needs_you_handled_undone",
        "needs_you_handled_undo_failed",
    ]
    assert _marks(client, run) == ["analyst_handled"]
    assert run not in _items(client)


def test_the_refusals_of_the_mark_and_the_put_back(client: TestClient) -> None:
    run = _text_run(client)
    unknown = "01JNOSUCHRUN000000000000AA"
    for press in (_mark, _undo):
        res = press(client, unknown)
        assert (res.status_code, res.json()["detail"]["reason"]) == (404, "not_found")
    _refused(client, run, 404, "not_handled", undo=True)
    assert _mark(client, run).status_code == 200
    _refused(client, run, 409, "already_handled")
    hint = _mark(client, run).json()["detail"]["hint"]
    assert hint == (
        "This investigation is marked as handled already. "
        "Open the investigation to see who marked it."
    )


def test_the_timeline_holds_no_row_of_the_mark(client: TestClient) -> None:
    run = _text_run(client)
    before = _page(client, run)["timeline"]
    assert _mark(client, run).status_code == 200
    assert _page(client, run)["timeline"] == before
    assert _undo(client, run).status_code == 200
    assert _page(client, run)["timeline"] == before


def test_only_the_known_readers_name_the_mark_event() -> None:
    """NEGATIVE CONTROL: no verdict inheritance, campaign build or authorization reads the mark.

    The rule names the kinds (``api/webui/action_rules.py``), and the
    timeline skips them (``api/webui/_timeline.py``, which cannot import the
    rule). Every other module reads the constants of the rule.
    """
    root = Path(__file__).resolve().parents[1] / "soc_ai"
    readers = {
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if "analyst_handled" in path.read_text(encoding="utf-8")
    }
    assert readers == {"api/webui/action_rules.py", "api/webui/_timeline.py"}
    users = {
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if re.search(r"HANDLED_(EVENT|UNDONE_EVENT|KINDS)\b", path.read_text(encoding="utf-8"))
    }
    assert users == {
        "api/webui/action_rules.py",
        "api/webui/routes_meta.py",
        "webui/needs_you_handled.py",
    }


# ── The negative controls ──────────────────────────────────────────────────


def test_an_open_escalate_keeps_its_step_and_refuses_the_mark(client: TestClient) -> None:
    _seed_hosts(client)
    run = _seed_run(client, "r-esc", actions=[_ESCALATE])
    item = _items(client)[run]
    assert item["action"]["label"] == "Escalate to case"
    assert item["canMarkHandled"] is False
    assert _page(client, run)["canMarkHandled"] is False
    _refused(client, run, 409, "not_waiting")


def test_a_promoted_lead_with_a_blocked_escalate_names_mark_as_handled(
    client: TestClient,
) -> None:
    """The promotion blocks the escalate for good (range walk 2026-11-23, F1)."""
    _seed_hosts(client)
    run = _seed_lead_run(client, 10, actions=[_ESCALATE])
    item = _items(client)[run]
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert item["canMarkHandled"] is True
    assert _mark(client, run).status_code == 200
    assert run not in _items(client)


def test_a_write_and_a_text_action_keep_the_step_of_the_write(client: TestClient) -> None:
    """A write that can execute means no mark, the text action beside it included."""
    _seed_hosts(client)
    run = _seed_run(client, "r-mixed", actions=[_TEXT_ONLY, _ESCALATE])
    assert _items(client)[run]["action"]["label"] == "Escalate to case"
    _refused(client, run, 409, "not_waiting")


def test_an_alert_with_no_action_keeps_the_card(client: TestClient) -> None:
    _seed_hosts(client)
    run = _seed_run(client, "r-none", actions=[])
    item = _items(client)[run]
    assert item["action"] == ny_facts.NO_ACTION_ACTION.model_dump()
    assert item["canMarkHandled"] is False
    assert _page(client, run)["canMarkHandled"] is False
    _refused(client, run, 409, "not_waiting")


def test_a_verdict_that_needs_more_info_keeps_the_override(client: TestClient) -> None:
    _seed_hosts(client)
    run = _seed_run(client, "r-nmi", verdict="needs_more_info", actions=[_TEXT_ONLY])
    item = _items(client)[run]
    assert item["action"] == ny_facts.VERDICT_ACTION.model_dump()
    assert item["canMarkHandled"] is False
    _refused(client, run, 409, "not_waiting")


def test_a_held_superseded_or_replayed_run_refuses_the_mark(client: TestClient) -> None:
    held = _text_run(client, "r-held")
    _seed_campaign(client, [held])
    assert held not in _items(client)
    assert _page(client, held)["canMarkHandled"] is False
    _refused(client, held, 409, "not_waiting")
    old = _seed_run(client, "r-twice", actions=[_TEXT_ONLY], minutes_ago=90)
    _seed_run(client, "r-twice", actions=[_TEXT_ONLY], minutes_ago=10)
    replay = _seed_run(client, "r-replay", actions=[_TEXT_ONLY], started_by="backtest")
    for run in (old, replay):
        assert _page(client, run)["canMarkHandled"] is False
        _refused(client, run, 409, "not_waiting")


def test_a_later_write_brings_the_item_back_and_ends_the_put_back(client: TestClient) -> None:
    """The mark never closes an open write: an override adds an escalate."""
    run = _text_run(client)
    assert _mark(client, run).status_code == 200
    res = client.post(f"/api/v1/investigations/{run}/override", json={"verdict": "true_positive"})
    assert res.status_code == 200, res.text
    item = _items(client)[run]
    assert item["action"]["label"] == "Escalate to case"
    assert item["canMarkHandled"] is False
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)
    _refused(client, run, 409, "not_waiting", undo=True)


def test_a_later_verdict_states_the_change_on_the_line(client: TestClient) -> None:
    run = _text_run(client)
    assert _mark(client, run).status_code == 200
    # A true positive that turns into a false positive states a rationale
    # (review 2 B5).
    res = client.post(
        f"/api/v1/investigations/{run}/override",
        json={"verdict": "false_positive", "rationale": "A test of the override."},
    )
    assert res.status_code == 200, res.text
    page = _page(client, run)
    assert page["needsYouHandled"].endswith(
        "UTC. The verdict changed after this mark. soc-ai wrote nothing to Security Onion."
    )
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)


def test_a_newer_investigation_of_the_alert_waits_again(client: TestClient) -> None:
    first = _text_run(client, "r-again", minutes_ago=90)
    assert _mark(client, first).status_code == 200
    later = _seed_run(client, "r-again", actions=[_TEXT_ONLY], minutes_ago=5)
    assert later in _items(client)
    assert _page(client, later)["needsYouHandled"] is None


def test_a_dismiss_of_the_text_action_still_decides_nothing(client: TestClient) -> None:
    run = _text_run(client)
    res = client.post(f"/api/v1/investigations/{run}/actions/0/dismiss", json={})
    assert res.status_code == 200, res.text
    assert run in _items(client)
    assert _items(client)[run]["canMarkHandled"] is True


def test_a_resolution_after_the_mark_ends_the_put_back(client: TestClient) -> None:
    """The put back would not bring the item back, so the console does not offer it."""
    run = _text_run(client)
    assert _mark(client, run).status_code == 200
    _resolve(client, run)
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)
    assert page["needsYouHandled"] is not None
    _refused(client, run, 409, "not_waiting", undo=True)


def test_an_acknowledge_does_not_change_the_rule_of_the_mark(client: TestClient) -> None:
    """NEGATIVE CONTROL: a false positive with an open acknowledge is no item and refuses."""
    _seed_hosts(client)
    run = _seed_run(client, "r-fp", verdict="false_positive", actions=[_ACK])
    assert run not in _items(client)
    _refused(client, run, 409, "not_waiting")
