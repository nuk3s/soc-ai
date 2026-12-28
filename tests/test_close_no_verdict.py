"""Close with no verdict, and Put back in Needs you (lab round 2026-11-22, EX4).

An investigation with no settled verdict left Needs you only by an override,
by a newer investigation of the same alert, or by the command ``soc-ai
needs-you clear``. Production held such items of 81 and 139 days. The console
now closes one with a reason: the route writes the clear record of the
command for this one investigation, with the audit record first. It writes
nothing to Security Onion and changes no verdict. Put back removes the mark.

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
from soc_ai.audit.logger import AuditWriteError
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store.models import Investigation, InvestigationEvent
from sqlalchemy import select

from tests.test_campaign_facts import OUTSIDE, seed_run
from tests.test_campaign_needs_you import _do, _items, _needs_you, _seed

REASON = "Old work from before the new rules."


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


def _close(client: TestClient, inv_id: str, reason: str = REASON) -> Any:
    return client.post(f"/api/v1/investigations/{inv_id}/close-no-verdict", json={"reason": reason})


def _put_back(client: TestClient, inv_id: str) -> Any:
    return client.post(f"/api/v1/investigations/{inv_id}/close-no-verdict/undo")


def _item_ids(client: TestClient) -> set[str]:
    return {i["id"] for i in _items(client)["items"] if i["type"] == "investigation"}


def _row(client: TestClient, inv_id: str) -> Investigation:
    async def work(db: Any) -> Investigation:
        row = await db.get(Investigation, inv_id)
        assert row is not None
        return row

    out: Investigation = _do(client, work)
    return out


def _event_kinds(client: TestClient, inv_id: str) -> list[str]:
    async def work(db: Any) -> list[str]:
        rows = await db.scalars(
            select(InvestigationEvent.kind).where(InvestigationEvent.investigation_id == inv_id)
        )
        return list(rows.all())

    out: list[str] = _do(client, work)
    return out


def _seed_one(client: TestClient, alert_id: str, verdict: str, **kw: Any) -> str:
    async def work(db: Any) -> str:
        return await seed_run(db, alert_id, src=OUTSIDE, dst=OUTSIDE, verdict=verdict, **kw)

    out: str = _do(client, work)
    return out


def _set(client: TestClient, inv_id: str, **columns: Any) -> None:
    async def work(db: Any) -> None:
        row = await db.get(Investigation, inv_id)
        assert row is not None
        for name, value in columns.items():
            setattr(row, name, value)
        await db.commit()

    _do(client, work)


def _page(client: TestClient, inv_id: str) -> dict[str, Any]:
    res = client.get(f"/api/v1/investigations/{inv_id}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _closable_rows(client: TestClient) -> set[str]:
    """The rows of Needs you that offer the close."""
    return {
        i["id"]
        for i in _items(client)["items"]
        if i["type"] == "investigation" and i["canCloseNoVerdict"]
    }


def _refused(client: TestClient, inv_id: str) -> None:
    """The close answers 409 ``not_waiting``, and it writes no mark and no audit record."""
    audits = client.app.state.audit.log_kind.await_count
    res = _close(client, inv_id)
    assert (res.status_code, res.json()["detail"]["reason"]) == (409, "not_waiting"), res.text
    assert "needs_you_cleared" not in (_row(client, inv_id).report or {})
    assert client.app.state.audit.log_kind.await_count == audits


def test_close_takes_the_item_out_of_needs_you_and_put_back_returns_it(
    client: TestClient,
) -> None:
    runs = _seed(client)
    nmi = runs["old"]
    assert nmi in _item_ids(client)
    before = _row(client, nmi)
    before_count = _needs_you(client)["needs_more_info"]
    events_before = _event_kinds(client, nmi)

    res = _close(client, nmi)
    assert res.status_code == 200, res.text
    line = res.json()["needsYouCleared"]
    assert re.fullmatch(
        r"anonymous closed this item with no verdict at \d{4}-\d\d-\d\d \d\d:\d\d UTC\. "
        r"Reason: Old work from before the new rules\. "
        r"soc-ai wrote nothing to Security Onion\.",
        line,
    ), line
    assert nmi not in _item_ids(client)
    assert _needs_you(client)["needs_more_info"] == before_count - 1
    # The page states the same line, and the verdict of the run stays.
    page = client.get(f"/api/v1/investigations/{nmi}").json()
    assert page["needsYouCleared"] == line
    assert (page["canCloseNoVerdict"], page["canPutBack"]) == (False, True)
    after = _row(client, nmi)
    assert (after.verdict, after.confidence) == (before.verdict, before.confidence)
    assert set(after.report or {}) - set(before.report or {}) == {"needs_you_cleared"}
    assert "resolution" not in (after.report or {})
    record = (after.report or {})["needs_you_cleared"]
    assert (record["by"], record["reason"], record["verdict"], record["actions"]) == (
        "anonymous",
        REASON,
        "needs_more_info",
        [],
    )
    # No dismissal, no other event: the close writes the mark only.
    assert _event_kinds(client, nmi) == events_before
    (call,) = client.app.state.audit.log_kind.await_args_list
    assert call.args[1] == "needs_you_cleared"
    assert call.kwargs["mutating"] is True
    assert call.args[2]["reason"] == REASON

    back = _put_back(client, nmi)
    assert back.status_code == 200, back.text
    assert back.json() == {"needsYouCleared": None}
    assert nmi in _item_ids(client)
    page = client.get(f"/api/v1/investigations/{nmi}").json()
    assert (page["needsYouCleared"], page["canPutBack"]) == (None, False)
    kinds = [c.args[1] for c in client.app.state.audit.log_kind.await_args_list]
    assert kinds == ["needs_you_cleared", "needs_you_restored"]


@pytest.mark.parametrize("acknowledged", [True, False, None])
def test_the_line_of_a_close_states_no_state_of_the_alert(
    client: TestClient, acknowledged: bool | None
) -> None:
    """The line states what soc-ai did. It states no state of the alert.

    The queue reads no acknowledge state, so an item waits when another path
    acknowledged its alert: the Alerts page, the Security Onion console or
    the automatic acknowledge of another investigation. The line stated "The
    alert stays open in Security Onion." from the fact that the investigation
    has an alert id. The page stated ``alertAcked`` true and that sentence in
    one answer. The line also stays on the page until a put back, so a later
    acknowledge made it false. NEGATIVE CONTROL: the line is the same for a
    grid that answers "not acknowledged" and for a grid that does not answer.
    """
    inv_id = _seed_one(client, "alert-a1", "needs_more_info", event_hours_ago=200)
    state = AsyncMock(return_value=acknowledged)
    with patch("soc_ai.api.webui._timeline._alert_ack_state", state):
        assert inv_id in _item_ids(client)
        res = _close(client, inv_id)
        assert res.status_code == 200, res.text
        page = _page(client, inv_id)
    assert page["alertAcked"] is (acknowledged is True)
    line = page["needsYouCleared"]
    assert line == res.json()["needsYouCleared"]
    assert "stays open" not in line
    assert line.endswith(f" UTC. Reason: {REASON} soc-ai wrote nothing to Security Onion."), line
    assert _row(client, inv_id).verdict == "needs_more_info"


def test_the_line_of_a_command_clear_keeps_its_form(client: TestClient) -> None:
    """NEGATIVE CONTROL: the line of the clear of a true positive by the command stays."""
    from soc_ai.webui import needs_you_clear as clear_svc

    record = {"at": "2026-11-16T10:00:00Z", "by": "casey", "reason": REASON}
    assert clear_svc.cleared_sentence(
        {"needs_you_cleared": {**record, "verdict": "true_positive"}}
    ) == (f"Cleared from Needs you on 2026-11-16 by casey: {REASON}")
    # A close of an investigation of a hunt finding states the same fact.
    assert clear_svc.cleared_sentence(
        {"needs_you_cleared": {**record, "verdict": "needs_more_info"}}
    ) == (
        "casey closed this item with no verdict at 2026-11-16 10:00 UTC. "
        f"Reason: {REASON} soc-ai wrote nothing to Security Onion."
    )
    assert clear_svc.cleared_sentence({}) is None


def test_the_close_writes_nothing_to_security_onion(client: TestClient) -> None:
    runs = _seed(client)
    grid = AsyncMock()
    with (
        patch("soc_ai.tools.ack_alert.ack_alert", side_effect=AssertionError) as ack,
        patch(
            "soc_ai.tools.escalate_to_case.escalate_to_case", side_effect=AssertionError
        ) as escalate,
        patch(
            "soc_ai.api.webui.routes_alert_actions._ack_many", side_effect=AssertionError
        ) as acks,
        patch.object(client.app.state, "elastic", grid, create=True),
    ):
        assert _close(client, runs["old"]).status_code == 200
        assert _put_back(client, runs["old"]).status_code == 200
    assert (ack.call_count, escalate.call_count, acks.call_count) == (0, 0, 0)
    assert grid.mock_calls == []


@pytest.mark.parametrize("status", ["error", "cancelled"])
def test_an_investigation_that_failed_after_its_report_closes(
    client: TestClient, status: str
) -> None:
    """The queue reads no status, so the close reads none.

    The stream can fail, pass its time limit or stop after the report event.
    The investigation then keeps the verdict of the report with the status
    ``error`` or ``cancelled``, and it waits in Needs you. The close answered
    409 ``verdict_settled`` for it, and the row showed that same verdict.
    """
    inv_id = _seed_one(client, "alert-e1", "needs_more_info", event_hours_ago=200)
    _set(client, inv_id, status=status)
    assert inv_id in _item_ids(client)
    assert inv_id in _closable_rows(client)
    assert _page(client, inv_id)["canCloseNoVerdict"] is True

    res = _close(client, inv_id)
    assert res.status_code == 200, res.text
    assert inv_id not in _item_ids(client)
    assert (_row(client, inv_id).status, _row(client, inv_id).verdict) == (
        status,
        "needs_more_info",
    )
    assert _page(client, inv_id)["canCloseNoVerdict"] is False


def test_a_superseded_investigation_refuses_the_close(client: TestClient) -> None:
    """A newer investigation of the alert replaced it, so it waits on nobody."""
    first = _seed_one(client, "alert-s1", "needs_more_info", created_minutes_ago=90)
    later = _seed_one(client, "alert-s1", "false_positive", created_minutes_ago=5)
    page = _page(client, first)
    assert page["supersededBy"] == later
    assert first not in _item_ids(client)
    assert page["canCloseNoVerdict"] is False
    _refused(client, first)


def test_a_backtest_replay_refuses_the_close(client: TestClient) -> None:
    """Needs you holds no replay, so the close takes none."""
    replay = _seed_one(client, "alert-b1", "needs_more_info", started_by="backtest")
    assert replay not in _item_ids(client)
    assert _page(client, replay)["canCloseNoVerdict"] is False
    _refused(client, replay)


def test_an_inconclusive_verdict_refuses_the_close(client: TestClient) -> None:
    """An inconclusive verdict is in no queue, so the console offers no close for it."""
    inv_id = _seed_one(client, "alert-i1", "inconclusive", event_hours_ago=200)
    assert inv_id not in _item_ids(client)
    assert _page(client, inv_id)["canCloseNoVerdict"] is False
    _refused(client, inv_id)


def test_a_settled_verdict_refuses_the_close(client: TestClient) -> None:
    # NEGATIVE CONTROL: a true positive and a false positive have their own decisions.
    runs = _seed(client)
    fp = _seed_one(client, "alert-f1", "false_positive")
    for inv_id in (runs["alone"], fp):
        assert _page(client, inv_id)["canCloseNoVerdict"] is False
        _refused(client, inv_id)
    # The true positive waits with its action, and its row offers no close.
    assert runs["alone"] in _item_ids(client)
    assert runs["alone"] not in _closable_rows(client)
    assert client.app.state.audit.log_kind.await_count == 0


def test_the_row_the_page_and_the_route_read_the_rule_of_the_queue(client: TestClient) -> None:
    """One rule: the investigation waits in Needs you with a verdict that is not settled.

    The row of Needs you, the investigation page and the route each read the
    query of the queue. NEGATIVE CONTROL: each investigation that the queue
    does not hold by its verdict gets no control, and the route refuses it.
    """
    runs = _seed(client)
    waits = {
        "complete": _seed_one(client, "alert-q1", "needs_more_info"),
        "error": _seed_one(client, "alert-q2", "needs_more_info"),
    }
    _set(client, waits["error"], status="error")
    others = {
        "superseded": _seed_one(client, "alert-q3", "needs_more_info", created_minutes_ago=90),
        "newer": _seed_one(client, "alert-q3", "needs_more_info", created_minutes_ago=5),
        "replay": _seed_one(client, "alert-q4", "needs_more_info", started_by="backtest"),
        "fallback": _seed_one(client, "alert-q5", "needs_more_info"),
        "inconclusive": _seed_one(client, "alert-q6", "inconclusive"),
        "false_positive": _seed_one(client, "alert-q7", "false_positive"),
        "true_positive": runs["alone"],
    }
    _set(client, others["fallback"], is_fallback=True)
    expected = {*waits.values(), others.pop("newer"), runs["differs"], runs["old"]}

    assert _closable_rows(client) == expected
    every = [*expected, *others.values()]
    assert {i for i in every if _page(client, i)["canCloseNoVerdict"]} == expected
    for inv_id in others.values():
        _refused(client, inv_id)
    for inv_id in expected:
        assert _close(client, inv_id).status_code == 200, inv_id
    assert _closable_rows(client) == set()


def test_the_refusals_of_the_close_and_the_put_back(client: TestClient) -> None:
    runs = _seed(client)
    nmi = runs["old"]
    assert _close(client, nmi, reason="   ").status_code == 422
    unknown = _close(client, "01JNOSUCHRUN000000000000AA")
    assert (unknown.status_code, unknown.json()["detail"]["reason"]) == (404, "not_found")
    missing = _put_back(client, nmi)
    assert (missing.status_code, missing.json()["detail"]["reason"]) == (404, "not_cleared")
    assert _close(client, nmi).status_code == 200
    again = _close(client, nmi)
    assert (again.status_code, again.json()["detail"]["reason"]) == (409, "already_cleared")
    # The analyst wanted to close the item, so the text asks for no put back (NY-05).
    assert again.json()["detail"]["hint"] == (
        "This item is closed already. Open the investigation to see who closed it."
    )


def test_the_put_back_refuses_the_clear_of_a_true_positive(client: TestClient) -> None:
    """NEGATIVE CONTROL: the command clear of a true positive dismissed its actions."""
    from soc_ai.webui import needs_you_clear as clear_svc

    runs = _seed(client)

    async def work(db: Any) -> None:
        items = [
            w
            for w in await clear_svc.waiting_investigations(db, state=client.app.state)
            if w.id == runs["alone"]
        ]
        await clear_svc.clear_items(
            db, items, reason=REASON, by="casey", audit=AsyncMock(), state=client.app.state
        )

    _do(client, work)
    res = _put_back(client, runs["alone"])
    assert (res.status_code, res.json()["detail"]["reason"]) == (409, "verdict_settled")
    assert "needs_you_cleared" in (_row(client, runs["alone"]).report or {})


def _override(client: TestClient, inv_id: str, verdict: str) -> None:
    res = client.post(f"/api/v1/investigations/{inv_id}/override", json={"verdict": verdict})
    assert res.status_code == 200, res.text


def _put_back_refused(client: TestClient, inv_id: str, reason: str) -> None:
    """The put back answers 409, and it keeps the mark and writes no audit record."""
    audits = client.app.state.audit.log_kind.await_count
    res = _put_back(client, inv_id)
    assert (res.status_code, res.json()["detail"]["reason"]) == (409, reason), res.text
    assert "needs_you_cleared" in (_row(client, inv_id).report or {})
    assert client.app.state.audit.log_kind.await_count == audits


def test_an_override_after_the_close_ends_the_put_back_on_the_page_and_in_the_route(
    client: TestClient,
) -> None:
    """The page and the route read one rule for the put back.

    The page showed "Put back in Needs you" by the verdict of the
    investigation, and the route decided by the verdict of the record. An
    override changes the first and keeps the second. After an override to
    true positive the route took a put back that no control offered.
    """
    inv_id = _seed_one(client, "alert-r1", "needs_more_info", event_hours_ago=200)
    assert _close(client, inv_id).status_code == 200
    assert _page(client, inv_id)["canPutBack"] is True

    _override(client, inv_id, "true_positive")
    page = _page(client, inv_id)
    assert (page["verdict"], page["canPutBack"], page["canCloseNoVerdict"]) == (
        "true_positive",
        False,
        False,
    )
    # The line is a record of the close, and it states that the verdict changed.
    assert page["needsYouCleared"].endswith(
        f"Reason: {REASON} soc-ai wrote nothing to Security Onion. "
        "The verdict changed after this close."
    ), page["needsYouCleared"]
    _put_back_refused(client, inv_id, "not_waiting")

    # NEGATIVE CONTROL: with the verdict of the close again, the mark holds
    # the item out of Needs you, and the put back returns it.
    _override(client, inv_id, "needs_more_info")
    page = _page(client, inv_id)
    assert inv_id not in _item_ids(client)
    assert (page["canPutBack"], page["canCloseNoVerdict"]) == (True, False)
    assert "The verdict changed" not in page["needsYouCleared"]
    assert _put_back(client, inv_id).status_code == 200
    assert inv_id in _item_ids(client)


def test_the_command_clear_of_a_true_positive_offers_no_put_back_after_an_override(
    client: TestClient,
) -> None:
    """The command cleared a true positive, then an override set needs more info.

    The page showed "Put back in Needs you", and the route answered 409
    ``verdict_settled``. The close answered 409 ``already_cleared`` with "Put
    it back in Needs you first." The two refusals named each other.
    """
    from soc_ai.webui import needs_you_clear as clear_svc

    runs = _seed(client)

    async def work(db: Any) -> None:
        items = [
            w
            for w in await clear_svc.waiting_investigations(db, state=client.app.state)
            if w.id == runs["alone"]
        ]
        await clear_svc.clear_items(
            db, items, reason=REASON, by="casey", audit=AsyncMock(), state=client.app.state
        )

    _do(client, work)
    _override(client, runs["alone"], "needs_more_info")
    page = _page(client, runs["alone"])
    assert (page["verdict"], page["canPutBack"], page["canCloseNoVerdict"]) == (
        "needs_more_info",
        False,
        False,
    )
    _put_back_refused(client, runs["alone"], "verdict_settled")
    res = _close(client, runs["alone"])
    assert (res.status_code, res.json()["detail"]["reason"]) == (409, "not_waiting")
    assert "Put it back" not in res.json()["detail"]["hint"]


def test_put_back_shows_only_for_an_item_that_then_waits(client: TestClient) -> None:
    """The put back reads the rule of the queue, from the other side of the mark.

    "Put back in Needs you" states that the investigation waits again. The
    control showed for each record of an unsettled verdict, and the route
    took the press. An inconclusive verdict and an investigation that a newer
    one replaced are in no queue before and after the press. NEGATIVE
    CONTROL: the restore of the command removes each mark, and only the
    items that the page offered the put back for wait again.
    """
    from soc_ai.webui import needs_you_clear as clear_svc

    plain = _seed_one(client, "alert-p1", "needs_more_info")
    failed = _seed_one(client, "alert-p2", "needs_more_info")
    replaced = _seed_one(client, "alert-p3", "needs_more_info", created_minutes_ago=90)
    settled = _seed_one(client, "alert-p4", "needs_more_info")
    _set(client, failed, status="error")
    for inv_id in (plain, failed, replaced, settled):
        assert _close(client, inv_id).status_code == 200, inv_id
    newer = _seed_one(client, "alert-p3", "false_positive", created_minutes_ago=5)
    _override(client, settled, "false_positive")
    # A record of an inconclusive verdict: the console wrote such a record
    # before the close read the rule of the queue.
    old = _seed_one(client, "alert-p5", "inconclusive")
    mark = dict((_row(client, plain).report or {})["needs_you_cleared"])
    _set(
        client,
        old,
        report={
            **(_row(client, old).report or {}),
            "needs_you_cleared": {**mark, "verdict": "inconclusive"},
        },
    )

    returns = {plain, failed}
    stays_out = {replaced, settled, old}
    assert _page(client, replaced)["supersededBy"] == newer
    assert {i for i in returns | stays_out if _page(client, i)["canPutBack"]} == returns
    for inv_id in stays_out:
        _put_back_refused(client, inv_id, "not_waiting")
        assert _page(client, inv_id)["needsYouCleared"] is not None

    async def restore(db: Any) -> None:
        for inv_id in stays_out:
            await clear_svc.restore(db, inv_id, by="casey", audit=AsyncMock())

    _do(client, restore)
    assert _closable_rows(client) & stays_out == set()
    for inv_id in returns:
        assert _put_back(client, inv_id).status_code == 200, inv_id
    assert _closable_rows(client) == returns


def test_a_put_back_with_no_close_states_no_queue_fact(client: TestClient) -> None:
    """An investigation with no mark is not always in Needs you."""
    fp = _seed_one(client, "alert-n1", "false_positive")
    res = _put_back(client, fp)
    assert (res.status_code, res.json()["detail"]["reason"]) == (404, "not_cleared")
    assert "in Needs you already" not in res.json()["detail"]["hint"]


def test_a_failed_audit_write_changes_nothing(client: TestClient) -> None:
    runs = _seed(client)
    client.app.state.audit.log_kind.side_effect = AuditWriteError("the audit index is down")
    res = _close(client, runs["old"])
    assert (res.status_code, res.json()["detail"]["reason"]) == (503, "clear_failed")
    assert "needs_you_cleared" not in (_row(client, runs["old"]).report or {})
    assert runs["old"] in _item_ids(client)


def test_the_mark_of_one_investigation_hides_no_other_investigation_of_the_alert(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL: a later investigation of the same alert waits again."""
    first = _seed_one(
        client, "alert-o9", "needs_more_info", event_hours_ago=81 * 24, created_minutes_ago=90
    )
    assert _close(client, first).status_code == 200
    assert first not in _item_ids(client)
    later = _seed_one(
        client, "alert-o9", "needs_more_info", event_hours_ago=81 * 24, created_minutes_ago=5
    )
    assert later in _item_ids(client)
    assert client.get(f"/api/v1/investigations/{later}").json()["needsYouCleared"] is None


def test_only_the_known_readers_name_the_mark() -> None:
    """NEGATIVE CONTROL: the verdict inheritance and the acknowledge rules read no mark.

    The readers of ``NEEDS_YOU_CLEARED_KEY`` are the Needs you query
    (``investigations.needs_you_cleared_sql``), the clear and its restore
    (``webui/needs_you_clear.py``), the two routes of the console and the line
    of the investigation page (``routes_investigations.py``), and the name of
    the audit record (``audit/schemas.py``). The bulk Dismiss of the
    investigations (``webui/bulk_handlers/investigation.py``) reads the id of
    the clear of its own press, so its undo restores that clear only. The
    chat verdict card (``api/webui/_verdict_card.py``) reads the mark for the
    Needs you line of its warning, as the Needs you query does, and reads the
    id of the clear so that a clear after an apply blocks its Undo. A new
    reader fails this test.
    """
    root = Path(__file__).resolve().parents[1] / "soc_ai"
    readers = {
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if re.search(r"needs_you_cleared", path.read_text(encoding="utf-8"), re.IGNORECASE)
    }
    assert readers == {
        "store/investigations.py",
        "webui/needs_you_clear.py",
        "api/webui/routes_investigations.py",
        "audit/schemas.py",
        "webui/bulk_handlers/investigation.py",
        "api/webui/_verdict_card.py",
    }
