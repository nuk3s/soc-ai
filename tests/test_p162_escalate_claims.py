"""Two group escalates that hold different alerts of one pair open one case (L-11).

A press read the cases of its pairs one time and wrote the title of a case on
its claims only at the turn of the pair. Until then another press saw no case
and no title, so each of the two presses opened a case for the same pair.

Each test puts the steps of two presses in a fixed order on the loop of the
app. The write tools and the store are the real ones. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alert_actions as raa
from soc_ai.config import Settings
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store import escalations as esc_svc
from soc_ai.store.models import AlertEscalation
from soc_ai.webui.alerts_query import AlertEvent
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError

from tests.test_escalate_no_answer import _case, client
from tests.test_escalate_pair_case import _A, _B, _ids, _ledger, _new_first, _PairGrid
from tests.test_escalate_reservation import _PRESS, _db, _press

__all__ = ["client"]

_C = ("192.0.2.12", "192.0.2.20")
_A1, _A2, _B1, _C1 = "alert-0001", "alert-0002", "alert-0011", "alert-0021"


class _StepGrid(_PairGrid):
    """Security Onion that holds the create of a pair until the test lets it go."""

    def __init__(self) -> None:
        super().__init__()
        self.go: dict[str, asyncio.Event] = {}
        self.at: dict[str, asyncio.Event] = {}
        # Alerts that only a press with the long time range reads.
        self.old: set[str] = set()
        # The read of alerts by id: whether it fails, and the ids that it got.
        self.by_id_fails = False
        self.asked: list[str] = []

    def hold(self, pair: tuple[str, str]) -> None:
        self.go[pair[0]], self.at[pair[0]] = asyncio.Event(), asyncio.Event()

    async def reached(self, pair: tuple[str, str]) -> None:
        await asyncio.wait_for(self.at[pair[0]].wait(), 10)

    def let_go(self, pair: tuple[str, str]) -> None:
        self.go[pair[0]].set()

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url == "/api/case/":
            for src, go in list(self.go.items()):
                if src in kwargs["json"]["description"]:
                    self.at[src].set()
                    await go.wait()
        return await super().request(method, url, **kwargs)

    async def fetch(self, *args: Any, **kwargs: Any) -> list[AlertEvent]:
        events = await super().fetch(*args, **kwargs)
        short = kwargs.get("time_range") == "1h"
        return [e for e in events if not (short and e.es_id in self.old)]

    async def fetch_by_id(
        self, *args: Any, times: dict[str, Any], **kwargs: Any
    ) -> list[AlertEvent]:
        if self.by_id_fails:
            raise TimeoutError
        self.asked = sorted(times)
        return await super().fetch_by_id(*args, times=times, **kwargs)


@pytest.fixture
def grid(monkeypatch: pytest.MonkeyPatch) -> _StepGrid:
    monkeypatch.setattr(raa, "_ACK_CONCURRENCY", 1)
    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.05)
    grid = _StepGrid()
    monkeypatch.setattr(raa, "query_cases", grid.search_cases)
    monkeypatch.setattr(raa.aq, "fetch_group_events_by_id", grid.fetch_by_id)
    return grid


Post = Callable[..., Awaitable[dict[str, Any]]]


def _play(client: TestClient, scene: Callable[[Post], Awaitable[None]]) -> None:
    """Run ``scene`` on the loop of the app. It gets a function that sends one press."""

    async def go() -> None:
        transport = httpx.ASGITransport(app=client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:

            async def post(**more: Any) -> dict[str, Any]:
                resp = await http.post("/api/v1/alerts/escalate-group", json={**_PRESS, **more})
                assert resp.status_code == 200, resp.text
                return dict(resp.json())

            await asyncio.wait_for(scene(post), 30)

    client.portal.call(go)  # type: ignore[union-attr]


async def _two_that_wait(grid: _StepGrid, post: Post) -> tuple[Any, Any]:
    """Two presses that read no case for the pair _A and wait for the turn of that pair.

    The first press holds _A1 behind its case for _B. The second holds _A2
    behind its case for _C.
    """
    grid.hold(_B)
    grid.hold(_C)
    grid.add(_B, "11")
    grid.add(_A, "1")
    first = asyncio.create_task(post())
    await grid.reached(_B)
    _new_first(grid, _A, "2")
    _new_first(grid, _C, "21")
    second = asyncio.create_task(post())
    await grid.reached(_C)
    return first, second


def test_a_press_that_waited_joins_the_case_of_the_other_press(
    client: TestClient, grid: _StepGrid
) -> None:
    """The finding: a whole second press fits in the wait of the first press."""

    async def scene(post: Post) -> None:
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1")
        first = asyncio.create_task(post())
        await grid.reached(_B)
        grid.add(_A, "2")
        second = await post()
        assert (second["escalated"], _ids(second)) == (1, ["case-1"])
        grid.let_go(_B)
        body = await first
        assert grid.creates == 2, "the pair _A has two cases"
        assert (body["escalated"], body["joined"]) == (2, 1)
        assert _ids(body, "joined_cases") == ["case-1"]

    _play(client, scene)
    assert _ledger(client) == {_A1: "case-1", _A2: "case-1", _B1: "case-2"}


@pytest.mark.parametrize("opens", ["first", "second"])
def test_two_presses_that_both_wait_open_one_case_in_each_order(
    client: TestClient, grid: _StepGrid, opens: str
) -> None:
    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        order = [(first, _B), (second, _C)]
        if opens == "second":
            order.reverse()
        (one, one_pair), (two, two_pair) = order
        grid.let_go(one_pair)
        opened = await one
        grid.let_go(two_pair)
        joined = await two
        assert grid.creates == 3, "the pair _A has two cases"
        assert (opened["escalated"], opened["joined"]) == (2, 0)
        assert (joined["escalated"], joined["joined"], joined["failed"]) == (2, 1, 0)

    _play(client, scene)
    ledger = _ledger(client)
    assert ledger[_A1] == ledger[_A2] is not None
    assert len(set(ledger.values())) == 3


@pytest.mark.parametrize("opens", ["first", "second"])
def test_a_turn_inside_the_create_of_the_other_press_opens_nothing(
    client: TestClient, grid: _StepGrid, opens: str
) -> None:
    """The alert stays free and the answer counts it, so the next press puts it on the case."""

    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        one, one_pair, two, two_pair = first, _B, second, _C
        if opens == "second":
            one, one_pair, two, two_pair = two, two_pair, one, one_pair
        grid.hold(_A)
        grid.let_go(one_pair)
        await grid.reached(_A)
        grid.let_go(two_pair)
        left = await two
        assert (left["escalated"], left["failed"], left["case_waits"]) == (1, 0, 1)
        assert (left["case_wait_until"], left["case_wait_titles"]) == (None, [])
        grid.let_go(_A)
        assert (await one)["escalated"] == 2
        assert grid.creates == 3

        case_id = next(c for c, a in grid.attaches if a in (_A1, _A2))
        grid.cases = [_case(case_id, age_minutes=0)]
        after = await post()
        assert (after["escalated"], after["joined"], grid.creates) == (1, 1, 3)

    _play(client, scene)
    ledger = _ledger(client)
    assert ledger[_A1] == ledger[_A2] is not None


def test_two_turns_at_one_time_open_one_case(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both presses read no case, and then both go on together.

    The title write is slow. Without the lock, the second press looks for a title
    before the first press has written it, and both open a case.
    """
    one, both, n = asyncio.Event(), asyncio.Event(), 0
    read = raa._open_pair_cases

    async def together(*args: Any, **kwargs: Any) -> Any:
        nonlocal n
        out = await read(*args, **kwargs)
        n += 1
        one.set()
        if n == 2:
            both.set()
        await asyncio.wait_for(both.wait(), 10)
        return out

    write = esc_svc.start_create

    async def slow(*args: Any, **kwargs: Any) -> list[str]:
        await asyncio.sleep(0.3)
        return await write(*args, **kwargs)

    monkeypatch.setattr(raa, "_open_pair_cases", together)
    monkeypatch.setattr(esc_svc, "start_create", slow)

    async def scene(post: Post) -> None:
        grid.add(_A, "1")
        first = asyncio.create_task(post())
        await asyncio.wait_for(one.wait(), 10)
        grid.add(_A, "2")
        bodies = await asyncio.gather(first, post())
        assert grid.creates == 1, "the pair has two cases"
        assert sum(b["escalated"] + b["case_waits"] for b in bodies) == 2, "an alert is lost"
        assert sum(b["failed"] for b in bodies) == 0

    _play(client, scene)


def test_a_refused_create_leaves_the_case_to_the_other_press(
    client: TestClient, grid: _StepGrid
) -> None:
    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        real = grid.request

        async def refuse_a(method: str, url: str, **kw: Any) -> httpx.Response:
            if url == "/api/case/" and _A[0] in kw["json"]["description"]:
                return httpx.Response(403, json={"error": "refused"})
            return await real(method, url, **kw)

        client.app.state.auth.request = refuse_a  # type: ignore[attr-defined]
        grid.let_go(_B)
        assert (await first)["failed"] == 1
        client.app.state.auth.request = real  # type: ignore[attr-defined]
        grid.let_go(_C)
        body = await second
        assert (body["escalated"], body["joined"], body["case_waits"]) == (2, 0, 0)

    _play(client, scene)
    assert _A1 not in _ledger(client), "the claim of the refused create is free"


def test_a_create_with_no_answer_keeps_the_other_press_from_a_case(
    client: TestClient, grid: _StepGrid
) -> None:
    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        real = grid.request

        async def lose_a(method: str, url: str, **kw: Any) -> httpx.Response:
            answer = await real(method, url, **kw)
            if url == "/api/case/" and _A[0] in kw["json"]["description"]:
                return httpx.Response(504, text="gateway timeout")
            return answer

        client.app.state.auth.request = lose_a  # type: ignore[attr-defined]
        grid.let_go(_B)
        assert (await first)["unconfirmed_creates"] == 1
        grid.let_go(_C)
        body = await second
        assert grid.creates == 3, "the pair _A has two cases"
        # The second press read _A1 too, so the title is in the sentence of the held alerts.
        assert (body["case_waits"], body["held_titles"]) == (1, [_PRESS["rule_name"]])
        assert body["case_wait_titles"] == []
        assert body["case_wait_until"]

    _play(client, scene)
    assert _A2 not in _ledger(client), "the alert with no case is free"


def test_a_press_with_a_shorter_time_range_sees_the_create_of_the_other(
    client: TestClient, grid: _StepGrid
) -> None:
    """The grid read of the second press does not hold the alert of the first press."""

    async def scene(post: Post) -> None:
        grid.old = {_A1}
        grid.add(_A, "1")
        grid.hold(_A)
        first = asyncio.create_task(post())
        await grid.reached(_A)
        grid.add(_A, "2")
        body = await asyncio.wait_for(post(range="1h"), 5)
        assert (body["escalated"], body["case_waits"]) == (0, 1)
        grid.let_go(_A)
        assert (await first)["escalated"] == 1
        assert grid.creates == 1

    _play(client, scene)


async def _die(task: Any) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_a_press_that_dies_before_its_turn_holds_no_pair(
    client: TestClient, grid: _StepGrid
) -> None:
    """Its claim holds its own alert. The other alerts of the pair go on at once."""

    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        await _die(first)
        grid.let_go(_C)
        body = await second
        assert (body["escalated"], body["case_waits"]) == (2, 0)
        grid.add(_A, "3")
        grid.cases = [_case(c, age_minutes=0) for c, a in grid.attaches if a == _A2]
        after = await post()
        assert (after["escalated"], after["joined"]) == (1, 1)

    _play(client, scene)


def test_a_press_that_dies_in_the_step_of_its_turn_holds_no_pair(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    real, inside = esc_svc.start_create, asyncio.Event()

    async def stuck(*_args: Any, **_kwargs: Any) -> list[str]:
        inside.set()
        await asyncio.Event().wait()
        return []

    async def scene(post: Post) -> None:
        grid.add(_A, "1")
        monkeypatch.setattr(esc_svc, "start_create", stuck)
        first = asyncio.create_task(post())
        await asyncio.wait_for(inside.wait(), 10)
        monkeypatch.setattr(esc_svc, "start_create", real)
        await _die(first)
        grid.add(_A, "2")
        body = await asyncio.wait_for(post(), 5)
        assert (body["escalated"], body["case_waits"]) == (1, 0)

    _play(client, scene)
    presses = raa._pair_presses(client.app.state)  # type: ignore[attr-defined]
    assert (presses.active, presses.lock.locked()) == ([], False)


def test_a_store_error_at_the_turn_opens_no_case(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ "Not read" is no proof that the other press opened no case."""

    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        grid.let_go(_B)
        assert (await first)["escalated"] == 2
        real = esc_svc.titled_claims

        async def broken(*_args: Any, **_kwargs: Any) -> Any:
            monkeypatch.setattr(esc_svc, "titled_claims", real)
            raise RuntimeError("the store went away")

        monkeypatch.setattr(esc_svc, "titled_claims", broken)
        grid.let_go(_C)
        body = await second
        assert (body["escalated"], body["failed"], grid.creates) == (1, 1, 3)

    _play(client, scene)
    assert _A2 not in _ledger(client), "the next press can take the alert at once"


def test_a_late_turn_does_not_free_the_claim_of_a_newer_press(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A turn after the settling window can meet a claim that another press took over."""

    async def scene(post: Post) -> None:
        first, second = await _two_that_wait(grid, post)
        grid.hold(_A)
        grid.let_go(_B)
        await grid.reached(_A)
        now = raa._utcnow
        monkeypatch.setattr(raa, "_utcnow", lambda: now() + esc_svc.SETTLING + timedelta(minutes=1))
        grid.let_go(_C)
        assert (await second)["case_waits"] == 1
        monkeypatch.setattr(raa, "_utcnow", now)
        grid.let_go(_A)
        await first

    _play(client, scene)
    assert _ledger(client)[_A2] is None, "the claim was freed by its alert id"


@pytest.mark.parametrize("opens", ["done", "at work"])
def test_a_press_that_lost_an_alert_to_another_press_opens_no_second_case(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch, opens: str
) -> None:
    """The first press holds two alerts of the pair and waits longer than the settling window.

    A press with a shorter time range takes one of them over and opens the case.
    """
    late = timedelta(minutes=16)
    turn = raa._take_turn

    async def late_turn(request: Any, press: Any, key: Any, ids: list[str], **kw: Any) -> Any:
        if _A2 in ids:  # The first press got its claims 16 minutes ago.
            kw["taken_at"] -= late
        return await turn(request, press, key, ids, **kw)

    monkeypatch.setattr(raa, "_take_turn", late_turn)

    async def scene(post: Post) -> None:
        grid.old = {_A2}
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1", "2")
        first = asyncio.create_task(post())
        await grid.reached(_B)
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            mine = AlertEscalation.alert_id.in_([_A1, _A2])
            at = await db.scalar(select(AlertEscalation.created_at).where(mine))
            await db.execute(update(AlertEscalation).where(mine).values(created_at=at - late))
            await db.commit()
        if opens == "at work":
            grid.hold(_A)
        second = asyncio.create_task(post(range="1h"))
        if opens == "done":
            assert (await second)["escalated"] == 1
        else:
            await grid.reached(_A)
        grid.let_go(_B)
        body = await first
        if opens == "at work":
            assert (body["escalated"], body["case_waits"]) == (1, 2)
            grid.let_go(_A)
            await second
        else:
            assert (body["escalated"], body["joined"]) == (2, 1)
        assert grid.creates == 2, f"the pair _A has two cases: {grid.attaches}"

    _play(client, scene)


@pytest.mark.parametrize(
    ("read", "creates", "joined"), [("closed", 3, 0), ("open", 2, 1), ("fails", 2, 1)]
)
def test_a_case_that_a_person_closed_during_the_wait_takes_no_alert(
    client: TestClient, grid: _StepGrid, read: str, creates: int, joined: int
) -> None:
    """Only a case that Security Onion shows as closed is left out."""

    async def scene(post: Post) -> None:
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1")
        first = asyncio.create_task(post())
        await grid.reached(_B)
        grid.add(_A, "2")
        assert _ids(await post()) == ["case-1"]
        grid.cases = {
            "closed": [_case("case-1", status="closed", age_minutes=0)],
            "open": [_case("case-1", age_minutes=0)],
            "fails": httpx.ConnectError("the grid went away"),
        }[read]
        grid.let_go(_B)
        body = await first
        assert (body["escalated"], body["joined"], grid.creates) == (2, joined, creates)

    _play(client, scene)


def test_a_case_that_opens_during_the_read_of_a_closed_case_takes_the_alert(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The read is outside the lock, so the press looks at the other presses again."""

    async def scene(post: Post) -> None:
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1")
        first = asyncio.create_task(post())
        await grid.reached(_B)
        grid.add(_A, "2")
        assert _ids(await post()) == ["case-1"]
        grid.cases = [_case("case-1", status="closed", age_minutes=0)]
        reads: list[list[str]] = []

        async def read(query: str, **kwargs: Any) -> Any:
            reads.append(kwargs["case_ids"])
            if len(reads) == 1:
                grid.add(_A, "3")
                assert _ids(await post()) == ["case-3"]
            return await grid.search_cases(query, **kwargs)

        monkeypatch.setattr(raa, "query_cases", read)
        grid.let_go(_B)
        body = await first
        assert _ids(body, "joined_cases") == ["case-3"]
        assert (reads, grid.creates) == ([["case-1"], ["case-3"]], 3)

    _play(client, scene)


def test_a_group_press_that_waited_joins_the_case_of_the_card(
    client: TestClient, grid: _StepGrid
) -> None:
    """The escalate card attaches the other alerts of the pair during the wait (attach_pair)."""

    async def scene(post: Post) -> None:
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1")
        first = asyncio.create_task(post())
        await grid.reached(_B)
        grid.add(_A, "2")
        event = next(e for e in await grid.fetch() if e.es_id == _A2)
        app: Any = client.app
        out = await raa.attach_pair(
            SimpleNamespace(app=app),  # type: ignore[arg-type]
            app.state.elastic,
            app.state.settings,
            key=raa._pair_of(_PRESS["rule_name"], event),
            events=[event],
            case_id="card-1",
            session_id="action:test",
            caller="analyst",
        )
        assert out == (1, 0, 0)
        grid.let_go(_B)
        body = await first
        assert _ids(body, "joined_cases") == ["card-1"]
        assert grid.creates == 1, "the group press opened a case beside the case of the card"

    _play(client, scene)


def test_a_store_that_stays_locked_answers_503_and_writes_nothing(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before, the press got a 500 with no sentence."""
    real = esc_svc.claim

    async def locked(*_args: Any, **_kwargs: Any) -> Any:
        raise OperationalError("INSERT", {}, Exception("database is locked"))

    grid.add(_A, "1", "2")
    monkeypatch.setattr(esc_svc, "claim", locked)
    resp = client.post("/api/v1/alerts/escalate-group", json=_PRESS)
    assert resp.status_code == 503, resp.text
    assert resp.json()["detail"] == {
        "reason": "store_unavailable",
        "hint": "soc-ai could not record the press, so it opened no case. Try again.",
    }
    assert (grid.creates, grid.attaches, _ledger(client)) == (0, [], {})

    monkeypatch.setattr(esc_svc, "claim", real)
    after = client.post("/api/v1/alerts/escalate-group", json=_PRESS)
    assert (after.status_code, after.json()["escalated"], grid.creates) == (200, 2, 1)


def test_a_turn_at_the_edge_of_the_settling_window_keeps_the_claim_of_another_press(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The claim of the first press is old enough to take over, and its own time is not.

    The first press counts from the moment after its claims, so its time is a
    little younger. A newer press took one alert over in that gap and works.
    """
    late = esc_svc.SETTLING + timedelta(seconds=1)
    turn = raa._take_turn

    async def late_turn(request: Any, press: Any, key: Any, ids: list[str], **kw: Any) -> Any:
        if _A2 in ids:
            kw["taken_at"] -= late - timedelta(seconds=3)
        return await turn(request, press, key, ids, **kw)

    monkeypatch.setattr(raa, "_take_turn", late_turn)

    async def scene(post: Post) -> None:
        grid.old = {_A2}
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1", "2")
        first = asyncio.create_task(post())
        await grid.reached(_B)
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            mine = AlertEscalation.alert_id.in_([_A1, _A2])
            at = await db.scalar(select(AlertEscalation.created_at).where(mine))
            await db.execute(update(AlertEscalation).where(mine).values(created_at=at - late))
            await db.commit()
        grid.hold(_A)
        second = asyncio.create_task(post(range="1h"))
        await grid.reached(_A)
        grid.let_go(_B)
        await first
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            left = await esc_svc.cases_for_alerts(db, [_A1, _A2])
        assert left == {_A1: None}, "only the claim of the press at work stays"
        grid.let_go(_A)
        assert (await second)["escalated"] == 1

    _play(client, scene)
    assert _ledger(client)[_A1]


def test_a_refused_create_frees_the_pair_while_the_press_works(
    client: TestClient, grid: _StepGrid
) -> None:
    """The first press is refused for _A and still works on _C. The pair _A is free."""

    async def scene(post: Post) -> None:
        real = grid.request

        async def refuse_a(method: str, url: str, **kw: Any) -> httpx.Response:
            if url == "/api/case/" and _A[0] in kw["json"]["description"]:
                return httpx.Response(403, json={"error": "refused"})
            return await real(method, url, **kw)

        grid.hold(_C)
        grid.add(_A, "1")
        grid.add(_C, "21")
        client.app.state.auth.request = refuse_a  # type: ignore[attr-defined]
        first = asyncio.create_task(post())
        await grid.reached(_C)
        client.app.state.auth.request = real  # type: ignore[attr-defined]
        grid.add(_A, "2")
        body = await post()
        assert (body["escalated"], body["case_waits"]) == (2, 0)
        grid.let_go(_C)
        done = await first
        assert (done["escalated"], done["failed"]) == (1, 1)

    _play(client, scene)
    # The end of the first press does not free the claim that the second one took.
    ledger = _ledger(client)
    assert ledger[_A1] == ledger[_A2] is not None
    assert ledger[_C1]


def test_a_create_with_no_answer_holds_the_pair_while_the_press_works(
    client: TestClient, grid: _StepGrid
) -> None:
    """The control: a case can exist, so the claim keeps its title."""

    async def scene(post: Post) -> None:
        real = grid.request

        async def lose_a(method: str, url: str, **kw: Any) -> httpx.Response:
            answer = await real(method, url, **kw)
            if url == "/api/case/" and _A[0] in kw["json"]["description"]:
                return httpx.Response(504, text="gateway timeout")
            return answer

        grid.hold(_C)
        grid.add(_A, "1")
        grid.add(_C, "21")
        client.app.state.auth.request = lose_a  # type: ignore[attr-defined]
        first = asyncio.create_task(post())
        await grid.reached(_C)
        grid.add(_A, "2")
        body = await post()
        assert (body["escalated"], body["case_waits"]) == (0, 1)
        grid.let_go(_C)
        assert (await first)["unconfirmed_creates"] == 1
        assert grid.creates == 2, "one case for each pair"

    _play(client, scene)


# ── a case whose alerts are outside the time range of the press ─────────────


def _hours_ago(client: TestClient, hours: int) -> None:
    async def go(db: Any) -> None:
        for row in (await db.scalars(select(AlertEscalation))).all():
            row.created_at -= timedelta(hours=hours)
        await db.commit()

    _db(client, go)


@pytest.mark.parametrize(
    ("status", "hours", "creates", "joined"),
    [("new", 48, 1, 1), ("closed", 48, 2, 0), ("new", 31 * 24, 2, 0)],
    ids=["open", "closed", "older than 30 days"],
)
def test_two_presses_whose_time_ranges_do_not_overlap_share_the_open_case(
    client: TestClient, grid: _StepGrid, status: str, hours: int, creates: int, joined: int
) -> None:
    grid.add(_A, "1")
    assert _press(client)["escalated"] == 1
    _hours_ago(client, hours)
    grid.old = {_A1}
    grid.cases = [_case("case-1", status=status, age_minutes=0)]
    grid.add(_A, "2")
    body = _press(client, range="1h")
    assert (grid.creates, body["escalated"], body["joined"]) == (creates, 1, joined)


def test_the_open_case_of_other_machines_outside_the_time_range_takes_no_alert(
    client: TestClient, grid: _StepGrid
) -> None:
    grid.add(_B, "11")
    _press(client)
    _hours_ago(client, 48)
    grid.old = {_B1}
    grid.cases = [_case("case-1", age_minutes=0)]
    grid.add(_A, "1")
    body = _press(client, range="1h")
    assert (grid.asked, grid.creates, body["joined"]) == ([_B1], 2, 0)


def test_a_failed_read_of_the_older_alerts_opens_no_case(
    client: TestClient, grid: _StepGrid
) -> None:
    """A pair with an open case that the press knows goes on."""
    grid.add(_B, "11")
    _press(client)
    _hours_ago(client, 48)
    grid.old = {_B1}
    grid.add(_C, "21")
    _press(client, range="1h")
    grid.cases = [_case(f"case-{n}", age_minutes=0) for n in (1, 2)]
    grid.add(_A, "1")
    grid.add(_C, "22")
    grid.by_id_fails = True
    body = _press(client, range="1h")
    assert (body["case_unread"], body["joined"], grid.creates) == (1, 1, 2)
    assert _A1 not in _ledger(client), "the claim is free"


@pytest.mark.parametrize("fails", [False, True])
def test_a_failed_read_of_the_older_alerts_keeps_the_known_hold_of_a_pair(
    client: TestClient, grid: _StepGrid, fails: bool
) -> None:
    """The answer states the end of the hold, as it does after a good read."""
    grid.add(_B, "11")
    _press(client)
    _hours_ago(client, 48)
    grid.old = {_B1}
    grid.cases = [_case("case-1", age_minutes=0)]
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client, range="1h")
    _new_first(grid, _A, "2")
    grid.by_id_fails = fails
    body = _press(client, range="1h", at_most=1)
    assert (body["case_unread"], body["case_waits"], grid.creates) == (0, 1, 2)
    assert body["case_wait_until"]


def test_a_press_whose_pairs_have_an_open_case_reads_no_older_alert(
    client: TestClient, grid: _StepGrid
) -> None:
    """The read costs the shards of many days. The control: a new pair needs it."""
    grid.add(_B, "11")
    _press(client)
    _hours_ago(client, 48)
    grid.old = {_B1}
    grid.add(_C, "21")
    _press(client, range="1h")
    grid.cases = [_case(f"case-{n}", age_minutes=0) for n in (1, 2)]
    grid.add(_C, "22")
    grid.asked = []
    assert _press(client, range="1h")["joined"] == 1
    assert grid.asked == []
    grid.add(_A, "1")
    assert _press(client, range="1h")["escalated"] == 1
    assert grid.asked == [_B1]


@pytest.mark.parametrize(
    ("kind", "clause"),
    [
        ("suricata", {"term": {"rule.name": "RULE X"}}),
        ("notice", {"term": {"notice.note": "RULE X"}}),
        ("unnamed", {"term": {"event.dataset": "RULE X"}}),
    ],
)
async def test_the_read_by_id_asks_for_the_alerts_of_one_group_near_their_time(
    settings_kratos: Settings, kind: str, clause: dict[str, Any]
) -> None:
    asked: list[dict[str, Any]] = []

    class _Elastic:
        async def search(self, _index: str, query: dict[str, Any], **more: Any) -> EsSearchResult:
            asked.append(query)
            assert more["require_complete"] is True, "a partial read is no proof of no alert"
            hit = {"_id": "a-1", "_source": {"source": {"ip": _A[0]}, "destination": {"ip": _A[1]}}}
            return EsSearchResult(total=1, took_ms=1, hits=[hit])

    events = await raa.aq.fetch_group_events_by_id(
        _Elastic(),  # type: ignore[arg-type]
        settings_kratos,
        rule_name="RULE X",
        kind=kind,
        times=dict.fromkeys(("a-1", "gone"), datetime(2026, 12, 1, 12, 0)),
    )
    assert len(asked) == 1, "an id with no alert of the group costs no second search"
    assert [(e.es_id, e.src_ip, e.dst_ip) for e in events] == [("a-1", *_A)]
    feed, window = asked[0]["bool"]["filter"]
    assert {"ids": {"values": ["a-1", "gone"]}} in feed["bool"]["filter"]
    assert clause in feed["bool"]["filter"]
    assert window["range"]["@timestamp"]["gte"] == "2026-11-01T12:00:00Z"
