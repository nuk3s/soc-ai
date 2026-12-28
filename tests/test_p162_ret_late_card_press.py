"""The escalate of one alert and a group escalate open one case for a pair (L-11).

The card of an investigation did not enter the list of the presses at work. A
group escalate at the same time, with another alert of the same rule and
machines, did not see its case, and each of the two opened a case.

Each test puts the steps of the presses in a fixed order on the loop of the app.
The write tools and the store are the real ones. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alert_actions as raa
from soc_ai.store import investigations as inv_svc

from tests.test_escalate_no_answer import _case, client
from tests.test_escalate_pair_case import _A, _B, _ids, _ledger
from tests.test_escalate_reservation import _PRESS
from tests.test_p162_escalate_claims import _A1, _A2, _B1, _die, _StepGrid, grid

__all__ = ["client", "grid"]

_RULE = _PRESS["rule_name"]
_BUSY = (
    "Another escalate of this rule on the same machines started first and has no result yet. "
    "soc-ai opened no case. Try again in a few minutes."
)


def _joined(case_id: str) -> str:
    return (
        f"Another escalate opened Security Onion case {case_id} for this rule and the same "
        "machines. soc-ai opened no case. Look at that case before you press again."
    )


Send = Callable[..., Awaitable[dict[str, Any]]]


def _play(client: TestClient, scene: Callable[[Send, Send], Awaitable[None]]) -> None:
    """Run ``scene`` on the loop of the app with a group press and a card press."""

    async def go() -> None:
        transport = httpx.ASGITransport(app=client.app)
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:

            async def group(**more: Any) -> dict[str, Any]:
                resp = await http.post("/api/v1/alerts/escalate-group", json={**_PRESS, **more})
                assert resp.status_code == 200, resp.text
                return dict(resp.json())

            async def card(alert_id: str, pair: tuple[str | None, str | None]) -> dict[str, Any]:
                async with maker() as db:
                    inv = await inv_svc.create(
                        db,
                        alert_es_id=alert_id,
                        started_by="analyst",
                        rule_name=_RULE,
                        src_ip=pair[0],
                        dest_ip=pair[1],
                    )
                    inv.report = {
                        "recommended_actions": [
                            {
                                "tool_name": "escalate_to_case",
                                "tool_args": {"case_title": _RULE, "case_description": "d"},
                            }
                        ]
                    }
                    await db.commit()
                    inv_id = inv.id
                resp = await http.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
                assert resp.status_code == 200, resp.text
                return dict(resp.json())

            await asyncio.wait_for(scene(group, card), 30)

    client.portal.call(go)  # type: ignore[union-attr]


def _hold_card(grid: _StepGrid, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    """Hold the create of the card. Its description holds no address, so the grid cannot."""
    at, go = asyncio.Event(), asyncio.Event()
    real = grid.request

    async def request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        text = (kwargs.get("json") or {}).get("description", "")
        if url == "/api/case/" and not any(src in text for src in (_A[0], _B[0])):
            at.set()
            await go.wait()
        return await real(method, url, **kwargs)

    monkeypatch.setattr(grid, "request", request)
    return at, go


def test_a_card_that_comes_during_the_create_of_the_group_opens_no_case(
    client: TestClient, grid: _StepGrid
) -> None:
    async def scene(group: Send, card: Send) -> None:
        grid.add(_A, "1")
        grid.hold(_A)
        first = asyncio.create_task(group())
        await grid.reached(_A)
        out = await card(_A2, _A)
        assert (out["status"], out["error"]) == ("error", _BUSY)
        grid.let_go(_A)
        assert (await first)["escalated"] == 1
        assert grid.creates == 1, "the pair _A has two cases"

    _play(client, scene)
    assert _ledger(client) == {_A1: "case-1"}, "the claim of the card is free"


def test_the_group_that_waited_joins_the_case_of_the_card(
    client: TestClient, grid: _StepGrid
) -> None:
    """The group read no case for the pair before the card opened one."""

    async def scene(group: Send, card: Send) -> None:
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1")
        first = asyncio.create_task(group())
        await grid.reached(_B)
        out = await card(_A2, _A)
        assert out["status"] == "executed", out
        grid.let_go(_B)
        body = await first
        assert grid.creates == 2, "the pair _A has two cases"
        assert _ids(body, "joined_cases") == ["case-1"]

    _play(client, scene)
    assert _ledger(client) == {_A1: "case-1", _A2: "case-1", _B1: "case-2"}


def test_the_group_opens_no_case_during_the_create_of_the_card(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scene(group: Send, card: Send) -> None:
        at, go = _hold_card(grid, monkeypatch)
        client.app.state.auth.request = grid.request  # type: ignore[attr-defined]
        grid.hold(_B)
        grid.add(_B, "11")
        grid.add(_A, "1")
        first = asyncio.create_task(group())
        await grid.reached(_B)
        pressed = asyncio.create_task(card(_A2, _A))
        await asyncio.wait_for(at.wait(), 10)
        grid.let_go(_B)
        body = await first
        assert (body["escalated"], body["case_waits"]) == (1, 1)
        go.set()
        assert (await pressed)["status"] == "executed"
        assert grid.creates == 2, "the pair _A has two cases"

    _play(client, scene)
    assert _A1 not in _ledger(client), "the alert of the group is free for the next press"


def test_a_card_whose_turn_finds_a_case_opens_none_and_names_it(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A whole group press fits between the claim of the card and its turn."""
    taken = asyncio.Event()
    go = asyncio.Event()
    turn = raa._take_turn

    async def late(request: Any, press: Any, key: Any, ids: list[str], **kwargs: Any) -> Any:
        if ids == [_A2]:
            taken.set()
            await go.wait()
        return await turn(request, press, key, ids, **kwargs)

    monkeypatch.setattr(raa, "_take_turn", late)

    async def scene(group: Send, card: Send) -> None:
        pressed = asyncio.create_task(card(_A2, _A))
        await asyncio.wait_for(taken.wait(), 10)
        grid.add(_A, "1")
        assert _ids(await group()) == ["case-1"]
        go.set()
        out = await pressed
        assert (out["status"], out["error"]) == ("error", _joined("case-1"))
        assert grid.creates == 1, "the pair _A has two cases"

        # The confirm of the next press names the case, and the person decides.
        again = await card(_A2, _A)
        assert (again["status"], grid.creates) == ("executed", 2)

    _play(client, scene)
    assert _ledger(client) == {_A1: "case-1", _A2: "case-2"}


def test_a_closed_case_of_the_group_does_not_stop_the_card(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    taken, go, turn = asyncio.Event(), asyncio.Event(), raa._take_turn

    async def late(request: Any, press: Any, key: Any, ids: list[str], **kwargs: Any) -> Any:
        if ids == [_A2]:
            taken.set()
            await go.wait()
        return await turn(request, press, key, ids, **kwargs)

    monkeypatch.setattr(raa, "_take_turn", late)

    async def scene(group: Send, card: Send) -> None:
        pressed = asyncio.create_task(card(_A2, _A))
        await asyncio.wait_for(taken.wait(), 10)
        grid.add(_A, "1")
        await group()
        grid.cases = [_case("case-1", age_minutes=0, status="closed")]
        go.set()
        assert (await pressed)["status"] == "executed"
        assert grid.creates == 2

    _play(client, scene)


def test_two_cards_of_one_pair_at_one_time_open_one_case(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scene(_group: Send, card: Send) -> None:
        at, go = _hold_card(grid, monkeypatch)
        client.app.state.auth.request = grid.request  # type: ignore[attr-defined]
        first = asyncio.create_task(card(_A1, _A))
        await asyncio.wait_for(at.wait(), 10)
        assert (await card(_A2, _A))["error"] == _BUSY
        go.set()
        assert (await first)["status"] == "executed"
        assert grid.creates == 1

    _play(client, scene)


def test_control_a_card_of_other_machines_opens_its_case(
    client: TestClient, grid: _StepGrid
) -> None:
    async def scene(group: Send, card: Send) -> None:
        grid.add(_A, "1")
        grid.hold(_A)
        first = asyncio.create_task(group())
        await grid.reached(_A)
        assert (await card(_B1, _B))["status"] == "executed"
        grid.let_go(_A)
        await first
        assert grid.creates == 2

    _play(client, scene)


def test_control_an_alert_that_names_no_machine_is_no_pair(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scene(_group: Send, card: Send) -> None:
        at, go = _hold_card(grid, monkeypatch)
        client.app.state.auth.request = grid.request  # type: ignore[attr-defined]
        first = asyncio.create_task(card(_A1, (None, None)))
        await asyncio.wait_for(at.wait(), 10)
        go.set()
        assert (await card(_A2, (None, None)))["status"] == "executed"
        assert (await first)["status"] == "executed"
        assert grid.creates == 2

    _play(client, scene)


def test_a_card_that_dies_leaves_the_list_of_the_presses(
    client: TestClient, grid: _StepGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scene(_group: Send, card: Send) -> None:
        at, _go = _hold_card(grid, monkeypatch)
        client.app.state.auth.request = grid.request  # type: ignore[attr-defined]
        pressed = asyncio.create_task(card(_A1, _A))
        await asyncio.wait_for(at.wait(), 10)
        presses = raa._pair_presses(client.app.state)  # type: ignore[attr-defined]
        assert len(presses.active) == 1
        await _die(pressed)
        assert presses.active == []

    _play(client, scene)
