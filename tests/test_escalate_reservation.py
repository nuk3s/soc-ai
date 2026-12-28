"""Two Escalate presses on one alert open one Security Onion case.

Cloud review 3, Q6. ``_reserve`` treated an open ledger claim with no case link
in the grid as stale. It released the claim and claimed the alert again, and
it never read the age of the claim. A second press inside the case create of a
first press found the claim of the first press, found no link yet, released
the claim and opened a second case for the same alert.

The tests drive the real ``escalate_to_case`` tool against a fake Security
Onion client that counts the create calls, so a duplicate case shows up as a
second create and nothing else.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alert_actions as raa
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import escalations as esc_svc
from soc_ai.webui.alerts_query import AlertEvent
from sqlalchemy.ext.asyncio import AsyncSession

_RULE = "Execution via Interactive Secondary Logon"
_ALERT = "alert-filesrv-0001"
_PRESS = {"rule_name": _RULE, "range": "7d"}
# A test that waits for an event fails after this time. No result depends on it.
_GUARD_S = 60.0


class _FakeGrid:
    """Security Onion as the escalate tool and the case-link read see it.

    The answer to a case create waits for ``answer_create``, which :func:`_overlap`
    clears, so a second press can land inside the create. The case-link read
    waits until ``readers`` presses read, so two presses can both read the
    store before either one claims.
    """

    def __init__(self) -> None:
        self.create_came = threading.Event()
        self.answer_create = threading.Event()
        self.answer_create.set()
        self.readers = 1
        self._reads = 0
        self._all_read = asyncio.Event()
        self.creates = 0
        self.fail_creates = 0
        self.links: dict[str, str] = {}
        self.alerts = [_ALERT]
        # The machine of an alert, when it is not "filesrv". One case holds the
        # alerts of one machine.
        self.hosts: dict[str, str] = {}

    async def hold_create(self) -> None:
        """Tell the test that a create came, and wait until the test lets it go."""
        self.create_came.set()
        assert await asyncio.to_thread(self.answer_create.wait, _GUARD_S), (
            "no test let the create go"
        )

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        body = kwargs.get("json") or {}
        if url == "/api/case/":
            await self.hold_create()
            if self.fail_creates:
                self.fail_creates -= 1
                return httpx.Response(400, json={"error": "refused"})
            self.creates += 1
            return httpx.Response(200, json={"id": f"case-{self.creates}"})
        if url == "/api/case/events":
            self.links.setdefault(body["fields"]["soc_id"], body["caseId"])
            return httpx.Response(202, json={"count": 1})
        return httpx.Response(200, json={})

    async def case_links(self, _es: Any, _settings: Any, alert_ids: list[str]) -> dict[str, str]:
        self._reads += 1
        if self._reads >= self.readers:
            self._all_read.set()
        await asyncio.wait_for(self._all_read.wait(), _GUARD_S)
        return {a: self.links[a] for a in alert_ids if a in self.links}

    async def fetch(self, *_args: Any, **kwargs: Any) -> list[AlertEvent]:
        if int(kwargs.get("offset", 0)):
            return []
        return [
            AlertEvent(
                es_id=alert_id,
                timestamp="t",
                src="192.0.2.10",
                dst="192.0.2.20",
                severity="high",
                host=self.hosts.get(alert_id, "filesrv"),
            )
            for alert_id in self.alerts
        ]

    async def count(self, *_args: Any, **_kwargs: Any) -> int:
        return len(self.alerts)


@pytest.fixture
def grid() -> _FakeGrid:
    return _FakeGrid()


@pytest.fixture
def client(settings_kratos: Settings, grid: _FakeGrid) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    fake_auth.request = grid.request
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        patch("soc_ai.api.webui_api.aq.fetch_group_events", grid.fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", grid.count),
        patch("soc_ai.api.webui.routes_alert_actions.case_ids_for_alerts", grid.case_links),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _press(client: TestClient, **more: Any) -> dict[str, Any]:
    resp = client.post("/api/v1/alerts/escalate-group", json={**_PRESS, **more})
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


@contextmanager
def _hold_the_first_read(of: str, until: Callable[[], Awaitable[None]]) -> Iterator[None]:
    """Hold the answer of the first ledger read in the route function ``of``.

    The read has its rows, and ``until`` runs before the function gets them.
    So the store changes after that read and before each later one.
    """
    inside: ContextVar[bool] = ContextVar("inside", default=False)
    held: list[str] = []
    real, real_scalars = getattr(raa, of), AsyncSession.scalars

    async def function(*args: Any, **kwargs: Any) -> Any:
        token = inside.set(True)
        try:
            return await real(*args, **kwargs)
        finally:
            inside.reset(token)

    async def scalars(self: AsyncSession, *args: Any, **kwargs: Any) -> Any:
        rows = await real_scalars(self, *args, **kwargs)
        if inside.get() and not held:
            held.append(of)
            await until()
        return rows

    with patch.object(raa, of, function), patch.object(AsyncSession, "scalars", scalars):
        yield
    assert held == [of], f"{of} read no ledger row"


def _wait_for(event: threading.Event, missing: str, *presses: Future[Any]) -> None:
    """Wait for ``event``. A press that ends before it fails the test with its own error."""
    end = time.monotonic() + _GUARD_S
    while not event.wait(0.05):
        ended = [press for press in presses if press.done()]
        if ended and not event.is_set():
            answers = [press.result() for press in ended]
            raise AssertionError(f"{missing}, and a press ended with {answers}")
        assert time.monotonic() < end, missing


def _overlap(
    grid: _FakeGrid,
    first: Callable[[], Any],
    second: Callable[[], Any],
    *,
    let_go_after: str = "wait",
    read_together: bool = False,
) -> tuple[Any, Any]:
    """Send ``second`` while Security Onion holds the case create of ``first``.

    The create gets its answer when one press waits on the claim of the other,
    or, with ``let_go_after="answer"``, when ``second`` has its own answer. The
    delays that stood here let a busy machine send ``second`` after the end of
    ``first``. With ``let_go_after="read"`` the wait has read the ledger, and
    its read is held until the case id of ``first`` is on the ledger. With
    ``read_together`` both presses start at one time and read the store before
    either one claims.
    """
    waits = threading.Event()
    landed = asyncio.Event()
    real_wait, real_record = raa._wait_for_cases, esc_svc.record_case

    async def wait_for_cases(*args: Any, **kwargs: Any) -> Any:
        if let_go_after != "read":
            waits.set()
        return await real_wait(*args, **kwargs)

    async def record_case(*args: Any, **kwargs: Any) -> None:
        await real_record(*args, **kwargs)
        landed.set()

    async def case_lands() -> None:
        waits.set()
        await asyncio.wait_for(landed.wait(), _GUARD_S)

    grid.create_came.clear()
    grid.answer_create.clear()
    if read_together:
        grid.readers = 2
    with (
        patch.object(raa, "_wait_for_cases", wait_for_cases),
        patch.object(esc_svc, "record_case", record_case),
        _hold_the_first_read("_wait_for_cases", case_lands)
        if let_go_after == "read"
        else nullcontext(),
        ThreadPoolExecutor(2) as pool,
    ):
        try:
            one = pool.submit(first)
            if not read_together:
                _wait_for(grid.create_came, "the first press sent no create", one)
            two = pool.submit(second)
            if let_go_after == "answer":
                two.result(_GUARD_S)
            else:
                _wait_for(waits, "no press waited on the claim of the other", one, two)
        finally:
            grid.answer_create.set()
        return one.result(_GUARD_S), two.result(_GUARD_S)


def _db(client: TestClient, fn: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await fn(db)

    return client.portal.call(go)  # type: ignore[union-attr]


def _ledger(client: TestClient) -> dict[str, str | None]:
    return dict(_db(client, lambda db: esc_svc.cases_for_alerts(db, [_ALERT])))


def _backdate(client: TestClient, minutes: int) -> None:
    from sqlalchemy import text

    async def go(db: Any) -> None:
        await db.execute(
            text(
                "UPDATE alert_escalations SET created_at = datetime('now', :d) WHERE alert_id = :a"
            ),
            {"d": f"-{minutes} minutes", "a": _ALERT},
        )
        await db.commit()

    _db(client, go)


def test_a_press_inside_the_case_create_of_another_opens_no_second_case(
    client: TestClient, grid: _FakeGrid
) -> None:
    """The defect of the review. The second press starts while Security Onion
    still creates the case of the first press. It gets the case of the first
    press, and Security Onion gets one create."""
    first, second = _overlap(grid, lambda: _press(client), lambda: _press(client))

    assert grid.creates == 1, "two presses opened two cases for one alert"
    assert first["escalated"] == 1
    assert [c["id"] for c in first["cases"]] == ["case-1"]
    assert second["escalated"] == 0
    assert second["already_escalated"] == 1
    assert second["unresolved"] == 0
    assert [c["id"] for c in second["existing_cases"]] == ["case-1"]
    assert _ledger(client) == {_ALERT: "case-1"}


def test_a_case_that_lands_beside_the_read_of_the_wait_is_named(
    client: TestClient, grid: _FakeGrid
) -> None:
    """The case id lands right after the wait read the ledger. The wait made two
    reads, so the first had no case id and the second had no open claim. The
    press then said that the other escalate ended with no case."""
    first, second = _overlap(
        grid, lambda: _press(client), lambda: _press(client), let_go_after="read"
    )

    assert grid.creates == 1
    assert first["escalated"] == 1
    assert second["retry_now"] == 0, "the press asks for a new press over a case that opened"
    assert second["already_escalated"] == 1
    assert [c["id"] for c in second["existing_cases"]] == ["case-1"]


def test_two_presses_that_read_the_store_together_open_one_case(
    client: TestClient, grid: _FakeGrid
) -> None:
    """Both presses read the store before either one claims. The unique claim
    picks one winner, and the other press waits for the case of the winner."""
    first, second = _overlap(
        grid, lambda: _press(client), lambda: _press(client), read_together=True
    )

    assert grid.creates == 1
    answers = sorted([first, second], key=lambda a: a["escalated"])
    assert answers[1]["escalated"] == 1
    assert answers[0]["escalated"] == 0
    assert [c["id"] for c in answers[0]["existing_cases"]] == ["case-1"]


def test_a_create_that_security_onion_refused_can_be_tried_again_at_once(
    client: TestClient, grid: _FakeGrid
) -> None:
    """A 4xx on the create proves that no case exists. The claim is freed, so
    the next press opens the case. A claim that stayed in flight would refuse
    every press for the settling window."""
    grid.fail_creates = 1

    first = _press(client)
    assert first["escalated"] == 0
    assert first["failed"] == 1
    assert _ledger(client) == {}, "a refused create kept its claim"

    second = _press(client)
    assert grid.creates == 1
    assert second["escalated"] == 1
    assert second["unresolved"] == 0


def test_a_case_link_settles_a_create_with_no_answer_at_once(
    client: TestClient, grid: _FakeGrid
) -> None:
    """A 5xx can follow a create that took effect, so the claim stays. The
    analyst finds the case in Security Onion and attaches the alert to it. The
    next press asks the grid at once, names that case and opens nothing. With
    no attach the grid shows no link: tests/test_escalate_no_answer.py."""
    calls = {"n": 0}

    async def gateway_error_once(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url == "/api/case/" and calls["n"] == 0:
            calls["n"] += 1
            # The case exists in Security Onion, and the answer is lost.
            grid.creates += 1
            return httpx.Response(502, text="bad gateway")
        return await _FakeGrid.request(grid, method, url, **kwargs)

    client.app.state.auth.request = gateway_error_once  # type: ignore[attr-defined]
    first = _press(client)
    assert first["failed"] == 1
    assert _ledger(client) == {_ALERT: None}

    grid.links[_ALERT] = "case-lost"  # the analyst attached the alert
    second = _press(client)
    assert grid.creates == 1, "a second case opened over a create with no answer"
    assert second["escalated"] == 0
    assert second["already_escalated"] == 1
    assert _ledger(client) == {_ALERT: "case-lost"}


def test_a_claim_left_by_a_process_that_died_blocks_only_the_settling_window(
    client: TestClient, grid: _FakeGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process died between the claim and the case. Inside the settling
    window the claim counts as in flight. After it, the grid shows no case
    link, so the claim is released and the press opens the case."""
    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.3)
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="died"))

    inside = _press(client)
    assert grid.creates == 0
    assert inside["unresolved"] == 1

    _backdate(client, minutes=16)
    after = _press(client)
    assert grid.creates == 1
    assert after["escalated"] == 1
    assert _ledger(client) == {_ALERT: "case-1"}


@pytest.mark.parametrize("settled_by", ["age", "end"])
def test_two_presses_on_a_settled_claim_open_one_case(
    client: TestClient, grid: _FakeGrid, settled_by: str
) -> None:
    """Both presses read the same settled claim and both find no case link.
    The release of the second press must not drop the new claim of the first
    press. The claim is settled by its age or by the end of its press."""
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="earlier"))
    if settled_by == "age":
        _backdate(client, minutes=16)
    else:
        _db(client, lambda db: esc_svc.end_press(db, [_ALERT]))

    answers = _overlap(grid, lambda: _press(client), lambda: _press(client), read_together=True)

    assert grid.creates == 1
    assert sorted(a["escalated"] for a in answers) == [0, 1]
    loser = next(a for a in answers if a["escalated"] == 0)
    assert [c["id"] for c in loser["existing_cases"]] == ["case-1"]


def test_a_case_that_does_not_land_in_the_wait_opens_no_second_case(
    client: TestClient, grid: _FakeGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The case create of the first press outlasts the wait of the second
    press. The second press opens nothing and names the alert as unresolved."""
    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)

    first, second = _overlap(
        grid, lambda: _press(client), lambda: _press(client), let_go_after="answer"
    )

    assert grid.creates == 1
    assert first["escalated"] == 1
    assert second["escalated"] == 0
    assert second["unresolved"] == 1
    assert second["already_escalated"] == 0


def test_the_overlap_helper_shows_the_error_of_a_press_that_ends_early(grid: _FakeGrid) -> None:
    """The helper waited for its guard time and then hid the error of the press."""

    def fails() -> None:
        raise RuntimeError("the store is closed")

    def creates() -> None:
        grid.create_came.set()
        assert grid.answer_create.wait(_GUARD_S)

    with pytest.raises(RuntimeError, match="the store is closed"):
        _overlap(grid, fails, creates)
    with pytest.raises(RuntimeError, match="the store is closed"):
        _overlap(grid, creates, fails)
    with pytest.raises(AssertionError, match="sent no create, and a press ended with"):
        _overlap(grid, lambda: {"escalated": 0}, creates)


# ---------------------------------------------------------------------------
# The escalate of one alert from an investigation shares _reserve.


def _seed_investigation(client: TestClient) -> str:
    from soc_ai.store import investigations as inv_svc

    async def seed(db: Any) -> str:
        inv = await inv_svc.create(db, alert_es_id=_ALERT, started_by="analyst", rule_name=_RULE)
        inv.report = {
            "recommended_actions": [
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {"case_title": "t", "case_description": "d"},
                }
            ]
        }
        await db.commit()
        return str(inv.id)

    return str(_db(client, seed))


def _execute(client: TestClient, inv_id: str) -> dict[str, Any]:
    resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_an_investigation_escalate_inside_a_group_press_names_the_case_of_the_group(
    client: TestClient, grid: _FakeGrid
) -> None:
    """A group press and the escalate of one investigation overlap. One case
    opens, and the investigation press states that case in a plain sentence."""
    inv_id = _seed_investigation(client)

    group, single = _overlap(grid, lambda: _press(client), lambda: _execute(client, inv_id))

    assert grid.creates == 1
    assert group["escalated"] == 1
    assert single["status"] == "executed"
    assert single["detail"].startswith("This alert is already on Security Onion case case-1.")


def test_an_investigation_escalate_names_a_case_that_lands_beside_the_read_of_the_wait(
    client: TestClient, grid: _FakeGrid
) -> None:
    """The press answered that soc-ai opened no case, while the group press opened one."""
    inv_id = _seed_investigation(client)

    group, single = _overlap(
        grid, lambda: _press(client), lambda: _execute(client, inv_id), let_go_after="read"
    )

    assert grid.creates == 1
    assert group["escalated"] == 1
    assert single["status"] == "executed", single["error"]
    assert single["detail"].startswith("This alert is already on Security Onion case case-1.")


def test_an_investigation_escalate_over_a_case_that_did_not_land_says_so(
    client: TestClient, grid: _FakeGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The case of the other press does not land in the wait. The press opens
    no case and says that the other escalate has no result yet."""
    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    inv_id = _seed_investigation(client)
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="group"))

    out = _execute(client, inv_id)

    assert grid.creates == 0
    assert out["status"] == "error"
    assert out["error"].startswith("Another escalate of this alert started first")
    assert _ledger(client) == {_ALERT: None}, "the claim in flight was released"


# ---------------------------------------------------------------------------
# The claims of a press end with the press, and only its own claims.

_OTHER = "alert-filesrv-0002"


def _in_flight(client: TestClient, alert_id: str) -> bool | None:
    """True or False for an open claim, None when the alert has no open claim."""
    from datetime import UTC, datetime

    now = datetime.now(UTC).replace(tzinfo=None)
    claims = _db(client, lambda db: esc_svc.open_claims(db, [alert_id], now=now))
    return claims[alert_id].in_flight if alert_id in claims else None


def test_a_group_press_does_not_end_a_claim_that_another_press_took_after_a_refusal(
    client: TestClient, grid: _FakeGrid
) -> None:
    """Security Onion refuses one create of a group press, so the press frees
    that claim. Another press claims the alert before the group press ends.
    The end of the group press must not end the claim of the other press:
    a third press then took it over and opened a second case."""
    grid.alerts, grid.hosts = [_ALERT, _OTHER], {_OTHER: "websrv"}
    grid.fail_creates = 1
    real_record = esc_svc.record_case
    taken: list[str] = []

    async def record_after_a_claim(db: Any, alert_id: str, case_id: str) -> None:
        if not taken:
            # The other press claims the alert that the group press freed.
            held = await esc_svc.cases_for_alerts(db, [_ALERT, _OTHER])
            free = [a for a in (_ALERT, _OTHER) if a not in held]
            claimed, _ = await esc_svc.claim(db, free, actor="other")
            taken.extend(claimed)
        await real_record(db, alert_id, case_id)

    with patch.object(esc_svc, "record_case", record_after_a_claim):
        out = _press(client)

    assert out["escalated"] == 1
    assert out["failed"] == 1
    assert len(taken) == 1
    assert _in_flight(client, taken[0]) is True, "the group press ended the claim of another press"


def test_a_store_error_in_the_wait_leaves_the_own_cases_open(
    client: TestClient, grid: _FakeGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait for the claim of another press reads the store. A store error
    there failed the press with 500 and left its own new claims in flight with
    no press behind them."""
    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.3)
    grid.alerts = [_ALERT, _OTHER]
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="other"))
    real_read = esc_svc.read_claims
    calls = {"n": 0}

    async def read_claims_fails_after_the_first(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] > 1:
            raise RuntimeError("database is locked")
        return await real_read(*args, **kwargs)

    monkeypatch.setattr(esc_svc, "read_claims", read_claims_fails_after_the_first)
    out = _press(client)
    monkeypatch.setattr(esc_svc, "read_claims", real_read)

    assert out["escalated"] == 1
    assert out["unresolved"] == 1
    assert _db(client, lambda db: esc_svc.cases_for_alerts(db, [_OTHER])) == {_OTHER: "case-1"}


def test_a_store_error_after_a_takeover_ends_the_claim_it_took(
    client: TestClient, grid: _FakeGrid, settings_kratos: Settings
) -> None:
    """The press took over a settled claim, then the claim of its new alerts
    failed. The press answers 500, and the claim it took over must not stay
    in flight for the settling window with no press behind it."""
    grid.alerts = [_ALERT, _OTHER]
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="earlier"))
    _db(client, lambda db: esc_svc.end_press(db, [_ALERT]))

    async def claim_fails(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("database is locked")

    quiet = TestClient(client.app, raise_server_exceptions=False)
    with patch.object(esc_svc, "claim", claim_fails):
        resp = quiet.post("/api/v1/alerts/escalate-group", json=_PRESS)

    assert resp.status_code == 500
    assert grid.creates == 0
    assert _in_flight(client, _ALERT) is False, "the claim taken over stayed in flight"


def test_a_claim_of_another_press_does_not_hold_back_the_own_cases(
    client: TestClient, grid: _FakeGrid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A claim in flight on one alert of the group made the press wait before
    it opened any case. A dead claim held back every case of the group for
    the whole wait."""
    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    grid.alerts = [_ALERT, _OTHER]
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="died"))

    created_before_the_wait: list[bool] = []
    real_wait = raa._wait_for_cases

    async def wait_for_cases(*args: Any, **kwargs: Any) -> Any:
        created_before_the_wait.append(grid.creates == 1)
        return await real_wait(*args, **kwargs)

    monkeypatch.setattr(raa, "_wait_for_cases", wait_for_cases)
    out = _press(client)

    assert out["escalated"] == 1
    assert out["unresolved"] == 1
    assert created_before_the_wait == [True], "the press waited before its own case"


def test_a_claim_freed_during_the_wait_asks_for_a_new_press(
    client: TestClient, grid: _FakeGrid
) -> None:
    """Security Onion refused the create of the first press, which freed its
    claim. The second press waited on that claim. It must not say that the
    other escalate has no result: a new press works at once."""
    grid.fail_creates = 1

    first, second = _overlap(grid, lambda: _press(client), lambda: _press(client))

    assert first["failed"] == 1
    assert second["escalated"] == 0
    assert second["unresolved"] == 0
    assert second["retry_now"] == 1
    assert grid.creates == 0

    third = _press(client)
    assert third["escalated"] == 1


def test_an_investigation_escalate_over_a_freed_claim_asks_for_a_new_press(
    client: TestClient, grid: _FakeGrid
) -> None:
    inv_id = _seed_investigation(client)
    grid.fail_creates = 1

    _group, single = _overlap(grid, lambda: _press(client), lambda: _execute(client, inv_id))

    assert single["status"] == "error"
    assert single["error"] == (
        "The other escalate of this alert ended with no case id. "
        "soc-ai opened no case. Try again now."
    )
    assert grid.creates == 0
