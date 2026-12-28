"""A group escalate opens one case for each rule and machine pair (panel 1.6.2, M8).

It opened one case for each alert, so one activity of 18 alerts became 18
cases. One case now holds the alerts of the rule on one pair of machines. A
later press adds alerts of that pair to the case while the case is open.

The tests drive the real write tools against the fake Security Onion of
tests/test_escalate_no_answer.py. The data is synthetic.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.store.models import AlertEscalation
from soc_ai.webui.alerts_query import AlertEvent
from sqlalchemy import select, update

from tests.test_escalate_no_answer import _case, _Grid, client
from tests.test_escalate_reservation import _db, _press

__all__ = ["client"]

_A = ("192.0.2.10", "192.0.2.20")
_B = ("192.0.2.11", "192.0.2.20")


class _PairGrid(_Grid):
    """Security Onion with alerts on named pairs. It marks an alert on a case escalated."""

    def __init__(self) -> None:
        super().__init__()
        self.pairs: dict[str, tuple[str | None, str | None]] = {}
        self.host = "filesrv"
        # The answer of the attach of an alert, in place of the normal one.
        self.attach: dict[str, httpx.Response | Exception] = {}
        self.attaches: list[tuple[str, str]] = []
        self.descriptions: list[str] = []
        # Alerts on a case that Security Onion does not mark escalated.
        self.unmarked: dict[str, str] = {}
        # The read of the newest alerts of the rule fails.
        self.newest_fails = False

    def add(self, pair: tuple[str | None, str | None], *names: str) -> None:
        self.pairs.update(dict.fromkeys((f"alert-{n:0>4}" for n in names), pair))

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        body = kwargs.get("json") or {}
        if url == "/api/case/":
            self.descriptions.append(body["description"])
        if url == "/api/case/events":
            alert_id = body["fields"]["soc_id"]
            self.attaches.append((body["caseId"], alert_id))
            if (answer := self.attach.get(alert_id)) is not None:
                if isinstance(answer, Exception):
                    raise answer
                return answer
        return await super().request(method, url, **kwargs)

    async def case_links(self, _es: Any, _settings: Any, alert_ids: list[str]) -> dict[str, str]:
        links = {**self.links, **self.unmarked}
        return {a: links[a] for a in alert_ids if a in links}

    async def fetch(self, *_args: Any, **kwargs: Any) -> list[AlertEvent]:
        if int(kwargs.get("offset", 0)):
            return []
        if self.newest_fails and kwargs.get("hide_acked") is False:
            raise httpx.ReadTimeout("timed out")
        return [
            AlertEvent(
                es_id=alert_id,
                timestamp="t",
                src=src or "",
                dst=dst or "",
                src_ip=src,
                dst_ip=dst,
                severity="high",
                host=self.host,
                escalated=alert_id in self.links,
            )
            for alert_id, (src, dst) in self.pairs.items()
        ]

    async def fetch_by_id(
        self, *_args: Any, times: dict[str, Any], **_kwargs: Any
    ) -> list[AlertEvent]:
        """The alerts of the ledger that are on the grid, in any time range."""
        return [e for e in await _PairGrid.fetch(self) if e.es_id in times]

    async def count(self, *_args: Any, **_kwargs: Any) -> int:
        return len([a for a in self.pairs if a not in self.links])


@pytest.fixture
def grid(monkeypatch: pytest.MonkeyPatch) -> _PairGrid:
    grid = _PairGrid()
    monkeypatch.setattr("soc_ai.webui.alerts_query.fetch_group_events_by_id", grid.fetch_by_id)
    return grid


def _ledger(client: TestClient) -> dict[str, str | None]:
    async def read(db: Any) -> dict[str, str | None]:
        return {r.alert_id: r.case_id for r in (await db.scalars(select(AlertEscalation))).all()}

    return dict(_db(client, read))


def _age(client: TestClient, minutes: int) -> None:
    """Move each claim back, and keep the claims of one create at one time."""
    at = datetime.now(UTC).replace(tzinfo=None, microsecond=0) - timedelta(minutes=minutes)

    async def go(db: Any) -> None:
        await db.execute(update(AlertEscalation).values(created_at=at))
        await db.commit()

    _db(client, go)


def _age_each(client: TestClient, minutes: int) -> None:
    """Move each claim back by ``minutes``, and keep the time between two creates."""

    async def go(db: Any) -> None:
        for row in (await db.scalars(select(AlertEscalation))).all():
            row.created_at -= timedelta(minutes=minutes)
        await db.commit()

    _db(client, go)


def _lost(case_id: str, description: str | None = None) -> Any:
    return _case(case_id).model_copy(update={"description": description})


def _until(body: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(body["case_wait_until"])


def _new_first(grid: _PairGrid, pair: tuple[str, str], *names: str) -> None:
    """Add alerts that the scan returns before the alerts of the grid now."""
    old, grid.pairs = grid.pairs, {}
    grid.add(pair, *names)
    grid.pairs.update(old)


def _ids(body: dict[str, Any], key: str = "cases") -> list[str]:
    return [c["id"] for c in body[key]]


def test_four_alerts_of_one_pair_open_one_case(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2", "3", "4")
    body = _press(client)
    assert grid.creates == 1
    assert grid.attaches == [("case-1", f"alert-000{i}") for i in range(1, 5)]
    assert (body["escalated"], body["failed"], _ids(body)) == (4, 0, ["case-1"])
    assert _ledger(client) == dict.fromkeys(grid.pairs, "case-1")
    assert all(part in grid.descriptions[0] for part in _A)


def test_two_pairs_open_two_cases(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "3")
    grid.add(_B, "2", "4")
    body = _press(client)
    assert (grid.creates, body["escalated"], sorted(_ids(body))) == (2, 4, ["case-1", "case-2"])
    ledger = _ledger(client)
    assert ledger["alert-0001"] == ledger["alert-0003"] != ledger["alert-0002"]
    assert ledger["alert-0002"] == ledger["alert-0004"]


@pytest.mark.parametrize(("host", "creates"), [("filesrv", 1), ("—", 3)])
def test_alerts_with_no_flow_share_the_case_of_their_machine(
    client: TestClient, grid: _PairGrid, host: str, creates: int
) -> None:
    """Alerts that name no machine prove no common subject, so each gets its own case."""
    grid.host = host
    grid.add((None, None), "1", "2", "3")
    body = _press(client)
    assert (grid.creates, body["escalated"]) == (creates, 3)


def test_a_later_press_adds_to_the_open_case_of_the_pair(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, *(str(n) for n in range(1, 28)))
    grid.add(_B, "90")
    first = _press(client)
    assert (first["escalated"], first["remaining"], grid.creates) == (25, 3, 1)
    grid.cases = [_case("case-1", age_minutes=0)]

    second = _press(client)
    assert grid.creates == 2, "only the second pair gets a new case"
    assert (second["escalated"], second["joined"]) == (3, 2)
    assert (_ids(second), _ids(second, "joined_cases")) == (["case-2"], ["case-1"])
    assert _ledger(client)["alert-0027"] == "case-1"


@pytest.mark.parametrize("cases", ["closed", "gone"])
def test_a_case_that_is_not_open_takes_no_alert(
    client: TestClient, grid: _PairGrid, cases: str
) -> None:
    grid.add(_A, "1")
    _press(client)
    # A case that Security Onion does not show is gone only after the index had
    # time to refresh. The state "closed" is a fact at once.
    if cases == "gone":
        _age(client, 2)
    grid.add(_A, "2")
    grid.cases = {
        "closed": [_case("case-1", status="closed", age_minutes=0)],
        "gone": [],
    }[cases]
    body = _press(client)
    assert (grid.creates, body["joined"], _ids(body)) == (2, 0, ["case-2"])


def test_a_new_case_that_the_index_does_not_show_yet_is_not_gone(
    client: TestClient, grid: _PairGrid
) -> None:
    """The next press comes before the refresh of the case index (L-11)."""
    grid.add(_A, "1")
    _press(client)
    grid.add(_A, "2")
    grid.add(_B, "3")
    grid.cases = []
    body = _press(client)
    assert (body["case_unread"], body["unread_cases"]) == (1, ["case-1"])
    # The control in the same press: a pair with no earlier case gets one.
    assert (grid.creates, body["escalated"], _ids(body)) == (2, 1, ["case-2"])
    assert "alert-0002" not in _ledger(client), "the claim is free"

    grid.cases = [_case("case-1", age_minutes=0)]
    after = _press(client)
    assert (grid.creates, after["escalated"], after["joined"]) == (2, 1, 1)


@pytest.mark.parametrize("read", ["case", "alerts"])
def test_an_unread_case_of_the_pair_opens_no_second_case(
    client: TestClient, grid: _PairGrid, read: str
) -> None:
    """ "Not read" is no fact. The answer states the alerts, and the next press can go on."""
    grid.add(_A, "1")
    _press(client)
    grid.add(_A, "2", "3")
    grid.cases = httpx.ConnectError("the grid went away") if read == "case" else []
    grid.newest_fails = read == "alerts"
    body = _press(client)
    assert (grid.creates, body["escalated"], body["failed"], body["joined"]) == (1, 0, 0, 0)
    assert body["case_unread"] == 2
    assert body["unread_cases"] == (["case-1"] if read == "case" else [])
    assert set(_ledger(client)) == {"alert-0001"}, "the claims are free"

    grid.cases, grid.newest_fails = [_case("case-1", age_minutes=0)], False
    after = _press(client)
    assert (grid.creates, after["joined"], after["case_unread"]) == (1, 2, 0)


def test_an_unread_case_holds_back_its_own_pair_only(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1")
    _press(client)
    grid.add(_A, "2")
    grid.add(_B, "3")
    grid.cases = httpx.ConnectError("the grid went away")
    body = _press(client)
    assert (body["escalated"], body["case_unread"], _ids(body)) == (1, 1, ["case-2"])
    assert _ledger(client) == {"alert-0001": "case-1", "alert-0003": "case-2"}


def test_a_press_takes_no_more_alerts_than_the_confirm_stated(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, *(str(n) for n in range(1, 8)))
    body = _press(client, at_most=3)
    assert (body["escalated"], body["capped"], body["remaining"]) == (3, True, 4)
    assert len(grid.attaches) == 3


def test_an_alert_that_did_not_attach_goes_on_the_same_case_later(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1", "2", "3")
    grid.attach["alert-0002"] = httpx.Response(202, json={"count": 0})
    first = _press(client)
    assert (first["escalated"], first["failed"]) == (2, 1)
    assert first["empty_cases"] == [], "the case holds two alerts"

    grid.attach.clear()
    grid.cases = [_case("case-1", age_minutes=0)]
    second = _press(client)
    assert (grid.creates, second["joined"]) == (1, 1)


def test_a_case_with_no_alert_is_named_empty_one_time(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2")
    grid.attach = {a: httpx.Response(202, json={"count": 0}) for a in grid.pairs}
    body = _press(client)
    assert (body["escalated"], body["failed"], body["empty_cases"]) == (0, 2, ["case-1"])


def test_an_attach_with_no_answer_holds_its_alert_only(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2", "3")
    grid.attach = {a: httpx.ReadTimeout("timed out") for a in ("alert-0002", "alert-0003")}
    body = _press(client)
    assert (body["escalated"], body["failed"]) == (1, 2)
    assert (body["unconfirmed_cases"], body["unconfirmed_attaches"]) == (["case-1"], 2)
    again = _press(client)
    assert (grid.creates, again["held"], again["held_cases"]) == (1, 2, ["case-1"])


def test_a_lost_create_holds_each_alert_and_one_found_case_answers_them_all(
    client: TestClient, grid: _PairGrid
) -> None:
    """The claims of one create ask for one case. With one claim for each found
    case, the press after the hold opened a second case for the other alerts."""
    grid.add(_A, "1", "2", "3")
    grid.faults = ["504"]
    body = _press(client)
    assert (grid.creates, body["unconfirmed_creates"], body["failed"]) == (1, 3, 3)
    assert _press(client)["held"] == 3

    _age(client, 16)
    grid.cases = [_case("lost-1")]
    after = _press(client)
    assert (grid.creates, after["held"], after["found_cases"]) == (1, 3, ["lost-1"])

    grid.cases = []
    assert _press(client)["escalated"] == 3
    assert grid.creates == 2


def _two_lost_creates(client: TestClient, grid: _PairGrid) -> tuple[str, str]:
    """Two pairs whose creates got no answer in one press. The description of each create."""
    grid.add(_A, "1", "2")
    grid.add(_B, "3", "4")
    grid.faults = ["504", "504"]
    assert _press(client)["unconfirmed_creates"] == 4
    a = next(d for d in grid.descriptions if _A[0] in d)
    b = next(d for d in grid.descriptions if _B[0] in d)
    return a, b


@pytest.mark.parametrize("age", [_age, _age_each], ids=["one-time", "own-times"])
def test_a_found_case_holds_the_alerts_of_its_own_pair_only(
    client: TestClient, grid: _PairGrid, age: Any
) -> None:
    _a, b = _two_lost_creates(client, grid)
    age(client, 16)
    grid.cases = [_lost("lost-b", b)]
    body = _press(client)
    assert (body["held"], body["found_cases"], body["escalated"]) == (2, ["lost-b"], 2)
    assert _ledger(client) == {
        "alert-0001": "case-3",
        "alert-0002": "case-3",
        "alert-0003": None,
        "alert-0004": None,
    }


def test_each_of_two_found_cases_is_named(client: TestClient, grid: _PairGrid) -> None:
    a, b = _two_lost_creates(client, grid)
    _age(client, 16)
    grid.cases = [_lost("lost-b", b), _lost("lost-a", a)]
    body = _press(client)
    assert (body["held"], body["escalated"], grid.creates) == (4, 0, 2)
    assert sorted(body["found_cases"]) == ["lost-a", "lost-b"]
    check = client.post("/api/v1/escalations/check", json={"alert_id": "alert-0004"}).json()
    assert "lost-b" in check["message"]


def test_a_found_case_with_no_alert_line_answers_one_create(
    client: TestClient, grid: _PairGrid
) -> None:
    """A person can change the description. The claim time then keeps two creates apart."""
    _two_lost_creates(client, grid)
    _age_each(client, 16)
    grid.cases = [_lost("lost-1")]
    body = _press(client)
    assert (body["held"], body["found_cases"], body["escalated"]) == (2, ["lost-1"], 2)


def test_an_alert_that_a_person_attached_leaves_the_case_for_the_others(
    client: TestClient, grid: _PairGrid
) -> None:
    """The claim of the attached alert names the case, and the others are still its alerts."""
    grid.add(_A, "1", "2", "3")
    grid.faults = ["504"]
    _press(client)
    _age(client, 16)
    grid.cases = [_lost("lost-1", grid.descriptions[0])]
    grid.links["alert-0001"] = "lost-1"
    client.post("/api/v1/escalations/check", json={"alert_id": "alert-0001"})
    assert _ledger(client)["alert-0001"] == "lost-1"
    body = _press(client)
    assert (grid.creates, body["held"], body["found_cases"]) == (1, 2, ["lost-1"])


@pytest.mark.parametrize("fault", ["refused", "unsent"])
def test_an_open_case_that_refuses_the_alerts_frees_them(
    client: TestClient, grid: _PairGrid, fault: str
) -> None:
    grid.add(_A, "1")
    _press(client)
    grid.cases = [_case("case-1", age_minutes=0)]
    grid.add(_A, "2")
    grid.attach["alert-0002"] = (
        httpx.Response(403, text="forbidden")
        if fault == "refused"
        else httpx.ConnectError("no route")
    )
    body = _press(client)
    assert (body["escalated"], body["failed"], body["failed_cause"]) == (0, 1, "grid")
    assert (grid.creates, body["empty_cases"]) == (1, [])
    assert "alert-0002" not in _ledger(client)


def test_a_malformed_id_stops_no_other_alert(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2")
    grid.pairs["bad"] = _A
    body = _press(client)
    assert (grid.creates, body["escalated"], body["failed"]) == (1, 2, 1)
    grid.pairs = {"bad": _B}
    assert (_press(client)["failed"], grid.creates) == (1, 1), "no empty case opens"


def test_the_press_never_joins_the_case_of_another_pair(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1")
    _press(client)
    grid.cases = [_case("case-1", age_minutes=0)]
    grid.add((_A[1], _A[0]), "2")
    body = _press(client)
    assert (grid.creates, body["joined"], _ids(body)) == (2, 0, ["case-2"])


def test_a_model_text_with_an_alerts_line_is_no_list_of_alert_ids(
    client: TestClient, grid: _PairGrid
) -> None:
    """Only the text that soc-ai writes names the alerts of a case."""
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    _age(client, 16)
    grid.cases = [_lost("lost-1", "A summary of the host.\nAlerts: two in the last hour")]
    body = _press(client)
    assert (grid.creates, body["found_cases"]) == (1, ["lost-1"])


def test_a_new_alert_of_a_pair_with_a_lost_create_opens_no_second_case(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1", "2")
    grid.faults = ["504"]
    _press(client)
    grid.add(_A, "3")
    grid.add(_B, "4")
    body = _press(client)
    assert (body["held"], body["case_waits"], body["escalated"]) == (2, 1, 1), "only pair B"
    assert body["case_unread"] == 0, "no read failed"
    assert body["case_wait_titles"] == [], "the title is in held_titles"
    assert timedelta(0) < _until(body) - datetime.now(UTC) <= timedelta(minutes=16)
    assert "alert-0003" not in _ledger(client)

    # soc-ai found the case after the hold, so the new alert goes on it.
    _age(client, 16)
    grid.cases = [_lost("lost-1", grid.descriptions[0])]
    body = _press(client)
    assert (body["held"], body["joined"], body["case_unread"]) == (2, 1, 0)
    assert _ledger(client)["alert-0003"] == "lost-1"


def test_a_new_alert_joins_the_case_whose_attach_got_no_answer(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1")
    grid.attach["alert-0001"] = httpx.ReadTimeout("timed out")
    _press(client)
    grid.add(_A, "2")
    grid.cases = [_case("case-1", age_minutes=0)]
    body = _press(client)
    assert (grid.creates, body["held"], body["joined"]) == (1, 1, 1)


@pytest.mark.parametrize("new", [2, 25])
def test_a_lost_create_that_the_press_does_not_reach_holds_its_pair(
    client: TestClient, grid: _PairGrid, new: int
) -> None:
    """The scan stops at the count of the confirm or at the cap, newest first."""
    grid.add(_A, "1", "2")
    grid.faults = ["504"]
    title = _press(client)["case_title"]
    _new_first(grid, _A, *(str(n) for n in range(10, 10 + new)))
    more = {"at_most": 2} if new == 2 else {}
    body = _press(client, **more)
    assert (grid.creates, body["escalated"], body["held"]) == (1, 0, 0)
    assert (body["case_waits"], body["case_unread"], body["remaining"]) == (new, 0, 2)
    assert body["case_wait_titles"] == [title]
    assert _until(body).second == 0
    assert set(_ledger(client)) == {"alert-0001", "alert-0002"}, "the claims are free"
    # A press at once gives the same answer.
    assert _press(client, **more)["case_waits"] == new

    # After the hold soc-ai looks for the case, and the new alerts go on it.
    _age(client, 16)
    grid.cases = [_lost("lost-1", grid.descriptions[0])]
    body = _press(client, **more)
    assert (grid.creates, body["joined"], body["case_waits"]) == (1, new, 0)


def test_a_lost_create_with_no_case_after_the_hold_holds_nothing(
    client: TestClient, grid: _PairGrid
) -> None:
    """Without the look, new alerts that come first would wait for ever."""
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    _new_first(grid, _A, "2", "3")
    _age(client, 16)
    grid.cases = []
    body = _press(client, at_most=2)
    assert (grid.creates, body["escalated"], body["case_waits"]) == (2, 2, 0)


def test_a_failed_look_for_the_lost_case_is_an_unread_case(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    _new_first(grid, _A, "2")
    _age(client, 16)
    grid.cases = httpx.ConnectError("the grid went away")
    body = _press(client, at_most=1)
    assert (grid.creates, body["case_unread"], body["case_waits"]) == (1, 1, 0)


def test_a_lost_create_that_a_person_settled_on_the_grid_takes_the_new_alert(
    client: TestClient, grid: _PairGrid
) -> None:
    """The person attached the held alert to the case. The case link names it at once."""
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    _new_first(grid, _A, "2")
    grid.unmarked["alert-0001"] = "lost-1"
    grid.cases = [_lost("lost-1")]
    body = _press(client, at_most=1)
    assert (grid.creates, body["joined"], body["case_waits"]) == (1, 1, 0)


def test_a_create_at_work_for_the_pair_opens_no_second_case(
    client: TestClient, grid: _PairGrid
) -> None:
    """Another press waits for the answer of its create, so its claim has a title and no end."""
    grid.add(_A, "1", "2")

    async def working(db: Any) -> None:
        db.add(AlertEscalation(alert_id="alert-0002", escalated_by="b", no_answer_title="T"))
        await db.commit()

    _db(client, working)
    body = _press(client, at_most=1)
    assert (grid.creates, body["case_waits"], body["case_unread"]) == (0, 1, 0)
    assert (body["case_wait_until"], body["case_wait_titles"]) == (None, [])


def test_a_lost_create_holds_back_its_own_pair_only(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    _new_first(grid, _B, "2")
    body = _press(client, at_most=1)
    assert (body["escalated"], body["case_waits"]) == (1, 0)


@pytest.mark.parametrize("at_most", [None, 1], ids=["reached", "not-reached"])
def test_a_case_that_only_its_title_matches_takes_no_alert(
    client: TestClient, grid: _PairGrid, at_most: int | None
) -> None:
    """A person can open a case for other machines with the name of the rule as its title."""
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    _new_first(grid, _A, "2")
    _age(client, 16)
    grid.cases = [_lost("case-of-a-person", "The backup server of another team.")]
    body = _press(client, **({"at_most": at_most} if at_most else {}))
    assert (grid.creates, grid.attaches, body["joined"], body["escalated"]) == (1, [], 0, 0)
    assert (body["case_unsure"], body["unsure_cases"]) == (1, ["case-of-a-person"])
    assert (body["case_waits"], body["case_unread"]) == (0, 0)
    assert body["held"] == (0 if at_most else 1)
    assert set(_ledger(client)) == {"alert-0001"}, "the claim of the new alert is free"

    # The person closed that case, so the pair is free.
    grid.cases = []
    assert _press(client)["escalated"] == 2
    assert grid.creates == 2


def test_a_title_match_does_not_hide_the_known_case_of_the_pair(
    client: TestClient, grid: _PairGrid
) -> None:
    """Another alert of the pair is on an open case, so the new alert goes there."""
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    grid.add(_A, "2", "3")
    _age(client, 16)

    async def on_case(db: Any) -> None:
        db.add(AlertEscalation(alert_id="alert-0002", escalated_by="b", case_id="case-9"))
        await db.commit()

    _db(client, on_case)
    grid.cases = [_lost("by-title"), _case("case-9", title="Another title", age_minutes=0)]
    body = _press(client)
    assert (grid.creates, body["joined_cases"][0]["id"], body["case_unsure"]) == (1, "case-9", 0)
    assert body["unsure_cases"] == ["by-title"], "the lost alert is held by a title match"


def test_a_title_match_holds_back_its_own_pair_only(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1")
    grid.faults = ["504"]
    _press(client)
    grid.add(_B, "2")
    _age(client, 16)
    grid.cases = [_lost("by-title")]
    body = _press(client)
    assert (body["escalated"], body["held"], body["case_unsure"]) == (1, 1, 0)


def test_the_log_line_of_a_capped_escalate_states_the_cap_of_the_press(
    client: TestClient, grid: _PairGrid, caplog: pytest.LogCaptureFixture
) -> None:
    grid.add(_A, *(str(n) for n in range(1, 8)))
    _press(client, at_most=3)
    assert "escalate-group capped at 3 events" in caplog.text
