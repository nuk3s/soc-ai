"""A case create with no answer holds the alert, and no press opens a second case.

Audit of the held stack, 2026-12-22, sem-writes-2 and walk-held-flows-2.
Security Onion created the case and the answer was lost: a 504, a read
timeout, or a 200 with an empty body. soc-ai ended the press. No attach
follows such a create, so no case link named the alert, and the next press
opened a second case.

The fake Security Onion here adds a case link only for an attach that it
received, as the real one does.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.errors import SoAuthError
from soc_ai.main import create_app
from soc_ai.so_client.elastic import EsSearchResult, GridPartialResultsError
from soc_ai.so_client.models import SoCase
from soc_ai.store import escalations as esc_svc
from soc_ai.webui import no_answer

from tests.test_escalate_reservation import (
    _ALERT,
    _RULE,
    _backdate,
    _db,
    _FakeGrid,
    _ledger,
    _overlap,
    _press,
)

_LOOK = f'Look in the Cases page of Security Onion for the title "{_RULE}".'
_FAULTS = ("504", "timeout", "empty")


class _Grid(_FakeGrid):
    """Security Onion that creates the case and loses the answer, once for each fault."""

    def __init__(self) -> None:
        super().__init__()
        self.faults: list[str] = []
        self.raises: Exception | None = None
        # What the case search returns, or the exception that it raises.
        self.cases: list[SoCase] | Exception = []
        # The time that each case search covers.
        self.searches: list[tuple[datetime, datetime]] = []

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url == "/api/case/" and self.raises is not None:
            raise self.raises
        if url == "/api/case/" and self.faults:
            await self.hold_create()
            fault = self.faults.pop(0)
            self.creates += 1  # the case exists in Security Onion
            if fault == "timeout":
                raise httpx.ReadTimeout("timed out")
            if fault == "empty":
                return httpx.Response(200, text="")
            return httpx.Response(int(fault), text="gateway timeout")
        return await super().request(method, url, **kwargs)

    async def search_cases(self, query: str, **kwargs: Any) -> list[SoCase]:
        assert kwargs["require_complete"] is True, "a partial read is no proof of no case"
        assert query == "*", "the words of a title do not limit the read"
        if (case_ids := kwargs.get("case_ids")) is not None:
            if isinstance(self.cases, Exception):
                raise self.cases
            return [c for c in self.cases if c.id in case_ids]
        self.searches.append(kwargs["created_between"])
        if isinstance(self.cases, Exception):
            raise self.cases
        return list(self.cases)


@pytest.fixture
def grid() -> _Grid:
    return _Grid()


@pytest.fixture
def client(settings_kratos: Settings, grid: _Grid) -> Iterator[TestClient]:
    fake_auth = AsyncMock()
    fake_auth.request = grid.request
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        patch("soc_ai.api.webui_api.aq.fetch_group_events", grid.fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", grid.count),
        patch("soc_ai.api.webui.routes_alert_actions.case_ids_for_alerts", grid.case_links),
        patch("soc_ai.webui.escalation_check.case_ids_for_alerts", grid.case_links),
        patch(
            "soc_ai.webui.escalation_check._alert_marked_escalated", AsyncMock(return_value=False)
        ),
        patch("soc_ai.webui.no_answer.query_cases", grid.search_cases),
    ):
        app = create_app()
        with TestClient(app) as c:
            c.app.state.audit = AsyncMock()  # type: ignore[attr-defined]
            yield c


def _seed_investigation(client: TestClient) -> str:
    from soc_ai.store import investigations as inv_svc

    async def seed(db: Any) -> str:
        inv = await inv_svc.create(db, alert_es_id=_ALERT, started_by="analyst", rule_name=_RULE)
        inv.report = {
            "recommended_actions": [
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {"case_title": _RULE, "case_description": "d"},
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


def _case(
    case_id: str, *, title: str = _RULE, status: str = "new", age_minutes: int = 16
) -> SoCase:
    return SoCase(
        id=case_id,
        title=title,
        status=status,
        created=datetime.now(UTC) - timedelta(minutes=age_minutes),
    )


@pytest.mark.parametrize("fault", _FAULTS)
def test_a_group_press_after_a_lost_create_opens_no_second_case(
    client: TestClient, grid: _Grid, fault: str
) -> None:
    grid.faults = [fault]

    first = _press(client)
    assert (first["escalated"], first["failed"]) == (0, 1)
    assert first["unconfirmed_creates"] == 1
    assert first["case_title"] == _RULE
    assert _ledger(client) == {_ALERT: None}

    second = _press(client)
    assert grid.creates == 1, "a second press opened a second case"
    assert (second["escalated"], second["failed"]) == (0, 0)
    assert (second["unresolved"], second["held"]) == (1, 1)
    assert second["held_titles"] == [_RULE]
    assert second["held_cases"] == []
    assert second["retry_now"] == 0


@pytest.mark.parametrize("fault", _FAULTS)
def test_an_investigation_press_after_a_lost_create_says_where_to_look(
    client: TestClient, grid: _Grid, fault: str
) -> None:
    inv_id = _seed_investigation(client)
    grid.faults = [fault]

    first = _execute(client, inv_id)
    assert first["status"] == "error"
    assert "did not accept" not in first["error"]
    assert "A case can exist." in first["error"]
    assert _LOOK in first["error"]

    second = _execute(client, inv_id)
    assert grid.creates == 1, "a second press opened a second case"
    assert second["status"] == "error"
    assert second["error"] == (
        "An earlier escalate of this alert got no answer from Security Onion. A case can exist. "
        f"soc-ai opened no second case. {_LOOK}"
    )


def test_a_press_that_waits_on_a_create_that_gets_no_answer_opens_no_case(
    client: TestClient, grid: _Grid
) -> None:
    """The walk: the second press waits on the claim of the first press, and
    the create of the first press then times out."""
    grid.faults = ["timeout"]

    first, second = _overlap(grid, lambda: _press(client), lambda: _press(client))

    assert grid.creates == 1
    assert first["unconfirmed_creates"] == 1
    assert (second["held"], second["retry_now"]) == (1, 0)


def test_the_hold_survives_a_restart(client: TestClient, grid: _Grid) -> None:
    grid.faults = ["504"]
    _press(client)

    assert _db(client, esc_svc.end_presses_at_start) == 0

    assert _press(client)["held"] == 1
    assert grid.creates == 1


_TITLE_MATCH_ORDER = (
    "If case case-lost is for the same machines, attach the alert to it in Security Onion. "
    "If it is not, open a case for the alert in Security Onion."
)


def test_after_the_hold_a_found_case_opens_no_second_case(client: TestClient, grid: _Grid) -> None:
    inv_id = _seed_investigation(client)
    grid.faults = ["504"]
    _press(client)
    _backdate(client, minutes=16)
    grid.cases = [_case("case-other", title="Another rule"), _case("case-lost")]

    group = _press(client)
    assert grid.creates == 1
    assert (group["held"], group["held_cases"]) == (1, [])
    assert group["found_cases"] == ["case-lost"]
    card = _execute(client, inv_id)
    assert "case-lost" in card["error"]
    # Only the title matches, so the case can be for other machines.
    assert card["error"].endswith(_TITLE_MATCH_ORDER)
    assert "or close that case" not in card["error"]

    # The analyst closed the empty case, so the next press opens one.
    grid.cases = [_case("case-lost", status="closed")]
    assert _press(client)["escalated"] == 1
    assert grid.creates == 2


def test_after_the_hold_a_press_opens_the_case_when_the_search_finds_none(
    client: TestClient, grid: _Grid
) -> None:
    """The negative control: the create did not land, so the alert is not stuck."""
    grid.faults = ["504"]
    _press(client)
    _backdate(client, minutes=16)
    # A case of the same rule from before the press is not the lost case.
    grid.cases = [_case("case-old", age_minutes=300)]

    assert _press(client)["escalated"] == 1
    [(start, end)] = grid.searches
    assert end - start == timedelta(minutes=25)


def test_a_failed_search_opens_no_case(client: TestClient, grid: _Grid) -> None:
    grid.faults = ["504"]
    _press(client)
    _backdate(client, minutes=16)
    grid.cases = httpx.ConnectError("the grid went away")

    answer = _press(client)
    assert (answer["escalated"], answer["unresolved"]) == (0, 1)
    assert grid.creates == 1


def test_the_case_of_another_claim_is_not_the_lost_case(client: TestClient, grid: _Grid) -> None:
    """The cases of one group share one title. The case of the other alert
    does not hold back this alert."""
    grid.alerts = [_ALERT, "alert-websrv-0002"]
    grid.hosts = {"alert-websrv-0002": "websrv"}
    grid.faults = ["504"]
    first = _press(client)
    assert (first["escalated"], first["unconfirmed_creates"]) == (1, 1)
    grid.cases = [_case(c["id"]) for c in first["cases"]]

    async def age(db: Any) -> None:
        from sqlalchemy import text

        await db.execute(
            text("UPDATE alert_escalations SET created_at = datetime('now', '-16 minutes')")
        )
        await db.commit()

    _db(client, age)
    assert _press(client)["escalated"] == 1


@pytest.mark.parametrize(
    "fault",
    [SoAuthError("Kratos rejected credentials (HTTP 400)"), httpx.ConnectError("no route to host")],
    ids=["login", "connect"],
)
def test_a_create_that_never_left_frees_the_alert_at_once(
    client: TestClient, grid: _Grid, fault: Exception
) -> None:
    """No request reached Security Onion, so no case can exist."""
    grid.raises = fault
    first = _press(client)
    assert (first["failed"], first["unconfirmed_creates"]) == (1, 0)
    assert _ledger(client) == {}

    grid.raises = None
    assert _press(client)["escalated"] == 1


def test_the_check_of_the_status_page_keeps_a_claim_whose_case_it_finds(
    client: TestClient, grid: _Grid
) -> None:
    grid.faults = ["504"]
    _press(client)
    _backdate(client, minutes=16)
    grid.cases = [_case("case-lost")]

    body = client.post("/api/v1/escalations/check", json={"alert_id": _ALERT}).json()
    assert (body["result"], body["settled"]) == ("waiting", False), body
    assert "case-lost" in body["message"]
    assert _ledger(client) == {_ALERT: None}

    grid.cases = []
    body = client.post("/api/v1/escalations/check", json={"alert_id": _ALERT}).json()
    assert body["result"] == "no_case"
    assert _ledger(client) == {}


def _check_now(client: TestClient) -> dict[str, Any]:
    resp = client.post("/api/v1/escalations/check", json={"alert_id": _ALERT})
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_the_check_names_the_case_of_a_young_claim_and_does_not_release_it(
    client: TestClient, grid: _Grid
) -> None:
    """Panel of 1.6.2, F10: Status lists the claim at once, so its button must help at once."""
    grid.faults = ["timeout"]
    _press(client)
    # The control: no case with the title. The release waits for 15 minutes.
    assert _check_now(client)["message"] == (
        "The claim stays open. The escalation is less than 15 minutes old."
    )
    grid.cases = [_case("case-lost", age_minutes=0)]
    body = _check_now(client)
    assert (body["result"], body["settled"]) == ("waiting", False)
    assert f'Security Onion has case case-lost with the title "{_RULE}"' in body["message"]
    # Only the title matches, so the check gives no plain order to attach or to close.
    assert body["message"].endswith(_TITLE_MATCH_ORDER)
    assert _ledger(client) == {_ALERT: None}


def test_the_check_does_not_look_for_the_case_of_a_press_that_still_works(
    client: TestClient, grid: _Grid
) -> None:
    """Its case can exist with no link for a moment, and no answer is lost yet."""
    _die_in_the_create(client, grid, None)
    grid.cases = [_case("case-new", age_minutes=0)]
    assert "less than 15 minutes old" in _check_now(client)["message"]
    assert grid.searches == []


def test_a_case_that_soc_ai_cannot_read_leaves_the_claim_open(
    client: TestClient, grid: _Grid
) -> None:
    grid.faults = ["timeout"]
    _press(client)
    grid.cases = ValueError("the case document x is not readable")
    body = _check_now(client)
    assert (body["result"], body["settled"]) == ("waiting", False)
    assert body["message"] == (
        "The claim stays open. soc-ai could not read each case in Security Onion."
    )


@pytest.mark.parametrize("by", ["check", "press"])
def test_a_found_case_link_takes_the_escalate_out_of_the_write_record(
    client: TestClient, grid: _Grid, by: str
) -> None:
    from soc_ai.tools.write_exec import grid_write_record

    record = grid_write_record(client.app.state)  # type: ignore[attr-defined]
    grid.faults = ["timeout"]
    _press(client)
    assert record.sentence().startswith("Security Onion did not confirm an escalation at ")
    grid.links[_ALERT] = "case-1"
    if by == "check":
        assert _check_now(client)["result"] == "case_found"
    else:
        assert _press(client)["already_escalated"] == 1
    assert not record.open


def _card(client: TestClient, inv_id: str) -> dict[str, Any]:
    detail = client.get(f"/api/v1/investigations/{inv_id}")
    assert detail.status_code == 200, detail.text
    return dict(detail.json()["actions"][0])


def _scope(client: TestClient, inv_id: str) -> dict[str, Any]:
    return dict(client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json())


@pytest.mark.parametrize("pressed_on", ["investigation", "group"])
def test_a_reload_and_a_later_press_name_the_case_of_an_attach_with_no_answer(
    client: TestClient, grid: _Grid, pressed_on: str
) -> None:
    """walk-held-flows-6. A second press said "Another escalate of this alert
    started first", and a reload named no case."""
    inv_id = _seed_investigation(client)
    assert _card(client, inv_id)["pendingNote"] is None
    real = grid.request

    async def attach_504(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url == "/api/case/events":
            return httpx.Response(504, text="x")
        return await real(method, url, **kwargs)

    client.app.state.auth.request = attach_504  # type: ignore[attr-defined]
    if pressed_on == "investigation":
        _execute(client, inv_id)
    else:
        assert _press(client)["unconfirmed_cases"] == ["case-1"]
    client.app.state.auth.request = real  # type: ignore[attr-defined]

    second = _execute(client, inv_id)
    assert "Another escalate" not in second["error"]
    assert "Open case case-1 in Security Onion to check for the alert." in second["error"]
    assert _press(client)["held_cases"] == ["case-1"]

    note = _card(client, inv_id)["pendingNote"]
    assert note.startswith("An earlier escalate opened the case case-1,")
    assert "soc-ai opens no second case until " in note
    assert (_scope(client, inv_id)["sentence"], _scope(client, inv_id)["count"]) == (note, 0)

    _backdate(client, minutes=16)
    note = _card(client, inv_id)["pendingNote"]
    assert "Attach the alert to case case-1 in Security Onion, or close that case." in note
    assert _scope(client, inv_id)["sentence"].startswith(note)
    assert _scope(client, inv_id)["count"] == 1

    # S-escalate-2. Security Onion holds the first case open with no alert on
    # it, so no press opens a second one, and each press names the first one.
    grid.cases = [_case("case-1", title="A title that an analyst changed")]
    group = _press(client)
    assert (grid.creates, group["escalated"], group["held"]) == (1, 0, 1)
    assert (group["held_cases"], group["found_cases"]) == ([], ["case-1"])
    refused = _execute(client, inv_id)
    assert refused["status"] == "error"
    assert "Attach the alert to case case-1 in Security Onion, or close" in refused["error"]
    checked = client.post("/api/v1/escalations/check", json={"alert_id": _ALERT}).json()
    assert (checked["result"], checked["settled"]) == ("waiting", False)
    assert "Security Onion has case case-1 open" in checked["message"]
    # The control: soc-ai knows this case by its number.
    assert checked["message"].endswith(
        "Attach the alert to the case, or close the case. Then check again."
    )
    grid.cases = httpx.ConnectError("the grid went away")
    assert _press(client)["unresolved"] == 1
    assert grid.creates == 1

    # The analyst closed the first case. The takeover starts a new claim, so
    # the old case leaves the card.
    grid.cases = [_case("case-1", status="closed")]
    assert _execute(client, inv_id)["status"] == "executed"
    assert _card(client, inv_id)["pendingNote"] is None


def test_a_reload_names_the_title_of_a_create_with_no_answer(
    client: TestClient, grid: _Grid
) -> None:
    inv_id = _seed_investigation(client)
    grid.faults = ["timeout"]
    _execute(client, inv_id)
    note = _card(client, inv_id)["pendingNote"]
    assert _LOOK in note
    assert "soc-ai opens no second case until " in note


def test_the_ledger_note_speaks_of_the_escalate_of_its_row() -> None:
    """The row reads "Escalation sent 20 minutes ago." before the note, beside a check button."""
    old = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=20)
    for case_id in (None, "case-1"):
        claim = esc_svc.OpenClaim(1, False, _RULE, case_id, old)
        ledger = no_answer.claim_note(claim, ledger=True)
        card = no_answer.claim_note(claim)
        assert ledger is not None and card is not None
        assert "earlier" not in ledger and "press" not in ledger
        assert card.startswith("An earlier escalate ")
        if case_id is None:
            assert ledger.endswith("The next escalate searches for that case first.")


def test_one_found_case_answers_one_claim() -> None:
    claim = esc_svc.OpenClaim(1, False, _RULE, None, datetime.now(UTC).replace(tzinfo=None))
    assert no_answer._can_be(_case("c", age_minutes=0), _RULE, claim.claimed_at)
    assert not no_answer._can_be(_case("c", status="Closed", age_minutes=0), _RULE, None)


# ---------------------------------------------------------------------------
# S-escalate-3. The press died between the create and its answer.


def _die_in_the_create(client: TestClient, grid: _Grid, inv_id: str | None) -> None:
    """Send the create, and leave the claim as a process that died in it does.

    The press gets no answer, and none of the steps after the create runs.
    """
    from soc_ai.api.webui import routes_actions, routes_alert_actions

    grid.faults = ["timeout"]
    with (
        patch.object(routes_alert_actions, "_hold_no_answer", AsyncMock()),
        patch.object(routes_alert_actions, "_end_press", AsyncMock()),
        patch.object(routes_alert_actions, "_release_refused", AsyncMock()),
        patch.object(routes_actions, "_end_escalate_press", AsyncMock()),
    ):
        if inv_id is None:
            _press(client)
        else:
            _execute(client, inv_id)


@pytest.mark.parametrize("pressed_on", ["investigation", "group"])
def test_a_restart_inside_the_create_opens_no_second_case(
    client: TestClient, grid: _Grid, pressed_on: str
) -> None:
    _die_in_the_create(client, grid, _seed_investigation(client) if pressed_on != "group" else None)
    assert (grid.creates, _ledger(client)) == (1, {_ALERT: None})
    _db(client, esc_svc.end_presses_at_start)

    inside = _press(client)
    assert grid.creates == 1, "a press after the restart opened a second case"
    assert (inside["held"], inside["held_titles"]) == (1, [_RULE])

    _backdate(client, minutes=16)
    grid.cases = [_case("case-lost")]
    assert _press(client)["held"] == 1
    assert grid.creates == 1


def test_a_press_that_died_in_the_create_is_searched_for_after_the_window(
    client: TestClient, grid: _Grid
) -> None:
    """No restart: the claim has a title and no end."""
    _die_in_the_create(client, grid, None)
    _backdate(client, minutes=16)
    grid.cases = [_case("case-lost")]

    assert _press(client)["held"] == 1
    assert grid.creates == 1


def test_a_claim_that_does_not_take_the_title_gets_no_create(
    client: TestClient, grid: _Grid
) -> None:
    with patch.object(esc_svc, "start_create", AsyncMock(side_effect=RuntimeError("store"))):
        first = _press(client)
        assert (first["escalated"], first["failed"]) == (0, 1)
        card = _execute(client, _seed_investigation(client))
        assert card["error"].startswith("soc-ai could not record the press")
    assert grid.creates == 0

    assert _press(client)["escalated"] == 1


def test_a_known_result_clears_the_title(client: TestClient, grid: _Grid) -> None:
    """Security Onion refused the attach, so the result of the press is known.
    The next press waits for nothing and searches for nothing."""
    real = grid.request

    async def attach_404(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url == "/api/case/events":
            return httpx.Response(404, text="x")
        return await real(method, url, **kwargs)

    client.app.state.auth.request = attach_404  # type: ignore[attr-defined]
    assert _press(client)["empty_cases"] == ["case-1"]
    client.app.state.auth.request = real  # type: ignore[attr-defined]

    assert _press(client)["escalated"] == 1
    assert grid.searches == []


# ---------------------------------------------------------------------------
# S-escalate-1. The search read the 100 newest cases with a word of the title.


class _CaseIndex:
    """The case index under the real ``query_cases``. It applies the range of the read."""

    def __init__(self, sources: list[dict[str, Any]]) -> None:
        self.sources = sources

    async def search(
        self, _index: str, query: dict[str, Any], *, size: int, **_kw: Any
    ) -> EsSearchResult:
        rows = list(enumerate(self.sources))
        for clause in query["bool"]["filter"]:
            for part in clause["bool"]["should"]:
                if span := part.get("range", {}).get("so_case.createTime"):
                    rows = [
                        (i, s)
                        for i, s in rows
                        if span["gte"] <= s["so_case"]["createTime"] <= span["lte"]
                    ]
        rows.sort(key=lambda row: row[1]["so_case"]["createTime"], reverse=True)
        hits = [{"_id": f"case-{i}", "_source": s} for i, s in rows[:size]]
        return EsSearchResult(total=len(rows), took_ms=1, hits=hits)


def _source(minutes_ago: int, title: Any = "ET SCAN another rule") -> dict[str, Any]:
    at = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    case = {"title": title, "status": "new", "createTime": at.isoformat()}
    return {"@timestamp": at.isoformat(), "so_kind": "case", "so_case": case}


def _look(
    client: TestClient, sources: list[dict[str, Any]], minutes_ago: int
) -> dict[str, no_answer.LostCase]:
    from soc_ai.tools.query_cases import query_cases

    claimed_at = (datetime.now(UTC) - timedelta(minutes=minutes_ago)).replace(tzinfo=None)
    claim = esc_svc.OpenClaim(1, False, _RULE, None, claimed_at)
    state = client.app.state  # type: ignore[attr-defined]

    async def go() -> dict[str, no_answer.LostCase]:
        with patch("soc_ai.webui.no_answer.query_cases", query_cases):
            return await no_answer.lost_cases(
                state.db_sessionmaker,
                _CaseIndex(sources),  # type: ignore[arg-type]
                state.settings,
                {_ALERT: claim},
            )

    return dict(client.portal.call(go))  # type: ignore[union-attr]


def test_newer_cases_do_not_hide_the_lost_case(client: TestClient) -> None:
    newer = [_source(minutes) for minutes in range(1, 151)]
    assert _look(client, [_source(200, _RULE), *newer], 200) == {
        _ALERT: no_answer.LostCase("case-0", by_title=True)
    }


def test_more_cases_than_the_limit_in_the_time_of_the_press_raise(client: TestClient) -> None:
    busy = [_source(195) for _ in range(5)]
    with (
        patch("soc_ai.webui.no_answer._LOOK_LIMIT", 5),
        pytest.raises(GridPartialResultsError),
    ):
        _look(client, [_source(200, _RULE), *busy], 200)


def test_a_case_document_that_soc_ai_cannot_read_raises(client: TestClient) -> None:
    broken = _source(195)
    with (
        patch.object(SoCase, "from_so_doc", side_effect=ValueError("no id")),
        pytest.raises(ValueError, match="not readable"),
    ):
        _look(client, [broken], 200)


def test_claims_of_one_press_take_one_read() -> None:
    first = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)
    near = no_answer._window(first + timedelta(seconds=30))
    far = no_answer._window(first + timedelta(days=2))
    merged = no_answer._merged([far, near, no_answer._window(first)])
    assert merged == [(no_answer._window(first)[0], near[1]), far]
