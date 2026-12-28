"""The case number of an escalate survives a failure after the create.

Cloud review 3, Q16c. Security Onion creates the case first. Two things can
then fail, and each one lost the case number:

* The attach or the mark raised, for example a timeout of a slow grid. The
  tool raised, and its error did not name the case.
* The write of the case id to the store failed. The group escalate answered
  500, so the page named no case, and the claim kept no case id. A later
  press, with the case index of the grid behind, opened a second case.

The page and the audit record now keep the case number, and a later press
finds the case.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import escalations as esc_svc
from soc_ai.tools.escalate_to_case import escalate_to_case
from soc_ai.webui.alerts_query import AlertEvent

_RULE = "Execution via Interactive Secondary Logon"
_ALERT = "alert-filesrv-0001"
_PRESS = {"rule_name": _RULE, "range": "7d"}


class _Grid:
    """Security Onion with a case index that never catches up.

    The case links stay empty, so only the store of soc-ai can tell a later
    press that the case exists.
    """

    def __init__(self) -> None:
        self.creates = 0
        self.raise_on: str | None = None

    async def request(self, method: str, url: str, **_kwargs: Any) -> httpx.Response:
        if url == self.raise_on:
            raise httpx.ReadTimeout("timed out")
        if url == "/api/case/":
            self.creates += 1
            return httpx.Response(200, json={"id": f"case-{self.creates}"})
        if url == "/api/case/events":
            return httpx.Response(202, json={"count": 1})
        return httpx.Response(200, json={})

    async def case_links(self, *_args: Any, **_kwargs: Any) -> dict[str, str]:
        return {}

    async def fetch(self, *_args: Any, **kwargs: Any) -> list[AlertEvent]:
        if int(kwargs.get("offset", 0)):
            return []
        return [
            AlertEvent(
                es_id=_ALERT,
                timestamp="t",
                src="192.0.2.10",
                dst="192.0.2.20",
                severity="high",
                host="filesrv",
            )
        ]

    async def count(self, *_args: Any, **_kwargs: Any) -> int:
        return 1


class _Audit:
    """An audit trail that keeps each record in memory."""

    def __init__(self) -> None:
        self.records: list[tuple[str, dict[str, Any]]] = []

    async def log_kind(self, _session: str, kind: str, payload: dict[str, Any], **_kw: Any) -> None:
        self.records.append((kind, payload))

    def results(self) -> list[dict[str, Any]]:
        return [p for kind, p in self.records if kind == "tool_result"]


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
    ):
        app = create_app()
        with TestClient(app) as c:
            c.app.state.audit = _Audit()  # type: ignore[attr-defined]
            yield c


def _ledger(client: TestClient) -> dict[str, str | None]:
    async def go() -> dict[str, str | None]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await esc_svc.cases_for_alerts(db, [_ALERT])

    return dict(client.portal.call(go))  # type: ignore[union-attr]


def _store_write_fails_once(times: int = 1) -> Any:
    """``record_case`` raises on its first ``times`` calls, as a locked store does."""
    real = esc_svc.record_case
    calls = {"n": 0}

    async def flaky(db: Any, alert_id: str, case_id: str) -> None:
        calls["n"] += 1
        if calls["n"] <= times:
            raise RuntimeError("database is locked")
        await real(db, alert_id, case_id)

    return patch.object(esc_svc, "record_case", flaky)


# ---------------------------------------------------------------------------
# The tool


async def test_an_attach_that_raises_keeps_the_case_number() -> None:
    grid = _Grid()
    grid.raise_on = "/api/case/events"

    result = await escalate_to_case(_ALERT, "title", "description", auth=grid)  # type: ignore[arg-type]

    assert result["case_id"] == "case-1"
    assert result["case_created"] is True
    assert result["alert_linked"] is False
    assert "case-1" in result["link_error"]
    # The attach can land after the raise, so the case is not called empty.
    assert result["attach_unknown"] is True
    # The analyst reads the link error. The class of the exception goes to the log.
    assert "ReadTimeout" not in result["link_error"]


async def test_a_mark_that_raises_keeps_the_case_and_the_link() -> None:
    grid = _Grid()
    grid.raise_on = "/api/events/ack"

    result = await escalate_to_case(_ALERT, "title", "description", auth=grid)  # type: ignore[arg-type]

    assert result["case_id"] == "case-1"
    assert result["alert_linked"] is True
    assert result["marked_escalated"] is False
    assert "case-1" in result["mark_error"]
    assert "ReadTimeout" not in result["mark_error"]


# ---------------------------------------------------------------------------
# The group escalate


def test_a_store_write_that_fails_once_keeps_the_case_of_a_group_press(
    client: TestClient, grid: _Grid
) -> None:
    with _store_write_fails_once():
        resp = client.post("/api/v1/alerts/escalate-group", json=_PRESS)

    assert resp.status_code == 200, resp.text
    first = resp.json()
    assert first["escalated"] == 1
    assert [c["id"] for c in first["cases"]] == ["case-1"]
    audit = client.app.state.audit  # type: ignore[attr-defined]
    assert [r.get("case_id") for r in audit.results()] == ["case-1"]
    assert _ledger(client) == {_ALERT: "case-1"}

    second = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a later press opened a second case"
    assert second["already_escalated"] == 1
    assert [c["id"] for c in second["existing_cases"]] == ["case-1"]


def test_a_store_write_that_fails_twice_keeps_the_claim_in_flight(
    client: TestClient, grid: _Grid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both tries fail. The page and the audit record still name the case.
    The claim stays in flight, so a later press inside the settling window
    opens no second case while the case index is behind."""
    from soc_ai.api.webui import routes_alert_actions as raa

    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    with _store_write_fails_once(times=2):
        resp = client.post("/api/v1/alerts/escalate-group", json=_PRESS)

    assert resp.status_code == 200, resp.text
    assert [c["id"] for c in resp.json()["cases"]] == ["case-1"]
    audit = client.app.state.audit  # type: ignore[attr-defined]
    assert [r.get("case_id") for r in audit.results()] == ["case-1"]
    assert _ledger(client) == {_ALERT: None}

    later = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a later press opened a second case"
    assert later["escalated"] == 0
    assert later["unresolved"] == 1


def _in_flight(client: TestClient) -> bool:
    from datetime import UTC, datetime

    async def go() -> bool:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            claims = await esc_svc.open_claims(db, [_ALERT], now=now)
        return bool(claims[_ALERT].in_flight)

    return bool(client.portal.call(go))  # type: ignore[union-attr]


def test_an_attach_that_raises_names_the_case_of_a_group_press(
    client: TestClient, grid: _Grid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The attach timed out. The case exists, and the press names it. The
    attach can still land, so the case is not called empty, and the claim
    stays in flight. A second press at once, with the case index behind,
    opens no second case."""
    from soc_ai.api.webui import routes_alert_actions as raa

    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    grid.raise_on = "/api/case/events"

    first = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()

    assert first["escalated"] == 0
    assert first["failed"] == 1
    assert first["empty_cases"] == []
    assert first["unconfirmed_cases"] == ["case-1"]
    audit = client.app.state.audit  # type: ignore[attr-defined]
    assert [r.get("case_id") for r in audit.results()] == ["case-1"]
    assert _ledger(client) == {_ALERT: None}
    assert _in_flight(client), "the press ended a claim whose attach got no answer"

    grid.raise_on = None
    second = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a second press opened a second case"
    assert second["escalated"] == 0
    assert second["unresolved"] == 1


def test_an_attach_that_raises_on_an_investigation_press_keeps_the_claim(
    client: TestClient, grid: _Grid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The card names the case, gives no order to close it, and shows no
    exception class. The claim stays in flight, so a group press at once
    opens no second case."""
    from soc_ai.api.webui import routes_alert_actions as raa

    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    inv_id = _seed_investigation(client)
    grid.raise_on = "/api/case/events"

    out = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()

    assert out["status"] == "error", out
    assert out["error"] == (
        "Security Onion opened the case case-1. The attach of the alert got no answer. "
        "soc-ai cannot confirm that the alert is on the case. "
        "Open case case-1 in Security Onion to check for the alert."
    )
    assert _in_flight(client)

    grid.raise_on = None
    later = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a later press opened a second case"
    assert later["unresolved"] == 1


# ---------------------------------------------------------------------------
# The escalate of one investigation


def _seed_investigation(client: TestClient) -> str:
    from soc_ai.store import investigations as inv_svc

    async def seed() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await inv_svc.create(
                db, alert_es_id=_ALERT, started_by="analyst", rule_name=_RULE
            )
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

    return str(client.portal.call(seed))  # type: ignore[union-attr]


def test_a_store_write_that_fails_once_keeps_the_case_of_an_investigation_press(
    client: TestClient, grid: _Grid
) -> None:
    inv_id = _seed_investigation(client)

    with _store_write_fails_once():
        out = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()

    assert out["status"] == "executed", out
    assert "case-1" in out["detail"]
    assert _ledger(client) == {_ALERT: "case-1"}

    later = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a later press opened a second case"
    assert [c["id"] for c in later["existing_cases"]] == ["case-1"]


# ---------------------------------------------------------------------------
# An attach that answers 5xx (review 2026-12-22, ESC-1)
#
# A 502 or 504 from the proxy in front of Security Onion can follow an attach
# that landed, as a timeout can. Production recorded 502 answers for single
# alerts (review 2026-12-12). Such an attach is unknown, and a 4xx stays a
# refused attach.


class _AttachAnswers(_Grid):
    """A grid whose attach answers *status* after it landed."""

    def __init__(self, status: int) -> None:
        super().__init__()
        self.status = status

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url == "/api/case/events":
            return httpx.Response(self.status, text="gateway timeout")
        return await super().request(method, url, **kwargs)


@pytest.mark.parametrize("status", [500, 502, 504])
async def test_an_attach_that_answers_5xx_is_unknown(status: int) -> None:
    from soc_ai.tools.escalate_to_case import open_campaign_case, open_finding_case

    result = await escalate_to_case(_ALERT, "t", "d", auth=_AttachAnswers(status))  # type: ignore[arg-type]
    assert result["case_id"] == "case-1"
    assert result["alert_linked"] is False
    assert result["attach_unknown"] is True
    assert "case-1" in result["link_error"]
    for tool in (open_finding_case, open_campaign_case):
        answer = await tool("t", "d", [_ALERT], auth=_AttachAnswers(status))  # type: ignore[arg-type]
        assert answer["alerts_attached"] == []
        assert answer["alerts_attach_unknown"] == [_ALERT], tool.__name__


async def test_an_attach_that_answers_4xx_is_refused() -> None:
    """The negative control: Security Onion refused the attach, so the case is empty."""
    from soc_ai.tools.escalate_to_case import open_campaign_case, open_finding_case

    result = await escalate_to_case(_ALERT, "t", "d", auth=_AttachAnswers(400))  # type: ignore[arg-type]
    assert result["alert_linked"] is False
    assert not result.get("attach_unknown")
    for tool in (open_finding_case, open_campaign_case):
        answer = await tool("t", "d", [_ALERT], auth=_AttachAnswers(400))  # type: ignore[arg-type]
        assert answer["alerts_attach_unknown"] == [], tool.__name__


def test_an_attach_that_answers_504_keeps_the_claim_of_a_group_press(
    client: TestClient, grid: _Grid, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The case index is behind. The first press names the case with no order
    to close it, and a second press at once opens no second case."""
    from soc_ai.api.webui import routes_alert_actions as raa

    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    real = grid.request

    async def answers_504(method: str, url: str, **kw: Any) -> httpx.Response:
        if url == "/api/case/events":
            return httpx.Response(504, text="gateway timeout")
        return await real(method, url, **kw)

    client.app.state.auth.request = answers_504  # type: ignore[attr-defined]
    first = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert first["escalated"] == 0
    assert first["empty_cases"] == []
    assert first["unconfirmed_cases"] == ["case-1"]
    assert _in_flight(client), "the press ended a claim whose attach got no answer"

    client.app.state.auth.request = real  # type: ignore[attr-defined]
    second = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a second press opened a second case"
    assert second["escalated"] == 0
    assert second["unresolved"] == 1


def test_an_attach_that_answers_502_on_an_investigation_press_keeps_the_claim(
    client: TestClient, grid: _Grid, monkeypatch: pytest.MonkeyPatch
) -> None:
    from soc_ai.api.webui import routes_alert_actions as raa

    monkeypatch.setattr(raa, "_IN_FLIGHT_WAIT_S", 0.2)
    inv_id = _seed_investigation(client)
    real = grid.request

    async def answers_502(method: str, url: str, **kw: Any) -> httpx.Response:
        if url == "/api/case/events":
            return httpx.Response(502, text="bad gateway")
        return await real(method, url, **kw)

    client.app.state.auth.request = answers_502  # type: ignore[attr-defined]
    out = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert out["status"] == "error", out
    assert "Open case case-1 in Security Onion to check for the alert." in out["error"]
    assert "Close or reuse" not in out["error"]
    assert _in_flight(client)

    client.app.state.auth.request = real  # type: ignore[attr-defined]
    later = client.post("/api/v1/alerts/escalate-group", json=_PRESS).json()
    assert grid.creates == 1, "a later press opened a second case"
    assert later["unresolved"] == 1
