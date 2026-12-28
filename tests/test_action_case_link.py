"""The card of a done escalate carries its case with the link (range walk 2026-11-22, w5).

The walk read "soc-ai created case <id>" as plain text. The card of a done
escalate now carries ``case``: the id from the stored receipt, and the page of
the case in the console of Security Onion, in the form that the case of a
campaign uses (:func:`soc_ai.webui.case_links.case_url`).

The negative controls: an open escalate carries no case, and an escalate that
attached no alert carries none and gives the comment beside it no case.

The data is synthetic. The grid and Security Onion are fakes.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from tests.test_campaign_case import (  # noqa: F401 - ``client`` is the shared fixture
    _Response,
    _so,
    client,
)
from tests.test_comment_case import _ORIGIN, _comment_card, _seed

_CASE = {"id": "case-77", "url": "https://so.example.com/#/case/case-77"}


def _escalate_card(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}")
    assert res.status_code == 200, res.text
    card: dict[str, Any] = next(a for a in res.json()["actions"] if a["tag"] == "escalate")
    return card


def _escalate(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.post(
        f"/api/v1/investigations/{run_id}/actions/0/execute", json={}, headers=_ORIGIN
    )
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_a_done_escalate_carries_its_case_with_the_link(client: TestClient) -> None:  # noqa: F811
    runs = _seed(client)
    # A negative control: an open escalate names no case.
    assert _escalate_card(client, runs["alone"])["case"] is None
    answer = _escalate(client, runs["alone"])
    assert answer["status"] == "executed", answer
    card = _escalate_card(client, runs["alone"])
    assert card["applied"] is True
    assert card["case"] == _CASE
    assert card["appliedDetail"] == (
        "soc-ai opened the case case-77. The alert is attached to it and marked escalated "
        "and acknowledged."
    )
    # The comment beside the escalate now has the case of the escalate.
    comment = _comment_card(client, runs["alone"])
    assert (comment["blockedReason"], comment["case"], comment["caseFrom"]) == (
        None,
        _CASE,
        "escalate",
    )


def test_an_escalate_that_attached_no_alert_carries_no_case(client: TestClient) -> None:  # noqa: F811
    """A negative control: a case with no alert on it is no case of the investigation."""
    runs = _seed(client)
    so = _so(client)
    real = so.request

    async def attach_nothing(method: str, url: str, **kwargs: Any) -> Any:
        if url == "/api/case/events":
            so.calls.append((url, dict(kwargs.get("json") or {})))
            return _Response({"count": 0})
        return await real(method, url, **kwargs)

    so.request = attach_nothing  # type: ignore[method-assign]
    answer = _escalate(client, runs["alone"])
    assert answer["status"] == "error", answer
    card = _escalate_card(client, runs["alone"])
    assert (card["applied"], card["case"]) == (False, None)
    comment = _comment_card(client, runs["alone"])
    assert (comment["blockedCode"], comment["case"]) == ("no_case_for_comment", None)
