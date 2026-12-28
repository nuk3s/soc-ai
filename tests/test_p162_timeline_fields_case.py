"""The case of a campaign after a verdict of an analyst (dogfood of the 1.6.2 panel, CI-10).

An analyst opened the case of a campaign, and the press put the alert of the
investigation on it. An override then replaced the actions, and the page named
no case and no person. The page now reads the cases of the alert after a
verdict of an analyst too, and one more earlier receipt names the person, the
time and the campaign.

The data is synthetic: placeholder addresses, names and rule names. The grid
and Security Onion are fakes.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi.testclient import TestClient
from soc_ai.campaigns import case as campaign_case
from soc_ai.store.models import Campaign

from tests.test_campaign_case import _claim, _do, _press, client  # noqa: F401
from tests.test_comment_case import _seed


def _override(client: TestClient, run_id: str, verdict: str = "false_positive") -> None:  # noqa: F811
    res = client.post(
        f"/api/v1/investigations/{run_id}/override",
        json={"verdict": verdict, "rationale": "The scanner of the test sent the request."},
    )
    assert res.status_code == 200, res.text


def _page(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_after_an_override_the_page_names_the_case_and_who_opened_it(client: TestClient) -> None:  # noqa: F811
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    # NEGATIVE CONTROL: before the verdict of an analyst the page gives no earlier receipt.
    assert _page(client, runs["a"])["earlierReceipts"] == []

    _override(client, runs["a"])

    page = _page(client, runs["a"])
    assert [c["id"] for c in page["alertCases"]] == ["case-77"]
    assert page["alertCases"][0]["url"] == "https://so.example.com/#/case/case-77"
    assert page["alertCasesComplete"] is True
    (receipt,) = page["earlierReceipts"]
    assert receipt["campaignTitle"] == "actor-a against web-1"
    assert (receipt["action"], receipt["by"], receipt["caseId"]) == (
        "escalated",
        "anonymous",
        "case-77",
    )
    # The time of the press, with its zone.
    assert datetime.fromisoformat(receipt["at"]).utcoffset() is not None


def test_the_receipt_stays_when_the_campaign_is_withdrawn(client: TestClient) -> None:  # noqa: F811
    """The override can empty the campaign, and the case stays in Security Onion."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _override(client, runs["a"])

    async def withdraw(db: Any) -> None:
        row = await db.get(Campaign, runs["A"])
        row.status = "withdrawn"
        await db.commit()

    _do(client, withdraw)
    (receipt,) = _page(client, runs["a"])["earlierReceipts"]
    assert receipt["campaignTitle"] == "actor-a against web-1"


def test_control_a_case_of_no_campaign_gives_the_case_and_no_receipt(client: TestClient) -> None:  # noqa: F811
    """No record names a person for that case, so the page names none."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _claim(client, "alert-x001", "case-other")
    _override(client, runs["alone"])
    page = _page(client, runs["alone"])
    assert [c["id"] for c in page["alertCases"]] == ["case-other"]
    assert page["earlierReceipts"] == []


def test_control_an_alert_on_no_case_gives_no_case(client: TestClient) -> None:  # noqa: F811
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _override(client, runs["alone"])
    page = _page(client, runs["alone"])
    assert (page["alertCases"], page["pairCases"], page["earlierReceipts"]) == ([], [], [])


def test_only_the_case_record_of_a_campaign_names_the_case(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: a case id on the row with no case change is no record."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200

    async def plant(db: Any) -> dict[str, Any]:
        row = await db.get(Campaign, runs["B"])
        row.case_id = "case-planted"
        await db.commit()
        return await campaign_case.records_of_cases(db, ["case-77", "case-planted", ""])

    found = _do(client, plant)
    assert list(found) == ["case-77"]
    title, record = found["case-77"]
    assert (title, record.by) == ("actor-a against web-1", "anonymous")
