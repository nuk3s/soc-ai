"""The campaign link of a list row states an investigation beyond the authorization.

Final review F6, walker D1: the Alerts and Investigations rows of the web shell
investigation read "Campaign 2 · Authorized". Needs you, the bell, the campaign
page and the investigation page all said that the authorization does not cover
that investigation and that it waits. Only the investigation page got the fact
from the API. Each campaign link now states ``beyondAuthorization``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.api.webui._campaign_link import investigation_link_for, link_out
from soc_ai.campaigns.service import BeyondReason, CampaignLink

from tests.test_campaign_authorization_needs_you import _authorize, _seed, client

__all__ = ["client"]


def _link(*, beyond: bool, differs: bool = False) -> CampaignLink:
    return CampaignLink(
        id=2,
        title="ws-ops-01 against app01",
        status="open",
        stage="access",
        differs=differs,
        decision="authorized",
        beyond=beyond,
    )


def test_a_link_beyond_the_authorization_states_it() -> None:
    out = link_out(_link(beyond=True))
    assert out is not None
    assert out.model_dump()["beyondAuthorization"] is True


def test_negative_control_a_link_inside_or_with_a_differing_verdict_states_no_beyond() -> None:
    inside = link_out(_link(beyond=False))
    differs = link_out(_link(beyond=True, differs=True))
    assert inside is not None and differs is not None
    assert inside.model_dump()["beyondAuthorization"] is False
    assert differs.model_dump()["beyondAuthorization"] is False


def test_the_investigation_page_keeps_the_answer_of_its_reason() -> None:
    links = {"r1": _link(beyond=True)}
    page = investigation_link_for(links, "r1", BeyondReason(why="target", machine=None))
    assert page is not None and page.beyondAuthorization is True
    # The page states the reason of the campaign page: no reason, no beyond.
    none = investigation_link_for(links, "r1", None)
    assert none is not None and none.beyondAuthorization is False


def _row_link(client: TestClient, run_id: str) -> dict[str, Any]:
    rows = client.get("/api/v1/investigations", params={"range": "all"}).json()["rows"]
    link: dict[str, Any] = next(r for r in rows if r["id"] == run_id)["campaign"]
    return link


def _campaign_waits(client: TestClient, campaign_id: int, run_id: str) -> bool:
    beyond = client.get(f"/api/v1/campaigns/{campaign_id}").json()["beyond"]
    return bool(next(b for b in beyond if b["runId"] == run_id)["waits"])


def test_an_escalated_investigation_beyond_the_authorization_waits_no_more(
    client: TestClient,
) -> None:
    """The chip took the coverage as a wait. After an Escalate the row said "It waits
    on a decision." and the campaign page said that nothing waits."""
    campaign_id, _inside, outside = _seed(client)
    assert _authorize(client, campaign_id).status_code == 200
    before = _row_link(client, outside)
    assert (before["beyondAuthorization"], before["beyondWaits"]) == (True, True)
    assert _campaign_waits(client, campaign_id, outside) is True

    write = AsyncMock(return_value=({"case_id": "case-1", "alert_linked": True}, None))
    with (
        patch("soc_ai.api.webui.routes_actions.execute_write_tool", write),
        patch("soc_ai.api.webui.routes_actions._reserve_escalate", AsyncMock(return_value=None)),
    ):
        done = client.post(
            f"/api/v1/investigations/{outside}/actions/0/execute",
            json={},
            headers={"Origin": "http://testserver"},
        )
    assert done.status_code == 200, done.text

    after = _row_link(client, outside)
    assert (after["beyondAuthorization"], after["beyondWaits"]) == (True, False)
    assert _campaign_waits(client, campaign_id, outside) is False
    page = client.get(f"/api/v1/investigations/{outside}").json()["campaign"]
    assert page["beyondWaits"] is False
