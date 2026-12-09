"""The answer of a campaign decision states the hunt that it starts (lab round 2026-11-22, EX3b).

The range walk saw two campaign hunts that no page named (w15). A reopen ends
a close, and a change of stage or of machines that the close held back then
starts a hunt at the next wake of the loop. ``huntDue`` states it, by the rule
of the loop (``campaign_hunt.hunt_due``).

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
from soc_ai.campaigns import decisions
from soc_ai.store.auth import utcnow

from tests.test_campaign_authorize_api import _do, client, seed_campaign

__all__ = ["client"]

_LOOP_ON = "soc_ai.api.webui.routes_campaigns._hunt_loop_on"


def _party_change(client: TestClient, campaign_id: int) -> None:
    async def work(db: Any) -> None:
        db.add(decisions.change(campaign_id, "party", {"names": ["db-1"]}, utcnow()))
        await db.commit()

    _do(client, work)


def test_a_reopen_states_the_hunt_that_it_starts(client: TestClient) -> None:
    campaign_id, _web_1, _web_2 = seed_campaign(client)
    url = f"/api/v1/campaigns/{campaign_id}"
    with patch(_LOOP_ON, return_value=True):
        closed = client.post(f"{url}/close", json={"reason": "test_over", "note": ""})
        assert closed.status_code == 200, closed.text
        _party_change(client, campaign_id)
        # NEGATIVE CONTROL: the close holds the change back.
        assert client.get(url).json()["huntDue"] is False
        opened = client.post(f"{url}/reopen", json={"note": "Look again."})
        assert opened.status_code == 200, opened.text
        assert opened.json()["huntDue"] is True
    # NEGATIVE CONTROL: with the loop off, no hunt starts, and the page says none.
    with patch(_LOOP_ON, return_value=False):
        assert client.get(url).json()["huntDue"] is False


def test_the_loop_is_off_with_lead_auto_hunt_off_and_in_the_demo() -> None:
    from types import SimpleNamespace

    from soc_ai.api.webui.routes_campaigns import _hunt_loop_on

    def state(**settings: Any) -> Any:
        return SimpleNamespace(settings=SimpleNamespace(**settings))

    assert _hunt_loop_on(state(lead_auto_hunt=True, soc_ai_demo=False)) is True
    assert _hunt_loop_on(state(lead_auto_hunt=False, soc_ai_demo=False)) is False
    assert _hunt_loop_on(state(lead_auto_hunt=True, soc_ai_demo=True)) is False
    assert _hunt_loop_on(None) is False
