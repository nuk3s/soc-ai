"""A discarded card and a card with chat actions off (dogfood 2026-12-15, F15).

* A press after a discard answered 409 with "This card was pressed once. Ask
  again." The card was discarded, and nobody pressed it.
* With ``chat_actions_enabled`` off, an open card kept its live button, and
  the press answered "Turn on chat_actions_enabled". The sentence named the
  key of the setting, and the Settings page names it "Chat actions".

The card now states ``actionsOff``, so the console draws it with no button
and with the sentence of the switch. Each claim has a negative control. The
data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import ORIGIN, action_call, app_client, audit, card, confirm, seed

OFF_LINE = "Chat actions are off. An admin can turn on Chat actions on the Settings page."


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _touch_card(client: TestClient) -> tuple[dict[str, Any], str]:
    (inv_id,) = seed(client, [1])
    return card(client, f"touch {inv_id}", action_call("probe.touch", {"ids": [inv_id]})), inv_id


def _discard(client: TestClient, ref: dict[str, Any]) -> Any:
    return client.post(f"/api/v1/chat/actions/{ref['id']}/discard", headers=ORIGIN)


def _detail(res: Any) -> dict[str, Any]:
    detail: dict[str, Any] = res.json()["detail"]
    return detail


def test_a_press_after_a_discard_states_the_discard(client: TestClient) -> None:
    ref, inv_id = _touch_card(client)
    assert _discard(client, ref).status_code == 200
    res = confirm(client, ref, 1)
    assert res.status_code == 409
    assert _detail(res)["reason"] == "discarded"
    assert _detail(res)["hint"] == "This card was discarded. Ask again."
    assert f"call:touch:{inv_id}" not in audit(client).timeline


def test_control_a_second_press_states_the_first_press(client: TestClient) -> None:
    ref, _inv_id = _touch_card(client)
    assert confirm(client, ref, 1).status_code == 200
    res = confirm(client, ref, 1)
    assert res.status_code == 409
    assert _detail(res)["reason"] == "already_used"
    assert _detail(res)["hint"] == "This card was pressed once. Ask again."


def test_a_discard_after_a_discard_states_the_discard(client: TestClient) -> None:
    ref, _inv_id = _touch_card(client)
    assert _discard(client, ref).status_code == 200
    again = _discard(client, ref)
    assert again.status_code == 409
    assert _detail(again)["hint"] == "This card was discarded. Ask again."


def test_with_chat_actions_off_the_card_states_it_and_the_press_names_the_setting(
    client: TestClient,
) -> None:
    ref, inv_id = _touch_card(client)
    # NEGATIVE CONTROL: with the actions on, the card offers its press.
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").json()["actionsOff"] is False
    state = client.app.state  # type: ignore[attr-defined]
    state.settings = state.settings.model_copy(update={"chat_actions_enabled": False})
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["actionsOff"] is True
    assert body["state"] == "open"
    res = confirm(client, ref, 1)
    assert res.status_code == 409
    assert _detail(res)["reason"] == "chat_actions_off"
    assert _detail(res)["hint"] == OFF_LINE
    assert "chat_actions_enabled" not in _detail(res)["hint"]
    assert f"call:touch:{inv_id}" not in audit(client).timeline
