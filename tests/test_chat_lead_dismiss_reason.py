"""A chat Dismiss of leads with the reason in the request gets a card (dogfood 2026-12-16).

"Dismiss the leads older than 30 days. The reason is duplicate." gave no
card. The model put the reason of the press in ``reasons``, the hold reason
filter of the rule items. The lead handler applies no such filter, so the
freeze refused it with ``filter_not_supported``, and the model then asked the
operator to type each lead id. A value of ``reasons`` that is a reason of the
press now leaves the filter, and the card offers it as the chosen reason. A
hold reason of a rule stays a filter. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import app_client, bulk_call, turn
from tests.test_lead_archive import seed_lead


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos.model_copy(update={"lead_auto_hunt": False})) as c:
        yield c


def _old_leads(client: TestClient) -> None:
    seed_lead(client, hours_ago=24 * 40)
    seed_lead(client, hours_ago=24 * 41, host="192.0.2.77")


def _card(client: TestClient, answer: dict[str, Any]) -> dict[str, Any]:
    found: dict[str, Any] = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    return found


@pytest.mark.parametrize(
    ("question", "reason", "extra"),
    [
        (
            "Dismiss the leads older than 30 days. The reason is duplicate.",
            "duplicate",
            {"older_than_days": 30},
        ),
        ("Dismiss all open leads. The reason is lab host.", "lab_host", {}),
    ],
)
def test_the_reason_of_the_press_leaves_the_filter_and_picks_the_card_reason(
    client: TestClient, question: str, reason: str, extra: dict[str, Any]
) -> None:
    _old_leads(client)
    call = bulk_call(verb="dismiss", item_types=["lead"], reasons=[reason], **extra)
    answer = turn(client, question, [call])
    found = answer["answers"][0]
    assert found["recorded"] is True, found
    card = _card(client, answer)
    assert card["count"] == 2
    assert card["needsReason"] is True
    assert card["reasonPick"] == reason
    assert reason in {r["value"] for r in card["reasons"]}


def test_a_hold_reason_of_a_rule_stays_a_filter(client: TestClient) -> None:
    """NEGATIVE CONTROL: a hold reason is no reason of the press."""
    _old_leads(client)
    call = bulk_call(verb="dismiss", item_types=["lead"], reasons=["auto_ack_failed"])
    answer = turn(client, "Dismiss the leads whose automatic acknowledge failed", [call])
    assert answer["answers"][0]["recorded"] is False
    assert answer["answers"][0]["reason"] == "filter_not_supported"
