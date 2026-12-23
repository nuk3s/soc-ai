"""A chat Dismiss of leads and campaigns gets a card with two reasons (review 2026-12-15).

A lead and a campaign take a Dismiss reason from two sets that share no
value. The bulk bar of the console has a select for each set, and the card
of the chat had one. A card of both types then failed each lead with
``no_reason``, and the one-time token was spent. The card now offers the
reasons of the leads in ``leadReasons`` (``test_chat_action_mixed_dismiss``),
and a Dismiss of one type keeps its card with one set of reasons. The data
is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import app_client, bulk_call, rows, turn
from tests.test_campaign_bulk_handler import _seed
from tests.test_lead_archive import seed_lead

QUESTION = "Dismiss all the leads and the campaigns in Needs you from the last 7 days"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos.model_copy(update={"lead_auto_hunt": False})) as c:
        yield c


def test_a_dismiss_of_leads_and_campaigns_offers_a_reason_for_each_type(
    client: TestClient,
) -> None:
    assert _seed(client, two=False)
    seed_lead(client, hours_ago=2)
    seed_lead(client, hours_ago=3, host="192.0.2.77")
    answer = turn(client, QUESTION, [bulk_call(verb="dismiss", item_types=["lead", "campaign"])])
    found = answer["answers"][0]
    assert found["recorded"] is True, found
    card = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert card["needsReason"] is True
    assert card["leadReasons"]
    assert {r["value"] for r in card["reasons"]}.isdisjoint(
        {r["value"] for r in card["leadReasons"]}
    )
    assert [r for r in rows(client) if r.state == "open"]


def test_a_dismiss_of_the_leads_alone_keeps_its_card(client: TestClient) -> None:
    assert _seed(client, two=False)
    seed_lead(client, hours_ago=2)
    seed_lead(client, hours_ago=3, host="192.0.2.77")
    answer = turn(client, QUESTION, [bulk_call(verb="dismiss", item_types=["lead"])])
    found = answer["answers"][0]
    assert found["recorded"] is True, found
    card = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert card["count"] == 2
    assert card["needsReason"] is True
    assert card["leadReasons"] == []


def test_a_card_of_one_type_names_the_type_for_its_result_line(client: TestClient) -> None:
    # The result line of the card read "Dismissed 2 items." for a card of
    # leads (range test of 2026-12-21, CHAT2-10). The card names its one type.
    assert _seed(client, two=False)
    seed_lead(client, hours_ago=2)
    seed_lead(client, hours_ago=3, host="192.0.2.77")
    one = turn(client, QUESTION, [bulk_call(verb="dismiss", item_types=["lead"])])
    card = client.get(f"/api/v1/chat/actions/{one['refs'][0]['id']}").json()
    assert card["itemType"] == "lead"


def test_control_a_card_of_two_types_names_no_type(client: TestClient) -> None:
    assert _seed(client, two=False)
    seed_lead(client, hours_ago=2)
    both = turn(client, QUESTION, [bulk_call(verb="dismiss", item_types=["lead", "campaign"])])
    card = client.get(f"/api/v1/chat/actions/{both['refs'][0]['id']}").json()
    assert card["itemType"] is None


# ── CHAT2-12: the card states the hunted leads that it holds ─────────────────


def test_a_lead_card_states_the_hunted_leads_that_it_holds(client: TestClient) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import hunted_line

    # The chat stated that a lead in the state hunting stood outside the
    # card, and the card took it (range test of 2026-12-21, CHAT2-12).
    seed_lead(client, hours_ago=2)
    seed_lead(client, hours_ago=3, status="hunting", host="192.0.2.77")
    answer = turn(
        client,
        "Dismiss the leads of the last 7 days",
        [bulk_call(verb="dismiss", item_types=["lead"])],
    )
    found = answer["answers"][0]
    assert found["recorded"] is True, found
    line = hunted_line(1)
    assert line == (
        "The card holds 1 hunted lead. Its hunt ended, and the lead waits on a decision."
    )
    assert line in found["filter"]
    card = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert line in card["lines"]


def test_control_a_lead_card_with_no_hunted_lead_states_no_such_line(client: TestClient) -> None:
    seed_lead(client, hours_ago=2)
    answer = turn(
        client,
        "Dismiss the leads of the last 7 days",
        [bulk_call(verb="dismiss", item_types=["lead"])],
    )
    card = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert not [line for line in card["lines"] if "hunted" in line]


def test_the_prompt_says_that_a_lead_card_takes_a_hunted_lead() -> None:
    from soc_ai.agent.chat_agent import CHAT_ACTIONS_BLOCK

    assert "Never say that a card leaves out a lead in the state hunting." in " ".join(
        CHAT_ACTIONS_BLOCK.split()
    )
