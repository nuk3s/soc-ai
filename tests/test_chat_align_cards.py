"""The sentence of a refusal beside a card (owner decision B, round 2).

``align_with_cards`` dropped each "no card" sentence of the model when the
turn held a card and the gate recorded no refusal. A request that the model
declined on its own then lost its sentence: the operator who asked for two
changes read one card and no word on the other (known minor of the recheck,
2026-12-16). A no-card sentence now stays when it names another action or
another target than the cards of the message. The false sentence about the
action that has a card still goes (dogfood 2026-12-15, F7).
"""

from __future__ import annotations

from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui.chat_fixed import CARD_LINE_MANY, CARD_LINE_ONE, CardFacts, align_with_cards

from tests.chat_action_helpers import app_client, seed

INV = "01KXBVTJ06ABCDEFGHJKMNPQRS"
OTHER_INV = "01KXBVTJ06ZZZZZZZZZZZZZZZZ"


def _archive(n: int, noun: str, item_type: str, *ids: str) -> CardFacts:
    return CardFacts(
        action="bulk.archive", label=f"Archive {n} {noun}", types=(item_type,), ids=tuple(ids)
    )


# The three probe cases of the recheck: one card, and a sentence on a request
# that has no card and names another action or another target.
@pytest.mark.parametrize(
    ("answer", "card", "must_hold"),
    [
        (
            f"The card for the archive of investigation {INV} is under this answer. I could not "
            "make a card for the delete of hunt 12 because this action needs the admin role.",
            _archive(1, "investigation", "investigation", INV),
            "admin role",
        ),
        (
            "soc-ai put up the card that archives 7 investigations. There is no card for the "
            "acknowledge of the 463 alerts of ET SCAN, because the request names no window.",
            _archive(7, "investigations", "investigation"),
            "463 alerts",
        ),
        (
            "The Archive card holds 12 leads. soc-ai did not make a card for the 3 campaigns: "
            "a campaign needs a reason.",
            _archive(12, "leads", "lead"),
            "3 campaigns",
        ),
    ],
)
def test_the_sentence_of_a_request_with_no_card_stays_beside_a_card(
    answer: str, card: CardFacts, must_hold: str
) -> None:
    out = align_with_cards(answer, [card])
    assert must_hold in out, out
    assert out.endswith(CARD_LINE_ONE)


@pytest.mark.parametrize(
    ("answer", "rest"),
    [
        ("No card is queued. The card archives 7 investigations.", "The card archives 7"),
        ("No card was recorded for the archive of the investigations. Seven match.", "Seven"),
        ("soc-ai could not put up a card to remove the investigations. Seven match.", "Seven"),
        (f"soc-ai did not make a card for investigation {INV}. Seven match.", "Seven"),
        ("**No card is queued.** Seven investigations match.", "Seven"),
    ],
)
def test_the_false_sentence_about_the_action_of_the_card_goes(answer: str, rest: str) -> None:
    card = _archive(7, "investigations", "investigation", INV)
    out = align_with_cards(answer, [card])
    assert out.startswith(rest), out
    assert out.endswith(CARD_LINE_ONE)


def test_a_sentence_on_another_record_of_the_same_type_stays() -> None:
    card = _archive(1, "investigation", "investigation", INV)
    answer = f"The card archives the investigation. soc-ai did not make a card for {OTHER_INV}."
    assert OTHER_INV in align_with_cards(answer, [card])


def test_a_card_of_mixed_types_covers_each_type_of_its_verb() -> None:
    card = CardFacts(action="bulk.archive", label="Archive 103 items", types=("investigation",))
    answer = "The card archives 103 items. No card was recorded for the archive of the campaigns."
    assert "campaigns" not in align_with_cards(answer, [card])
    other = "The card archives 103 items. There is no card for the acknowledge of the rules."
    assert "acknowledge of the rules" in align_with_cards(other, [card])


def test_two_cards_cover_the_actions_of_both() -> None:
    cards = [
        _archive(7, "investigations", "investigation"),
        CardFacts(action="bulk.acknowledge", label="Acknowledge 2 rules · 9 alerts"),
    ]
    stale = "No card was recorded for the acknowledge of the rules. Two cards wait."
    out = align_with_cards(stale, cards)
    assert "No card" not in out
    assert out.endswith(CARD_LINE_MANY)
    kept = "Two cards wait. There is no card for the delete of hunt 12."
    assert "hunt 12" in align_with_cards(kept, cards)


ARCHIVE = CardFacts(
    action="bulk.archive",
    label="Archive 2 investigations",
    types=("investigation", "investigation"),
    ids=("01JF0000000000000000000001", "01JF0000000000000000000002"),
)
ACK_RULES = CardFacts(
    action="bulk.acknowledge",
    label="Acknowledge 2 rules · 5 alerts",
    types=("rule", "rule"),
    ids=("ET TOP rule-b", "ET TOP rule-c"),
)
ACK_GROUP = CardFacts(
    action="bulk.acknowledge",
    label="Acknowledge 1 group · 9 alerts",
    types=("alert_group",),
    ids=("suricata|ET SCAN Test",),
)


# Each sentence is about the request that has the card. 48abb8e8 dropped
# each of them, and the facts of the cards kept them (review 2026-12-19,
# finding 2).
@pytest.mark.parametrize(
    ("card", "sentence"),
    [
        (
            ARCHIVE,
            "No card is queued for the archive of the investigations of the rule ET SCAN Test.",
        ),
        (ARCHIVE, "No card is queued for the archive of the investigations of host 10.0.0.5."),
        (ARCHIVE, "No card is queued in this case."),
        (ARCHIVE, "No card is queued, because the proposal tool declined the request."),
        (ARCHIVE, "No card is queued, so the investigations stay in the view."),
        (
            ARCHIVE,
            "I could not make a card to archive the false positive investigations that the rule "
            "ET SCAN Test closed.",
        ),
        (ACK_RULES, "No card is queued for the top 2 rules, so no false positive was marked."),
        (
            ACK_RULES,
            "No card is queued to acknowledge the false positives of the 2 rules on the hosts.",
        ),
        (
            ACK_RULES,
            "I did not queue a card: the acknowledge of the top 2 rules needs a press of the user.",
        ),
        (ACK_GROUP, "No card is queued to acknowledge the alerts of the rule ET SCAN Test."),
        (ACK_GROUP, "No card is queued for the alert group of the Suricata rule ET SCAN Test."),
        (ACK_GROUP, "No card is queued to acknowledge the rule ET SCAN Test."),
    ],
)
def test_a_false_sentence_about_the_request_of_the_card_goes(
    card: CardFacts, sentence: str
) -> None:
    answer = f"{sentence} Two records match."
    assert sentence not in align_with_cards(answer, 1), "control: the count form drops it"
    out = align_with_cards(answer, [card])
    assert sentence not in out, out
    assert out.startswith("Two records match.")


def test_the_filter_of_a_card_covers_its_records() -> None:
    card = CardFacts(
        action="bulk.archive",
        label="Archive 2 investigations",
        types=("investigation",),
        lines=("The filter keeps the records of the host 10.0.0.5.",),
    )
    answer = "No card is queued for host 10.0.0.5. Two match."
    assert align_with_cards(answer, [card]).startswith("Two match.")


@pytest.mark.parametrize(
    ("card", "sentence"),
    [
        (ARCHIVE, "There is no card for the archive of the campaigns, because they need a reason."),
        (ARCHIVE, "No card is queued: the campaigns cannot be closed without a reason."),
        (ACK_RULES, "I did not make a card to dismiss them, because the request names no window."),
        (ACK_GROUP, "No card is queued for investigation 01JF0000000000000000000009."),
        (ARCHIVE, "soc-ai did not make a card for the 3 campaigns: a campaign needs a reason."),
    ],
)
def test_a_sentence_on_another_request_still_stays(card: CardFacts, sentence: str) -> None:
    out = align_with_cards(f"The card waits. {sentence}", [card])
    assert sentence in out, out


def test_the_count_form_keeps_the_rule_of_the_dogfood() -> None:
    # A caller with no facts of the cards: each no-card sentence goes.
    assert "No card" not in align_with_cards("No card is queued. Three leads match.", 1)
    assert align_with_cards("No card is queued.", 0) == "No card is queued."


# ── the turn, with the scripted model ─────────────────────────────────────────


@pytest.fixture
def turn_client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        app_client(settings_kratos) as c,
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
        patch(
            "soc_ai.webui.general_chat_manager.inventory_prompt_block",
            AsyncMock(return_value=""),
        ),
        patch("soc_ai.webui.general_chat_manager._top_rules", AsyncMock(return_value=None)),
    ):
        yield c


def test_a_turn_keeps_the_sentence_of_a_request_that_the_model_declined(
    turn_client: TestClient,
) -> None:
    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    (inv,) = seed(turn_client, [1])
    declined = (
        "There is no card for the acknowledge of the alerts of ET SCAN, because the request "
        "names no window."
    )
    model = Scripted(
        [("propose_bulk", {"verb": "archive", "item_types": ["investigation"], "ids": [inv]})],
        obey=False,
        answer=f"The card archives the investigation. {declined}",
    )
    thread = ask(
        turn_client,
        GENERAL,
        f"Archive investigation {inv}. Acknowledge the alerts of ET SCAN.",
        model,
    )
    last = thread["messages"][-1]
    assert len(last.get("actions") or []) == 1, last
    # The model made no second proposal, so the gate recorded no refusal.
    assert model.called("propose_action") == []
    assert declined in last["text"], last["text"]
    assert last["text"].endswith(CARD_LINE_ONE)


def test_a_turn_still_drops_the_false_sentence_about_its_card(turn_client: TestClient) -> None:
    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    (inv,) = seed(turn_client, [1])
    model = Scripted(
        [("propose_bulk", {"verb": "archive", "item_types": ["investigation"], "ids": [inv]})],
        obey=False,
        answer="No card was recorded for the archive of the investigation. It is one day old.",
    )
    thread = ask(turn_client, GENERAL, f"Archive investigation {inv}", model)
    last = thread["messages"][-1]
    assert len(last.get("actions") or []) == 1, last
    assert "No card" not in last["text"], last["text"]
    assert "It is one day old." in last["text"]
