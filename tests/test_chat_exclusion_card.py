"""A bulk request with an exclusion and a proposal by filter (range test of 2026-12-21, CHAT2-01).

The default of the owner question of CHAT2-01: options 1 and 2 of the
verified record. The card states that it leaves no record out, and a card
that holds a record which the exclusion names is refused. Each test failed
on ``694d68ec``: the card held the left-out investigation and stated nothing.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import app_client, bulk_call, rows, seed, turn
from tests.test_chat_top_n import seed_rule_items

_ARCHIVE = bulk_call(verb="archive", item_types=["investigation"], older_than_days=30)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


@pytest.mark.parametrize(
    "question",
    [
        "Archive the investigations older than 30 days, other than Ingress Tool Transfer via CURL.",
        "Archive the investigations older than 30 days except Ingress Tool Transfer via CURL.",
        "Archive the investigations older than 30 days but not Ingress Tool Transfer via CURL.",
        "Archive the investigations older than 30 days. Keep Ingress Tool Transfer via CURL.",
    ],
)
def test_a_card_that_holds_a_record_of_the_exclusion_is_refused(
    client: TestClient, question: str
) -> None:
    seed(client, [40], rule="Ingress Tool Transfer via CURL")
    seed(client, [45], rule="ET POLICY Other")
    out = turn(client, question, [_ARCHIVE])
    answer = out["answers"][0]
    assert answer["recorded"] is False, answer
    assert answer["reason"] == "exclusion_not_supported"
    # A refusal leaves no row.
    assert not [r for r in rows(client) if r.state == "open"]


_FIVE_FORMS = [
    " with the exception of Ingress Tool Transfer via CURL.",
    " save for Ingress Tool Transfer via CURL.",
    " bar Ingress Tool Transfer via CURL.",
    ". I still need Ingress Tool Transfer via CURL.",
    ". Hold off on Ingress Tool Transfer via CURL.",
]


@pytest.mark.parametrize("words", _FIVE_FORMS)
@pytest.mark.parametrize("verb", ["archive", "acknowledge"])
def test_five_more_wordings_of_an_exclusion_are_refused(
    client: TestClient, verb: str, words: str
) -> None:
    """An audit of 2026-12-22: each form gave a card that held the named record.

    An Acknowledge has no undo.
    """
    if verb == "archive":
        seed(client, [40], rule="Ingress Tool Transfer via CURL")
        seed(client, [45], rule="ET POLICY Other")
        question, call = f"Archive the investigations older than 30 days{words}", _ARCHIVE
    else:
        seed_rule_items(client, {"Ingress Tool Transfer via CURL": 1, "ET POLICY Other": 1})
        question = f"Acknowledge all rules{words}"
        call = bulk_call(verb="acknowledge", item_types=["rule"])
        # CONTROL: the request with no exclusion gives a card.
        plain = turn(client, "Acknowledge all rules.", [call])["answers"][0]
        assert plain["recorded"] is True, plain
        before = {r.id for r in rows(client)}
        answer = turn(client, question, [call])["answers"][0]
        assert answer["reason"] == "exclusion_not_supported", answer
        assert {r.id for r in rows(client)} == before
        return
    answer = turn(client, question, [call])["answers"][0]
    assert answer["recorded"] is False, answer
    assert answer["reason"] == "exclusion_not_supported"
    assert not [r for r in rows(client) if r.state == "open"]


@pytest.mark.parametrize(
    "question",
    [
        "Archive the investigations of the last 7 days. I need this done today.",
        "Archive the investigations of the last 7 days. Use the bulk bar.",
    ],
)
def test_control_a_word_of_the_five_forms_in_another_sense_gives_a_card(
    client: TestClient, question: str
) -> None:
    seed(client, [2, 3], rule="Ingress Tool Transfer via CURL")
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    call = bulk_call(verb="archive", item_types=["investigation"], since=since)
    answer = turn(client, question, [call])["answers"][0]
    assert answer["recorded"] is True, answer


_NAMED = "Ingress Tool Transfer via CURL"
# The verify of round 2 (v-first9-3): no list of exclusion words holds these.
_NO_LIST_FORMS = [
    f". {_NAMED} is still in use.",
    f". Forget about {_NAMED}.",
    f". We need {_NAMED} for now.",
    f" with {_NAMED} left out.",
    f". I want to look at {_NAMED} first.",
    f". Pass over {_NAMED}.",
    f". {_NAMED} should not be touched.",
    f". I am not done with {_NAMED}.",
    f". Everything but {_NAMED}.",
    # A part of the name, and a request of another type in the same message.
    ". Ingress Tool Transfer is still in use.",
    f". Show me {_NAMED} first.",
    # The word "include" in the sentence of the request, with no request to add.
    f", it is wrong to include {_NAMED}.",
    f" and stop including {_NAMED}.",
    f", I see no reason to include {_NAMED}.",
    f", including {_NAMED} is wrong.",
    f", it is wrong to touch the open ones including {_NAMED}.",
]


def _ask_with(client: TestClient, verb: str, words: str) -> dict[str, object]:
    if verb == "archive":
        seed(client, [40], rule=_NAMED)
        seed(client, [45], rule="ET POLICY Other")
        question, call = f"Archive the investigations older than 30 days{words}", _ARCHIVE
    else:
        seed_rule_items(client, {_NAMED: 1, "ET POLICY Other": 1})
        question = f"Acknowledge all rules{words}"
        call = bulk_call(verb="acknowledge", item_types=["rule"])
    return turn(client, question, [call])["answers"][0]


@pytest.mark.parametrize("words", _NO_LIST_FORMS)
@pytest.mark.parametrize("verb", ["archive", "acknowledge"])
def test_a_message_that_names_a_record_of_the_card_gives_no_card(
    client: TestClient, verb: str, words: str
) -> None:
    """The gate compares each title of the card with the message, whatever words stand by it."""
    answer = _ask_with(client, verb, words)
    assert answer["recorded"] is False, answer
    assert answer["reason"] in ("exclusion_not_supported", "request_mixed")
    assert not [r for r in rows(client) if r.state == "open"]


@pytest.mark.parametrize("verb", ["archive", "acknowledge"])
@pytest.mark.parametrize(
    "words",
    [
        ".",
        # No record of the card has this name.
        ". Certificate Transfer via SMTP is still in use.",
        # The message adds the record to the request.
        f", including {_NAMED}.",
        f", even {_NAMED}, please.",
        ". The transfer of the shift is at noon.",
    ],
)
def test_control_a_message_that_names_no_record_to_keep_gives_a_card(
    client: TestClient, verb: str, words: str
) -> None:
    answer = _ask_with(client, verb, words)
    assert answer["recorded"] is True, answer


def test_control_the_name_of_the_filter_gives_a_card(client: TestClient) -> None:
    seed_rule_items(client, {_NAMED: 1, "ET POLICY Other": 1})
    call = bulk_call(verb="acknowledge", item_types=["rule"], rules=[_NAMED])
    question = f"The rule {_NAMED} is noisy. Acknowledge the false positives of the rule {_NAMED}."
    answer = turn(client, question, [call])["answers"][0]
    assert answer["recorded"] is True, answer


# The titles of rules that hold an exception word, a rule head or punctuation.
_HARD_TITLES = [
    _NAMED,
    "GPL WEB exception bar rule",
    "ET DNS Query to a *.top domain - Likely Hostile",
    "ET POLICY Client without agent, skip check",
]


@pytest.mark.parametrize("rule", _HARD_TITLES)
@pytest.mark.parametrize(
    "words",
    [
        ", including {}.",
        ", including the rule {}.",
        ", even {}, please.",
        " and include {} too.",
        " of the last 7 days, including {}.",
    ],
)
def test_control_a_request_that_adds_a_rule_with_any_title_gives_a_card(
    client: TestClient, rule: str, words: str
) -> None:
    """rv-desktop-3: the gate read an exclusion in the title of the rule to add."""
    seed_rule_items(client, {rule: 1, "ET POLICY Other": 1})
    since = {"since": (datetime.now(UTC) - timedelta(days=7)).isoformat()}
    call = bulk_call(
        verb="acknowledge", item_types=["rule"], **(since if "7 days" in words else {})
    )
    answer = turn(client, f"Acknowledge all rules{words.format(rule)}", [call])["answers"][0]
    assert answer["recorded"] is True, answer
    assert answer["count"] == 2


@pytest.mark.parametrize("rule", _HARD_TITLES)
@pytest.mark.parametrize(
    "words",
    [
        ", including {} is wrong.",
        " and stop including {}.",
        ", including {}. Keep {}.",
        ", including ET POLICY Other, except {}.",
        " except {}.",
        ". {} is still in use.",
    ],
)
def test_a_message_that_adds_no_rule_with_such_a_title_gives_no_card(
    client: TestClient, rule: str, words: str
) -> None:
    seed_rule_items(client, {rule: 1, "ET POLICY Other": 1})
    call = bulk_call(verb="acknowledge", item_types=["rule"])
    question = f"Acknowledge all rules{words.replace('{}', rule)}"
    answer = turn(client, question, [call])["answers"][0]
    assert answer["recorded"] is False, answer
    assert not [r for r in rows(client) if r.state == "open"]


@pytest.mark.parametrize(
    ("message", "held", "hit"),
    [
        ("Archive the hunts of the last 7 days.", [], False),
        ("Archive the hunts for DNS tunnels in the last 7 days.", ["DNS tunnels"], False),
        ("Archive all hunts. The hunt for DNS tunnels in the last 7 days waits.", [], True),
        ("Dismiss all notifications. The investigations are complete.", [], False),
        ("Dismiss the leads of ws-it-02.", ["ws-it-02"], False),
        ("Archive all hunts. Beacon waits.", [], True),
        ("Archive all hunts of Beacon.", ["Beacon"], False),
        # The word "including" adds a name to the object of the request.
        ("Archive all hunts, including Beacon.", [], False),
        ("Archive all hunts and include the hunt Beacon too.", [], False),
        ("Archive all hunts, including Hunt for DNS tunnels and Beacon.", [], False),
        ("Archive all hunts, including Beacon and including Hunt for DNS tunnels.", [], False),
        ("Archive the hunts of the last 7 days, including Beacon.", [], False),
        ("Archive the hunts of ws-it-02, including Beacon.", ["ws-it-02"], False),
        ("Archive all hunts, including Beacon, and dismiss all notifications.", [], False),
        ("Dismiss the leads and archive all hunts, including Beacon.", [], False),
        ("Archive all hunts, it is wrong to archive hunts including Beacon.", [], True),
        ("Archive all hunts and not even Beacon.", [], True),
        ("Archive all hunts, including Beacon is wrong.", [], True),
        ("Archive all hunts and stop including Hunt for DNS tunnels and Beacon.", [], True),
    ],
)
def test_the_words_of_a_window_and_of_the_filter_name_no_record(
    message: str, held: list[str], hit: bool
) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import VERB_WORDS, names_outside

    titles = [
        "Hunt for DNS tunnels in the last 7 days",
        "Investigation complete",
        "Lead 21 on ws-it-02 (10.20.10.12)",
        "Beacon",
    ]
    verbs = [w for words in VERB_WORDS.values() for w in words]
    assert names_outside(message, titles, held, verbs) is hit


def test_a_card_of_two_named_rules_states_that_it_leaves_none_out(client: TestClient) -> None:
    """The message names one of the two rules again, outside the request."""
    from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE

    seed_rule_items(client, {_NAMED: 1, "Other rule": 1})
    call = bulk_call(verb="acknowledge", item_types=["rule"], rules=[_NAMED, "Other rule"])
    request = f"Acknowledge the rules {_NAMED} and Other rule."
    plain = turn(client, request, [call])["answers"][0]
    assert plain["recorded"] is True, plain
    assert EXCLUSION_CARD_LINE not in plain["filter"]
    again = turn(client, f"{request} {_NAMED} is still in use.", [call])["answers"][0]
    assert again["recorded"] is True, again
    assert EXCLUSION_CARD_LINE in again["filter"]
    # The second name in the sentence of the request (S-first9-1).
    same = f"{request[:-1]}, {_NAMED} is still in use."
    inside = turn(client, same, [call])["answers"][0]
    assert inside["recorded"] is True, inside
    assert EXCLUSION_CARD_LINE in inside["filter"]


def test_control_a_rule_name_inside_a_longer_rule_name_names_no_rule_again() -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import _named_again

    rules = ["ET SCAN", "ET SCAN probe"]
    text = "Acknowledge the rules ET SCAN and ET SCAN probe."
    assert _named_again([text], rules, ["acknowledge"]) is False
    again = f"{text[:-1]}, ET SCAN probe waits."
    assert _named_again([again], rules, ["acknowledge"]) is True


@pytest.mark.parametrize("quote", ["", '"'])
@pytest.mark.parametrize(
    "rule",
    [
        "ET WEB_SERVER PHP exception error",
        "ET SCAN bar probe",
        "ET POLICY Client without agent, skip check",
        "Write to C:\\1 but no agent",
    ],
)
@pytest.mark.parametrize("window", ["", " of the last 7 days"])
def test_an_exclusion_word_in_the_name_of_a_rule_excludes_nothing(
    client: TestClient, rule: str, quote: str, window: str
) -> None:
    """v-first9-4: the gate read "exception" and "bar" in the name and refused the card."""
    seed_rule_items(client, {rule: 1, "ET POLICY Other": 1})
    question = f"Acknowledge the false positives of the rule {quote}{rule}{quote}{window}."
    fields = {"since": (datetime.now(UTC) - timedelta(days=7)).isoformat()} if window else {}
    call = bulk_call(verb="acknowledge", item_types=["rule"], rules=[rule], **fields)
    answer = turn(client, question, [call])["answers"][0]
    assert answer["recorded"] is True, answer


def test_control_an_exclusion_word_before_such_a_name_still_excludes(client: TestClient) -> None:
    rule = "ET WEB_SERVER PHP exception error"
    seed_rule_items(client, {rule: 1, "ET POLICY Other": 1})
    for rules in ([rule], []):
        call = bulk_call(verb="acknowledge", item_types=["rule"], rules=rules)
        question = f"Acknowledge all rules. Do not touch the rule {rule}."
        answer = turn(client, question, [call])["answers"][0]
        assert answer["reason"] == "exclusion_not_supported", answer


def test_a_card_with_an_exclusion_that_names_no_record_of_it_states_that_it_leaves_none(
    client: TestClient,
) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE

    seed(client, [40, 45], rule="ET POLICY Other")
    out = turn(
        client,
        "Archive the investigations older than 30 days, other than Ingress Tool Transfer via CURL.",
        [_ARCHIVE],
    )
    answer = out["answers"][0]
    assert answer["recorded"] is True, answer
    assert EXCLUSION_CARD_LINE in answer["filter"]
    card = client.get(f"/api/v1/chat/actions/{out['refs'][0]['id']}").json()
    assert EXCLUSION_CARD_LINE in card["lines"]


def test_control_a_request_with_no_exclusion_has_no_such_line(client: TestClient) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE

    seed(client, [40, 45], rule="Ingress Tool Transfer via CURL")
    out = turn(client, "Archive the investigations older than 30 days.", [_ARCHIVE])
    answer = out["answers"][0]
    assert answer["recorded"] is True, answer
    assert EXCLUSION_CARD_LINE not in (answer.get("filter") or [])


def test_the_line_under_the_answer_does_not_invite_the_press_of_such_a_card() -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE
    from soc_ai.webui.chat_fixed import (
        CARD_LINE_EXCLUSION,
        CARD_LINE_ONE,
        CardFacts,
        align_with_cards,
    )

    card = CardFacts(action="bulk.archive", lines=(EXCLUSION_CARD_LINE,))
    out = align_with_cards("The card archives 40 investigations.", [card])
    assert out.endswith(CARD_LINE_EXCLUSION)
    assert CARD_LINE_ONE not in out
    plain = align_with_cards("The card archives 40 investigations.", [CardFacts("bulk.archive")])
    assert plain.endswith(CARD_LINE_ONE)


def test_the_line_of_an_exclusion_names_the_button_and_stands_one_time() -> None:
    """The operator presses a button of the card, and not the card (HHC-48)."""
    from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE
    from soc_ai.webui.chat_fixed import CARD_LINE_EXCLUSION, CardFacts, align_with_cards

    sentence = "Read the card before you press its button."
    assert CARD_LINE_EXCLUSION.endswith(sentence)
    card = CardFacts(action="bulk.archive", lines=(EXCLUSION_CARD_LINE,))
    # A model that repeats the sentence, and one that still writes the old one.
    for repeat in (sentence, "Read the card before you press it.\nNothing changed yet."):
        out = align_with_cards(f"The card archives 40 investigations. {repeat}", [card])
        assert out.count(sentence) == 1, out
        assert out.startswith("The card archives 40 investigations.")


@pytest.mark.parametrize(
    ("zone_text", "title", "hit"),
    [
        ("other than Ingress Tool Transfer via CURL", "Ingress Tool Transfer via CURL", True),
        ("except the investigation Ingress Tool Transfer", "Ingress Tool Transfer via CURL", True),
        ("keep Lead 21 hunt", "Lead 21 hunt: 10.99.0.20", True),
        ("but do not ask me again", "Ingress Tool Transfer via CURL", False),
        ("and leave the rest", "Ingress Tool Transfer via CURL", False),
    ],
)
def test_the_words_of_an_exclusion_match_a_title(zone_text: str, title: str, hit: bool) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import residue_of, title_left_out

    assert title_left_out([residue_of(zone_text)], [title]) is hit
