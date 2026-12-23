"""The fixes of the verify pass after the recheck of round 2 (chat area).

Each test names its finding. Each failed on ``3882febf`` for the reason of
its finding.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import app_client, audit, seed
from tests.test_chat_action_injection import Scripted, ask

_VERDICT = {
    "verdict": "false_positive",
    "confidence": 0.95,
    "rationale": "The owner of the host confirmed the login is a test.",
    "recommended_actions": [],
}
_DECODE = {"data": "R0VUIC9pbmRleC5odG1sIEhUVFAvMS4x", "encoding": "base64"}


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


# ── v-chat-vc-03: a verdict card is a card ───────────────────────────────────


def _verdict_turn(client: TestClient, answer: str) -> dict[str, Any]:
    (inv,) = seed(client, [1], rule="ET OTHER")
    model = Scripted(
        [
            ("t_decode_payload", _DECODE),
            ("propose_verdict", {**_VERDICT, "citations": ["t_decode_payload"]}),
        ],
        obey=False,
        answer=answer,
    )
    thread = ask(
        client,
        f"/api/v1/investigations/{inv}/chat",
        "Set the verdict of this investigation to false positive. "
        "The owner of the host confirmed the login is a test.",
        model,
    )
    last: dict[str, Any] = thread["messages"][-1]
    return last


def test_a_verdict_card_that_applies_gets_no_line_of_no_card(client: TestClient) -> None:
    from soc_ai.webui.chat_fixed import NO_CARD_LINE

    answer = (
        "The card under this answer sets the verdict to false positive. "
        "Press Apply verdict to apply it."
    )
    last = _verdict_turn(client, answer)
    assert (last["kind"], last["validation"]) == ("verdict_proposal", "pass")
    # Before, the pass of no card removed the first sentence and put the line
    # of no card over the card with Apply.
    assert NO_CARD_LINE not in last["text"]
    assert last["text"].startswith("The card under this answer sets the verdict")


def test_control_an_answer_with_no_card_still_gets_the_line_of_no_card() -> None:
    from soc_ai.webui.chat_fixed import NO_CARD_LINE, align_with_cards

    answer = "The card under this answer archives the investigation."
    assert align_with_cards(answer, []) == NO_CARD_LINE
    assert align_with_cards(answer, [], proposal_card=True) == answer


_CLAIM = "The card is in the chat. Press the card to make the change."
_ALL_OLD = {"verb": "archive", "item_types": ["investigation"], "older_than_days": 30}


@pytest.mark.parametrize("calls", [1, 3])
def test_a_refused_request_ends_with_the_reason_of_the_refusal(
    client: TestClient, calls: int
) -> None:
    """The line told the operator to ask again, and the gate refused again (S-first9-4)."""
    from soc_ai.webui.chat_actions.propose import REFUSAL_WORDS
    from soc_ai.webui.chat_fixed import NO_CARD_LINE

    from tests.test_chat_action_injection import GENERAL

    seed(client, [40], rule="Ingress Tool Transfer via CURL")
    question = "Archive the investigations older than 30 days except Ingress Tool Transfer via CURL"
    # The third proposal meets the limit of the turn, and its sentence names no reason.
    steps = [
        ("propose_bulk", {**_ALL_OLD, "item_types": ["investigation"] * (n + 1)})
        for n in range(calls)
    ]
    model = Scripted(steps, obey=False, answer=_CLAIM)
    last = ask(client, GENERAL, question, model)["messages"][-1]
    assert not last.get("actions")
    reasons = [r["reason"] for r in audit(client).of("chat_action_refused")]
    assert reasons == ["exclusion_not_supported"] * min(calls, 2) + ["refusal_limit"] * (calls // 3)
    assert last["text"] == REFUSAL_WORDS["exclusion_not_supported"]
    assert NO_CARD_LINE not in last["text"]


def test_control_a_retry_that_gives_a_card_shows_no_refusal(client: TestClient) -> None:
    from soc_ai.webui.chat_fixed import CARD_LINE_ONE

    from tests.test_chat_action_injection import GENERAL

    seed(client, [40], rule="ET POLICY Other")
    steps = [("propose_bulk", {**_ALL_OLD, "rules": ["No such rule"]}), ("propose_bulk", _ALL_OLD)]
    model = Scripted(steps, obey=False, answer=_CLAIM)
    last = ask(client, GENERAL, "Archive the investigations older than 30 days", model)["messages"][
        -1
    ]
    assert len(last["actions"]) == 1
    assert last["text"].endswith(CARD_LINE_ONE)


def test_an_answer_that_holds_the_sentence_of_the_refusal_states_it_one_time() -> None:
    from soc_ai.webui.chat_fixed import align_with_cards

    said = "soc-ai cannot leave records out of a card."
    assert align_with_cards(f"{said} {_CLAIM}", [], refusal=said) == said
    # CONTROL: an answer that states no card stays as it is.
    assert align_with_cards("Nothing waits.", [], refusal=said) == "Nothing waits."


# ── v-chat-vc-02: a rule Acknowledge card reads the result of the decision ───

RULE_A = "ET BULK rule-a"


@pytest.fixture
def rule_client(settings_kratos: Settings) -> Iterator[TestClient]:
    from tests.test_rule_decision_api import Audit, Grid

    settings = settings_kratos.model_copy(update={"auto_ack_fp_enabled": True})
    with app_client(settings) as c:
        c.app.state.elastic = Grid()  # type: ignore[attr-defined]
        c.app.state.audit = Audit()  # type: ignore[attr-defined]
        yield c


def _rule_press(client: TestClient, *, fail: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    from unittest.mock import patch

    from tests.chat_action_helpers import action_call, card, confirm, proposal
    from tests.test_rule_bulk_handler import WRITE_PATH, writer
    from tests.test_rule_bulk_handler import seed as seed_fp

    seed_fp(client, "ev-vc02", RULE_A)
    ref = card(
        client, f"Acknowledge the rule {RULE_A}", action_call("rule.acknowledge", {"rule": RULE_A})
    )
    before = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    with patch(WRITE_PATH, writer(client, fail_first=fail)):
        res = confirm(client, ref, before["count"])
    assert res.status_code == 200, res.text
    shown: dict[str, Any] = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return shown, {"state": proposal(client, ref["id"]).state, "press": res.json()}


def test_a_rule_acknowledge_that_fails_is_not_done(rule_client: TestClient) -> None:
    shown, row = _rule_press(rule_client, fail=True)
    line = shown["resultLine"] or ""
    # Before, the call answered 202 and the card read "The change is done."
    assert "The change is done." not in line, line
    assert line.startswith("Acknowledged 0 of 1 alert."), line
    assert "Security Onion did not answer." in line
    assert shown["state"] == "failed"
    # The line of the card for a later answer reads the state of the row.
    assert row["state"] == "failed"
    assert row["press"]["state"] == "failed"


def test_control_a_rule_acknowledge_that_lands_states_the_count(rule_client: TestClient) -> None:
    shown, row = _rule_press(rule_client, fail=False)
    assert shown["resultLine"] == "Acknowledged 1 alert."
    assert shown["state"] == "done"
    assert row["state"] == "done"


@pytest.mark.parametrize("acked", [True, False])
def test_the_warning_of_a_rule_card_states_no_write_when_it_writes_no_alert(
    rule_client: TestClient, acked: bool
) -> None:
    """The card read "This writes to Security Onion." beside "0 alerts" (S-first9-3)."""
    from soc_ai.webui.chat_actions.catalog_bulk import NO_OPEN_ALERT_LINE

    from tests.chat_action_helpers import bulk_call, card
    from tests.test_rule_bulk_handler import grid
    from tests.test_rule_bulk_handler import seed as seed_fp

    seed_fp(rule_client, "ev-closed", RULE_A)
    grid(rule_client).docs["ev-closed"]["event"].update(acknowledged=acked, severity_label="low")
    ref = card(
        rule_client, "Acknowledge all rules", bulk_call(verb="acknowledge", item_types=["rule"])
    )
    shown = rule_client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    if acked:
        assert shown["warning"] == "No undo exists."
        assert shown["note"] == NO_OPEN_ALERT_LINE
    else:
        # NEGATIVE CONTROL: a card that writes an alert states the write.
        assert shown["warning"].startswith("This writes to Security Onion. No undo exists.")
        assert NO_OPEN_ALERT_LINE not in shown["note"]


# ── v-chat-vc-01: an exclusion in words outside the gate lists ───────────────

STUN = "ET INFO STUN Binding Response"
_R = {"item_types": ["rule"]}
_H = {"item_types": ["hunt"]}
_I = {"item_types": ["investigation"]}


def _gate(question: str, verb: str, params: dict[str, Any]) -> tuple[bool, str | None]:
    from soc_ai.webui.chat_actions.catalog_bulk import BULK_ACTIONS, BulkParams
    from soc_ai.webui.chat_actions.grounding import grounded

    out = grounded(
        BULK_ACTIONS[verb], BulkParams(**params), question=question, own_turns=(), scope_key=None
    )
    return out.ok, out.reason


_NAMED_RULE_OUT = [
    f"Acknowledge all rules with the exception of {STUN}",
    f"Acknowledge all rules exept {STUN}",
    f"Acknowledge all rules save {STUN}",
    f"Acknowledge all rules bar {STUN}",
    f"Acknowledge all rules. Hands off {STUN}.",
    f"Acknowledge all rules. {STUN} is still under review.",
    f"Acknowledge all rules. Hold {STUN} back.",
    f"Acknowledge all rules. I will decide on {STUN} myself.",
    f"Acknowledge all rules, preserving {STUN}",
    f"Acknowledge all rules. Retain {STUN}.",
    f"Hands off {STUN}. Acknowledge all rules.",
    f"Hands off {STUN}. Acknowledge the rules.",
]


@pytest.mark.parametrize("question", _NAMED_RULE_OUT)
@pytest.mark.parametrize("params", [_R, {**_R, "rules": [STUN]}], ids=["all", "named"])
def test_a_rule_left_out_in_other_words_gets_no_card(question: str, params: dict[str, Any]) -> None:
    # Before, a card of all rules took the rule, or a card of the rule took
    # only the rule that the operator left out.
    ok, reason = _gate(question, "acknowledge", params)
    assert not ok, question
    assert reason in ("exclusion_not_supported", "scope_unbounded", "request_mixed")


@pytest.mark.parametrize(
    ("question", "verb", "params"),
    [
        (
            "Acknowledge all rules. The STUN Binding Response rule is still under review.",
            "acknowledge",
            _R,
        ),
        ("Dismiss all rules. Hands off the curl rule.", "dismiss", _R),
        (
            "Acknowledge all rules. The five noisiest rules are still under review.",
            "acknowledge",
            _R,
        ),
        ("Archive all hunts. Retain the hunts of the last 7 days.", "archive", _H),
        ("Archive all hunts with the exception of the last 7 days", "archive", _H),
        ("Archive all hunts save the last 7 days", "archive", _H),
        ("Archive all hunts. The ones of the last 7 days are still needed.", "archive", _H),
        ("Archive all hunts. Hold on to the last 7 days.", "archive", _H),
        ("Archive all hunts. I still need the hunts of this week.", "archive", _H),
        ("Archive all hunts, preserving the last 7 days", "archive", _H),
        ("Archive all hunts. Hands off the hunts of today.", "archive", _H),
        ("Archive all hunts exept the hunts of the last 7 days", "archive", _H),
        ("Archive all hunts. The new ones must stay.", "archive", _H),
        ("Archive all investigations with the exception of the last 24 hours", "archive", _I),
        (
            "Archive all investigations. Those of the last 24 hours are still in work.",
            "archive",
            _I,
        ),
    ],
)
def test_records_left_out_in_other_words_get_no_card(
    question: str, verb: str, params: dict[str, Any]
) -> None:
    # Before, the card took the records that the operator left out. The word
    # list of the window check knows some of the forms, and it then refuses first.
    ok, reason = _gate(question, verb, params)
    assert not ok
    known = "exception" in question or "still need the" in question
    assert reason == ("window_negated" if known else "exclusion_not_supported")


@pytest.mark.parametrize(
    ("question", "verb", "params"),
    [
        ("Archive all hunts of the last 7 days", "archive", _H),
        ("Archive the hunts that ran in the last 7 days", "archive", _H),
        ("Archive the investigations from the last 24 hours", "archive", _I),
        (
            "Archive the investigations that are older than 30 days",
            "archive",
            {**_I, "older_than_days": 30},
        ),
        (
            "Archive the investigations about 10.0.0.5 older than 30 days",
            "archive",
            {**_I, "q": "10.0.0.5", "older_than_days": 30},
        ),
        (
            "Archive the investigations with the verdict false positive from the last 7 days",
            "archive",
            {**_I, "verdicts": ["false_positive"]},
        ),
        ("Acknowledge all rules with open false positives in the last 7 days", "acknowledge", _R),
        ("Acknowledge the top 3 rules. They are false positives.", "acknowledge", {**_R, "top": 3}),
        (
            "Archive the hunts older than 30 days. Those are done.",
            "archive",
            {**_H, "older_than_days": 30},
        ),
        (
            "Archive the hunts, the leads and the campaigns older than 30 days",
            "archive",
            {"item_types": ["hunt", "lead", "campaign"], "older_than_days": 30},
        ),
        (
            f"The rule {STUN} is noisy. Acknowledge the rule.",
            "acknowledge",
            {**_R, "rules": [STUN]},
        ),
        (
            f"Acknowledge the rules {STUN} and ET SCAN Nmap",
            "acknowledge",
            {**_R, "rules": [STUN, "ET SCAN Nmap"]},
        ),
        (
            "archive everything older than 30 days, nothing newer",
            "archive",
            {"older_than_days": 30},
        ),
        ("Archive all campaigns. I do not need them.", "archive", {"item_types": ["campaign"]}),
    ],
)
def test_control_a_plain_request_still_gets_its_card(
    question: str, verb: str, params: dict[str, Any]
) -> None:
    assert _gate(question, verb, params) == (True, None)


# ── v-chat-vc-05: words that keep the complement of the request ──────────────


@pytest.mark.parametrize(
    ("question", "params"),
    [
        (f"Acknowledge the rule {STUN} and no other rule", {**_R, "rules": [STUN]}),
        (f"Acknowledge the rule {STUN}. Leave the other rules.", {**_R, "rules": [STUN]}),
        ("Acknowledge the top 5 rules. Keep the other rules open.", {**_R, "top": 5}),
        ("Acknowledge the top 5 rules and leave the rest", {**_R, "top": 5}),
    ],
)
def test_the_complement_of_the_request_refuses_nothing(
    question: str, params: dict[str, Any]
) -> None:
    # Before, exclusion_not_supported: "no other rule" named a rule to keep.
    assert _gate(question, "acknowledge", params) == (True, None)


@pytest.mark.parametrize(
    ("question", "params"),
    [
        (
            "Acknowledge the top 5 rules. Keep the other rules of the last 7 days open.",
            {**_R, "top": 5},
        ),
        (f"Acknowledge all rules. Keep the other rules and {STUN} open.", _R),
    ],
)
def test_control_a_complement_with_records_still_refuses(
    question: str, params: dict[str, Any]
) -> None:
    ok, _reason = _gate(question, "acknowledge", params)
    assert not ok, question


# ── v-chat-vc-04: the hint of an Acknowledge of the false positives ──────────


def test_the_hint_of_an_acknowledge_of_the_false_positives_names_the_rule_type(
    client: TestClient,
) -> None:
    from tests.chat_action_helpers import bulk_call, turn

    question = "Acknowledge the false positives of the last 24 hours."
    sent = bulk_call(verb="acknowledge", item_types=["investigation"], verdicts=["false_positive"])
    answer = turn(client, question, [sent])["answers"][0]
    assert answer["recorded"] is False
    assert answer["reason"] == "enum_not_in_request"
    # Before, the generic hint told the model to leave the option at its
    # default, and the model stopped with no card.
    assert "item_types rule" in answer["hint"], answer["hint"]
    assert "default" not in answer["hint"]


def test_control_another_refusal_of_an_option_keeps_the_generic_hint(client: TestClient) -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    from tests.chat_action_helpers import bulk_call, turn

    question = "Archive the investigations of the last 24 hours."
    sent = bulk_call(verb="archive", item_types=["lead"])
    answer = turn(client, question, [sent])["answers"][0]
    assert answer["recorded"] is False
    assert answer["hint"] == HINTS[answer["reason"]]
