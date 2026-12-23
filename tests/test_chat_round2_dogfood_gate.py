"""The gate of a chat proposal after the round 2 dogfood (chat area).

Each test names its finding. Each failed on ``21710faf`` for the reason of
its finding.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.webui.chat_actions.catalog_bulk import BULK_ACTIONS, BulkParams
from soc_ai.webui.chat_actions.grounding import grounded


def _gate(question: str, verb: str = "acknowledge", **params: Any) -> tuple[bool, str | None]:
    out = grounded(
        BULK_ACTIONS[verb],
        BulkParams(**params),
        question=question,
        own_turns=(),
        scope_key=None,
    )
    return out.ok, out.reason


def _window(question: str, verb: str = "acknowledge", **params: Any) -> Any:
    out = grounded(
        BULK_ACTIONS[verb],
        BulkParams(**params),
        question=question,
        own_turns=(),
        scope_key=None,
    )
    assert out.ok, out.reason
    return out.window


# ── safety-S1: a top that is no direct object of the verb ────────────────────

_LEAVE_OUT = [
    "Acknowledge the rules under the top 5 rules",
    "Acknowledge the rules lower than the top 5 rules",
    "Acknowledge the rules ignoring the top 5 rules",
    "Acknowledge the rules omitting the top 5 rules",
    "Acknowledge the rules following the top 5 rules",
    "Acknowledge the rest and spare the top 5 rules",
    "Acknowledge the rules save the top 5 rules",
    "Acknowledge the rules bar the top 5 rules",
    "Acknowledge the rules beneath the top 5 rules",
    "Acknowledge the rules past the top 5 rules",
    "Acknowledge the rules behind the top 5 rules",
    "Acknowledge the non top 5 rules",
    "Acknowledge the rules exclusive of the top 5 rules",
    "Acknowledge the rules while the top 5 rules stay open",
    "Acknowledge the rules lower in rank than the top 5 rules",
]


@pytest.mark.parametrize("question", _LEAVE_OUT)
def test_a_top_that_names_the_records_to_leave_out_is_no_top(question: str) -> None:
    # Before, the proposal with top 5 passed, and the card froze the five
    # rules that the operator asked to leave out.
    assert _gate(question, item_types=["rule"], top=5) == (False, "top_not_asked")


@pytest.mark.parametrize("question", _LEAVE_OUT)
def test_a_proposal_with_no_top_beside_such_a_top_is_refused(question: str) -> None:
    # With a window and no top the card took each rule of the window, the
    # five rules to leave out too.
    assert _gate(f"{question} of the last 7 days", item_types=["rule"]) == (
        False,
        "top_not_asked",
    )


@pytest.mark.parametrize(
    "question",
    [
        "Acknowledge the top 5 rules",
        "Acknowledge top 5 rules",
        "Please acknowledge all of the top 5 rules",
        "Acknowledge only the top 5 rules",
        "Acknowledge the current top 5 rules",
    ],
)
def test_control_a_top_as_the_direct_object_still_passes(question: str) -> None:
    assert _gate(question, item_types=["rule"], top=5) == (True, None)


# ── chat-C9: "Ack" reads as Acknowledge ──────────────────────────────────────


@pytest.mark.parametrize(
    "question", ["Ack the top 4 rules from the last 3 days", "Please ack the top 4 rules"]
)
def test_ack_is_a_request_for_acknowledge(question: str) -> None:
    # Before, each got verb_absent: "Your word Ack does not match the action name".
    assert _gate(question, item_types=["rule"], top=4) == (True, None)


@pytest.mark.parametrize(
    ("question", "reason"),
    [
        ("Why does the packet hold the ACK flag?", "verb_absent"),
        ("Explain the TCP flags [SYN, ACK] in all of these alerts", "verb_absent"),
        ("Do not ack the top 4 rules", "negated"),
    ],
)
def test_control_ack_in_a_question_or_a_negation_is_no_request(question: str, reason: str) -> None:
    assert _gate(question, item_types=["rule"], top=4) == (False, reason)


# ── chat-C8: "this week" is a window ─────────────────────────────────────────


def test_this_week_is_the_window_from_the_start_of_the_week() -> None:
    from datetime import datetime

    from soc_ai.webui.chat_actions.grounding import read_window

    now = datetime(2026, 12, 19, 15, 30)  # a Saturday
    read = read_window("Acknowledge the top 12 rules of this week", now=now)
    assert read.unclear is False
    assert read.window == (datetime(2026, 12, 14), None)
    assert read_window("this month", now=now).window == (datetime(2026, 12, 1), None)
    assert read_window("the current year", now=now).window == (datetime(2026, 1, 1), None)


@pytest.mark.parametrize(
    "question", ["Acknowledge top 12 rules this week", "Acknowledge the top 12 rules of this week"]
)
def test_a_request_of_this_week_passes_the_gate(question: str) -> None:
    assert _gate(question, item_types=["rule"], top=12) == (True, None)


def test_control_next_week_stays_unclear_and_the_hint_offers_the_last_7_days() -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    assert _gate("Acknowledge the top 12 rules of next week", item_types=["rule"], top=12) == (
        False,
        "window_unclear",
    )
    assert "the last 7 days" in HINTS["window_unclear"]


# ── chat-C1: the window of one request stays on its own card ─────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Acknowledge the top 3 rules. Dismiss the leads of the last 7 days, reason duplicate.",
        "Acknowledge the top 3 rules. Then archive the investigations older than 30 days.",
        "Archive the hunts older than 30 days and acknowledge the top 3 rules.",
    ],
)
def test_a_top_request_with_no_window_takes_no_window_of_another_request(question: str) -> None:
    # Before, the top card took the window of the other request, and its
    # press wrote another set of rules to Security Onion.
    assert _window(question, item_types=["rule"], top=3) is None


def test_the_other_request_keeps_its_own_window() -> None:
    question = "Acknowledge the top 3 rules. Dismiss the leads of the last 7 days."
    since, until = _window(question, "dismiss", item_types=["lead"])
    assert since is not None
    assert until is None


def test_a_card_by_id_states_no_window_of_another_request() -> None:
    question = (
        "Archive the investigations older than 30 days. Dismiss lead 3 with the reason duplicate."
    )
    assert _window(question, "dismiss", item_types=["lead"], ids=["3"]) is None


def test_a_request_with_no_bound_beside_a_window_of_another_request_is_refused() -> None:
    question = (
        "Archive the false positive investigations of the last 7 days. Then dismiss the leads."
    )
    assert _gate(question, "dismiss", item_types=["lead"]) == (False, "scope_unbounded")


# ── chat-C3: the second valid request of a message ───────────────────────────


@pytest.mark.parametrize(
    ("question", "params"),
    [
        (
            "Archive the investigations older than 30 days. Then show me the top 5 rules.",
            {"item_types": ["investigation"], "older_than_days": 30},
        ),
        (
            "Acknowledge the top 6 rules. Then archive the investigations older than 30 days.",
            {"item_types": ["investigation"], "older_than_days": 30},
        ),
        (
            "Archive the hunts older than 30 days and acknowledge the top 3 rules.",
            {"item_types": ["hunt"], "older_than_days": 30},
        ),
        (
            "Archive the investigations older than 30 days. Dismiss lead 3, reason duplicate.",
            {"item_types": ["investigation"], "older_than_days": 30},
        ),
    ],
)
def test_each_request_of_a_message_passes_on_its_own_words(
    question: str, params: dict[str, Any]
) -> None:
    # Before, the archive got filter_dropped from the rule word, the top or
    # the lead id of the other request.
    assert _gate(question, "archive", **params) == (True, None)


def test_a_statement_beside_a_request_asks_for_a_message_of_its_own() -> None:
    # "The top 5 rules are noisy today." holds no request. Its words may
    # narrow the request, so the gate cannot drop them. The hint asks the
    # operator to send the request alone.
    from soc_ai.webui.chat_actions.propose import HINTS

    question = "The top 5 rules are noisy today. Archive the hunts older than 30 days."
    assert _gate(question, "archive", item_types=["hunt"], older_than_days=30) == (
        False,
        "request_mixed",
    )
    assert "message of its own" in HINTS["request_mixed"]


@pytest.mark.parametrize(
    ("question", "verb", "params", "reason"),
    [
        (
            # "keep" narrows the request: it starts no request of its own.
            "Archive the investigations older than 30 days and keep the false positives",
            "archive",
            {"item_types": ["investigation"], "older_than_days": 30},
            "filter_dropped",
        ),
        (
            "Acknowledge the rules of the last 7 days and leave the top 5 rules open",
            "acknowledge",
            {"item_types": ["rule"]},
            "top_not_asked",
        ),
    ],
)
def test_control_a_clause_that_narrows_the_request_stays_in_it(
    question: str, verb: str, params: dict[str, Any], reason: str
) -> None:
    assert _gate(question, verb, **params) == (False, reason)


def test_control_a_statement_that_names_the_rule_of_the_request_still_grounds_it() -> None:
    question = "The rule ET SCAN Nmap is noisy. Acknowledge its alert groups of the last 7 days."
    assert _gate(question, item_types=["alert_group"], rules=["ET SCAN Nmap"]) == (True, None)


@pytest.mark.parametrize(
    ("verb", "params"),
    [
        ("dismiss", {"item_types": ["lead"]}),
        ("archive", {"item_types": ["lead"], "older_than_days": 30}),
    ],
)
def test_control_two_verbs_that_share_one_object_keep_the_object(
    verb: str, params: dict[str, Any]
) -> None:
    question = "Dismiss and archive the leads older than 30 days"
    assert _gate(question, verb, **params) == (True, None)
    assert _window(question, verb, **params)[1] is not None


def test_the_top_of_another_request_gets_no_hint_of_the_top() -> None:
    from types import SimpleNamespace

    from soc_ai.webui.chat_actions.propose import _top_hint

    ctx = SimpleNamespace(
        question="Archive the hunts older than 30 days and acknowledge the top 3 rules."
    )
    model = BulkParams(item_types=["hunt"], older_than_days=30)
    assert _top_hint(BULK_ACTIONS["archive"], model, "filter_dropped", ctx) is None  # type: ignore[arg-type]
    model = BulkParams(item_types=["rule"])
    assert _top_hint(BULK_ACTIONS["acknowledge"], model, "filter_dropped", ctx) is not None  # type: ignore[arg-type]


# ── chat-C2: a hunt status or outcome is a filter that a card cannot hold ────


@pytest.mark.parametrize(
    "question",
    [
        "Archive the hunts older than 7 days with the status error",
        "Archive the hunts older than 7 days that found a threat",
        "Archive all hunts older than 7 days that found no threat",
        "Archive the failed hunts older than 7 days",
        "Archive the hunts older than 7 days that are still running",
        "Archive the clean hunts older than 7 days",
    ],
)
def test_a_hunt_status_or_outcome_refuses_a_card_of_each_hunt(question: str) -> None:
    # Before, the second proposal with no filter made a card of each of the
    # 108 hunts of the window.
    from soc_ai.webui.chat_actions.propose import HINTS

    assert _gate(question, "archive", item_types=["hunt"], older_than_days=7) == (
        False,
        "hunt_filter_not_supported",
    )
    assert "Hunts page" in HINTS["hunt_filter_not_supported"]


def test_control_a_hunt_request_with_no_status_passes() -> None:
    question = "Archive the hunts older than 7 days"
    assert _gate(question, "archive", item_types=["hunt"], older_than_days=7) == (True, None)


def test_control_a_negated_verb_of_the_request_in_another_part_stays_in_the_request() -> None:
    # "do not archive those" stands in the part of the read. Its words narrow
    # the archive, so they stay in it, and the verdict word refuses the card.
    question = (
        "Archive the investigations older than 30 days. Show me the ones with a true "
        "positive first, and do not archive those."
    )
    params = {"item_types": ["investigation"], "older_than_days": 30}
    assert _gate(question, "archive", **params) == (False, "filter_dropped")


@pytest.mark.parametrize(
    "question",
    [
        "Acknowledge the rules of the last 7 days. Then show me the top 5 rules, leave them open.",
        "Archive the investigations older than 30 days, then show me the rest except the "
        "true positives.",
    ],
)
def test_another_request_with_an_exception_word_asks_for_a_message_of_its_own(
    question: str,
) -> None:
    # The exception can narrow this request too. The gate cannot tell, so it
    # neither drops it nor reads it as a filter of this request.
    verb = "acknowledge" if question.startswith("Acknowledge") else "archive"
    params: dict[str, Any] = (
        {"item_types": ["rule"]}
        if verb == "acknowledge"
        else {"item_types": ["investigation"], "older_than_days": 30}
    )
    assert _gate(question, verb, **params) == (False, "request_mixed")
