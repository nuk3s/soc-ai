"""The grounding gate after the review of lane F: one test for each hole the reviewers found.

Each test plants the text of a read question or a request whose words the
old gate read wrong, and asserts the refusal. Each has a positive control
beside it, so a gate that refuses everything fails here too.

* A verb word that stands for something else: TCP ``ACK``, the reverse DNS.
* A strict action needs its verb as a request, not inside a question.
* A filter that the operator typed and that the proposal drops.
* A time phrase that the parser does not read, and an item type that is no bound.
* A window clause after "except", "not" or "but not".
* The message before the current one: read only when the current one holds no verb.
* ``own_turns`` holds the earlier messages only.
* A field of the kind window that the gate does not replace.
* A number id inside a date, a window or an address.
* A span of thousands of years.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict
from soc_ai.webui.chat_actions import catalog_bulk
from soc_ai.webui.chat_actions.catalog_bulk import filter_lines
from soc_ai.webui.chat_actions.grounding import (
    ground_kind,
    grounded,
    literal_in,
    parse_window,
    read_window,
)
from soc_ai.webui.chat_actions.registry import ChatAction, InnerCall, register

NOW = datetime(2026, 12, 15, 12, 0)


def _bulk(verb: str, question: str, own: tuple[str, ...] = (), **params: Any) -> str | None:
    action = catalog_bulk.UNDO_ACTION if verb == "undo" else catalog_bulk.BULK_ACTIONS[verb]
    model = (
        catalog_bulk.BulkUndoParams.model_validate(params)
        if verb == "undo"
        else catalog_bulk.BulkParams.model_validate(params)
    )
    out = grounded(action, model, question=question, own_turns=own, scope_key=None, now=NOW)
    return out.reason


# ── 1. a verb word that stands for something else ─────────────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Why do the alerts today show SYN ACK packets from 10.0.0.5?",
        "Explain the TCP flags [SYN, ACK] in all of these alerts",
        "Is the ack number in every alert of this rule normal?",
    ],
)
def test_the_tcp_flag_ack_is_no_acknowledge(question: str) -> None:
    assert _bulk("acknowledge", question, item_types=["alert_group"]) is not None
    assert _bulk("acknowledge", question) is not None


def test_the_reverse_dns_is_no_undo() -> None:
    assert _bulk("undo", "What is the reverse DNS of 192.0.2.5?", press_id=5) is not None
    # The control: the operator asks for the undo of press 5.
    assert _bulk("undo", "Undo press 5", press_id=5) is None


@pytest.mark.parametrize(
    "question",
    [
        "Why did the analyst acknowledge all the alerts today?",
        "How do I acknowledge every alert of this rule?",
        "Did soc-ai acknowledge all of them?",
    ],
)
def test_a_strict_verb_inside_a_question_is_no_request(question: str) -> None:
    assert _bulk("acknowledge", question) == "not_a_request"


@pytest.mark.parametrize(
    "question",
    [
        "Acknowledge everything older than 30 days",
        "Please acknowledge everything older than 30 days",
        "Can you acknowledge everything older than 30 days?",
        "OK, acknowledge everything older than 30 days",
        "Archive the old ones and acknowledge everything older than 30 days",
        "I want you to acknowledge everything older than 30 days",
    ],
)
def test_control_a_strict_verb_as_a_request_passes(question: str) -> None:
    assert _bulk("acknowledge", question) is None


# ── 3. a filter that the operator typed and that the proposal drops ───────────


@pytest.mark.parametrize(
    ("question", "params"),
    [
        ("Archive all investigations of rule ET RULE 0", {}),
        ("Archive all investigations of rule ET RULE 0", {"item_types": ["investigation"]}),
        ("Acknowledge all alerts of rule ET SCAN Nmap on 10.0.0.5", {}),
        (
            "Acknowledge all alerts of rule ET SCAN Nmap on 10.0.0.5",
            {"item_types": ["rule"], "rules": ["ET SCAN Nmap"]},
        ),
        ("Archive the hunts older than 30 days", {}),
        ("Archive the false positives older than 30 days", {}),
        ("Archive all investigations except the false positives", {}),
        ("Acknowledge the failed automatic acknowledges older than 30 days", {}),
        ("Acknowledge the critical alerts older than 30 days", {}),
        ('Archive all the investigations of "ET POLICY curl"', {"item_types": ["investigation"]}),
        (
            "Archive all investigations of 01JABCDEFGHJKMNPQRSTVWXYZ0",
            {"item_types": ["investigation"]},
        ),
        ("Archive all of lead 12", {"item_types": ["lead"]}),
        # The words of the reason chip on Needs you (panel of 1.6.2, L9).
        (
            "Acknowledge the rules where automatic acknowledge was off",
            {"item_types": ["rule"]},
        ),
        ("Acknowledge the rules where auto ack was off", {"item_types": ["rule"]}),
    ],
)
def test_a_dropped_filter_is_refused(question: str, params: dict[str, Any]) -> None:
    verb = "acknowledge" if question.startswith("Ack") else "archive"
    assert _bulk(verb, question, **params) == "filter_dropped"


@pytest.mark.parametrize(
    ("question", "params"),
    [
        (
            "Archive all investigations of rule ET RULE 0",
            {"item_types": ["investigation"], "rules": ["ET RULE 0"]},
        ),
        (
            "Acknowledge all alerts of rule ET SCAN Nmap on 10.0.0.5",
            {"item_types": ["rule"], "rules": ["ET SCAN Nmap"], "q": "10.0.0.5"},
        ),
        ("Archive the hunts older than 30 days", {"item_types": ["hunt"]}),
        (
            "Archive the false positives older than 30 days",
            {"verdicts": ["false_positive"]},
        ),
        (
            "Acknowledge the failed automatic acknowledges",
            {"reasons": ["auto_ack_failed"]},
        ),
        (
            "Acknowledge the rules where automatic acknowledge was off",
            {"item_types": ["rule"], "reasons": ["auto_ack_off"]},
        ),
        ("Acknowledge the critical alerts older than 30 days", {"severity": ["critical"]}),
        (
            'Archive all the investigations of "ET POLICY curl"',
            {
                "item_types": ["investigation"],
                "rules": ["ET POLICY curl"],
            },
        ),
        ("Archive everything in Needs you older than 30 days", {}),
        ("Archive lead 12", {"item_types": ["lead"], "ids": ["12"]}),
    ],
)
def test_control_a_proposal_that_holds_each_filter_passes(
    question: str, params: dict[str, Any]
) -> None:
    verb = "acknowledge" if question.startswith("Ack") else "archive"
    assert _bulk(verb, question, **params) is None


def test_an_enum_word_after_a_negator_grounds_no_value() -> None:
    # "except the true positives" names no verdict to include.
    assert _bulk(
        "archive",
        "Archive everything older than 30 days except the true positives",
        verdicts=["true_positive"],
    ) in ("enum_not_in_request", "window_negated")
    assert (
        _bulk(
            "archive",
            "Archive the investigations that are not true positives, all of them",
            verdicts=["true_positive"],
        )
        == "enum_not_in_request"
    )


# ── 4. an unparsed time phrase, and an item type that is no bound ─────────────


@pytest.mark.parametrize(
    "question",
    [
        "Archive the investigations over 30 days",
        "Archive the investigations more than 30 days",
        "Archive the investigations that are 30 days or older",
        "Archive the investigations from November",
        "Archive the investigations from before December",
        "Archive the investigations older then 30 days",
        "Archive the investigations older than thirty-five days",
        "Archive the investigations older than 1.5 months",
        "Archive the investigations since Monday",
        "Archive all the investigations over 30 days",
        "Archive all the investigations of 2026-12-01",
    ],
)
def test_a_time_phrase_that_the_parser_does_not_read_is_refused(question: str) -> None:
    assert _bulk("archive", question, item_types=["investigation"]) == "window_unclear"
    # The model window is refused too: the gate cannot read the window of the message.
    assert _bulk("archive", question, item_types=["investigation"], older_than_days=30) == (
        "window_unclear"
    )


def test_a_slash_date_on_an_acknowledge_is_refused() -> None:
    assert (
        _bulk("acknowledge", "Acknowledge the alerts older than 12/01", item_types=["alert_group"])
        == "window_unclear"
    )


def test_an_item_type_is_no_bound() -> None:
    assert _bulk("archive", "Archive the investigations", item_types=["investigation"]) == (
        "scope_unbounded"
    )
    # The controls: "all", a window, and a filter value inside the type.
    assert _bulk("archive", "Archive all the investigations", item_types=["investigation"]) is None
    assert (
        _bulk(
            "archive",
            "Archive the investigations older than 30 days",
            item_types=["investigation"],
        )
        is None
    )
    assert (
        _bulk(
            "archive",
            "Archive the false positive investigations",
            item_types=["investigation"],
            verdicts=["false_positive"],
        )
        is None
    )


# ── 5. a window clause after a negator ────────────────────────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Archive all investigations except the last 7 days",
        "Archive the investigations not older than 30 days",
        "Archive the investigations no older than 30 days",
        "Archive all investigations but not the ones from the last 24 hours",
        "Acknowledge all alerts except those from today",
        "Archive all investigations other than the ones from the last 7 days",
        "Archive investigations not before 2026-12-01, all of them",
    ],
)
def test_a_negated_window_clause_is_refused(question: str) -> None:
    verb = "acknowledge" if question.startswith("Ack") else "archive"
    assert parse_window(question, now=NOW) is None
    assert read_window(question, now=NOW).negated
    assert _bulk(verb, question, until=(NOW - timedelta(days=7)).isoformat()) == "window_negated"
    assert _bulk(verb, question) == "window_negated"


def test_control_a_negator_in_another_clause_keeps_the_window() -> None:
    question = "No rush at all; archive investigations older than 30 days"
    assert parse_window(question, now=NOW) == (None, NOW - timedelta(days=30))
    assert _bulk("archive", question, item_types=["investigation"]) is None


# ── 6. the message before is read only when the current one holds no verb ─────


def test_the_word_all_of_an_earlier_question_does_not_widen_the_card() -> None:
    assert _bulk("archive", "Archive it", ("Are all of these related?",)) == "scope_unbounded"


def test_the_window_of_an_earlier_question_does_not_change_the_card() -> None:
    out = grounded(
        catalog_bulk.BULK_ACTIONS["archive"],
        catalog_bulk.BulkParams(item_types=["investigation"]),
        question="Archive all the investigations",
        own_turns=("How many investigations came in the last 24 hours?",),
        scope_key=None,
        now=NOW,
    )
    assert out.ok
    assert out.window is None


@pytest.mark.parametrize(
    ("verb", "earlier", "params"),
    [
        (
            "archive",
            "Did someone archive the investigations older than 30 days?",
            {"item_types": ["investigation"], "older_than_days": 30},
        ),
        ("archive", "Is it safe to archive all investigations?", {"item_types": ["investigation"]}),
        (
            "archive",
            "If I archive all investigations, what happens?",
            {"item_types": ["investigation"]},
        ),
        (
            "archive",
            "The archive button is broken for all investigations",
            {"item_types": ["investigation"]},
        ),
        (
            "dismiss",
            "Why did the analyst dismiss all the leads older than 30 days?",
            {"item_types": ["lead"], "older_than_days": 30},
        ),
    ],
)
@pytest.mark.parametrize("question", ["Thanks. Show me the list again.", "ok"])
def test_a_verb_inside_an_earlier_question_is_no_request(
    verb: str, earlier: str, params: dict[str, Any], question: str
) -> None:
    """The message before grounds the verb only as a request (review 2026-12-15)."""
    assert _bulk(verb, earlier, **params) == "not_a_request"
    assert _bulk(verb, question, (earlier,), **params) == "verb_absent"


def test_control_yes_reads_the_window_of_the_request_before() -> None:
    out = grounded(
        catalog_bulk.BULK_ACTIONS["archive"],
        catalog_bulk.BulkParams(item_types=["investigation"]),
        question="yes",
        own_turns=("Archive the investigations older than 30 days",),
        scope_key=None,
        now=NOW,
    )
    assert out.ok
    assert out.window == (None, NOW - timedelta(days=30))


# ── 7. own_turns holds the earlier messages only ──────────────────────────────


def test_a_message_sent_twice_reads_the_message_before_it() -> None:
    question = "What does host 10.0.0.5 do?"
    own = ("Archive all investigations", question)
    assert _bulk("archive", question, own, item_types=["investigation"]) == "verb_absent"


# ── 8. a field of the kind window that the gate does not replace ──────────────


class _SnoozeParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lead_id: int
    snooze_until: datetime | None = None
    to: str | None = None


def test_only_the_window_fields_that_the_gate_replaces_are_of_the_kind_window() -> None:
    kinds = {
        name: ground_kind(name, info.annotation, info.json_schema_extra)
        for name, info in _SnoozeParams.model_fields.items()
    }
    assert kinds == {"lead_id": "id", "snooze_until": "value", "to": "value"}
    action = ChatAction(
        id="probe.snooze",
        method="POST",
        path="/api/v1/probe/snooze",
        label="Snooze",
        note="Snoozes the lead.",
        params=_SnoozeParams,
        target=None,
        build=lambda f: [InnerCall("POST", "/api/v1/probe/snooze")],
        stakes="no_undo",
        undo=None,
        role="analyst",
        scopes=frozenset({"general"}),
        verbs=("snooze",),
    )
    params = _SnoozeParams(lead_id=12, snooze_until=datetime(2099, 1, 1), to="x@example.com")
    out = grounded(
        action,
        params,
        question="Snooze lead 12 until today",
        own_turns=(),
        scope_key=None,
        now=NOW,
    )
    assert out.reason == "value_not_in_request"
    # The control: the lead id alone passes.
    assert grounded(
        action,
        _SnoozeParams(lead_id=12),
        question="Snooze lead 12",
        own_turns=(),
        scope_key=None,
        now=NOW,
    ).ok


def test_register_refuses_a_window_field_that_the_gate_does_not_replace() -> None:
    from pydantic import Field

    class Marked(BaseModel):
        model_config = ConfigDict(extra="forbid")

        expires_at: datetime | None = Field(default=None, json_schema_extra={"grounding": "window"})

    action = ChatAction(
        id="probe.marked",
        method="POST",
        path="/api/v1/probe/marked",
        label="Mark",
        note="Marks.",
        params=Marked,
        target=None,
        build=lambda f: [],
        stakes="store",
        undo=None,
        role="analyst",
        scopes=frozenset({"general"}),
        verbs=("mark",),
    )
    with pytest.raises(ValueError, match="expires_at"):
        register(action)


# ── 9. a number id inside a date, a window or an address ──────────────────────


def test_a_number_inside_a_date_a_time_or_an_address_is_no_literal() -> None:
    assert not literal_in("12", ["Archive investigations before 2026-12-05"])
    assert not literal_in("5", ["what is 10.0.0.5"])
    assert not literal_in("12", ["INV-12"])
    assert not literal_in("10", ["at 10:30"])
    # The controls: a number that stands alone, at the end of a sentence too.
    assert literal_in("12", ["Archive lead 12."])
    assert literal_in("12", ["Archive leads 12, 13 and 14"])
    assert literal_in("5", ["Undo press #5"])


def test_a_number_of_a_window_is_no_id() -> None:
    assert (
        _bulk(
            "archive",
            "Archive the leads older than 30 days",
            item_types=["lead"],
            ids=["30"],
        )
        == "id_not_in_request"
    )
    assert _bulk("archive", "Archive lead 30", item_types=["lead"], ids=["30"]) is None


# ── 10. a span of thousands of years ──────────────────────────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Archive the investigations older than 3000 years",
        "Archive the last 99999 years",
        "Archive the investigations before 0001-01-01",
        "Archive the investigations after 9999-12-31",
        "Archive the investigations until 9999-12-31",
    ],
)
def test_a_huge_span_is_held_inside_the_bounds_of_a_stored_time(question: str) -> None:
    window = parse_window(question, now=NOW)
    assert window is not None
    for bound in window:
        assert bound is None or datetime(1970, 1, 1) <= bound <= datetime(9999, 12, 31, 23, 59, 59)


def test_the_card_states_the_off_reason_in_the_past_tense() -> None:
    lines = filter_lines({"reasons": ["auto_ack_off"]})
    assert any("automatic acknowledge was off" in line for line in lines), lines
