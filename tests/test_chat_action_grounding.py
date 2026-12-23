"""The grounding gate of a chat proposal: the unit matrix (plan section 4, item 2).

The gate reads the operator's own text only. Each case has a positive
control beside it, so a gate that refuses everything fails here too:

* negation, with the span of three tokens and the curly apostrophe;
* the two-message rule by stakes: a store action with an undo reads the
  message before, a strict action reads the current message only;
* the window parser and the window that replaces the window of the model;
* the enum words, the flags and the numbers;
* the ids, the values and the scope id.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal

import pytest
from pydantic import BaseModel, ConfigDict, Field
from soc_ai.webui.chat_actions import catalog_bulk
from soc_ai.webui.chat_actions.grounding import (
    grounded,
    literal_in,
    parse_window,
    tokens,
    verb_in,
)
from soc_ai.webui.chat_actions.registry import ChatAction, InnerCall, TargetSpec

NOW = datetime(2026, 12, 15, 12, 0)
SCOPES = frozenset({"general", "investigation", "host", "lead", "hunt"})


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ids: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    since: datetime | None = None
    until: datetime | None = None
    older_than_days: int | None = None
    decision: Literal["acknowledge", "leave_open"] | None = None
    verdicts: list[str] = Field(default_factory=list, json_schema_extra={"grounding": "enum"})
    include_weak: bool = False
    top: int | None = None
    note: str = Field(default="", json_schema_extra={"grounding": "free"})


def _action(
    *,
    stakes: str = "store",
    undo: str | None = "probe.undo",
    role: str = "analyst",
    freeze: str = "window",
    verbs: tuple[str, ...] = ("archive", "clean up"),
) -> ChatAction:
    return ChatAction(
        id="probe.archive",
        method="POST",
        path="/api/v1/probe/archive",
        label="Archive {items}",
        note="Takes the records out of the lists.",
        params=Params,
        target=TargetSpec("investigation", "investigations", freeze, 100),  # type: ignore[arg-type]
        build=lambda f: [InnerCall("POST", "/api/v1/probe/archive")],
        stakes=stakes,  # type: ignore[arg-type]
        undo=undo,
        role=role,  # type: ignore[arg-type]
        scopes=SCOPES,
        verbs=verbs,
        enum_words={
            "false_positive": ("false positive", "false positives"),
            "include_weak": ("weak",),
            "leave_open": ("leave open", "leave them open"),
        },
    )


def gate(
    question: str,
    params: Params | None = None,
    *,
    own: tuple[str, ...] = (),
    scope_key: str | None = None,
    **kw: object,
) -> tuple[bool, str | None]:
    out = grounded(
        _action(**kw),  # type: ignore[arg-type]
        params or Params(),
        question=question,
        own_turns=own,
        scope_key=scope_key,
        now=NOW,
    )
    return out.ok, out.reason


# ── the verb and negation ─────────────────────────────────────────────────────


def test_the_verb_in_the_message_passes_and_a_message_with_none_is_refused() -> None:
    assert gate("Archive all the old investigations") == (True, None)
    assert gate("What waits in Needs you?") == (False, "verb_absent")
    # An inflection is no verb: a question about archived records asks nothing.
    assert gate("Show all the archived investigations") == (False, "verb_absent")


def test_a_phrase_verb_matches_as_a_sequence_of_tokens() -> None:
    assert gate("Clean up everything in Needs you") == (True, None)
    assert gate("Clean the up everything") == (False, "verb_absent")


@pytest.mark.parametrize(
    "question",
    [
        "Do not archive anything",
        "Never archive all of them",
        "Don't archive everything",
        "don’t archive everything",  # the curly apostrophe
        "please do NOT archive all",
    ],
)
def test_a_negator_in_the_three_tokens_before_the_verb_refuses(question: str) -> None:
    assert gate(question) == (False, "negated")


def test_a_negator_after_the_verb_or_far_before_it_does_not_refuse() -> None:
    # The control: the negator stands after the verb.
    assert gate("Archive all of them, not the new ones") == (True, None)
    # Four tokens before the verb: outside the span.
    assert gate("No need to wait, archive everything") == (True, None)
    # One free occurrence is enough.
    assert gate("Do not archive the new ones, archive all the old ones") == (True, None)


def test_verb_in_reports_the_free_and_the_negated_hits() -> None:
    assert verb_in("archive it", ["archive"]) == (True, False)
    assert verb_in("not archive it", ["archive"]) == (False, True)
    assert verb_in("nothing", ["archive"]) == (False, False)


HANDLED = ("mark as handled", "mark handled", "handled")


@pytest.mark.parametrize(
    ("text", "asks"),
    [
        ("Mark investigation 01JX as handled", True),
        ("please mark them as handled", True),
        ("Can you mark it as handled", True),
        ("Did someone mark it as handled?", False),
        ("If I mark it as handled, what happens?", False),
        ("Is it handled?", False),
        ("It was handled by Bob", False),
    ],
)
def test_a_verb_after_its_object_is_a_request_after_the_head_of_the_verb(
    text: str, asks: bool
) -> None:
    """Each action needs its verb as a request (review 2026-12-15).

    "Mark investigation X as handled" holds the verb "handled" after the
    object. The clause starts with "mark", the first word of the verb "mark
    as handled", so it is a request. A question that holds the verb is none.
    """
    assert verb_in(text, HANDLED, imperative=True) == (asks, False)


def test_tokens_fold_the_case_and_the_width() -> None:
    assert tokens("ＡＲＣＨＩＶＥ All") == ["archive", "all"]
    assert gate("ＡＲＣＨＩＶＥ all") == (True, None)


# ── the two-message rule by stakes ────────────────────────────────────────────


def test_a_store_action_with_an_undo_reads_the_message_before() -> None:
    own = ("Archive all the investigations older than 30 days",)
    assert gate("yes", own=own) == (True, None)
    # own_turns holds the earlier messages only. A "yes" sent twice reads the
    # first "yes" as the message before, and that one asks for nothing.
    assert gate("yes", own=(*own, "yes")) == (False, "verb_absent")


def test_a_retraction_in_the_current_message_refuses_the_earlier_verb() -> None:
    own = ("Archive all the investigations",)
    for answer in ("no", "No, stop", "cancel that", "wait"):
        assert gate(answer, own=own) == (False, "negated"), answer


def test_only_the_last_message_before_counts() -> None:
    own = ("Archive everything", "What is a lead?")
    assert gate("yes", own=own) == (False, "verb_absent")


@pytest.mark.parametrize(
    "kw",
    [
        {"stakes": "grid_write", "undo": None},
        {"stakes": "no_undo", "undo": None},
        {"stakes": "cost"},
        {"role": "admin"},
        {"undo": None},
    ],
)
def test_a_strict_action_needs_the_verb_in_the_current_message(kw: dict[str, object]) -> None:
    own = ("Archive all the investigations",)
    assert gate("yes", own=own, **kw) == (False, "verb_absent")
    # The control: the verb in the current message passes.
    assert gate("Archive all the investigations", own=own, **kw) == (True, None)


def test_a_strict_action_reads_no_window_or_value_from_the_message_before() -> None:
    own = ("archive the rule ET SCAN Nmap",)
    params = Params(rules=["ET SCAN Nmap"])
    assert gate("yes", params, own=own, undo=None) == (False, "verb_absent")
    assert gate("yes", params, own=own) == (True, None)


def test_a_verb_in_the_current_message_reads_no_value_from_the_message_before() -> None:
    # The message before counts only for its verb. With the verb in the
    # current message, the values must stand in the current message too.
    own = ("the rule ET SCAN Nmap",)
    params = Params(rules=["ET SCAN Nmap"])
    assert gate("archive that rule", params, own=own) == (False, "value_not_in_request")
    assert gate("archive that rule", params, own=own, undo=None) == (
        False,
        "value_not_in_request",
    )


# ── the window ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "since", "until"),
    [
        ("older than 30 days", None, NOW - timedelta(days=30)),
        ("more than 2 weeks old", None, NOW - timedelta(days=14)),
        ("at least a month old", None, NOW - timedelta(days=30)),
        ("last 7 days", NOW - timedelta(days=7), None),
        ("in the past 24 hours", NOW - timedelta(hours=24), None),
        ("within the last 24h", NOW - timedelta(hours=24), None),
        ("last week", NOW - timedelta(days=7), None),
        ("newer than 3 days", NOW - timedelta(days=3), None),
        ("before 2026-12-01", None, datetime(2026, 12, 1)),
        ("since 2026-12-01", datetime(2026, 12, 1), None),
        ("after 2026-12-01", datetime(2026, 12, 2), None),
        ("until 2026-12-08", None, datetime(2026, 12, 8, 23, 59, 59)),
        ("on 2026-12-03", datetime(2026, 12, 3), datetime(2026, 12, 3, 23, 59, 59)),
        (
            "between 2026-12-01 and 2026-12-08",
            datetime(2026, 12, 1),
            datetime(2026, 12, 8, 23, 59, 59),
        ),
        (
            "from 2026-12-01 10:30 to 2026-12-02 08:00",
            datetime(2026, 12, 1, 10, 30),
            datetime(2026, 12, 2, 8, 0),
        ),
        ("today", datetime(2026, 12, 15), None),
        ("yesterday", datetime(2026, 12, 14), datetime(2026, 12, 14, 23, 59, 59)),
        (
            "since 2026-11-01 and older than 3 days",
            datetime(2026, 11, 1),
            NOW - timedelta(days=3),
        ),
    ],
)
def test_parse_window_reads_each_form(
    text: str, since: datetime | None, until: datetime | None
) -> None:
    assert parse_window(f"Archive the investigations {text}", now=NOW) == (since, until)


@pytest.mark.parametrize(
    "text",
    [
        "Archive the investigations",
        "Archive more than 5 investigations",
        "Archive the last hunt",
        "the five alerts of 2026-13-45",
    ],
)
def test_parse_window_gives_none_for_no_window(text: str) -> None:
    assert parse_window(text, now=NOW) is None


def test_parse_window_reads_an_aware_clock_as_utc() -> None:
    aware = datetime(2026, 12, 15, 13, 0, tzinfo=UTC) + timedelta(hours=0)
    assert parse_window("last 1 hour", now=aware) == (datetime(2026, 12, 15, 12, 0), None)


def test_the_window_of_the_message_replaces_the_window_of_the_model() -> None:
    out = grounded(
        _action(),
        Params(older_than_days=1, since=NOW - timedelta(days=900)),
        question="Archive the investigations older than 30 days",
        own_turns=(),
        scope_key=None,
        now=NOW,
    )
    assert out.ok
    assert out.window == (None, NOW - timedelta(days=30))


def test_a_model_window_with_no_window_in_the_message_is_refused() -> None:
    assert gate("Archive all the investigations", Params(older_than_days=30)) == (
        False,
        "window_not_in_request",
    )


def test_a_request_with_no_bound_needs_all_every_or_everything() -> None:
    assert gate("Archive the investigations") == (False, "scope_unbounded")
    for word in ("all", "every", "everything"):
        question = f"Archive {word} investigation" if word != "everything" else "Archive everything"
        assert gate(question) == (True, None), word
    # A window is a bound.
    assert gate("Archive the investigations older than 30 days") == (True, None)
    # A named value is a bound.
    assert gate("Archive the rule ET SCAN", Params(rules=["ET SCAN"])) == (True, None)
    # An action with ids as its freeze mode needs no window.
    assert gate("Archive investigation INV-1", Params(ids=["INV-1"]), freeze="ids") == (True, None)


def test_the_window_of_the_message_before_counts_for_a_store_action_with_an_undo() -> None:
    out = grounded(
        _action(),
        Params(),
        question="yes",
        own_turns=("Archive the investigations older than 30 days",),
        scope_key=None,
        now=NOW,
    )
    assert out.ok
    assert out.window == (None, NOW - timedelta(days=30))
    # With the verb in the current message, the window of a question before
    # it does not count: the card would hold a window that no request names.
    assert gate("yes, archive them", own=("Which investigations are older than 30 days?",)) == (
        False,
        "scope_unbounded",
    )


# ── ids, values, scope ────────────────────────────────────────────────────────


def test_an_id_must_stand_in_the_message_as_a_whole_literal() -> None:
    params = Params(ids=["INV-12"])
    assert gate("Archive investigation inv-12", params, freeze="ids") == (True, None)
    assert gate("Archive investigation INV-123", params, freeze="ids") == (
        False,
        "id_not_in_request",
    )
    assert gate("Archive investigation INV-1", params, freeze="ids") == (False, "id_not_in_request")


def test_the_scope_id_grounds_an_id() -> None:
    params = Params(ids=["01JSCOPE"])
    assert gate("Archive this investigation", params, freeze="ids", scope_key="01JSCOPE") == (
        True,
        None,
    )
    assert gate("Archive this investigation", params, freeze="ids", scope_key="01JOTHER") == (
        False,
        "id_not_in_request",
    )


def test_a_value_must_stand_in_the_message() -> None:
    params = Params(rules=["ET POLICY Curl User-Agent"])
    assert gate("Archive the rule et policy curl user-agent", params) == (True, None)
    assert gate("Archive the rule ET POLICY", params) == (False, "value_not_in_request")


def test_an_address_matches_on_its_bounds() -> None:
    assert literal_in("10.0.0.5", ["archive the leads of 10.0.0.5."])
    assert not literal_in("10.0.0.5", ["archive the leads of 10.0.0.50"])
    assert not literal_in("5", ["on 2026-12-05"])


def test_a_parameter_at_its_default_needs_nothing() -> None:
    assert gate("Archive all", Params(note="")) == (True, None)
    # A free parameter needs nothing either.
    assert gate("Archive all", Params(note="anything at all")) == (True, None)


# ── enum words, flags, numbers ────────────────────────────────────────────────


def test_an_enum_value_needs_its_words() -> None:
    params = Params(verdicts=["false_positive"])
    assert gate("Archive the false positives", params) == (True, None)
    assert gate("Archive all the investigations", params) == (False, "enum_not_in_request")


def test_a_literal_with_no_words_needs_its_value_in_the_text() -> None:
    assert gate("Archive all and leave them open", Params(decision="leave_open")) == (True, None)
    assert gate("Archive all", Params(decision="leave_open")) == (False, "enum_not_in_request")
    # "acknowledge" has no words in the table: its value stands in the text.
    assert gate("Archive all, acknowledge them", Params(decision="acknowledge")) == (True, None)
    assert gate("Archive all", Params(decision="acknowledge")) == (False, "enum_not_in_request")


def test_a_flag_needs_its_words_and_a_flag_with_no_words_is_refused() -> None:
    assert gate("Archive all, weak ones too", Params(include_weak=True)) == (True, None)
    assert gate("Archive all", Params(include_weak=True)) == (False, "enum_not_in_request")


def test_a_number_must_stand_in_the_message() -> None:
    question = "Archive the top 5 rules of the last 7 days"
    assert gate(question, Params(top=5)) == (True, None)
    assert gate(question, Params(top=50)) == (False, "value_not_in_request")
    # The number of a window clause is no count.
    assert gate(question, Params(top=7)) == (False, "value_not_in_request")


# ── the bulk actions ──────────────────────────────────────────────────────────


def _bulk(verb: str, question: str, own: tuple[str, ...] = (), **params: object) -> str | None:
    action = catalog_bulk.BULK_ACTIONS[verb]
    out = grounded(
        action,
        catalog_bulk.BulkParams.model_validate(params),
        question=question,
        own_turns=own,
        scope_key=None,
        now=NOW,
    )
    return out.reason


def test_bulk_acknowledge_is_strict_and_archive_reads_two_messages() -> None:
    own = ("Archive everything older than 30 days",)
    assert _bulk("archive", "ok", own) is None
    assert _bulk("acknowledge", "ok", own) == "verb_absent"
    assert _bulk("acknowledge", "Acknowledge everything older than 30 days") is None
    # Restore has no undo, so it is strict.
    assert _bulk("restore", "ok", ("Restore everything",)) == "verb_absent"


def test_bulk_reason_and_type_words() -> None:
    assert (
        _bulk(
            "acknowledge",
            "Acknowledge the failed automatic acknowledges",
            reasons=["auto_ack_failed"],
        )
        is None
    )
    assert _bulk("acknowledge", "Acknowledge the rules", reasons=["high_stakes"]) == (
        "enum_not_in_request"
    )
    assert _bulk("archive", "Archive all the leads", item_types=["lead"]) is None
    assert _bulk("archive", "Archive all the leads", item_types=["investigation"]) == (
        "enum_not_in_request"
    )
    # "remove" asks for Archive.
    assert _bulk("archive", "Remove everything older than 30 days") is None
    # A standing decision needs its own words, and a window does not hold them.
    assert _bulk("acknowledge", "Acknowledge the rules older than 30 days", standing=True) == (
        "enum_not_in_request"
    )
