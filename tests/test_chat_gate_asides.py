"""Two false refusals of the gate (range test of 2026-12-21, CHAT2-02 and CHAT2-09).

A harmless second sentence with a time word, and a date with a month name or
a slash form, got the request refused. Each passing case here was refused on
``694d68ec``. Each refused case is a control: the gate still refuses it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest
from soc_ai.webui.chat_actions import propose  # noqa: F401 - registers the actions
from soc_ai.webui.chat_actions.grounding import Grounding, grounded
from soc_ai.webui.chat_actions.registry import REGISTRY

_NOW = datetime(2026, 12, 21, 12, 0, 0)


def _gate(action_id: str, params: dict[str, Any], question: str) -> Grounding:
    action = REGISTRY[action_id]
    model = action.params.model_validate(params)
    return grounded(action, model, question=question, own_turns=[], scope_key=None, now=_NOW)


_LEADS_OLD = {"item_types": ["lead"], "older_than_days": 30}
_HUNTS = {"item_types": ["hunt"]}


@pytest.mark.parametrize(
    ("action_id", "params", "question"),
    [
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. I looked at them this morning.",
        ),
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. I looked at them today.",
        ),
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. I checked them yesterday.",
        ),
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. I checked them last night.",
        ),
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. I reviewed them on Monday.",
        ),
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. I looked at them recently.",
        ),
        (
            "bulk.dismiss",
            _LEADS_OLD,
            "Dismiss the leads older than 30 days. We triaged them an hour ago.",
        ),
        ("bulk.archive", _HUNTS, "Archive the hunts of the last 30 days. I checked them today."),
    ],
)
def test_a_harmless_sentence_with_a_time_word_keeps_the_request(
    action_id: str, params: dict[str, Any], question: str
) -> None:
    alone = question.split(". ", 1)[0] + "."
    found, plain = _gate(action_id, params, question), _gate(action_id, params, alone)
    assert plain.ok, plain
    # Before, the gate refused with window_unclear or exclusion_not_supported.
    assert found.ok, found
    assert found.window == plain.window


@pytest.mark.parametrize(
    ("question", "reason"),
    [
        ("Archive all hunts. I still need the hunts of this week.", "window_negated"),
        ("Archive all hunts. I still need these today.", None),
        ("Archive all hunts. I need the hunts of today.", None),
        ("Archive all hunts. Hands off the hunts of today.", "exclusion_not_supported"),
        ("Archive all hunts. I still need them this week.", None),
        ("Archive all hunts. I checked the ones of today, leave them.", None),
        ("Archive all hunts. I looked at all 6 of them today.", None),
        ("Archive all hunts. I did not look at them today.", None),
        ("Archive all hunts. I checked them today except the newest.", None),
    ],
)
def test_control_a_sentence_that_can_narrow_the_request_still_refuses(
    question: str, reason: str | None
) -> None:
    found = _gate("bulk.archive", _HUNTS, question)
    assert not found.ok, found
    if reason is not None:
        assert found.reason == reason


def test_a_sentence_that_makes_the_window_unclear_asks_for_the_request_alone() -> None:
    found = _gate(
        "bulk.dismiss",
        _LEADS_OLD,
        "Dismiss the leads older than 30 days. They were noise this morning.",
    )
    # Before, the hint told the model to ask for a window that the message held.
    assert (found.ok, found.reason) == (False, "request_mixed")


def test_the_hint_of_an_unclear_window_writes_no_new_window() -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    assert "Do not write a new window for the operator." in HINTS["window_unclear"]


_DAY = (datetime(2026, 10, 19), datetime(2026, 10, 19, 23, 59, 59))


@pytest.mark.parametrize(
    "date",
    [
        "19 October 2026",
        "October 19, 2026",
        "19 Oct 2026",
        "Oct 19 2026",
        "2026/10/19",
        "19/10/2026",
        "10/19/2026",
    ],
)
def test_a_date_with_a_month_name_or_a_slash_form_reads_as_its_day(date: str) -> None:
    found = _gate("bulk.dismiss", {"item_types": ["lead"]}, f"Dismiss the leads on {date}.")
    # Before, each form refused with window_unclear.
    assert found.ok, found
    assert found.window == _DAY
    since = _gate("bulk.dismiss", {"item_types": ["lead"]}, f"Dismiss the leads from {date}.")
    assert since.ok, since
    assert since.window == (_DAY[0], None)


@pytest.mark.parametrize(
    "date", ["19 October", "10/11/2026", "Monday", "31 February 2026", "October 2026"]
)
def test_control_a_date_with_no_year_or_two_readings_stays_unclear(date: str) -> None:
    found = _gate("bulk.dismiss", {"item_types": ["lead"]}, f"Dismiss the leads on {date}.")
    assert (found.ok, found.reason) == (False, "window_unclear")


# ── CHAT2-09 (e): a setting by its label without the unit ────────────────────


def test_a_setting_named_by_its_label_without_the_unit_gets_through() -> None:
    params = {"setting": "memory window", "value": "60"}
    found = _gate("settings.set", params, "Set the memory window to 60 days.")
    # Before, the gate refused with enum_not_in_request.
    assert found.ok, found
    from soc_ai.webui.chat_actions.catalog_admin import setting_key_of

    assert setting_key_of("memory window") == "memory_window_days"


def test_control_a_shared_short_name_names_no_setting() -> None:
    from soc_ai.webui.chat_actions.catalog_admin import setting_short_names

    shorts = setting_short_names()
    assert shorts.get("memory window") == "memory_window_days"
    # No short name is the key or the full label of a setting.
    from soc_ai.store import config_overrides as cfg_svc

    labels = {(s.label or "").casefold() for s in cfg_svc.WHITELIST}
    assert not set(shorts) & labels
    found = _gate(
        "settings.set",
        {"setting": "memory window", "value": "60"},
        "Set the window to 60 days.",
    )
    assert not found.ok


# ── CHAT2-09 (d): an interval in other words ─────────────────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Change hunt schedule 1 to an interval of 12 hours.",
        "Change hunt schedule 1 to a 12 hour interval.",
        "Change hunt schedule 1 to a 12-hour interval.",
        "Change hunt schedule 1 so that it runs each 12 hours.",
        "Change hunt schedule 1 to every 12 hours.",
    ],
)
def test_an_interval_in_other_words_gets_through(question: str) -> None:
    params = {"schedule_id": 1, "interval_minutes": 720}
    found = _gate("hunt.update_schedule", params, question)
    # Before, the gate refused with value_not_in_request.
    assert found.ok, found


@pytest.mark.parametrize(
    ("question", "minutes"),
    [
        ("Change hunt schedule 1 to 12 hours.", 720),
        ("Change hunt schedule 1 to an interval of 12 hours.", 1440),
        ("Change hunt schedule 1 to a 24 hour interval.", 720),
    ],
)
def test_control_a_bare_duration_or_another_number_still_refuses(
    question: str, minutes: int
) -> None:
    params = {"schedule_id": 1, "interval_minutes": minutes}
    found = _gate("hunt.update_schedule", params, question)
    assert (found.ok, found.reason) == (False, "value_not_in_request")


def test_the_hint_of_a_missing_value_names_the_form_of_an_interval() -> None:
    from soc_ai.webui.chat_actions.propose import HINTS, REFUSAL_WORDS

    # Before, the model told the operator to type the minutes and counted 720
    # for 24 hours.
    assert "Do not count minutes for the operator." in HINTS["value_not_in_request"]
    assert "every 12 hours" in REFUSAL_WORDS["value_not_in_request"]


# ── CHAT2-09 (c): a verb with its particle apart ─────────────────────────────


@pytest.mark.parametrize(
    ("action_id", "question"),
    [
        ("hunt.resume_schedule", "Turn hunt schedule 1 back on."),
        ("hunt.resume_schedule", "Turn hunt schedule 1 on."),
        ("hunt.resume_schedule", "Please switch hunt schedule 1 back on."),
        ("hunt.resume_schedule", "Unpause hunt schedule 1."),
        ("hunt.pause_schedule", "Turn hunt schedule 1 off."),
        ("hunt.pause_schedule", "Turn hunt schedule 1 off, it is noise."),
    ],
)
def test_a_verb_with_its_particle_apart_gets_through(action_id: str, question: str) -> None:
    found = _gate(action_id, {"schedule_id": 1}, question)
    # Before, the gate refused with verb_absent.
    assert found.ok, found


@pytest.mark.parametrize(
    ("action_id", "question", "reason"),
    [
        ("hunt.resume_schedule", "Turn hunt schedule 1 off.", "verb_absent"),
        ("hunt.pause_schedule", "Turn hunt schedule 1 back on.", "verb_absent"),
        ("hunt.resume_schedule", "Do not turn hunt schedule 1 back on.", "negated"),
        ("hunt.resume_schedule", "Did someone turn hunt schedule 1 back on?", "not_a_request"),
        ("hunt.resume_schedule", "Turn hunt schedule 1 on and off.", "verb_absent"),
        ("hunt.pause_schedule", "Turn hunt schedule 1 off and on.", "verb_absent"),
        (
            "hunt.resume_schedule",
            "Turn the noise of hunt schedule 1 down and leave the rest on.",
            "verb_absent",
        ),
    ],
)
def test_control_the_wrong_particle_a_negation_and_a_question_still_refuse(
    action_id: str, question: str, reason: str
) -> None:
    found = _gate(action_id, {"schedule_id": 1}, question)
    assert (found.ok, found.reason) == (False, reason)
