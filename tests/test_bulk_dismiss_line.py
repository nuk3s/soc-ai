"""The effect line of a Dismiss states the effect of each type (dogfood 2026-12-15).

The line under the bulk bar and the line of the chat card read "Declines what
soc-ai asks for on 5 items." for every Dismiss. A Dismiss closes a campaign
with the picked reason, and it takes a rule and its later false positives out
of Needs you for the term ``rule_decision_days``. The line stated neither.

* Each plan states the records that it changes for each type in ``by_type``.
* The Dismiss plan of a rule names the term of the decision in
  ``options["leave_open_days"]``.
* :func:`catalog_bulk.effect_line` builds one sentence for each type.

Each claim has a negative control. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_chat_actions import _reasons_of
from soc_ai.config import Settings
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_verbs import Plan
from soc_ai.webui.chat_actions import catalog_bulk

from tests.test_rule_bulk_handler import RULES, plan_of, preview, rules_filter, seed
from tests.test_rule_decision_api import _client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    settings = settings_kratos.model_copy(
        update={"auto_ack_fp_enabled": True, "rule_decision_days": 21}
    )
    yield from _client(settings)


def test_the_merge_states_the_records_of_each_type() -> None:
    merged = bulk_verbs._merge(
        [Plan(verb="dismiss", applies=2), Plan(verb="dismiss", applies=3)],
        "dismiss",
        1,
        by_type={"campaign": 2, "rule": 3},
    )
    assert merged is not None
    assert merged.to_json()["by_type"] == {"campaign": 2, "rule": 3}


def test_control_a_merge_with_no_types_states_an_empty_map() -> None:
    merged = bulk_verbs._merge([Plan(verb="archive", applies=4)], "archive", 0)
    assert merged is not None
    assert merged.to_json()["by_type"] == {}


def test_the_rule_dismiss_plan_names_the_term_and_the_types(client: TestClient) -> None:
    seed(client, "dl-1", RULES[0])
    seed(client, "dl-2", RULES[1])
    answer = preview(client, **rules_filter())
    dismiss = plan_of(answer, "dismiss")
    assert dismiss["by_type"] == {"rule": 2}
    assert dismiss["options"]["leave_open_days"] == 21
    # NEGATIVE CONTROL: the Archive of the rules names no term.
    assert "leave_open_days" not in plan_of(answer, "archive")["options"]


def test_the_rule_dismiss_plan_counts_the_open_false_positives_of_each_age(
    client: TestClient,
) -> None:
    """WALK-06: in a window the Dismiss takes the open false positives of each age."""
    seed(client, "age-1", RULES[0], days_ago=1)
    seed(client, "age-2", RULES[0], days_ago=40)
    seed(client, "age-3", RULES[0], days_ago=60)
    answer = preview(client, **rules_filter(older_than_days=30))
    dismiss = plan_of(answer, "dismiss")
    assert dismiss["applies"] == 1
    assert dismiss["options"]["open_false_positives"] == 3
    # NEGATIVE CONTROL: a rule with no false positive in the window leaves no count.
    seed(client, "age-4", RULES[1], days_ago=1)
    answer = preview(client, **rules_filter(older_than_days=30))
    assert plan_of(answer, "dismiss")["options"]["open_false_positives"] == 3


def _plan(applies: int, by_type: dict[str, int], **options: Any) -> dict[str, Any]:
    return {"applies": applies, "alerts_known": True, "by_type": by_type, "options": options}


def test_the_chat_line_states_the_effect_of_each_type() -> None:
    plan = _plan(6, {"investigation": 1, "rule": 3, "campaign": 2}, leave_open_days=30)
    line = catalog_bulk.effect_line("dismiss", plan, 6, by_type={"investigation": 1, "rule": 3})
    assert line == (
        "Takes 1 investigation out of Needs you and declines its waiting actions. "
        "Takes 3 rules and their later false positives out of Needs you for 30 days. "
        "Closes 2 campaigns with the reason. "
        "Writes nothing to Security Onion."
    )


def test_the_chat_line_counts_the_open_false_positives_of_each_age() -> None:
    """WALK-06: the chat card states the same count as the bar."""
    plan = _plan(1, {"rule": 1}, leave_open_days=30, open_false_positives=247)
    assert catalog_bulk.effect_line("dismiss", plan, 1) == (
        "Takes 1 rule out of Needs you for 30 days with its 247 open false positives of any "
        "age. Its later false positives leave Needs you too. Writes nothing to Security Onion."
    )


def test_the_chat_line_of_leads_and_notifications() -> None:
    assert catalog_bulk.effect_line("dismiss", _plan(3, {"lead": 3}), 3) == (
        "Sets 3 leads to dismissed with the reason. Writes nothing to Security Onion."
    )
    assert catalog_bulk.effect_line("dismiss", _plan(1, {"notification": 1}), 1) == (
        "Hides 1 notification for you. Writes nothing to Security Onion."
    )


def test_control_an_older_plan_with_no_types_reads_the_selection() -> None:
    plan: dict[str, Any] = {"applies": 2, "alerts_known": True}
    # One type in the selection: the line names it.
    assert catalog_bulk.effect_line("dismiss", plan, 2, by_type={"campaign": 2}) == (
        "Closes 2 campaigns with the reason. Writes nothing to Security Onion."
    )
    # A mix with no counts of the plan: the line states no count by type.
    assert catalog_bulk.effect_line("dismiss", plan, 2, by_type={"campaign": 1, "lead": 1}) == (
        "Declines what soc-ai asks for on 2 items. Writes nothing to Security Onion."
    )


def test_control_a_rule_line_with_no_term_states_the_term_of_the_decision() -> None:
    line = catalog_bulk.effect_line("dismiss", _plan(1, {"rule": 1}), 1)
    assert line == (
        "Takes 1 rule and its later false positives out of Needs you for the term of the "
        "decision. Writes nothing to Security Onion."
    )


@pytest.mark.parametrize(
    ("n", "true_positives", "sentence"),
    [
        (
            19,
            13,
            "Takes 19 investigations out of Needs you, 13 of them true positives, and declines "
            "their waiting actions.",
        ),
        (
            19,
            1,
            "Takes 19 investigations out of Needs you, 1 of them a true positive, and declines "
            "their waiting actions.",
        ),
        (
            3,
            3,
            "Takes 3 investigations, all true positives, out of Needs you and declines their "
            "waiting actions.",
        ),
        (
            1,
            1,
            "Takes 1 investigation, a true positive, out of Needs you and declines its waiting "
            "actions.",
        ),
        # NEGATIVE CONTROL: with no true positive the line names none.
        (2, 0, "Takes 2 investigations out of Needs you and declines their waiting actions."),
    ],
)
def test_the_chat_line_names_the_true_positives(n: int, true_positives: int, sentence: str) -> None:
    """Panel 1.6.2, M1. ``bulkWords.test.ts`` holds the same five lines."""
    options = {"true_positives": true_positives} if true_positives else {}
    plan = _plan(n, {"investigation": n}, **options)
    assert catalog_bulk.effect_line("dismiss", plan, n) == (
        f"{sentence} Writes nothing to Security Onion."
    )


def test_the_chat_card_of_investigations_needs_a_reason() -> None:
    """Panel 1.6.2, M1: the card asks for the reason that the bulk bar asks for."""
    plan = _plan(2, {"investigation": 2})
    reasons, needs, leads = _reasons_of("dismiss", plan, {"investigation": 2, "rule": 1})
    assert needs is True
    assert [value for value, _label in reasons] == ["benign", "expected", "duplicate", "other"]
    assert leads == []


def test_control_a_card_with_no_investigation_to_dismiss_needs_no_reason() -> None:
    # The Dismiss of rules takes no reason.
    assert _reasons_of("dismiss", _plan(3, {"rule": 3}), {"rule": 3}) == ([], False, [])
    # The Dismiss leaves the one investigation of the selection.
    mixed = _plan(3, {"rule": 3})
    assert _reasons_of("dismiss", mixed, {"rule": 3, "investigation": 1}) == ([], False, [])
    # An Archive keeps its default reason.
    assert _reasons_of("archive", _plan(2, {"investigation": 2}), {"investigation": 2})[1] is False
