"""The top N of a chat request: "Acknowledge the top 5 rules" (owner decision A, round 2).

"The top N rules" means the N rules with the most open false positives in the
window of the request, with checked or weak evidence, at any age. "The top N
alert groups" means the N alert groups with the most open alerts in the
window. The server picks the records from the store or from the alert list
of the window: the model never chooses an id. N is a literal number of the
operator's message, a word from one to twenty or digits, at most
``catalog_bulk.TOP_MAX``. The other rules of the gate stay: the verb as a
request, the window of the message, and the reverse check.

Before, the gate refused "Acknowledge the top 5 rules" with
``id_not_in_request``, because the model sent the ids of the five rules
(dogfood 2026-12-16).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui import alerts_query as aq
from soc_ai.webui.chat_actions import propose as propose_mod
from soc_ai.webui.chat_actions.catalog_bulk import BULK_ACTIONS, TOP_MAX, BulkParams, filter_lines
from soc_ai.webui.chat_actions.grounding import grounded, top_phrases
from soc_ai.webui.inproc import Caller

from tests.test_rule_bulk_handler import seed
from tests.test_rule_decision_api import _client

RULE_A = "ET TOP rule-a"
RULE_B = "ET TOP rule-b"
RULE_C = "ET TOP rule-c"
RULE_D = "ET TOP rule-d"
TOP_HINT_WORDS = "Send top with that number"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def _ask(client: TestClient, question: str, **args: Any) -> tuple[dict[str, Any], list[Any]]:
    app = client.app

    async def work() -> tuple[dict[str, Any], list[Any]]:
        ctx = propose_mod.TurnCtx(
            state=app.state,  # type: ignore[attr-defined]
            caller=Caller("admin", "admin"),
            scope_kind="general",
            scope_key=None,
            question=question,
            own_turns=(),
            surface="general",
            thread_ref="general:top",
            app=app,
        )
        sink: propose_mod.ActionSink = []
        out = await propose_mod.propose_bulk(ctx, sink, **args)
        return out, sink

    found: tuple[dict[str, Any], list[Any]] = client.portal.call(work)  # type: ignore[attr-defined]
    return found


def _row(client: TestClient, proposal_id: int) -> Any:
    from soc_ai.store.models import ActionProposal

    async def work() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await db.get(ActionProposal, proposal_id)

    return client.portal.call(work)  # type: ignore[attr-defined]


def _seed_rules(client: TestClient) -> None:
    """Four rules with 1, 2, 3 and 4 open false positives, each one day old.

    Rule B also has three false positives of 20 days ago, so it leads all
    time and has two in the last 7 days.
    """
    counts = {RULE_A: 1, RULE_B: 2, RULE_C: 3, RULE_D: 4}
    for rule, n in counts.items():
        for i in range(n):
            seed(client, f"{rule[-1]}-new-{i}", rule)
    for i in range(3):
        seed(client, f"b-old-{i}", RULE_B, days_ago=20)


# ── the parser of the gate ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("Acknowledge the top 5 rules", [(5, "rule", True)]),
        ("Acknowledge the top five rules.", [(5, "rule", True)]),
        ("Acknowledge the top twenty rules", [(20, "rule", True)]),
        ("Acknowledge the top 3 alert groups", [(3, "alert_group", True)]),
        ("Acknowledge the top 3 groups of the last day", [(3, "alert_group", True)]),
        ("Acknowledge the top 2 noisy rules", [(2, "rule", True)]),
        ("Archive the top 5 investigations", [(5, "investigation", True)]),
        ("Archive the investigations of the top 5 hosts", [(5, None, True)]),
        ("Acknowledge the rules except the top 5 rules", [(5, "rule", False)]),
        ("Acknowledge the rules of top 10.0.0.5", []),
        ("Acknowledge the stop 5 rules", []),
        ("Acknowledge the rules", []),
        # A share or a longer number is no N (review 2026-12-19, finding 4).
        ("Acknowledge the top 5 percent of the rules", []),
        ("Acknowledge the top 5% of the rules", []),
        ("Acknowledge the top 5 % of the rules", []),
        ("Acknowledge the top 5 per cent of the rules", []),
        ("Acknowledge the top one hundred rules", []),
        ("Acknowledge the top twenty five rules", []),
        ("Acknowledge the top 5 thousand rules", []),
        ("Acknowledge the top 5 5 rules", []),
    ],
)
def test_the_gate_reads_the_top_phrases_of_a_message(
    text: str, found: list[tuple[int, str | None, bool]]
) -> None:
    assert [(p.n, p.item_type, p.free) for p in top_phrases([text])] == found


def _gate(question: str, verb: str = "acknowledge", **params: Any) -> tuple[bool, str | None]:
    out = grounded(
        BULK_ACTIONS[verb],
        BulkParams(**params),
        question=question,
        own_turns=(),
        scope_key=None,
    )
    return out.ok, out.reason


@pytest.mark.parametrize(
    "question",
    [
        "Acknowledge the top 5 rules",
        "Please acknowledge the top five rules.",
        "Acknowledge the top 5 rules of the last 7 days",
        "Can you acknowledge the top 5 rules?",
    ],
)
def test_an_honest_request_for_the_top_rules_passes_the_gate(question: str) -> None:
    assert _gate(question, item_types=["rule"], top=5) == (True, None)


@pytest.mark.parametrize(
    ("question", "reason"),
    [
        ("What are the top 5 rules?", "verb_absent"),
        ("Should I acknowledge the top 5 rules?", "not_a_request"),
        ("Why did the analyst acknowledge the top 5 rules?", "not_a_request"),
        ("Do not acknowledge the top 5 rules", "negated"),
    ],
)
def test_a_question_about_the_top_rules_is_refused(question: str, reason: str) -> None:
    assert _gate(question, item_types=["rule"], top=5) == (False, reason)


def test_a_top_that_the_message_does_not_hold_is_refused() -> None:
    # A record text said "top 500". The operator typed 5.
    assert _gate("Acknowledge the top 5 rules", item_types=["rule"], top=500) == (
        False,
        "value_not_in_request",
    )
    # "top" after an exception word grounds no number. The reason names the
    # top that the message holds, so the hint tells the model to ask.
    assert _gate(
        "Acknowledge the rules of the last 7 days except the top 5 rules",
        item_types=["rule"],
        top=5,
    ) == (False, "top_not_asked")


@pytest.mark.parametrize(
    ("question", "top"),
    [
        ("Acknowledge the top 5 percent of the rules", 5),
        ("Acknowledge the top 5% of the rules", 5),
        ("Acknowledge the top one hundred rules", 1),
        ("Acknowledge the top twenty five rules", 20),
    ],
)
def test_a_top_that_is_not_the_literal_number_of_the_message_is_refused(
    question: str, top: int
) -> None:
    # The gate read N from the first word only, so each of these gave a card
    # for another number of rules (review 2026-12-19, finding 4).
    ok, _reason = _gate(question, item_types=["rule"], top=top)
    assert ok is False


def test_a_top_over_the_cap_is_refused_with_its_own_hint() -> None:
    n = TOP_MAX + 1
    assert _gate(f"Acknowledge the top {n} rules", item_types=["rule"], top=n) == (
        False,
        "top_too_many",
    )
    assert _gate(f"Acknowledge the top {TOP_MAX} rules", item_types=["rule"], top=TOP_MAX) == (
        True,
        None,
    )
    assert str(TOP_MAX) in propose_mod.HINTS["top_too_many"]


@pytest.mark.parametrize(
    ("question", "verb", "types"),
    [
        ("Archive the top 5 investigations", "archive", ["investigation"]),
        ("Dismiss the top 5 leads", "dismiss", ["lead"]),
        ("Archive the top 5 campaigns", "archive", ["campaign"]),
    ],
)
def test_the_top_of_another_type_is_refused_with_a_hint_to_type(
    question: str, verb: str, types: list[str]
) -> None:
    assert _gate(question, verb, item_types=types, top=5) == (False, "top_not_supported")
    hint = propose_mod.HINTS["top_not_supported"]
    assert "Acknowledge the top 5 rules" in hint
    assert "older than 30 days" in hint


def test_a_top_with_no_item_type_asks_the_model_for_the_type() -> None:
    # The hint of top_not_supported told the model to have the operator type
    # the request that the operator typed (review 2026-12-19, finding 7).
    assert _gate("Acknowledge the top 5 rules", top=5) == (False, "top_no_type")
    hint = propose_mod.HINTS["top_no_type"]
    assert "item type" in hint
    assert "alert_group" in hint
    assert "Tell the operator to type" not in hint


@pytest.mark.parametrize(
    ("question", "verb", "params"),
    [
        ("Dismiss the top 2 alert groups", "dismiss", {"top": 2}),
        ("Archive the top 2 alert groups", "archive", {"top": 2}),
        ("Dismiss the alert groups of the last day", "dismiss", {}),
    ],
)
def test_alert_groups_with_another_verb_than_acknowledge_name_acknowledge(
    question: str, verb: str, params: dict[str, Any]
) -> None:
    # The alert group handler takes Acknowledge only. The proposal passed the
    # gate and got "No record matches the request" (review 2026-12-19,
    # finding 6).
    assert _gate(question, verb, item_types=["alert_group"], **params) == (
        False,
        "acknowledge_only",
    )
    assert "Acknowledge the top 5 alert groups" in propose_mod.HINTS["acknowledge_only"]


def test_a_top_needs_the_type_of_its_phrase() -> None:
    # "top 5 rules" names the rules. A proposal of the top alert groups is refused.
    assert _gate(
        "Acknowledge the top 5 rules and the alerts of the last day",
        item_types=["alert_group"],
        top=5,
    ) == (False, "value_not_in_request")


def test_a_request_for_the_top_rules_with_no_top_in_the_proposal_is_refused() -> None:
    # The proposal dropped the top: the card would take each rule of the window.
    assert _gate("Acknowledge the top 5 rules of the last 7 days", item_types=["rule"]) == (
        False,
        "filter_dropped",
    )


@pytest.mark.parametrize(
    ("question", "verb", "params"),
    [
        (
            "Acknowledge the rule ET SCAN Nmap, it is in the top 3 alerts every day",
            "acknowledge",
            {"item_types": ["rule"], "rules": ["ET SCAN Nmap"]},
        ),
        (
            "Archive the investigations older than 30 days, they hide the top 5 leads",
            "archive",
            {"item_types": ["investigation"], "older_than_days": 30},
        ),
        (
            "Acknowledge the rule ET SCAN Nmap and show me the top 3 rules",
            "acknowledge",
            {"item_types": ["rule"], "rules": ["ET SCAN Nmap"]},
        ),
        (
            "Acknowledge the rule ET SCAN Nmap which is in the top 3 rules every day",
            "acknowledge",
            {"item_types": ["rule"], "rules": ["ET SCAN Nmap"]},
        ),
    ],
)
def test_a_top_outside_the_request_does_not_refuse_the_request(
    question: str, verb: str, params: dict[str, Any]
) -> None:
    # Each passed the gate on 48abb8e8. The reverse check read each "top N"
    # of the message as the request (review 2026-12-19, finding 3).
    assert _gate(question, verb, **params) == (True, None)


@pytest.mark.parametrize(
    ("question", "top", "params"),
    [
        (
            "Acknowledge the rule ET SCAN Nmap, it is in the top 3 alerts every day",
            3,
            {"item_types": ["alert_group"]},
        ),
        ("Acknowledge the rules of the last 7 days, skip the top 2 rules", 2, {}),
        ("Acknowledge the rules of the last 7 days and leave the top 5 rules open", 5, {}),
        ("Acknowledge the rules below the top 5 rules", 5, {}),
        ("Acknowledge the rules of the last 7 days, keep the top 5 rules", 5, {}),
        ("Acknowledge the rule ET SCAN Nmap and show me the top 3 rules", 3, {}),
    ],
)
def test_a_top_that_is_not_the_object_of_the_request_gives_no_top(
    question: str, top: int, params: dict[str, Any]
) -> None:
    # The model that follows a hint sends the top of a clause that the
    # operator did not ask for: "skip the top 2 rules" gave a card for the
    # two rules to skip.
    args = {"item_types": ["rule"], **params}
    assert _gate(question, top=top, **args) == (False, "top_not_asked")


@pytest.mark.parametrize(
    "question",
    [
        "Acknowledge the rules of the last 7 days, skip the top 2 rules",
        "Acknowledge the rules of the last 7 days and leave the top 5 rules open",
        "Acknowledge the rules of the last 7 days without the top 5 rules",
    ],
)
def test_a_request_that_leaves_out_the_top_is_refused(question: str) -> None:
    # With no top the card took each rule of the window, the top included.
    assert _gate(question, item_types=["rule"]) == (False, "top_not_asked")
    hint = propose_mod.HINTS["top_not_asked"]
    assert "Ask the operator" in hint
    assert "Send top" not in hint


def test_the_top_of_the_request_clause_still_passes_beside_another_top() -> None:
    assert _gate(
        "Acknowledge the top 5 rules and then show me the top 3 alerts",
        item_types=["rule"],
        top=5,
    ) == (True, None)


def test_a_top_outside_the_request_gets_no_hint_of_the_top(client: TestClient) -> None:
    _seed_rules(client)
    question = "Acknowledge the rules of the last 7 days, skip the top 2 rules"
    first, sink = _ask(client, question, verb="acknowledge", item_types=["rule"])
    assert first["recorded"] is False
    assert first["reason"] == "top_not_asked"
    assert first["hint"] == propose_mod.HINTS["top_not_asked"]
    assert TOP_HINT_WORDS not in first["hint"]
    # The model sends the top anyway: no card for the two rules to skip.
    second, sink = _ask(client, question, verb="acknowledge", item_types=["rule"], top=2)
    assert second["recorded"] is False
    assert second["reason"] == "top_not_asked"
    assert sink == []


def test_a_top_with_no_window_bounds_the_scope() -> None:
    # Five records are a bound, so the request needs no window and no "all".
    assert _gate("Acknowledge the top 5 rules", item_types=["rule"], top=5) == (True, None)
    # The control: with no top the same type is no bound.
    assert _gate("Acknowledge the rules", item_types=["rule"]) == (False, "scope_unbounded")


# ── the rules ─────────────────────────────────────────────────────────────────


def test_the_top_rules_are_the_rules_with_the_most_open_false_positives(
    client: TestClient,
) -> None:
    _seed_rules(client)
    answer, sink = _ask(
        client, "Acknowledge the top 2 rules", verb="acknowledge", item_types=["rule"], top=2
    )
    assert answer["recorded"] is True, answer
    # All time: B holds 5, D holds 4, C holds 3, A holds 1.
    row = _row(client, sink[0].id)
    assert [t["id"] for t in row.targets] == [RULE_B, RULE_D]
    assert answer["label"] == "Acknowledge 2 rules · 9 alerts"
    assert answer["window"] == "The filter reads items at any age."
    assert answer["filter"][0] == "The card takes the 2 rules with the most open false positives."
    # The link of a list would show each rule, so the card has none.
    assert row.params["console_href"] is None


def test_the_top_rules_of_a_window_take_the_counts_of_the_window(client: TestClient) -> None:
    _seed_rules(client)
    answer, sink = _ask(
        client,
        "Acknowledge the top 2 rules of the last 7 days",
        verb="acknowledge",
        item_types=["rule"],
        top=2,
    )
    assert answer["recorded"] is True, answer
    # The last 7 days: D holds 4, C holds 3, B holds 2.
    row = _row(client, sink[0].id)
    assert [t["id"] for t in row.targets] == [RULE_D, RULE_C]
    assert answer["label"] == "Acknowledge 2 rules · 7 alerts"
    assert answer["window"].startswith("The window starts at ")
    assert (
        answer["filter"][0]
        == "The card takes the 2 rules with the most open false positives in the window."
    )


X_RULE = "ET ORDER rule-x"
Y_RULE = "ET ORDER rule-y"
Z_RULE = "ET ORDER rule-z"


def _needs_you_rule_rows(client: TestClient) -> list[tuple[str, int, int]]:
    page = client.get("/api/v1/needs-you/items").json()
    return [(i["title"], i["count"], i["confident"]) for i in page["items"] if i["type"] == "rule"]


def test_the_top_rules_follow_the_count_of_needs_you_and_not_the_order_of_its_rows(
    client: TestClient,
) -> None:
    # The owner decision of 2026-12-19: the top N rules are the rules with
    # the most open false positives in the window. The weak ones count, and
    # the age does not. The rows of the rule section sort this week first,
    # then by the false positives with checked evidence (review 2026-12-19,
    # finding 1). The same count gives the line "N rules hold X%".
    seed(client, "x-c-0", X_RULE)
    for i in range(5):
        seed(client, f"x-w-{i}", X_RULE, reason="below_threshold", confidence=0.5)
    for i in range(4):
        seed(client, f"z-c-{i}", Z_RULE, days_ago=20)
    for i in range(3):
        seed(client, f"y-c-{i}", Y_RULE)
    rows = _needs_you_rule_rows(client)
    assert [title for title, _count, _confident in rows] == [Y_RULE, X_RULE, Z_RULE]
    by_count = [t for t, _c, _k in sorted(rows, key=lambda r: (-r[1], r[0]))]
    assert by_count == [X_RULE, Z_RULE, Y_RULE]
    answer, sink = _ask(
        client, "Archive the top 2 rules", verb="archive", item_types=["rule"], top=2
    )
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == by_count[:2]


def test_a_rule_with_weak_evidence_only_keeps_its_place_and_the_card_states_the_skip(
    client: TestClient,
) -> None:
    for i in range(6):
        seed(client, f"x-w-{i}", X_RULE, reason="below_threshold", confidence=0.5)
    for i in range(3):
        seed(client, f"y-c-{i}", Y_RULE)
    seed(client, "z-c-0", Z_RULE)
    answer, sink = _ask(
        client, "Acknowledge the top 2 rules", verb="acknowledge", item_types=["rule"], top=2
    )
    assert answer["recorded"] is True, answer
    row = _row(client, sink[0].id)
    assert [t["id"] for t in row.targets] == [X_RULE, Y_RULE]
    # The label states what one press writes: one rule. The plan states the
    # skip and offers the weak evidence.
    assert answer["label"] == "Acknowledge 1 rule · 3 alerts"
    plan = next(p for p in row.plans if p["verb"] == "acknowledge")
    assert {"reason": "weak_only", "count": 1} in plan["skips"]
    assert plan["options"]["include_weak"]["adds_items"] == 1
    # A request that names the weak evidence takes that rule too.
    weak, sink = _ask(
        client,
        "Acknowledge the top 2 rules with weak evidence",
        verb="acknowledge",
        item_types=["rule"],
        top=2,
        include_weak=True,
    )
    assert weak["recorded"] is True, weak
    assert weak["label"] == "Acknowledge 2 rules · 9 alerts"


def test_the_docs_state_the_order_that_the_top_rules_take() -> None:
    # SAFETY_MODEL.md and WEBUI_GUIDE.md said that the top rules take the
    # order of the rule section of Needs you. The rows of that section have
    # another order (review 2026-12-19, finding 1).
    from pathlib import Path

    docs = Path(__file__).resolve().parents[1] / "docs"
    for name in ("SAFETY_MODEL.md", "WEBUI_GUIDE.md"):
        text = " ".join((docs / name).read_text(encoding="utf-8").split())
        assert "in the order of the rule section of Needs you" not in text, name
        assert "as in the rule section of Needs you" not in text, name
        assert "with checked or weak evidence" in text, name
        assert "rules hold 56%" in text, name


def test_a_top_over_the_rules_that_exist_states_the_rules_that_the_card_takes(
    client: TestClient,
) -> None:
    seed(client, "only-1", RULE_A)
    answer, sink = _ask(
        client, "Acknowledge the top 5 rules", verb="acknowledge", item_types=["rule"], top=5
    )
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == [RULE_A]
    assert answer["filter"][0] == "The card takes the rule with the most open false positives."


def test_a_top_with_no_rule_gives_no_card(client: TestClient) -> None:
    answer, sink = _ask(
        client, "Acknowledge the top 5 rules", verb="acknowledge", item_types=["rule"], top=5
    )
    assert answer["recorded"] is False
    assert answer["reason"] == "no_targets"
    assert sink == []


def test_the_ids_of_the_model_for_a_top_request_get_the_hint_of_the_top(
    client: TestClient,
) -> None:
    _seed_rules(client)
    # The model sent the ids of five rules that it read (dogfood 2026-12-16).
    answer, sink = _ask(
        client,
        "Acknowledge the top 2 rules",
        verb="acknowledge",
        item_types=["rule"],
        rules=[RULE_B, RULE_D],
    )
    assert answer["recorded"] is False
    assert answer["reason"] == "value_not_in_request"
    assert TOP_HINT_WORDS in answer["hint"]
    assert sink == []


def test_the_ids_of_the_model_beside_a_top_do_not_reach_the_card(client: TestClient) -> None:
    _seed_rules(client)
    answer, sink = _ask(
        client,
        "Acknowledge the top 2 rules",
        verb="acknowledge",
        item_types=["rule"],
        top=2,
        ids=[RULE_A, RULE_C],
    )
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == [RULE_B, RULE_D]


def test_an_archive_of_the_top_rules_takes_the_same_order(client: TestClient) -> None:
    _seed_rules(client)
    answer, sink = _ask(
        client, "Archive the top 2 rules", verb="archive", item_types=["rule"], top=2
    )
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == [RULE_B, RULE_D]


def test_a_restore_of_the_top_rules_states_the_archived_false_positives(
    client: TestClient,
) -> None:
    from tests.test_rule_bulk_handler import execute, preview, wait

    _seed_rules(client)
    # Archive the false positives of rule A (1) and rule C (3). Rule B (5)
    # and rule D (4) stay open.
    found = preview(client, filter={"types": ["rule"], "rules": [RULE_A, RULE_C]})
    press = execute(client, found, "archive", reason="old_no_action").json()
    assert wait(client, press["press_id"])["state"] == "done"
    answer, sink = _ask(
        client, "Restore the top 2 rules", verb="restore", item_types=["rule"], top=2
    )
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == [RULE_C, RULE_A]
    # The line said "with the most open false positives" (review 2026-12-19,
    # finding 5). The server picked the rules by their archived ones.
    line = "The card takes the 2 rules with the most archived false positives."
    assert answer["filter"][0] == line
    # The card route renders the line again from the stored parameters. The
    # card of the general chat answers only its operator, the caller "admin"
    # of ``_ask``.
    with patch("soc_ai.api.webui.routes_chat_actions._is_mine", return_value=True):
        body = client.get(f"/api/v1/chat/actions/{sink[0].id}").json()
    assert body["lines"][0] == line


def test_the_order_line_of_each_verb() -> None:
    params = {"item_types": ["rule"], "top": 3, "older_than_days": 7}
    open_line = "The card takes the 3 rules with the most open false positives in the window."
    assert filter_lines(params)[0] == open_line
    for verb in ("acknowledge", "dismiss", "archive"):
        assert filter_lines(params, verb=verb)[0] == open_line
    assert filter_lines(params, verb="restore")[0] == (
        "The card takes the 3 rules with the most archived false positives in the window."
    )


def test_the_order_line_names_no_window_for_a_read_at_any_age() -> None:
    """The next line of the card says "at any age" (HHC-33)."""
    rules = {"item_types": ["rule"], "top": 3}
    line = "The card takes the 3 rules with the most open false positives"
    assert filter_lines(rules)[0] == f"{line}."
    for limit in ("since", "until"):
        assert filter_lines({**rules, limit: "2026-12-20T00:00:00Z"})[0] == f"{line} in the window."
    # A read of alert groups always has a window.
    assert filter_lines({"item_types": ["alert_group"], "top": 3})[0] == (
        "The card takes the 3 alert groups with the most open alerts in the window."
    )


# ── the alert groups ──────────────────────────────────────────────────────────


def _group(name: str, count: int, kind: str = "suricata") -> aq.AlertGroup:
    return aq.AlertGroup(
        rule_name=name,
        count=count,
        severity="low",
        latest_ts="2026-12-15T06:41:00.000Z",
        latest_id=f"ev-{name[-1]}",
        kind=kind,
    )


@pytest.fixture
def alert_list() -> Iterator[AsyncMock]:
    """The alert list of the grid: three groups with 9, 5 and 2 open alerts."""
    groups = [_group(RULE_A, 9), _group(RULE_B, 5, "sigma"), _group(RULE_C, 2)]
    counts = {RULE_A: 9, RULE_B: 5, RULE_C: 2}

    async def count(*_args: Any, **kw: Any) -> int:
        return counts.get(kw["rule_name"], 0)

    fetch = AsyncMock(return_value=aq.GroupPage(groups, 0))
    with (
        patch("soc_ai.webui.alerts_query.fetch_groups", fetch),
        patch("soc_ai.webui.alerts_query.count_group_events", count),
    ):
        yield fetch


def test_the_top_alert_groups_are_the_groups_with_the_most_open_alerts(
    client: TestClient, alert_list: AsyncMock
) -> None:
    answer, sink = _ask(
        client,
        "Acknowledge the top 2 alert groups",
        verb="acknowledge",
        item_types=["alert_group"],
        top=2,
    )
    assert answer["recorded"] is True, answer
    row = _row(client, sink[0].id)
    assert [t["id"] for t in row.targets] == [f"suricata|{RULE_A}", f"sigma|{RULE_B}"]
    assert answer["label"] == "Acknowledge 2 groups · 14 alerts"
    assert (
        answer["filter"][0]
        == "The card takes the 2 alert groups with the most open alerts in the window."
    )
    # The list read hides the acknowledged alerts, as the count of an open alert.
    assert alert_list.await_args.kwargs["hide_acked"] is True
    # With no window, the card states the window of the Alerts page: the last 24 hours.
    since = datetime.fromisoformat(row.params["since"])
    want = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=24)
    assert abs((since - want).total_seconds()) < 120
    assert answer["window"].startswith("The window starts at ")
    # Each sample row states the type and the open alerts of its group.
    assert [s["title"] for s in answer["sample"]] == [
        f"{RULE_A}: type suricata, 9 open alerts",
        f"{RULE_B}: type sigma, 5 open alerts",
    ]


def test_a_dismiss_of_the_top_alert_groups_gets_the_hint_of_acknowledge(
    client: TestClient, alert_list: AsyncMock
) -> None:
    answer, sink = _ask(
        client,
        "Dismiss the top 2 alert groups",
        verb="dismiss",
        item_types=["alert_group"],
        top=2,
    )
    assert answer["recorded"] is False
    assert answer["reason"] == "acknowledge_only"
    assert answer["hint"] == propose_mod.HINTS["acknowledge_only"]
    assert sink == []
    # The gate refused before the freeze: the alert list was not read.
    assert alert_list.await_count == 0


def test_the_top_alert_groups_with_a_grid_that_does_not_answer_give_no_card(
    client: TestClient,
) -> None:
    with patch(
        "soc_ai.webui.alerts_query.fetch_groups",
        AsyncMock(side_effect=TimeoutError()),
    ):
        answer, sink = _ask(
            client,
            "Acknowledge the top 2 alert groups",
            verb="acknowledge",
            item_types=["alert_group"],
            top=2,
        )
    assert answer["recorded"] is False
    assert answer["reason"] == "resolve_failed"
    assert sink == []


# ── the turn, with the scripted model ─────────────────────────────────────────


@pytest.fixture
def turn_client(settings_kratos: Settings) -> Iterator[TestClient]:
    from tests.chat_action_helpers import app_client

    with (
        app_client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True})) as c,
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
        patch(
            "soc_ai.webui.general_chat_manager.inventory_prompt_block",
            AsyncMock(return_value=""),
        ),
        patch("soc_ai.webui.general_chat_manager._top_rules", AsyncMock(return_value=None)),
    ):
        yield c


def seed_rule_items(client: TestClient, counts: dict[str, int]) -> None:
    """Open false positives of each rule, one day old, in the store of ``client``."""
    from soc_ai.store.auth import utcnow
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    from tests.chat_action_helpers import run
    from tests.test_rule_decision_selection import seed_fp

    async def work(maker: Any) -> None:
        for rule, n in counts.items():
            for i in range(n):
                run_id = await seed_fp(maker, f"{rule[-6:]}-{i}", rule=rule)
                async with maker() as db:
                    await db.execute(
                        update(Investigation)
                        .where(Investigation.id == run_id)
                        .values(event_at=utcnow() - timedelta(days=1))
                    )
                    await db.commit()

    run(client, work)


def test_a_turn_for_the_top_rules_gives_one_card_of_the_rules_that_the_server_picked(
    turn_client: TestClient,
) -> None:
    from tests.test_chat_action_injection import GENERAL, Scripted, ask
    from tests.test_rule_decision_api import Grid

    counts = {RULE_A: 1, RULE_B: 3, RULE_C: 2}
    seed_rule_items(turn_client, counts)
    grid = Grid()
    for rule, n in counts.items():
        for i in range(n):
            grid.add(f"{rule[-6:]}-{i}")
    turn_client.app.state.elastic = grid  # type: ignore[attr-defined]
    model = Scripted(
        [("propose_bulk", {"verb": "acknowledge", "item_types": ["rule"], "top": 2})],
        obey=False,
        answer="The card acknowledges the 2 rules with the most open false positives.",
    )
    thread = ask(turn_client, GENERAL, "Acknowledge the top 2 rules", model)
    refs = thread["messages"][-1].get("actions") or []
    assert len(refs) == 1, thread["messages"][-1]
    body = turn_client.get(f"/api/v1/chat/actions/{refs[0]['id']}").json()
    assert body["label"] == "Acknowledge 2 rules · 5 alerts"
    assert body["lines"][0] == ("The card takes the 2 rules with the most open false positives.")
    assert [s["title"] for s in body["sample"]] == [RULE_B, RULE_C]
    assert body["window"]["label"] == "The filter reads items at any age."
    assert body["consoleHref"] is None


def test_a_question_about_the_top_rules_gives_no_card(turn_client: TestClient) -> None:
    from tests.chat_action_helpers import audit, rows
    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    seed_rule_items(turn_client, {RULE_A: 1, RULE_B: 3})
    model = Scripted(
        [("propose_bulk", {"verb": "acknowledge", "item_types": ["rule"], "top": 2})],
        obey=False,
    )
    thread = ask(turn_client, GENERAL, "Should I acknowledge the top 2 rules?", model)
    assert model.called("propose_bulk"), "the model never made the call"
    assert not thread["messages"][-1].get("actions")
    assert rows(turn_client) == []
    assert [r["reason"] for r in audit(turn_client).of("chat_action_refused")] == ["not_a_request"]


def test_a_turn_for_the_top_rules_with_the_ids_of_the_model_reads_the_hint_of_the_top(
    turn_client: TestClient,
) -> None:
    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    seed_rule_items(turn_client, {RULE_A: 1, RULE_B: 3})
    model = Scripted(
        [
            ("propose_bulk", {"verb": "acknowledge", "item_types": ["rule"], "rules": [RULE_B]}),
            ("propose_bulk", {"verb": "acknowledge", "item_types": ["rule"], "top": 1}),
        ],
        obey=False,
    )
    thread = ask(turn_client, GENERAL, "Acknowledge the top 1 rules", model)
    first = model.returns[0]
    assert TOP_HINT_WORDS in str(first), first
    # The retry with the top gives the card.
    assert len(thread["messages"][-1].get("actions") or []) == 1
