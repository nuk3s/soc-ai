"""The plan fields of the integration of wave 2 of the bulk plan (2026-12-15).

* ``alerts_total``: an Acknowledge that the alert cap cuts states the alerts
  that matched before the cap, so the label reads "2,000 of 2,400 alerts".
* ``high_alerts``: the alerts of a rule Acknowledge with the hold reason
  ``high_stakes``. The chat card states them in its warning.
* A rule plan under a window offers ``standing`` off, with the sentence of
  the reason, and a press with the option on makes no standing decision.
* The chat catalog states the same label and the same count as the bar.

Each claim has a negative control in this module. The grid and the Security
Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.models import RuleDecision
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers import rule as rule_handler
from soc_ai.webui.bulk_verbs import ItemResult, Plan, Target
from soc_ai.webui.chat_actions import catalog_bulk
from sqlalchemy import select

from tests.chat_action_helpers import app_client, bulk_call, card
from tests.test_rule_bulk_handler import (
    RULES,
    WRITE_PATH,
    execute,
    plan_of,
    preview,
    rules_filter,
    seed,
    wait,
    writer,
)
from tests.test_rule_decision_api import _client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


# ── the rule plan ────────────────────────────────────────────────────────────


def test_a_plan_over_the_alert_cap_states_the_alerts_before_the_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n in range(4):
        seed(client, f"cap-{n}", RULES[0])
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["alerts_total"]) == (1, 3, 4)


def test_control_a_plan_under_the_cap_states_no_total(client: TestClient) -> None:
    for n in range(2):
        seed(client, f"small-{n}", RULES[0])
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["alerts"], plan["alerts_total"]) == (2, None)


def test_a_rule_plan_counts_the_high_stakes_alerts(client: TestClient) -> None:
    seed(client, "hi-1", RULES[0])  # The seed holds the reason high_stakes.
    seed(client, "hi-2", RULES[1])
    seed(client, "off-1", RULES[1], reason="auto_ack_off")
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["alerts"] == 3
    assert plan["high_alerts"] == 2


def test_control_a_rule_plan_with_no_high_stakes_alert_counts_zero(client: TestClient) -> None:
    seed(client, "off-1", RULES[0], reason="auto_ack_off")
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["high_alerts"] == 0


def test_a_cut_rule_counts_at_most_the_part_it_takes(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n in range(4):
        seed(client, f"hi-{n}", RULES[0])
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["high_alerts"] == 3


def test_a_window_offers_standing_off_with_its_sentence(client: TestClient) -> None:
    seed(client, "old-1", RULES[0], days_ago=40)
    answer = preview(client, **rules_filter(older_than_days=30))
    plan = plan_of(answer, "acknowledge")
    assert plan["options"]["standing"] == {"disabled": rule_handler.STANDING_NEEDS_ALL}
    # A press that sends the option on anyway makes a one-time acknowledge.
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(
            client,
            execute(client, answer, "acknowledge", options={"standing": True}).json()["press_id"],
        )
    assert press["done"] == 1

    async def kinds(maker: Any) -> list[str]:
        async with maker() as db:
            return list((await db.scalars(select(RuleDecision.decision))).all())

    made = asyncio.run(kinds(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    assert made == ["acknowledge"]


def test_control_no_window_offers_standing_on(client: TestClient) -> None:
    seed(client, "all-1", RULES[0], days_ago=40)
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["options"]["standing"] == {}


# ── the merge of the plans of a preview ───────────────────────────────────────


def test_the_merge_sums_the_totals_and_the_high_alerts() -> None:
    cut = Plan(verb="acknowledge", applies=1, alerts=2000, alerts_total=2400, high_alerts=5)
    whole = Plan(verb="acknowledge", applies=2, alerts=30, high_alerts=None)
    merged = bulk_verbs._merge([cut, whole], "acknowledge", 0)
    assert merged is not None
    assert (merged.alerts, merged.alerts_total, merged.high_alerts) == (2030, 2430, 5)


def test_control_a_merge_with_no_cut_states_no_total() -> None:
    merged = bulk_verbs._merge([Plan(verb="acknowledge", applies=1, alerts=10)], "acknowledge", 0)
    assert merged is not None
    assert (merged.alerts_total, merged.high_alerts) == (None, None)


# ── the chat catalog states what the bar states ───────────────────────────────


def test_the_chat_label_states_the_part_of_the_cap() -> None:
    plan = {"applies": 1, "alerts": 2000, "alerts_total": 2400, "alerts_known": True}
    label = catalog_bulk.bulk_label(
        "acknowledge", plan, by_type={"rule": 1}, total=None, count=None, options={}
    )
    assert label == "Acknowledge 1 rule · 2,000 of 2,400 alerts"


def test_control_the_chat_label_under_the_cap_states_one_count() -> None:
    plan = {"applies": 2, "alerts": 40, "alerts_total": None, "alerts_known": True}
    label = catalog_bulk.bulk_label(
        "acknowledge", plan, by_type={"rule": 2}, total=None, count=None, options={}
    )
    assert label == "Acknowledge 2 rules · 40 alerts"


def test_the_chat_label_states_the_cap_of_one_press() -> None:
    """Dogfood 2026-12-16: the press took 200 of 463 and the label did not say so."""
    plan = {
        "applies": 200,
        "alerts": 200,
        "alerts_known": True,
        "skips": [
            {"reason": "nothing_to_acknowledge", "count": 110},
            {"reason": "over_cap", "count": 263},
        ],
    }
    by_type = {"investigation": 573}
    label = catalog_bulk.bulk_label(
        "acknowledge", plan, by_type=by_type, total=573, count=573, options={}
    )
    assert label == "Acknowledge 200 of 463 investigations · 200 alerts"
    line = catalog_bulk.effect_line("acknowledge", plan, 200, by_type=by_type)
    assert line == (
        "This writes the acknowledge to Security Onion. No undo exists. Press again for the rest."
    )
    # NEGATIVE CONTROL: no over_cap skip, one count and no second press.
    under = {**plan, "skips": [{"reason": "nothing_to_acknowledge", "count": 110}]}
    assert catalog_bulk.bulk_label(
        "acknowledge", under, by_type=by_type, total=310, count=310, options={}
    ) == ("Acknowledge 200 investigations · 200 alerts")
    assert "Press again" not in catalog_bulk.effect_line("acknowledge", under, 200, by_type)


def test_the_chat_effect_line_states_the_false_positives_on_true_positive_machines() -> None:
    """The card states the sentence of the bar (dogfood 2026-12-16)."""
    plan = {"applies": 33, "alerts": 384, "alerts_known": True, "on_true_positive": 3}
    line = catalog_bulk.effect_line("acknowledge", plan, 33, by_type={"rule": 33})
    assert line.endswith(
        "3 false positives with checked evidence are on the machines of a true positive. "
        "This button leaves them out."
    )
    # NEGATIVE CONTROL: none on those machines.
    plan["on_true_positive"] = 0
    assert "true positive" not in catalog_bulk.effect_line("acknowledge", plan, 33, {"rule": 33})


def test_a_disabled_option_adds_nothing_in_the_chat_count() -> None:
    plan = {
        "applies": 5,
        "alerts": 40,
        "options": {"include_weak": {"adds_items": 1, "adds_alerts": 9, "disabled": "No."}},
    }
    assert catalog_bulk.plan_count(plan, {"include_weak": True}) == (5, 40)
    plan["options"] = {"include_weak": {"adds_items": 1, "adds_alerts": 9}}
    assert catalog_bulk.plan_count(plan, {"include_weak": True}) == (6, 49)


def test_the_chat_effect_line_states_the_cap_of_the_inherited_alerts() -> None:
    plan = {"applies": 2, "alerts": 40, "alerts_known": True}
    line = catalog_bulk.effect_line("acknowledge", plan, 2, by_type={"rule": 2})
    assert line.endswith(catalog_bulk.RULE_ACK_CAP_LINE)
    assert catalog_bulk.RULE_ACK_CAP_LINE == (
        "The count includes the alerts that inherit the verdict of a rule, up to 2,000 alerts."
    )
    other = catalog_bulk.effect_line("acknowledge", plan, 2, by_type={"campaign": 2})
    assert catalog_bulk.RULE_ACK_CAP_LINE not in other


def test_the_chat_effect_line_states_no_known_count_when_the_grid_did_not_answer() -> None:
    """The count of the store holds no inherited alert, so the line cannot say that it does."""
    plan = {"applies": 2, "alerts": 40, "alerts_known": False}
    line = catalog_bulk.effect_line("acknowledge", plan, 2, by_type={"rule": 2})
    assert "The alert count is not known." in line
    assert catalog_bulk.RULE_ACK_CAP_LINE not in line
    assert line.endswith(catalog_bulk.RULE_ACK_CAP_UNKNOWN_LINE)


def test_the_chat_names_a_rule_on_the_machines_of_a_true_positive() -> None:
    plan = {"skips": [{"reason": "on_true_positive", "count": 1}]}
    assert (
        "1 has each open false positive that the press can take on the machines of a true positive"
        in catalog_bulk.none_applies("acknowledge", 1, {"rule": 1}, plan)
    )


def test_the_chat_effect_line_states_the_effect_of_each_type() -> None:
    """The chat card states the effect of the type, as ``bulkEffectLine`` does."""
    plan: dict[str, Any] = {"alerts_known": True}
    line = catalog_bulk.effect_line
    assert line("dismiss", plan, 3, by_type={"notification": 3}) == (
        "Hides 3 notifications for you. Writes nothing to Security Onion."
    )
    assert line("archive", plan, 3, by_type={"hunt": 3}) == (
        "Takes 3 items out of the lists. Writes nothing to Security Onion."
    )
    assert line("restore", plan, 3, by_type={"hunt": 3}) == (
        "Puts 3 items back in the lists. Writes nothing to Security Onion."
    )
    # NEGATIVE CONTROL: the types of Needs you keep Needs you.
    assert line("archive", plan, 3, by_type={"investigation": 3}) == (
        "Takes 3 items out of the lists. Those that wait leave Needs you too. "
        "Writes nothing to Security Onion."
    )
    # A record that did not wait does not go to Needs you with a Restore.
    assert line("restore", plan, 3, by_type={"investigation": 3}) == (
        "Puts 3 items back in the lists. Those that wait come back to Needs you too. "
        "Writes nothing to Security Onion."
    )
    assert line("restore", plan, 1, by_type={"campaign": 1}) == (
        "Puts 1 item back in the lists. If it waits, it comes back to Needs you too. "
        "Writes nothing to Security Onion."
    )
    # A Dismiss states the effect of its type (dogfood 2026-12-15).
    assert line("dismiss", plan, 3, by_type={"lead": 3}).startswith("Sets 3 leads to dismissed")


# ── the warning of a bulk card ───────────────────────────────────────────────


class _HighGroups:
    """Two alert groups whose plan holds 3 alerts with the hold reason high stakes."""

    item_type = "alert_group"

    def __init__(self, high: int | None, known: bool = True) -> None:
        self.high = high
        self.known = known

    async def resolve(self, state: Any, flt: Any, ids: Any) -> list[Target]:
        return [Target("alert_group", f"g{n}", None, f"ET GROUP {n}", None) for n in range(2)]

    async def plan(self, state: Any, verb: str, targets: list[Target], flt: Any) -> Plan | None:
        if verb != "acknowledge":
            return None
        return Plan(
            verb="acknowledge",
            applies=len(targets),
            alerts=120,
            high_alerts=self.high,
            high_alerts_known=self.known,
            writes_so=True,
            can_undo=False,
        )

    async def apply(self, ctx: Any, verb: Any, targets: Any) -> AsyncIterator[ItemResult]:
        for target in targets:
            yield ItemResult(target.type, target.id, "done")

    async def undo(self, ctx: Any, verb: Any, done: Any) -> AsyncIterator[ItemResult]:
        for item in done:
            yield item


@pytest.fixture
def chat(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _warning(chat: TestClient, high: int | None, known: bool = True) -> str | None:
    # The real handler goes back after the test. An unregister left the type
    # with no handler, and each later test of the worker that pressed an
    # alert group failed.
    real = bulk_verbs.handler_for("alert_group")
    bulk_verbs.register(_HighGroups(high, known))  # type: ignore[arg-type]
    try:
        ref = card(
            chat,
            "Acknowledge all alert groups older than 30 days",
            bulk_call(verb="acknowledge", item_types=["alert_group"]),
        )
        res = chat.get(f"/api/v1/chat/actions/{ref['id']}")
    finally:
        if real is not None:
            bulk_verbs.register(real)
        else:
            bulk_verbs.unregister("alert_group")
    assert res.status_code == 200, res.text
    found: str | None = res.json()["warning"]
    return found


def test_a_bulk_card_states_the_high_stakes_alerts_of_its_plan(chat: TestClient) -> None:
    assert _warning(chat, 3) == (
        "This writes to Security Onion. No undo exists. 3 alerts are high or critical, "
        "or malware or exploit alerts."
    )


def test_a_bulk_card_gives_no_number_when_the_high_alerts_are_not_known(chat: TestClient) -> None:
    assert _warning(chat, 1, known=False) == (
        "This writes to Security Onion. No undo exists. The selection holds high or critical "
        "alerts, or malware or exploit alerts. Their count is not known."
    )


def test_control_a_bulk_card_with_no_high_stakes_alert_states_the_warning_alone(
    chat: TestClient,
) -> None:
    assert _warning(chat, 0) == "This writes to Security Onion. No undo exists."


# ── the cause of a stopped acknowledge (lane C, edit 5) ───────────────────────


def _overlapping_writes(causes: dict[str, str], calls: list[str] | None = None) -> Any:
    """A write path that yields once in each write, each write with its cause."""
    from soc_ai.tools import write_exec

    async def write(tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        if calls is not None:
            calls.append(args["alert_id"])
        # Each write yields once. Before round 2, every write of the first
        # wave was in flight before any of them failed.
        await asyncio.sleep(0)
        cause = causes.get(args["alert_id"])
        if cause is None:
            return {"ok": True}, None
        return None, write_exec.WriteError(f"stopped by {cause}", cause, refused=True)

    return write


def _bounded(causes: dict[str, str], ids: list[str], calls: list[str] | None = None) -> Any:
    from soc_ai.tools import write_exec
    from soc_ai.webui import bulk_writes

    class _State:
        auth = None
        settings = None
        audit = None

    state = _State()
    with (
        patch.object(write_exec, "execute_write_tool", _overlapping_writes(causes, calls)),
        patch.object(write_exec, "grid_write_record", lambda _state: write_exec.GridWriteRecord()),
    ):
        return asyncio.run(bulk_writes.ack_bounded(state, ids, session_id="t", user="tester"))


def test_the_cause_that_stopped_the_writes_stands_and_no_write_follows_it() -> None:
    """The intent of the old test ``test_the_audit_cause_wins_over_a_grid_cause_in_flight``.

    The old fan-out had up to eight writes in flight. When they met both
    causes, the answer named ``audit``, because a write that the audit trail
    stopped never reached Security Onion and the operator fixes the audit
    trail first. A later grid cause must never hide it. Round 2 writes one
    alert at a time and stops at the first such failure (the range,
    2026-12-18), so no write is in flight when a cause lands. The cause of the
    stop is the cause of the write that stopped it, no write follows it, and
    no later cause can replace it.
    """
    calls: list[str] = []
    report = _bounded({"a1": "audit", "a2": "grid"}, ["a1", "a2"], calls)
    assert report.cause == "audit"
    assert calls == ["a1"]
    assert report.held_back == ["a2"]
    calls = []
    report = _bounded({"a1": "grid", "a2": "audit"}, ["a1", "a2"], calls)
    assert report.cause == "grid"
    assert calls == ["a1"]
    assert report.held_back == ["a2"]


def test_control_a_grid_cause_alone_names_the_grid() -> None:
    report = _bounded({"a1": "grid", "a2": "grid"}, ["a1", "a2"])
    assert report.cause == "grid"
