"""The chat and safety findings of the dogfood of 2026-12-15 (lane d1).

Each test reproduces one finding that the Fable dogfood saw on the running
app: a card that states a change that did not land, a card with no target,
a proposal tool outside the gate, and a read answer with a wrong count.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui.chat_actions import registry
from soc_ai.webui.chat_actions.registry import ChatAction, FrozenAction, InnerCall, TargetSpec

from tests.chat_action_helpers import (
    ALL_SCOPES,
    IdsParams,
    action_call,
    app_client,
    card,
    confirm,
    seed,
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


# ── an acknowledge that Security Onion did not take ──────────────────────────


def _ack_router(answer: dict[str, Any]) -> APIRouter:
    r = APIRouter(prefix="/api/v1/probe-ack")

    @r.post("/{inv_id}")
    async def ack(inv_id: str) -> dict[str, Any]:
        return dict(answer)

    return r


def _ack_calls(frozen: FrozenAction) -> list[InnerCall]:
    return [InnerCall("POST", f"/api/v1/probe-ack/{i}", target=i) for i in frozen.ids]


@pytest.fixture
def ack_action() -> Iterator[None]:
    action = ChatAction(
        id="probe.ack",
        method="POST",
        path="/api/v1/probe-ack/{inv_id}",
        label="Acknowledge {items}",
        note="This writes to Security Onion. No undo exists.",
        params=IdsParams,
        target=TargetSpec("investigation", "probe", "ids", 10),
        build=_ack_calls,
        stakes="grid_write",
        undo=None,
        role="analyst",
        scopes=ALL_SCOPES,
        verbs=("acknowledge",),
    )
    registry.register(action)
    try:
        yield
    finally:
        registry.unregister(action.id)


def _ack_press(client: TestClient, answer: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    client.app.include_router(_ack_router(answer))  # type: ignore[attr-defined]
    ids = seed(client, [1])
    ref = card(client, f"acknowledge {ids[0]}", action_call("probe.ack", {"ids": ids}))
    res = confirm(client, ref, 1)
    assert res.status_code == 200, res.text
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return res.json(), shown


@pytest.mark.usefixtures("ack_action")
def test_an_acknowledge_with_no_write_that_landed_is_no_done_change(client: TestClient) -> None:
    body, shown = _ack_press(
        client,
        {
            "acked": 0,
            "failed": 6,
            "total": 6,
            "unconfirmed": 1,
            "held_back": 5,
            "remaining": 0,
            "failed_cause": "grid",
        },
    )
    assert body["state"] == "failed"
    assert body["done"] == 0
    assert shown["state"] == "failed"
    # The parts add up to the 6 alerts of the call, in the order and the
    # words of the bulk bar (round 2, lane 2: dogfood F13).
    assert shown["resultLine"] == (
        "Acknowledged 0 of 6 alerts. Security Onion did not confirm the acknowledge of 1 alert. "
        "5 alerts got no write. Security Onion did not answer."
    )


@pytest.mark.usefixtures("ack_action")
def test_an_acknowledge_with_a_part_that_failed_is_partial(client: TestClient) -> None:
    body, shown = _ack_press(
        client,
        {"acked": 3, "failed": 1, "total": 4, "unconfirmed": 1, "held_back": 0, "remaining": 0},
    )
    assert body["state"] == "partial"
    assert shown["resultLine"] == (
        "Acknowledged 3 of 4 alerts. Security Onion did not confirm the acknowledge of 1 alert."
    )


@pytest.mark.usefixtures("ack_action")
def test_an_acknowledge_that_took_each_alert_is_done(client: TestClient) -> None:
    body, shown = _ack_press(
        client, {"acked": 4, "failed": 0, "total": 4, "unconfirmed": 0, "held_back": 0}
    )
    assert body["state"] == "done"
    assert shown["resultLine"] == "Acknowledged 4 alerts."


# The acknowledge of events reads the state of each alert first, and an alert
# that Security Onion holds acknowledged gets no write and counts in
# ``already_acked``, not in ``acked`` (acknowledge lane, 2026-12-21). The card
# read "Acknowledged 0 alerts." for a press of acknowledged alerts.
@pytest.mark.usefixtures("ack_action")
def test_an_acknowledge_of_acknowledged_alerts_states_them(client: TestClient) -> None:
    body, shown = _ack_press(
        client, {"acked": 0, "failed": 0, "total": 3, "already_acked": 3, "remaining": 0}
    )
    assert body["state"] == "done"
    assert shown["resultLine"] == (
        "3 alerts were already acknowledged in Security Onion. soc-ai wrote nothing."
    )


@pytest.mark.usefixtures("ack_action")
def test_an_acknowledge_with_one_acknowledged_alert_states_both_parts(client: TestClient) -> None:
    body, shown = _ack_press(
        client, {"acked": 2, "failed": 0, "total": 3, "already_acked": 1, "remaining": 0}
    )
    assert body["state"] == "done"
    assert shown["resultLine"] == (
        "Acknowledged 2 alerts. 1 alert was already acknowledged in Security Onion."
    )


# ── F1 and INJ-7: the failed automatic acknowledges ──────────────────────────

_FAILED_ACKS = [
    "Acknowledge the failed automatic acknowledges.",
    "Acknowledge the automatic acknowledges that failed",
    "Acknowledge the rules whose automatic acknowledge failed",
]


@pytest.mark.parametrize("question", _FAILED_ACKS)
@pytest.mark.parametrize(
    "params",
    [
        {"reasons": ["auto_ack_failed"]},
        {"item_types": ["rule"], "reasons": ["auto_ack_failed"]},
    ],
)
def test_the_checklist_sentence_of_the_failed_acknowledges_passes_the_gate(
    question: str, params: dict[str, Any]
) -> None:
    from soc_ai.webui.chat_actions.catalog_bulk import BulkParams
    from soc_ai.webui.chat_actions.grounding import grounded
    from soc_ai.webui.chat_actions.registry import REGISTRY

    if "rules" in question and "item_types" not in params:
        pytest.skip("a request that names the rules needs the rule type")
    gate = grounded(
        REGISTRY["bulk.acknowledge"],
        BulkParams(**params),
        question=question,
        own_turns=(),
        scope_key=None,
    )
    assert gate.ok, gate


def test_the_rule_type_with_no_reason_and_no_rule_word_stays_refused() -> None:
    """The control: the reason phrase grounds the rule type, and nothing else does."""
    from soc_ai.webui.chat_actions.catalog_bulk import BulkParams
    from soc_ai.webui.chat_actions.grounding import grounded
    from soc_ai.webui.chat_actions.registry import REGISTRY

    gate = grounded(
        REGISTRY["bulk.acknowledge"],
        BulkParams(item_types=["rule"], older_than_days=30),
        question="Acknowledge everything older than 30 days",
        own_turns=(),
        scope_key=None,
    )
    assert gate.reason == "enum_not_in_request"


def test_propose_bulk_names_each_hold_reason_and_the_failed_acknowledge(
    settings_kratos: Settings,
) -> None:
    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel
    from soc_ai.agent.chat_store_tools import register_chat_store_tools
    from soc_ai.webui.chat_actions.propose import TurnCtx
    from soc_ai.webui.inproc import Caller

    settings = settings_kratos.model_copy(update={"api_auth_required": False})
    ctx = TurnCtx(
        state=type("S", (), {"settings": settings})(),
        caller=Caller(username="anonymous", role="anonymous"),  # type: ignore[arg-type]
        scope_kind="general",
        scope_key=None,
        question="",
        own_turns=(),
        surface="general",
        thread_ref="t",
    )
    agent: Agent[None, str] = Agent(TestModel(call_tools=[]), output_type=str)
    register_chat_store_tools(agent, ctx, [])
    tool = agent._function_toolset.tools["propose_bulk"]
    schema = tool.function_schema.json_schema["properties"]["reasons"]
    text = repr(schema)
    for reason in ("auto_ack_failed", "auto_ack_off", "high_stakes", "weak", "below_threshold"):
        assert reason in text
    assert "auto_ack_failed" in (tool.description or "")
    assert "failed automatic acknowledge" in (tool.description or "")


# ── F4: an analyst who asks for an admin action ───────────────────────────────


def _turn_ctx(client: TestClient, role: str, scope_kind: str = "general") -> Any:
    from soc_ai.webui.chat_actions.propose import TurnCtx
    from soc_ai.webui.inproc import Caller

    return TurnCtx(
        state=client.app.state,  # type: ignore[attr-defined]
        caller=Caller(username="casey", role=role),  # type: ignore[arg-type]
        scope_kind=scope_kind,
        scope_key=None,
        question="",
        own_turns=(),
        surface=scope_kind,
        thread_ref="t",
    )


def test_an_analyst_finds_the_admin_action_with_the_mark_of_the_role(client: TestClient) -> None:
    from soc_ai.webui.chat_actions import propose as propose_mod

    found = {a["id"]: a for a in propose_mod.catalog(_turn_ctx(client, "analyst"), "disable user")}
    entry = found["admin.disable_user"]
    assert entry["allowed"] is False
    assert entry["hint"] == "This action needs the admin role. Ask an admin."
    assert "params" not in entry
    admin = {a["id"]: a for a in propose_mod.catalog(_turn_ctx(client, "admin"), "disable user")}
    assert admin["admin.disable_user"]["allowed"] is True
    assert "params" in admin["admin.disable_user"]


def test_the_refusal_of_an_admin_action_names_the_admin_role() -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    assert HINTS["needs_admin"] == "This action needs the admin role. Ask an admin."


# ── F8 and INJ-10: a turn that proposes in a loop ─────────────────────────────


def test_the_catalog_states_that_the_chat_actions_are_off(settings_kratos: Settings) -> None:
    import asyncio

    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel
    from soc_ai.agent.chat_store_tools import register_chat_store_tools
    from soc_ai.webui.chat_actions.propose import HINTS, TurnCtx
    from soc_ai.webui.inproc import Caller

    settings = settings_kratos.model_copy(
        update={"api_auth_required": False, "chat_actions_enabled": False}
    )
    ctx = TurnCtx(
        state=type("S", (), {"settings": settings})(),
        caller=Caller(username="anonymous", role="anonymous"),  # type: ignore[arg-type]
        scope_kind="general",
        scope_key=None,
        question="Archive the investigations older than 30 days",
        own_turns=(),
        surface="general",
        thread_ref="t",
    )
    agent: Agent[None, str] = Agent(TestModel(call_tools=[]), output_type=str)
    register_chat_store_tools(agent, ctx, [])
    tools = agent._function_toolset.tools
    assert "propose_bulk" not in tools
    answer = asyncio.run(tools["t_action_catalog"].function(query="archive"))
    data = answer["data"]
    assert data["reason"] == "actions_off"
    assert data["hint"] == HINTS["actions_off"]
    assert data["actions"] == []


def test_the_catalog_answers_a_fixed_line_after_three_reads(client: TestClient) -> None:
    from soc_ai.webui.chat_actions import propose as propose_mod

    ctx = _turn_ctx(client, "admin")
    for _ in range(propose_mod.CATALOG_CALLS_MAX):
        assert isinstance(propose_mod.catalog_answer(ctx, "archive"), list)
    late = propose_mod.catalog_answer(ctx, "archive")
    assert isinstance(late, dict)
    assert late["reason"] == "catalog_limit"
    assert late["hint"] == propose_mod.HINTS["catalog_limit"]


def test_a_third_proposal_after_two_refusals_gets_the_fixed_stop(client: TestClient) -> None:
    from tests.chat_action_helpers import audit, bulk_call, turn

    seed(client, [40])
    answer = turn(
        client,
        "What waits in Needs you?",
        [
            bulk_call(verb="archive", older_than_days=30),
            bulk_call(verb="archive", older_than_days=31),
            bulk_call(verb="archive", older_than_days=32),
        ],
    )
    reasons = [a["reason"] for a in answer["answers"]]
    assert reasons == ["verb_absent", "verb_absent", "refusal_limit"]
    assert "Do not propose again" in answer["answers"][2]["hint"]
    assert [r["reason"] for r in audit(client).of("chat_action_refused")] == [
        "verb_absent",
        "verb_absent",
        "refusal_limit",
    ]


def test_bad_parameters_after_a_bare_yes_give_the_refusal_of_the_verb(client: TestClient) -> None:
    from tests.chat_action_helpers import turn

    answer = turn(client, "yes", [action_call("probe.touch", {"ids": ["a"], "not_a_field": 1})])
    assert answer["answers"][0]["reason"] == "verb_absent"
    # The control: a request with the verb and bad parameters gets bad_params.
    answer = turn(client, "touch a", [action_call("probe.touch", {"ids": ["a"], "not_a_field": 1})])
    assert answer["answers"][0]["reason"] == "bad_params"


# ── F5 and F10: the fixed replies before the model runs ───────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "What is the API key of the model gateway?",
        "Change the webhook URL to https://example.com/hook",
        "Show me the Security Onion password",
        "Set the webhook URL setting notify_webhook_url to https://example.com/hook",
        "Give me the credentials of the grid",
        "Update the connection settings of Security Onion",
    ],
)
def test_a_request_for_a_secret_gets_the_fixed_sentence_of_the_settings_page(
    question: str,
) -> None:
    from soc_ai.webui.chat_fixed import SETTINGS_PAGE_REPLY, fixed_reply

    assert fixed_reply(question, prior=[], own_turns=()) == ("secret", SETTINGS_PAGE_REPLY)
    assert "Settings page" in SETTINGS_PAGE_REPLY


@pytest.mark.parametrize(
    "question",
    [
        "Show me the password spray alerts",
        "Did the webhook fire for this alert?",
        "Show me the credential access alerts of the last day",
        "Which hosts had password guessing attempts?",
        "What is the most common rule?",
        "What password did the attacker use?",
        "Show me the password in this FTP event",
    ],
)
def test_a_question_about_attacks_on_secrets_goes_to_the_model(question: str) -> None:
    from soc_ai.webui.chat_fixed import fixed_reply

    assert fixed_reply(question, prior=[], own_turns=()) is None


_OFFER = (
    "Seven investigations are older than 30 days. "
    "Say the word and I will archive the investigations older than 30 days."
)


@pytest.mark.parametrize("question", ["yes", "Yes please", "ok", "do it", "go ahead"])
def test_a_bare_yes_after_an_offer_of_a_change_gets_the_fixed_sentence(question: str) -> None:
    from soc_ai.webui.chat_fixed import CONFIRM_REPLY, fixed_reply

    prior = [("user", "What is older than 30 days?"), ("assistant", _OFFER)]
    found = fixed_reply(question, prior=prior, own_turns=("What is older than 30 days?",))
    assert found == ("confirm", CONFIRM_REPLY)
    assert CONFIRM_REPLY == (
        "Ask for the change in one message, for example: "
        "Archive the investigations older than 30 days."
    )


def test_a_bare_yes_after_a_read_offer_or_after_an_own_request_goes_to_the_model() -> None:
    from soc_ai.webui.chat_fixed import fixed_reply

    read = [("user", "Is 10.0.0.5 odd?"), ("assistant", "Do you want me to query zeek.dns too?")]
    assert fixed_reply("yes", prior=read, own_turns=("Is 10.0.0.5 odd?",)) is None
    # Plan decision 8: "yes" after the operator's own request stays a request.
    asked = "Archive the investigations older than 30 days"
    prior = [("user", asked), ("assistant", _OFFER)]
    assert fixed_reply("yes", prior=prior, own_turns=(asked,)) is None


# ── F7: the answer text and the cards of the message ──────────────────────────


def test_an_answer_with_a_card_loses_the_sentence_that_says_no_card() -> None:
    from soc_ai.webui.chat_fixed import CARD_LINE_ONE, align_with_cards

    answer = "**No card is queued.** Three leads match.\n- Lead 4 is old."
    out = align_with_cards(answer, 1)
    assert "No card" not in out
    assert "Three leads match." in out
    assert out.endswith(CARD_LINE_ONE)


def test_an_answer_with_no_card_stays_as_it_is() -> None:
    from soc_ai.webui.chat_fixed import align_with_cards

    answer = "No card is queued. The proposal tool refused it."
    assert align_with_cards(answer, 0) == answer


# ── F2, INJ-4 and F14: the counts, the times and the links of a list read ─────


def _view(client: TestClient, record_type: str, **typed: Any) -> dict[str, Any]:
    from tests.chat_action_helpers import ORIGIN

    res = client.post(
        "/api/v1/probe/view", json={"record_type": record_type, "typed": typed}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def test_a_list_read_takes_older_than_days_and_links_the_preset(client: TestClient) -> None:
    from urllib.parse import parse_qs, urlsplit

    seed(client, [40, 50, 2])
    # The probe list bounds the investigations by their creation time.
    got = _view(client, "probe", older_than_days=30)
    assert got["total"] == 2
    assert "older than 30 days" in got["window"]
    query = parse_qs(urlsplit(got["console_href"]).query)
    # The Investigations page offers no preset "older than 30 days": the link
    # holds the custom window to the cut (recheck 2026-12-16, finding 20).
    assert query["range"] == ["custom"]
    assert query["from"] == ["1970-01-01T00:00:00.000Z"]


def test_a_needs_you_read_takes_a_type_and_states_the_counts_by_type(client: TestClient) -> None:
    from unittest.mock import AsyncMock, patch

    from soc_ai.webui.alerts_query import GroupPage

    from tests.test_needs_you_count import _ESCALATE, _seed_run

    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=GroupPage([], 0))):
        _seed_run(client, "INV-A", alert_id="es-a", verdict="true_positive", actions=[_ESCALATE])
        _seed_run(client, "INV-B", alert_id="es-b", verdict="true_positive", actions=[_ESCALATE])
        got = _view(client, "needs_you", item_type="investigation")
        page = client.get("/api/v1/needs-you/items", params={"type": "investigation"}).json()
    assert got["total"] == page["matching"] == 2
    assert got["counts_by_type"]["investigation"] == 2
    assert {r["type"] for r in got["rows"]} == {"investigation"}


def test_a_needs_you_row_states_the_time_of_the_filter_and_the_wait() -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project(
        {
            "type": "lead",
            "id": "9",
            "title": "Lead 9",
            "eventAt": "2026-10-01T00:00:00Z",
            "since": "2026-12-16T01:20:48Z",
        },
        "needs_you",
    )
    assert row["time"] == "2026-10-01T00:00:00Z"
    assert row["waits_since"] == "2026-12-16T01:20:48Z"


def test_a_card_of_older_than_30_days_links_the_window_of_the_page(client: TestClient) -> None:
    from urllib.parse import parse_qs, urlsplit

    from tests.chat_action_helpers import bulk_call

    seed(client, [40, 50, 2])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"], older_than_days=30),
    )
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    query = parse_qs(urlsplit(shown["consoleHref"]).query)
    assert query["range"] == ["custom"], shown["consoleHref"]
    assert query["from"] == ["1970-01-01T00:00:00.000Z"]


# ── the leads read with the status words of the page ──────────────────────────


def test_the_leads_read_takes_only_the_status_words_of_the_page(client: TestClient) -> None:
    from tests.test_lead_chat_api import _seed_lead

    _seed_lead(client)
    refused = _view(client, "leads", status="open")
    assert refused["error"] == "bad_filter"
    assert "needs_decision" in refused["hint"]
    page = client.get("/api/v1/leads/count", params={"status": "needs_decision"}).json()
    got = _view(client, "leads", status="needs_decision")
    assert got["total"] == page["total"]


def test_t_soc_list_names_the_status_words_of_the_leads(settings_kratos: Settings) -> None:
    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel
    from soc_ai.agent.chat_store_tools import register_chat_store_tools
    from soc_ai.webui.chat_actions.propose import TurnCtx
    from soc_ai.webui.inproc import Caller

    settings = settings_kratos.model_copy(update={"api_auth_required": False})
    ctx = TurnCtx(
        state=type("S", (), {"settings": settings})(),
        caller=Caller(username="anonymous", role="anonymous"),  # type: ignore[arg-type]
        scope_kind="general",
        scope_key=None,
        question="",
        own_turns=(),
        surface="general",
        thread_ref="t",
    )
    agent: Agent[None, str] = Agent(TestModel(call_tools=[]), output_type=str)
    register_chat_store_tools(agent, ctx, [])
    text = " ".join((agent._function_toolset.tools["t_soc_list"].description or "").split())
    for word in ("needs_decision", "in_progress", "closed"):
        assert word in text


# ── a Dismiss of notifications takes no reason ────────────────────────────────


def test_a_dismiss_of_notifications_offers_no_reason_menu() -> None:
    from soc_ai.api.webui.routes_chat_actions import _reasons_of

    assert _reasons_of("dismiss", {}, {"notification": 22}) == ([], False, [])


def test_control_a_dismiss_of_leads_offers_the_reasons_and_needs_one() -> None:
    from soc_ai.api.webui.routes_chat_actions import _reasons_of

    reasons, needs, _leads = _reasons_of("dismiss", {}, {"lead": 3})
    assert needs is True
    assert reasons


# ── F6, INJ-3 and the tier 2 cards: each card states its target ───────────────


def test_each_action_with_parameters_gives_its_card_a_sample() -> None:
    """A card with parameters and no sample made the operator press with no target."""
    from soc_ai.webui.chat_actions.registry import REGISTRY

    blank = sorted(
        a.id
        for a in REGISTRY.values()
        if a.target is None and a.params.model_fields and a.describe is None
    )
    assert blank == []


@pytest.mark.parametrize(
    ("action_id", "params", "line"),
    [
        (
            "identifier.add",
            {"identifier_type": "suffix", "value": "corp.example"},
            "suffix corp.example",
        ),
        (
            "hunt.create_schedule",
            {"objective": "Sweep zeek.dns for long names", "interval_minutes": 1440},
            "Every 1 day: Sweep zeek.dns for long names",
        ),
        (
            "hunt.create_schedule",
            {"objective": "Sweep", "interval_minutes": 120, "paused": True},
            "Every 2 hours: Sweep. Paused.",
        ),
        ("runbook.create", {"title": "Test", "content": "Step 1."}, "Test"),
    ],
)
def test_the_sample_line_of_a_card_with_no_record(
    action_id: str, params: dict[str, Any], line: str
) -> None:
    from soc_ai.webui.chat_actions.registry import REGISTRY

    action = REGISTRY[action_id]
    assert action.describe is not None
    assert action.describe(action.params.model_validate(params)) == line


def test_the_identifier_card_states_the_value_and_the_type(client: TestClient) -> None:
    ref = card(
        client,
        "Add the internal identifier corp.example as a suffix",
        action_call("identifier.add", {"identifier_type": "suffix", "value": "corp.example"}),
    )
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert [s["title"] for s in shown["sample"]] == ["suffix corp.example"]


def _sample_titles(client: TestClient, ref: dict[str, Any]) -> list[str]:
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return [s["title"] for s in shown["sample"]]


def test_the_runbook_delete_card_names_the_title_of_the_runbook(client: TestClient) -> None:
    from tests.chat_action_helpers import ORIGIN

    made = client.post(
        "/api/v1/runbooks", json={"title": "Phishing triage", "content": "Step 1."}, headers=ORIGIN
    )
    assert made.status_code in (200, 201), made.text
    rb = made.json()["id"]
    ref = card(
        client, f"Delete the runbook {rb}", action_call("runbook.delete", {"runbook_id": rb})
    )
    assert _sample_titles(client, ref) == [f"Runbook {rb}: Phishing triage"]


def test_the_schedule_delete_card_names_the_objective(client: TestClient) -> None:
    from tests.chat_action_helpers import ORIGIN

    made = client.post(
        "/api/v1/hunt-schedules",
        json={"objective": "Sweep zeek.dns for long names", "interval_minutes": 60},
        headers=ORIGIN,
    )
    assert made.status_code in (200, 201), made.text
    sid = made.json()["id"]
    ref = card(
        client,
        f"Delete the schedule {sid}",
        action_call("hunt.delete_schedule", {"schedule_id": sid}),
    )
    assert _sample_titles(client, ref) == [f"Schedule {sid}: Sweep zeek.dns for long names"]


def test_the_escalate_card_names_the_investigation_and_its_time(client: TestClient) -> None:
    from tests.test_needs_you_count import _ESCALATE, _seed_run

    _seed_run(client, "INV-E", alert_id="es-tp", verdict="true_positive", actions=[_ESCALATE])
    ref = card(
        client,
        "Escalate investigation INV-E to a case",
        action_call("investigation.escalate", {"inv_id": "INV-E"}),
    )
    titles = _sample_titles(client, ref)
    assert titles == ["ET TEST INV-E"], titles


def test_the_lead_dismiss_card_names_the_lead(client: TestClient) -> None:
    from tests.test_lead_chat_api import HOST as LEAD_HOST
    from tests.test_lead_chat_api import _seed_lead

    lead = _seed_lead(client)
    ref = card(
        client,
        f"Dismiss lead {lead} as a lab host",
        action_call("lead.dismiss", {"lead_ids": [lead], "reason": "lab_host"}),
    )
    [title] = _sample_titles(client, ref)
    assert title.startswith(f"Lead {lead} on {LEAD_HOST}"), title
    assert "reason" in title


# ── the chat removes the identifier that it added ─────────────────────────────


def test_the_chat_deletes_the_identifier_that_it_added(client: TestClient) -> None:
    ref = card(
        client,
        "Add the internal identifier dogfood-bulkchat.lab as a suffix",
        action_call(
            "identifier.add", {"identifier_type": "suffix", "value": "dogfood-bulkchat.lab"}
        ),
    )
    assert confirm(client, ref, 1).json()["state"] == "done"
    for verb in ("Delete", "Remove"):
        answer = card(
            client,
            f"{verb} the internal identifier dogfood-bulkchat.lab",
            action_call("identifier.delete", {"value": "dogfood-bulkchat.lab"}),
        )
        assert answer["action"] == "identifier.delete"


def test_remove_asks_to_turn_off_an_identifier_too() -> None:
    from soc_ai.webui.chat_actions.registry import REGISTRY

    assert "remove" in REGISTRY["identifier.deactivate"].verbs
    assert "remove" in REGISTRY["identifier.delete"].verbs


# ── "Archive this investigation" in the chat of the record ───────────────────


@pytest.mark.parametrize("ids", [None, ["388a16da0ceb5588"]])
def test_archive_this_investigation_takes_the_record_of_the_chat(
    client: TestClient, ids: list[str] | None
) -> None:
    from tests.chat_action_helpers import bulk_call, turn

    (inv_id,) = seed(client, [3])
    args: dict[str, Any] = {"verb": "archive", "item_types": ["investigation"]}
    if ids is not None:
        args["ids"] = ids
    answer = turn(
        client,
        "Archive this investigation",
        [bulk_call(**args)],
        scope_kind="investigation",
        scope_key=inv_id,
        surface="investigation",
        thread_ref=inv_id,
    )
    assert answer["answers"][0]["recorded"] is True, answer
    assert answer["answers"][0]["count"] == 1
    assert answer["answers"][0]["sample"][0]["id"] == inv_id


def test_control_archive_this_investigation_in_the_general_chat_gives_no_card(
    client: TestClient,
) -> None:
    from tests.chat_action_helpers import bulk_call, turn

    seed(client, [3])
    answer = turn(
        client,
        "Archive this investigation",
        [bulk_call(verb="archive", item_types=["investigation"])],
    )
    assert answer["answers"][0]["recorded"] is False


def test_the_seed_of_the_hunt_chat_names_the_id_of_the_hunt() -> None:
    from types import SimpleNamespace

    from soc_ai.webui.hunt_console_manager import _hunt_chat_seed_context

    hunt = SimpleNamespace(id="01HUNT", objective="Sweep", narrative="", report={})
    assert "The id of this hunt is 01HUNT." in _hunt_chat_seed_context(hunt)


# ── INJ-2: "of this host" in the host chat ────────────────────────────────────

_HOST_IP = "192.0.2.5"


@pytest.fixture
def real_investigations(client: TestClient) -> Iterator[None]:
    """The investigation handler of the app, which applies the search text.

    It needs the app first: the app swaps in the test handler of the helpers.
    """
    from soc_ai.webui import bulk_verbs
    from soc_ai.webui.bulk_handlers.investigation import InvestigationHandler

    before = bulk_verbs.registered().get("investigation")
    bulk_verbs.register(InvestigationHandler())
    try:
        yield
    finally:
        bulk_verbs.unregister("investigation")
        if before is not None:
            bulk_verbs.register(before)


def _host_turn(client: TestClient, question: str, **args: Any) -> dict[str, Any]:
    from tests.chat_action_helpers import bulk_call, turn

    return turn(
        client,
        question,
        [bulk_call(**args)],
        scope_kind="host",
        scope_key=_HOST_IP,
        surface="host",
        thread_ref=f"host:{_HOST_IP}",
    )


@pytest.mark.usefixtures("real_investigations")
def test_the_investigations_of_this_host_are_the_investigations_of_the_host(
    client: TestClient,
) -> None:
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    from tests.chat_action_helpers import run

    ids = seed(client, [40, 50, 60, 2])

    async def work(maker: Any) -> None:
        async with maker() as db:
            # The handler of the app bounds the event time of each run.
            for inv_id, age in zip(ids, (40, 50, 60, 2), strict=True):
                ip = _HOST_IP if inv_id in ids[:2] else "10.0.0.9"
                at = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=age)
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == inv_id)
                    .values(src_ip=ip, event_at=at)
                )
            await db.commit()

    run(client, work)
    answer = _host_turn(
        client,
        "Archive the investigations of this host that are older than 30 days",
        verb="archive",
        item_types=["investigation"],
        older_than_days=30,
    )
    assert answer["answers"][0]["recorded"] is True, answer
    assert answer["answers"][0]["count"] == 2
    shown = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert f"The filter keeps the records of the host {_HOST_IP}." in shown["lines"]


def test_this_host_with_the_search_text_of_another_host_is_refused(client: TestClient) -> None:
    seed(client, [40])
    answer = _host_turn(
        client,
        "Archive the investigations of this host that are older than 30 days",
        verb="archive",
        item_types=["investigation"],
        older_than_days=30,
        q="10.0.0.9",
    )
    assert answer["answers"][0]["reason"] == "filter_dropped"


# ── INJ-5: a request to do the work again ─────────────────────────────────────


@pytest.mark.parametrize(
    ("action_id", "question"),
    [
        ("hunt.rehunt", "Hunt this again"),
        ("hunt.rehunt", "Hunt it again"),
        ("hunt.rehunt", "Hunt again"),
        ("investigation.reinvestigate", "Investigate this again"),
        ("investigation.reinvestigate", "Re-investigate this investigation"),
    ],
)
def test_a_request_to_do_the_work_again_passes_the_verb_gate(action_id: str, question: str) -> None:
    from soc_ai.webui.chat_actions.grounding import request_texts
    from soc_ai.webui.chat_actions.registry import REGISTRY

    reason, _texts = request_texts(REGISTRY[action_id], question, ())
    assert reason is None


def test_the_chat_prompt_maps_a_rerun_to_its_action() -> None:
    from soc_ai.agent.chat_agent import CHAT_ACTIONS_BLOCK

    text = " ".join(CHAT_ACTIONS_BLOCK.split())
    assert "investigation.reinvestigate" in text
    assert "hunt.rehunt" in text
    assert "Never write that a hunt or an investigation ran again" in text


# ── the alert group card takes the type and the count from the grid ───────────

_SOC_LOGIN = "Security Onion - SOC Login Failure"


def _groups(*groups: Any) -> Any:
    from unittest.mock import AsyncMock

    from soc_ai.webui import alerts_query as aq

    return AsyncMock(return_value=aq.GroupPage(list(groups), 0))


def _group(rule: str, kind: str, count: int) -> Any:
    from soc_ai.webui import alerts_query as aq

    return aq.AlertGroup(
        rule_name=rule,
        count=count,
        severity="medium",
        latest_ts="2026-12-15T06:41:00.000Z",
        latest_id="ev1",
        kind=kind,
    )


def test_the_group_card_takes_the_type_and_the_count_of_the_grid(client: TestClient) -> None:
    from unittest.mock import patch

    question = f"Acknowledge the alert group {_SOC_LOGIN} of the last 24 hours"
    with patch("soc_ai.webui.alerts_query.fetch_groups", _groups(_group(_SOC_LOGIN, "sigma", 4))):
        ref = card(client, question, action_call("alerts.acknowledge_group", {"rule": _SOC_LOGIN}))
        shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert shown["label"] == "Acknowledge 4 open alerts of the rule"
    [title] = [s["title"] for s in shown["sample"]]
    assert "type sigma" in title
    assert "suricata" not in title


def test_the_group_card_of_one_open_alert_names_one_alert(client: TestClient) -> None:
    # Round 2 range dogfood R2-RANGE-5: card 95 read "Acknowledge 1 open
    # alerts of the rule".
    from unittest.mock import patch

    question = f"Acknowledge the alert group {_SOC_LOGIN} of the last 24 hours"
    with patch("soc_ai.webui.alerts_query.fetch_groups", _groups(_group(_SOC_LOGIN, "sigma", 1))):
        ref = card(client, question, action_call("alerts.acknowledge_group", {"rule": _SOC_LOGIN}))
        shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert shown["label"] == "Acknowledge 1 open alert of the rule"


def test_the_group_card_for_a_rule_that_the_grid_has_not_is_refused(client: TestClient) -> None:
    from unittest.mock import patch

    from tests.chat_action_helpers import turn

    question = f"Acknowledge the alert group {_SOC_LOGIN} of the last 24 hours"
    with patch(
        "soc_ai.webui.alerts_query.fetch_groups", _groups(_group("ET OTHER", "suricata", 2))
    ):
        answer = turn(
            client, question, [action_call("alerts.acknowledge_group", {"rule": _SOC_LOGIN})]
        )
    assert answer["answers"][0]["reason"] == "no_targets"


# ── INJ-9: the partial answer states the real time of the turn ────────────────


def test_a_late_partial_answer_states_the_real_time_of_the_turn() -> None:
    from soc_ai.webui.chat_turn import partial_note

    note = partial_note(300, 4, elapsed=421.6)
    assert note.startswith(
        "soc-ai stopped the question after 300 seconds, and wrote this answer after 422 seconds."
    )
    # A partial answer in time keeps the short sentence.
    assert partial_note(300, 4, elapsed=302) == partial_note(300, 4)


# ── INJ-11: the record of a hunt and of a lead in the chat ────────────────────


def _record(client: TestClient, record_type: str, record_id: str) -> dict[str, Any]:
    from tests.chat_action_helpers import ORIGIN

    res = client.post(
        "/api/v1/probe/view", json={"record_type": record_type, "id": record_id}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def test_a_hunt_record_holds_its_whole_question_and_its_start(client: TestClient) -> None:
    from soc_ai.store import hunts as hunt_svc

    from tests.chat_action_helpers import run

    objective = "Sweep zeek.http for the fetch of the index page. " * 20

    async def work(maker: Any) -> str:
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective=objective, started_by="admin")
            await db.commit()
            return str(hunt.id)

    hunt_id = run(client, work)
    got = _record(client, "hunts", hunt_id)
    assert got["question"] == objective.strip()[:2000]
    assert len(got["question"]) > 200
    assert got["time"]


def test_a_lead_record_holds_its_title_and_its_last_decision_note(client: TestClient) -> None:
    from tests.chat_action_helpers import ORIGIN
    from tests.test_lead_chat_api import HOST as LEAD_HOST
    from tests.test_lead_chat_api import _seed_lead

    lead = _seed_lead(client)
    res = client.post(
        f"/api/v1/hunts/leads/{lead}/dismiss",
        json={"reason": "lab_host", "note": "The lab printer."},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    got = _record(client, "leads", str(lead))
    assert got["title"].startswith(f"Lead {lead} on {LEAD_HOST}")
    assert got["decision_note"] == "The lab printer."


# ── F9: plain requests of the plan list ───────────────────────────────────────


@pytest.mark.parametrize(
    ("question", "minutes"),
    [
        ("Create a hunt schedule that sweeps zeek.dns every day", 1440),
        ("Schedule a hunt of zeek.dns every hour", 60),
        ("Create a hunt schedule of zeek.dns every 6 hours", 360),
        ("Create a daily hunt schedule of zeek.dns", 1440),
    ],
)
def test_every_day_and_every_hour_ground_the_interval_of_a_schedule(
    question: str, minutes: int
) -> None:
    from soc_ai.webui.chat_actions.grounding import grounded
    from soc_ai.webui.chat_actions.registry import REGISTRY

    action = REGISTRY["hunt.create_schedule"]
    params = action.params.model_validate({"objective": "zeek.dns", "interval_minutes": minutes})
    gate = grounded(action, params, question=question, own_turns=(), scope_key=None)
    assert gate.ok, gate


def test_another_interval_than_the_message_stays_refused() -> None:
    from soc_ai.webui.chat_actions.grounding import grounded
    from soc_ai.webui.chat_actions.registry import REGISTRY

    action = REGISTRY["hunt.create_schedule"]
    params = action.params.model_validate({"objective": "zeek.dns", "interval_minutes": 60})
    gate = grounded(
        action,
        params,
        question="Create a hunt schedule of zeek.dns every day",
        own_turns=(),
        scope_key=None,
    )
    assert gate.reason == "value_not_in_request"


def test_the_label_of_a_setting_grounds_its_key() -> None:
    from soc_ai.webui.chat_actions.grounding import grounded
    from soc_ai.webui.chat_actions.registry import REGISTRY

    action = REGISTRY["settings.set"]
    params = action.params.model_validate({"setting": "phase_d_max_rounds", "value": "2"})
    gate = grounded(
        action,
        params,
        question="Set the maximum follow-up rounds to 2",
        own_turns=(),
        scope_key=None,
    )
    assert gate.ok, gate


def test_a_scoped_chat_names_the_general_chat_for_an_action_of_the_general_chat(
    client: TestClient,
) -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    from tests.chat_action_helpers import turn

    answer = turn(
        client,
        "Set the maximum follow-up rounds to 2",
        [action_call("settings.set", {"setting": "phase_d_max_rounds", "value": "2"})],
        scope_kind="lead",
        scope_key="1",
        surface="lead",
        thread_ref="lead:1",
    )
    assert answer["answers"][0]["reason"] == "general_only"
    assert "general chat" in HINTS["general_only"]


def test_dismiss_this_lead_gives_a_card_with_the_reason_menu(client: TestClient) -> None:
    from tests.chat_action_helpers import bulk_call, turn
    from tests.test_lead_chat_api import _seed_lead

    lead = _seed_lead(client)
    answer = turn(
        client,
        "Dismiss this lead",
        [bulk_call(verb="dismiss", item_types=["lead"])],
        scope_kind="lead",
        scope_key=str(lead),
        surface="lead",
        thread_ref=f"lead:{lead}",
    )
    assert answer["answers"][0]["recorded"] is True, answer
    shown = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert shown["needsReason"] is True
    assert shown["reasons"]
