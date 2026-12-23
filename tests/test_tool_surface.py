"""Registration-surface tests: new-tool smoke tests + per-role parity oracle.

Asserts that ``t_get_rule_content`` and ``t_decode_payload`` are registered on
all three read agents, and that the investigator gained ``t_get_event_raw``
(parity with chat/hunt — its escape hatch when prefetch dropped a field).

The golden constants (``CORE``, ``INVESTIGATOR_EXPECTED``, ``CHAT_EXPECTED``,
``HUNT_EXPECTED``) are the per-role parity oracle: they document the EXACT tool
surface of each agent when all gated tools are enabled, and act as the
reference that ``tests/test_toolset.py`` pins the unified module against.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from pydantic import SecretStr
from pydantic_ai.models.test import TestModel
from soc_ai.agent.chat_agent import build_chat_agent
from soc_ai.agent.chat_store_tools import register_chat_store_tools
from soc_ai.agent.hunt import HUNT_SYSTEM_PROMPT, build_hunt_agent
from soc_ai.agent.orchestrator import InvestigationContext, build_investigator
from soc_ai.config import Settings

NEW_TOOLS = {"t_get_rule_content", "t_decode_payload"}


def _ctx(settings: Settings, **kwargs: Any) -> InvestigationContext:
    return InvestigationContext(settings=settings, auth=AsyncMock(), elastic=AsyncMock(), **kwargs)


def _names(agent: Any) -> set[str]:
    return set(agent._function_toolset.tools.keys())  # type: ignore[attr-defined]


def test_investigator_registers_new_tools(settings_kratos: Settings) -> None:
    agent = build_investigator(TestModel(call_tools=[]), _ctx(settings_kratos))
    names = _names(agent)
    assert names >= NEW_TOOLS, sorted(NEW_TOOLS - names)
    assert "t_get_event_raw" in names  # parity with chat/hunt


def test_chat_agent_registers_new_tools(settings_kratos: Settings) -> None:
    agent = build_chat_agent(TestModel(call_tools=[]), _ctx(settings_kratos), system_prompt="chat")
    names = _names(agent)
    assert names >= NEW_TOOLS, sorted(NEW_TOOLS - names)


def test_hunt_agent_registers_new_tools(settings_kratos: Settings) -> None:
    agent = build_hunt_agent(
        TestModel(call_tools=[]),
        _ctx(settings_kratos),
        system_prompt=HUNT_SYSTEM_PROMPT.format(objective="hunt"),
    )
    names = _names(agent)
    assert names >= NEW_TOOLS, sorted(NEW_TOOLS - names)


# ---------------------------------------------------------------------------
# Golden per-role tool sets (parity oracle for toolset unification)
#
# These constants document the EXACT tool surface of each agent when ALL
# gated tools are enabled.  They act as a parity oracle: a refactor that
# moves registrations into a unified module must leave these sets unchanged.
# ---------------------------------------------------------------------------

CORE = {
    "t_query_events_oql",
    "t_query_zeek_logs",
    "t_describe_dataset",
    "t_field_values",
    "t_query_cases",
    "t_get_event_raw",
    "t_get_rule_content",
    "t_decode_payload",
    "t_enrich_ip",
    "t_enrich_domain",
    "t_enrich_hash",
    "t_host_summary",
    # Origin-chain pivot: "who was DRIVING this host?" — added 2026-08-06 after
    # soc-ai attributed SSH probing to a host without checking the inbound
    # session that explained it. Core for every role: the question applies to
    # investigations, hunts and chat alike.
    "t_origin_chain",
    # Host dossier: "what IS this host, and is this normal for it?" — the
    # durable asset record, read from the local store. Core for every role:
    # a hunt sweeping the network and an analyst asking about a host in chat
    # need the answer as much as the investigator writing a verdict does, and
    # the read is a local DB lookup, so no gate buys anything.
    "t_host_dossier",
    "t_prevalence",
    "t_rule_prevalence",
    "t_shodan_internetdb",
    "t_greynoise",
    "t_shodan_host",
    "t_cve_lookup",
    "t_get_pcap",
    "t_web_search",
    "t_crawl_page",
}
INVESTIGATOR_EXPECTED = CORE | {
    "t_query_detections",
    "t_get_playbooks",
    "t_lookup_runbook",
    "t_suggest_rule_tuning",
}
# The store tools of the chat (plan 2026-12-15, lane E): three reads of
# soc-ai's own records and the two proposal tools of the chat actions. The
# turn engine adds them to every chat shape for a caller who may use them
# (soc_ai.agent.chat_store_tools). No store tool writes a record.
CHAT_STORE_TOOLS = {"t_soc_list", "t_soc_get", "t_action_catalog", "propose_bulk", "propose_action"}
CHAT_PROPOSAL_TOOLS = {"propose_bulk", "propose_action"}
CHAT_EXPECTED = CORE | {"t_suggest_rule_tuning", "propose_verdict"} | CHAT_STORE_TOOLS
# Hunt-only behavioral analytics sweeps (1.3 slice 2): network-wide, no
# alert-anchored equivalent on triage. Investigator/chat sets stay CORE-only
# so this delta is the proof the four are hunt-exclusive.
HUNT_ONLY_ANALYTICS = {
    "t_beacon_profile",
    "t_dns_entropy_scan",
    "t_dcerpc_histogram",
    "t_first_seen",
    # Runs one catalog analytic over a window (merge 5). Hunt-only for the
    # same reason as the four above.
    "t_run_analytic",
}
HUNT_EXPECTED = CORE | HUNT_ONLY_ANALYTICS


def _all_flags_on(settings_kratos: Settings) -> Settings:
    return settings_kratos.model_copy(
        update={
            "allow_online_enrichment": True,
            "shodan_api_key": SecretStr("k"),
            "greynoise_api_key": SecretStr("k"),
            "pcap_enabled": True,
            "so_ssh_host": "sensor.local",
            "web_search_enabled": True,
            "searxng_url": "https://sx.local",
            "crawl4ai_enabled": True,
            "crawl4ai_url": "https://c4.local",
        }
    )


def test_golden_tool_sets_investigator(settings_kratos: Settings) -> None:
    agent = build_investigator(TestModel(call_tools=[]), _ctx(_all_flags_on(settings_kratos)))
    assert _names(agent) == INVESTIGATOR_EXPECTED


def _turn(settings: Settings, role: str = "analyst") -> Any:
    """The TurnCtx of one chat turn of a caller with ``role``."""
    from soc_ai.webui.chat_actions.propose import TurnCtx
    from soc_ai.webui.inproc import Caller

    return TurnCtx(
        state=SimpleNamespace(settings=settings),
        caller=Caller(username="casey", role=role),  # type: ignore[arg-type]
        scope_kind="investigation",
        scope_key="inv-1",
        question="",
        own_turns=(),
        surface="investigation",
        thread_ref="inv-1",
    )


def _chat_agent(settings: Settings, role: str = "analyst") -> Any:
    """The whole chat surface of one turn: the chat agent and the store tools of the engine."""
    ctx = _ctx(settings)
    agent = build_chat_agent(TestModel(call_tools=[]), ctx, system_prompt="chat", proposal_sink=[])
    register_chat_store_tools(agent, _turn(settings, role), [], investigation=ctx)
    return agent


def test_golden_tool_sets_chat(settings_kratos: Settings) -> None:
    agent = _chat_agent(_all_flags_on(settings_kratos))
    assert _names(agent) == CHAT_EXPECTED


def test_golden_tool_sets_hunt(settings_kratos: Settings) -> None:
    agent = build_hunt_agent(
        TestModel(call_tools=[]),
        _ctx(_all_flags_on(settings_kratos)),
        system_prompt=HUNT_SYSTEM_PROMPT.format(objective="hunt"),
    )
    assert _names(agent) == HUNT_EXPECTED


# ---------------------------------------------------------------------------
# Golden per-role tool sets with ALL gates OFF.
#
# This PINS the deliberate normalization the toolset unification made:
# settings-gated tools are absent from EVERY role's registered surface when
# their flag is off. (Pre-unification the investigator kept t_get_pcap /
# t_web_search / t_crawl_page registered even when disabled; now no role
# registers a tool the model can't use.)
# ---------------------------------------------------------------------------

GATED = {
    "t_shodan_internetdb",
    "t_greynoise",
    "t_shodan_host",
    "t_cve_lookup",
    "t_get_pcap",
    "t_web_search",
    "t_crawl_page",
}


def test_golden_tool_sets_flags_off_investigator(settings_kratos: Settings) -> None:
    assert settings_kratos.allow_online_enrichment is False  # fixture default: gates off
    agent = build_investigator(TestModel(call_tools=[]), _ctx(settings_kratos))
    assert _names(agent) == INVESTIGATOR_EXPECTED - GATED


def test_golden_tool_sets_flags_off_chat(settings_kratos: Settings) -> None:
    agent = _chat_agent(settings_kratos)
    assert _names(agent) == CHAT_EXPECTED - GATED


# ---------------------------------------------------------------------------
# The store tools of the chat: who gets which, and that none of them writes.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "update", "expected"),
    [
        # A session gets all five.
        ("analyst", {}, CHAT_STORE_TOOLS),
        ("admin", {}, CHAT_STORE_TOOLS),
        # A bearer token reads, and gets no card: a card is the press of an
        # operator in the console.
        ("token", {}, CHAT_STORE_TOOLS - CHAT_PROPOSAL_TOOLS),
        # The switch of the chat actions removes both proposal tools.
        ("analyst", {"chat_actions_enabled": False}, CHAT_STORE_TOOLS - CHAT_PROPOSAL_TOOLS),
        # The demo changes no record.
        ("analyst", {"soc_ai_demo": True}, CHAT_STORE_TOOLS - CHAT_PROPOSAL_TOOLS),
        # The open posture of the app: no credential is needed, so anonymous
        # reads and gets a card.
        ("anonymous", {"api_auth_required": False}, CHAT_STORE_TOOLS),
        # With auth on, an anonymous caller has no credential for a replay.
        ("anonymous", {"api_auth_required": True}, set()),
    ],
)
def test_the_store_tools_follow_the_caller_and_the_settings(
    settings_kratos: Settings, role: str, update: dict[str, Any], expected: set[str]
) -> None:
    settings = settings_kratos.model_copy(update=update)
    agent = _chat_agent(settings, role)
    assert _names(agent) & CHAT_STORE_TOOLS == expected


def test_no_chat_tool_writes(settings_kratos: Settings) -> None:
    """No chat tool has read_only=False, and no write tool reaches the chat surface.

    A write tool is read_only=False in soc_ai.tools._registry and runs only
    through write_exec.execute_write_tool. A proposal tool writes one
    proposal row; the operator's press makes the change.
    """
    from soc_ai.tools._registry import list_tools
    from soc_ai.tools.write_exec import _EXECUTABLE_TOOLS

    agent = _chat_agent(_all_flags_on(settings_kratos), "admin")
    tools = agent._function_toolset.tools  # type: ignore[attr-defined]
    writes = set(_EXECUTABLE_TOOLS) | {s.name for s in list_tools() if not s.read_only}
    assert writes >= {"ack_alert", "escalate_to_case", "add_case_comment"}
    for name, tool in tools.items():
        assert name.removeprefix("t_") not in writes, name
        assert (tool.metadata or {}).get("read_only", True) is not False, name
    for name in CHAT_STORE_TOOLS:
        assert tools[name].metadata["read_only"] is True, name
    # The two proposal tools run one at a time (TurnCtx.lock is the first guard).
    for name in CHAT_PROPOSAL_TOOLS:
        assert tools[name].sequential is True, name


def test_each_filter_of_t_soc_list_is_a_filter_of_one_list(settings_kratos: Settings) -> None:
    """A filter that no list takes answers ``bad_filter`` on each call (review 2026-12-15).

    The model then cannot use the filter, while the tool and the doc name it.
    """
    from soc_ai.webui.chat_actions.views import VIEWS

    tool = _chat_agent(settings_kratos)._function_toolset.tools["t_soc_list"]  # type: ignore[attr-defined]
    filters = set(tool.function_schema.json_schema["properties"]) - {"record_type"}
    taken = {name for view in VIEWS.values() for name in view.params}
    # soc-ai takes the cutoff of older_than_days and sends it as until, so a
    # list with until takes it (dogfood 2026-12-15, F2).
    if any("until" in view.params for view in VIEWS.values()):
        taken.add("older_than_days")
    assert filters - taken == set()


def test_t_soc_list_tells_the_model_to_state_the_window_of_the_answer(
    settings_kratos: Settings,
) -> None:
    """A list route can read a missing window as its own default window (review 2026-12-15).

    The notifications and the alert groups read the last 24 hours. The tool
    must not promise all time for a missing window: the model states the
    window of the answer.
    """
    tool = _chat_agent(settings_kratos)._function_toolset.tools["t_soc_list"]  # type: ignore[attr-defined]
    text = " ".join((tool.description or "").split())
    assert "for all time" not in text
    assert "State the window of the answer" in text


# ---------------------------------------------------------------------------
# The import ban: no chat module reaches a write.
# ---------------------------------------------------------------------------

_ROOT = Path(__file__).resolve().parents[1]
# The chat managers and the turn engine. Each module under soc_ai/agent/ is
# checked too.
_CHAT_MANAGERS = (
    "soc_ai/webui/chat_turn.py",
    "soc_ai/webui/chat_manager.py",
    "soc_ai/webui/general_chat_manager.py",
    "soc_ai/webui/host_chat_manager.py",
    "soc_ai/webui/lead_chat_manager.py",
    "soc_ai/webui/hunt_console_manager.py",
    # The read views of the chat store tools: the only call_route of the chat.
    "soc_ai/webui/chat_actions/views.py",
)
# The two modules under soc_ai/agent/ that import write_exec, and why. The
# orchestrator holds the automatic acknowledge of the triage pipeline, and the
# context holds the type of the grid write record. Neither is a chat module,
# and neither registers a tool. The set can only get smaller.
_WRITE_EXEC_ALLOWED = {
    "soc_ai/agent/orchestrator.py",
    "soc_ai/agent/context.py",
}


def _ban_findings(source: str) -> list[str]:
    """Each banned import or call of one module: write_exec, bulk_verbs.execute,
    and a call_route with a method other than GET."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names = {a.name for a in node.names}
            if module == "soc_ai.tools.write_exec" or (
                module == "soc_ai.tools" and "write_exec" in names
            ):
                found.append("write_exec")
            if module == "soc_ai.webui.bulk_verbs" and "execute" in names:
                found.append("bulk_verbs.execute")
        elif isinstance(node, ast.Import):
            if any(a.name == "soc_ai.tools.write_exec" for a in node.names):
                found.append("write_exec")
        elif (
            isinstance(node, ast.Attribute)
            and node.attr == "execute"
            and isinstance(node.value, ast.Name)
            and node.value.id == "bulk_verbs"
        ):
            found.append("bulk_verbs.execute")
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            if name != "call_route":
                continue
            method: ast.expr | None = node.args[2] if len(node.args) > 2 else None
            for kw in node.keywords:
                if kw.arg == "method":
                    method = kw.value
            if not (isinstance(method, ast.Constant) and method.value == "GET"):
                found.append("call_route with a method other than GET")
    return found


def test_the_ban_finds_each_banned_shape() -> None:
    """The control: each banned shape in a module is found."""
    source = "\n".join(
        [
            "from soc_ai.tools.write_exec import execute_write_tool",
            "from soc_ai.tools import write_exec",
            "import soc_ai.tools.write_exec",
            "from soc_ai.webui.bulk_verbs import execute",
            "bulk_verbs.execute(app, caller)",
            "call_route(app, caller, 'POST', '/api/v1/x')",
            "call_route(app, caller, method='DELETE', path='/api/v1/x')",
            "inproc.call_route(app, caller, verb, '/api/v1/x')",
            "call_route(app, caller, 'GET', '/api/v1/x')",
        ]
    )
    # ast.walk visits by breadth, so the order of the findings is not the order of the lines.
    assert sorted(_ban_findings(source)) == [
        "bulk_verbs.execute",
        "bulk_verbs.execute",
        "call_route with a method other than GET",
        "call_route with a method other than GET",
        "call_route with a method other than GET",
        "write_exec",
        "write_exec",
        "write_exec",
    ]


def test_no_chat_module_imports_a_write() -> None:
    agent_modules = sorted((_ROOT / "soc_ai" / "agent").rglob("*.py"))
    assert agent_modules, "the agent package moved"
    allowed_found: set[str] = set()
    problems: list[str] = []
    for path in [*agent_modules, *(_ROOT / m for m in _CHAT_MANAGERS)]:
        rel = path.relative_to(_ROOT).as_posix()
        for finding in _ban_findings(path.read_text(encoding="utf-8")):
            if finding == "write_exec" and rel in _WRITE_EXEC_ALLOWED:
                allowed_found.add(rel)
                continue
            problems.append(f"{rel}: {finding}")
    assert problems == [], problems
    # The allowed set holds only modules that still import write_exec.
    assert allowed_found == _WRITE_EXEC_ALLOWED


# ---------------------------------------------------------------------------
# The prompt ratchet: every chat prompt holds the rule for data, and none
# holds the old read-only line.
# ---------------------------------------------------------------------------


def test_each_chat_prompt_holds_the_untrusted_rule_and_no_read_only_line() -> None:
    from soc_ai.agent import chat_agent

    prompts = {
        name: value
        for name, value in vars(chat_agent).items()
        if name.endswith("SYSTEM_PROMPT") and isinstance(value, str)
    }
    # Each chat prompt of the module is in the ratchet, in all five scopes.
    assert set(chat_agent.CHAT_PROMPTS) == {"investigation", "general", "host", "lead", "hunt"}
    assert set(prompts.values()) == set(chat_agent.CHAT_PROMPTS.values())
    for scope, prompt in chat_agent.CHAT_PROMPTS.items():
        assert chat_agent.CHAT_UNTRUSTED_RULE in prompt, scope
        assert chat_agent.CHAT_ACTIONS_BLOCK in prompt, scope
        assert "READ-ONLY" not in prompt.upper(), scope
        assert "You do not take actions" not in prompt, scope
        # Each still renders: no stray brace in a shared block.
        assert "{context}" not in prompt.format(context="seed"), scope
    # The hunt chat has its own prompt: no alert and no verdict tool.
    assert "propose_verdict" not in chat_agent.HUNT_CHAT_SYSTEM_PROMPT
    assert "ONE hunt" in chat_agent.HUNT_CHAT_SYSTEM_PROMPT


def test_golden_tool_sets_flags_off_hunt(settings_kratos: Settings) -> None:
    agent = build_hunt_agent(
        TestModel(call_tools=[]),
        _ctx(settings_kratos),
        system_prompt=HUNT_SYSTEM_PROMPT.format(objective="hunt"),
    )
    assert _names(agent) == HUNT_EXPECTED - GATED


# ---------------------------------------------------------------------------
# One host, one label: t_host_dossier must answer in the caller's spelling.
# ---------------------------------------------------------------------------


class _FakeSession:
    async def __aenter__(self) -> _FakeSession:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False


@pytest.mark.asyncio
async def test_host_dossier_answers_in_the_callers_ip_spelling(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An IPv6 host must not come back wearing a second egress label.

    The store canonicalises its key through ``ipaddress``, so the stored spelling
    of ``FD00:0:0:0:0:0:0:1`` is ``fd00::1``. The egress guard allocates labels per
    literal string, so echoing the STORED spelling back gets the host a fresh
    ``IP_02`` while the rest of the investigation has been calling it ``IP_01`` —
    the model then sees two machines where there is one and cannot correlate them.
    Echo what the caller asked about.
    """
    from soc_ai.agent.egress_guard import EgressGuard
    from soc_ai.store import host_dossier as store
    from soc_ai.store.models import HostDossier

    async def _get(db: object, ip: str) -> tuple[HostDossier, list[Any]]:
        # Exactly what the real store does: look up by the canonical key and hand
        # back the row, whose ``ip`` column holds that canonical spelling.
        key = store.normalize_host_key(ip)
        return HostDossier(host_key=key, ip=key, event_count=7), []

    monkeypatch.setattr(store, "get_dossier", _get)

    guard = EgressGuard(extra_hosts=(), extra_suffixes=())
    # The address has already been seen this run in its caller spelling — say, in
    # the alert prefetch — so it already owns a label.
    spelling = "FD00:0:0:0:0:0:0:1"
    label = guard.sanitize_text(f"inbound session from {spelling}").split()[-1]
    assert label.startswith("IP_")

    agent = build_investigator(
        TestModel(call_tools=[]),
        _ctx(
            settings_kratos.model_copy(update={"dossier_enabled": True}),
            egress_guard=guard,
            db_sessionmaker=_FakeSession,
        ),
    )
    result = await agent._function_toolset.tools["t_host_dossier"].function(ip=label)

    assert result["found"] is True
    assert result["ip"] == label


@pytest.mark.asyncio
async def test_host_dossier_ip_is_unchanged_without_a_guard(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The un-guarded path echoes the caller's spelling verbatim too."""
    from soc_ai.store import host_dossier as store
    from soc_ai.store.models import HostDossier

    async def _get(db: object, ip: str) -> tuple[HostDossier, list[Any]]:
        key = store.normalize_host_key(ip)
        return HostDossier(host_key=key, ip=key, event_count=7), []

    monkeypatch.setattr(store, "get_dossier", _get)
    agent = build_investigator(
        TestModel(call_tools=[]),
        _ctx(
            settings_kratos.model_copy(update={"dossier_enabled": True}),
            db_sessionmaker=_FakeSession,
        ),
    )
    result = await agent._function_toolset.tools["t_host_dossier"].function(ip="FD00:0:0:0:0:0:0:1")
    assert result["ip"] == "FD00:0:0:0:0:0:0:1"


# ---------------------------------------------------------------------------
# The read-only "oracle" role (2026-08-27 design §2): a POSITIVE 15-tool
# allowlist. This is the golden lock that keeps a write / online / pcap tool
# from ever joining the Oracle's adjudication surface — the §3 injection
# analysis depends on the surface staying read-only with no second egress.
# ---------------------------------------------------------------------------

ORACLE_EXPECTED = {
    "t_query_events_oql",
    "t_query_zeek_logs",
    "t_describe_dataset",
    "t_field_values",
    "t_get_event_raw",
    "t_get_rule_content",
    "t_decode_payload",
    "t_host_summary",
    "t_origin_chain",
    "t_host_dossier",
    "t_prevalence",
    "t_rule_prevalence",
    "t_enrich_ip",
    "t_enrich_domain",
    "t_enrich_hash",
}


def _oracle_agent(settings: Settings) -> Any:
    from pydantic_ai import Agent
    from soc_ai.agent.toolset import register_read_tools

    agent = Agent(TestModel(call_tools=[]), system_prompt="oracle")
    register_read_tools(agent, _ctx(settings), role="oracle")
    return agent


def test_oracle_expected_matches_module_allowlist() -> None:
    """The test's golden set and the module's ORACLE_TOOLS are the same 15."""
    from soc_ai.agent.toolset import ORACLE_TOOLS

    assert set(ORACLE_TOOLS) == ORACLE_EXPECTED
    assert len(ORACLE_EXPECTED) == 15


def test_golden_tool_sets_oracle_flags_on(settings_kratos: Settings) -> None:
    """With EVERY settings gate on, the oracle surface is still exactly the 15 —
    the online quartet / web / crawl / pcap are excluded by the role, not by a
    flag, so a deployment that enables them for the analyst does not widen the
    Oracle."""
    assert _names(_oracle_agent(_all_flags_on(settings_kratos))) == ORACLE_EXPECTED


def test_golden_tool_sets_oracle_flags_off(settings_kratos: Settings) -> None:
    """With every gate off the surface is identical — the 15 are all local /
    grid reads, none behind a settings gate."""
    assert _names(_oracle_agent(settings_kratos)) == ORACLE_EXPECTED


def test_oracle_surface_has_no_write_online_or_pcap_tool(settings_kratos: Settings) -> None:
    """Each exclusion is a decision, pinned here: no write, no second egress
    (online enrichment / web search / crawl), no SSH-to-sensor pcap, and no
    org-context or hunt-analytics tool."""
    names = _names(_oracle_agent(_all_flags_on(settings_kratos)))
    forbidden = {
        "propose_verdict",
        "t_web_search",
        "t_crawl_page",
        "t_shodan_internetdb",
        "t_shodan_host",
        "t_greynoise",
        "t_cve_lookup",
        "t_get_pcap",
        "t_query_cases",
        "t_query_detections",
        "t_get_playbooks",
        "t_lookup_runbook",
        "t_suggest_rule_tuning",
        "t_beacon_profile",
        "t_dns_entropy_scan",
        "t_dcerpc_histogram",
        "t_first_seen",
    }
    assert names.isdisjoint(forbidden), sorted(names & forbidden)
    # `isdisjoint` alone is silently weak: a RENAMED egress tool (t_web_search →
    # t_websearch) is absent from `forbidden`, so this check would pass even as the
    # renamed tool rode onto the surface. Pin the surface as a SUBSET of the golden,
    # so any tool the golden does not name — renamed or newly added — fails here,
    # not only in the equality goldens above.
    assert names <= ORACLE_EXPECTED, sorted(names - ORACLE_EXPECTED)


def test_non_evidential_tools_stay_off_the_phase_d_surface() -> None:
    """Phase-D dispatch grants its tool the evidence exemption by NAME.

    ``_downgrade_unevidenced_verdict`` exempts a verdict whenever
    ``targeted_tool_called is not None``, without inspecting the result — so
    putting an inference-only tool on the Phase-D surface would reopen the
    laundering route that ``NON_EVIDENTIAL_TOOLS`` closes on the loop path.
    Adding one there is a real design change; make it fail here first.
    """
    from soc_ai.agent.evidence import NON_EVIDENTIAL_TOOLS
    from soc_ai.agent.toolset import PHASE_D_TOOLS

    assert NON_EVIDENTIAL_TOOLS.isdisjoint(PHASE_D_TOOLS)


# ---------------------------------------------------------------------------
# docs/AGENT_TOOLS.md names the store tools of the chat. tests/test_docs_accuracy.py
# scans the read tools of the toolset and the propose_* tools of chat_agent.py;
# the store tools live in chat_store_tools.py, so this gate holds their table.
# ---------------------------------------------------------------------------


def _documented_store_tools() -> set[str]:
    import re

    text = (_ROOT / "docs" / "AGENT_TOOLS.md").read_text(encoding="utf-8")
    assert "## Chat store tools" in text
    section = re.split(r"\n## ", text.split("## Chat store tools", 1)[1], maxsplit=1)[0]
    names: set[str] = set()
    for line in section.splitlines():
        cells = line.split("|")
        if not line.lstrip().startswith("|") or len(cells) < 2:
            continue
        names |= set(re.findall(r"`([a-z_]+)`", cells[1]))
    return names


def test_the_doc_names_each_store_tool_of_the_chat() -> None:
    from soc_ai.agent.chat_store_tools import STORE_TOOLS

    assert set(STORE_TOOLS) == CHAT_STORE_TOOLS
    assert _documented_store_tools() == CHAT_STORE_TOOLS


def test_the_action_block_names_the_cap_of_the_catalog() -> None:
    """The chat prompt tells the model to read the catalog with the words of the request.

    The catalog gives at most ``CATALOG_MAX`` actions, and the area catalogs
    hold more than that. With an empty query the model saw only the first
    actions by id (lane G, edit 3). The prompt and the tool docstring state
    the cap, and the cap in the words follows the constant.
    """
    from soc_ai.agent import chat_agent
    from soc_ai.agent import chat_store_tools as store_tools
    from soc_ai.webui.chat_actions import propose, registry

    block = " ".join(chat_agent.CHAT_ACTIONS_BLOCK.split())
    assert "with the words of the request" in block
    assert f"only the first {propose.CATALOG_MAX} actions" in block
    source = " ".join(Path(store_tools.__file__).read_text().split())
    assert f"an empty query lists only the first {propose.CATALOG_MAX}" in source
    assert len(registry.REGISTRY) > propose.CATALOG_MAX
