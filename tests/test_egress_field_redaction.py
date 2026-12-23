"""Field-aware redaction on the analyst egress path (finding P1 of review 3).

With ``analyst_cloud_redaction`` on, the analyst :class:`EgressGuard` must
replace a user name in a field (``user.name``, ``TargetUserName``), a host name
in a field (``host.name``, ``WorkstationName``), a down-level logon name
(``CORP\\jdoe``) and a NetBIOS computer name (``DESKTOP-AB12``). It reuses the
Oracle's field-aware pass (:func:`soc_ai.oracle.redact.sanitize_case`), so a
name it learns from a field is also replaced in later free text, with the same
label for the life of the guard.

The unit tests here drive the guard and the tool boundary. The end-to-end
tests read the request bodies the analyst model client sends, through a fake
HTTP transport, for an investigation, a hunt and a chat turn.
"""

from __future__ import annotations

import json
import re
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from openai import AsyncOpenAI
from pydantic_ai.providers.openai import OpenAIProvider
from soc_ai.agent.context import InvestigationContext
from soc_ai.agent.egress_guard import EgressGuard, EgressResidueError
from soc_ai.agent.toolset import _guarded
from soc_ai.config import Settings
from soc_ai.oracle.redact import sanitize_case
from soc_ai.oracle.sanitize import Mapping, desanitize

# Plain test values.
USER = "jdoe"
# The host name must not occur in the static text of a prompt. The OQL
# primer of the prompts holds the example "robocopy filesrv", so a host named
# "filesrv" read as a leak in each outbound check.
HOST = "filesrv07"
DOMAIN = "CORP"
NETBIOS = "DESKTOP-AB12"
LOGON = f"{DOMAIN}\\{USER}"

SECRET_VALUES = (USER, HOST, NETBIOS, LOGON)


def _alert() -> dict[str, Any]:
    return {
        "user": {"name": USER},
        "host": {"name": HOST},
        "destination": {"ip": "198.51.100.7"},
        "winlog": {
            "event_data": {
                "TargetUserName": USER,
                "SubjectUserName": LOGON,
                "WorkstationName": NETBIOS,
            }
        },
        "message": f"Logon by {LOGON} from {NETBIOS} to {HOST}",
    }


def _tool_result() -> dict[str, Any]:
    return {
        "hits": [
            {
                "user.name": USER,
                "hostname": HOST,
                "message": f"{LOGON} opened a share on {HOST} from {NETBIOS}",
                "winlog": {
                    "event_data": {
                        "TargetUserName": USER,
                        "SubjectUserName": LOGON,
                        "WorkstationName": NETBIOS,
                    }
                },
            }
        ],
        "total": 1,
    }


def _assert_clean(text: str) -> None:
    for value in SECRET_VALUES:
        assert re.search(rf"(?<![\w-]){re.escape(value)}(?![\w-])", text, re.IGNORECASE) is None, (
            f"{value!r} reached the outbound text: {text}"
        )


def _guard() -> EgressGuard:
    return EgressGuard(extra_hosts=(), extra_suffixes=())


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def test_guard_replaces_field_names_in_an_alert_dict() -> None:
    guard = _guard()
    out = guard.sanitize_obj(_alert())
    _assert_clean(json.dumps(out))
    # The same value has the same label in each field.
    user_label = out["user"]["name"]
    assert user_label.startswith("USER_")
    assert out["winlog"]["event_data"]["TargetUserName"] == user_label
    assert out["host"]["name"].startswith("HOST_")
    assert guard.desanitize_obj(out) == _alert()


def test_guard_replaces_field_names_in_alert_json_text() -> None:
    """The orchestrator sends the enriched alert as one JSON string."""
    guard = _guard()
    raw = json.dumps(_alert(), separators=(",", ":"))
    out = guard.sanitize_text(raw)
    _assert_clean(out)
    # The text stays JSON of the same shape, and it restores to the original.
    assert guard.desanitize_obj(json.loads(out)) == _alert()


def test_guard_labels_are_stable_across_alert_tool_result_and_prompt() -> None:
    guard = _guard()
    alert = guard.sanitize_obj(_alert())
    result = guard.sanitize_obj(_tool_result(), tool_name="t_get_event_raw")
    prompt = guard.sanitize_text(f"Was {USER} expected on {HOST}?")
    _assert_clean(json.dumps(result))
    _assert_clean(prompt)
    user_label, host_label = alert["user"]["name"], alert["host"]["name"]
    assert result["hits"][0]["user.name"] == user_label
    assert result["hits"][0]["hostname"] == host_label
    assert prompt == f"Was {user_label} expected on {host_label}?"


def test_guard_replaces_a_learned_name_in_later_free_text() -> None:
    """A name learned from a field is replaced in a later plain string."""
    guard = _guard()
    guard.sanitize_obj({"user": {"name": "asmith"}, "host": {"name": "printsrv"}})
    text = guard.sanitize_text("asmith printed on printsrv at noon")
    assert "asmith" not in text
    assert "printsrv" not in text


def test_guard_replaces_names_in_a_free_text_tool_result() -> None:
    guard = _guard()
    guard.sanitize_obj(_alert())
    text = guard.sanitize_text(f"hits: user {USER} on {HOST}; account {LOGON} on {NETBIOS}")
    _assert_clean(text)


def test_field_values_result_is_rekeyed_onto_its_field() -> None:
    """``t_field_values`` names the field once and lists bare values under it."""
    guard = _guard()
    out = guard.sanitize_obj(
        {"field": "user.name", "values": [{"value": "asmith", "count": 3}]},
        tool_name="t_field_values",
    )
    assert "asmith" not in json.dumps(out)


def test_strict_mode_passes_an_ordinary_windows_alert() -> None:
    """Finding P16a: the residue sweep blocked names the guard never replaced."""
    guard = _guard()
    alert = _alert()
    alert["http"] = {"request": {"body": f"username={USER}&next=/home"}}
    alert["process"] = {"working_directory": f"/home/{USER}/bin"}
    out = guard.sanitize_text(json.dumps(alert))
    guard.check_or_raise(out, fail_closed=True)
    later = guard.sanitize_text(f"{USER} logged on from {NETBIOS}")
    guard.check_or_raise(later, fail_closed=True)


def test_residue_still_catches_a_sanitize_miss() -> None:
    """The independent sweep flags a name that went through the guard unchanged.

    An escaped credential pair is no field and no credential text the guard
    reads, so the guard leaves it. The residue sweep reads the wire form and
    finds it, so the strict mode blocks the payload (finding D15).
    """
    guard = _guard()
    guard.sanitize_obj(_alert())
    text = guard.sanitize_text('note {\\"username\\":\\"asmith\\"} end')
    assert "asmith" in text
    assert guard.residue(text)
    with pytest.raises(EgressResidueError):
        guard.check_or_raise(text, fail_closed=True)


def test_a_short_realm_does_not_rewrite_a_public_domain_later() -> None:
    """A realm is learned without propagation, for the whole life of the guard."""
    guard = _guard()
    guard.sanitize_obj({"winlog": {"event_data": {"TargetDomainName": DOMAIN}}})
    text = guard.sanitize_text("beacon to corp.example.com")
    assert "corp.example.com" in text
    assert guard.residue(text) == []


async def test_local_tool_gets_the_real_value(settings_kratos: Settings) -> None:
    guard = _guard()
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = guard
    seen: list[str] = []

    async def t_get_event_raw(event_id: str) -> dict[str, Any]:
        """Fake read tool."""
        seen.append(event_id)
        return _tool_result()

    wrapped = _guarded(ctx, t_get_event_raw)
    labelled = guard.sanitize_obj(_alert())
    user_label = labelled["user"]["name"]
    out = await wrapped(f"user.name:{user_label}")
    assert seen == [f"user.name:{USER}"]
    _assert_clean(json.dumps(out))
    assert out["hits"][0]["user.name"] == user_label


# ---------------------------------------------------------------------------
# Finding P16c: two mappings, one label
# ---------------------------------------------------------------------------


def test_oracle_harvest_does_not_reuse_a_label_already_in_the_case() -> None:
    """The analyst label ``IP_01`` in the case must not name a second address.

    The analyst guard labelled 10.0.0.5 as IP_01 in a loop tool result. The
    Oracle case also holds the alert address 10.0.0.9. Before the fix, the
    Oracle harvest gave IP_01 to 10.0.0.9 too, so one label meant two machines.
    """
    guard = _guard()
    loop_result = guard.sanitize_obj({"hits": [{"source": {"ip": "10.0.0.5"}}]})
    analyst_label = loop_result["hits"][0]["source"]["ip"]
    case = {
        "alert": {"source": {"ip": "10.0.0.9"}},
        "loop_tool_results": [loop_result],
        "transcript": f"The loop found {analyst_label} beaconing.",
    }
    mapping = Mapping()
    sanitized = sanitize_case(case, mapping)
    assert sanitized["alert"]["source"]["ip"] != analyst_label
    answer = desanitize(f"{analyst_label} is the beaconing host.", mapping)
    assert guard.desanitize_obj(answer) == "10.0.0.5 is the beaconing host."


# ---------------------------------------------------------------------------
# End to end: the request bodies of the analyst model client
# ---------------------------------------------------------------------------
#
# The real model builders run. Only the provider is replaced: its HTTP client
# has a fake transport that records each request body and answers it. No
# request leaves the process.

_LABEL_RE = re.compile(r"\b(?:USER|HOST)_\d+\b")


def _completion(message: dict[str, Any], finish: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": "cmpl-1",
            "object": "chat.completion",
            "created": 0,
            "model": "test-model",
            "choices": [{"index": 0, "finish_reason": finish, "message": message}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        },
    )


def _tool_call(name: str, args: dict[str, Any], n: int) -> httpx.Response:
    call = {
        "id": f"call_{n}",
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(args)},
    }
    return _completion({"role": "assistant", "content": None, "tool_calls": [call]}, "tool_calls")


def _filler(schema: dict[str, Any]) -> dict[str, Any]:
    """Valid arguments for an output tool, from its JSON schema."""
    props = schema.get("properties", {})
    if "verdict" in props:
        return {
            "verdict": "needs_more_info",
            "confidence": 0.3,
            "summary": "The evidence does not settle the logon.",
            "citations": [],
            "recommended_actions": [],
            "gap_for_investigator": None,
        }
    out: dict[str, Any] = {}
    for name in schema.get("required", []):
        spec = props.get(name, {})
        kind = spec.get("type")
        if "enum" in spec:
            out[name] = spec["enum"][0]
        elif kind == "string":
            out[name] = "Nothing found."
        elif kind == "number":
            out[name] = 0.4
        elif kind == "integer":
            out[name] = 0
        elif kind == "boolean":
            out[name] = False
        elif kind == "array":
            out[name] = []
        else:
            out[name] = None
    return out


class _FakeModelServer:
    """Answers each analyst request and records its body.

    The first request that offers the probe tool gets a call to it with a
    plain id. The next one gets a call whose argument is the user label the
    model has seen, so the test can prove the local tool reads the real value.
    After that, it calls the output tool, or answers in text.
    """

    def __init__(self) -> None:
        self.bodies: list[str] = []
        self.probes = 0

    def _contents(self, body: dict[str, Any]) -> str:
        return json.dumps(body.get("messages", []))

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.bodies.append(request.content.decode())
        tools = {t["function"]["name"]: t["function"] for t in body.get("tools") or []}
        if "t_get_event_raw" in tools and self.probes < 2:
            self.probes += 1
            if self.probes == 1:
                return _tool_call("t_get_event_raw", {"event_id": "evt-1"}, self.probes)
            users = re.findall(r"\bUSER_\d+\b", self._contents(body))
            return _tool_call(
                "t_get_event_raw", {"event_id": users[0] if users else "evt-2"}, self.probes
            )
        final = next((n for n in tools if n.startswith("final_result")), None)
        if final is not None:
            return _tool_call(final, _filler(tools[final]["parameters"]), 99)
        return _completion({"role": "assistant", "content": "No further evidence."}, "stop")

    def provider(self) -> Any:
        client = AsyncOpenAI(
            base_url="http://model.invalid/v1",
            api_key="test",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(self.handler)),
            max_retries=0,
        )
        return OpenAIProvider(openai_client=client)


class _RawTool:
    """The fake ``get_event_raw``: records the id it gets, returns the fixture."""

    def __init__(self) -> None:
        self.ids: list[str] = []

    async def __call__(self, event_id: str, **_kw: Any) -> dict[str, Any]:
        self.ids.append(event_id)
        return _tool_result()


def _assert_bodies_clean(bodies: list[str]) -> None:
    assert bodies, "the analyst model was never called"
    for body in bodies:
        # The body is JSON, so a backslash in a value is doubled there.
        _assert_clean(json.dumps(json.loads(body)["messages"]).replace("\\\\", "\\"))


def _assert_labels_stable(bodies: list[str]) -> None:
    """Each request names one user label and one host label for the same values."""
    tool_bodies = [b for b in bodies if '"role": "tool"' in b or '"role":"tool"' in b]
    assert tool_bodies, "no request carried a tool result"
    for body in tool_bodies:
        for message in json.loads(body)["messages"]:
            if message.get("role") != "tool":
                continue
            result = json.loads(message["content"])
            # A chat tool result arrives in the untrusted envelope.
            result = result.get("data", result)
            hit = result["hits"][0]
            assert hit["user.name"].startswith("USER_")
            assert hit["hostname"].startswith("HOST_")
            assert hit["message"].endswith(f"on {hit['hostname']} from {_netbios_label(hit)}")


def _netbios_label(hit: dict[str, Any]) -> str:
    return hit["message"].rsplit(" from ", 1)[1]


def _enriched() -> Any:
    from soc_ai.so_client.models import SoAlert
    from soc_ai.tools.get_alert_context import EnrichedAlertContext

    return EnrichedAlertContext(
        alert=SoAlert(
            id="alert-001",
            severity_label="medium",
            rule_name="Logon from an unusual workstation",
            host_name=HOST,
            user_name=USER,
            message=f"Logon by {LOGON} from {NETBIOS} to {HOST}",
        ),
        host_events=[SoAlert(id="evt-0", host_name=NETBIOS, user_name=LOGON)],
        user_events=[],
        community_id_events=[],
        process_events=[],
        file_events=[],
        pivot_summary={"community_id": 0, "host": 1, "user": 0, "process": 0, "file": 0},
    )


async def test_investigation_sends_no_name_and_tools_get_real_values(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.orchestrator import investigate

    settings_kratos.analyst_cloud_redaction = True
    # The strict mode is on: an ordinary alert now passes it (finding P16a).
    settings_kratos.analyst_redaction_fail_closed = True
    settings_kratos.investigate_when_unsure = True
    server, raw = _FakeModelServer(), _RawTool()
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())

    async def _stub_enriched(alert_id: str, **_kw: Any) -> Any:
        return _enriched()

    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch(
            "soc_ai.tools.get_alert_context.get_enriched_alert_context",
            side_effect=_stub_enriched,
        ),
        patch("soc_ai.agent.toolset.get_event_raw", raw),
    ):
        events = [ev async for ev in investigate("alert-001", ctx=ctx)]

    kinds = [e.kind for e in events]
    assert "egress_blocked" not in kinds
    assert kinds[-1] == "done", [(e.kind, str(e.payload)[:300]) for e in events[-3:]]
    _assert_bodies_clean(server.bodies)
    _assert_labels_stable(server.bodies)
    # The local tool read the real value behind the label the model sent.
    assert raw.ids[-1] == USER
    # The alert JSON and the tool result use one label for the user.
    first = json.loads(server.bodies[0])["messages"]
    user_label = re.search(r'\\"user_name\\":\\"(USER_\d+)\\"', json.dumps(first))
    assert user_label is not None
    assert all(user_label.group(1) in body for body in server.bodies if '"role": "tool"' in body)


async def test_hunt_sends_no_name_and_tools_get_real_values(settings_kratos: Settings) -> None:
    from soc_ai.api import hunt_runner

    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.analyst_redaction_fail_closed = True
    server, raw = _FakeModelServer(), _RawTool()
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())

    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch("soc_ai.agent.toolset.get_event_raw", raw),
        patch.object(hunt_runner, "inventory_prompt_block", AsyncMock(return_value="")),
    ):
        events = [ev async for ev in hunt_runner.run_hunt(ctx, objective="hunt for unusual logons")]

    kinds = [e.kind for e in events]
    assert "error" not in kinds, events[-1].payload
    assert raw.ids == ["evt-1", USER]
    _assert_bodies_clean(server.bodies)
    _assert_labels_stable(server.bodies)


async def test_chat_turn_sends_no_name_and_tools_get_real_values(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.chat_agent import build_chat_context_block
    from soc_ai.webui.chat_turn import ChatTurnSpec, TurnInputs, run_chat_turn

    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.analyst_redaction_fail_closed = True
    server, raw = _FakeModelServer(), _RawTool()
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    finished: list[dict[str, Any]] = []

    async def _finish(*, content: str, status: str, meta: Any) -> None:
        finished.append({"content": content, "status": status})

    seed = build_chat_context_block(
        alert_summary="Logon from an unusual workstation (198.51.100.7)",
        verdict="needs_more_info",
        confidence=0.3,
        rationale=f"{USER} logged on to {HOST} from {NETBIOS} as {LOGON}.",
        summary=None,
    )

    async def _prepare() -> TurnInputs:
        return TurnInputs(
            ctx=ctx,
            seed_context=seed,
            egress_seed=_enriched().model_dump(mode="json"),
            question=f"Was {USER} expected on {HOST}?",
        )

    state = MagicMock()
    state.settings = settings_kratos
    state.db_sessionmaker = None
    spec = ChatTurnSpec(row_id=1, label="chat", timeout_s=30, finish=_finish, prepare=_prepare)
    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch("soc_ai.agent.toolset.get_event_raw", raw),
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
    ):
        await run_chat_turn(state, spec)

    assert finished and finished[-1]["status"] == "done", finished
    assert raw.ids == ["evt-1", USER]
    _assert_bodies_clean(server.bodies)
    _assert_labels_stable(server.bodies)
    # The answer the analyst reads carries real values again.
    assert "USER_" not in finished[-1]["content"]


def test_json_text_keeps_its_layout() -> None:
    """Only the values change: the layout and the outer white space stay."""
    guard = _guard()
    for raw in (
        json.dumps({"user": {"name": USER}}, separators=(",", ":")),
        json.dumps({"user": {"name": USER}}, indent=2),
        "\n" + json.dumps([{"host.name": HOST}]) + "\n",
    ):
        out = guard.sanitize_text(raw)
        _assert_clean(out)
        assert out.replace("USER_01", USER).replace("HOST_01", HOST) == raw


# ---------------------------------------------------------------------------
# Review of item 3 (2026-12-21): defects D1 to D15
# ---------------------------------------------------------------------------


class _ToolRecorder:
    """A stand-in agent that records each tool closure it registers."""

    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool_plain(self, **_kw: Any) -> Any:
        def _decorate(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _decorate


def _chat_tools(ctx: InvestigationContext) -> dict[str, Any]:
    from soc_ai.agent.toolset import register_read_tools

    recorder = _ToolRecorder()
    register_read_tools(recorder, ctx, role="chat")  # type: ignore[arg-type]
    return recorder.tools


async def test_chat_tool_results_are_rekeyed_inside_the_envelope(
    settings_kratos: Settings,
) -> None:
    """D1: the chat envelope went on before the guard, so no re-key applied."""
    from types import SimpleNamespace

    from soc_ai.dossier.coverage import HostAgent, HostCoverage
    from soc_ai.dossier.resolve import ResolvedDossier, ResolvedField

    settings_kratos.dossier_enabled = True
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = _guard()
    ctx.db_sessionmaker = MagicMock()
    ctx.db_sessionmaker.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
    ctx.db_sessionmaker.return_value.__aexit__ = AsyncMock(return_value=False)
    tools = _chat_tools(ctx)

    values = {"field": "user.name", "values": [{"value": USER}, {"value": "asmith"}]}
    oql = MagicMock()
    oql.model_dump.return_value = {
        "total": 2,
        "hits": [],
        "aggregations": {"by_user_name": {"buckets": [{"key": USER, "doc_count": 2}]}},
    }
    dossier = ResolvedDossier(
        ip="10.0.0.9",
        found=True,
        fields={
            "hostname": ResolvedField(
                field="hostname",
                value=HOST,
                source="dhcp",
                reason=None,
                evidence={"dhcp": f"{HOST} (from dhcp)"},
                operator_actor=USER,
            )
        },
    )
    identity = SimpleNamespace(addresses=["10.0.0.9"], names=[HOST], agent_ids=[])
    coverage = HostCoverage(read_ok=True, names=[HOST], agents=[HostAgent(name=HOST, count=1)])
    with (
        patch("soc_ai.agent.toolset.field_values", AsyncMock(return_value=values)),
        patch("soc_ai.agent.toolset.query_events_oql", AsyncMock(return_value=oql)),
        patch(
            "soc_ai.agent.toolset.dossier_store.get_dossier",
            AsyncMock(return_value=(MagicMock(), [])),
        ),
        patch("soc_ai.agent.toolset.host_identity", AsyncMock(return_value=identity)),
        patch("soc_ai.agent.toolset.resolve_dossier_from_settings", return_value=dossier),
        patch("soc_ai.agent.toolset.host_coverage", AsyncMock(return_value=coverage)),
    ):
        results = [
            await tools["t_field_values"]("user.name"),
            await tools["t_query_events_oql"]("event.dataset:system.security | groupby user.name"),
            await tools["t_host_dossier"]("10.0.0.9"),
        ]
    for result in results:
        # The envelope stays the outer shape, and the data in it is clean.
        assert result["untrusted"] is True
        text = json.dumps(result)
        assert USER not in text, text
        assert HOST not in text, text
        assert "asmith" not in text, text


def test_round2_targeted_result_is_sanitized_as_a_structure() -> None:
    """D2: the round 2 message wrote the raw result as text, with no field role."""
    from soc_ai.agent.prompts import build_synth_first_round2_user_message
    from soc_ai.triage_models import TargetedGap

    raw = {
        "hits": [
            {
                "host": {"name": "hrdb"},
                "user": {"name": "asmith"},
                "winlog": {"event_data": {"WorkstationName": "hrdb"}},
            }
        ]
    }
    gap = TargetedGap(
        question="Who logged on from the source?",
        tool_name="t_query_events_oql",
        tool_args={"query": "source.ip:10.0.0.5"},
        why_this_matters="It names the account.",
    )

    def _message(guard: EgressGuard, result: Any) -> str:
        msg = build_synth_first_round2_user_message(
            alert_id="a2",
            enriched_ctx_json="{}",
            materialized_evidence=[],
            candidate=None,
            round1_gap=gap,
            targeted_tool_result=result,
        )
        return guard.sanitize_text(msg)

    # The old order: the text pass alone leaves the host name in clear.
    assert "hrdb" in _message(_guard(), raw)
    # The fixed order of the orchestrator: a structure pass first.
    guard = _guard()
    out = _message(guard, guard.sanitize_obj(raw, tool_name=gap.tool_name))
    assert "hrdb" not in out
    assert "asmith" not in out


async def test_investigation_round2_sends_no_name_of_the_targeted_result(
    settings_kratos: Settings,
) -> None:
    """D2 end to end: round 1 asks for a gap, the loop does not run."""
    from soc_ai.agent.orchestrator import investigate

    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.investigate_when_unsure = False
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    gap = {
        "question": "Who logged on from the source?",
        "tool_name": "t_query_events_oql",
        "tool_args": {"query": "source.ip:198.51.100.7"},
        "why_this_matters": "It names the account.",
    }

    class _GapServer(_FakeModelServer):
        def handler(self, request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content)
            self.bodies.append(request.content.decode())
            tools = {t["function"]["name"]: t["function"] for t in body.get("tools") or []}
            final = next((n for n in tools if n.startswith("final_result")), None)
            if final is not None:
                args = _filler(tools[final]["parameters"])
                if len(self.bodies) == 1 and "gap_for_investigator" in args:
                    args["gap_for_investigator"] = gap
                return _tool_call(final, args, len(self.bodies))
            return _completion({"role": "assistant", "content": "No further evidence."}, "stop")

    server = _GapServer()
    targeted = {
        "total": 1,
        "hits": [
            {
                "host": {"name": "hrdb"},
                "user": {"name": "asmith"},
                "winlog": {"event_data": {"WorkstationName": "hrdb"}},
            }
        ],
    }

    async def _stub_enriched(alert_id: str, **_kw: Any) -> Any:
        return _enriched()

    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch(
            "soc_ai.tools.get_alert_context.get_enriched_alert_context",
            side_effect=_stub_enriched,
        ),
        patch(
            "soc_ai.agent.targeted_investigator.run_targeted_investigation",
            AsyncMock(return_value=targeted),
        ),
    ):
        events = [ev async for ev in investigate("alert-001", ctx=ctx)]

    kinds = [e.kind for e in events]
    assert "targeted_tool_result" in kinds, kinds
    # The local event keeps the raw result.
    local = next(e for e in events if e.kind == "targeted_tool_result")
    assert local.payload["result"] == targeted
    assert len(server.bodies) >= 2
    for body in server.bodies:
        text = json.dumps(json.loads(body)["messages"])
        assert "hrdb" not in text
        assert "asmith" not in text


def _network_enriched() -> Any:
    from soc_ai.dossier.coverage import HostAgent, HostCoverage
    from soc_ai.so_client.models import SoAlert
    from soc_ai.tools.get_alert_context import EndpointCoverage, EnrichedAlertContext

    coverage = HostCoverage(
        read_ok=True,
        addresses=["10.0.0.9"],
        names=[HOST],
        agents=[HostAgent(id="a-1", name=HOST, os="windows", count=5)],
    )
    return EnrichedAlertContext(
        alert=SoAlert(
            id="alert-002",
            rule_name="ET POLICY Executable over SMB",
            source_ip="10.0.0.5",
            destination_ip="10.0.0.9",
        ),
        host_coverage=[EndpointCoverage(ip="10.0.0.9", end="destination", coverage=coverage)],
        host_pivot_note=f"The host pivot ran on {HOST}.",
    )


def test_host_coverage_names_of_a_network_alert_are_replaced() -> None:
    """D3: soc-ai resolved the host name, and no field taught the guard."""
    from soc_ai.agent import prompts

    enriched = _network_enriched()
    guard = _guard()
    out = guard.sanitize_text(enriched.model_dump_json())
    assert HOST not in out
    block = prompts.format_host_coverage_block(enriched.host_coverage, enriched.host_pivot_note)
    assert HOST not in guard.sanitize_text(block)


async def test_investigation_of_a_network_alert_sends_no_coverage_name(
    settings_kratos: Settings,
) -> None:
    """D3 end to end: the investigation prompt names the coverage hosts."""
    from soc_ai.agent.orchestrator import investigate

    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.investigate_when_unsure = True
    server = _FakeModelServer()
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())

    async def _stub_enriched(alert_id: str, **_kw: Any) -> Any:
        return _network_enriched()

    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch(
            "soc_ai.tools.get_alert_context.get_enriched_alert_context",
            side_effect=_stub_enriched,
        ),
        patch("soc_ai.agent.toolset.get_event_raw", _RawTool()),
    ):
        events = [ev async for ev in investigate("alert-002", ctx=ctx)]

    assert events[-1].kind == "done"
    assert server.bodies
    for body in server.bodies:
        assert HOST not in json.dumps(json.loads(body)["messages"])


def _dossier_ctx(settings: Settings, guard: EgressGuard | None) -> InvestigationContext:
    settings.dossier_enabled = True
    settings.dossier_context_enabled = True
    ctx = InvestigationContext(settings=settings, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = guard
    ctx.db_sessionmaker = MagicMock()
    ctx.db_sessionmaker.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
    ctx.db_sessionmaker.return_value.__aexit__ = AsyncMock(return_value=False)
    return ctx


async def _dossier_block(ctx: InvestigationContext) -> str:
    from types import SimpleNamespace

    from soc_ai.dossier.prompt import host_dossier_prompt_block
    from soc_ai.dossier.resolve import ResolvedDossier, ResolvedField

    resolved = ResolvedDossier(
        ip="10.0.0.9",
        found=True,
        fields={
            "hostname": ResolvedField(
                field="hostname",
                value=HOST,
                source="dhcp",
                confidence=0.9,
                strength="strong",
                reason=None,
                evidence={"dhcp": f"{HOST} (from dhcp)"},
            ),
            "domain_membership": ResolvedField(
                field="domain_membership", value=DOMAIN, source="kerberos", reason=None
            ),
        },
    )
    row = SimpleNamespace(host_key="10.0.0.9")
    with (
        patch(
            "soc_ai.store.host_dossier.get_dossiers",
            AsyncMock(return_value=[(row, [])]),
        ),
        patch("soc_ai.dossier.prompt.resolve_dossier_from_settings", return_value=resolved),
    ):
        return await host_dossier_prompt_block({"10.0.0.9": "destination"}, ctx=ctx)


async def test_dossier_block_teaches_the_guard_its_hostname(settings_kratos: Settings) -> None:
    """D3: the dossier block names the hostname in prose after the guard."""
    guard = _guard()
    ctx = _dossier_ctx(settings_kratos, guard)
    block = await _dossier_block(ctx)
    assert HOST in block
    out = guard.sanitize_text(block)
    assert HOST not in out
    # The realm is labelled where it stands and does not rewrite a public name.
    assert "corp.example.com" in guard.sanitize_text("beacon to corp.example.com")


async def test_chat_turn_learns_the_dossier_names_of_its_seed(settings_kratos: Settings) -> None:
    """D3, host chat: the seed is composed before the turn builds its guard."""
    from soc_ai.webui.chat_turn import ChatTurnSpec, TurnInputs, run_chat_turn

    settings_kratos.analyst_cloud_redaction = True
    server = _FakeModelServer()
    ctx = _dossier_ctx(settings_kratos, None)
    seed = await _dossier_block(ctx)
    assert HOST in seed
    finished: list[dict[str, Any]] = []

    async def _finish(*, content: str, status: str, meta: Any) -> None:
        finished.append({"content": content, "status": status})

    async def _prepare() -> TurnInputs:
        return TurnInputs(ctx=ctx, seed_context=seed, question="What is this host?")

    state = MagicMock()
    state.settings = settings_kratos
    state.db_sessionmaker = None
    spec = ChatTurnSpec(row_id=1, label="chat", timeout_s=30, finish=_finish, prepare=_prepare)
    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch("soc_ai.agent.toolset.get_event_raw", _RawTool()),
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
    ):
        await run_chat_turn(state, spec)

    assert finished, "the turn did not finish"
    assert server.bodies
    for body in server.bodies:
        assert HOST not in json.dumps(json.loads(body)["messages"])


def test_json_text_inside_a_field_keeps_its_field_roles() -> None:
    """D4: the EVE record of a Suricata alert is JSON text in ``message``."""
    eve = {
        "src_ip": "10.0.0.5",
        "http": {"hostname": HOST, "url": "/share/x.exe"},
        "smb": {"ntlmssp": {"user": USER, "host": HOST, "domain": DOMAIN}},
    }
    raw = {"id": "a1", "message": json.dumps(eve)}
    guard = _guard()
    out = guard.sanitize_obj(raw)
    message = json.loads(out["message"])
    assert message["http"]["hostname"].startswith("HOST_")
    assert message["smb"]["ntlmssp"]["host"] == message["http"]["hostname"]
    assert message["smb"]["ntlmssp"]["user"].startswith("USER_")
    assert message["smb"]["ntlmssp"]["domain"] != DOMAIN
    # The text keeps its layout, and it restores to the original.
    assert guard.desanitize_obj(out) == raw
    # The same holds in a list and in a JSON text of the whole alert.
    assert HOST not in guard.sanitize_text(json.dumps([raw]))


# Each field the OQL whitelist admits whose value is a user or a host name.
_NAME_FIELDS: tuple[tuple[str, Any], ...] = (
    ("ssl.server_name", HOST),
    ("tls.client.server_name", HOST),
    ("http.virtual_host", HOST),
    ("dns.query.name", HOST),
    ("dns.question.name", HOST),
    ("destination.domain", HOST),
    ("destination.address", HOST),
    ("server.domain", HOST),
    ("url.domain", HOST),
    ("observer.hostname", HOST),
    ("host.name", HOST),
    ("dhcp.hostname", HOST),
    ("user.target.name", USER),
    ("user.effective.name", USER),
    ("user.full_name", USER),
    ("user.id", USER),
    ("user.name", USER),
    ("kerberos.service", f"cifs/{HOST}"),
    ("kerberos.client", f"{USER}/CORP.EXAMPLE"),
    ("rdp.cookie", USER),
    ("osquery.user", USER),
    ("osquery.username", USER),
    ("winlog.event_data.MemberName", f"CN={USER},OU=Staff,DC=corp,DC=example"),
    ("winlog.event_data.TargetUserName", USER),
    ("winlog.event_data.SubjectUserName", USER),
    ("winlog.event_data.ServiceName", USER),
    ("winlog.event_data.WorkstationName", HOST),
    ("related.user", [USER]),
    ("related.hosts", [HOST]),
    # Recheck finding N5: the leaves that the prefixes of the whitelist allow.
    ("tls.sni", HOST),
    ("dns.rrname", HOST),
    ("http.http_refer", f"http://{HOST}/portal"),
    ("url.full", f"http://{HOST}/app"),
    ("url.original", f"http://{HOST}/app"),
    ("http.request.referrer", f"http://{HOST}/portal"),
    ("user.email", f"{USER}@corp.lan"),
    ("ssh.user", USER),
    ("rdp.client_name", HOST),
    ("dhcp.client_fqdn", f"{HOST}.corp.lan"),
    ("ssl.subject", f"CN={HOST},O=Example"),
    ("x509.san.dns", [HOST]),
    ("dns.answers.name", HOST),
)

# Whitelist fields whose name matches the name pattern below but whose value
# is no user or host name, with the reason.
_NOT_A_NAME: dict[str, str] = {
    "dns.highest_registered_domain": "a registered public domain, never one label",
    "dns.top_level_domain": "a top-level domain",
    "server.bytes": "a byte count",
    "user_agent.original": "a client program string",
    "winlog.event_data.AuthenticationPackageName": "a package such as NTLM",
    "winlog.event_data.LogonProcessName": "a process such as User32",
    "winlog.event_data.LmPackageName": "a package such as NTLM V2",
    "winlog.event_data.threat_name": "a malware family",
    "winlog.event_data.Severity Name": "a severity word",
    "winlog.event_data.Action Name": "an action word",
    "winlog.event_data.IpAddress": "an address: the IP rule applies",
    "winlog.event_data.MemberSid": "an account id: the user id rule applies",
    "winlog.event_data.ObjectName": "a path; a name in it leaves as it is (docs)",
    "winlog.event_data.SubjectDomainName": "a realm: the realm rule applies",
    "winlog.event_data.TargetDomainName": "a realm: the realm rule applies",
}


def _nest(path: str, value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    cur = out
    parts = path.split(".")
    for part in parts[:-1]:
        cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value
    return out


def test_each_name_field_of_the_whitelist_is_replaced() -> None:
    """D5: the guard knew a fixed list, and 24 of 36 queryable fields left."""
    from soc_ai.so_client.oql import get_whitelist

    whitelist = get_whitelist()
    for path, value in _NAME_FIELDS:
        assert whitelist.is_allowed(path), path
        out = _guard().sanitize_obj(
            {"total": 1, "hits": [_nest(path, value)]}, tool_name="t_query_events_oql"
        )
        text = json.dumps(out)
        assert USER not in text and HOST not in text, (path, text)


def test_a_new_name_field_of_the_whitelist_needs_a_rule() -> None:
    """D5: an exact whitelist field with a name role fails here until it has a rule."""
    data = json.loads(
        (
            __import__("pathlib").Path(__file__).parents[1] / "soc_ai/so_client/oql_fields.json"
        ).read_text()
    )
    pattern = re.compile(
        r"(name|user|host|domain|address|cookie|server|member|computer|workstation|account)",
        re.IGNORECASE,
    )
    covered = {path for path, _ in _NAME_FIELDS}
    missing = [
        f
        for f in data["exact_fields"]
        if pattern.search(f) and f not in covered and f not in _NOT_A_NAME
    ]
    assert missing == [], f"add a redaction rule and a _NAME_FIELDS row for {missing}"


def test_public_names_still_pass_on_the_new_domain_fields() -> None:
    """A public FQDN on an SNI or a destination domain is evidence, so it passes."""
    out = _guard().sanitize_obj(
        {
            "ssl": {"server_name": "update.example.com"},
            "destination": {"domain": "cdn.example.net", "address": "update.example.com"},
            "dns": {"question": {"name": "www.example.org"}},
        }
    )
    assert out["ssl"]["server_name"] == "update.example.com"
    assert out["destination"]["domain"] == "cdn.example.net"
    assert out["destination"]["address"] == "update.example.com"
    assert out["dns"]["question"]["name"] == "www.example.org"
    private = _guard().sanitize_obj({"destination": {"address": "10.0.0.9"}})
    assert private["destination"]["address"].startswith("IP_")


def test_restore_gives_the_oracle_one_label_for_one_machine() -> None:
    """D6: both settings on, the Oracle case held two labels for one address."""
    from pydantic_ai.messages import ModelRequest, ToolReturnPart, UserPromptPart
    from soc_ai.agent.orchestrator import _desanitize_messages
    from soc_ai.oracle.client import _extract_tool_results

    guard = _guard()
    labelled = guard.sanitize_obj(
        {"hits": [{"source": {"ip": "10.0.0.5"}, "host": {"name": HOST}}]},
        tool_name="t_query_events_oql",
    )
    ip_label = labelled["hits"][0]["source"]["ip"]
    host_label = labelled["hits"][0]["host"]["name"]
    messages = [
        ModelRequest(parts=[UserPromptPart(content=f"Triage {ip_label}.")]),
        ModelRequest(
            parts=[
                ToolReturnPart(tool_name="t_query_events_oql", content=labelled, tool_call_id="c1")
            ]
        ),
    ]
    transcript = f"{ip_label} ({host_label}) is the beaconing host."
    restored = _desanitize_messages(messages, guard)
    case = {
        "alert": {"source": {"ip": "10.0.0.5"}, "host": {"name": HOST}},
        "loop": _extract_tool_results(restored),
        "transcript_text": str(guard.desanitize_obj(transcript)),
    }
    assert "10.0.0.5" in json.dumps(case["loop"])
    sanitized = sanitize_case(case, Mapping())
    text = json.dumps(sanitized)
    assert "10.0.0.5" not in text and HOST not in text
    assert len(set(re.findall(r"\bIP_\d+\b", text))) == 1
    assert len(set(re.findall(r"\bHOST_\d+\b", text))) == 1
    # The labelled originals stay as they were for the analyst path.
    assert messages[1].parts[0].content == labelled


def test_two_casings_of_one_name_get_one_label() -> None:
    """D7: ``filesrv07`` in host.name and ``FILESRV07`` in computer_name."""
    guard = _guard()
    event = {
        "host": {"name": HOST},
        "user": {"name": USER},
        "winlog": {
            "computer_name": HOST.upper(),
            "event_data": {"WorkstationName": HOST.upper(), "TargetUserName": "JDoe"},
        },
    }
    out = guard.sanitize_obj(event)
    text = json.dumps(out)
    assert len(set(re.findall(r"\bHOST_\d+\b", text))) == 1
    assert len(set(re.findall(r"\bUSER_\d+\b", text))) == 1
    # The restore writes the first form.
    assert guard.desanitize_obj(out["winlog"]["computer_name"]) == HOST


def test_short_name_of_a_learned_fqdn_is_replaced() -> None:
    """D8: the guard learned ``filesrv07.corp.example`` and left ``filesrv07``."""
    guard = _guard()
    out = guard.sanitize_obj(
        {
            "host": {"name": f"{HOST}.corp.example"},
            "message": f"{HOST}.corp.example and {HOST} answered; {HOST.upper()} too",
        }
    )
    assert HOST not in out["message"].lower()
    label = out["host"]["name"]
    assert out["message"] == f"{label} and {label} answered; {label} too"
    guard.check_or_raise(out["message"], fail_closed=True)
    # A public first label is not learned.
    other = _guard()
    other.sanitize_obj({"host": {"name": "www.example.com"}})
    assert other.sanitize_text("www is up") == "www is up"


def test_settings_help_states_the_limit_of_the_redaction() -> None:
    """D10: the console stated an absolute claim that the docs corrected."""
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY

    redact = WHITELIST_BY_KEY["analyst_cloud_redaction"]
    strict = WHITELIST_BY_KEY["analyst_redaction_fail_closed"]
    assert "A name that no rule finds leaves as it is." in redact.help
    assert "fixed list of fields" in redact.help
    # The console help keeps the sentence limit of the prose rules.
    assert all(len(sentence.split()) <= 25 for sentence in redact.help.split(". "))
    assert "residue check" in strict.label
    assert "The check does not find a name that no rule finds." in strict.help
    for spec in (redact, strict):
        assert "still holds an internal identifier" not in f"{spec.label} {spec.help}"


def test_a_builtin_account_and_a_word_stay_readable() -> None:
    """D11: ``SYSTEM`` in user.name became a label in all text."""
    text = "The system process on the file system started. Operating system: Windows"
    out = _guard().sanitize_obj({"user": {"name": "SYSTEM"}, "message": text})
    assert out == {"user": {"name": "SYSTEM"}, "message": text}
    out = _guard().sanitize_obj({"user": {"name": "root"}, "message": "root cause unknown"})
    assert out["message"] == "root cause unknown"
    # A host name that is a common word is labelled in its field only.
    guard = _guard()
    out = guard.sanitize_obj({"host": {"name": "after"}, "message": "after the logon"})
    assert out["host"]["name"].startswith("HOST_")
    assert out["message"] == "after the logon"
    # The Oracle path keeps its harvest: the field value gets a label.
    oracle = sanitize_case({"user": {"name": "SYSTEM"}}, Mapping())
    assert oracle["user"]["name"].startswith("USER_")


def test_deep_json_text_takes_the_plain_pass() -> None:
    """D12: a deeply nested JSON text raised RecursionError."""
    guard = _guard()
    deep = "[" * 3000 + "]" * 3000
    assert guard.sanitize_text(deep) == deep
    assert guard.sanitize_obj({"objective": deep}) == {"objective": deep}


def test_a_tuple_payload_gets_the_field_harvest() -> None:
    """D13: a tuple skipped the harvest."""
    out = _guard().sanitize_obj(({"user.name": USER},))
    assert isinstance(out, tuple)
    assert out[0]["user.name"].startswith("USER_")


async def test_an_unknown_label_in_a_tool_argument_is_refused(settings_kratos: Settings) -> None:
    """D14: a query for an invented label ran and returned nothing."""
    guard = _guard()
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = guard
    seen: list[str] = []

    async def t_get_event_raw(event_id: str) -> dict[str, Any]:
        """Fake read tool."""
        seen.append(event_id)
        return _tool_result()

    wrapped = _guarded(ctx, t_get_event_raw)
    labelled = guard.sanitize_obj(_alert())
    out = await wrapped("host.name:HOST_99")
    assert seen == []
    assert out["reason"] == "unknown_label"
    # A label the guard allocated still restores.
    await wrapped(f"user.name:{labelled['user']['name']}")
    assert seen == [f"user.name:{USER}"]


def test_report_restore_counts_an_unknown_label(caplog: Any) -> None:
    """D14: the stored report kept ``HOST_99`` as text with no record of it."""
    from soc_ai.agent.orchestrator import _desanitize_report
    from soc_ai.triage_models import TriageReport

    guard = _guard()
    labelled = guard.sanitize_obj(_alert())
    report = TriageReport(
        verdict="needs_more_info",
        confidence=0.3,
        summary=f"{labelled['user']['name']} logged on. Also HOST_99.",
        citations=[],
        recommended_actions=[],
    )
    with caplog.at_level("WARNING"):
        restored = _desanitize_report(report, guard)
    assert restored.summary == f"{USER} logged on. Also HOST_99."
    assert "1 label(s)" in caplog.text
    assert "HOST_99" not in caplog.text
