"""The scripted model of the testbed (scripts/testbed/mock_llm.py).

The first half checks the request and answer forms over HTTP. The second half
runs the real app against the scripted model and the fake grid, both on
ephemeral loopback ports.
"""

from __future__ import annotations

import asyncio
import http.client
import itertools
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, get_args
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pydantic_ai import Agent, NativeOutput, PromptedOutput
from scripts.demo import mock_es, story
from scripts.testbed import mock_llm
from soc_ai.agent.hunt import HuntReport
from soc_ai.agent.models import build_synthesizer_model
from soc_ai.agent.prompts import format_more_tools_block
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.oracle.client import ORACLE_SYSTEM_PROMPT, _parse_oracle_verdict
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker
from soc_ai.store.leads import evidence_block_for
from soc_ai.store.models import EntityObservation, HostMachine
from soc_ai.triage_models import Impact, InvestigationTranscript, TriageReport, WriteToolName
from soc_ai.webui.probes import probe_model_fitness

from tests.testbed_server import serve_in_thread

REPO = Path(__file__).resolve().parents[1]
CASE_SCRIPT = REPO / "scripts" / "testbed" / "fixtures" / "case_script.json"
GUIDE = REPO / "scripts" / "testbed" / "README.md"
START = REPO / "scripts" / "testbed" / "start.sh"
# Three alerts of the public demo that have no recording with a report.
ALERT = "w0oTctcrIBm23fI4XEli"
CASE_ALERT = "jMV2fgOfBH7AIbzBXvRD"
OTHER_ALERT = "q3EEU7dhiVF07amhVp0H"
RULE = "ET INFO Observed DNS Query to .cloud TLD"
# Three alerts with a recording: of ``replays``, of ``investigations``, and a short one.
RECORDED = ("8N6cTp8BwxVkvmc70vrZ", "giGnNJ8BHgFdQVgfxbFA", "5yePpRXR01bekZLrFVtN")
# The recorded calls that a replay cannot make. soc-ai gives t_beacon_profile to a hunt
# only, and it offers t_get_playbooks only when the grid holds a playbook. Each
# recorded t_get_playbooks call gave an empty list.
NEVER_OFFERED = {"t_beacon_profile", "t_get_playbooks"}
# The prompt of these two alerts holds the text of the rule, so soc-ai drops the tool.
RULE_IN_PROMPT = {"giGnNJ8BHgFdQVgfxbFA", "2CZJNZ8BHgFdQVgfPqK2"}
# An evidence gate of soc-ai lowers these recorded verdicts. The last five made one
# kind of lookup, and soc-ai refused it. A refused call is no evidence and resolves no
# citation (F2 and F3 of the 1.6.2 panel). In the two alerts of NO_REASON_LEFT, each
# sentence of the recorded summary names a machine. No record of a copy holds a name, and
# the recorded report gives no address for it. A report that gives an address of a record
# keeps its sentences, with the address in the place of the name.
NO_REASON_LEFT = {
    "2VoGT5YC551nh84C3k80",
    "6ddy5HXJwx936RC7RJ6o",
}
LOWERED = NO_REASON_LEFT | {
    "BrFAqUE5xphNCjf3as4J",
    "KP8NUInJQOwf0XzOJxHY",
    "5yePpRXR01bekZLrFVtN",
    "BK8SVmwbAbHaEgSq57ps",
    "XvDRLPU7COGGpU1nT4Ug",
    "jDB1CTlIjzjydUDyXWHG",
    "wBNHh2s4DB1EM2CndVTm",
}
# Three alerts whose recorded summary names a machine. The last one keeps no sentence
# when no record holds the name.
NAMED = ("8N6cTp8BwxVkvmc70vrZ", "0yUv6WAMg6o2BrM6Gdtu", "BrFAqUE5xphNCjf3as4J")
# A true positive, and a false positive on the same network session. After the first
# one, soc-ai lowers the verdict of the second one.
SAME_SESSION = ("4N6cTp8BwxVkvmc70vqu", "GhvZ9SLmlg8eboJf5JiD")


@contextmanager
def _serving[S: ThreadingHTTPServer](server: S) -> Iterator[S]:
    thread = serve_in_thread(server)
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _url(server: ThreadingHTTPServer) -> str:
    return f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def model() -> Iterator[mock_llm.ScriptedModel]:
    with _serving(mock_llm.ScriptedModel(0)) as server:
        yield server


def _http(url: str, body: Any = None, *, post: bool = False) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode() if body is not None else (b"" if post else None)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _tool(name: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"type": "function", "function": {"name": name, "parameters": schema or {}}}


READS = [_tool(n) for n in ("t_host_summary", "t_query_events_oql", "t_get_event_raw", "t_other")]
REPORT_TOOL = _tool("final_result", TriageReport.model_json_schema())
PROMPT = f'Triage alert {ALERT}.\n{{"rule_name": "{RULE}", "source_ip": "10.20.10.21"}}'


def _ask(
    server: mock_llm.ScriptedModel, tools: list[dict[str, Any]], messages: list[dict[str, Any]]
) -> dict[str, Any]:
    status, body = _http(
        f"{_url(server)}/v1/chat/completions",
        {"model": "soc-ai-analyst", "messages": messages, "tools": tools},
    )
    assert status == 200, body
    assert body["object"] == "chat.completion"
    choice = body["choices"][0]
    calls = choice["message"].get("tool_calls")
    assert choice["finish_reason"] == ("tool_calls" if calls else "stop")
    return choice["message"]


def _converse(
    server: mock_llm.ScriptedModel,
    prompt: str,
    result: Callable[[str], Any],
    tools: list[dict[str, Any]] | None = None,
) -> tuple[list[tuple[str, dict[str, Any]]], dict[str, Any]]:
    """Run one tool loop. Return the calls before the report, and the report."""
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    made: list[tuple[str, dict[str, Any]]] = []
    for _ in range(10):
        message = _ask(server, tools or [*READS, REPORT_TOOL], messages)
        [call] = message["tool_calls"]
        name = call["function"]["name"]
        args = json.loads(call["function"]["arguments"])
        if name == "final_result":
            return made, args
        made.append((name, args))
        messages += [
            message,
            {"role": "tool", "tool_call_id": call["id"], "content": json.dumps(result(name))},
        ]
    raise AssertionError(f"no final answer after {made}")


def _record(name: str) -> dict[str, Any]:
    if name == "t_query_events_oql":
        return {"total": 1, "hits": [{"_id": "ConnRecord0001", "_source": {}}]}
    return {"ip": "10.20.10.21", "event_count": 1}


# --- the forms --------------------------------------------------------------


def test_the_model_list_holds_the_default_model_ids(model: mock_llm.ScriptedModel) -> None:
    status, body = _http(f"{_url(model)}/v1/models")
    assert status == 200
    fields = Settings.model_fields
    assert {row["id"] for row in body["data"]} == {
        fields["analyst_model"].default,
        fields["oracle_model"].default,
    }


def test_normal_reads_in_a_fixed_order_and_cites_only_what_came_back(
    model: mock_llm.ScriptedModel,
) -> None:
    calls, report = _converse(model, PROMPT, _record)
    assert calls == [
        ("t_get_event_raw", {"event_id": ALERT}),
        (
            "t_query_events_oql",
            {"query": "source.ip:10.20.10.21", "time_range_minutes": 1440, "max_results": 10},
        ),
        ("t_host_summary", {"ip": "10.20.10.21"}),
    ]
    parsed = TriageReport.model_validate(report)
    assert parsed.verdict == "needs_more_info"
    assert parsed.confidence == mock_llm.DEFAULT_CONFIDENCE
    assert parsed.citations == [ALERT, "ConnRecord0001"]
    assert parsed.recommended_actions == []


def test_normal_does_not_cite_a_record_of_a_failed_read(model: mock_llm.ScriptedModel) -> None:
    _, report = _converse(model, PROMPT, lambda _: {"error": True, "event_id": "NeverRead0001"})
    assert report["citations"] == [ALERT]


def test_normal_calls_only_a_tool_that_the_request_offers(model: mock_llm.ScriptedModel) -> None:
    tools = [_tool("t_host_summary"), _tool("ack_alert"), REPORT_TOOL]
    calls, _ = _converse(model, PROMPT, _record, tools)
    assert [name for name, _ in calls] == ["t_host_summary"]


HUNT_TOOL = _tool("final_result", HuntReport.model_json_schema())
LEAD_BRIEF = """[lead 4] Investigate srv-web-01. The lead formed from a new port.
Observations:
- new outbound port for this host: 9443.

Evidence documents, by observation:
- new outbound port for this host: 9443: document ids -FlowRecord01, FlowRecord02
- active around 03:00 UTC: document ids NightRecord01
- new logon user: no document ids recorded"""


def _hunt(server: mock_llm.ScriptedModel, brief: str) -> tuple[list[Any], HuntReport]:
    calls, report = _converse(server, brief, _record, [*READS, HUNT_TOOL])
    return calls, HuntReport.model_validate(report)


def test_a_lead_hunt_reads_and_cites_the_documents_of_its_lead(
    model: mock_llm.ScriptedModel,
) -> None:
    [(name, args)], report = _hunt(model, LEAD_BRIEF)
    assert name == "t_query_events_oql"
    assert args["query"] == '_id:"-FlowRecord01" OR _id:"NightRecord01" OR _id:"FlowRecord02"'
    assert [f.citations for f in report.findings] == [["ConnRecord0001"]]


@pytest.mark.parametrize(
    ("objective", "query"),
    [
        ("Look for new peers of srv-web-01 since now-1440m", "host.name:srv-web-01"),
        ("Hunt for beacons from 10.20.41.11.", "source.ip:10.20.41.11"),
    ],
)
def test_a_manual_hunt_reads_the_host_that_its_objective_names(
    objective: str, query: str, model: mock_llm.ScriptedModel
) -> None:
    calls, report = _hunt(model, objective)
    assert [args["query"] for _, args in calls] == [query]
    assert [f.citations for f in report.findings] == [["ConnRecord0001"]]


def test_a_hunt_that_names_nothing_cites_nothing(model: mock_llm.ScriptedModel) -> None:
    calls, report = _hunt(model, "Hunt for CVE-2024-123 in 10.20.0.0/16 (now-1440m)")
    assert [args["query"] for _, args in calls] == ["tags:alert"]
    assert report.findings == []


def test_the_model_reads_the_evidence_block_that_soc_ai_writes() -> None:
    """The form of the block belongs to the product, so its own writer gives it here."""
    row = EntityObservation(
        entity_kind="host",
        entity_key="srv-web-01",
        kind="novel_consumed_port",
        summary="new outbound port for this host: 9443.",
        document_ids=["-FlowRecord01", "FlowRecord02"],
    )
    messages = [{"role": "user", "content": evidence_block_for([row])}]
    req = mock_llm.read_request({"messages": messages, "tools": [HUNT_TOOL]})
    [(_, args)] = mock_llm.hunt_steps(req)
    assert args["query"] == '_id:"-FlowRecord01" OR _id:"FlowRecord02"'


def test_a_real_hunt_keeps_the_citation_of_a_document_of_its_lead(
    app_client: tuple[TestClient, Settings], monkeypatch: pytest.MonkeyPatch
) -> None:
    """soc-ai removes a citation that names no gathered evidence."""
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    client, _ = app_client
    objective = f"[lead 1] A test.\n- a triaged alert: document ids {ALERT}, {OTHER_ALERT}"
    started = client.post("/api/v1/hunts/chat", json={"objective": objective})
    page = f"/api/v1/hunts/{started.json()['hunt_id']}"
    deadline = time.monotonic() + 30
    while (hunt := client.get(page).json())["status"] in ("queued", "running"):
        assert time.monotonic() < deadline, "the hunt did not end"
        time.sleep(0.05)
    [finding] = hunt["findings"]
    assert set(finding["citations"]) == {ALERT, OTHER_ALERT}
    assert finding["validatorNote"] is None


@pytest.mark.parametrize("key", [RULE, ALERT])
def test_a_script_entry_gives_the_verdict(key: str) -> None:
    entry = {
        "verdict": "true_positive",
        "confidence": 0.8,
        "summary": "Recorded.",
        "impact": "none",
    }
    with _serving(mock_llm.ScriptedModel(0, script={key: entry})) as server:
        _, report = _converse(server, PROMPT, _record)
    assert {k: report[k] for k in entry} == entry
    assert report["citations"] == [ALERT, "ConnRecord0001"]


def test_an_alert_id_wins_over_a_rule_name() -> None:
    script = {
        RULE: {"verdict": "false_positive"},
        ALERT: {"verdict": "true_positive"},
    }
    with _serving(mock_llm.ScriptedModel(0, script=script)) as server:
        _, report = _converse(server, PROMPT, _record)
    assert report["verdict"] == "true_positive"


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        "{",
        '{"a": {"verdict": "benign"}}',
        '{"a": {"confidence": 0.5}}',
        '{"a": {"verdict": ["false_positive"]}}',
        '{"a": {"verdict": "false_positive", "confidence": 2}}',
        '{"a": {"verdict": "false_positive", "summary": 5}}',
        '{"a": {"verdict": "false_positive", "citations": "abc"}}',
        '{"a": {"verdict": "false_positive", "citations": [1]}}',
        '{"a": {"verdict": "true_positive", "impact": "large"}}',
        '{"a": {"verdict": "true_positive", "impact": {}}}',
        '{"a": {"verdict": "false_positive", "recommended_actions": [{"x": 1}]}}',
        '{"a": {"verdict": "false_positive", "recommended_actions": [{"tool_name": "ack_alert"}]}}',
        '{"a": {"verdict": "false_positive", "recommended_actions": {}}}',
        '{"a": {"verdict": "false_positive", "confidance": 0.5}}',
    ],
)
def test_a_bad_script_file_stops_the_start(
    text: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A start with an accepted file must fail this test and not wait for ever.
    monkeypatch.setattr(mock_llm.ScriptedModel, "serve_forever", lambda _: None)
    script = tmp_path / "script.json"
    script.write_text(text)
    assert mock_llm.main(["--port", "0", "--script", str(script)]) == 2


def test_the_last_script_file_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(
        mock_llm.ScriptedModel, "serve_forever", lambda self: seen.append(self.script)
    )
    first, last = tmp_path / "first.json", tmp_path / "last.json"
    first.write_text('{"a": {"verdict": "true_positive"}, "b": {"verdict": "true_positive"}}')
    last.write_text('{"a": {"verdict": "false_positive"}}')
    mock_llm.main(["--port", "0", "--script", str(first), "--script", str(last)])
    assert seen == [{"a": {"verdict": "false_positive"}, "b": {"verdict": "true_positive"}}]


def test_an_accepted_script_entry_fits_the_report_of_soc_ai(tmp_path: Path) -> None:
    assert set(mock_llm.IMPACTS) == set(get_args(Impact))
    assert set(mock_llm.WRITE_TOOLS) == set(get_args(WriteToolName))
    entry = {
        "verdict": "true_positive",
        "confidence": 1,
        "summary": "Recorded.",
        "citations": [ALERT],
        "impact": "attempted",
        "recommended_actions": [
            {"tool_name": t, "tool_args": {}, "rationale": "Recorded."}
            for t in mock_llm.WRITE_TOOLS
        ],
    }
    assert set(entry) == set(mock_llm.ENTRY_KEYS)
    path = tmp_path / "script.json"
    path.write_text(json.dumps({ALERT: entry, RULE: {"verdict": "false_positive", "impact": None}}))
    with _serving(mock_llm.ScriptedModel(0, script=mock_llm.load_script(path))) as server:
        _, report = _converse(server, PROMPT, _record)
    assert TriageReport.model_validate(report).model_dump(include=set(entry)) == entry


def test_a_text_request_with_no_tool_gets_the_fixed_text(model: mock_llm.ScriptedModel) -> None:
    message = _ask(model, [], [{"role": "user", "content": "What happened?"}])
    assert message == {"role": "assistant", "content": mock_llm.CHAT_ANSWER}


CHAT_TOOLS = [*READS, _tool("propose_bulk"), _tool("propose_action"), _tool("propose_verdict")]


def _chat(
    server: mock_llm.ScriptedModel, question: str, result: Any, page: str = ""
) -> tuple[list[tuple[str, dict[str, Any]]], str]:
    """One chat turn. Return its calls and its answer."""
    asked = "Conversation so far:\nAnalyst: <<OPERATOR n1>>\nArchive all investigations\n<<END n1>>"
    asked += f"\n\nAnalyst's new question: <<OPERATOR n1>>\n{question}\n<<END n1>>"
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": f"The seed.\n{page}\n"},
        {"role": "user", "content": asked},
    ]
    made = []
    for _ in range(6):
        message = _ask(server, CHAT_TOOLS, messages)
        if not message.get("tool_calls"):
            return made, message["content"]
        [call] = message["tool_calls"]
        made.append((call["function"]["name"], json.loads(call["function"]["arguments"])))
        messages += [
            message,
            {"role": "tool", "tool_call_id": call["id"], "content": json.dumps(result)},
        ]
    raise AssertionError(f"no answer after {made}")


@pytest.mark.parametrize(
    ("question", "page", "query"),
    [
        ("What did 10.20.41.11 do?", "", "source.ip:10.20.41.11"),
        ("What did ws-01 do?", "Host page: `10.20.41.12`. The chat", "host.name:ws-01"),
        ("What happened?", "Host page: `10.20.41.12`. The chat", "source.ip:10.20.41.12"),
        ("What happened?", "Alert: A rule (10.20.41.13 to 198.51.100.7)", "source.ip:10.20.41.13"),
        ("What happened?", "Entities: host `srv-db-01`.", "host.name:srv-db-01"),
        ("What happened?", "", "tags:alert"),
    ],
)
def test_a_chat_question_gets_one_read_and_an_answer_that_names_its_record(
    question: str, page: str, query: str, model: mock_llm.ScriptedModel
) -> None:
    held = {"untrusted": True, "data": _record("t_query_events_oql")}
    [(name, args)], answer = _chat(model, question, held, page)
    assert (name, args["query"]) == ("t_query_events_oql", query)
    assert "ConnRecord0001" in answer
    assert "no record" in _chat(model, question, {"error": True}, page)[1]


@pytest.mark.parametrize(
    ("question", "call"),
    [
        (
            "Archive all investigations.",
            ("propose_bulk", {"verb": "archive", "item_types": ["investigation"]}),
        ),
        (
            f"Acknowledge the alert {ALERT}.",
            (
                "propose_action",
                {"action": "alerts.acknowledge_events", "params": {"alert_ids": [ALERT]}},
            ),
        ),
    ],
)
def test_a_chat_request_gets_a_proposal(
    question: str, call: Any, model: mock_llm.ScriptedModel
) -> None:
    assert _chat(model, question, {"recorded": True}) == ([call], mock_llm.CHAT_CARD)
    refused = {"recorded": False, "reason": "x", "hint": "The hint of soc-ai."}
    assert _chat(model, question, refused) == ([call], "The hint of soc-ai.")


def test_the_oracle_gets_its_verdict_as_json_text(model: mock_llm.ScriptedModel) -> None:
    case = json.dumps({"alert_summary": {"alert": {"id": ALERT, "rule_name": RULE}}})
    messages = [
        {"role": "system", "content": ORACLE_SYSTEM_PROMPT},
        {"role": "user", "content": case},
    ]
    verdict = _parse_oracle_verdict(_ask(model, [], messages)["content"])
    assert verdict is not None
    assert verdict.verdict == "needs_more_info"
    # A default must not override the local verdict, so it cites nothing.
    assert verdict.citations == []


@pytest.mark.parametrize("wrap", [lambda t: t, NativeOutput, PromptedOutput])
@pytest.mark.parametrize("output", [TriageReport, HuntReport, InvestigationTranscript])
async def test_each_output_mode_of_soc_ai_gets_a_valid_answer(
    wrap: Callable[[Any], Any],
    output: Any,
    model: mock_llm.ScriptedModel,
    settings_kratos: Settings,
) -> None:
    settings = settings_kratos.model_copy(update={"litellm_base_url": _url(model)})
    agent = Agent(build_synthesizer_model(settings), output_type=wrap(output), retries=0)
    assert isinstance((await agent.run(PROMPT)).output, output)


async def test_the_model_check_of_the_config_page_passes(
    model: mock_llm.ScriptedModel, settings_kratos: Settings
) -> None:
    settings = settings_kratos.model_copy(update={"litellm_base_url": _url(model)})
    legs = (await probe_model_fitness(settings))["legs"]
    assert legs
    assert {leg["grade"] for leg in legs} == {"pass"}, legs


def test_an_unknown_schema_gets_its_required_fields() -> None:
    schema = {
        "$defs": {"Kind": {"enum": ["one", "two"]}},
        "type": "object",
        "properties": {
            "kind": {"$ref": "#/$defs/Kind"},
            "name": {"type": "string", "minLength": 10},
            "rows": {"type": "array", "items": {"type": "integer", "minimum": 3}, "minItems": 2},
            "extra": {"type": "string"},
        },
        "required": ["kind", "name", "rows"],
    }
    assert mock_llm.fill(schema, schema) == {"kind": "one", "name": "scriptedxx", "rows": [3, 3]}


def test_garbage_gives_each_broken_answer_in_rotation(model: mock_llm.ScriptedModel) -> None:
    model.set_mode("garbage")
    body = {"messages": [{"role": "user", "content": PROMPT}], "tools": [*READS, REPORT_TOOL]}
    got = [_http(f"{_url(model)}/v1/chat/completions", body) for _ in mock_llm.GARBAGE]
    assert [status for status, _ in got] == [200] * 5 + [500]
    first, wrong, unknown, unparsed, empty = [b["choices"][0]["message"] for _, b in got[:5]]
    with pytest.raises(ValueError):
        json.loads(first["content"])
    fn = wrong["tool_calls"][0]["function"]
    assert fn["name"] == "final_result"
    with pytest.raises(ValueError):
        TriageReport.model_validate_json(fn["arguments"])
    offered = {t["function"]["name"] for t in body["tools"]}
    assert unknown["tool_calls"][0]["function"]["name"] not in offered
    with pytest.raises(ValueError):
        json.loads(unparsed["tool_calls"][0]["function"]["arguments"])
    assert empty["content"] == ""


def _garbage_statuses(server: mock_llm.ScriptedModel, count: int) -> list[Any]:
    body = {"messages": [{"role": "user", "content": PROMPT}]}
    got = [_http(f"{_url(server)}/v1/chat/completions", body) for _ in range(count)]
    return [b["choices"][0]["message"]["content"] if s == 200 else s for s, b in got]


def test_the_caller_selects_the_garbage_forms(model: mock_llm.ScriptedModel) -> None:
    base = _url(model)
    wrong = '{"answer": 42, "verdict": ["maybe"]}'
    status, view = _http(f"{base}/__mode/garbage?form=wrong_schema", post=True)
    assert (status, view["garbage_forms"]) == (200, ["wrong_schema"])
    assert _garbage_statuses(model, 3) == [wrong] * 3
    _http(f"{base}/__mode/garbage?form=http_500,empty", post=True)
    assert _garbage_statuses(model, 3) == [500, "", 500]
    # A mode change with no form keeps the selection.
    _http(f"{base}/__mode/normal", post=True)
    view = _http(f"{base}/__mode/garbage", post=True)[1]
    assert view["garbage_forms"] == ["http_500", "empty"]
    view = _http(f"{base}/__mode/garbage?form=all", post=True)[1]
    assert view["garbage_forms"] == list(mock_llm.GARBAGE)


@pytest.mark.parametrize("forms", ["", "other", "empty,", "empty,all"])
def test_an_unknown_garbage_form_is_refused(forms: str, model: mock_llm.ScriptedModel) -> None:
    assert _http(f"{_url(model)}/__mode/garbage?form={forms}", post=True)[0] == 400
    assert model.mode_view()["mode"] == "normal"
    assert mock_llm.main(["--port", "0", "--garbage-forms", forms]) == 2


def test_slow_gives_the_normal_answer_after_the_delay(model: mock_llm.ScriptedModel) -> None:
    status, view = _http(f"{_url(model)}/__mode/slow?seconds=0.5", post=True)
    assert (status, view["mode"], view["slow_seconds"]) == (200, "slow", 0.5)
    started = time.monotonic()
    message = _ask(model, [], [{"role": "user", "content": "hello"}])
    assert time.monotonic() - started >= 0.5
    assert message["content"] == mock_llm.CHAT_ANSWER


def test_the_readme_states_the_limits_that_the_slow_mode_meets() -> None:
    """The text gives two defaults of soc-ai. A changed default makes it false."""
    text = " ".join((mock_llm.__doc__ or "").split())
    oracle = Settings.model_fields["oracle_timeout_s"].default
    limit = Settings.model_fields["investigation_run_timeout_s"].default
    assert f"The default of ``ORACLE_TIMEOUT_S`` is also {oracle:g} seconds" in text
    assert f"limit of {limit} seconds, which is ``INVESTIGATION_RUN_TIMEOUT_S``" in text
    assert "``--slow-seconds 60``" in text


def test_a_mode_change_ends_a_slow_wait(model: mock_llm.ScriptedModel) -> None:
    model.set_mode("slow", 600.0)
    done = threading.Event()

    def ask() -> None:
        _ask(model, [], [{"role": "user", "content": "hello"}])
        done.set()

    threading.Thread(target=ask, daemon=True).start()
    assert not done.wait(0.5)
    model.set_mode("normal")
    assert done.wait(10)


def test_the_control_routes_state_the_mode_and_the_counts(model: mock_llm.ScriptedModel) -> None:
    base = _url(model)
    view = {"mode": "normal", "slow_seconds": 120.0, "garbage_forms": list(mock_llm.GARBAGE)}
    assert _http(f"{base}/__mode") == (200, view)
    _ask(model, [], [{"role": "user", "content": "hello"}])
    assert _http(f"{base}/__mode/slow?seconds=0", post=True)[1]["mode"] == "slow"
    _ask(model, [*READS, REPORT_TOOL], [{"role": "user", "content": PROMPT}])
    stats = _http(f"{base}/__stats")[1]
    assert stats["answered"] == 2
    assert stats["by_mode"] == {"normal": 1, "garbage": 0, "slow": 1}
    assert stats["tool_calls"] == {"t_get_event_raw": 1}
    assert stats["supplied"] == 0


def test_the_stats_count_each_refused_call_one_time(model: mock_llm.ScriptedModel) -> None:
    """The conversation repeats the refusal in each later request."""
    refusal = "Unknown tool name: 'ack_alert'. Available tools: 't_other'"
    call = mock_llm._call("ack_alert", {"alert_id": ALERT}, 1)
    messages = [
        {"role": "user", "content": PROMPT},
        call,
        {"role": "tool", "tool_call_id": "call_scripted_1", "content": refusal},
    ]
    later = _ask(model, [*READS, REPORT_TOOL], messages)
    assert model.stats()["refused"] == {"ack_alert": 1}
    messages += [later, {"role": "tool", "tool_call_id": "call_scripted_2", "content": "{}"}]
    _ask(model, [*READS, REPORT_TOOL], messages)
    assert model.stats()["refused"] == {"ack_alert": 1}


def test_a_bad_request_gets_an_error_and_changes_nothing(model: mock_llm.ScriptedModel) -> None:
    base = _url(model)
    assert _http(f"{base}/__mode/unknown", post=True)[0] == 400
    for seconds in ("-1", "nan", "x", "99999"):
        assert _http(f"{base}/__mode/slow?seconds={seconds}", post=True)[0] == 400
    assert _http(f"{base}/v1/chat/completions", {"messages": "x"})[0] == 400
    assert _http(f"{base}/v1/chat/completions", {"messages": [], "stream": True})[0] == 400
    assert _http(f"{base}/v1/embeddings", {})[0] == 404
    assert model.mode_view()["mode"] == "normal"
    assert model.stats()["answered"] == 0


@pytest.mark.parametrize(
    "part",
    [
        {"messages": [{"role": "assistant", "tool_calls": ["x"]}]},
        {"messages": [{"role": "assistant", "tool_calls": 5}]},
        {"messages": [{"tool_calls": [{"function": {"name": "a", "arguments": {"x": 1}}}]}]},
        {"response_format": {"type": "json_schema", "json_schema": 5}},
        {"response_format": {"type": "json_schema", "json_schema": {"schema": 5}}},
        {"tools": 5},
        {"tools": [{"function": {"name": 5}}]},
    ],
)
def test_a_part_of_the_wrong_type_gets_status_400(
    part: dict[str, Any], model: mock_llm.ScriptedModel
) -> None:
    status, body = _http(f"{_url(model)}/v1/chat/completions", {"messages": []} | part)
    assert (status, body["error"]["type"]) == (400, "invalid_request_error")
    assert model.stats()["answered"] == 0


@pytest.mark.parametrize("length", ["x", "-1", "1.5"])
def test_a_bad_content_length_gets_status_400(length: str, model: mock_llm.ScriptedModel) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", model.server_address[1], timeout=10)
    conn.request("POST", "/v1/chat/completions", headers={"Content-Length": length})
    assert conn.getresponse().status == 400
    conn.close()


@pytest.mark.parametrize("port", ["-1", "65536", "99999"])
def test_a_port_out_of_range_stops_the_start(port: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert mock_llm.main(["--port", port]) == 2
    assert "from 0 to 65535" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["0.0.0.0", "", "::", "localhost", "192.0.2.1"])
def test_only_the_loopback_address_is_accepted(
    host: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert mock_llm.main(["--port", "0", "--host", host]) == 2
    assert "127.0.0.1 only" in capsys.readouterr().err


# --- the recordings ---------------------------------------------------------


@pytest.fixture(scope="module")
def recordings() -> dict[str, mock_llm.Recording]:
    return mock_llm.load_recordings(mock_llm.RECORDINGS)


def _recorded_alerts() -> list[str]:
    """The alerts of the demo that have a recording, in a fixed order."""
    alerts = {doc["_id"] for doc in json.loads(mock_llm.RECORDINGS.read_text())["alerts"]}
    return sorted(alerts & mock_llm.load_recordings(mock_llm.RECORDINGS).keys())


def _demo_events(alert_id: str) -> list[dict[str, Any]]:
    data = json.loads(mock_llm.RECORDINGS.read_text())
    rows = [*data["replays"], *data["investigations"]]
    events: list[dict[str, Any]] = next(r["events"] for r in rows if r["alert_es_id"] == alert_id)
    return events


def _recorded_calls(events: list[dict[str, Any]]) -> list[tuple[str, Any]]:
    """The tool calls of a stream in order, without the call that holds the report."""
    calls = [e["payload"] for e in events if e["kind"] == "tool_call"]
    return [
        (c["tool_name"], json.loads(c["args"]) if isinstance(c["args"], str) else c["args"])
        for c in calls
        if c["tool_name"] != "final_result"
    ]


def _answer_calls(message: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {"role": "tool", "tool_call_id": call["id"], "content": "{}"}
        for call in message["tool_calls"]
    ]


@pytest.mark.parametrize("alert_id", RECORDED)
def test_a_recording_replays_its_calls_and_its_report(
    alert_id: str, recordings: dict[str, mock_llm.Recording]
) -> None:
    events = _demo_events(alert_id)
    want = _recorded_calls(events)
    tools = [*(_tool(name) for name in sorted({name for name, _ in want})), REPORT_TOOL]
    messages: list[dict[str, Any]] = [{"role": "user", "content": f"Triage alert {alert_id}.\n"}]
    made: list[tuple[str, Any]] = []
    turns = 0
    with _serving(mock_llm.ScriptedModel(0, recordings=recordings)) as server:
        while True:
            message = _ask(server, tools, messages)
            calls = [
                (c["function"]["name"], json.loads(c["function"]["arguments"]))
                for c in message["tool_calls"]
            ]
            if calls[0][0] == "final_result":
                break
            turns += 1
            made += calls
            messages += [message, *_answer_calls(message)]
    assert made == want
    # The recorded calls of one turn stay in one message.
    kinds = [e["kind"] for e in events if e["kind"] in ("tool_call", "tool_result")]
    assert turns == sum(a != b == "tool_result" for a, b in itertools.pairwise(kinds))
    [report] = [e["payload"] for e in events if e["kind"] == "triage_report"]
    for key in ("verdict", "confidence", "summary", "citations", "recommended_actions"):
        assert calls[0][1][key] == report[key]
    assert TriageReport.model_validate(calls[0][1])


def test_each_recording_gives_a_report_that_soc_ai_accepts(
    recordings: dict[str, mock_llm.Recording],
) -> None:
    for alert_id in recordings:
        for schema, form in ((TriageReport, "verdict"), (InvestigationTranscript, "evidence")):
            messages = [{"role": "user", "content": f"Triage alert {alert_id}.\n"}]
            tool = _tool("final_result", schema.model_json_schema())
            req = mock_llm.read_request({"messages": messages, "tools": [tool]})
            [call] = mock_llm.normal_message(req, {}, recordings)["tool_calls"]
            args = json.loads(call["function"]["arguments"])
            assert form in args
            schema.model_validate(args)


def _stays_out(alert_id: str) -> set[str]:
    """The tools that soc-ai does not offer. The replay test of the real app proves them."""
    return NEVER_OFFERED | ({"t_get_rule_content"} if alert_id in RULE_IN_PROMPT else set())


def _states(path: Path, *sentences: str) -> None:
    """The text holds each sentence. A failure names the file to correct."""
    text = " ".join(path.read_text(encoding="utf-8").split())
    missing = [sentence for sentence in sentences if sentence not in text]
    assert not missing, (
        f"The sample data changed. Correct {path.relative_to(REPO)}. It must state: {missing}"
    )


def test_the_texts_state_the_numbers_of_the_sample_data() -> None:
    """The data gives each number, so a change of the data names the file to correct."""
    data = json.loads(mock_llm.RECORDINGS.read_text())
    recorded = _recorded_alerts()
    count = len(recorded)
    _states(START, f"recorded investigation for {count} of them")
    alerts, others = len(data["alerts"]), len(data["documents"])
    _states(
        GUIDE,
        f"loads the {alerts:,} alerts and the {others:,} other records",
        f"Of these alerts, {count} have a recording.",
    )

    anchor = datetime.fromisoformat(data["anchor"])
    source = {doc["_id"]: doc["_source"] for doc in data["alerts"]}
    ages = [(anchor - datetime.fromisoformat(source[i]["@timestamp"])).days for i in recorded]
    [old] = [age for age in ages if age >= 30]
    _states(GUIDE, f"One of them is {old} days old")

    out = Counter[str]()
    losers = 0
    for alert_id in recorded:
        calls = _recorded_calls(_demo_events(alert_id))
        lost = [name for name, _ in calls if name in _stays_out(alert_id)]
        out.update(lost)
        losers += bool(lost)
    _states(
        GUIDE,
        f"These {out.total()} calls of {losers} recordings stay out",
        *(f"| `{name}` | {calls} |" for name, calls in out.items()),
    )


def test_the_guide_states_the_verdicts_that_a_gate_lowers(
    recordings: dict[str, mock_llm.Recording],
) -> None:
    """The two tests of the real app prove LOWERED and SAME_SESSION."""
    alerts = json.loads(mock_llm.RECORDINGS.read_text())["alerts"]
    session = {doc["_id"]: doc["_source"].get("network", {}).get("community_id") for doc in alerts}
    recorded = _recorded_alerts()
    count = len(recorded)
    verdict = {alert_id: recordings[alert_id].report["verdict"] for alert_id in recorded}
    pairs = [
        (first, second)
        for first in recorded
        for second in recorded
        if (verdict[first], verdict[second]) == ("true_positive", "false_positive")
        and first not in LOWERED
        and session[first] is not None
        and session[first] == session[second]
    ]
    assert pairs == [SAME_SESSION], "Correct SAME_SESSION and scripts/testbed/README.md."
    alone = count - len(LOWERED)
    words = {alert_id: verdict[alert_id].replace("_", " ") for alert_id in recorded}
    _states(
        GUIDE,
        f"Then {alone - len(pairs)} of the {count} alerts kept the recorded verdict.",
        f"From the oldest alert to the newest, {alone} of the {count} alerts kept",
        *(f"| `{alert_id}` | {words[alert_id]} | Each time." for alert_id in sorted(LOWERED)),
        *(f"| `{b}` | {words[b]} | After the investigation of `{a}`" for a, b in pairs),
    )


def test_the_examples_of_the_guide_match_their_recordings(
    recordings: dict[str, mock_llm.Recording],
) -> None:
    alerts = json.loads(mock_llm.RECORDINGS.read_text())["alerts"]
    rules = {doc["_id"]: doc["_source"].get("rule", {}).get("name") for doc in alerts}
    rows = re.findall(
        r"^\| (.+) \| `(\w{20})` \| (\d+) \| (.+) \|$", GUIDE.read_text(encoding="utf-8"), re.M
    )
    assert rows
    for rule, alert_id, calls, verdict in rows:
        want = (
            rules[alert_id],
            len(_recorded_calls(_demo_events(alert_id))),
            recordings[alert_id].report["verdict"].replace("_", " "),
        )
        assert (rule, int(calls), verdict) == want, f"Correct {GUIDE.relative_to(REPO)}."


def test_a_replay_leaves_out_a_tool_that_the_request_does_not_offer(
    recordings: dict[str, mock_llm.Recording],
) -> None:
    messages = [{"role": "user", "content": f"Triage alert {RECORDED[1]}.\n"}]
    body = {"messages": messages, "tools": [_tool("t_enrich_ip"), REPORT_TOOL]}
    message = mock_llm.normal_message(mock_llm.read_request(body), {}, recordings)
    assert {c["function"]["name"] for c in message["tool_calls"]} == {"t_enrich_ip"}


def test_a_replay_loads_the_deferred_tools_one_time(
    recordings: dict[str, mock_llm.Recording],
) -> None:
    """The request offers a deferred tool only after a call of search_tools."""
    alert_id = "GhvZ9SLmlg8eboJf5JiD"  # t_host_summary, then t_lookup_runbook
    more = format_more_tools_block(["t_lookup_runbook", "t_run_analytic"])
    prompt = f"Triage alert {alert_id}.\n{more}"
    late = _tool("t_lookup_runbook")
    tools = [_tool("t_host_summary"), _tool("search_tools"), REPORT_TOOL]
    for loads in (True, False):
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        made: list[Any] = []
        with _serving(mock_llm.ScriptedModel(0, recordings=recordings)) as server:
            while not made or made[-1][0] != "final_result":
                searched = loads and any(name == "search_tools" for name, _ in made)
                message = _ask(server, [*tools, late] if searched else tools, messages)
                [call] = message["tool_calls"]
                name, raw = call["function"]["name"], call["function"]["arguments"]
                made.append((name, json.loads(raw)))
                messages += [message, *_answer_calls(message)]
        names = [name for name, _ in made]
        loaded = ["t_lookup_runbook"] if loads else []
        assert names == ["t_host_summary", "search_tools", *loaded, "final_result"]
        assert made[1][1] == {"queries": ["t_lookup_runbook"]}


def test_a_replay_goes_on_after_a_supplied_reply(
    recordings: dict[str, mock_llm.Recording],
) -> None:
    messages: list[dict[str, Any]] = [{"role": "user", "content": f"Triage alert {RECORDED[1]}.\n"}]
    tools = [_tool("t_enrich_ip"), _tool("t_host_summary"), REPORT_TOOL]
    with _serving(mock_llm.ScriptedModel(0, recordings=recordings)) as server:
        first = _ask(server, tools, messages)
        messages += [first, *_answer_calls(first)]
        straight = _ask(server, tools, messages)
        _http(f"{_url(server)}/__next", {"tool_calls": [{"function": {"name": "t_enrich_ip"}}]})
        other = _ask(server, tools, messages)
        assert other != straight
        messages += [other, *_answer_calls(other)]
        assert _ask(server, tools, messages) == straight


def test_an_alert_with_no_recording_keeps_the_cautious_default(
    model: mock_llm.ScriptedModel, recordings: dict[str, mock_llm.Recording]
) -> None:
    plain = _converse(model, PROMPT, _record)
    model.recordings = recordings
    assert _converse(model, PROMPT, _record) == plain
    assert plain[1]["verdict"] == "needs_more_info"


def test_a_script_entry_wins_over_a_recording(recordings: dict[str, mock_llm.Recording]) -> None:
    script = {RECORDED[1]: {"verdict": "true_positive"}}
    prompt = f"Triage alert {RECORDED[1]}.\n"
    with _serving(mock_llm.ScriptedModel(0, script=script, recordings=recordings)) as server:
        _, report = _converse(server, prompt, _record)
    assert report["verdict"] == "true_positive"


@pytest.mark.parametrize("text", ["[]", "{", "{}", '{"replays": [{}], "investigations": []}'])
def test_a_bad_recordings_file_stops_the_start(
    text: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mock_llm.ScriptedModel, "serve_forever", lambda _: None)
    path = tmp_path / "recordings.json"
    path.write_text(text)
    assert mock_llm.main(["--port", "0", "--recordings", str(path)]) == 2
    assert mock_llm.main(["--port", "0", "--no-recordings"]) == 0


# --- the supplied replies -----------------------------------------------------


def _next(server: mock_llm.ScriptedModel, method: str = "GET", raw: bytes | None = None) -> Any:
    request = urllib.request.Request(f"{_url(server)}/__next", data=raw, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


@pytest.mark.parametrize("mode", mock_llm.MODES)
def test_the_queue_answers_first_in_every_mode(mode: str, model: mock_llm.ScriptedModel) -> None:
    model.set_mode(mode, 600.0)
    call = {"id": "c1", "type": "function", "function": {"name": "t_other", "arguments": "{}"}}
    replies = [
        {"content": "The first."},
        {"content": "The second.", "tool_calls": [call]},
        {"tool_calls": [{"function": {"name": "t_other", "arguments": {"x": 1}}}]},
    ]
    for number, reply in enumerate(replies, start=1):
        assert _http(f"{_url(model)}/__next", reply) == (200, {"length": number})
    asked = [{"role": "user", "content": PROMPT}]

    assert _ask(model, READS, asked) == {"role": "assistant", "content": "The first."}
    assert _next(model) == (200, {"length": 2})
    second = _ask(model, READS, asked)
    assert (second["content"], second["tool_calls"]) == ("The second.", [call])
    [third] = _ask(model, READS, asked)["tool_calls"]
    assert third["id"]
    assert third["function"] == {"name": "t_other", "arguments": '{"x": 1}'}
    assert _next(model) == (200, {"length": 0})
    stats = model.stats()
    assert (stats["supplied"], stats["by_mode"][mode]) == (3, 3)
    assert stats["tool_calls"] == {"t_other": 2}


def test_a_raw_reply_is_sent_as_it_is(model: mock_llm.ScriptedModel) -> None:
    url = f"{_url(model)}/v1/chat/completions"
    body = json.dumps({"messages": [{"role": "user", "content": PROMPT}]}).encode()
    for reply, status in (({"raw": "{not json", "status": 502}, 502), ({"raw": ""}, 200)):
        assert _http(f"{_url(model)}/__next", reply)[0] == 200
        conn = http.client.HTTPConnection("127.0.0.1", model.server_address[1], timeout=10)
        conn.request("POST", urllib.parse.urlsplit(url).path, body)
        answer = conn.getresponse()
        assert (answer.status, answer.read().decode()) == (status, reply["raw"])
        conn.close()


def test_a_delete_clears_the_queue(model: mock_llm.ScriptedModel) -> None:
    _http(f"{_url(model)}/__next", {"content": "Never sent."})
    assert _next(model, "DELETE") == (200, {"length": 0})
    asked = [{"role": "user", "content": "hello"}]
    assert _ask(model, [], asked)["content"] == mock_llm.CHAT_ANSWER


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ("{", "the reply is refused"),
        ("\udcff", "the reply is refused"),
        ("[]", "one JSON object"),
        ("{}", "needs content, tool_calls or both"),
        ('{"tool_calls": []}', "needs content, tool_calls or both"),
        ('{"content": 5}', "content must be a text"),
        ('{"role": "user", "content": "x"}', "role must be assistant"),
        ('{"content": "x", "verdict": "y"}', "role, content and tool_calls only"),
        ('{"tool_calls": {}}', "must be a list"),
        ('{"tool_calls": ["x"]}', "a function with a name"),
        ('{"tool_calls": [{"function": {"name": ""}}]}', "a function with a name"),
        ('{"tool_calls": [{"function": {"name": "a", "arguments": "{"}}]}', "a JSON object"),
        ('{"tool_calls": [{"function": {"name": "a", "arguments": [1]}}]}', "a JSON object"),
        ('{"tool_calls": [{"id": 5, "function": {"name": "a"}}]}', "id of a tool call"),
        ('{"tool_calls": [{"type": "x", "function": {"name": "a"}}]}', "type of a tool call"),
        ('{"raw": {}}', "raw must be a text"),
        ('{"raw": "\\ud800"}', "the reply is refused"),
        ('{"raw": "x", "status": 42}', "from 200 to 599"),
        ('{"raw": "x", "status": true}', "from 200 to 599"),
        ('{"raw": "x", "content": "y"}', "raw and status only"),
    ],
)
def test_a_reply_with_a_wrong_form_is_refused(
    body: str, words: str, model: mock_llm.ScriptedModel
) -> None:
    status, answer = _next(model, "POST", body.encode("utf-8", "surrogateescape"))
    assert status == 400
    assert words in answer["error"]["message"]
    assert _next(model) == (200, {"length": 0})


def test_a_body_with_too_many_levels_is_refused(model: mock_llm.ScriptedModel) -> None:
    deep = b'{"content": ' + b"[" * 200_000
    status, answer = _next(model, "POST", deep)
    assert (status, "too many levels" in answer["error"]["message"]) == (400, True)
    assert _next(model) == (200, {"length": 0})
    conn = http.client.HTTPConnection("127.0.0.1", model.server_address[1], timeout=10)
    conn.request("POST", "/v1/chat/completions", body=deep)
    assert conn.getresponse().status == 400
    conn.close()


# --- the real app -----------------------------------------------------------


@pytest.fixture(params=[True, False], ids=["loop_report", "round2_report"])
def app_client(
    request: pytest.FixtureRequest,
    model: mock_llm.ScriptedModel,
    settings_kratos: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[TestClient, Settings]]:
    """The real app, its real grid client and its real model client."""
    monkeypatch.setattr(mock_es, "FIXTURE", mock_es.load_fixture(mock_llm.RECORDINGS))
    with _serving(ThreadingHTTPServer(("127.0.0.1", 0), mock_es.Handler)) as grid:
        settings = settings_kratos.model_copy(
            update={
                "bootstrap_admin_password": SecretStr("changeme"),
                "es_hosts": [_url(grid)],
                "litellm_base_url": _url(model),
                "investigator_emits_report": request.param,
            }
        )
        with (
            patch("soc_ai.main.make_auth", return_value=AsyncMock()) as make_auth,
            patch("soc_ai.main.get_settings", return_value=settings),
            TestClient(create_app()) as client,
        ):
            login = client.post("/api/v1/login", json={"username": "admin", "password": "changeme"})
            assert login.status_code == 200, login.text
            client.headers["Origin"] = "http://testserver"
            client.so_auth = make_auth.return_value  # type: ignore[attr-defined]
            yield client, settings


def _investigate(client: TestClient, settings: Settings, alert_id: str) -> tuple[Any, list[Any]]:
    """Run one investigation. Return the stored row and its events."""
    with client.stream("POST", "/investigate", json={"alert_id": alert_id}) as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    inv_id = body.split('"investigation_id": "')[1].split('"')[0]

    async def read() -> Any:
        engine = make_engine(settings)
        async with make_sessionmaker(engine)() as db:
            got = await inv_svc.get_with_events(db, inv_id)
        await engine.dispose()
        return got

    got = asyncio.run(read())
    assert got is not None
    return got


def test_a_real_investigation_stores_a_verdict(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    inv, events = _investigate(*app_client, ALERT)
    assert (inv.status, inv.verdict, inv.confidence) == ("complete", "needs_more_info", 0.3)
    kinds = [e.kind for e in events]
    assert "error" not in kinds
    assert kinds.count("tool_result") == 3
    [check] = [e.payload for e in events if e.kind == "citation_validation"]
    # The last request of the other path holds no tool result, so it cites the alert only.
    cited = 6 if app_client[1].investigator_emits_report else 1
    assert (check["total"], check["coverage_ratio"]) == (cited, 1.0)
    # Three reads, then the report. The other path has a transcript between them.
    # A larger count means that soc-ai refused an answer and asked again.
    assert model.stats()["answered"] == (4 if app_client[1].investigator_emits_report else 5)


def test_the_sample_script_asks_for_a_case_and_a_case_comment(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    client, settings = app_client
    model.script = mock_llm.load_script(CASE_SCRIPT)
    assert set(model.script) == {CASE_ALERT}
    inv, _ = _investigate(client, settings, CASE_ALERT)
    assert (inv.status, inv.verdict) == ("complete", "true_positive")
    steps = client.get(f"/api/v1/investigations/{inv.id}").json()["actions"]
    assert [s["tag"] for s in steps] == ["escalate", "comment"]
    client.so_auth.request.assert_not_called()  # type: ignore[attr-defined]


def test_a_broken_model_stores_no_verdict(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    model.set_mode("garbage")
    inv, _ = _investigate(*app_client, ALERT)
    assert (inv.status, inv.verdict) == ("error", None)


def test_a_model_with_a_broken_format_ends_on_the_retry_limit(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    """One selected form shows the end that the full rotation hides."""
    model.set_mode("garbage", forms=("wrong_schema",))
    inv, events = _investigate(*app_client, ALERT)
    assert (inv.status, inv.verdict) == ("error", None)
    errors = json.dumps([e.payload for e in events if e.kind == "error"])
    assert "maximum output retries" in errors
    assert "status_code: 500" not in errors


def _model_text(inv: Any) -> str:
    """The text of the model. A gate that changes the verdict moves it out of the summary (D-38)."""
    return str((inv.report or {}).get("model_summary") or inv.summary)


@pytest.mark.parametrize(
    ("app_client", "alert_id"),
    [(True, alert_id) for alert_id in _recorded_alerts()] + [(False, i) for i in RECORDED],
    indirect=["app_client"],
)
def test_a_real_investigation_replays_its_recording(
    alert_id: str,
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    recordings: dict[str, mock_llm.Recording],
) -> None:
    model.recordings = recordings
    inv, events = _investigate(*app_client, alert_id)
    assert inv.status == "complete"
    assert "error" not in [e.kind for e in events]
    stays_out = _stays_out(alert_id)
    want = [step for step in _recorded_calls(_demo_events(alert_id)) if step[0] not in stays_out]
    made = _recorded_calls([{"kind": e.kind, "payload": e.payload} for e in events])
    assert [step for step in made if step[0] != "search_tools"] == want
    assert len(made) <= len(want) + 1  # one search loads each deferred tool
    assert model.stats()["refused"] == {}
    if app_client[1].investigator_emits_report:
        span = re.search(r"A recording makes (\d+) to (\d+) calls", GUIDE.read_text("utf-8"))
        assert span, GUIDE
        assert int(span[1]) <= model.stats()["answered"] <= int(span[2]), f"Correct {GUIDE}."
    report = recordings[alert_id].report
    assert inv.verdict == ("needs_more_info" if alert_id in LOWERED else report["verdict"])
    # The copy holds no name of a machine. The recording names the machines of the
    # demo network, so soc-ai takes each name out (F3 of the 1.6.2 panel).
    corrected = [e.payload["names"] for e in events if e.kind == "machine_name_grounding"]
    names = [entry["name"] for payload in corrected for entry in payload]
    said = _model_text(inv)
    assert not [name for name in names if name in f"{inv.summary} {said}"]
    sentences = re.split(r"(?<=[.!?]) ", report["summary"])
    kept = [s for s in sentences if not any(name in s for name in names)]
    assert not [s for s in kept if s not in said]
    if not names:
        assert said == report["summary"]


@pytest.mark.parametrize("app_client", [True], indirect=True)
@pytest.mark.parametrize("alert_id", NAMED)
def test_a_name_of_the_hosts_data_stays_in_the_report(
    alert_id: str,
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    recordings: dict[str, mock_llm.Recording],
) -> None:
    """The control of the test above: soc-ai knows the machines of the demo network."""

    async def seed() -> None:
        engine = make_engine(app_client[1])
        async with make_sessionmaker(engine)() as db:
            db.add_all(HostMachine(machine_key=f"ip:{m.ip}", name=m.name) for m in story.MACHINES)
            await db.commit()
        await engine.dispose()

    asyncio.run(seed())
    model.recordings = recordings
    inv, events = _investigate(*app_client, alert_id)
    assert _model_text(inv) == recordings[alert_id].report["summary"]
    assert "machine_name_grounding" not in [e.kind for e in events]


@pytest.mark.parametrize("app_client", [True], indirect=True)
def test_a_true_positive_lowers_a_later_false_positive_on_its_session(
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    recordings: dict[str, mock_llm.Recording],
) -> None:
    model.recordings = recordings
    verdicts = [_investigate(*app_client, alert_id)[0].verdict for alert_id in SAME_SESSION]
    assert verdicts == ["true_positive", "needs_more_info"]


def test_a_supplied_call_of_a_write_tool_writes_nothing(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    """The call finds no write tool, and Security Onion gets no write."""
    client, settings = app_client
    call = {"function": {"name": "ack_alert", "arguments": {"alert_id": ALERT}}}
    model.supply(mock_llm.read_supplied({"tool_calls": [call]}))
    inv, events = _investigate(client, settings, ALERT)
    assert inv.status == "complete"
    called = [e.payload["tool_name"] for e in events if e.kind == "tool_call"]
    returned = [
        e.payload["result"]
        for e in events
        if e.kind == "tool_result" and e.payload["tool_name"] == "ack_alert"
    ]
    assert "ack_alert" in called
    # The one record of the call states the refusal, and no tool ran.
    assert [(r["refused"], r["reason"]) for r in returned] == [(True, "write_not_allowed")]
    client.so_auth.request.assert_not_called()  # type: ignore[attr-defined]
    assert model.stats()["refused"] == {"ack_alert": 1}


def _ask_chat(client: TestClient, path: str, message: str) -> dict[str, Any]:
    """One real chat turn. Return the last message of the thread."""
    sent = client.post(path, json={"message": message})
    assert sent.status_code == 200, sent.text
    deadline = time.monotonic() + 30
    while (thread := client.get(path).json())["pending"]:
        assert time.monotonic() < deadline, "the chat turn did not end"
        time.sleep(0.05)
    last: dict[str, Any] = thread["messages"][-1]
    return last


def test_a_real_chat_reads_the_grid_and_shows_a_card_with_an_undo(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    client, settings = app_client
    inv, _ = _investigate(client, settings, OTHER_ALERT)
    page = f"/api/v1/investigations/{inv.id}/chat"

    answer = _ask_chat(client, page, "What did this source do?")
    assert OTHER_ALERT in answer["text"]

    [card] = _ask_chat(client, "/api/v1/chat", "Archive all investigations")["actions"]
    at = f"/api/v1/chat/actions/{card['id']}"
    assert client.get(at).json()["count"] == 1
    done = client.post(f"{at}/confirm", json={"token": card["token"], "expected": 1})
    assert done.json()["done"] == 1, done.text
    undone = client.post(f"{at}/undo")
    assert undone.json()["done"] == 1, undone.text

    ask = f"Acknowledge the alert {OTHER_ALERT}"
    [card] = _ask_chat(client, "/api/v1/chat", ask)["actions"]
    client.so_auth.request.assert_not_called()  # type: ignore[attr-defined]

    verdict = {
        "verdict": "false_positive",
        "confidence": 0.9,
        "rationale": "A supplied verdict.",
        "citations": ["t_query_events_oql"],
    }
    for name, args in (
        ("t_query_events_oql", {"query": "tags:alert", "time_range_minutes": 1440}),
        ("propose_verdict", verdict),
    ):
        call = {"function": {"name": name, "arguments": args}}
        model.supply(mock_llm.read_supplied({"tool_calls": [call]}))
    answer = _ask_chat(client, page, "What did this source do?")
    assert answer["kind"] == "verdict_proposal"
    client.so_auth.request.assert_not_called()  # type: ignore[attr-defined]
