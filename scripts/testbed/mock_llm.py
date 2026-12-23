"""A scripted model for a throwaway soc-ai stack.

README
======
soc-ai reaches its model through an OpenAI-compatible gateway. This process
stands in for that gateway, so an investigation, a hunt, a chat turn and a
second opinion of the Oracle each reach their end with no real model. It is a
test tool. It binds to 127.0.0.1 only, and the public demo image does not hold
it.

Run: .venv/bin/python scripts/testbed/mock_llm.py --port 30122 --mode normal

Routes
------
    GET  /v1/models             the model list. It holds the default ids of soc-ai.
    POST /v1/chat/completions   one answer. The answer never streams.
    GET  /__mode                {"mode": "...", "slow_seconds": N,
                                "garbage_forms": ["..."]}
    POST /__mode/<mode>         change the mode. For the slow mode:
                                POST /__mode/slow?seconds=N
                                For the garbage mode:
                                POST /__mode/garbage?form=wrong_schema
    GET  /__stats               the counts: the answered requests by mode, the
                                supplied replies, the tool calls, and the calls
                                that soc-ai refused by name
    POST /__next                put one reply into the queue of supplied replies
    GET  /__next                {"length": N}
    DELETE /__next              clear the queue

Modes
-----
  normal    An investigation of an alert with a recording replays the recording.
            Each other request that offers read tools gets a short fixed sequence
            of read tool calls, and then the final answer in the form that the
            request asks for. A request with no tools gets the final answer at once.
            A hunt reads and cites only what its objective names: the documents
            of a lead, or else its addresses and its hosts. With none of these,
            the hunt cites nothing.
  garbage   The answers of a broken model, in rotation. ``GARBAGE`` lists them.
            ``--garbage-forms`` or ``form`` selects one form, or a list with
            commas. ``form=all`` selects each form again.
  slow      The normal answer after ``--slow-seconds``. A mode change ends each
            wait at once.

Recordings
----------
``--recordings FILE`` names the fixture file of the public demo. The default is
``soc_ai/demo/fixtures.json``. The model takes each entry of ``replays`` and of
``investigations`` that holds a report. A replay wins over an investigation, and the
first entry of an alert wins over a later one. ``--no-recordings`` reads no file.

A recording gives its turns in order: the same tool calls with the same arguments,
and then the same report. soc-ai does not load each of its read tools at the start.
It names the others in the prompt. Before the first recorded call of such a tool, the
model makes one ``search_tools`` call. That call loads each such tool that the rest
of the recording needs. The model leaves out a call of a tool that soc-ai does not
have, because soc-ai refuses such a call. The tools of soc-ai read the
fake grid at that moment, so their results can differ from the recorded results.
soc-ai then applies its own evidence gates to the report.

An entry of the script file wins over a recording. The Oracle and the chat have no
recording.

Supplied replies
----------------
The next request to ``/v1/chat/completions`` gets the first reply of the queue, in
every mode and with no delay. The queue does not look at the request, so a hunt
that soc-ai starts by itself can take the reply. The body is one of these two::

    {"content": "Some text.",
     "tool_calls": [{"function": {"name": "t_host_summary",
                                  "arguments": {"ip": "192.0.2.1"}}}]}
    {"raw": "not a completion", "status": 502}

The first form is an assistant message, with ``content``, ``tool_calls`` or both.
The arguments are an object, or a text that holds one. The final answer of an
investigation is a call of ``final_result``. The second form is the whole body of
the answer, sent as it is. Its ``status`` is from 200 to 599, and 200 is the default.
Each other body gets status 400, and the queue does not change.

Chat
----
A chat turn makes one tool call and then answers in fixed words:

  Archive all investigations            proposes the archive, so a card appears.
                                        The card has an Undo after the press.
  Acknowledge the alert ALERT_ID        proposes the acknowledge of the alert.
                                        A press writes to the grid.
  each other question                   reads the events of the address or the host
                                        that the question names, or else that the
                                        page of the chat names. The answer names a
                                        record of the result.

Refused calls
-------------
soc-ai answers a call of an unknown tool with an error, and the next request of
the conversation holds this error. ``refused`` in ``/__stats`` counts it by tool.

Garbage forms
-------------
The full rotation reaches ``http_500`` before soc-ai uses all its retries. An
investigation then ends with a gateway error. To see the end for a model with a
broken format, select ``wrong_schema`` alone. The investigation then ends on the
limit of output retries.

Slow mode and the Oracle
------------------------
The default delay is 120 seconds. The default of ``ORACLE_TIMEOUT_S`` is also 120
seconds, so an Oracle request can time out before the answer comes. soc-ai then
sends it again, at most three times in total. The investigation can come near to
its limit of 900 seconds, which is ``INVESTIGATION_RUN_TIMEOUT_S``. For a slow
Oracle answer, use a delay of less than 120 seconds, for example
``--slow-seconds 60``.

Script file
-----------
``--script FILE`` reads one JSON object. Each key is a rule name or an alert id,
and an alert id wins. Each value is a recorded answer::

    {"ET POLICY Example": {"verdict": "false_positive", "confidence": 0.8,
                           "summary": "...", "citations": ["..."],
                           "impact": null, "recommended_actions": []}}

An entry wins over a recording. Use the alert id when ``INVESTIGATOR_EMITS_REPORT``
is false, because the last request then holds no rule name.
``fixtures/case_script.json`` is a sample.

Only ``verdict`` is required. With no citations, the answer cites the alert and
the records that the tools returned. With no match, the verdict is
needs_more_info at confidence 0.3. An unknown key or a value that does not fit the
report of soc-ai stops the start.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import itertools
import json
import math
import re
import sys
import threading
import uuid
from collections import Counter, deque
from collections.abc import Callable, Iterator, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

LOOPBACK = "127.0.0.1"
MODES = ("normal", "garbage", "slow")
VERDICTS = ("true_positive", "false_positive", "needs_more_info")
# The values that the report schema of soc-ai takes (soc_ai/triage_models.py).
IMPACTS = ("none", "attempted", "succeeded", "unknown")
WRITE_TOOLS = ("ack_alert", "escalate_to_case", "add_case_comment")
MAX_SLOW_SECONDS = 3600.0
RECORDINGS = Path(__file__).resolve().parents[2] / "soc_ai" / "demo" / "fixtures.json"

# The default ids of ANALYST_MODEL and ORACLE_MODEL (soc_ai/config.py).
MODEL_IDS = ("soc-ai-analyst", "claude-opus-5")

DEFAULT_CONFIDENCE = 0.3
CHAT_ANSWER = "This is a fixed answer of the scripted model. It read no record for this question."
CHAT_CARD = "The scripted model proposed the change. Press Confirm or Discard on the card."
ECHO_WORD = "ping"  # the model check of the Config page asks for this word

GARBAGE = (
    "not_json",
    "wrong_schema",
    "unknown_tool",
    "bad_arguments",
    "empty",
    "http_500",
)

_ALERT_ID = re.compile(r"(?:Triage alert|Alert under triage:) (\S+?)\.?(?:\s|$)")
_ORACLE_ALERT_ID = re.compile(r'"alert_summary":\s*\{\s*"alert":\s*\{\s*"id":\s*"([^"]+)"')
# The evidence block of a lead hunt (evidence_block_for in soc_ai/store/leads.py).
_EVIDENCE_IDS = re.compile(r": document ids ([\w-]+(?:, [\w-]+)*)")
_ADDRESS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d/]|\.\d)")
# A host name such as srv-web-01. A window such as now-1440m and a CVE id are none.
_HOST = re.compile(
    r"(?<![\w.-])(?!now-|cve-)[a-z]+(?:-[a-z0-9]+)*-[a-z]*\d{1,3}(?![\w-])", re.IGNORECASE
)
MAX_HUNT_DOCS = 6
_WEEK_MIN = 7 * 24 * 60
# The words of the operator in a chat turn (operator_block in soc_ai/webui/chat_turn.py).
_OPERATOR = re.compile(r"<<OPERATOR (\S+)>>\n(.*?)\n<<END \1>>", re.DOTALL)
# The line of the prompt that names the subject of the page (soc_ai/agent/chat_agent.py).
_CHAT_SUBJECT = re.compile(r"^(?:Alert|Host page|Entities): .*$", re.MULTILINE)
_ARCHIVE_ALL = re.compile(r"\barchive all (?:the )?investigations\b", re.IGNORECASE)
_ACK_ONE = re.compile(r"\backnowledge the alert ([\w-]{6,})", re.IGNORECASE)
# The call id of a replay holds the number of its turn, so the next request states
# how far the replay is. Another reply between two turns then skips no turn.
_REPLAY_CALL = re.compile(r"call_recorded_(\d+)_\d+")
# The tool of pydantic-ai that loads a deferred tool, and the prompt block that names
# the deferred tools (format_more_tools_block in soc_ai/agent/prompts.py).
_LOADER = "search_tools"
_NOT_LOADED = re.compile(r"These read tools exist and are not loaded: (.+?)\. To use one")
# pydantic-ai gives this text for a tool that the request did not offer.
_UNKNOWN_TOOL = "Unknown tool name"


# ---------------------------------------------------------------------------
# The request: what soc-ai asks for.
# ---------------------------------------------------------------------------


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return ""


def _json_or_none(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):  # too many levels is no usable JSON
        return None


def _objects_in(text: str) -> Iterator[dict[str, Any]]:
    """Each JSON object that starts at a brace of ``text``, outermost first."""
    decoder = json.JSONDecoder()
    at = text.find("{")
    while at != -1:
        try:
            found, end = decoder.raw_decode(text, at)
        except ValueError:
            end = at + 1
        else:
            if isinstance(found, dict):
                yield found
        at = text.find("{", end)


@dataclasses.dataclass
class Result:
    """The answer of soc-ai to one tool call of the conversation."""

    name: str
    args: Any
    value: Any

    @property
    def holds_data(self) -> bool:
        """An error, an empty answer or a refused call is no evidence."""
        if self.name not in READ_TOOLS or not isinstance(self.data, dict | list):
            return False
        return bool(self.data) and not _failed(self.data)

    @property
    def data(self) -> Any:
        """The value without the envelope of a chat result (untrusted in toolset.py)."""
        if isinstance(self.value, dict) and set(self.value) == {"untrusted", "data"}:
            return self.value["data"]
        return self.value

    @property
    def record_ids(self) -> list[str]:
        """The ids of the documents that the call returned.

        A document holds other ids, such as the id of its agent. A citation of
        one of these leads to nothing.
        """
        if self.name == "t_get_event_raw" and isinstance(self.args, dict):
            return [str(self.args.get("event_id"))]
        hits = self.data.get("hits") if isinstance(self.data, dict) else None
        rows = hits if isinstance(hits, list) else []
        return [str(h["_id"]) for h in rows if isinstance(h, dict) and h.get("_id")]


@dataclasses.dataclass
class Request:
    """The parts of one chat completion request that the script reads."""

    model: str
    text: str
    system: str
    offered: dict[str, dict[str, Any]]
    output_tool: str | None
    schema: dict[str, Any] | None
    calls: list[tuple[str, Any]]
    results: list[Result]
    alert_id: str | None
    brief: str
    refused: list[str]
    replayed: int  # the count of turns of a recording that the conversation holds

    @property
    def is_oracle(self) -> bool:
        """The Oracle asks for its JSON verdict in words, with no schema."""
        return self.schema is None and "analyst_summary" in self.system

    def value(self, key: str) -> str | None:
        """The first string that the prompt gives for ``key``, or None."""
        found = re.search(rf'"{re.escape(key)}":\s*("(?:[^"\\]|\\.)*")', self.text)
        got = _json_or_none(found.group(1)) if found else None
        return got if isinstance(got, str) and got else None

    @property
    def is_hunt(self) -> bool:
        return "narrative" in ((self.schema or {}).get("properties") or {})

    @property
    def read_results(self) -> list[Result]:
        return [r for r in self.results if r.holds_data]


def _failed(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    short = ("error", "duplicate_call", "prefetch_already_has_this")
    return any(value.get(k) for k in short) or value.get("total") == 0


def read_request(body: dict[str, Any]) -> Request:
    messages = [m for m in body.get("messages") or [] if isinstance(m, dict)]
    offered = {
        fn["name"]: fn.get("parameters") or {}
        for t in body.get("tools") or []
        if isinstance(t, dict) and isinstance(fn := t.get("function"), dict) and fn.get("name")
    }
    # pydantic-ai asks for a structured answer as a call of this synthetic tool.
    output_tool = next((n for n in offered if n.startswith("final_result")), None)
    system = "\n".join(_text(m.get("content")) for m in messages if m.get("role") == "system")
    text = "\n".join(_text(m.get("content")) for m in messages)

    schema: dict[str, Any] | None = None
    form = body.get("response_format")
    form = form if isinstance(form, dict) else {}
    if output_tool is not None:
        schema = offered.pop(output_tool)
    elif form.get("type") == "json_schema":
        schema = (form.get("json_schema") or {}).get("schema")
        if not isinstance(schema, dict):
            raise ValueError("a json_schema form needs a schema object")
    elif not offered:
        # The prompted output mode writes the schema into the system prompt.
        schema = next(
            (o for o in _objects_in(system) if isinstance(o.get("properties"), dict)), None
        )

    calls: list[tuple[str, Any]] = []
    made: dict[str, tuple[str, Any]] = {}
    results: list[Result] = []
    refused: list[str] = []
    replayed = 0
    for m in messages:
        if m.get("role") == "assistant":
            refused = []  # an earlier request held it, and that request counted it
        for call in m.get("tool_calls") or []:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "")
            if turn := _REPLAY_CALL.fullmatch(str(call.get("id"))):
                replayed = max(replayed, int(turn[1]))
            made[str(call.get("id"))] = (name, _json_or_none(fn.get("arguments") or "{}"))
            calls.append(made[str(call.get("id"))])
        if m.get("role") == "tool":
            name, args = made.get(str(m.get("tool_call_id")), ("", None))
            text_of = _text(m.get("content"))
            results.append(Result(name, args, _json_or_none(text_of)))
            if _UNKNOWN_TOOL in text_of:
                refused.append(name)
    found = _ALERT_ID.search(text) or _ORACLE_ALERT_ID.search(text)
    return Request(
        model=str(body.get("model") or MODEL_IDS[0]),
        text=text,
        system=system,
        offered=offered,
        output_tool=output_tool,
        schema=schema,
        calls=calls,
        results=results,
        alert_id=found.group(1) if found else None,
        brief=next((_text(m.get("content")) for m in messages if m.get("role") == "user"), ""),
        refused=refused,
        replayed=replayed,
    )


# ---------------------------------------------------------------------------
# The recordings of the public demo.
# ---------------------------------------------------------------------------

Step = tuple[str, dict[str, Any]]


@dataclasses.dataclass
class Turn:
    """One answer of the recorded model: its text and its tool calls."""

    content: str
    calls: list[Step]


@dataclasses.dataclass
class Recording:
    turns: list[Turn]
    report: dict[str, Any]
    # The notes for the second stage, when INVESTIGATOR_EMITS_REPORT is false.
    transcript: dict[str, Any] | None


def _recording(events: list[dict[str, Any]]) -> Recording | None:
    """The turns and the report of one recorded event stream.

    A turn ends at its first tool result. The text of the model can come before
    or after the calls of its turn.
    """
    turns = [Turn("", [])]
    report: dict[str, Any] | None = None
    transcript: dict[str, Any] | None = None
    after_result = False
    for event in events:
        kind, payload = event.get("kind"), event.get("payload") or {}
        if kind == "triage_report":
            report = payload
        elif kind == "investigation_transcript":
            transcript = payload
        elif kind == "tool_result":
            after_result = True
        elif kind in ("tool_call", "model_response"):
            if after_result:
                turns.append(Turn("", []))
                after_result = False
            if kind == "model_response":
                turns[-1].content += str(payload.get("content") or "")
                continue
            args = payload.get("args") or {}
            args = json.loads(args) if isinstance(args, str) else args
            if payload["tool_name"] != "final_result":
                turns[-1].calls.append((payload["tool_name"], args))
    if report is None:
        return None
    return Recording([turn for turn in turns if turn.calls], report, transcript)


def load_recordings(path: Path) -> dict[str, Recording]:
    """The recordings of a demo fixture file by alert id. A bad file stops the start."""
    data = json.loads(path.read_text(encoding="utf-8"))
    found: dict[str, Recording] = {}
    try:
        for entry in [*data["replays"], *data["investigations"]]:
            recording = _recording(entry["events"])
            if recording is not None:
                found.setdefault(entry["alert_es_id"], recording)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{path} holds no recordings of the demo ({type(exc).__name__})") from None
    return found


# ---------------------------------------------------------------------------
# The answers.
# ---------------------------------------------------------------------------

Message = dict[str, Any]


def _say(content: str) -> Message:
    return {"role": "assistant", "content": content}


def _tool_call(call_id: str, name: str, arguments: dict[str, Any] | str) -> dict[str, Any]:
    raw = arguments if isinstance(arguments, str) else json.dumps(arguments)
    return {"id": call_id, "type": "function", "function": {"name": name, "arguments": raw}}


def _call(name: str, arguments: dict[str, Any] | str, number: int) -> Message:
    call = _tool_call(f"call_scripted_{number}", name, arguments)
    return {"role": "assistant", "content": None, "tool_calls": [call]}


# The only grid tools that the normal script calls. Each one reads.
READ_TOOLS = ("t_get_event_raw", "t_query_events_oql", "t_host_summary")


def _query(query: str, minutes: int = 1440) -> Step:
    return (
        "t_query_events_oql",
        {"query": query, "time_range_minutes": minutes, "max_results": 10},
    )


def _queries_of(text: str) -> list[Step]:
    """One query for each address and each host that ``text`` names."""
    named = [f"source.ip:{ip}" for ip in _ADDRESS.findall(text)]
    named += [f"host.name:{host}" for host in _HOST.findall(text)]
    return [_query(q) for q in dict.fromkeys(named)]


def hunt_steps(req: Request) -> list[Step]:
    """The reads that the objective of a hunt names, or none.

    A lead hunt finds its documents with a query. soc-ai removes a citation of a
    document that a hunt read with ``t_get_event_raw`` only, because the raw
    record does not hold its own id.
    """
    rows = [row.split(", ") for row in _EVIDENCE_IDS.findall(req.brief)]
    # The first document of each observation, then the second of each.
    ids = list(dict.fromkeys(i for rank in itertools.zip_longest(*rows) for i in rank if i))
    if ids:
        return [_query(" OR ".join(f'_id:"{i}"' for i in ids[:MAX_HUNT_DOCS]), _WEEK_MIN)]
    return _queries_of(req.brief)[:2]


def read_steps(req: Request) -> list[Step]:
    """The fixed read sequence: the alert, the events of its source, the source."""
    if req.is_hunt:
        # A hunt with no read looks like a hunt that did not start.
        return hunt_steps(req) or [_query("tags:alert")]
    source = req.value("source_ip")
    steps: list[Step] = []
    if req.alert_id:
        steps.append(("t_get_event_raw", {"event_id": req.alert_id}))
    steps.append(_query(f"source.ip:{source}" if source else "tags:alert"))
    if source:
        steps.append(("t_host_summary", {"ip": source}))
    return steps


def _next_read(req: Request, steps: list[Step]) -> Step | None:
    return next((s for s in steps if s[0] in req.offered and s not in req.calls), None)


def citations_of(req: Request) -> list[str]:
    """The alert, then at most five records that the tools returned."""
    if req.is_hunt and not hunt_steps(req):
        return []
    ids = [req.alert_id] if req.alert_id else []
    for result in req.read_results:
        ids.extend(result.record_ids)
    return list(dict.fromkeys(ids))[:6]


def _evidence_sentence(req: Request) -> str:
    done = req.read_results
    if not done:
        return "The scripted model read the prompt and no tool result."
    records = len({i for result in done for i in result.record_ids})
    return (
        "The scripted model read the prompt and the results of its tools. "
        f"Count of tool results: {len(done)}. Count of records in them: {records}."
    )


@dataclasses.dataclass
class Decision:
    """The verdict that the final answer states, and where it comes from."""

    verdict: str = "needs_more_info"
    confidence: float = DEFAULT_CONFIDENCE
    summary: str | None = None
    citations: list[str] | None = None
    impact: str | None = None
    actions: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    recorded: bool = False


def script_entry(req: Request, script: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    return script.get(req.alert_id or "") or script.get(req.value("rule_name") or "")


def decide(req: Request, script: dict[str, dict[str, Any]]) -> Decision:
    entry = script_entry(req, script)
    if not entry:
        return Decision()
    return Decision(
        verdict=entry["verdict"],
        confidence=float(entry.get("confidence", 0.75)),
        summary=entry.get("summary"),
        citations=entry.get("citations"),
        impact=entry.get("impact"),
        actions=list(entry.get("recommended_actions") or []),
        recorded=True,
    )


def final_payload(req: Request, decision: Decision) -> dict[str, Any]:
    """The final answer as an object in the form that the request asks for."""
    schema = req.schema or {}
    fields = schema.get("properties") or {}
    cited = decision.citations if decision.citations is not None else citations_of(req)
    evidence = _evidence_sentence(req)
    close = (
        "The verdict comes from the script."
        if decision.recorded
        else "The evidence does not decide the verdict."
    )
    summary = decision.summary or f"{evidence} {close}"
    if req.is_oracle:
        return {
            "verdict": decision.verdict,
            "confidence": decision.confidence,
            "analyst_summary": summary,
            "reasoning": evidence,
            "impact": decision.impact,
            # A default never overrides the local verdict, so it cites nothing.
            "citations": cited if decision.recorded else [],
        }
    if "verdict" in fields:
        return {
            "verdict": decision.verdict,
            "confidence": decision.confidence,
            "summary": summary,
            "impact": decision.impact,
            "citations": cited,
            "recommended_actions": decision.actions,
        }
    if "narrative" in fields:
        finding = {
            "title": "Records of the scripted hunt",
            "detail": f"{evidence} The records show no decided activity.",
            "severity": "info",
            "category": "observation",
            "hosts": [],
            "citations": cited,
        }
        return {
            "findings": [finding] if cited else [],
            "narrative": f"The hunt cannot determine the objective. {evidence}",
            "assessment": "cannot_determine",
            "confidence": DEFAULT_CONFIDENCE,
        }
    if "tentative_summary" in fields:
        return {
            "evidence": [f"The tools returned the record {i}." for i in cited],
            "tentative_summary": evidence,
            "open_questions": [],
        }
    filled = fill(schema, schema)
    return filled if isinstance(filled, dict) else {}


def fill(schema: Any, root: dict[str, Any], depth: int = 0) -> Any:
    """The smallest value that fits a JSON schema: required fields only."""
    if not isinstance(schema, dict) or depth > 12:
        return None
    if isinstance(ref := schema.get("$ref"), str):
        return fill((root.get("$defs") or {}).get(ref.rsplit("/", 1)[-1]), root, depth + 1)
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
    if "default" in schema:
        return schema["default"]
    for key in ("anyOf", "oneOf", "allOf"):
        if schema.get(key):
            return fill(schema[key][0], root, depth + 1)
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = kind[0]
    if kind == "object" or "properties" in schema:
        fields = schema.get("properties") or {}
        return {k: fill(fields.get(k), root, depth + 1) for k in schema.get("required") or []}
    if kind == "array":
        return [fill(schema.get("items"), root, depth + 1)] * int(schema.get("minItems") or 0)
    if kind == "string":
        return "scripted".ljust(int(schema.get("minLength") or 0), "x")
    if kind in ("integer", "number"):
        return schema.get("minimum", 0)
    if kind == "boolean":
        return False
    return None


def chat_step(req: Request) -> Step | None:
    """The one call of a chat turn: a proposal that the operator asks for, or a read."""
    asked = _OPERATOR.findall(req.brief)
    question = asked[-1][1] if asked else req.brief
    if _ARCHIVE_ALL.search(question):
        step = ("propose_bulk", {"verb": "archive", "item_types": ["investigation"]})
    elif found := _ACK_ONE.search(question):
        params = {"alert_ids": [found[1]]}
        step = ("propose_action", {"action": "alerts.acknowledge_events", "params": params})
    else:
        subject = _CHAT_SUBJECT.search(req.system)
        step = (
            _queries_of(question)
            or _queries_of(subject[0] if subject else "")
            or [_query("tags:alert")]
        )[0]
    return step if step[0] in req.offered else None


def chat_message(req: Request) -> Message:
    """The next message of a chat turn."""
    step = chat_step(req)
    if step is not None and step not in req.calls:
        return _call(*step, len(req.calls) + 1)
    if step is None:
        return _say(CHAT_ANSWER)
    [result] = [r for r in req.results if (r.name, r.args) == step][:1] or [Result("", None, None)]
    if step[0].startswith("propose_"):
        answer = result.data if isinstance(result.data, dict) else {}
        hint = answer.get("hint") or "soc-ai took no proposal."
        return _say(CHAT_CARD if answer.get("recorded") else str(hint))
    ids = result.record_ids if result.holds_data else []
    if not ids:
        return _say(f"The query {step[1]['query']} gave the scripted model no record.")
    return _say(
        f"The scripted model sent the query {step[1]['query']}. "
        f"Count of records: {len(ids)}. The first record is {ids[0]}."
    )


def tools_to_load(req: Request, turns: list[Turn]) -> list[str]:
    """The deferred tools that ``turns`` need, when the first turn needs one."""
    found = _NOT_LOADED.search(req.text)
    if found is None or _LOADER not in req.offered or not turns:
        return []
    asked = json.dumps([args for name, args in req.calls if name == _LOADER])
    # A tool that a search did not load stays out, so the replay does not ask again.
    missing = {
        name
        for name in re.findall(r"`(\w+)`", found[1])
        if name not in req.offered and f'"{name}"' not in asked
    }
    if not any(name in missing for name, _ in turns[0].calls):
        return []
    return list(dict.fromkeys(n for turn in turns for n, _ in turn.calls if n in missing))


def replay_message(req: Request, recording: Recording) -> Message | None:
    """The next turn of a recording, then its report. None for another request.

    An investigation asks for a report, or for the notes of its first stage.
    """
    fields = (req.schema or {}).get("properties") or {}
    if "verdict" in fields:
        answer = recording.report
    elif "tentative_summary" in fields and recording.transcript is not None:
        answer = recording.transcript
    elif "tentative_summary" in fields:
        answer = {"evidence": [], "tentative_summary": recording.report["summary"]}
    else:
        return None
    for number, turn in enumerate(recording.turns[req.replayed :], start=req.replayed + 1):
        if names := tools_to_load(req, recording.turns[number - 1 :]):
            return _call(_LOADER, {"queries": names}, len(req.calls) + 1)
        calls = [step for step in turn.calls if step[0] in req.offered]
        if calls:
            return {
                "role": "assistant",
                "content": turn.content or None,
                "tool_calls": [
                    _tool_call(f"call_recorded_{number}_{n}", *step)
                    for n, step in enumerate(calls, start=1)
                ],
            }
    # soc-ai writes the other fields of a stored report itself.
    own = {"field_reconciliation", "validator_note", "local_verdict"}
    payload = {k: v for k, v in answer.items() if k in fields and k not in own}
    if req.output_tool is not None:
        return _call(req.output_tool, payload, len(req.calls) + 1)
    return _say(json.dumps(payload))


def normal_message(
    req: Request,
    script: dict[str, dict[str, Any]],
    recordings: dict[str, Recording] | None = None,
) -> Message:
    """The next message of the model: a tool call, or the final answer."""
    recording = (recordings or {}).get(req.alert_id or "")
    if recording is not None and not script_entry(req, script):
        replay = replay_message(req, recording)
        if replay is not None:
            return replay
    number = len(req.calls) + 1
    if req.schema is None and not req.is_oracle:
        # Free text: a chat turn, or the tool check of the Config page.
        if "echo" in req.offered:
            made = any(name == "echo" for name, _ in req.calls)
            return _say(ECHO_WORD) if made else _call("echo", {"x": ECHO_WORD}, number)
        return chat_message(req)
    step = _next_read(req, read_steps(req))
    if step is not None:
        return _call(*step, number)
    payload = final_payload(req, decide(req, script))
    if req.output_tool is not None:
        return _call(req.output_tool, payload, number)
    return _say(json.dumps(payload))


def garbage_message(req: Request, form: str) -> Message:
    """One answer of a broken model. ``http_500`` has no message."""
    number = len(req.calls) + 1
    target = req.output_tool or next(iter(req.offered), "t_scripted")
    if form == "not_json":
        return _say("The scripted model gives a text that is not JSON. {")
    if form == "wrong_schema":
        wrong = {"answer": 42, "verdict": ["maybe"]}
        if req.output_tool is not None:
            return _call(req.output_tool, wrong, number)
        return _say(json.dumps(wrong))
    if form == "unknown_tool":
        return _call("t_tool_that_does_not_exist", {"x": 1}, number)
    if form == "bad_arguments":
        return _call(target, '{"verdict": "needs_more', number)
    return _say("")


def completion(req: Request, message: Message) -> dict[str, Any]:
    prompt = max(1, len(req.text) // 4)
    written = max(1, len(json.dumps(message)) // 4)
    return {
        "id": "chatcmpl-scripted",
        "object": "chat.completion",
        "created": 0,
        "model": req.model,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if message.get("tool_calls") else "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt,
            "completion_tokens": written,
            "total_tokens": prompt + written,
        },
    }


# ---------------------------------------------------------------------------
# The replies that a tester supplies.
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Supplied:
    """One reply of the queue: a message, or a raw body with its status."""

    message: Message | None = None
    raw: str = ""
    status: int = 200


def read_supplied(body: Any) -> Supplied:
    """The reply that ``body`` describes. A ValueError states what is wrong."""
    if not isinstance(body, dict):
        raise ValueError("the body must be one JSON object")
    if "raw" in body:
        status = body.get("status", 200)
        if set(body) - {"raw", "status"}:
            raise ValueError("a raw reply takes the keys raw and status only")
        if not isinstance(body["raw"], str):
            raise ValueError("raw must be a text")
        body["raw"].encode()  # an error here is a value error, and the queue stays
        if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status <= 599:
            raise ValueError("status must be a number from 200 to 599")
        return Supplied(raw=body["raw"], status=status)
    if set(body) - {"role", "content", "tool_calls"}:
        raise ValueError("a message takes the keys role, content and tool_calls only")
    if body.get("role", "assistant") != "assistant":
        raise ValueError("the role must be assistant")
    content, calls = body.get("content"), body.get("tool_calls")
    if content is not None and not isinstance(content, str):
        raise ValueError("content must be a text or null")
    if calls is not None and not isinstance(calls, list):
        raise ValueError("tool_calls must be a list")
    if content is None and not calls:
        raise ValueError("a message needs content, tool_calls or both")
    message: Message = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = [_supplied_call(call) for call in calls]
    return Supplied(message=message)


def _supplied_call(call: Any) -> dict[str, Any]:
    fn = call.get("function") if isinstance(call, dict) else None
    if not isinstance(fn, dict) or not isinstance(fn.get("name"), str) or not fn["name"]:
        raise ValueError("each tool call needs a function with a name")
    if call.get("type", "function") != "function":
        raise ValueError("the type of a tool call must be function")
    call_id = call.get("id", f"call_supplied_{uuid.uuid4().hex}")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("the id of a tool call must be a text")
    arguments = fn.get("arguments", {})
    held = _json_or_none(arguments) if isinstance(arguments, str) else arguments
    if not isinstance(held, dict):
        raise ValueError("the arguments of a tool call must be a JSON object")
    return _tool_call(call_id, fn["name"], arguments)


# ---------------------------------------------------------------------------
# The process.
# ---------------------------------------------------------------------------


def _error(message: str, kind: str = "invalid_request_error") -> dict[str, Any]:
    return {"error": {"message": message, "type": kind, "code": None}}


class ScriptedModel(ThreadingHTTPServer):
    """The server, its mode and its counts."""

    daemon_threads = True

    def __init__(
        self,
        port: int,
        *,
        host: str = LOOPBACK,
        mode: str = "normal",
        slow_seconds: float = 120.0,
        script: dict[str, dict[str, Any]] | None = None,
        garbage_forms: tuple[str, ...] = GARBAGE,
        recordings: dict[str, Recording] | None = None,
    ) -> None:
        if host != LOOPBACK:
            raise ValueError(f"the scripted model binds to {LOOPBACK} only")
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        self.mode = mode
        self.slow_seconds = checked_seconds(slow_seconds)
        self.script = script or {}
        self.recordings = recordings or {}
        self._next: deque[Supplied] = deque()
        self._changes = 0
        self._change = threading.Condition()
        self.garbage_forms = garbage_forms
        self._garbage = 0
        self._answered: Counter[str] = Counter()
        self._tool_calls: Counter[str] = Counter()
        self._refused: Counter[str] = Counter()
        self._supplied = 0
        super().__init__((host, port), Handler)

    def set_mode(
        self, mode: str, seconds: float | None = None, forms: tuple[str, ...] | None = None
    ) -> None:
        """Change the mode. Each request that waits in the slow mode goes on.

        New garbage forms start their rotation at the first form.
        """
        with self._change:
            self.mode = mode
            if seconds is not None:
                self.slow_seconds = seconds
            if forms is not None:
                self.garbage_forms = forms
                self._garbage = 0
            self._changes += 1
            self._change.notify_all()

    def mode_view(self) -> dict[str, Any]:
        with self._change:
            return {
                "mode": self.mode,
                "slow_seconds": self.slow_seconds,
                "garbage_forms": list(self.garbage_forms),
            }

    def stats(self) -> dict[str, Any]:
        with self._change:
            return {
                "answered": sum(self._answered.values()),
                "by_mode": {m: self._answered[m] for m in MODES},
                "tool_calls": dict(self._tool_calls),
                "refused": dict(self._refused),
                "supplied": self._supplied,
            }

    def supply(self, reply: Supplied) -> int:
        """Put a reply at the end of the queue. Return the length of the queue."""
        with self._change:
            self._next.append(reply)
            return len(self._next)

    def supplied_length(self) -> int:
        with self._change:
            return len(self._next)

    def clear_supplied(self) -> None:
        with self._change:
            self._next.clear()

    def answer(self, req: Request) -> tuple[int, dict[str, Any] | str]:
        """The status and the body for one chat completion request. A text is a raw body."""
        with self._change:
            supplied = self._next.popleft() if self._next else None
            if supplied is not None:
                self._supplied += 1
                self._count(self.mode, supplied.message, req.refused)
        if supplied is not None:
            if supplied.message is None:
                return supplied.status, supplied.raw
            return 200, completion(req, supplied.message)
        with self._change:
            mode, seconds, seen = self.mode, self.slow_seconds, self._changes
            form = self.garbage_forms[self._garbage % len(self.garbage_forms)]
            if mode == "garbage":
                self._garbage += 1
            elif mode == "slow":
                self._change.wait_for(lambda: self._changes != seen, timeout=seconds)
        if mode == "garbage":
            if form == "http_500":
                self._count(mode, None)
                return 500, _error("The scripted model gives a server error.", "server_error")
            message = garbage_message(req, form)
        else:
            message = normal_message(req, self.script, self.recordings)
        self._count(mode, message, req.refused)
        return 200, completion(req, message)

    def _count(
        self,
        mode: str,
        message: Message | None,
        refused: Sequence[str] = (),  # soc-ai repeats a request after http_500
    ) -> None:
        with self._change:
            self._answered[mode] += 1
            self._refused.update(refused)
            for call in (message or {}).get("tool_calls") or []:
                self._tool_calls[call["function"]["name"]] += 1


class Handler(BaseHTTPRequestHandler):
    server: ScriptedModel
    server_version = "ScriptedModel/1.0"

    def _send(self, payload: dict[str, Any] | str, status: int = 200) -> None:
        raw = (payload if isinstance(payload, str) else json.dumps(payload)).encode()
        # The client can stop waiting before a slow answer is ready.
        with contextlib.suppress(ConnectionError):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    def _raw(self) -> bytes | None:
        """The body, or None when its length is not a count of bytes."""
        length = self.headers.get("Content-Length") or "0"
        return self.rfile.read(int(length)) if re.fullmatch(r"[0-9]{1,12}", length) else None

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/v1/models":
            rows = [{"id": i, "object": "model", "owned_by": "testbed"} for i in MODEL_IDS]
            self._send({"object": "list", "data": rows})
        elif path == "/__mode":
            self._send(self.server.mode_view())
        elif path == "/__stats":
            self._send(self.server.stats())
        elif path == "/__next":
            self._send({"length": self.server.supplied_length()})
        else:
            self._send(_error("unknown route"), 404)

    def do_POST(self) -> None:
        url = urlsplit(self.path)
        raw = self._raw()
        if raw is None:
            self._send(_error("the Content-Length is not a number"), 400)
        elif url.path == "/v1/chat/completions":
            self._complete(raw)
        elif url.path == "/__next":
            self._supply(raw)
        elif url.path.startswith("/__mode/"):
            self._set_mode(
                url.path.removeprefix("/__mode/"), parse_qs(url.query, keep_blank_values=True)
            )
        else:
            self._send(_error("unknown route"), 404)

    def do_DELETE(self) -> None:
        if urlsplit(self.path).path == "/__next":
            self.server.clear_supplied()
            self._send({"length": 0})
        else:
            self._send(_error("unknown route"), 404)

    def _supply(self, raw: bytes) -> None:
        try:
            reply = read_supplied(json.loads(raw))
        except RecursionError:
            self._send(_error("the reply is refused: the JSON has too many levels"), 400)
            return
        except ValueError as exc:  # the errors of JSON and of UTF-8 are value errors
            self._send(_error(f"the reply is refused: {exc}"), 400)
            return
        self._send({"length": self.server.supply(reply)})

    def _complete(self, raw: bytes) -> None:
        body = _json_or_none(raw.decode("utf-8", "replace"))
        if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
            self._send(_error("the body needs a list of messages"), 400)
        elif body.get("stream"):
            self._send(_error("the scripted model does not stream"), 400)
        else:
            try:
                req = read_request(body)
            except (AttributeError, TypeError, ValueError):
                self._send(_error("a part of the body has the wrong type"), 400)
                return
            status, payload = self.server.answer(req)
            self._send(payload, status)

    def _set_mode(self, mode: str, query: dict[str, list[str]]) -> None:
        if mode not in MODES:
            self._send({"error": "unknown mode", "known": list(MODES)}, 400)
            return
        try:
            seconds = checked_seconds(query["seconds"][0]) if "seconds" in query else None
            forms = checked_forms(query["form"][0]) if "form" in query else None
        except ValueError as exc:
            self._send({"error": str(exc)}, 400)
            return
        self.server.set_mode(mode, seconds, forms)
        self._send(self.server.mode_view())

    def log_message(self, format: str, *args: Any) -> None:  # quiet
        pass


def checked_seconds(value: str | float) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = math.nan
    if not 0 <= seconds <= MAX_SLOW_SECONDS:
        raise ValueError(f"the seconds must be a number from 0 to {MAX_SLOW_SECONDS:g}")
    return seconds


def checked_forms(value: str) -> tuple[str, ...]:
    """The garbage forms that a list with commas names. ``all`` names each form."""
    if value == "all":
        return GARBAGE
    forms = tuple(value.split(","))
    if any(form not in GARBAGE for form in forms):
        raise ValueError(f"a garbage form must be all, or one or more of: {', '.join(GARBAGE)}")
    return forms


def _is_action(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and set(value) <= {"tool_name", "tool_args", "rationale"}
        and value.get("tool_name") in WRITE_TOOLS
        and isinstance(value.get("tool_args", {}), dict)
        and isinstance(value.get("rationale"), str)
    )


# Each key of a script entry: its test, and what the error text asks for.
ENTRY_KEYS: dict[str, tuple[Callable[[Any], bool], str]] = {
    "verdict": (lambda v: v in VERDICTS, f"one of {', '.join(VERDICTS)}"),
    "confidence": (
        lambda v: isinstance(v, int | float) and not isinstance(v, bool) and 0 <= v <= 1,
        "a number from 0 to 1",
    ),
    "summary": (lambda v: isinstance(v, str), "a text"),
    "citations": (
        lambda v: isinstance(v, list) and all(isinstance(i, str) for i in v),
        "a list of texts",
    ),
    "impact": (lambda v: v is None or v in IMPACTS, f"null or one of {', '.join(IMPACTS)}"),
    "recommended_actions": (
        lambda v: isinstance(v, list) and all(_is_action(i) for i in v),
        f"a list of objects with tool_name ({', '.join(WRITE_TOOLS)}), tool_args and rationale",
    ),
}


def load_script(path: Path) -> dict[str, dict[str, Any]]:
    """Read a script file. A bad file stops the start, so a test never uses it."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("the script file must hold one JSON object")
    for key, entry in data.items():
        if not isinstance(entry, dict) or "verdict" not in entry:
            raise ValueError(f"the entry {key!r} needs a verdict: {', '.join(VERDICTS)}")
        for name, value in entry.items():
            if name not in ENTRY_KEYS:
                raise ValueError(
                    f"the entry {key!r} has the unknown key {name!r}. "
                    f"The known keys are {', '.join(ENTRY_KEYS)}"
                )
            fits, wanted = ENTRY_KEYS[name]
            if not fits(value):
                raise ValueError(f"the entry {key!r} needs for {name} {wanted}")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="A scripted model for a throwaway soc-ai stack.")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--mode", choices=MODES, default="normal")
    parser.add_argument("--slow-seconds", type=float, default=120.0, metavar="S")
    parser.add_argument(
        "--garbage-forms",
        default="all",
        metavar="FORMS",
        help=f"all, or a list with commas: {', '.join(GARBAGE)}",
    )
    parser.add_argument("--script", type=Path, default=None, metavar="FILE")
    parser.add_argument("--recordings", type=Path, default=RECORDINGS, metavar="FILE")
    parser.add_argument("--no-recordings", action="store_const", const=None, dest="recordings")
    parser.add_argument("--host", default=LOOPBACK, help=f"only {LOOPBACK} is accepted")
    args = parser.parse_args(argv)
    try:
        if not 0 <= args.port <= 65535:
            raise ValueError("the port must be a number from 0 to 65535")
        script = load_script(args.script) if args.script else {}
        server = ScriptedModel(
            args.port,
            host=args.host,
            mode=args.mode,
            slow_seconds=args.slow_seconds,
            script=script,
            garbage_forms=checked_forms(args.garbage_forms),
            recordings=load_recordings(args.recordings) if args.recordings else {},
        )
    except (OSError, ValueError) as exc:
        print(f"scripted model: {exc}", file=sys.stderr)
        return 2
    print(f"scripted model: http://{LOOPBACK}:{args.port}, mode {args.mode}", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
