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
    GET  /__answers             {"answers": "fixed"} or {"answers": "varied"}
    POST /__answers/<answers>   change the answers. For the varied answers:
                                POST /__answers/varied?seed=N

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

Varied answers
--------------
``--answers varied`` changes the answer to an alert that has no script entry and no
recording. The default is ``fixed``, which gives each such alert the same text. The
verdict, the reads and the sentences then come from the alert id, from ``--seed`` and
from the number of the investigation of that alert. The model uses no clock and no
random call, so two copies with one seed agree. The next investigation of an alert
always proposes another verdict. A restart of the model starts the numbers again.

The severity and the class of the rule weigh the verdict. ``RULE_PLANS`` holds the
weights. A low rule with no hostile class never gives a true positive. An ET INFO rule of
low or medium severity gives none, also when its name or its class holds a hostile word.
A malware or exploit rule of medium or high severity gives one most often. A true
positive starts with one fact from a record that it cites. An answer with a false
citation takes the fact from a record that the model read.

``PLANS`` lists the types of answer. Two of them have a defect on purpose. One gives a
verdict with no tool call. Both cite records that no tool returned. The evidence gates
of soc-ai lower both. The gates also judge each other answer. A verdict does not
follow the answer key of the blind alerts.

A hunt ends with a finding, with nothing found or with no answer. The three hunts of
one question end in the three ways. The question alone decides the reads: a block that
soc-ai adds after it, such as the facts of a campaign, does not. A hunt ends with no
answer when no record holds a machine that its question names. A question can name a
network range in CIDR form. The hunt then answers about the machines inside it only, and
it ends with nothing found when the grid holds no record of one. The investigation of a
finding takes its choice from the title of the finding. A chat and the Oracle keep
their fixed answers.

The hunt of a lead reads the verdicts of the alerts in the text of the lead. Its ending
then fits them: a finding for a true positive, and no answer for "needs more info". The
finding of such a hunt gets a true positive at its first investigation. One case differs
on purpose: each third hunt of a lead with a true positive finds nothing
(``DIFFERENT_HUNT``). A lead with no alert verdict keeps the three endings.

``GET /__answers`` does not give the seed. The seed of a copy can give the answer key to
a reader of the repository. Each user of the machine can read a command line, so
``--seed -`` reads the seed from the standard input. The public demo refuses the varied
answers.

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

An entry wins over a recording. With two or more ``--script FILE``, the entry of the
last file wins. Use the alert id when ``INVESTIGATOR_EMITS_REPORT``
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
import hashlib
import ipaddress
import itertools
import json
import math
import os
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
ANSWERS = ("fixed", "varied")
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
# The query tool of soc-ai reads 30 days at most. The history of a copy has 21 days, and
# some blind records are older than 30 days.
_HUNT_MIN = 30 * 24 * 60
# The words of the operator in a chat turn (operator_block in soc_ai/webui/chat_turn.py).
_OPERATOR = re.compile(r"<<OPERATOR (\S+)>>\n(.*?)\n<<END \1>>", re.DOTALL)
# The line of the prompt that names the subject of the page (soc_ai/agent/chat_agent.py).
_CHAT_SUBJECT = re.compile(r"^(?:Alert|Host page|Entities): .*$", re.MULTILINE)
_ARCHIVE_ALL = re.compile(r"\barchive all (?:the )?investigations\b", re.IGNORECASE)
_ACK_ONE = re.compile(r"\backnowledge the alert ([\w-]{6,})", re.IGNORECASE)
# The call id of a replay holds the number of its turn, so the next request states
# how far the replay is. Another reply between two turns then skips no turn.
_REPLAY_CALL = re.compile(r"call_recorded_(\d+)_\d+")
# The call id of a varied answer holds the number of the investigation or of the hunt.
_VARIED_CALL = re.compile(r"call_varied_(\d+)_\d+")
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
    attempt: int = 0  # the number that a varied call id of the conversation holds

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
    replayed = attempt = 0
    for m in messages:
        if m.get("role") == "assistant":
            refused = []  # an earlier request held it, and that request counted it
        for call in m.get("tool_calls") or []:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "")
            if turn := _REPLAY_CALL.fullmatch(str(call.get("id"))):
                replayed = max(replayed, int(turn[1]))
            if varied := _VARIED_CALL.fullmatch(str(call.get("id"))):
                attempt = int(varied[1])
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
        attempt=attempt,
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
    varied: Callable[[Request, str], Draw] | None = None,
) -> Message:
    """The next message of the model: a tool call, or the final answer."""
    recording = (recordings or {}).get(req.alert_id or "")
    # The last stage of a finding names one alert as its anchor. That alert is not the subject.
    about_alert = varied is None or subject_of(req) is None
    if recording is not None and about_alert and not script_entry(req, script):
        replay = replay_message(req, recording)
        if replay is not None:
            return replay
    if varied is not None and not script_entry(req, script) and (key := varied_key(req)):
        return varied_message(req, varied(req, key))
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


# ---------------------------------------------------------------------------
# The varied answers. The request, the seed and the attempt decide each one.
# ---------------------------------------------------------------------------

# Each type of answer: the verdict that the model proposes, and its defect. Two
# neighbours never share a verdict, and the last one is a neighbour of the first one.
PLANS: tuple[tuple[str, str | None], ...] = (
    ("false_positive", None),
    ("true_positive", None),
    ("needs_more_info", None),
    ("false_positive", "no_read"),  # it has the defect of the last one too
    ("true_positive", None),
    ("false_positive", None),
    ("needs_more_info", None),
    ("true_positive", "false_citation"),
)
_FP, _TP, _NMI = "false_positive", "true_positive", "needs_more_info"
# The answers that fit each weight of a rule, and the places in that list where the first
# investigation can start. A place that comes more often has more weight. Neighbours never
# share a verdict, as in ``PLANS``.
RULE_PLANS: dict[str, tuple[tuple[tuple[str, str | None], ...], tuple[int, ...]]] = {
    "quiet": (
        ((_FP, None), (_NMI, None), (_FP, "no_read"), (_NMI, None)),
        (0, 0, 0, 1, 2),
    ),
    "watch": (
        ((_FP, None), (_TP, None), (_NMI, None), (_FP, "no_read"), (_NMI, None)),
        (0, 0, 0, 1, 2, 2, 3),
    ),
    "threat": (
        ((_TP, None), (_NMI, None), (_TP, "false_citation"), (_FP, None)),
        (0, 0, 0, 0, 0, 1, 2, 3),
    ),
    # The finding of a hunt has no rule. "confirmed" is one of a lead with a true positive.
    "finding": (PLANS, tuple(range(len(PLANS)))),
    "confirmed": (((_TP, None), (_NMI, None), (_FP, None)), (0,)),
}
# The words in the name or in the class of a rule for hostile activity.
_HOSTILE_RULE = re.compile(
    r"\b(?:malware|trojan|exploit|web_server|web_specific_apps|web application attack|"
    r"web-application-attack|trojan-activity|command-and-control|ransomware|webshell|"
    r"cnc|c2|phishing|current_events|drop)\b",
    re.IGNORECASE,
)
# The category of an ET INFO rule. It decides before a hostile word elsewhere in the rule.
_INFO_RULE = re.compile(r"\bET(?:PRO)? INFO\b", re.IGNORECASE)
_MISC_CLASS = re.compile(r"\bmisc(?:ellaneous)?[ -]activity\b", re.IGNORECASE)
HUNT_ENDINGS = ("finding", "nothing", "no_answer")
# The ending that fits the verdicts of the alerts of a lead. The first verdict here wins.
LEAD_ENDINGS = ((_TP, "finding"), (_NMI, "no_answer"), (_FP, "nothing"))
# The one case with a difference on purpose: each third hunt of a lead with a true
# positive finds nothing, so a tester can see a hunt that differs from a verdict.
DIFFERENT_HUNT = 3

_OPENINGS = {
    "false_positive": (
        "The traffic of {src} to {dst} that matched {rule} is routine",
        "{src} made an expected contact with {dst}, and {rule} matched it",
        "{src} did its usual work with {dst}, and {rule} matched it",
        "{rule} matched ordinary traffic between {src} and {dst}",
    ),
    "true_positive": (
        # These follow the fact from a record (``_reason``).
        "{rule} describes this activity",
        "This activity fits {rule}",
        "{rule} matched this activity",
    ),
    "needs_more_info": (
        # These end the sentence that starts with the fact from a record (``_reason``).
        # The rule comes after it: a row states a sentence of at most 160 characters.
        ", but the evidence does not decide the alert. The alert comes from {rule}",
        ", but the cause of the alert is not known. The alert comes from {rule}",
        ", but the role of {dst} is not clear. The alert comes from {rule}",
        ", but the alert needs one more check. The alert comes from {rule}",
    ),
}
_CLOSINGS = {
    "false_positive": (
        "This pattern is normal for {src}.",
        "The evidence shows no effect on {dst}.",
        "Tune the rule for {src} when the alert comes back each day.",
    ),
    "true_positive": (
        "Read the other connections of {src} next.",
        "Ask the owner of {src} about this activity.",
        "Look for the same contact with {dst} from other machines.",
    ),
    "needs_more_info": (
        "Find the process on {src} that opened the session.",
        "Ask the owner of {src} about this activity.",
        "Read the packets of the session between {src} and {dst}.",
    ),
}
# The sentences for the finding of a hunt. The investigation judges it, and it has no rule.
_FINDING_OPENINGS = {
    "false_positive": (
        "The activity of {src} in {finding} is routine",
        "{src} did expected work, and {finding} shows no more than that",
        "{finding} describes ordinary activity of {src}",
    ),
    "true_positive": (
        "{finding} describes this activity",
        "This activity fits {finding}",
        "This activity supports {finding}",
    ),
    "needs_more_info": (
        ", but the evidence does not decide the finding. This answer is about {finding}",
        ", but the cause of the finding is not known. This answer is about {finding}",
        ", but the finding needs one more check. This answer is about {finding}",
    ),
}
_FINDING_CLOSINGS = {
    "false_positive": (
        "This pattern is normal for {src}.",
        "This activity of {src} needs no more work.",
    ),
    "true_positive": (
        "Read the other activity of {src} next.",
        "Ask the owner of {src} about this activity.",
    ),
    "needs_more_info": (
        "Find the process on {src} that did this activity.",
        "Ask the owner of {src} about this activity.",
    ),
}
# The subject of an investigation that a hunt opened (HuntSubject in soc_ai/agent/context.py).
_SUBJECT = re.compile(r"^## Subject: (?:one finding of )?the hunt below\.", re.MULTILINE)
_FINDING = re.compile(
    r"^### The finding to judge\n+F\d+\. \*\*(?P<title>.+?)\*\*\n"
    r".*?^   - Hosts: (?P<hosts>[^\n]*)\n.*?^   - Citations: (?P<cited>[^\n]*)$",
    re.MULTILINE | re.DOTALL,
)
_SUBJECT_OBJECTIVE = re.compile(r"^\*\*Objective(?: of the hunt)?:\*\* (.+)$", re.MULTILINE)
_CITED_DOCUMENTS = "### Cited documents\n"
# The head sentence of a lead hunt (objective_for in soc_ai/store/leads.py), and the lines of
# a campaign hunt that name its machines (objective_for in soc_ai/hunting/campaign_hunt.py).
_LEAD_HEAD = re.compile(r"^\[lead \d+\] Investigate (.+?)\.(?:\s|$)")
# A line of a lead for an alert with a verdict (observe_alert in soc_ai/hunting/sources.py).
_LEAD_VERDICT = re.compile(
    r"^- .+: (true positive|needs more info|false positive)(?: at \d\.\d+)?(?=$|:| \()",
    re.MULTILINE,
)
_CAMPAIGN_HEAD = re.compile(r"^\[campaign \d+\]\s")
_MACHINE = re.compile(r"^- Machine: ([^,\n]+)(.*)$", re.MULTILINE)
_LEAD_EVIDENCE = "Evidence documents, by observation:"
# A host name of a question. It can hold a digit before the hyphen, such as SITE77-DC01.
# A technical word with a number, such as APT-29 or port-443, is none.
_NAMED_HOST = re.compile(
    r"(?<![\w.-])(?!now-|cve-|ms\d|sha-|utf-)"
    r"(?!(?:aes|apt|base|covid|day|fin|http|last|md|port|rsa|smb|ssl|tcp|tls|top|udp|unc)-\d+(?![\w-]))"
    r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*-[a-z]*\d{1,3}"
    r"(?![\w-])(?:\.[a-z][\w-]*)*",
    re.IGNORECASE,
)
_HOST_FIELDS = ("host.name", "host.hostname", "winlog.computer_name")
# A network range in CIDR form, such as 10.20.10.0/24. ``_ADDRESS`` does not match it.
_RANGE = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}(?![\d/])"
    r"|(?<![\w:])[0-9a-f]*:[0-9a-f:]*/\d{1,3}(?![\d/])",
    re.IGNORECASE,
)
_END_FIELDS = ("source.ip", "destination.ip", "host.ip")
# A type of record that a hunt can miss: the part of its dataset name, and its words.
_RECORD_TYPES = (
    ("dns", "DNS record"),
    ("http", "HTTP record"),
    ("ssl", "TLS record"),
    ("sysmon", "process record"),
)
# The records that show the content of a session. The gates of soc-ai count a cited one.
_CONTENT = ("zeek.http", "zeek.ssl")
_CONTENT_QUERY = "(event.dataset:zeek.http OR event.dataset:zeek.ssl)"
_NOTES = re.compile(r"### tentative_summary\n(.+?)\n\n###", re.DOTALL)
_NOTED_RECORD = re.compile(r"^- The tools returned the record (\S+)\.$", re.MULTILINE)
# The first stage gives this line to the last stage, which holds no tool result.
_CONTENT_NOTE = "The tools returned an HTTP or TLS record."
_FOLLOW_UP = "The analyst's follow-up / refinement: "


@dataclasses.dataclass(frozen=True)
class Draw:
    """The choices of one investigation or one hunt. The same parts give the same choice."""

    seed: int
    key: str
    attempt: int
    weight: str = "finding"  # a key of RULE_PLANS

    def number(self, name: str, *, each_attempt: bool = True) -> int:
        parts = [self.seed, self.key, name, *([self.attempt] if each_attempt else [])]
        return int.from_bytes(hashlib.sha256(json.dumps(parts).encode()).digest()[:8], "big")

    def pick[T](self, name: str, choices: Sequence[T]) -> T:
        return choices[self.number(name) % len(choices)]

    def in_turn[T](self, choices: Sequence[T]) -> T:
        """The next choice at each attempt, from a start that the key decides."""
        start = self.number("start", each_attempt=False)
        return choices[(start + self.attempt - 1) % len(choices)]

    def plan(self) -> tuple[str, str | None]:
        """The verdict and the defect of this investigation."""
        plans, starts = RULE_PLANS[self.weight]
        start = starts[self.number("start", each_attempt=False) % len(starts)]
        return plans[(start + self.attempt - 1) % len(plans)]


def question_of(req: Request) -> str:
    """The question of a hunt, without the blocks that soc-ai adds after it.

    The system prompt holds the whole question and none of the blocks. With no such
    prompt, the question is the first paragraph and the evidence block of a lead.
    """
    parts = req.brief.rpartition(_FOLLOW_UP)[2].strip().split("\n\n")
    held = 1
    while held < len(parts) and "\n\n".join(parts[: held + 1]) in req.system:
        held += 1
    if held == 1 and len(parts) > 1 and parts[1].startswith(_LEAD_EVIDENCE):
        held = 2
    return "\n\n".join(parts[:held])


def question_key(question: str) -> str:
    """The part of a question that stays the same at the next hunt and in another copy.

    The text of a lead holds numbers, hours and rates that change, so its key is its
    entities. The key of a campaign is the first machine of each role.
    """
    if lead := _LEAD_HEAD.match(question):
        return f"lead {lead[1]}"
    if _CAMPAIGN_HEAD.match(question):
        first: dict[str, str] = {}
        for role, where in _MACHINE.findall(question):
            if addresses := _ADDRESS.findall(where):
                first.setdefault(role, addresses[0])
        return f"campaign {json.dumps(first, sort_keys=True)}"
    return re.sub(r"^\[lead \d+\]\s*", "", question)


def names_in(question: str) -> list[str]:
    """The addresses and the hosts that the question of a hunt names."""
    lead = _LEAD_HEAD.match(question)
    text = lead[1] if lead else question
    return list(dict.fromkeys([*_ADDRESS.findall(text), *_NAMED_HOST.findall(text)]))


type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def ranges_in(question: str) -> list[Network]:
    """The network ranges that the question of a hunt names.

    An address of the question inside a range is the closer subject, so it takes the
    place of the ranges. The names of a lead are machines and users, and never a range.
    """
    if _LEAD_HEAD.match(question):
        return []
    found: list[Network] = []
    for text in _RANGE.findall(question):
        with contextlib.suppress(ValueError):  # 10.20.10.0/99 is no range
            found.append(ipaddress.ip_network(text, strict=False))
    inside = [a for a in _ADDRESS.findall(question) if _is_inside(a, found)]
    return list(dict.fromkeys(map(ipaddress.ip_network, inside) if inside else found))


def _ranges_text(ranges: Sequence[Network]) -> str:
    return _joined([str(r[0]) if r.num_addresses == 1 else str(r) for r in ranges])


def _is_inside(address: str, ranges: Sequence[Network]) -> bool:
    try:
        return any(ipaddress.ip_address(address) in one for one in ranges)
    except ValueError:
        return False


def _inside_of(row: dict[str, Any], ranges: Sequence[Network]) -> list[str]:
    """The addresses of a record that are inside one of the ranges."""
    held = [v for f in _END_FIELDS if (v := _field(row, f)) and _is_inside(v, ranges)]
    return list(dict.fromkeys(held))


def varied_hunt_steps(req: Request) -> list[Step]:
    """The documents of a lead, or else the events of two names of the question.

    A question that names a range gives one read for the machines of its ranges.

    The documents of a lead can be too old for the query tool. The hunt then reads the
    events of the machines of the lead.
    """
    question = question_of(req)
    asked = dataclasses.replace(req, brief=question)
    steps = [_query(_events_of(name)) for name in names_in(question)[:2]]
    if _EVIDENCE_IDS.search(question):
        # ``read_results`` leaves out a result with no record.
        absent = bool(req.results) and not req.read_results
        steps = hunt_steps(asked) + (steps if absent else [])
    if ranges := ranges_in(question):
        terms = [f"{field}:{one}" for one in ranges for field in _END_FIELDS]
        steps = [_query(f"({' OR '.join(terms)})")]
    steps = steps or [_query("tags:alert")]
    return [(name, {**args, "time_range_minutes": _HUNT_MIN}) for name, args in steps]


def _events_of(name: str) -> str:
    """The query for the events of one address or of one host, with or without its domain."""
    if _ADDRESS.fullmatch(name):
        return f"(source.ip:{name} OR destination.ip:{name})"
    forms = dict.fromkeys([name, name.split(".", maxsplit=1)[0]])
    terms = [f"{field}:{form}" for form in forms for field in ("host.name", "host.hostname")]
    return f"({' OR '.join(terms)})"


@dataclasses.dataclass
class Subject:
    """The finding, or the whole hunt, that an investigation of a hunt judges."""

    key: str
    name: str
    hosts: list[str]
    cited: list[str]
    documents: list[dict[str, Any]]


def subject_of(req: Request) -> Subject | None:
    """The subject of an investigation that a hunt opened, or None for an alert."""
    if req.is_hunt or not _SUBJECT.search(req.brief):
        return None
    documents = list(_objects_in(req.brief.rpartition(_CITED_DOCUMENTS)[2]))
    if finding := _FINDING.search(req.brief):
        title = finding["title"]
        hosts, cited = (
            [v for v in finding[part].split(", ") if v not in ("", "none", "none named")]
            for part in ("hosts", "cited")
        )
        return Subject(f"finding {title}", f'the finding "{title}"', hosts, cited, documents)
    objective = _SUBJECT_OBJECTIVE.search(req.brief)
    key = question_key(objective[1]) if objective else ""
    cited = [str(d["id"]) for d in documents if d.get("id")]
    return Subject(f"whole hunt {key}", "the result of the hunt", [], cited, documents)


def varied_key(req: Request) -> str | None:
    """What a varied answer is about: the alert, the finding, or the question of a hunt.

    None for each other request, which keeps its fixed answer. The key holds no number
    of a lead or of a campaign and no time that soc-ai writes, because they can differ
    between two copies.
    """
    if req.is_hunt:
        return "hunt " + question_key(question_of(req))
    fields = (req.schema or {}).get("properties") or {}
    if req.is_oracle or not {"verdict", "tentative_summary"} & set(fields):
        return None
    if subject := subject_of(req):
        return subject.key
    return f"alert {req.alert_id}" if req.alert_id else None


def verdicts_of_lead(text: str) -> set[str]:
    """The verdicts of the alerts in the text of a lead. Empty for another question."""
    if not _LEAD_HEAD.match(text):
        return set()
    return {found.replace(" ", "_") for found in _LEAD_VERDICT.findall(text)}


def weight_of(req: Request) -> str | None:
    """The key of RULE_PLANS for a request, or None when the request does not name the rule."""
    if subject_of(req):
        objective = _SUBJECT_OBJECTIVE.search(req.brief)
        text = req.brief[objective.start(1) :] if objective else ""
        return "confirmed" if _TP in verdicts_of_lead(text) else "finding"
    held = _alert_fields(req)
    rule = " ".join(str(held.get(k) or "") for k in ("rule_name", "classtype"))
    severity = str(held.get("severity_label") or "").lower()
    if not rule.strip() and not severity:
        return None
    high = severity in ("high", "critical")
    if _INFO_RULE.search(rule) and not high:
        return "quiet"
    if _HOSTILE_RULE.search(rule):
        return "watch" if severity == "low" else "threat"
    if severity == "low" or (_MISC_CLASS.search(rule) and not high):
        return "quiet"
    return "watch"


def _field(source: dict[str, Any], dotted: str) -> str | None:
    """One value of a record, from nested keys or from one key with dots."""
    value: Any = source.get(dotted)
    if value is None:
        value = source
        for part in dotted.split("."):
            value = value.get(part) if isinstance(value, dict) else None
    if isinstance(value, list):
        value = value[0] if value else None
    return str(value) if isinstance(value, str | int) else None


def _rows_of(results: Sequence[Result]) -> dict[str, dict[str, Any]]:
    """The records of the queries by id."""
    found: dict[str, dict[str, Any]] = {}
    for result in results:
        hits = result.data.get("hits") if isinstance(result.data, dict) else None
        for hit in hits if isinstance(hits, list) else []:
            if isinstance(hit, dict) and hit.get("_id"):
                source = hit.get("_source") or hit.get("fields")
                found[str(hit["_id"])] = source if isinstance(source, dict) else {}
    return found


def _hosts_of(row: dict[str, Any]) -> list[str]:
    """The host names of a record. The first one is the name to print."""
    return [name for field in _HOST_FIELDS if (name := _field(row, field))]


def _short(name: str) -> str:
    """A name in the form for a comparison: an address, or a host without its domain."""
    return name if _ADDRESS.fullmatch(name) else name.lower().split(".")[0]


def _holds(row: dict[str, Any], names: Sequence[str]) -> bool:
    """Whether a record holds one of the names as an address or as a host."""
    ends = [v for f in ("source.ip", "destination.ip") if (v := _field(row, f))]
    held = {*ends, *map(_short, _hosts_of(row))}
    return any(_short(name) in held for name in names)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _share(part: int, records: int) -> str:
    """How many of the records: all 6 records, 2 of the 6 records, or none."""
    if part == records:
        return "the only record" if records == 1 else f"all {records} records"
    return f"{part or 'none'} of the {records} records"


def _joined(parts: Sequence[str]) -> str:
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _dataset_sentence(rows: dict[str, dict[str, Any]]) -> str | None:
    sets = Counter(_field(row, "event.dataset") or "no dataset name" for row in rows.values())
    if not sets:
        return None
    first, *more = sets.most_common()
    parts = [f"{_count(first[1], 'record')} of {first[0]}", *(f"{n} of {name}" for name, n in more)]
    return f"The query returned {_joined(parts)}."


@dataclasses.dataclass
class Alert:
    """The names of the alert that the sentences use."""

    rule: str
    src: str
    dst: str
    source_ip: str | None
    destination_ip: str | None
    port: str | None
    session: str | None = None  # the community id
    finding: str = ""

    def fill(self, template: str) -> str:
        names = {"rule": self.rule, "src": self.src, "dst": self.dst, "finding": self.finding}
        return _sentence(template.format(**names))


def _alert_fields(req: Request) -> dict[str, Any]:
    """The alert of the prompt. A prompt with no such object gives its single values."""
    for found in _objects_in(req.brief):
        if isinstance(found.get("alert"), dict):
            return dict(found["alert"])
    names = ("rule_name", "source_ip", "destination_ip", "severity_label", "classtype")
    return {k: req.value(k) for k in names}


def alert_of(req: Request) -> Alert:
    if subject := subject_of(req):
        return _alert_of_subject(subject)
    held = _alert_fields(req)
    rule, src, dst = (held.get(k) for k in ("rule_name", "source_ip", "destination_ip"))
    port = held.get("destination_port")
    return Alert(
        rule=f'the rule "{rule}"' if rule else "a rule with no name",
        src=str(src or "the source of the alert"),
        dst=str(dst or "the destination of the alert"),
        source_ip=str(src) if src else None,
        destination_ip=str(dst) if dst else None,
        port=str(port) if port else None,
        session=str(held["network_community_id"]) if held.get("network_community_id") else None,
    )


def _alert_of_subject(subject: Subject) -> Alert:
    """The names of the first cited document that holds two addresses, or the first host."""
    by_id = {str(d.get("id")): d for d in subject.documents}
    documents = [by_id[i] for i in subject.cited if i in by_id]
    pair = next((d for d in documents if d.get("source_ip") and d.get("destination_ip")), {})
    src, dst = pair.get("source_ip"), pair.get("destination_ip")
    named = subject.hosts or [str(d["host_name"]) for d in documents if d.get("host_name")]
    return Alert(
        rule="",
        src=str(src or (named[0] if named else "the machine of the finding")),
        dst=str(dst or ""),
        source_ip=str(src) if src else None,
        destination_ip=str(dst) if dst else None,
        port=None,
        finding=subject.name,
    )


def varied_steps(req: Request, draw: Draw) -> list[Step]:
    """The reads of a varied answer. The type of answer decides them."""
    if req.is_hunt:
        return varied_hunt_steps(req)
    verdict, defect = draw.plan()
    if defect == "no_read":
        return []
    alert = alert_of(req)
    steps: list[Step] = []
    if subject_of(req):
        if not alert.source_ip:
            # The value of a record goes into a query only when it has the form of a name.
            named = re.fullmatch(r"[\w.-]+", alert.src)
            return [_query(_events_of(alert.src) if named else "tags:alert", _WEEK_MIN)]
    else:
        steps.append(("t_get_event_raw", {"event_id": req.alert_id}))
    if alert.source_ip:
        steps.append(_query(f"source.ip:{alert.source_ip}", _WEEK_MIN))
        if verdict == "true_positive" and defect is None:
            steps.append(_query(f"source.ip:{alert.source_ip} AND {_CONTENT_QUERY}", _WEEK_MIN))
        elif defect is None:
            steps.append(("t_host_summary", {"ip": alert.source_ip}))
    if alert.destination_ip and verdict == "needs_more_info":
        steps.append(_query(f"destination.ip:{alert.destination_ip}", _WEEK_MIN))
    return steps


def _facts(req: Request, alert: Alert, verdict: str) -> list[str]:
    """The sentences that the results of the tools support. Each number is a count.

    A true positive leaves out that no record read holds the destination, because its
    reason comes from the alert then.
    """
    facts: list[str] = []
    for result in req.results:
        data = result.data if isinstance(result.data, dict) else {}
        query = result.args.get("query") if isinstance(result.args, dict) else None
        total = data.get("total")
        if result.name == "t_host_summary" and result.holds_data:
            peers = data.get("top_peers")
            peer = peers[0] if isinstance(peers, list) and peers else None
            if isinstance(peer, dict) and isinstance(peer.get("count"), int):
                events = _count(peer["count"], "event")
                facts.append(
                    f"The host summary names {peer.get('value')} as the first peer, with {events}."
                )
        elif not query or not isinstance(total, int):
            continue
        elif _CONTENT_QUERY in query:
            found = _count(total, "HTTP or TLS record") if total else "no HTTP or TLS record"
            facts.append(f"A query of seven days found {found} of {alert.src}.")
        elif query == f"destination.ip:{alert.destination_ip}":
            found = _count(total, "event") if total else "no event"
            facts.append(f"A query of seven days found {found} to {alert.dst}.")
        elif not alert.source_ip and query != "tags:alert":
            found = _count(total, "event") if total else "no event"
            facts.append(f"A query of seven days found {found} of {alert.src}.")
            if sentence := _dataset_sentence(_rows_of([result])):
                facts.append(sentence)
        elif query == f"source.ip:{alert.source_ip}":
            found = _count(total, "event") if total else "no event"
            facts.append(f"A query of seven days found {found} from {alert.src}.")
            rows = _rows_of([result])
            if sentence := _dataset_sentence(rows):
                facts.append(sentence)
            same = sum(_field(r, "destination.ip") == alert.destination_ip for r in rows.values())
            if rows and alert.destination_ip and (same or verdict != _TP):
                facts.append(f"{alert.dst} is the destination in {_share(same, len(rows))} read.")
    if alert.port and alert.destination_ip:
        facts.append(f"The alert names port {alert.port} of {alert.dst}.")
    return facts


def _content_first(rows: dict[str, dict[str, Any]]) -> list[str]:
    """The ids of the records: HTTP and TLS, then the other records, then the alerts."""

    def rank(record: str) -> int:
        name = _field(rows[record], "event.dataset") or ""
        return 0 if name in _CONTENT else 2 if "alert" in name else 1

    return sorted(rows, key=rank)


# A value of a record that a sentence can hold whole.
_PLAIN = re.compile(r"[\w./:-]{1,60}")


def _plain(row: dict[str, Any], *names: str) -> str | None:
    """The first of the fields with a short, plain value. A query string is left out."""
    values = ((_field(row, name) or "").split("?")[0] for name in names)
    return next((v for v in values if v != "/" and _PLAIN.fullmatch(v)), None)


def _told(row: dict[str, Any], alert: Alert, *, same_session: bool) -> str:
    """What one record between the two machines of an alert shows."""
    src, dst = alert.src, alert.dst
    dataset = _field(row, "event.dataset")
    if dataset == "zeek.http":
        path = _plain(row, "http.uri", "zeek.http.uri")
        if path:
            return f"{src} asked {dst} for {path} over HTTP"
        return f"{src} sent an HTTP request to {dst}"
    if dataset == "zeek.ssl":
        name = _plain(row, "ssl.server_name", "zeek.ssl.server_name")
        return f"{src} opened a TLS session with {dst}" + (f" for {name}" if name else "")
    if dataset == "zeek.dns" and same_session:
        # A name server gets many queries, and only this session belongs to the alert.
        name = _plain(row, "dns.query.name", "zeek.dns.query")
        return f"{src} sent {dst} a DNS query" + (f" for {name}" if name else "")
    port = _plain(row, "destination.port")
    size = _field(row, "client.bytes") or _field(row, "zeek.conn_orig_bytes") or ""
    sent = f"{int(size):,} bytes" if size.isascii() and size.isdigit() else "traffic"
    return f"{src} sent {sent} to " + (f"port {port} of {dst}" if port else dst)


def _reason(alert: Alert, rows: dict[str, dict[str, Any]]) -> tuple[str, str | None]:
    """The concrete fact of a reason, and the record that shows it.

    The record is of the session of the alert, or else of its two machines. With no such
    record, the fact comes from the alert, which the answer cites too.
    """
    if alert.source_ip and alert.destination_ip:
        ends = (alert.source_ip, alert.destination_ip)
        pair = {
            i: row
            for i, row in rows.items()
            if (_field(row, "source.ip"), _field(row, "destination.ip")) == ends
        }
        same = {
            i
            for i, row in pair.items()
            if alert.session and _field(row, "network.community_id") == alert.session
        }
        if ordered := sorted(_content_first(pair), key=lambda i: i not in same):
            best = ordered[0]
            return _told(pair[best], alert, same_session=best in same), best
        port = f"port {alert.port} of " if alert.port else ""
        return f"{alert.src} sent traffic to {port}{alert.dst}", None
    for i, row in rows.items():
        if _holds(row, [alert.src]) and (process := _plain(row, "process.name")):
            return f"{alert.src} started the process {process}", i
    for i, row in rows.items():
        if _holds(row, [alert.src]) and (dataset := _plain(row, "event.dataset")):
            return f"A record of {dataset} shows activity of {alert.src}", i
    return f"The cited record names {alert.src}", None


def varied_report(req: Request, draw: Draw) -> dict[str, Any]:
    """The report of an investigation, or the notes of its first stage."""
    verdict, defect = draw.plan()
    fields = (req.schema or {}).get("properties") or {}
    subject = subject_of(req)
    rows = _rows_of(req.read_results)
    content = _CONTENT_NOTE in req.brief or any(
        _field(row, "event.dataset") in _CONTENT for row in rows.values()
    )
    first = subject.cited[:4] if subject else [str(req.alert_id)]
    ids = [*first, *_content_first(rows)]
    ids = list(dict.fromkeys(ids))[:6]
    notes = _NOTES.search(req.brief)
    if "verdict" in fields and not req.results and notes:
        # The last request of the two stages holds the notes and not the alert.
        summary, ids = notes[1], _NOTED_RECORD.findall(req.brief) or ids
    else:
        alert = alert_of(req)
        facts = _facts(req, alert, verdict) if req.results else []
        turn = draw.number("facts") % len(facts) if facts else 0
        facts = [*facts[turn:], *facts[:turn]][: 2 + draw.number("length") % 2]
        if defect == "no_read":
            facts = [
                f"The verdict uses the {'finding' if subject else 'fields of the alert'} only."
            ]
        openings, closings = (
            (_FINDING_OPENINGS, _FINDING_CLOSINGS) if subject else (_OPENINGS, _CLOSINGS)
        )
        opening = alert.fill(draw.pick("opening", openings[verdict]))
        if verdict != "false_positive":
            reason, shown_by = _reason(alert, rows)
            opening = f"{_sentence(reason)}{'. ' if verdict == _TP else ''}{opening}"
            # The answer cites the record of its reason.
            ids = list(dict.fromkeys([*first, *([shown_by] if shown_by else []), *ids]))[:6]
        closing = alert.fill(draw.pick("closing", closings[verdict]))
        summary = " ".join([f"{opening}.", *map(_sentence, facts), closing])
    if "verdict" not in fields:
        return {
            "evidence": [
                *(f"The tools returned the record {i}." for i in ids),
                *([_CONTENT_NOTE] if content else []),
            ],
            "tentative_summary": summary,
            "open_questions": [],
        }
    confidence = 0.72 + draw.number("sure") % 20 / 100
    if verdict == "needs_more_info":
        confidence = 0.35 + draw.number("sure") % 15 / 100
    if defect is not None:
        confidence = 0.5
        # Each id has the form of a grid id, and no record has it.
        ids = [f"{draw.number(f'false {n}'):020d}" for n in range(2)]
    # An action names an alert. The finding of a hunt has none.
    actions: list[dict[str, Any]] = []
    if verdict == "false_positive" and not subject:
        # The reason names the machines and the rule, as the first sentence of the summary.
        actions = [_action(req, "ack_alert", f"{_sentence(summary.split('. ')[0])}.")]
    elif verdict == "true_positive" and not subject:
        title = _sentence(summary.split(". ")[0])  # the fact from a record
        case = {"case_title": title, "case_description": summary}
        actions = [_action(req, "escalate_to_case", f"{title}.", **case)]
    # Only a record that shows the content of a session supports "succeeded".
    impacts = ("succeeded", "attempted") if content else ("attempted", "unknown")
    return {
        "verdict": verdict,
        "confidence": round(confidence, 2),
        "summary": summary,
        "impact": draw.pick("impact", impacts) if verdict == "true_positive" else None,
        "citations": ids,
        "recommended_actions": actions,
    }


def _action(req: Request, tool: str, rationale: str, **more: str) -> dict[str, Any]:
    args = {"alert_id": req.alert_id, **more}
    return {"tool_name": tool, "tool_args": args, "rationale": rationale}


def _asked_rows(req: Request) -> tuple[dict[str, Any], dict[str, Any]]:
    """The records of the reads, and those of them that the question is about.

    Both are empty when the question names a machine and no record holds it. For a range,
    both hold the records of its machines only.
    """
    rows = _rows_of(req.read_results)
    question = question_of(req)
    if ranges := ranges_in(question):
        rows = {i: row for i, row in rows.items() if _inside_of(row, ranges)}
        return rows, rows
    names = names_in(question)
    about = {i: row for i, row in rows.items() if _holds(row, names)} if names else rows
    if about:
        return rows, about
    # The documents of a lead can name its machine in another form.
    return (rows, rows) if _EVIDENCE_IDS.search(question) else ({}, {})


@dataclasses.dataclass
class Scene:
    """What the records of a hunt show: a pair of addresses, or a machine."""

    subject: str
    hosts: list[str]
    fact: str
    ids: list[str]
    activity: str  # "traffic" for a pair of addresses, and "activity" for a machine


def _scene_of(rows: dict[str, dict[str, Any]], about: dict[str, dict[str, Any]]) -> Scene:
    pairs = Counter(
        (src, dst)
        for row in about.values()
        if (src := _field(row, "source.ip")) and (dst := _field(row, "destination.ip"))
    )
    if pairs:
        [((src, dst), count)] = pairs.most_common(1)
        share = _share(count, len(rows))
        return Scene(
            subject=f"{src} to {dst}",
            hosts=[src],
            fact=f"{src} is the source and {dst} is the destination in {share}.",
            ids=[
                i
                for i, row in about.items()
                if (_field(row, "source.ip"), _field(row, "destination.ip")) == (src, dst)
            ],
            activity="traffic",
        )
    machines = Counter(names[0] for row in about.values() if (names := _hosts_of(row)))
    if not machines:
        fact = f"The hunt read {_count(len(rows), 'record')}, and no record names a machine."
        return Scene("one machine", [], fact, list(about), "activity")
    [(name, count)] = machines.most_common(1)
    fact = f"{name} is the machine in {_share(count, len(rows))}."
    ids = [i for i, row in about.items() if _hosts_of(row)[:1] == [name]]
    return Scene(name, [name], fact, ids, "activity")


def _range_scene(rows: dict[str, dict[str, Any]], ranges: Sequence[Network]) -> Scene:
    """The machine of the ranges with the most records. No machine outside them is named."""
    inside = {i: _inside_of(row, ranges) for i, row in rows.items()}
    [(name, count)] = Counter(a for held in inside.values() for a in held).most_common(1)
    share = _share(count, len(rows))
    fact = f"{name} is in {share} that the hunt read in {_ranges_text(ranges)}."
    return Scene(name, [name], fact, [i for i, a in inside.items() if name in a], "activity")


def varied_hunt(req: Request, draw: Draw) -> dict[str, Any]:
    """The report of a hunt in one of its three endings."""
    rows, about = _asked_rows(req)
    ranges = ranges_in(question_of(req))
    # A read that failed gives no total. It does not show that the range is empty.
    totals = [r.data.get("total") if isinstance(r.data, dict) else None for r in req.results]
    if ranges and not rows and totals and set(totals) == {0}:
        return {
            "findings": [],
            "narrative": "No malicious indication: the hunt found no record of a machine in "
            f"{_ranges_text(ranges)} in the last 30 days.",
            "assessment": "no_malicious_indication",
            "confidence": 0.8,
        }
    if not rows:
        return {
            "findings": [],
            "narrative": "The hunt cannot determine the answer, because its reads returned no record.",
            "assessment": "cannot_determine",
            "confidence": DEFAULT_CONFIDENCE,
        }
    ending = draw.in_turn(HUNT_ENDINGS)
    judged = verdicts_of_lead(question_of(req))
    differs = _TP in judged and draw.attempt % DIFFERENT_HUNT == 0
    if judged:
        fits = next(end for verdict, end in LEAD_ENDINGS if verdict in judged)
        ending = "nothing" if differs else fits
    scene = _range_scene(rows, ranges) if ranges else _scene_of(rows, about)
    subject, hosts, fact, activity = scene.subject, scene.hosts, scene.fact, scene.activity
    records = _count(len(rows), "record")
    datasets = _dataset_sentence(rows) or ""
    ordered = _content_first(rows)
    cited = [i for i in ordered if i in scene.ids][:4]
    finding: dict[str, Any] = {"severity": "info", "category": "observation"}
    finding |= {"hosts": hosts, "citations": cited}
    if ending == "finding":
        levels = ("high", "medium") if judged else ("high", "medium", "low")
        severity = draw.pick("severity", levels)
        titles = ("Unexplained traffic", "Suspect sessions", "Unusual contact")
        if activity == "activity":
            titles = ("Unexplained activity", "Suspect activity", "Unusual activity")
        title = draw.pick("title", titles)
        reason = draw.pick(
            "reason",
            (
                f"No known task explains this {activity}.",
                "The question of the hunt describes this pattern.",
                "Examine the source before the next working day.",
            ),
        )
        finding |= {"title": f"{title}: {subject}", "severity": severity, "category": "threat"}
        finding["detail"] = f"{fact} {datasets} {reason}"
        word = "Malicious" if severity == "high" else "Suspicious"
        narrative = (
            f"{word}: the {activity} of {subject} answers the question of the hunt. {fact} {reason}"
        )
        assessment, confidence = word.lower(), 0.75
    elif ending == "nothing":
        finding |= {"title": f"Ordinary {activity}: {subject}", "detail": f"{fact} {datasets}"}
        narrative = draw.pick(
            "narrative",
            (
                f"No malicious indication: the hunt read {records} of ordinary {activity}. {fact}",
                f"No malicious indication: the hunt read {records} and found no threat. {fact}",
                f"No malicious indication: the {activity} of {subject} is routine. {fact}",
            ),
        )
        if differs:
            narrative += (
                " An alert of this lead has the verdict true positive, and this hunt found no "
                "support for it."
            )
        assessment, confidence = "no_malicious_indication", 0.8
    else:
        sets = " ".join(_field(row, "event.dataset") or "" for row in rows.values())
        lacks = [words for part, words in _RECORD_TYPES if part not in sets]
        lack = draw.pick("lack", lacks or ["name of a person"])
        finding |= {"title": f"Partial evidence: {subject}", "detail": f"{fact} {datasets}"}
        narrative = (
            "The hunt cannot determine whether this activity is malicious, because it read "
            f"{records} and found no {lack}. {fact}"
        )
        assessment, confidence = "cannot_determine", 0.4
    return {
        "findings": [finding],
        "narrative": narrative,
        "assessment": assessment,
        "affected_hosts": hosts if ending == "finding" else [],
        "confidence": confidence,
    }


def varied_message(req: Request, draw: Draw) -> Message:
    """The next message of a varied answer: a read, or the final answer."""
    step = _next_read(req, varied_steps(req, draw))
    name = f"call_varied_{draw.attempt}_{len(req.calls) + 1}"
    if step is None:
        payload = varied_hunt(req, draw) if req.is_hunt else varied_report(req, draw)
        if req.output_tool is None:
            return _say(json.dumps(payload))
        step = (req.output_tool, payload)
    return {"role": "assistant", "content": None, "tool_calls": [_tool_call(name, *step)]}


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
        answers: str = "fixed",
        seed: int = 0,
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
        self.set_answers(answers, seed)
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

    def set_answers(self, answers: str, seed: int = 0) -> None:
        """Change the answers, and start the number of each investigation again."""
        if answers not in ANSWERS:
            raise ValueError(f"the answers must be one of: {', '.join(ANSWERS)}")
        if answers == "varied" and demo_flag_on():
            raise ValueError("the varied answers are refused, because SOC_AI_DEMO is on")
        if seed < 0:
            raise ValueError("the seed must be 0 or more")
        with self._change:
            self.answers, self._seed = answers, seed
            self._attempts: Counter[str] = Counter()
            self._weights: dict[str, str] = {}

    def _draw(self, req: Request, key: str) -> Draw:
        """The choices for this request. A request with no varied call starts an attempt.

        The last stage of an investigation offers no read tool. It then belongs to the
        attempt that started last. That stage can hold no rule, so the model keeps the
        weight of the rule from the first stage.
        """
        with self._change:
            if not req.attempt and req.offered:
                self._attempts[key] += 1
            if not req.is_hunt and (weight := weight_of(req)):
                self._weights[key] = weight
            attempt = req.attempt or max(1, self._attempts[key])
            return Draw(self._seed, key, attempt, self._weights.get(key, "watch"))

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
            message = normal_message(
                req,
                self.script,
                self.recordings,
                self._draw if self.answers == "varied" else None,
            )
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
        elif path == "/__answers":
            self._send({"answers": self.server.answers})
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
        elif url.path.startswith("/__answers/"):
            self._set_answers(url.path.removeprefix("/__answers/"), url.query)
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

    def _set_answers(self, answers: str, query: str) -> None:
        try:
            seed = parse_qs(query, keep_blank_values=True).get("seed", ["0"])[0]
            self.server.set_answers(answers, checked_seed(seed))
        except ValueError as exc:
            self._send({"error": str(exc)}, 400)
            return
        self._send({"answers": self.server.answers})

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


def checked_seed(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,18}", value):
        raise ValueError("the seed must be a whole number from 0, with at most 18 digits")
    return int(value)


def demo_flag_on() -> bool:
    """Whether this process belongs to the public demo (the test of mock_es.py)."""
    words = ("1", "true", "t", "yes", "y", "on")
    # The settings of the app ignore the case of a name, so this check does too.
    return any(
        name.lower() == "soc_ai_demo" and value.strip().lower() in words
        for name, value in os.environ.items()
    )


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
    parser.add_argument(
        "--script",
        type=Path,
        action="append",
        default=[],
        metavar="FILE",
        help="a script file. A later file wins over an earlier one",
    )
    parser.add_argument("--recordings", type=Path, default=RECORDINGS, metavar="FILE")
    parser.add_argument("--no-recordings", action="store_const", const=None, dest="recordings")
    parser.add_argument(
        "--answers",
        choices=ANSWERS,
        default="fixed",
        help="varied gives each alert with no recording its own answer, and ends the "
        "hunts in three ways. The default is fixed.",
    )
    parser.add_argument(
        "--seed",
        default="0",
        metavar="N",
        help="the start number of the varied answers. The default is 0. "
        "The value - reads the number from the standard input.",
    )
    parser.add_argument("--host", default=LOOPBACK, help=f"only {LOOPBACK} is accepted")
    args = parser.parse_args(argv)
    try:
        if not 0 <= args.port <= 65535:
            raise ValueError("the port must be a number from 0 to 65535")
        script: dict[str, dict[str, Any]] = {}
        for path in args.script:
            script |= load_script(path)
        server = ScriptedModel(
            args.port,
            host=args.host,
            mode=args.mode,
            slow_seconds=args.slow_seconds,
            script=script,
            garbage_forms=checked_forms(args.garbage_forms),
            recordings=load_recordings(args.recordings) if args.recordings else {},
            answers=args.answers,
            seed=checked_seed(sys.stdin.read().strip() if args.seed == "-" else args.seed),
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
