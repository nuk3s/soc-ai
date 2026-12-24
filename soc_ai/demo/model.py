"""The scripted model of the interactive demo.

The interactive demo has no model gateway. The two model builders of
:mod:`soc_ai.agent.models` return a :class:`ScriptedModel` there. It is a pydantic-ai
model that runs inside the process and opens no socket. The pipeline of the product
does the rest: the prefetch, the tools, the citations, the gates, the recorder, and
the store.

A person wrote ``model_script.json``. An entry gives the tool calls, the summary and
the proposed verdict for one alert id or for one rule name. The alert id wins.

The model never reads the words of a visitor. :func:`begin` puts the sample alert into
:data:`SUBJECT` before the investigation starts, and each argument of a tool call comes
from the script and from that alert. The prompt can hold a text that a visitor typed,
so the model does not read the prompt.

The model states no fact that no tool returned:

* A number of a summary is a slot such as ``{flows.total}``. It takes its value from the
  result of the tool call with the label ``flows``. The model leaves out a sentence whose
  slot has no value, or the value 0. A sentence that says "no record" starts with a slot
  such as ``{own.none}``. It stays only when that search returned no record. The slot
  ``{pair.first}`` asks ``t_prevalence`` if the first traffic is less than one day old.
  A count takes its noun in two forms, as in ``{fired.total_fires:time|times}``. The
  model writes the first form after a 1.
* Each citation is the id of a record in a tool result. The script names the call that
  returned it, and never the id.
"""

from __future__ import annotations

import asyncio
import functools
import json
import re
from collections.abc import Iterator
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_ai.exceptions import UnexpectedModelBehavior
from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.profiles import ModelProfile
from pydantic_ai.settings import ModelSettings

from soc_ai.agent._gateway_retry import _ATTRIBUTION
from soc_ai.demo import limits
from soc_ai.demo.fixtures import record_origin
from soc_ai.demo.guard import interactive, is_demo

# The page of an investigation shows this name as the model that served it (the field
# ``servedModel``), and the console finds a scripted investigation by it.
MODEL_NAME = "soc-ai-demo-script"
# The model line of a sample investigation, which a script wrote before the demo started.
NO_MODEL = "no model"
SCRIPT_PATH = Path(__file__).with_name("model_script.json")

# The wait before each answer, in seconds. A visitor can then follow the steps. The wait
# costs no CPU. An entry has 3 or 4 answers, so an investigation takes about 10 s.
PAUSE_S = 2.5

# The records that one report cites at most.
MAX_CITATIONS = 8

_SLOT = re.compile(r"\{([a-z_]+(?:\.[a-z_]+)*)(?::([^{}|]+)\|([^{}|]+))?\}")
_ENUM = re.compile(r"[a-z]+(?:_[a-z]+)+")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z{])")

_NO_SCRIPT = (
    "The demo has no script for this alert, so it proposes no verdict. "
    "A live deployment asks a model."
)


# --- the script --------------------------------------------------------------


class Call(BaseModel):
    """One tool call. ``label`` names its result in the summary and in ``cite``."""

    model_config = ConfigDict(extra="forbid")

    label: str = Field(pattern=r"^[a-z_]+$")
    tool: str = Field(pattern=r"^t_[a-z_]+$")
    args: dict[str, Any]


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: Literal["ack_alert", "escalate_to_case"]
    # The title of the case.
    title: str | None = None
    rationale: str


class Entry(BaseModel):
    """What the model does for one alert or for one rule."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["true_positive", "false_positive", "needs_more_info"]
    confidence: float = Field(ge=0, le=1)
    impact: Literal["none", "attempted", "succeeded", "unknown"] | None = None
    summary: str
    # What would settle a verdict that is not settled. The chat gives it as the answer to
    # "Resolve in chat". Its slots are facts of the alert, because no tool runs in the chat.
    resolve: str | None = None
    # The labels of the calls whose records the report cites, in this order.
    cite: list[str]
    turns: list[list[Call]] = Field(min_length=1)
    actions: list[Action] = Field(default_factory=list)

    @model_validator(mode="after")
    def _within_the_limits(self) -> Entry:
        calls = [call for turn in self.turns for call in turn]
        labels = [call.label for call in calls]
        if len(self.turns) + 1 > limits.INVESTIGATION_MODEL_CALLS:
            raise ValueError("the entry needs too many answers of the model")
        if len(calls) > limits.INVESTIGATION_TOOL_CALLS:
            raise ValueError("the entry has too many tool calls")
        if len(set(labels)) != len(labels):
            raise ValueError("two calls of the entry have one label")
        if (self.verdict == "needs_more_info") != (self.resolve is not None):
            raise ValueError("an entry has a text for resolve only when it needs more info")
        if any("." in found[1] for found in _SLOT.finditer(self.resolve or "")):
            raise ValueError("a slot of resolve is no fact of the alert")
        slots = [found[1] for found in _SLOT.finditer(self.summary)]
        named = {slot.partition(".")[0] for slot in slots if "." in slot}
        if unknown := (named | set(self.cite)) - set(labels):
            raise ValueError(f"the entry names calls that it does not make: {sorted(unknown)}")
        return self


class Script(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alerts: dict[str, Entry]
    rules: dict[str, Entry]

    def entry(self, alert_id: str, rule: str | None) -> Entry | None:
        return self.alerts.get(alert_id) or self.rules.get(rule or "")


@functools.cache
def load_script() -> Script:
    """The script file. A file that does not fit the form raises at the first start."""
    return Script.model_validate_json(SCRIPT_PATH.read_text(encoding="utf-8"))


# --- the alert ---------------------------------------------------------------


@dataclass(frozen=True)
class Subject:
    """The sample alert that the running task investigates."""

    alert_id: str
    rule: str | None = None
    facts: dict[str, str] = field(default_factory=dict)


# :func:`begin` sets it in the task that starts an investigation, and the task of the
# investigation inherits it.
SUBJECT: ContextVar[Subject | None] = ContextVar("soc_ai_demo_subject", default=None)


def rule_of(source: dict[str, Any]) -> str | None:
    """The rule name of an alert. A Zeek notice has its name in ``notice.note``."""
    name = (source.get("rule") or {}).get("name") or (source.get("notice") or {}).get("note")
    return str(name) if name else None


def subject_of(fixtures: dict[str, Any] | None, alert_id: str) -> Subject:
    from soc_ai.demo.replay import sample_alert  # noqa: PLC0415 - it imports the API

    source = sample_alert(fixtures, alert_id)
    if source is None:
        return Subject(alert_id)
    names = {
        str(row.get("primary_ip")): str(row["name"])
        for row in ((fixtures or {}).get("tables") or {}).get("host_machine") or []
        if row.get("name")
    }
    facts = {"alert": alert_id}
    for side, key in (("source", "src"), ("destination", "dst")):
        end = source.get(side) or {}
        if ip := end.get("ip"):
            facts[key] = str(ip)
            facts[f"{key}_name"] = names.get(str(ip), str(ip))
        if port := end.get("port"):
            facts[f"{key}_port"] = str(port)
    rule = rule_of(source)
    if rule:
        facts["rule"] = rule
    return Subject(alert_id, rule, facts)


def _has_entry(subject: Subject) -> bool:
    return load_script().entry(subject.alert_id, subject.rule) is not None


def begin(state: Any, alert_id: str) -> dict[str, Any] | None:
    """Name the alert of the investigation that the caller starts now.

    Return the recording that takes the place of the script, or None. A recording states
    what the test grid held, so it can contradict the sample data of the copy. An alert
    with an entry in the script never plays one. Only the interactive demo calls this.
    """
    from soc_ai.demo.replay import find_replay  # noqa: PLC0415 - it imports the API

    fixtures = getattr(state, "demo_fixtures", None)
    subject = subject_of(fixtures, alert_id)
    SUBJECT.set(subject)
    return None if _has_entry(subject) else find_replay(fixtures, alert_id)


def resolve_text(fixtures: dict[str, Any] | None, report: dict[str, Any]) -> str | None:
    """What would settle the verdict of a report of the script, or None.

    The report cites its alert, and the alert names the entry. The verdict of the entry must
    be the one of the report.
    """
    for cited in report.get("citations") or []:
        subject = subject_of(fixtures, str(cited))
        entry = load_script().entry(subject.alert_id, subject.rule)
        if subject.rule and entry and entry.resolve and entry.verdict == report.get("verdict"):
            return str(_fill(entry.resolve, subject.facts))
    return None


def model_line(state: Any, inv_id: str, alert_id: str, configured: str) -> str:
    """The model that the page names for an investigation that recorded no model yet.

    A running investigation and a cancelled one have no record of their model. Outside the
    demo this is ``configured``, the model of the settings. A sample record has no model, as
    the chip of the page says. The demo with no copies plays the replay of an alert, so it has
    no scripted model.
    """
    settings = getattr(state, "settings", None)
    if not is_demo(settings):
        return configured
    scripted = interactive(settings)
    fixtures = getattr(state, "demo_fixtures", None)
    origin = record_origin(fixtures, "investigations", inv_id)
    if origin is None and not (scripted and _has_entry(subject_of(fixtures, alert_id))):
        origin = record_origin(fixtures, "replays", alert_id)
    if origin is None:
        return MODEL_NAME if scripted else configured
    return configured if origin == "recorded" else NO_MODEL


# --- the tool results --------------------------------------------------------


def _data(content: Any) -> Any:
    if isinstance(content, str):
        try:
            return json.loads(content)
        except ValueError:
            return content
    return content


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def record_ids(data: Any) -> Iterator[str]:
    """The ids of the grid records that a tool returned: each ``_id`` or ``id`` of a hit."""
    if isinstance(data, dict):
        if _is_id(data.get("_id")):
            yield data["_id"]
            return
        for key in ("hits", "events"):
            rows = data.get(key)
            if isinstance(rows, list):
                yield from record_ids(rows)
    elif isinstance(data, list):
        for row in data:
            if isinstance(row, dict) and _is_id(row.get("_id") or row.get("id")):
                yield row.get("_id") or row["id"]


def _results(messages: list[ModelMessage]) -> dict[str, Any]:
    """The results of the conversation by the label of their call."""
    return {
        part.tool_call_id.removeprefix("demo_"): _data(part.content)
        for message in messages
        for part in message.parts
        if isinstance(part, ToolReturnPart) and part.tool_call_id.startswith("demo_")
    }


# --- the answers -------------------------------------------------------------


def _fill(template: Any, facts: dict[str, str]) -> Any:
    """``template`` with the facts of the alert in its slots. A missing fact raises."""
    if isinstance(template, str):
        return _SLOT.sub(lambda found: facts[found[1]], template)
    return template


def _at(data: Any, path: list[str]) -> Any:
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def _began_within_a_day(data: Any) -> bool:
    """Whether the first traffic of a ``t_prevalence`` result came less than 24 hours
    before its last traffic, which is the alert itself.

    The field ``is_novel`` counts UTC days. The demo moves the sample data to its start,
    so at some start hours one incident falls on two of them.
    """
    try:
        first, last = (datetime.fromisoformat(data[key]) for key in ("first_seen", "last_seen"))
        return last - first < timedelta(days=1)
    except (KeyError, TypeError, ValueError):
        return False


def _slot_value(slot: str, facts: dict[str, str], results: dict[str, Any]) -> str | None:
    """The text of a slot, or None when no tool returned it.

    ``{flows.total}`` is a field of the result. ``{flows.http.uri}`` is a field of the
    first record that has one, when the result has no such field.
    """
    label, *path = slot.split(".")
    if not path:
        return facts.get(slot)
    data = results.get(label)
    if path == ["none"]:
        return "" if isinstance(data, dict) and data.get("total") == 0 else None
    if path == ["first"]:
        return "" if _began_within_a_day(data) else None
    value = _at(data, path)
    if value is None and isinstance(data, dict):
        hits = (_at(hit, ["_source", *path]) for hit in data.get("hits") or [])
        value = next((found for found in hits if found is not None), None)
    if isinstance(value, bool | dict | list) or value in (None, "", 0):
        return None
    if isinstance(value, int | float):
        # A port, a status and a day count read best with no comma up to 9,999.
        return f"{value:,.0f}" if value >= 10_000 else f"{value:.0f}"
    text = str(value)
    return text.replace("_", " ") if _ENUM.fullmatch(text) else text


def _written(values: dict[str, str | None], found: re.Match[str]) -> str:
    """The text of a slot of a sentence, with the noun of a count in the form that fits."""
    value, one, many = str(values[found[1]]), found[2], found[3]
    if one is None:
        return value
    return f"{value} {one if value == '1' else many}"


def write_summary(template: str, facts: dict[str, str], results: dict[str, Any]) -> str:
    """The summary, without each sentence that needs a value that no tool returned."""
    kept = []
    for sentence in _SENTENCE_END.split(template):
        slots = [found[1] for found in _SLOT.finditer(sentence)]
        values = {slot: _slot_value(slot, facts, results) for slot in slots}
        if None not in values.values():
            kept.append(_SLOT.sub(functools.partial(_written, values), sentence))
    return " ".join(kept)


def _action(action: Action, subject: Subject) -> dict[str, Any]:
    rationale = _fill(action.rationale, subject.facts)
    args = {"alert_id": subject.alert_id}
    if action.tool_name == "escalate_to_case":
        args["case_title"] = _fill(action.title or "{rule}", subject.facts)
        args["case_description"] = rationale
    return {"tool_name": action.tool_name, "tool_args": args, "rationale": rationale}


def write_report(entry: Entry | None, subject: Subject, results: dict[str, Any]) -> dict[str, Any]:
    """The final answer, in the form of ``TriageReport``."""
    if entry is None:
        return {
            "verdict": "needs_more_info",
            "confidence": 0.3,
            "summary": _NO_SCRIPT,
            "citations": [],
        }
    cited = list(
        dict.fromkeys(found for label in entry.cite for found in record_ids(results.get(label)))
    )
    return {
        "verdict": entry.verdict,
        "confidence": entry.confidence,
        "impact": entry.impact,
        "summary": write_summary(entry.summary, subject.facts, results),
        "citations": cited[:MAX_CITATIONS],
        "recommended_actions": [_action(action, subject) for action in entry.actions],
    }


def answer(messages: list[ModelMessage], request: ModelRequestParameters) -> ModelResponse:
    """The next answer of the script: the tool calls of one turn, or the report."""
    subject = SUBJECT.get()
    report = next(
        (
            tool
            for tool in request.output_tools
            if "verdict" in (tool.parameters_json_schema.get("properties") or {})
        ),
        None,
    )
    if subject is None or report is None:
        raise UnexpectedModelBehavior("The demo has a script for an investigation only.")
    said = sum(isinstance(message, ModelResponse) for message in messages)
    if said >= limits.INVESTIGATION_MODEL_CALLS:
        raise UnexpectedModelBehavior("The script of the demo reached its limit of answers.")
    entry = load_script().entry(subject.alert_id, subject.rule)
    offered = {tool.name for tool in request.function_tools}
    results = _results(messages)
    for turn in entry.turns if entry else []:
        calls = [call for call in turn if call.label not in results and call.tool in offered]
        if calls and not any(call.label in results for call in turn):
            return ModelResponse(
                parts=[
                    ToolCallPart(
                        call.tool,
                        {name: _fill(value, subject.facts) for name, value in call.args.items()},
                        tool_call_id=f"demo_{call.label}",
                    )
                    for call in calls
                ],
                model_name=MODEL_NAME,
            )
    return ModelResponse(
        parts=[ToolCallPart(report.name, write_report(entry, subject, results))],
        model_name=MODEL_NAME,
    )


class ScriptedModel(Model):
    """A model that answers from the script. It has no provider and opens no socket."""

    def __init__(self) -> None:
        super().__init__(profile=ModelProfile())

    @property
    def model_name(self) -> str:
        return MODEL_NAME

    @property
    def system(self) -> str:
        return "soc-ai-demo"

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        _, prepared = self.prepare_request(model_settings, model_request_parameters)
        await asyncio.sleep(PAUSE_S)
        if (served := _ATTRIBUTION.get()) is not None:
            served.update(model_group=MODEL_NAME, requested_model=MODEL_NAME)
        # The answer has no usage, because no model counted a token.
        return answer(messages, prepared)


__all__ = [
    "MODEL_NAME",
    "NO_MODEL",
    "SCRIPT_PATH",
    "SUBJECT",
    "Entry",
    "Script",
    "ScriptedModel",
    "Subject",
    "answer",
    "begin",
    "load_script",
    "model_line",
    "record_ids",
    "resolve_text",
    "subject_of",
    "write_report",
    "write_summary",
]
