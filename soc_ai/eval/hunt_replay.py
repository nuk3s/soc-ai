"""Replay stored hunt transcripts through the hunt report writer.

The structured assessment of a hunt (design 2026-11-24, section 4) changes
the prompt and the schema of :class:`~soc_ai.agent.hunt.HuntReport`. A live
hunt cannot measure that change: the grid answers differently each day, and
one hunt costs up to 45 model requests. This harness holds the evidence still.
It exports the tool calls, the tool results and the model notes of complete
agent hunts from a copy of a store, rebuilds the text transcript of the hunt
runner (:func:`soc_ai.api.hunt_runner._text_transcript`), and asks the report
writer for one ``HuntReport`` with no tool.

Three steps, one command each:

* ``export`` reads a store file in read-only mode and writes a corpus, one
  JSON line per hunt. It refuses a catalog run, an evaluation row, a hunt that
  did not complete, a degraded hunt and a partial hunt. It drops the
  ``final_result`` call, because that call holds the stored answer.
* ``run`` writes the reports of an arm. Each write is one JSON line in
  ``writes.jsonl``. An arm runs on one commit, so arm A reads the old prompt
  and arm B the new one. A record holds the assessment of the model and its
  reading (:func:`soc_ai.hunting.assessment.read_assessment`). Both are None
  on a build whose HuntReport has no field. The harness builds no grid client. The model calls
  are the only requests it sends.
* ``compare`` scores arm B against arm A with the pass rules P1 to P4 of the
  design and exits 0 only when each one passes.

The replay agent follows the main path of a hunt: ``output_type=HuntReport``,
``retries=5``, the hunt system prompt, the brief of the hunt as the user
message, and the same model builder. It differs in one way: the evidence is a
text copy, and the system prompt carries no OQL primer, no dataset inventory
and no dossier, because those need the grid. The request limit of 3 is the
limit of the partial writer.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic_ai import Agent
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models import Model
from pydantic_ai.usage import RunUsage, UsageLimits

from soc_ai.agent.egress_guard import EgressGuard
from soc_ai.agent.hunt import HUNT_SYSTEM_PROMPT, HuntReport, build_hunt_prompt
from soc_ai.agent.hunt_gates import _validate_hunt_findings
from soc_ai.api.hunt_runner import _desanitize_hunt_report, _text_transcript
from soc_ai.hunting.assessment import read_assessment
from soc_ai.hunting.findings import finding_category, severity_rank
from soc_ai.hunting.hunt_words import first_sentence
from soc_ai.hunting.outcome import bottom_line_undecided

__all__ = [
    "CORPUS_VERSION",
    "DEFAULT_CONCURRENCY",
    "MAX_CONCURRENCY",
    "META_FILE",
    "REPLAY_REQUEST_LIMIT",
    "SENTENCE_CLASSES",
    "WRITES_FILE",
    "WRITE_NOW",
    "Comparison",
    "ExportRefused",
    "Rule",
    "case_transcript",
    "compare_arms",
    "export_corpus",
    "load_arm",
    "load_corpus",
    "load_targets",
    "render_comparison",
    "replay_prompt",
    "run_arm",
    "select_cases",
    "sentence_class",
    "write_corpus",
]

CORPUS_VERSION = 1
WRITES_FILE = "writes.jsonl"
META_FILE = "meta.json"

# The lab model is the production model of the lab. Two writes at a time is
# the default, and three is the ceiling.
DEFAULT_CONCURRENCY = 2
MAX_CONCURRENCY = 3
# The limits of the replay agent. retries is the value of build_hunt_agent.
# The request limit is the one of the partial writer: a write gets one
# answer and two retries.
REPLAY_RETRIES = 5
REPLAY_REQUEST_LIMIT = 3
# A hung stream ends the write as an error. Three requests at the gateway
# timeout of 300 s fit in it.
DEFAULT_WRITE_TIMEOUT_S = 900.0

WRITE_NOW = "Write the HuntReport now from these results."

# pydantic-ai names the output tool final_result. Its call holds the report
# that the stored hunt wrote, and a replay that read it would copy the answer.
_OUTPUT_TOOL = "final_result"
# The trace line of the partial writer (soc_ai.api.hunt_runner._partial_report).
_PARTIAL_NOTE = "Reached the hunt's exploration budget"

SENTENCE_CLASSES = ("no_malicious_indication", "suspicious", "malicious", "cannot_determine")


# =====================================================================
# Export
# =====================================================================


class ExportRefused(ValueError):
    """One or more hunts of the id list cannot join the corpus.

    ``refusals`` maps each hunt id to the reason. The export writes no file
    when it holds one entry, so the corpus is always the whole id list.
    """

    def __init__(self, refusals: Mapping[str, str]) -> None:
        self.refusals = dict(refusals)
        super().__init__(f"{len(self.refusals)} hunts cannot join the corpus")


def _json(value: Any) -> Any:
    """A stored JSON column as a Python value. A text value is parsed."""
    if isinstance(value, (bytes, str)):
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def _refusal(row: sqlite3.Row, events: list[tuple[str, dict[str, Any]]]) -> str | None:
    """Why a stored hunt cannot join the corpus, or None when it can."""
    objective = str(row["objective"] or "")
    report = _json(row["report"])
    done = next((p for k, p in events if k == "done"), None)
    if row["starter"] == "catalog" or objective.startswith("[catalog]"):
        return "a catalog run writes no model report"
    if bool(row["is_synth_eval"]):
        return "an evaluation row could read planted documents"
    if row["status"] != "complete" or not isinstance(report, dict):
        return f"the hunt did not complete with a report (status {row['status']})"
    if report.get("degraded") or (done is not None and done.get("degraded")):
        return "a degraded hunt read no grid data"
    partial = (done is not None and bool(done.get("partial"))) or any(
        (k == "model_response" and str(p.get("text") or "").startswith(_PARTIAL_NOTE))
        or (k == "usage" and str(p.get("phase") or "").startswith("hunt_partial"))
        for k, p in events
    )
    if partial:
        return "a partial hunt has the report of the partial writer"
    if not any(k in ("tool_call", "tool_result") for k, _p in events):
        return "the hunt stored no transcript"
    return None


def _event(kind: str, payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """One stored event as a corpus event, or None when the replay leaves it out."""
    tool = str(payload.get("tool_name") or "")
    if kind == "tool_call" and tool != _OUTPUT_TOOL:
        return {
            "kind": kind,
            "tool_name": tool,
            "args": payload.get("args"),
            "tool_call_id": str(payload.get("tool_call_id") or ""),
        }
    if kind == "tool_result" and tool != _OUTPUT_TOOL:
        return {
            "kind": kind,
            "tool_name": tool,
            "result": payload.get("result"),
            "tool_call_id": str(payload.get("tool_call_id") or ""),
        }
    if kind == "model_response" and "content" in payload:
        # The note of the model. The trace stays out: the hunt model does not
        # read its own trace back (openai_chat_send_back_thinking_parts=False).
        note = str(payload.get("content") or "")
        # A note that holds the output tool is a report the tool parser did not
        # read: the model wrote the call as text. It is a draft of the stored
        # answer, so it goes too. One range hunt of 2026-10-08 holds one.
        if _OUTPUT_TOOL in note:
            return None
        return {"kind": kind, "content": note}
    return None


def _export_case(conn: sqlite3.Connection, hunt_id: str) -> dict[str, Any] | str:
    """The corpus case of one hunt, or the reason it cannot join."""
    row = conn.execute(
        "SELECT id, objective, kind, status, starter, is_synth_eval, report, created_at "
        "FROM hunts WHERE id = ?",
        (hunt_id,),
    ).fetchone()
    if row is None:
        return "the store holds no hunt with this id"
    events: list[tuple[str, dict[str, Any]]] = []
    for kind, payload in conn.execute(
        "SELECT kind, payload FROM hunt_events WHERE hunt_id = ? ORDER BY sequence, id",
        (hunt_id,),
    ):
        value = _json(payload)
        events.append((str(kind), value if isinstance(value, dict) else {}))
    reason = _refusal(row, events)
    if reason is not None:
        return reason
    started = next((p for k, p in events if k == "hunt_started"), {})
    report = _json(row["report"])
    return {
        "version": CORPUS_VERSION,
        "hunt_id": str(row["id"]),
        "kind": str(row["kind"] or ""),
        "starter": str(row["starter"] or ""),
        "created_at": str(row["created_at"] or ""),
        "objective": str(started.get("objective") or row["objective"] or ""),
        "brief": {key: started.get(key) for key in ("earlier", "campaigns", "authorized")},
        "events": [e for k, p in events if (e := _event(k, p)) is not None],
        "stored": {
            "narrative": report.get("narrative"),
            "findings": report.get("findings") or [],
            "confidence": report.get("confidence"),
        },
    }


def export_corpus(db_path: Path, hunt_ids: Sequence[str]) -> list[dict[str, Any]]:
    """The corpus cases of ``hunt_ids``, in the order of the list.

    The store opens in read-only mode. Raises :class:`ExportRefused` when one
    id cannot join the corpus.
    """
    uri = f"{Path(db_path).resolve().as_uri()}?mode=ro"
    cases: list[dict[str, Any]] = []
    refusals: dict[str, str] = {}
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        for hunt_id in hunt_ids:
            case = _export_case(conn, hunt_id)
            if isinstance(case, str):
                refusals[hunt_id] = case
            else:
                cases.append(case)
    if refusals:
        raise ExportRefused(refusals)
    return cases


def read_ids(path: Path) -> list[str]:
    """The hunt ids of an id file: one id on each line. A ``#`` line is a comment."""
    ids: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.split("#", 1)[0].strip()
        if value:
            ids.append(value)
    return ids


def write_corpus(path: Path, cases: Sequence[Mapping[str, Any]]) -> None:
    """Write the corpus file, one JSON line for each case."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(case, ensure_ascii=False, default=str) + "\n" for case in cases)
    path.write_text(text, encoding="utf-8")


def load_corpus(path: Path) -> list[dict[str, Any]]:
    """The cases of a corpus file. Raises ``ValueError`` on a line it cannot read."""
    cases: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"Line {number} of {path} is no JSON.") from exc
        if not isinstance(case, dict) or case.get("version") != CORPUS_VERSION:
            raise ValueError(f"Line {number} of {path} is no case of corpus {CORPUS_VERSION}.")
        if not case.get("hunt_id") or not isinstance(case.get("events"), list):
            raise ValueError(f"Line {number} of {path} has no hunt id or no events.")
        cases.append(case)
    return cases


def select_cases(
    cases: Sequence[dict[str, Any]], *, ids: Sequence[str] | None = None, limit: int | None = None
) -> list[dict[str, Any]]:
    """The cases of an arm: the named ids, or the whole corpus, then the limit."""
    chosen = list(cases)
    if ids:
        wanted = set(ids)
        chosen = [c for c in chosen if c["hunt_id"] in wanted]
        missing = wanted - {c["hunt_id"] for c in chosen}
        if missing:
            raise ValueError(f"The corpus holds no case {', '.join(sorted(missing))}.")
    if limit is not None:
        chosen = chosen[: max(0, limit)]
    return chosen


# =====================================================================
# Transcript and prompt
# =====================================================================


def _messages(case: Mapping[str, Any]) -> list[ModelMessage]:
    """The stored events of a case as messages, in the shape the runner gathers."""
    messages: list[ModelMessage] = []
    for event in case.get("events") or []:
        kind = event.get("kind")
        if kind == "tool_call":
            args = event.get("args")
            messages.append(
                ModelResponse(
                    parts=[
                        ToolCallPart(
                            tool_name=str(event.get("tool_name") or "tool"),
                            args=args if isinstance(args, (str, dict)) else None,
                            tool_call_id=str(event.get("tool_call_id") or ""),
                        )
                    ]
                )
            )
        elif kind == "tool_result":
            messages.append(
                ModelRequest(
                    parts=[
                        ToolReturnPart(
                            tool_name=str(event.get("tool_name") or "tool"),
                            content=event.get("result"),
                            tool_call_id=str(event.get("tool_call_id") or ""),
                        )
                    ]
                )
            )
        elif kind == "model_response":
            note = str(event.get("content") or "")
            messages.append(ModelResponse(parts=[TextPart(content=note)]))
    return messages


def case_transcript(case: Mapping[str, Any]) -> str:
    """The evidence of the hunt as text, from the transcript builder of the runner."""
    return _text_transcript(_messages(case))


def case_brief(case: Mapping[str, Any]) -> str:
    """The user message that the hunt read first: the objective and its blocks."""
    brief = case.get("brief") or {}
    return build_hunt_prompt(
        str(case.get("objective") or ""),
        earlier=brief.get("earlier"),
        campaigns=brief.get("campaigns"),
        authorized=brief.get("authorized"),
    )


def replay_prompt(
    case: Mapping[str, Any], *, guard: EgressGuard | None = None, fail_closed: bool = False
) -> tuple[str, str]:
    """(instructions, user message) of one write.

    With a guard, the egress rule of the hunt runner applies. The system
    prompt and the brief are sanitized, and the brief goes through the
    residue sweep. The transcript is sanitized with no sweep, as on the text
    copy of the partial writer.
    """
    instructions = HUNT_SYSTEM_PROMPT.format(objective=str(case.get("objective") or ""))
    brief = case_brief(case)
    transcript = case_transcript(case)
    if guard is not None:
        instructions = guard.sanitize_text(instructions)
        brief = guard.sanitize_text(brief)
        guard.check_or_raise(brief, fail_closed=fail_closed)
        transcript = guard.sanitize_text(transcript)
    return instructions, f"{brief}\n\n{transcript}{WRITE_NOW}"


def _tool_results(case: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The evidence bundle of the citation gate, as the runner gathers it."""
    return [
        {"tool_name": e.get("tool_name", ""), "result": e.get("result")}
        for e in case.get("events") or []
        if e.get("kind") == "tool_result"
    ]


# =====================================================================
# The class of the first sentence (P2)
# =====================================================================

_CANNOT_TESTED_RE = re.compile(r"\bcan ?not be tested\b|\binconclusive\b", re.IGNORECASE)
_SUSPICIOUS_RE = re.compile(r"\bsuspicious\b", re.IGNORECASE)
_NO_MALICIOUS_RE = re.compile(
    r"\bno malicious indications?\b|\bno (?:signs?|evidence|indications?) of\b", re.IGNORECASE
)
_WORD_RE = re.compile(r"[a-z]+")
_NEGATIONS = frozenset({"no", "not", "non"})


def _malicious_at(sentence: str) -> int | None:
    """The position of the first "malicious" with no negation in the 3 words before it."""
    words = list(_WORD_RE.finditer(sentence.lower()))
    for i, word in enumerate(words):
        if word.group() != "malicious":
            continue
        if not _NEGATIONS & {w.group() for w in words[max(0, i - 3) : i]}:
            return word.start()
    return None


def sentence_class(narrative: str | None) -> str | None:
    """The assessment that the first sentence of a narrative states, or None.

    The deterministic rules of the design (P2). "cannot determine" is the
    undecided bottom line of :func:`soc_ai.hunting.outcome.bottom_line_undecided`,
    "cannot be tested" or "inconclusive". It wins over the other classes,
    because a sentence that states no malicious indication and an untested
    lead did not test the objective. The other three are "malicious" with no
    "no", "not" or "non" in the 3 words before it, "suspicious", and "no
    malicious indication" or "no sign, evidence or indication of". When a
    sentence holds two of them, the first one in the sentence wins.
    """
    sentence = first_sentence(narrative or "")
    if not sentence:
        return None
    if bottom_line_undecided(narrative) or _CANNOT_TESTED_RE.search(sentence):
        return "cannot_determine"
    cues: list[tuple[int, str]] = []
    if (at := _malicious_at(sentence)) is not None:
        cues.append((at, "malicious"))
    if (m := _SUSPICIOUS_RE.search(sentence)) is not None:
        cues.append((m.start(), "suspicious"))
    if (m := _NO_MALICIOUS_RE.search(sentence)) is not None:
        cues.append((m.start(), "no_malicious_indication"))
    return min(cues)[1] if cues else None


# =====================================================================
# Run
# =====================================================================

GuardFactory = Callable[[], Awaitable[EgressGuard | None]]


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _report_fields(output: Any, case: Mapping[str, Any]) -> dict[str, Any]:
    """What a record holds of one report: the facts the pass rules read."""
    findings = list(getattr(output, "findings", None) or [])
    rows = []
    worst: str | None = None
    for finding in findings:
        category = finding_category(finding.model_dump(mode="json"))
        severity = str(finding.severity or "").strip().lower()
        rows.append(
            {
                "title": finding.title,
                "category": category,
                "severity": severity,
                "citations": len(finding.citations),
            }
        )
        worse = worst is None or severity_rank(severity) > severity_rank(worst)
        if category == "threat" and worse:
            worst = severity
    _validated, counts = _validate_hunt_findings(findings, _tool_results(case))
    narrative = str(getattr(output, "narrative", "") or "")
    stated = getattr(output, "assessment", None)
    reading, reason = read_assessment(stated, findings)
    return {
        "narrative": narrative,
        "first_sentence": first_sentence(narrative),
        "sentence_class": sentence_class(narrative),
        "findings": rows,
        "threat_findings": sum(1 for r in rows if r["category"] == "threat"),
        "worst_threat_severity": worst,
        "confidence": getattr(output, "confidence", None),
        "assessment": stated,
        "reading": reading,
        "reading_reason": reason,
        "citations_total": counts["citations_total"],
        "citations_stripped": counts["citations_stripped"],
    }


_EMPTY_REPORT: dict[str, Any] = {
    "narrative": None,
    "first_sentence": None,
    "sentence_class": None,
    "findings": [],
    "threat_findings": 0,
    "worst_threat_severity": None,
    "confidence": None,
    "assessment": None,
    "reading": None,
    "reading_reason": None,
    "citations_total": 0,
    "citations_stripped": 0,
}


async def write_once(
    case: Mapping[str, Any],
    run: int,
    *,
    model: Model,
    guard_factory: GuardFactory | None = None,
    fail_closed: bool = False,
    timeout_s: float = DEFAULT_WRITE_TIMEOUT_S,
) -> dict[str, Any]:
    """Ask the report writer for one report of ``case``, and return its record."""
    started = datetime.now(UTC)
    clock = time.monotonic()
    usage = RunUsage()
    output: Any = None
    error: dict[str, str] | None = None
    try:
        guard = await guard_factory() if guard_factory is not None else None
        instructions, message = replay_prompt(case, guard=guard, fail_closed=fail_closed)
        agent: Agent[None, HuntReport] = Agent(
            model, output_type=HuntReport, instructions=instructions, retries=REPLAY_RETRIES
        )
        async with asyncio.timeout(timeout_s):
            result = await agent.run(
                message, usage_limits=UsageLimits(request_limit=REPLAY_REQUEST_LIMIT), usage=usage
            )
        output = _desanitize_hunt_report(result.output, guard)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)[:500]}
    record: dict[str, Any] = {
        "hunt_id": case["hunt_id"],
        "run": run,
        "started_at": _stamp(started),
        "finished_at": _stamp(datetime.now(UTC)),
        "seconds": round(time.monotonic() - clock, 1),
        "ok": output is not None,
        "error": error,
        "requests": usage.requests,
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "has_assessment_field": "assessment" in HuntReport.model_fields,
    }
    record.update(_report_fields(output, case) if output is not None else _EMPTY_REPORT)
    return record


def _append(path: Path, record: Mapping[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        handle.flush()


def _write_meta(path: Path, meta: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(meta, indent=2, default=str) + "\n", encoding="utf-8")


def _prepare(out_dir: Path) -> set[tuple[str, int]]:
    """Make the arm folder. Return the (hunt id, run) pairs that an earlier start wrote."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / WRITES_FILE
    if not path.exists():
        return set()
    return {(r["hunt_id"], int(r["run"])) for r in _read_jsonl(path)}


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            value = json.loads(line)
            if isinstance(value, dict):
                rows.append(value)
    return rows


def prompt_fingerprint() -> str:
    """A short hash of the hunt system prompt and the HuntReport schema of this build."""
    schema = json.dumps(HuntReport.model_json_schema(), sort_keys=True)
    return hashlib.sha256((HUNT_SYSTEM_PROMPT + schema).encode()).hexdigest()[:12]


async def run_arm(
    cases: Sequence[Mapping[str, Any]],
    *,
    model: Model,
    out_dir: Path,
    runs: int,
    concurrency: int = DEFAULT_CONCURRENCY,
    guard_factory: GuardFactory | None = None,
    fail_closed: bool = False,
    write_timeout_s: float = DEFAULT_WRITE_TIMEOUT_S,
    meta: Mapping[str, Any] | None = None,
    emit: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Write ``runs`` reports of each case into ``out_dir`` and return the new records.

    A record goes to ``writes.jsonl`` the moment its write ends, so a stopped
    arm keeps what it wrote. A second start with the same folder writes only
    the missing (case, run) pairs.
    """
    if not 1 <= concurrency <= MAX_CONCURRENCY:
        raise ValueError(f"The concurrency must be 1 to {MAX_CONCURRENCY}, not {concurrency}.")
    if runs < 1:
        raise ValueError("An arm needs at least one run.")
    writes = out_dir / WRITES_FILE
    done = _prepare(out_dir)
    todo = [
        (case, run)
        for run in range(1, runs + 1)
        for case in cases
        if (case["hunt_id"], run) not in done
    ]
    info: dict[str, Any] = {
        **(meta or {}),
        "started_at": _stamp(datetime.now(UTC)),
        "cases": len(cases),
        "runs": runs,
        "concurrency": concurrency,
        "prompt_fingerprint": prompt_fingerprint(),
        "has_assessment_field": "assessment" in HuntReport.model_fields,
    }
    _write_meta(out_dir / META_FILE, info)
    gate = asyncio.Semaphore(concurrency)
    new: list[dict[str, Any]] = []

    async def _one(case: Mapping[str, Any], run: int) -> None:
        async with gate:
            record = await write_once(
                case,
                run,
                model=model,
                guard_factory=guard_factory,
                fail_closed=fail_closed,
                timeout_s=write_timeout_s,
            )
        _append(writes, record)
        new.append(record)
        if emit is not None:
            state = (
                "The model wrote a report."
                if record["ok"]
                else (f"No report: {record['error']['type']}.")
            )
            emit(f"{record['hunt_id']} write {run}: {record['seconds']} s. {state}")

    await asyncio.gather(*(_one(case, run) for case, run in todo))
    every = _read_jsonl(writes)
    info.update(
        finished_at=_stamp(datetime.now(UTC)),
        writes=len(every),
        reports=sum(1 for r in every if r.get("ok")),
    )
    _write_meta(out_dir / META_FILE, info)
    return new


# =====================================================================
# Compare
# =====================================================================

_CODE = {
    "no_malicious_indication": "N",
    "suspicious": "S",
    "malicious": "M",
    "cannot_determine": "C",
}
LEGEND = (
    "Codes: N no malicious indication, S suspicious, M malicious, C cannot determine, "
    "? no class or no value, x no report."
)

# The thresholds of the pass rules. P1 to P4 are the rules of the design.
P1_FILL = 0.95
P2_AGREEMENT = 0.90
P3_SHARE = 2 / 3
P4_PRESENCE_CASES = 2
P4_SEVERITY_CASES = 2
P4_STRIP_POINTS = 5.0
P4_UNCLASSIFIED_POINTS = 10.0


@dataclass(frozen=True)
class Rule:
    """One pass rule, its result and the numbers behind it."""

    name: str
    passed: bool
    detail: str


@dataclass
class Comparison:
    """The result of ``compare``: the rules, the table and the lists to read by hand."""

    rules: list[Rule] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)
    disagreements: list[str] = field(default_factory=list)
    unclassified: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return bool(self.rules) and all(r.passed for r in self.rules)


def load_arm(path: Path) -> list[dict[str, Any]]:
    """The records of one arm folder. Raises ``FileNotFoundError`` with no writes file."""
    return _read_jsonl(path / WRITES_FILE)


def load_targets(path: Path) -> dict[str, list[str]]:
    """The target readings of the corpus: hunt id to the readings that pass P3."""
    data = json.loads(path.read_text(encoding="utf-8"))
    targets = data.get("targets") if isinstance(data, dict) else None
    if not isinstance(targets, dict):
        raise ValueError(f"{path} holds no 'targets' object.")
    out: dict[str, list[str]] = {}
    for hunt_id, values in targets.items():
        readings = [values] if isinstance(values, str) else list(values)
        bad = [v for v in readings if v not in SENTENCE_CLASSES]
        if bad:
            raise ValueError(f"{path}: the target of {hunt_id} holds an unknown value {bad[0]}.")
        out[str(hunt_id)] = readings
    return out


def _by_case(records: Sequence[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    out: dict[str, list[Mapping[str, Any]]] = {}
    for record in sorted(records, key=lambda r: (str(r.get("hunt_id")), int(r.get("run") or 0))):
        out.setdefault(str(record.get("hunt_id")), []).append(record)
    return out


def _reading(record: Mapping[str, Any]) -> Any:
    """The reading of a write: the folded reading when the record has one, else the field."""
    return record["reading"] if "reading" in record else record.get("assessment")


def _codes(records: Sequence[Mapping[str, Any]], value: Callable[[Mapping[str, Any]], Any]) -> str:
    return "".join(_CODE.get(str(value(r)), "?") if r.get("ok") else "x" for r in records)


def _landed(records: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [r for r in records if r.get("ok")]


def _threat_present(records: Sequence[Mapping[str, Any]]) -> bool | None:
    """The majority of the writes: a threat finding or none. A tie counts as present."""
    landed = _landed(records)
    if not landed:
        return None
    present = sum(1 for r in landed if int(r.get("threat_findings") or 0) > 0)
    return present * 2 >= len(landed)


def _worst_rank(records: Sequence[Mapping[str, Any]]) -> int | None:
    """The most common worst threat severity of the writes, as a rank. A tie takes the higher."""
    ranks = [
        severity_rank(r.get("worst_threat_severity"))
        for r in _landed(records)
        if r.get("worst_threat_severity")
    ]
    if not ranks:
        return None
    counts = Counter(ranks)
    top = max(counts.values())
    return max(rank for rank, n in counts.items() if n == top)


_SEVERITIES = ("info", "low", "medium", "high", "critical")


def _rank_word(rank: int | None) -> str:
    return _SEVERITIES[rank] if rank is not None and 0 <= rank < len(_SEVERITIES) else "-"


def _share(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def _rule_p1(b_landed: Sequence[Mapping[str, Any]]) -> Rule:
    filled = sum(1 for r in b_landed if r.get("assessment") in SENTENCE_CLASSES)
    share = _share(filled, len(b_landed))
    return Rule(
        "P1",
        bool(b_landed) and share >= P1_FILL,
        f"{filled} of {len(b_landed)} B reports hold a valid assessment, {share:.0%}. "
        f"The rule needs {P1_FILL:.0%}.",
    )


def _rule_p2(b_landed: Sequence[Mapping[str, Any]], result: Comparison) -> Rule:
    pairs = [
        r
        for r in b_landed
        if r.get("sentence_class") is not None and r.get("assessment") in SENTENCE_CLASSES
    ]
    agree = 0
    for r in pairs:
        if r["sentence_class"] == r["assessment"]:
            agree += 1
        else:
            result.disagreements.append(
                f"{r['hunt_id']} write {r['run']}: field {r['assessment']}, "
                f"sentence {r['sentence_class']}: {r.get('first_sentence') or ''}"
            )
    for r in b_landed:
        if r.get("sentence_class") is None:
            result.unclassified.append(
                f"{r['hunt_id']} write {r['run']}: {r.get('first_sentence') or ''}"
            )
    share = _share(agree, len(pairs))
    return Rule(
        "P2",
        bool(pairs) and share >= P2_AGREEMENT,
        f"{agree} of {len(pairs)} classified B reports agree with their field, {share:.0%}. "
        f"The rule needs {P2_AGREEMENT:.0%}.",
    )


def _rule_p3(
    b_cases: Mapping[str, Sequence[Mapping[str, Any]]], targets: Mapping[str, Sequence[str]]
) -> Rule:
    parts = []
    passed = bool(targets)
    for hunt_id, wanted in sorted(targets.items()):
        records = b_cases.get(hunt_id, [])
        hits = sum(1 for r in records if r.get("ok") and _reading(r) in wanted)
        ok = bool(records) and hits >= P3_SHARE * len(records) - 1e-9
        passed = passed and ok
        parts.append(f"{hunt_id} {hits} of {len(records)} ({'/'.join(wanted)})")
    return Rule("P3", passed, "Target readings: " + ("; ".join(parts) or "no target") + ".")


def _class_mix(landed: Sequence[Mapping[str, Any]]) -> dict[str, float]:
    counts = Counter(str(r.get("sentence_class")) for r in landed)
    keys = (*SENTENCE_CLASSES, "None")
    return {k: 100 * _share(counts.get(k, 0), len(landed)) for k in keys}


def _rules_p4(
    a: Sequence[Mapping[str, Any]],
    b: Sequence[Mapping[str, Any]],
    a_cases: Mapping[str, Sequence[Mapping[str, Any]]],
    b_cases: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[Rule]:
    shared = sorted(set(a_cases) & set(b_cases))
    presence = [
        h
        for h in shared
        if None not in (pa := _threat_present(a_cases[h]), pb := _threat_present(b_cases[h]))
        and pa != pb
    ]
    severity = []
    for h in shared:
        if _threat_present(a_cases[h]) and _threat_present(b_cases[h]):
            ra, rb = _worst_rank(a_cases[h]), _worst_rank(b_cases[h])
            if ra is not None and rb is not None and abs(rb - ra) > 1:
                severity.append(h)
    a_landed, b_landed = _landed(a), _landed(b)

    def _strip(rows: Sequence[Mapping[str, Any]]) -> float:
        total = sum(int(r.get("citations_total") or 0) for r in rows)
        stripped = sum(int(r.get("citations_stripped") or 0) for r in rows)
        return 100 * _share(stripped, total)

    strip_a, strip_b = _strip(a_landed), _strip(b_landed)
    rate_a, rate_b = _share(len(a_landed), len(a)), _share(len(b_landed), len(b))
    mix_a, mix_b = _class_mix(a_landed), _class_mix(b_landed)

    def _mix(mix: Mapping[str, float]) -> str:
        return ", ".join(f"{_CODE.get(k, '?')} {v:.0f}%" for k, v in mix.items())

    rules = [
        Rule(
            "P4a",
            len(presence) <= P4_PRESENCE_CASES,
            f"Threat finding presence differs on {len(presence)} cases"
            + (f" ({', '.join(presence)})" if presence else "")
            + f". The rule allows {P4_PRESENCE_CASES}.",
        ),
        Rule(
            "P4b",
            len(severity) <= P4_SEVERITY_CASES,
            f"The worst threat severity moves more than one rank on {len(severity)} cases"
            + (f" ({', '.join(severity)})" if severity else "")
            + f". The rule allows {P4_SEVERITY_CASES}.",
        ),
        Rule(
            "P4c",
            strip_b <= strip_a + P4_STRIP_POINTS,
            f"The citation gate strips {strip_a:.1f}% on A and {strip_b:.1f}% on B. "
            f"The rule allows A plus {P4_STRIP_POINTS:.0f} points.",
        ),
        Rule(
            "P4d",
            rate_b >= rate_a,
            f"Reports written: {len(a_landed)} of {len(a)} on A, {rate_a:.0%}. "
            f"{len(b_landed)} of {len(b)} on B, {rate_b:.0%}. B needs at least A.",
        ),
        Rule(
            "P4e",
            mix_b["None"] <= mix_a["None"] + P4_UNCLASSIFIED_POINTS,
            f"First sentence classes on A: {_mix(mix_a)}. On B: {_mix(mix_b)}. "
            f"The unclassified share of B may exceed A by {P4_UNCLASSIFIED_POINTS:.0f} points.",
        ),
    ]
    rules.append(
        Rule(
            "P4",
            all(r.passed for r in rules),
            "P4 passes when P4a to P4e pass.",
        )
    )
    return rules


def compare_arms(
    a: Sequence[Mapping[str, Any]],
    b: Sequence[Mapping[str, Any]],
    targets: Mapping[str, Sequence[str]],
) -> Comparison:
    """Score arm B against arm A with the pass rules P1 to P4 of the design."""
    result = Comparison()
    a_cases, b_cases = _by_case(a), _by_case(b)
    b_landed = _landed(b)
    for hunt_id in sorted(set(a_cases) | set(b_cases)):
        ra, rb = a_cases.get(hunt_id, []), b_cases.get(hunt_id, [])
        result.rows.append(
            [
                hunt_id,
                _codes(ra, lambda r: r.get("sentence_class")),
                str(_threat_present(ra)),
                _rank_word(_worst_rank(ra)),
                _codes(rb, lambda r: r.get("sentence_class")),
                str(_threat_present(rb)),
                _rank_word(_worst_rank(rb)),
                _codes(rb, lambda r: r.get("assessment")),
                _codes(rb, _reading),
            ]
        )
    result.rules.append(_rule_p1(b_landed))
    result.rules.append(_rule_p2(b_landed, result))
    result.rules.append(_rule_p3(b_cases, targets))
    result.rules.extend(_rules_p4(a, b, a_cases, b_cases))
    return result


_HEADER = [
    "case",
    "A sentence",
    "A threat",
    "A worst",
    "B sentence",
    "B threat",
    "B worst",
    "B field",
    "B reading",
]


def render_comparison(result: Comparison) -> str:
    """The table, the rules and the lists of ``compare``, as plain text."""
    rows = [_HEADER, *result.rows]
    widths = [max(len(row[i]) for row in rows) for i in range(len(_HEADER))]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)) for row in rows]
    lines += ["", LEGEND, ""]
    for rule in result.rules:
        lines.append(f"{rule.name} {'PASS' if rule.passed else 'FAIL'}: {rule.detail}")
    lines.append("")
    count = len(result.disagreements)
    lines.append(f"Disagreements between the field and the first sentence: {count}")
    lines += [f"  {line}" for line in result.disagreements]
    lines.append(f"First sentences with no class: {len(result.unclassified)}")
    lines += [f"  {line}" for line in result.unclassified]
    lines.append("")
    lines.append("The replay passes." if result.passed else "The replay fails.")
    return "\n".join(lines)
