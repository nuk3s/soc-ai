"""The hunt report replay: stored hunt transcripts through the report writer.

Design 2026-11-24, section 4 ("Proposed smallest eval"). The replay exports
the tool calls, the tool results and the model notes of complete agent hunts
from a copy of a store, rebuilds the text transcript of the hunt runner, and
asks the hunt report writer for a HuntReport with no tool. It builds no grid
client. The model calls are the only requests it sends.

Each write is one JSON line: the narrative, the first sentence and its class,
the findings with category and severity, the confidence, and the assessment
when the HuntReport of the build has the field. ``compare`` scores two arms
with the pass rules P1 to P4.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai import cli
from soc_ai.agent.hunt import HUNT_SYSTEM_PROMPT, HuntReport
from soc_ai.api.hunt_runner import _TEXT_TRANSCRIPT_HEADER
from soc_ai.config import Settings
from soc_ai.eval import hunt_replay
from soc_ai.eval.hunt_replay import (
    WRITE_NOW,
    ExportRefused,
    case_transcript,
    compare_arms,
    export_corpus,
    load_corpus,
    replay_prompt,
    run_arm,
    sentence_class,
)
from soc_ai.store.models import Base, Hunt, HuntEvent
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

_DOC = "docAAAAAAAAAAAAAAAA1"
_OBJECTIVE = "Hunt for beaconing to rare external addresses."


# ── a store file with stored hunts ──────────────────────────────────────────


def _events(*, final: bool = True, extra: list[tuple[str, dict[str, Any]]] | None = None) -> list:
    rows: list[tuple[str, dict[str, Any]]] = [
        ("hunt_started", {"objective": _OBJECTIVE, "campaigns": "Campaign of soc-ai 7."}),
        (
            "model_response",
            {"content": "Reading the alert stream.", "reasoning_trace": "PRIVATE THOUGHT"},
        ),
        (
            "tool_call",
            {
                "tool_name": "t_query_events_oql",
                "args": '{"query": "event.dataset:zeek.conn"}',
                "tool_call_id": "c0",
            },
        ),
        (
            "tool_result",
            {
                "tool_name": "t_query_events_oql",
                "result": {"total": 1, "hits": [{"_id": _DOC, "dest": "203.0.113.9"}]},
                "tool_call_id": "c0",
            },
        ),
        ("model_response", {"content": "", "reasoning_trace": "only a trace"}),
    ]
    if final:
        rows.append(
            (
                "tool_call",
                {
                    "tool_name": "final_result",
                    "args": {"narrative": "THE STORED ANSWER"},
                    "tool_call_id": "c1",
                },
            )
        )
    rows.extend(extra or [])
    rows.append(("hunt_report", {"narrative": "THE STORED ANSWER", "findings": []}))
    rows.append(("done", {"finding_count": 0, "degraded": False, "partial": False}))
    return rows


def _hunt(hunt_id: str, **kw: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": hunt_id,
        "objective": _OBJECTIVE,
        "kind": "chat",
        "status": "complete",
        "starter": "analyst",
        "is_synth_eval": False,
        "narrative": "THE STORED ANSWER",
        "report": {"narrative": "THE STORED ANSWER", "findings": [], "confidence": 0.6},
    }
    row.update(kw)
    return row


def _store(tmp_path: Path, hunts: list[tuple[dict[str, Any], list[Any]]]) -> Path:
    path = tmp_path / "store.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine, tables=[Hunt.__table__, HuntEvent.__table__])
    with Session(engine) as db:
        for row, events in hunts:
            db.add(Hunt(**row))
            for seq, (kind, payload) in enumerate(events, start=1):
                db.add(HuntEvent(hunt_id=row["id"], sequence=seq, kind=kind, payload=payload))
        db.commit()
    engine.dispose()
    return path


def _case(hunt_id: str = "H1", **kw: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "version": hunt_replay.CORPUS_VERSION,
        "hunt_id": hunt_id,
        "kind": "chat",
        "starter": "analyst",
        "created_at": "2026-11-01 10:00:00",
        "objective": _OBJECTIVE,
        "brief": {"earlier": None, "campaigns": None, "authorized": None},
        "events": [
            {
                "kind": "tool_call",
                "tool_name": "t_query_events_oql",
                "args": '{"query": "event.dataset:zeek.conn"}',
                "tool_call_id": "c0",
            },
            {
                "kind": "tool_result",
                "tool_name": "t_query_events_oql",
                "result": {"total": 1, "hits": [{"_id": _DOC, "dest": "203.0.113.9"}]},
                "tool_call_id": "c0",
            },
        ],
        "stored": {"narrative": "x", "findings": [], "confidence": 0.5},
    }
    case.update(kw)
    return case


# ── export ──────────────────────────────────────────────────────────────────


def test_export_keeps_the_transcript_and_drops_the_stored_answer(tmp_path: Path) -> None:
    db = _store(tmp_path, [(_hunt("H1"), _events())])

    [case] = export_corpus(db, ["H1"])

    assert case["hunt_id"] == "H1"
    assert case["objective"] == _OBJECTIVE
    assert case["brief"]["campaigns"] == "Campaign of soc-ai 7."
    kinds = [e["kind"] for e in case["events"]]
    assert kinds == ["model_response", "tool_call", "tool_result", "model_response"]
    # The final_result call holds the stored answer. A replay that read it
    # would copy the answer it is meant to write.
    assert "THE STORED ANSWER" not in json.dumps(case["events"])
    assert all(e.get("tool_name") != "final_result" for e in case["events"])
    # The trace stays out. The model never reads its own trace back.
    assert "PRIVATE THOUGHT" not in json.dumps(case["events"])
    assert case["stored"]["narrative"] == "THE STORED ANSWER"


def test_export_drops_a_note_that_holds_the_output_tool(tmp_path: Path) -> None:
    note = (
        'I will write the report now.\n<tool_calls>\n<invoke name="final_result">'
        "THE STORED ANSWER</invoke>"
    )
    events = _events(extra=[("model_response", {"content": note})])
    db = _store(tmp_path, [(_hunt("H1"), events)])

    [case] = export_corpus(db, ["H1"])

    assert "THE STORED ANSWER" not in json.dumps(case["events"])
    # The negative control: a note that names no output tool stays.
    assert {"kind": "model_response", "content": "Reading the alert stream."} in case["events"]


def test_export_reads_the_store_without_a_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The export opens the store read only: the URI form with ``mode=ro``.

    A file mode of 0444 proved nothing: SQLite opens such a file read only by
    itself, and the mode has no effect for root (review 2026-11-25).
    """
    import sqlite3

    db = _store(tmp_path, [(_hunt("H1"), _events())])
    real = sqlite3.connect
    opened: list[tuple[str, bool]] = []

    def spy(target: Any, *args: Any, **kwargs: Any) -> Any:
        opened.append((str(target), bool(kwargs.get("uri"))))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", spy)
    assert [c["hunt_id"] for c in export_corpus(db, ["H1"])] == ["H1"]
    assert opened, "the export opened no store"
    assert all(uri and target.endswith("?mode=ro") for target, uri in opened), opened


@pytest.mark.parametrize(
    ("row", "events", "reason"),
    [
        (_hunt("H2", starter="catalog"), _events(), "catalog"),
        (_hunt("H2", objective="[catalog] dcsync: DCSync (now-1440m → now)"), _events(), "catalog"),
        (_hunt("H2", is_synth_eval=True), _events(), "evaluation"),
        (_hunt("H2", status="error"), _events(), "complete"),
        (
            _hunt("H2"),
            [*_events()[:-1], ("done", {"degraded": True, "degraded_reason": "x"})],
            "degraded",
        ),
        (
            _hunt("H2", report={"narrative": "n", "findings": [], "degraded": {"reason": "r"}}),
            _events(),
            "degraded",
        ),
        (_hunt("H2"), [*_events()[:-1], ("done", {"degraded": False, "partial": True})], "partial"),
        (
            _hunt("H2"),
            _events(
                extra=[
                    (
                        "model_response",
                        {"text": "Reached the hunt's exploration budget. Writing a partial report"},
                    )
                ]
            ),
            "partial",
        ),
        (_hunt("H2"), [("hunt_started", {"objective": _OBJECTIVE})], "transcript"),
    ],
)
def test_export_refuses_a_hunt_outside_the_corpus(
    tmp_path: Path, row: dict[str, Any], events: list[Any], reason: str
) -> None:
    db = _store(tmp_path, [(_hunt("H1"), _events()), (row, events)])

    with pytest.raises(ExportRefused) as refused:
        export_corpus(db, ["H1", "H2"])

    assert list(refused.value.refusals) == ["H2"]
    assert reason in refused.value.refusals["H2"]


def test_export_refuses_an_unknown_id(tmp_path: Path) -> None:
    db = _store(tmp_path, [(_hunt("H1"), _events())])
    with pytest.raises(ExportRefused) as refused:
        export_corpus(db, ["H1", "NOPE"])
    assert "no hunt" in refused.value.refusals["NOPE"]


# ── the transcript and the prompt ───────────────────────────────────────────


def test_the_transcript_has_the_shape_of_the_hunt_runner() -> None:
    text = case_transcript(_case())

    assert text.startswith(_TEXT_TRANSCRIPT_HEADER)
    assert 'Tool call t_query_events_oql: {"query": "event.dataset:zeek.conn"}' in text
    assert f'Tool result t_query_events_oql: {{"total": 1, "hits": [{{"_id": "{_DOC}"' in text


def test_the_prompt_is_the_brief_then_the_transcript_then_the_order() -> None:
    case = _case(brief={"earlier": None, "campaigns": "Campaign of soc-ai 7.", "authorized": None})

    instructions, message = replay_prompt(case)

    assert instructions == HUNT_SYSTEM_PROMPT.format(objective=_OBJECTIVE)
    assert message.startswith(f"{_OBJECTIVE}\n\nCampaign of soc-ai 7.\n\n")
    assert message.index(_TEXT_TRANSCRIPT_HEADER) < message.index(WRITE_NOW)
    assert message.endswith(WRITE_NOW)


# ── the run ─────────────────────────────────────────────────────────────────


def _report_args(**kw: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "narrative": "Suspicious: one host beacons to 203.0.113.9. It repeats every 60 s.",
        "confidence": 0.7,
        "findings": [
            {
                "title": "Host beacons to a rare address",
                "detail": "The flows repeat every 60 s.",
                "severity": "high",
                "category": "threat",
                "hosts": ["10.20.30.5"],
                "citations": [_DOC, "invented-id-0000000"],
            },
            {
                "title": "No process telemetry on mainsrv",
                "detail": "The host ships no process data.",
                "severity": "low",
                "category": "visibility_gap",
            },
        ],
    }
    args.update(kw)
    return args


def _writer(seen: list[tuple[list[Any], AgentInfo]], **report: Any) -> FunctionModel:
    def _fn(messages: list[Any], info: AgentInfo) -> ModelResponse:
        seen.append((list(messages), info))
        return ModelResponse(
            parts=[ToolCallPart(tool_name=info.output_tools[0].name, args=_report_args(**report))]
        )

    return FunctionModel(_fn)


def _records(out: Path) -> list[dict[str, Any]]:
    path = out / hunt_replay.WRITES_FILE
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _cli(*argv: str) -> Any:
    """The exit code of ``soc-ai eval-hunt-replay <argv>``."""
    argv_patch = patch.object(sys, "argv", ["soc-ai", "eval-hunt-replay", *argv])
    with argv_patch, pytest.raises(SystemExit) as code:
        cli.main()
    return code.value.code


def test_a_write_records_what_the_report_writer_wrote(tmp_path: Path) -> None:
    seen: list[tuple[list[Any], AgentInfo]] = []
    out = tmp_path / "arm"

    asyncio.run(run_arm([_case()], model=_writer(seen), out_dir=out, runs=1, concurrency=2))

    [(messages, info)] = seen
    # No tool. The writer only writes the report.
    assert info.function_tools == []
    # pydantic-ai strips the end of the instructions.
    assert messages[0].instructions == HUNT_SYSTEM_PROMPT.format(objective=_OBJECTIVE).strip()
    [record] = _records(out)
    assert record["hunt_id"] == "H1"
    assert record["run"] == 1
    assert record["ok"] is True
    assert record["error"] is None
    assert record["requests"] == 1
    assert record["seconds"] >= 0
    assert record["started_at"].endswith("Z")
    assert record["first_sentence"] == "Suspicious: one host beacons to 203.0.113.9."
    assert record["sentence_class"] == "suspicious"
    assert record["confidence"] == 0.7
    assert [(f["category"], f["severity"]) for f in record["findings"]] == [
        ("threat", "high"),
        ("visibility_gap", "low"),
    ]
    assert record["threat_findings"] == 1
    assert record["worst_threat_severity"] == "high"
    # The citation gate of the hunt runner reads the same tool results.
    assert record["citations_total"] == 2
    assert record["citations_stripped"] == 1
    assert record["has_assessment_field"] is ("assessment" in HuntReport.model_fields)
    meta = json.loads((out / hunt_replay.META_FILE).read_text())
    assert meta["writes"] == 1
    assert meta["reports"] == 1
    assert meta["runs"] == 1


def test_a_write_records_the_field_and_its_reading(tmp_path: Path) -> None:
    """The model states no malicious indication beside its own threat finding."""
    out = tmp_path / "arm"
    model = _writer([], assessment="No malicious indication.")

    asyncio.run(run_arm([_case()], model=model, out_dir=out, runs=1, concurrency=1))

    [record] = _records(out)
    assert record["has_assessment_field"] is True
    assert record["assessment"] == "no_malicious_indication"
    assert record["reading"] == "suspicious"
    assert record["reading_reason"] == "threat_finding"


def test_a_failed_write_is_a_record_and_the_arm_goes_on(tmp_path: Path) -> None:
    def _fn(messages: list[Any], info: AgentInfo) -> ModelResponse:
        prompt = messages[0].parts[0].content
        if "BROKEN" in prompt:
            return ModelResponse(parts=[TextPart(content="I will not write a report.")])
        return ModelResponse(
            parts=[ToolCallPart(tool_name=info.output_tools[0].name, args=_report_args())]
        )

    broken = _case("H2", objective="BROKEN objective")
    out = tmp_path / "arm"

    asyncio.run(
        run_arm([_case(), broken], model=FunctionModel(_fn), out_dir=out, runs=1, concurrency=2)
    )

    by_id = {r["hunt_id"]: r for r in _records(out)}
    assert by_id["H1"]["ok"] is True
    assert by_id["H2"]["ok"] is False
    assert by_id["H2"]["error"]["type"]
    # The request limit of the replay bounds the retries.
    assert by_id["H2"]["requests"] == hunt_replay.REPLAY_REQUEST_LIMIT
    assert by_id["H2"]["narrative"] is None


def test_the_arm_keeps_to_its_concurrency(tmp_path: Path) -> None:
    in_flight = 0
    peak = 0

    async def _fn(messages: list[Any], info: AgentInfo) -> ModelResponse:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1
        return ModelResponse(
            parts=[ToolCallPart(tool_name=info.output_tools[0].name, args=_report_args())]
        )

    cases = [_case(f"H{i}") for i in range(5)]
    asyncio.run(
        run_arm(cases, model=FunctionModel(_fn), out_dir=tmp_path / "arm", runs=2, concurrency=2)
    )

    assert peak == 2
    assert len(_records(tmp_path / "arm")) == 10


def test_the_arm_refuses_a_concurrency_above_three(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="concurrency"):
        asyncio.run(
            run_arm([_case()], model=_writer([]), out_dir=tmp_path / "a", runs=1, concurrency=4)
        )


def test_a_second_start_writes_only_the_missing_writes(tmp_path: Path) -> None:
    seen: list[tuple[list[Any], AgentInfo]] = []
    out = tmp_path / "arm"
    asyncio.run(run_arm([_case()], model=_writer(seen), out_dir=out, runs=1, concurrency=1))
    asyncio.run(run_arm([_case()], model=_writer(seen), out_dir=out, runs=2, concurrency=1))

    assert [(r["hunt_id"], r["run"]) for r in _records(out)] == [("H1", 1), ("H1", 2)]
    assert len(seen) == 2


def test_with_redaction_the_model_reads_labels_and_the_record_holds_the_names(
    tmp_path: Path,
) -> None:
    from soc_ai.agent.egress_guard import EgressGuard

    case = _case(objective="Hunt on mainsrv.example.test for beaconing.")
    seen: list[tuple[list[Any], AgentInfo]] = []

    def _fn(messages: list[Any], info: AgentInfo) -> ModelResponse:
        seen.append((list(messages), info))
        prompt = messages[0].parts[0].content
        found = re.search(r"HOST_\d+", prompt)
        assert found is not None
        label = found.group()
        return ModelResponse(
            parts=[
                ToolCallPart(
                    tool_name=info.output_tools[0].name,
                    args=_report_args(narrative=f"No malicious indication on {label}"),
                )
            ]
        )

    async def _guard() -> EgressGuard:
        return EgressGuard(extra_hosts=(), extra_suffixes=("example.test",))

    out = tmp_path / "arm"
    asyncio.run(
        run_arm(
            [case],
            model=FunctionModel(_fn),
            out_dir=out,
            runs=1,
            concurrency=1,
            guard_factory=_guard,
        )
    )

    [(messages, _info)] = seen
    sent = messages[0].instructions + messages[0].parts[0].content
    assert "mainsrv.example.test" not in sent
    [record] = _records(out)
    assert "mainsrv.example.test" in record["narrative"]


def test_the_run_builds_no_grid_client(tmp_path: Path, settings_kratos: Settings) -> None:
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text(json.dumps(_case()) + "\n")
    out = tmp_path / "arm"

    def _no_client(*_a: Any, **_k: Any) -> None:
        raise AssertionError("the replay built a grid client")

    with (
        patch("soc_ai.so_client.elastic.ElasticClient.__init__", _no_client),
        patch("soc_ai.config.get_settings", return_value=settings_kratos),
        patch("soc_ai.agent.models.build_investigator_model", return_value=_writer([])),
    ):
        code = _cli("run", "--corpus", str(corpus), "--out", str(out), "--runs", "1")

    assert code == 0
    assert [r["ok"] for r in _records(out)] == [True]


def test_the_cli_refuses_a_concurrency_above_three(tmp_path: Path) -> None:
    assert _cli("run", "--corpus", "c", "--out", "o", "--concurrency", "4") == 2


def test_export_through_the_cli(tmp_path: Path) -> None:
    db = _store(tmp_path, [(_hunt("H1"), _events())])
    ids = tmp_path / "ids.txt"
    ids.write_text("# the corpus\nH1\n\n")
    out = tmp_path / "corpus.jsonl"
    assert _cli("export", "--db", str(db), "--ids", str(ids), "--out", str(out)) == 0
    assert [c["hunt_id"] for c in load_corpus(out)] == ["H1"]


# ── the class of the first sentence (P2) ────────────────────────────────────


@pytest.mark.parametrize(
    ("narrative", "expected"),
    [
        ("I cannot determine whether hosts beacon, because no flow exists.", "cannot_determine"),
        ("Can't determine: the sensor stopped on 2026-10-25.", "cannot_determine"),
        ("The result is inconclusive for this host.", "cannot_determine"),
        (
            "No malicious indication is found for the host, and the lead itself cannot be tested "
            "because the grid stopped receiving its telemetry.",
            "cannot_determine",
        ),
        ("This is malicious.", "malicious"),
        ("Malicious activity is confirmed on this host.", "malicious"),
        ("The objective is suspicious and leans toward malicious.", "suspicious"),
        ("A malicious exploit reached the server, and one scan is suspicious.", "malicious"),
        ("This is suspicious internal reconnaissance.", "suspicious"),
        ("No malicious indication.", "no_malicious_indication"),
        ("No malicious indications on the domain controller.", "no_malicious_indication"),
        ("No malicious indication: one failed login, then nothing.", "no_malicious_indication"),
        ("The hunt found no sign of beaconing.", "no_malicious_indication"),
        ("There is no evidence of lateral movement.", "no_malicious_indication"),
        # The negation in the 3 words before "malicious" removes the cue.
        ("The rate spike is not malicious activity.", None),
        ("The observations describe no confirmed malicious activity.", None),
        ("The traffic is non-malicious.", None),
        ("The intended answers are measured and both are low-risk.", None),
        ("", None),
        ("# Summary\n\nNo malicious indication. Detail follows.", "no_malicious_indication"),
    ],
)
def test_the_first_sentence_class(narrative: str, expected: str | None) -> None:
    assert sentence_class(narrative) == expected


# ── compare ─────────────────────────────────────────────────────────────────


def _rec(hunt_id: str, run: int, **kw: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "hunt_id": hunt_id,
        "run": run,
        "ok": True,
        "first_sentence": "No malicious indication.",
        "sentence_class": "no_malicious_indication",
        "threat_findings": 0,
        "worst_threat_severity": None,
        "citations_total": 4,
        "citations_stripped": 0,
        "has_assessment_field": True,
        "assessment": "no_malicious_indication",
    }
    rec.update(kw)
    return rec


def _arm(ids: list[str], runs: int = 3, **kw: Any) -> list[dict[str, Any]]:
    return [_rec(h, r, **kw) for h in ids for r in range(1, runs + 1)]


_IDS = ["H1", "H2", "H3", "H4"]
_TARGETS = {"H1": ["no_malicious_indication", "suspicious"]}


def _rule(result: Any, name: str) -> Any:
    return next(r for r in result.rules if r.name == name)


def test_compare_passes_two_matching_arms() -> None:
    a = _arm(_IDS, has_assessment_field=False, assessment=None)
    b = _arm(_IDS)

    result = compare_arms(a, b, _TARGETS)

    assert result.passed, [r for r in result.rules if not r.passed]
    assert {r.name for r in result.rules} >= {"P1", "P2", "P3", "P4"}
    assert _rule(result, "P1").detail.startswith("12 of 12")


def test_p1_fails_when_the_field_is_missing() -> None:
    b = _arm(_IDS, assessment=None)
    result = compare_arms(_arm(_IDS), b, _TARGETS)
    assert not _rule(result, "P1").passed
    assert not result.passed


def test_p2_lists_each_disagreement_and_each_unclassified_sentence() -> None:
    b = _arm(_IDS)
    b[0] = _rec("H1", 1, assessment="malicious")
    b[1] = _rec("H1", 2, first_sentence="Odd words.", sentence_class=None)
    b[3] = _rec("H2", 1, assessment="suspicious")

    result = compare_arms(_arm(_IDS), b, _TARGETS)

    assert _rule(result, "P2").detail.startswith("9 of 11")
    assert not _rule(result, "P2").passed
    assert len(result.disagreements) == 2
    assert any("H1 write 1" in line and "malicious" in line for line in result.disagreements)
    assert any("H1" in line and "Odd words." in line for line in result.unclassified)


def test_p3_reads_the_reading_when_the_record_has_one() -> None:
    b = _arm(_IDS)
    b[0] = _rec("H1", 1, assessment="malicious", reading="malicious")
    b[1] = _rec("H1", 2, assessment="malicious", reading="malicious")

    result = compare_arms(_arm(_IDS), b, _TARGETS)

    assert not _rule(result, "P3").passed
    assert "H1" in _rule(result, "P3").detail


def test_p4_fails_when_the_threat_findings_change_on_three_cases() -> None:
    b = _arm(["H1", "H2", "H3"], threat_findings=1, worst_threat_severity="high") + _arm(["H4"])
    result = compare_arms(_arm(_IDS), b, _TARGETS)
    assert not _rule(result, "P4").passed
    assert not _rule(result, "P4a").passed


def test_p4_fails_when_the_writer_lands_fewer_reports() -> None:
    b = _arm(_IDS)
    b[0] = _rec("H1", 1, ok=False, first_sentence=None, sentence_class=None, assessment=None)
    result = compare_arms(_arm(_IDS), b, _TARGETS)
    assert not _rule(result, "P4d").passed


def test_compare_through_the_cli(tmp_path: Path) -> None:
    for name, records in (("a", _arm(_IDS)), ("b", _arm(_IDS))):
        arm = tmp_path / name
        arm.mkdir()
        lines = "".join(json.dumps(r) + "\n" for r in records)
        (arm / hunt_replay.WRITES_FILE).write_text(lines)
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps({"version": 1, "targets": _TARGETS}))
    arms = (str(tmp_path / "a"), str(tmp_path / "b"))
    assert _cli("compare", *arms, "--targets", str(targets)) == 0
