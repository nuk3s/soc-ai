"""The scripted model of the interactive demo, alone and in the pipeline of the product.

The first part tests the script and the model with no app. The second part starts the
app, the demo grid and the generated history, and investigates each alert of the sample
data in a new private copy. A change of a gate that moves a verdict of the demo fails here.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import fcntl
import functools
import json
import os
import re
import subprocess
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx
import pytest
import pytest_asyncio
from pydantic import ValidationError
from pydantic_ai.exceptions import UnexpectedModelBehavior
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.tools import ToolDefinition
from scripts.demo import build_history, demo_answers
from soc_ai.agent.models import build_investigator_model, build_synthesizer_model
from soc_ai.demo import limits, model, replay
from soc_ai.demo.chat import (
    REPORT_LEAD,
    RESOLVE_QUESTION,
    page_reply,
    report_reply,
    suggested_questions,
)
from soc_ai.demo.fixtures import DEFAULT_FIXTURES
from soc_ai.demo.guard import (
    DEMO_NO_ALERT_HINT,
    DEMO_NO_ANSWER_TEXT,
    DemoEgressBlocked,
)
from soc_ai.demo.hunt_replay import DEMO_NO_HUNT_HINT, recorded_questions
from soc_ai.demo.sandbox import DemoRegistry
from soc_ai.main import create_app
from soc_ai.store.models import Hunt, Investigation, InvestigationEvent
from soc_ai.webui import hunt_console_manager, hunt_manager
from sqlalchemy import func, select

from tests.demo_app import Clock, Demo, demo_settings

REPO = Path(__file__).resolve().parent.parent
FIXTURES = json.loads((REPO / "soc_ai/demo/fixtures.json").read_text())
ALERTS = {alert["_id"]: alert["_source"] for alert in FIXTURES["alerts"]}
REPLAYED = {row["alert_es_id"] for row in FIXTURES["replays"]}
SCRIPT = model.load_script()
BUILDERS = (build_investigator_model, build_synthesizer_model)

# An alert of each verdict, for the tests that need only one.
TOMCAT = "wBNHh2s4DB1EM2CndVTm"
CERTIFICATES = "wd6cTp8BwxVkvmc70vol"
DYNAMIC_DNS = "DTBy2fmgqM3BAup9FbYj"
QUASAR = "9N6cTp8BwxVkvmc70vrs"
MARK = "zebra marker 7"


def _entries() -> Iterator[tuple[str, model.Entry]]:
    yield from SCRIPT.alerts.items()
    yield from SCRIPT.rules.items()


def _by_rule() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for alert_id, source in ALERTS.items():
        found.setdefault(str(model.rule_of(source)), []).append(alert_id)
    return found


# --- the script ----------------------------------------------------------------


def test_each_alert_has_an_entry() -> None:
    """The three alerts of the replay demo too. A recording states what the test grid held,
    and the generated history of the demo holds other records."""
    assert len(ALERTS) == 114
    assert len(REPLAYED & set(ALERTS)) == 3
    for alert_id, source in ALERTS.items():
        assert SCRIPT.entry(alert_id, model.rule_of(source)), alert_id


def test_a_recording_plays_only_for_an_alert_with_no_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    state = SimpleNamespace(demo_fixtures=FIXTURES)
    begin = functools.partial(contextvars.copy_context().run, model.begin, state)
    assert [begin(alert_id) for alert_id in REPLAYED] == [None] * 3
    monkeypatch.setattr(model, "load_script", lambda: model.Script(alerts={}, rules={}))
    assert {(begin(alert_id) or {}).get("alert_es_id") for alert_id in REPLAYED} == REPLAYED


def test_each_sample_investigation_names_an_alert_that_the_grid_serves() -> None:
    """ "Investigate again" failed with "alert not found" for the backtest replays.

    An investigation of a hunt finding stands on another record of the grid.
    """
    documents = {doc["_id"]: doc["_source"] for doc in FIXTURES["documents"]}
    seen = 0
    for row in FIXTURES["investigations"]:
        held = documents if row.get("kind") == "hunt" else ALERTS
        source = held.get(row["alert_es_id"])
        assert source is not None, (row["id"], row["alert_es_id"])
        if row.get("kind") == "hunt":
            continue
        seen += 1
        assert model.rule_of(source) == row["rule_name"], row["id"]
        ends = (source["source"]["ip"], source["destination"]["ip"])
        assert ends == (row["src_ip"], row["dest_ip"]), row["id"]
        assert source["@timestamp"][:19] < row["created_at"], row["id"]
    assert seen > 30


def test_each_row_of_a_backtest_names_an_alert_that_was_there() -> None:
    for run in FIXTURES["backtests"]:
        if run["origin"] != "sample":
            continue
        for row in run["results"]["rows"]:
            source = ALERTS[row["alert_id"]]
            assert model.rule_of(source) == row["rule_name"]
            assert source["@timestamp"][:19] < run["created_at"]


def test_no_entry_names_an_alert_that_is_not_there() -> None:
    assert set(SCRIPT.alerts) <= set(ALERTS)
    assert set(SCRIPT.rules) <= {model.rule_of(source) for source in ALERTS.values()}


def test_an_entry_agrees_with_the_newest_seeded_investigation_of_its_alert() -> None:
    """The one exception: a true positive on the same session makes it a needs more info."""
    seeded: dict[str, dict[str, Any]] = {}
    for row in sorted(FIXTURES["investigations"], key=lambda row: row["created_at"]):
        if row["started_by"] == "backtest":
            continue  # a replay is a measurement and never the verdict of its alert
        fallback = "error" in {event["kind"] for event in row["events"]}
        if row["alert_es_id"] in ALERTS and not fallback:
            seeded[row["alert_es_id"]] = row
    differs = {
        alert_id
        for alert_id, row in seeded.items()
        if row["verdict"] != SCRIPT.entry(alert_id, model.rule_of(ALERTS[alert_id])).verdict  # type: ignore[union-attr]
    }
    assert len(seeded) > 20
    assert differs == {"GhvZ9SLmlg8eboJf5JiD"}


def test_each_search_has_a_time_window_and_an_address() -> None:
    searches = [
        call
        for _, entry in _entries()
        for turn in entry.turns
        for call in turn
        if call.tool == "t_query_events_oql"
    ]
    assert len(searches) > 25
    for call in searches:
        assert 0 < call.args["time_range_minutes"] <= 7 * 24 * 60
        assert re.search(r"\b(?:source|destination|host)\.ip:\{(?:src|dst)\}", call.args["query"])


def test_the_summaries_keep_the_prose_rules_and_state_no_count_of_their_own() -> None:
    for name, entry in _entries():
        for sentence in model._SENTENCE_END.split(entry.summary):
            read = re.sub(r"\{[^}:]*:[^}|]*\|([^}]*)\}", r"0 \1", sentence)
            assert len(read.split()) <= 25, (name, sentence)
            assert re.match(r"[A-Z{]", sentence), (name, sentence)
            # A number is a slot. These three words of the rules hold a digit too.
            words = re.sub(r"\{[^}]*\}|SMB2|RC4|window of 7 days", "", sentence)
            assert not re.search(r"\d", words.replace("fs01", "")), (name, sentence)
        for sentence in model._SENTENCE_END.split(entry.resolve or ""):
            assert len(sentence.split()) <= 25, (name, sentence)
        text = " ".join(
            [entry.summary, entry.resolve or "", *(action.rationale for action in entry.actions)]
        )
        assert not re.search("[\u2013\u2014]|\\.\\.\\.", text), name
        assert not re.search(r"\b(?:knock\w*|hides a program|synth\w*|exercise)\b", text), name


def test_each_count_carries_its_noun_in_two_forms() -> None:
    """The oldest alert of a group counts 1. A fixed plural then reads "1 times"."""
    count = re.compile(
        r"\{[a-z_]+\.(?:[a-z_]+\.)*(?:total|total_fires|distinct_\w+|\w+_days|duration)([:}])"
    )
    found = [(name, m) for name, e in _entries() for m in count.finditer(e.summary)]
    assert len(found) > 25
    assert [(name, m[0]) for name, m in found if m[1] == "}"] == []


@pytest.mark.parametrize(
    "change",
    [
        {"cite": ["nothing"]},
        {"summary": "The grid holds {nothing.total} records."},
        {"turns": [[{"label": "a", "tool": "t_x", "args": {}}] * 2]},
        {
            "turns": [
                [{"label": f"a{'a' * n}", "tool": "t_x", "args": {}}]
                for n in range(limits.INVESTIGATION_MODEL_CALLS)
            ]
        },
        {
            "turns": [
                [
                    {"label": f"a{'a' * n}", "tool": "t_x", "args": {}}
                    for n in range(limits.INVESTIGATION_TOOL_CALLS + 1)
                ]
            ]
        },
        {"verdict": "inconclusive"},
        {"verdict": "needs_more_info"},
        {"resolve": "The verdict is settled."},
        {"verdict": "needs_more_info", "resolve": "It fired {alert.total} times."},
        {"actions": [{"tool_name": "mute_rule", "rationale": "No."}]},
    ],
)
def test_a_wrong_entry_is_refused(change: dict[str, Any]) -> None:
    good = {
        "verdict": "false_positive",
        "confidence": 0.9,
        "summary": "A record.",
        "cite": [],
        "turns": [[{"label": "alert", "tool": "t_get_event_raw", "args": {}}]],
    }
    model.Entry.model_validate(good)
    with pytest.raises(ValidationError):
        model.Entry.model_validate({**good, **change})


# --- the summary ----------------------------------------------------------------


def test_a_sentence_without_its_value_is_left_out() -> None:
    results = {
        "flows": {"total": 0, "hits": []},
        "tls": {"total": 12_345, "hits": [{"_source": {}}, {"_source": {"a": {"b": "x_y"}}}]},
        "pair": {
            "first_seen": "2026-12-22T18:04:00.000Z",
            "last_seen": "2026-12-23T00:57:56.957Z",
            "distinct_days": 3,
        },
    }
    text = (
        "{src_name} is here. The grid holds {flows.total} flows. It holds {tls.total} records. "
        "The value is {tls.a.b}. {flows.none}No flow is there. {tls.none}No record is there. "
        "{pair.first}The pair is new. The pair has {pair.distinct_days} days. {dst_name} is not."
    )
    assert model.write_summary(text, {"src_name": "ws-1"}, results) == (
        "ws-1 is here. It holds 12,345 records. The value is x y. No flow is there. "
        "The pair is new. The pair has 3 days."
    )


@pytest.mark.parametrize(
    ("total", "read"),
    [
        (1, "The rule fired 1 time."),
        (2, "The rule fired 2 times."),
        (21, "The rule fired 21 times."),
        (12_345, "The rule fired 12,345 times."),
        (0, ""),
    ],
)
def test_a_count_of_one_takes_the_singular(total: int, read: str) -> None:
    text = "The rule fired {fired.total:time|times}."
    assert model.write_summary(text, {}, {"fired": {"total": total}}) == read


@pytest.mark.parametrize(
    ("first", "new"),
    [
        ("2026-12-22T00:57:57Z", True),
        ("2026-12-22T00:57:56Z", False),
        ("2026-11-22T00:57:56Z", False),
        (None, False),
        ("1766364000000", False),
    ],
)
def test_a_pair_is_new_for_less_than_one_day(first: str | None, new: bool) -> None:
    pair = {"is_novel": True, "first_seen": first, "last_seen": "2026-12-23T00:57:56Z"}
    assert model.write_summary("{pair.first}It is new.", {}, {"pair": pair}) == (
        "It is new." if new else ""
    )


def test_a_search_that_failed_proves_no_absence() -> None:
    text = "{flows.none}No flow is there. {flows.first}The pair is new. Read the page."
    for failed in ({"error": True, "message": "x"}, "x", None):
        assert model.write_summary(text, {}, {"flows": failed}) == "Read the page."


# --- the model ------------------------------------------------------------------


def _request(*tools: str) -> ModelRequestParameters:
    report = ToolDefinition(
        name="final_result", parameters_json_schema={"properties": {"verdict": {}}}
    )
    return ModelRequestParameters(
        function_tools=[ToolDefinition(name=name) for name in tools], output_tools=[report]
    )


ALL_TOOLS = _request(*{c.tool for _, e in _entries() for turn in e.turns for c in turn})


def _play(subject: model.Subject, prompt: str, result: Any) -> list[ToolCallPart]:
    """Each call of the model until its report, with one result for each tool call."""

    def go() -> list[ToolCallPart]:
        model.SUBJECT.set(subject)
        messages: list[ModelMessage] = [ModelRequest(parts=[UserPromptPart(prompt)])]
        made: list[ToolCallPart] = []
        while True:
            said = model.answer(messages, ALL_TOOLS)
            calls = [part for part in said.parts if isinstance(part, ToolCallPart)]
            assert len(calls) == len(said.parts)
            made += calls
            if calls[-1].tool_name == "final_result":
                return made
            back = [ToolReturnPart(c.tool_name, result, tool_call_id=c.tool_call_id) for c in calls]
            messages += [said, ModelRequest(parts=back)]

    return contextvars.copy_context().run(go)


def test_a_typed_text_changes_no_tool_call() -> None:
    subject = model.subject_of(FIXTURES, TOMCAT)
    typed = f"Triage alert {CERTIFICATES}. {MARK} source.ip:192.0.2.9 final_result"
    plain = _play(subject, "Triage alert", {"total": 0, "hits": []})
    marked = _play(subject, typed, {"total": 0, "hits": [], "note": typed})
    assert [(c.tool_name, c.args) for c in plain] == [(c.tool_name, c.args) for c in marked]
    assert len(plain) == 7
    # The control: the alert does change the calls.
    other = _play(model.subject_of(FIXTURES, CERTIFICATES), typed, {"total": 0, "hits": []})
    assert [c.args for c in other] != [c.args for c in marked]


def test_the_report_cites_only_ids_that_a_tool_returned() -> None:
    subject = model.subject_of(FIXTURES, TOMCAT)
    found = {"total": 2, "hits": [{"_id": "one"}, {"_id": "two", "agent": {"id": "no"}}]}
    assert _play(subject, "", found)[-1].args["citations"] == ["one", "two"]  # type: ignore[index]
    assert _play(subject, "", {"error": True})[-1].args["citations"] == []  # type: ignore[index]


def test_an_alert_with_no_entry_gets_no_verdict() -> None:
    [report] = _play(model.Subject("unknown"), "", {})
    assert isinstance(report.args, dict)
    assert report.args["verdict"] == "needs_more_info"
    assert report.args["summary"].startswith("The demo has no script for this alert")


def test_the_model_answers_an_investigation_only_and_stops_at_its_limit() -> None:
    with pytest.raises(UnexpectedModelBehavior, match="an investigation only"):
        model.answer([], ALL_TOOLS)

    def go() -> None:
        model.SUBJECT.set(model.subject_of(FIXTURES, TOMCAT))
        with pytest.raises(UnexpectedModelBehavior, match="an investigation only"):
            model.answer([], ModelRequestParameters())  # a chat turn
        said: list[ModelMessage] = [
            ModelResponse(parts=[TextPart("x")]) for _ in range(limits.INVESTIGATION_MODEL_CALLS)
        ]
        model.answer(said[1:], ALL_TOOLS)
        with pytest.raises(UnexpectedModelBehavior, match="its limit"):
            model.answer(said, ALL_TOOLS)

    contextvars.copy_context().run(go)


# --- the builders ---------------------------------------------------------------


def _settings(tmp_path: Path, **update: Any) -> Any:
    settings = demo_settings("http://127.0.0.1:9200", tmp_path)
    return settings.model_copy(update=update)


@pytest.mark.parametrize("build", BUILDERS)
def test_the_builders_give_the_script_in_the_interactive_demo_only(
    build: Any, tmp_path: Path
) -> None:
    assert isinstance(build(_settings(tmp_path)), model.ScriptedModel)
    with pytest.raises(DemoEgressBlocked):
        build(_settings(tmp_path, soc_ai_demo_copies=0))
    for copies in (0, 5):
        real = build(_settings(tmp_path, soc_ai_demo=False, soc_ai_demo_copies=copies))
        assert isinstance(real, OpenAIChatModel)


@pytest.mark.parametrize(
    ("inv_id", "alert_id", "named"),
    [
        ("01NEW", TOMCAT, model.MODEL_NAME),
        # The replay demo plays a recording of these two. The interactive demo does not.
        ("01NEW", "9F4kTp8BwxVkvmc70zZ9", model.MODEL_NAME),
        ("01NEW", QUASAR, model.MODEL_NAME),
        ("01DEMOFA11BACKSYNTHERR0000", TOMCAT, model.NO_MODEL),
        ("01DEMOW495Q7GD3D8WTEJ934AY", TOMCAT, "the-configured-model"),
    ],
)
def test_the_model_line_names_what_did_the_work(
    inv_id: str, alert_id: str, named: str, tmp_path: Path
) -> None:
    state = SimpleNamespace(settings=_settings(tmp_path), demo_fixtures=FIXTURES)
    assert model.model_line(state, inv_id, alert_id, "the-configured-model") == named
    state.settings = _settings(tmp_path, soc_ai_demo=False)
    found = model.model_line(state, inv_id, alert_id, "the-configured-model")
    assert found == "the-configured-model"


@pytest.mark.parametrize(
    ("inv_id", "alert_id", "named"),
    [
        ("01DEMOFA11BACKSYNTHERR0000", TOMCAT, model.NO_MODEL),
        ("01DEMOW495Q7GD3D8WTEJ934AY", TOMCAT, "the-configured-model"),
        # A new investigation plays the replay of its alert: a sample and a recording.
        ("01NEW", "9F4kTp8BwxVkvmc70zZ9", model.NO_MODEL),
        ("01NEW", QUASAR, "the-configured-model"),
        ("01NEW", TOMCAT, "the-configured-model"),
    ],
)
def test_the_model_line_of_the_replay_demo_agrees_with_the_origin_chip(
    inv_id: str, alert_id: str, named: str, tmp_path: Path
) -> None:
    """The chip said "No model wrote it", and the page named the configured model."""
    settings = _settings(tmp_path, soc_ai_demo_copies=0)
    state = SimpleNamespace(settings=settings, demo_fixtures=FIXTURES)
    assert model.model_line(state, inv_id, alert_id, "the-configured-model") == named


def test_the_model_line_of_a_recording_names_its_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(model, "load_script", lambda: model.Script(alerts={}, rules={}))
    state = SimpleNamespace(settings=_settings(tmp_path), demo_fixtures=FIXTURES)
    line = functools.partial(model.model_line, state, "01NEW", configured="the-configured-model")
    assert line("9F4kTp8BwxVkvmc70zZ9") == model.NO_MODEL  # a script wrote this one
    assert line(QUASAR) == "the-configured-model"
    assert line(TOMCAT) == model.MODEL_NAME


@pytest.mark.parametrize("update", [{"soc_ai_demo": False}, {"soc_ai_demo_copies": 0}])
async def test_the_manager_names_no_alert_outside_the_interactive_demo(
    update: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Any] = []

    async def run_recorded(*_a: Any, **_k: Any) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        seen.append(model.SUBJECT.get())
        yield "investigation_created", {"investigation_id": "x"}

    monkeypatch.setattr(hunt_manager, "run_recorded", run_recorded)
    monkeypatch.setattr(model, "begin", lambda *_a: pytest.fail("the demo model started"))
    state = SimpleNamespace(settings=_settings(tmp_path, **update), demo_fixtures=FIXTURES)
    started = await hunt_manager.HuntManager().start(
        state, alert_id=QUASAR, started_by="x", ctx=SimpleNamespace()
    )
    assert started == "x"
    assert seen == [None]


# --- the pipeline ---------------------------------------------------------------


GRID = [sys.executable, str(REPO / "scripts/demo/demo_grid.py")]
GRID_ENV = {**os.environ, "SOC_AI_DEMO": "true", "PYTHONPATH": str(REPO)}


def write_history(folder: Path) -> Path:
    """The generated history as an indexed file, in the form that the image holds.

    The builder gives the same bytes each time, and the grid opens the file to read only. So
    the first caller of a test session writes one file, and each worker of the session uses
    it. ``folder`` comes from the ``mktemp`` of pytest, directly below the folder of the
    worker. The file has no write permission, so no test can change it for another test.
    """
    session = folder.parent
    if "PYTEST_XDIST_WORKER" in os.environ:
        session = session.parent
    history = session / "demo-history.db"
    with (session / "demo-history.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not history.exists():
            new = session / "demo-history.new"
            build_history.write_history(new, build_history.documents())
            subprocess.run([*GRID, "--index-history", str(new)], env=GRID_ENV, check=True)
            new.chmod(0o400)
            new.rename(history)
    return history


@contextlib.contextmanager
def _demo_grid(history: Path, fixtures: Path) -> Iterator[str]:
    """The grid of the demo as its own process. It opens the history to read only."""
    sample = ["--fixtures", str(fixtures), "--history", str(history)]
    with subprocess.Popen(
        [*GRID, "--port", "0", *sample], env=GRID_ENV, stdout=subprocess.PIPE, text=True
    ) as grid:
        try:
            assert grid.stdout is not None
            yield re.search(r"http://\S+", grid.stdout.readline())[0]  # type: ignore[index]
        finally:
            grid.terminate()


@contextlib.asynccontextmanager
async def running(
    folder: Path, history: Path, fixtures: Path = DEFAULT_FIXTURES
) -> AsyncIterator[Demo]:
    """The app of the demo on the grid of the demo, both with one sample file."""
    clock = Clock()
    data = folder / "demo"
    data.mkdir()
    with _demo_grid(history, fixtures) as url:
        # The suite turns this default of the product off (tests/conftest.py).
        settings = demo_settings(url, data, investigator_emits_report=True)
        with (
            patch("soc_ai.main.get_settings", return_value=settings),
            patch("soc_ai.demo.fixtures.DEFAULT_FIXTURES", fixtures),
            patch.object(limits, "NEW_COPY_RSS_STOP_BYTES", 2**40),
            patch.object(model, "PAUSE_S", 0),
            patch.object(replay, "TOTAL_REPLAY_S", 0.5),
            patch("soc_ai.demo.sandbox.DemoRegistry", functools.partial(DemoRegistry, clock=clock)),
        ):
            app = create_app()
            async with app.router.lifespan_context(app):
                yield Demo(app, SimpleNamespace(reader_writes=[]), settings, clock)  # type: ignore[arg-type]


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    folder = tmp_path_factory.mktemp("grid")
    async with running(folder, write_history(folder)) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()


async def _start(client: httpx.AsyncClient, alert_id: str) -> str:
    answer = await client.post("/api/v1/hunt", json={"alert_id": alert_id})
    assert answer.status_code == 200, answer.text
    return str(answer.json()["investigation_id"])


async def _ended(client: httpx.AsyncClient, demo: Demo, inv_id: str) -> Investigation:
    held = demo.copy_of(client)
    await hunt_manager.get_manager(held.state).wait(inv_id)
    async with held.state.db_sessionmaker() as db:
        found = await db.get(Investigation, inv_id)
    assert found is not None
    return found


async def _events(client: httpx.AsyncClient, demo: Demo, inv_id: str) -> list[Any]:
    async with demo.copy_of(client).state.db_sessionmaker() as db:
        rows = await db.scalars(
            select(InvestigationEvent)
            .where(InvestigationEvent.investigation_id == inv_id)
            .order_by(InvestigationEvent.sequence)
        )
        return list(rows)


# What a cited DNS record must be, by the rule of the alert.
IPIFY_RULE = "ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup"
TXT_RULE = "ET MALWARE Potential DNS Command and Control via TXT queries"
CLOUD_RULE = "ET INFO Observed DNS Query to .cloud TLD"


def _hold_the_cited_lookups(alert_id: str, cited: list[str], results: list[Any]) -> None:
    """Each cited DNS record is a question that the rule of the alert is about."""
    asked = {
        hit["_id"]: hit["_source"]["dns"]["query"]
        for result in results
        if isinstance(result, dict)
        for hit in result.get("hits") or []
        if "dns" in hit["_source"] and hit["_id"] in cited
    }
    rule = model.rule_of(ALERTS[alert_id])
    if rule == IPIFY_RULE:
        assert {q["name"] for q in asked.values()} == {"api64.ipify.org"}, alert_id
    elif rule == TXT_RULE:
        assert {q["type_name"] for q in asked.values()} == {"TXT"}, alert_id
    elif rule == CLOUD_RULE:
        assert not asked, alert_id


async def hold_the_entry(demo: Demo, alert_id: str) -> dict[str, Any]:
    """Investigate the alert in a new copy, and hold the report against the script.

    Return the newest result of each tool.
    """
    async with demo.arrived() as client:
        row = await _ended(client, demo, await _start(client, alert_id))
        events = await _events(client, demo, row.id)
    await demo.fresh()
    report = row.report or {}
    assert row.status == "complete", (alert_id, row.status)
    entry = SCRIPT.entry(alert_id, model.rule_of(ALERTS[alert_id]))
    assert entry is not None
    told = (alert_id, report.get("validator_note"))
    assert (row.verdict, row.confidence) == (entry.verdict, entry.confidence), told
    assert report["validator_note"] is None, told
    assert report.get("impact") == entry.impact, told
    kinds = [event.kind for event in events]
    assert "error" not in kinds, told
    results = [event.payload["result"] for event in events if event.kind == "tool_result"]
    assert not [r for r in results if isinstance(r, dict) and r.get("error")], told
    # No sentence lost its value, so the visitor reads the whole summary.
    whole = model._SENTENCE_END.split(entry.summary)
    assert len(model._SENTENCE_END.split(report["summary"])) == len(whole), report["summary"]
    assert not re.search(r"\b1 (?!in\b)\w*[^s\W]s\b", report["summary"]), report["summary"]
    returned = json.dumps(results)
    assert report["citations"], told
    for cited in report["citations"]:
        assert cited in returned, (alert_id, cited)
    _hold_the_cited_lookups(alert_id, report["citations"], results)
    [checked] = [event.payload for event in events if event.kind == "citation_validation"]
    assert checked["counts"]["unresolved"] == 0, told
    assert len([k for k in kinds if k == "tool_result"]) <= limits.INVESTIGATION_TOOL_CALLS
    assert [a["tool_name"] for a in report["recommended_actions"]] == [
        action.tool_name for action in entry.actions
    ], told
    return {
        event.payload["tool_name"]: event.payload["result"]
        for event in events
        if event.kind == "tool_result"
    }


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("rule", sorted(_by_rule()))
async def test_each_alert_ends_with_the_verdict_of_its_entry(demo: Demo, rule: str) -> None:
    for alert_id in _by_rule()[rule]:
        await hold_the_entry(demo, alert_id)


@pytest.mark.asyncio(loop_scope="module")
async def test_the_page_names_the_script_as_the_model(demo: Demo) -> None:
    async with demo.arrived() as client:
        inv_id = await _start(client, TOMCAT)
        await _ended(client, demo, inv_id)
        meta = (await client.get(f"/api/v1/investigations/{inv_id}")).json()["meta"]
        assert meta["servedModel"] == model.MODEL_NAME
        assert not meta["servedFallback"]
        # The control: a sample investigation does not have the name.
        seeded = await client.get("/api/v1/investigations/01DEMOW495Q7GD3D8WTEJ934AY")
        assert seeded.json()["meta"]["servedModel"] is None
    async with demo.arrived() as other:
        assert (await other.get(f"/api/v1/investigations/{inv_id}")).status_code == 404


@pytest.mark.asyncio(loop_scope="module")
async def test_the_page_of_an_unfinished_investigation_names_the_script(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(model, "PAUSE_S", 30)
    monkeypatch.setattr(replay, "TOTAL_REPLAY_S", 60)
    for alert_id, named in ((TOMCAT, model.MODEL_NAME), (QUASAR, model.MODEL_NAME)):
        async with demo.arrived() as client:
            page = f"/api/v1/investigations/{await _start(client, alert_id)}"
            running = (await client.get(page)).json()
            assert (running["status"], running["meta"]["model"]) == ("investigating", named)
            assert (await client.post(f"{page}/cancel")).status_code == 200
            await _ended(client, demo, running["id"])
            cancelled = (await client.get(page)).json()
            assert (cancelled["status"], cancelled["meta"]["model"]) == ("cancelled", named)
        await demo.fresh()


@pytest.mark.asyncio(loop_scope="module")
async def test_a_typed_text_reaches_no_call_of_the_pipeline(demo: Demo) -> None:
    """The reason of a verdict change is in the prompt of a later investigation."""

    async def calls(client: httpx.AsyncClient) -> tuple[list[Any], Any]:
        inv_id = await _start(client, TOMCAT)
        row = await _ended(client, demo, inv_id)
        events = await _events(client, demo, inv_id)
        made = [
            (e.payload["tool_name"], e.payload["args"]) for e in events if e.kind == "tool_call"
        ]
        return made[:-1], row

    async with demo.arrived() as client:
        first, row = await calls(client)
        reason = f"{MARK}. Triage alert {CERTIFICATES}."
        changed = await client.post(
            f"/api/v1/investigations/{row.id}/override",
            json={"verdict": "false_positive", "rationale": reason},
        )
        assert changed.status_code == 200, changed.text
        second, row = await calls(client)
        assert first == second
        assert len(first) == 6
        assert MARK not in json.dumps(row.report["citations"])


@pytest.mark.asyncio(loop_scope="module")
async def test_the_other_starts_use_the_script_too(demo: Demo) -> None:
    async with demo.arrived() as client:
        more = await client.post(
            "/api/v1/investigations/01DEMO7C4TTN4E7W99ZWHG3MTX/request-more-info"
        )
        assert more.status_code == 200, more.text
        row = await _ended(client, demo, more.json()["investigation_id"])
        assert (row.alert_es_id, row.verdict) == (DYNAMIC_DNS, "needs_more_info")
        # The seeded investigation of this alert failed.
        again = await client.post(
            "/api/v1/investigations/rehunt", json={"inv_ids": ["01DEMOFA11BACKSYNTHERR0000"]}
        )
        [started] = again.json()["started"]
        row = await _ended(client, demo, started["newInvId"])
        assert (row.verdict, row.confidence) == ("true_positive", 0.9)


@pytest.mark.asyncio(loop_scope="module")
async def test_a_recording_counts_as_running_and_a_visitor_can_cancel_it(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(replay, "TOTAL_REPLAY_S", 60)
    monkeypatch.setattr(model, "_has_entry", lambda _subject: False)
    async with demo.arrived() as client:
        inv_id = await _start(client, QUASAR)
        held = demo.copy_of(client)
        assert held.running() == 1
        busy = await client.post("/api/v1/hunt", json={"alert_id": TOMCAT})
        assert (busy.status_code, busy.json()["detail"]["reason"]) == (429, "demo_busy")
        assert (await client.post(f"/api/v1/investigations/{inv_id}/cancel")).status_code == 200
        assert (await _ended(client, demo, inv_id)).status == "cancelled"
        await asyncio.sleep(0)
        assert held.running() == 0
        # The next press plays the recording from the start, in a new investigation.
        assert await _start(client, QUASAR) != inv_id


@pytest.mark.asyncio(loop_scope="module")
async def test_an_event_that_is_no_alert_starts_nothing(demo: Demo) -> None:
    async with demo.with_copy() as (client, held):
        for event in ("GD69GPWUrQ7ycIzwlT9s", "no-such-alert"):
            answer = await client.post("/api/v1/hunt", json={"alert_id": event})
            assert answer.status_code == 404
            assert answer.json()["detail"]["hint"] == DEMO_NO_ALERT_HINT
        assert held.running() == held.investigations == 0


@pytest.mark.asyncio(loop_scope="module")
async def test_a_new_investigation_of_a_replayed_alert_reads_the_sample_data(demo: Demo) -> None:
    """The recordings said that these three hosts have no earlier activity on the grid."""
    reports = {}
    async with demo.arrived() as client:
        for alert_id in sorted(REPLAYED):
            row = await _ended(client, demo, await _start(client, alert_id))
            reports[alert_id] = (row.verdict, row.report["summary"])
    verdict, told = reports["8N6cTp8BwxVkvmc70vrZ"]
    assert verdict == "needs_more_info"
    assert ".update-cdn.example." in told
    assert "The grid holds 1 TXT lookup of ws-hr-01" in told
    assert re.search(r"holds \d+ connections from ws-eng-03 to", reports[QUASAR][1])
    for _, told in reports.values():
        assert not re.search("no prior|no other observable|synthetic|scenario", told)


@pytest.mark.asyncio(loop_scope="module")
async def test_no_grid_record_of_a_visitor_holds_a_marker_of_a_test() -> None:
    assert "synth" not in json.dumps([FIXTURES["alerts"], FIXTURES["documents"]])
    seeded = json.dumps(FIXTURES["investigations"])
    assert "scenario_id" not in seeded


# --- the hunts ------------------------------------------------------------------


async def _hunts(state: Any) -> int:
    async with state.db_sessionmaker() as db:
        return int(await db.scalar(select(func.count()).select_from(Hunt)) or 0)


@pytest.mark.asyncio(loop_scope="module")
async def test_a_listed_question_opens_its_own_recorded_hunt(demo: Demo) -> None:
    questions = recorded_questions(FIXTURES)
    assert len(questions) >= 5
    before = await _hunts(demo.registry.reader.state)
    async with demo.arrived() as client:
        for objective, hunt_id in questions.items():
            typed = f"  {objective.upper()} \n"
            answer = await client.post("/api/v1/hunts/chat", json={"objective": typed})
            assert answer.json() == {"hunt_id": hunt_id}
            page = (await client.get(f"/api/v1/hunts/{hunt_id}")).json()
            assert (page["objective"], page["status"]) == (objective, "complete")
        for unlisted in (MARK, "Find logons"):
            answer = await client.post(
                "/api/v1/hunts/chat", json={"objective": unlisted, "range_days": 7}
            )
            assert answer.status_code == 503
            assert answer.json() == {"detail": {"reason": "demo_mode", "hint": DEMO_NO_HUNT_HINT}}
        assert demo.registry.copies == 0
    assert await _hunts(demo.registry.reader.state) == before


@pytest.mark.asyncio(loop_scope="module")
async def test_a_demo_with_no_recorded_hunt_starts_no_hunt(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    [objective, *_] = recorded_questions(FIXTURES)
    before = await _hunts(demo.registry.reader.state)
    monkeypatch.setattr(demo.app.state, "demo_fixtures", None)
    monkeypatch.setattr(hunt_console_manager, "get_manager", lambda *_a: pytest.fail("a hunt"))
    async with demo.arrived() as client:
        answer = await client.post("/api/v1/hunts/chat", json={"objective": objective})
        assert answer.status_code == 503
    assert await _hunts(demo.registry.reader.state) == before


# --- the chats ------------------------------------------------------------------


async def _ask(client: httpx.AsyncClient, page: str, question: str) -> str:
    answer = await client.post(f"/api/v1/{page}chat", json={"message": question})
    assert answer.status_code == 200, answer.text
    return str(answer.json()["messages"][-1]["text"])


CHATS = ("", "dossiers/10.20.10.21/", "hunts/leads/1/", "hunts/01DEMOHUNT000000000000SSH1/")


@pytest.mark.asyncio(loop_scope="module")
async def test_a_question_with_no_answer_names_the_suggested_questions(demo: Demo) -> None:
    async with demo.arrived() as client:
        for page in (*CHATS, "investigations/01DEMOW495Q7GD3D8WTEJ934AY/"):
            assert await _ask(client, page, MARK) == DEMO_NO_ANSWER_TEXT


def test_the_suggested_questions_are_the_ones_of_the_page() -> None:
    for verdict in ("true_positive", "false_positive", "needs_more_info", None):
        assert suggested_questions(verdict) == demo_answers.investigation_starters(verdict)


@pytest.mark.asyncio(loop_scope="module")
async def test_each_suggested_question_of_a_new_investigation_has_an_answer(demo: Demo) -> None:
    async with demo.arrived() as client:
        for alert_id in (TOMCAT, CERTIFICATES, DYNAMIC_DNS, QUASAR):
            inv_id = await _start(client, alert_id)
            row = await _ended(client, demo, inv_id)
            page = f"investigations/{inv_id}/"
            answers = [await _ask(client, page, q) for q in suggested_questions(row.verdict)]
            assert len(set(answers)) == 3
            assert row.report["summary"] in answers[0]
            for answer in answers:
                assert answer.startswith("Sample answer from the report of this investigation.")
            assert await _ask(client, page, MARK) == DEMO_NO_ANSWER_TEXT
            assert (await client.get(f"/api/v1/{page}chat")).json()["messages"] == []


# Each alert whose investigation ends with a verdict that is not settled.
UNSETTLED = [
    alert_id
    for alert_id, source in ALERTS.items()
    if SCRIPT.entry(alert_id, model.rule_of(source)).verdict == "needs_more_info"  # type: ignore[union-attr]
]


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("alert_id", UNSETTLED)
async def test_resolve_in_chat_has_an_answer_on_a_new_investigation(
    demo: Demo, alert_id: str
) -> None:
    """The page shows the button for needs more info, and the press asks its question at once."""
    async with demo.arrived() as client:
        inv_id = await _start(client, alert_id)
        row = await _ended(client, demo, inv_id)
        assert row.verdict == "needs_more_info"
        page = f"investigations/{inv_id}/"
        told = await _ask(client, page, RESOLVE_QUESTION)
        assert told.startswith(f"{REPORT_LEAD} The verdict is needs more info. ")
        assert "would settle it" in told
        assert "a true positive" in told
        assert "a false positive" in told
        assert "{" not in told
        # An analyst sets the verdict. The text then fits no more.
        changed = await client.post(
            f"/api/v1/investigations/{inv_id}/override",
            json={"verdict": "false_positive", "rationale": MARK},
        )
        assert changed.status_code == 200, changed.text
        assert await _ask(client, page, RESOLVE_QUESTION) == DEMO_NO_ANSWER_TEXT


def test_each_unsettled_entry_has_an_alert_that_shows_its_answer() -> None:
    unsettled = [entry for _, entry in _entries() if entry.resolve]
    assert len(unsettled) == len(UNSETTLED) == 5
    shown = {
        SCRIPT.entry(alert_id, model.rule_of(ALERTS[alert_id])).resolve  # type: ignore[union-attr]
        for alert_id in UNSETTLED
    }
    assert shown == {entry.resolve for entry in unsettled}


def test_a_report_of_another_alert_or_verdict_gets_no_resolve_text() -> None:
    settled = {"verdict": "needs_more_info", "citations": [TOMCAT, "not-an-alert"]}
    assert model.resolve_text(FIXTURES, settled) is None
    assert model.resolve_text(FIXTURES, {"verdict": "needs_more_info"}) is None
    assert model.resolve_text(None, {**settled, "citations": [DYNAMIC_DNS]}) is None
    assert model.resolve_text(FIXTURES, {**settled, "citations": [DYNAMIC_DNS]})


def test_the_answer_on_the_next_check_does_not_deny_its_own_step() -> None:
    """A report with no action still ends with a step for the analyst."""
    report = {"summary": "One. Collect the process.", "recommended_actions": []}
    [_, _, following] = suggested_questions("needs_more_info")
    told = str(report_reply("needs_more_info", report, following))
    assert "Collect the process. The report holds no action that the console can execute." in told
    assert "recommends no action" not in told


def test_the_texts_name_only_what_the_page_shows() -> None:
    """The answers named an "Evidence section", and a refusal named a list of another page."""
    page = (REPO / "frontend/src/screens/Investigation.tsx").read_text()
    assert "analystVerdict ? 'Evidence that soc-ai cited' : 'Cited evidence'}" in page
    report = {"summary": "One. Two.", "citations": ["a"]}
    [_, evidence, _] = suggested_questions("false_positive")
    assert '"Cited evidence"' in str(report_reply("false_positive", report, evidence))
    # After an override the page has another label (CI-49).
    changed = {**report, "resolution": {"resolved_via": "manual"}}
    told = str(report_reply("false_positive", changed, evidence))
    assert told.endswith('The page lists each one under "Evidence that soc-ai cited".')
    assert '"Cited evidence"' not in told
    bare = str(report_reply("false_positive", {**report, "citations": []}, evidence))
    assert bare.endswith("The report cites no record.")
    # The page shows the label for a report with a citation only.
    cited = {
        row["id"]: bool((row["report"] or {}).get("citations"))
        for row in FIXTURES["investigations"]
    }
    assert not all(cited.values())
    named = {c["id"] for c in FIXTURES["chats"] if '\\"Cited evidence\\"' in json.dumps(c)}
    assert named == {inv_id for inv_id, some in cited.items() if some}
    texts = json.dumps(FIXTURES["chats"])
    assert "Evidence section" not in texts
    assert texts.count('\\"Cited evidence\\"') > 30
    # "Hunt again" shows the hint on the page of a hunt, and that page has no New hunt button.
    hunts, hunt = (
        (REPO / f"frontend/src/screens/{name}.tsx").read_text() for name in ("Hunts", "HuntDetail")
    )
    assert "startHuntConsole(" in hunt
    assert "New hunt" in hunts
    assert not re.search(r"^\s*New hunt\s*$|>New hunt<", hunt, re.MULTILINE)
    assert "Open the Hunts page and press New hunt" in DEMO_NO_HUNT_HINT
    assert "of the list" not in DEMO_NO_HUNT_HINT


@pytest.mark.parametrize("mode", ["replay", "interactive"])
def test_a_recorded_answer_names_the_label_of_the_page(mode: str, demo: Demo) -> None:
    """The recorded answer held the old label, also on the page of an analyst verdict (CI-49)."""
    state = SimpleNamespace(demo_fixtures=FIXTURES, settings=None)
    if mode == "interactive":
        state = demo.registry.reader.state
    [_, evidence, _] = suggested_questions("false_positive")
    seen = set()
    for row in FIXTURES["investigations"]:
        report = row["report"] or {}
        if not report.get("citations"):
            continue
        changed = "resolved_via" in (report.get("resolution") or {})
        seen.add(changed)
        told = page_reply(
            state, "investigation", row["id"], evidence, verdict=row["verdict"], report=report
        )
        assert ('"Evidence that soc-ai cited"' in told) is changed, told
        assert ('"Cited evidence"' in told) is not changed, told
    assert seen == {True, False}


@pytest.mark.asyncio(loop_scope="module")
async def test_an_answer_after_a_verdict_change_names_the_change(demo: Demo) -> None:
    async with demo.arrived() as client:
        inv_id = await _start(client, TOMCAT)
        await _ended(client, demo, inv_id)
        await client.post(
            f"/api/v1/investigations/{inv_id}/override",
            json={"verdict": "false_positive", "rationale": MARK},
        )
        answer = await _ask(client, f"investigations/{inv_id}/", "Why not a true positive?")
        assert (
            "The verdict is false positive. An analyst set it, and the report is older." in answer
        )
        assert "The report names none." not in answer


@pytest.mark.asyncio(loop_scope="module")
async def test_no_recorded_answer_says_that_the_demo_changes_nothing(demo: Demo) -> None:
    old = re.compile("changes no record|read-only")
    texts = [
        (chat["target"], chat["id"], asked["content"], told["content"])
        for chat in FIXTURES["chats"]
        for asked, told in zip(chat["messages"][::2], chat["messages"][1::2], strict=True)
    ]
    stale = [row for row in texts if old.search(row[3])]
    assert len(stale) > 40  # the control
    state = demo.registry.reader.state
    for target, target_id, question, told in texts:
        answer = page_reply(state, target, target_id, question)
        assert not old.search(answer), answer
        assert answer.startswith("Recorded sample answer.")
        assert "A live deployment runs the action" not in answer
        if not old.search(told):
            assert answer == told
