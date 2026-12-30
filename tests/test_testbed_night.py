"""The option --night of scripts/testbed/start.sh: a copy that works alone for some hours.

The feed adds alerts to the fake grid at a stated rate, and three switches of the
product are on. The plan and the feed run here with a clock of the test. One copy of
the real app shows the whole path.
"""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from tests.ports import port_block
from tests.test_testbed_grid import _call as _grid_call
from tests.test_testbed_grid import _process as _grid_process
from tests.test_testbed_seed_colleague import _load
from tests.test_testbed_start import BARE, REPO, Copy, _call, _mode, _pids, _run, _state, _tree
from tests.test_testbed_watch import assert_no_way_out, seen, watch

SEED = 20261224
SWITCHES = {
    "auto_ack_fp_enabled": True,
    "hunt_schedules_enabled": True,
    "auto_triage_schedule_enabled": True,
    "auto_triage_min_severity": "low",
}


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "repo")


@pytest.fixture(scope="module")
def night() -> ModuleType:
    return _load("night")


# --- the refusals -------------------------------------------------------------


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "08", "x", "25", "1 2"])
def test_hours_of_another_form_are_refused(tree: Path, value: str) -> None:
    result = _run(tree, "start", "--data-dir", str(tree / "data"), "--night", value)

    assert result.returncode == 2
    assert "--night must be a whole number from 1 to 24" in result.stderr
    assert not (tree / "data").exists()


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "012", "x", "601"])
def test_a_rate_of_another_form_is_refused(tree: Path, value: str) -> None:
    given = ("--data-dir", str(tree / "data"), "--night", "1", "--night-rate", value)
    result = _run(tree, "start", *given)

    assert result.returncode == 2
    assert "--night-rate must be a whole number from 1 to 600" in result.stderr
    assert not (tree / "data").exists()


@pytest.mark.parametrize(
    ("options", "words"),
    [
        (("--night-rate", "60"), "--night-rate needs --night"),
        (("--night", "1", "--reuse"), "keeps the choices of the first start"),
        (("--night", "1", "--grid-url", "http://127.0.0.1:9"), "--night does not go with"),
        (("--night", "1", "--model-url", "http://127.0.0.1:9"), "--night does not go with"),
    ],
)
def test_a_pair_of_options_that_cannot_work_is_refused(
    tree: Path, options: tuple[str, ...], words: str
) -> None:
    result = _run(tree, "start", "--data-dir", str(tree / "data"), *options)

    assert result.returncode == 2
    assert words in result.stderr
    assert not (tree / "data").exists()


def test_only_start_takes_the_options(tree: Path) -> None:
    for command in ("stop", "status"):
        for option in ("--night", "--night-rate"):
            result = _run(tree, command, "--data-dir", str(tree / "data"), option, "1")
            assert result.returncode == 2
            assert f"{command} takes no {option}" in result.stderr


@pytest.mark.parametrize("word", ["1", "true", "YES", "on"])
def test_the_option_is_refused_in_the_public_demo(tree: Path, word: str) -> None:
    given = ("--data-dir", str(tree / "data"), "--night", "1")
    result = _run(tree, "start", *given, SOC_AI_DEMO=word)

    assert result.returncode == 2
    assert "SOC_AI_DEMO is on" in result.stderr
    assert "--night" in result.stderr
    assert not (tree / "data").exists()


def _tool(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REPO / "scripts" / "testbed" / "night.py"), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _commands(folder: Path, address: str) -> dict[str, list[str]]:
    none = str(folder / "none")
    return {
        "plan": ["plan", "--hours", "1", "--rate", "12", "--out", none, "--script-out", none],
        "switch": ["switch", "--base", address, "--file", none, "--store", none],
        "feed": ["feed", "--grid", address, "--plan", none],
    }


@pytest.mark.parametrize("command", ["plan", "switch", "feed"])
def test_each_command_of_the_tool_refuses_the_demo(tmp_path: Path, command: str) -> None:
    done = _tool(*_commands(tmp_path, "http://127.0.0.1:9")[command], SOC_AI_DEMO="true")
    assert done.returncode == 2
    assert "SOC_AI_DEMO is on" in done.stderr
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("command", ["switch", "feed"])
def test_the_tool_refuses_a_remote_address(tmp_path: Path, command: str) -> None:
    done = _tool(*_commands(tmp_path, "http://192.0.2.53:9200")[command])
    assert done.returncode == 2
    assert "not on this machine" in done.stderr


def test_the_feed_refuses_another_grid(tmp_path: Path) -> None:
    done = _tool(*_commands(tmp_path, "http://127.0.0.1:9")["feed"])
    assert done.returncode == 2
    assert "not a fake grid" in done.stderr


# --- the plan -----------------------------------------------------------------


@pytest.mark.parametrize("rate", [1, 7, 12, 60])
def test_each_hour_gets_the_stated_number_of_alerts(night: ModuleType, rate: int) -> None:
    arrivals = night.make_plan(seed=SEED, hours=3, rate=rate)["arrivals"]

    hours = Counter(int(a["after_s"] // 3600) for a in arrivals)
    assert hours == {0: rate, 1: rate, 2: rate}
    assert [a["after_s"] for a in arrivals] == sorted(a["after_s"] for a in arrivals)


def test_one_seed_gives_the_same_arrivals(night: ModuleType) -> None:
    one = night.make_plan(seed=SEED, hours=2, rate=12)
    assert night.make_plan(seed=SEED, hours=2, rate=12) == one
    other = night.make_plan(seed=SEED + 1, hours=2, rate=12)
    assert other["arrivals"] != one["arrivals"]
    ids = [d["_id"] for a in one["arrivals"] for d in a["documents"]]
    assert len(set(ids)) == len(ids)


@pytest.mark.parametrize(("hours", "rate"), [(24, 12), (2, 600)])
def test_each_alert_has_its_own_network_session(night: ModuleType, hours: int, rate: int) -> None:
    """Two alerts of one session would show two connections in each of them."""
    arrivals = night.make_plan(seed=SEED, hours=hours, rate=rate)["arrivals"]
    flows = {a["documents"][-1]["_source"]["network"]["community_id"] for a in arrivals}
    assert len(flows) == len(arrivals) == hours * rate


def test_each_twelve_alerts_mix_threats_routine_known_and_new_rules(night: ModuleType) -> None:
    arrivals = night.make_plan(seed=SEED, hours=4, rate=12)["arrivals"]
    history = (REPO / "scripts" / "testbed" / "seed_history.py").read_text()
    demo = (REPO / "soc_ai" / "demo" / "fixtures.json").read_text()

    for start in range(0, len(arrivals), 12):
        deck = arrivals[start : start + 12]
        assert Counter(a["truth"] for a in deck) == {"routine": 10, "threat": 2}
        known = {a["rule"] for a in deck if a["rule"] in history or a["rule"] in demo}
        new = {a["rule"] for a in deck} - known
        assert len(known) >= 6
        assert len(new) >= 4
        assert {a["known"] for a in deck if a["rule"] in known} == {True}
        assert {a["known"] for a in deck if a["rule"] in new} == {False}


def test_an_alert_has_the_shape_of_the_other_alerts_and_no_answer(night: ModuleType) -> None:
    seeder = _load("seed_history")
    model = seeder.build(seed=1, anchor=datetime(2026, 12, 24, 17, tzinfo=UTC)).fixture["alerts"][0]
    for arrival in night.make_plan(seed=SEED, hours=4, rate=12)["arrivals"]:
        *records, alert = arrival["documents"]
        source = alert["_source"]
        assert alert["_index"] == model["_index"]
        assert set(source) | {"@timestamp"} == set(model["_source"])
        assert source["event"]["acknowledged"] is False
        message = json.loads(source["message"])
        assert message["alert"]["signature"] == source["rule"]["name"] == arrival["rule"]
        assert message["alert"]["category"] == source["rule"]["category"]
        assert records, "a record of the sensor explains the alert"
        flows = {r["_source"]["network"]["community_id"] for r in records}
        assert source["network"]["community_id"] in flows
        text = json.dumps(arrival["documents"]).lower().replace("emerging threats", "")
        for word in ("night", "truth", "routine", "threat", "verdict", "script"):
            assert word not in text


def test_the_addresses_are_test_values(night: ModuleType) -> None:
    text = json.dumps(night.make_plan(seed=SEED, hours=24, rate=12))
    found = set(re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text))
    allowed = ("10.20.", "192.0.2.", "198.51.100.", "203.0.113.")
    assert found
    assert [address for address in found if not address.startswith(allowed)] == []


def test_the_model_has_an_answer_for_each_alert(night: ModuleType, tmp_path: Path) -> None:
    plan = night.make_plan(seed=SEED, hours=2, rate=12)
    path = tmp_path / "script.json"
    path.write_text(json.dumps(night.answers_of(plan, {})))
    script = _load("mock_llm").load_script(path)

    assert set(script) == {a["id"] for a in plan["arrivals"]}
    verdicts = {a["id"]: a["truth"] for a in plan["arrivals"]}
    for alert_id, entry in script.items():
        wrong = "true_positive" if verdicts[alert_id] == "routine" else "false_positive"
        assert entry["verdict"] != wrong
    assert {e["verdict"] for e in script.values()} == {
        "true_positive",
        "false_positive",
        "needs_more_info",
    }
    assert len({e["summary"] for e in script.values()}) > len(plan["arrivals"]) // 2
    # soc-ai takes a machine name that no record holds out of a report.
    names = {m.name for m in night.seed_history.network()}
    for entry in script.values():
        assert not [n for n in names if re.search(rf"\b{re.escape(n)}\b", entry["summary"])]


def test_the_reason_of_a_threat_states_what_the_machine_did(night: ModuleType) -> None:
    """The reason of the first action is the reason of the row (P-08)."""
    found = 0
    for arrival in night.make_plan(seed=SEED, hours=4, rate=12)["arrivals"]:
        answer = arrival["answer_of_the_model"]
        for action in answer.get("recommended_actions", []):
            assert arrival["source"] in action["rationale"]
            assert arrival["destination"] in action["rationale"]
            assert "must follow" not in action["rationale"]
            found += 1
    assert found >= 4


_NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}
_COUNTED = "connection|session|request|lookup|machine"
_CLAIM = re.compile(rf"(?<![\w.-])({'|'.join(_NUMBERS)}|\d+) (?:[\w-]+ ){{0,3}}?({_COUNTED})s?\b")
# Words that say more than one, with no number. A later answer must state a number.
_MANY = re.compile(
    r"\b(same|again|repeat\w*|interval\w*|regular\w*|periodic\w*|often|always|usual\w*|daily|every"
    r"|each|many|several|multiple|some|other|more|keeps?|days|hours|ports|files|records"
    rf"|(?:{_COUNTED})s)\b"
)


def _wrong_counts(answer: str, records: list[dict[str, Any]]) -> list[str]:
    """What an answer says about counts and the records of its alert do not show."""
    sets = Counter(r["event"]["dataset"] for r in records)
    held = {
        "connection": sets["zeek.conn"],
        "session": sets["zeek.conn"],
        "request": sets["zeek.http"],
        "lookup": sets["zeek.dns"],
        "machine": len({r["destination"]["ip"] for r in records}),
    }
    claims = _CLAIM.findall(answer)
    wrong = [
        f"{number} {noun}, and the grid holds {held[noun]}"
        for number, noun in claims
        if (_NUMBERS.get(number) or int(number)) != held[noun]
    ]
    wrong += [f"the word {found[0]}" for found in _MANY.finditer(answer)]
    return wrong if claims else [*wrong, "no count"]


def test_an_answer_claims_no_more_than_the_grid_holds(night: ModuleType) -> None:
    """Each type of alert, against the records that the real fake grid returns for it."""
    arrivals = night.make_plan(seed=SEED, hours=24, rate=12)["arrivals"]
    rules = {rule.name for rule in (*night.ROUTINE, *(r for row in night.THREATS for r in row))}
    assert {a["rule"] for a in arrivals} == rules
    start = time.time() - 25 * 3600
    documents = [d for a in arrivals for d in night.stamped(a["documents"], start)]
    wrong: dict[str, list[str]] = {}
    with _grid_process("--testbed") as base:
        assert night.sender(base)(documents) is True
        for arrival in arrivals:
            flow = arrival["documents"][-1]["_source"]["network"]["community_id"]
            term = {"term": {"network.community_id": flow}}
            _, found = _grid_call(f"{base}/logs-*/_search", {"size": 100, "query": term})
            rows = [h["_source"] for h in found["hits"]["hits"] if "alert" not in h["_index"]]
            assert len(rows) == len(arrival["documents"]) - 1
            if bad := _wrong_counts(arrival["answer_of_the_model"]["summary"], rows):
                wrong[arrival["rule"]] = bad
    assert wrong == {}


@pytest.mark.parametrize(
    "answer",
    [
        "ws-01 sends the same request to 192.0.2.77 at a fixed interval.",
        "ws-01 opens file sharing ports on many machines.",
        "ws-01 opens two TLS sessions with 192.0.2.77.",
        "ws-01 opens one session, and other machines use this site.",
        "ws-01 opens a control connection to 192.0.2.77.",
    ],
)
def test_the_check_of_the_counts_finds_a_false_claim(answer: str) -> None:
    """Negative control: the first two sentences are the defects of the first night."""
    record = {"event": {"dataset": "zeek.conn"}, "destination": {"ip": "192.0.2.77"}}
    assert _wrong_counts(answer, [record])
    assert _wrong_counts("ws-01 opens one TLS session with 192.0.2.77.", [record]) == []


def test_an_entry_of_the_tester_wins_over_the_night(night: ModuleType) -> None:
    plan = night.make_plan(seed=SEED, hours=1, rate=12)
    first, second = plan["arrivals"][0], plan["arrivals"][1]
    mine = {
        first["id"]: {"verdict": "needs_more_info"},
        second["rule"]: {"verdict": "true_positive"},
    }
    script = night.answers_of(plan, mine)
    assert script[first["id"]] == mine[first["id"]]
    assert script[second["rule"]] == mine[second["rule"]]
    # The model looks for the id first, so an entry of the night must not hide the rule.
    assert second["id"] not in script


# --- the feed -----------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 24, 22, tzinfo=UTC).timestamp()

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds > 0
        self.now += seconds


def test_the_feed_adds_alerts_at_the_stated_rate_and_ends(night: ModuleType) -> None:
    plan = night.make_plan(seed=SEED, hours=2, rate=12)
    clock = Clock()
    began = clock.now
    sent: list[tuple[float, list[dict[str, Any]]]] = []

    def send(documents: list[dict[str, Any]]) -> bool:
        sent.append((clock.now - began, documents))
        return True

    assert night.feed(plan, send, clock=clock.time, sleep=clock.sleep) == 24
    assert clock.now - began == pytest.approx(2 * 3600)
    assert Counter(int(at // 3600) for at, _ in sent) == {0: 12, 1: 12}
    for at, documents in sent:
        stamps = [datetime.fromisoformat(d["_source"]["@timestamp"]) for d in documents]
        assert stamps[-1].timestamp() == pytest.approx(began + at, abs=0.01)
        assert all(timedelta() <= stamps[-1] - s < timedelta(seconds=5) for s in stamps)


def test_the_feed_tries_again_and_never_passes_its_end(night: ModuleType) -> None:
    plan = night.make_plan(seed=SEED, hours=1, rate=6)
    clock = Clock()
    began = clock.now
    tries: list[float] = []

    def late(_documents: list[dict[str, Any]]) -> bool:
        tries.append(clock.now)
        return clock.now - began > 1800

    assert night.feed(plan, late, clock=clock.time, sleep=clock.sleep) == 6
    assert len(tries) > 6
    end = began + 3600
    clock = Clock()
    assert night.feed(plan, lambda _docs: False, clock=clock.time, sleep=clock.sleep) == 0
    assert clock.now == pytest.approx(end, abs=5)


def test_a_machine_that_slept_past_the_end_gets_no_late_alert(night: ModuleType) -> None:
    plan = night.make_plan(seed=SEED, hours=1, rate=6)
    clock = Clock()
    sent: list[str] = []

    def send(documents: list[dict[str, Any]]) -> bool:
        sent.append(documents[-1]["_id"])
        clock.now += 7200
        return True

    night.feed(plan, send, clock=clock.time, sleep=clock.sleep)
    assert sent == [plan["arrivals"][0]["id"]]


def test_the_grid_shows_an_arrival_and_lists_no_write(night: ModuleType) -> None:
    first, second = night.make_plan(seed=SEED, hours=1, rate=12)["arrivals"][:2]
    query = {"query": {"term": {"tags": "alert"}}}
    with _grid_process("--testbed") as base:
        before = _grid_call(f"{base}/logs-*/_count", query)[1]["count"]
        send = night.sender(base)
        documents = night.stamped(first["documents"], time.time())
        assert send(documents) is True
        assert send(documents) is True  # a second try adds nothing
        assert _grid_call(f"{base}/__arrivals")[1] == {"count": len(documents)}
        assert _grid_call(f"{base}/logs-*/_count", query)[1]["count"] == before + 1
        assert _grid_call(f"{base}/__writes")[1]["count"] == 0
        # The sensors go on while the grid gives no answer to a search.
        _grid_call(f"{base}/__degrade/down", {}, "POST")
        assert send(night.stamped(second["documents"], time.time())) is True
        _grid_call(f"{base}/__degrade/healthy", {}, "POST")
        # The reset takes back the writes of soc-ai. An arrival is none.
        _grid_call(f"{base}/__writes/reset", {}, "POST")
        assert _grid_call(f"{base}/logs-*/_count", query)[1]["count"] == before + 2


def test_the_process_of_the_feed_ends_by_itself(night: ModuleType, tmp_path: Path) -> None:
    plan = night.make_plan(seed=SEED, hours=1, rate=600)
    plan["hours"] = 12 / 3600  # one alert in six seconds
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    with _grid_process("--testbed") as base:
        done = _tool("feed", "--grid", base, "--plan", str(path))
        added = _grid_call(f"{base}/__arrivals")[1]["count"]
    assert done.returncode == 0, done.stderr
    assert "The night is over. The grid got 2 alerts." in done.stdout
    assert added == sum(len(a["documents"]) for a in plan["arrivals"][:2])


@pytest.mark.parametrize(("left", "word"), [(-60, "over"), (3600, "down")])
def test_the_status_tells_a_night_that_is_over(tree: Path, left: int, word: str) -> None:
    data = tree / "data"
    data.mkdir()
    until = int(time.time()) + left
    parts = "".join(f"{name}=http://127.0.0.1:9\n" for name in ("app", "grid", "model"))
    (data / "testbed.state").write_text(f"{parts}night_rate=12\nnight_until={until}\n")
    status = _run(tree, "status", "--data-dir", str(data))
    assert re.search(rf"^night +{word} +12 alerts each hour until ", status.stdout, re.MULTILINE)


@pytest.mark.parametrize(("number", "s"), [(0, "s"), (1, ""), (2, "s")])
def test_the_status_has_the_right_number_in_each_count(tree: Path, number: int, s: str) -> None:
    data = tree / "data"
    data.mkdir()
    parts = "".join(f"{name}=http://127.0.0.1:9\n" for name in ("app", "grid", "model"))
    (data / "testbed.state").write_text(f"{parts}night_rate={number}\nnight_until=0\n")
    (data / "outbound.log").write_text("a line\n" * number)
    status = _run(tree, "status", "--data-dir", str(data)).stdout
    assert re.search(rf"^night +over +{number} alert{s} each hour until ", status, re.MULTILINE)
    assert f"Outside attempts: {number} line{s} in {data}/outbound.log\n" in status


@pytest.mark.parametrize(("count", "text"), [(0, "0 alerts"), (1, "1 alert"), (2, "2 alerts")])
def test_the_end_of_the_feed_has_the_right_number(
    night: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    count: int,
    text: str,
) -> None:
    monkeypatch.setattr(night, "feed", lambda _plan, _send: count)
    monkeypatch.setattr(night.start_helper, "check_fake", lambda _kind, _url: 0)
    plan = tmp_path / "plan.json"
    plan.write_text("{}")
    assert night.main(["feed", "--grid", "http://127.0.0.1:9", "--plan", str(plan)]) == 0
    assert capsys.readouterr().out == f"The night is over. The grid got {text}.\n"


def test_no_text_of_the_start_puts_a_plural_behind_a_variable() -> None:
    """``counted`` gives the noun its number. These two values are constants above 1."""
    text = (REPO / "scripts" / "testbed" / "start.sh").read_text()
    text = text.replace("$HISTORY_DAYS days", "").replace("${START_WAIT_S} seconds", "")
    found = re.findall(r"(?:\$\{?\w+\}?|\)) (?:alert|hour|second|line|minute|day)s?\b", text)
    assert found == []


def test_a_night_of_one_hour_and_one_alert_says_so(tree: Path) -> None:
    data = tree / "data"
    given = ("--data-dir", str(data), *BARE, "--night", "1", "--night-rate", "1")
    with port_block() as base:
        try:
            start = _run(tree, "start", "--port-base", str(base), *given)
            assert start.returncode == 0, start.stderr
            assert "  Night        1 alert each hour for 1 hour\n" in start.stdout
            assert " documents from 1 file\n" in start.stdout
        finally:
            _run(tree, "stop", "--data-dir", str(data))


def test_the_help_and_the_guide_name_the_options_and_the_rate(
    tree: Path, night: ModuleType
) -> None:
    text = " ".join(_run(tree, "--help").stdout.split())
    guide = (REPO / "scripts" / "testbed" / "README.md").read_text()
    assert "start.sh start --seed 7 --night 8" in text
    assert "start.sh start --night 1 --night-rate 120" in text
    assert "12: 10 routine alerts and 2 threats" in text
    assert "Each hour gets 12 new alerts: 10 routine\nalerts and 2 threats." in guide
    assert night.DEFAULT_RATE == 12
    for key, value in night.SWITCHES:
        assert f"| `{key}` | `{value}` |" in guide


@pytest.mark.parametrize("body", [{}, {"documents": [{}]}, {"documents": "x"}, []])
def test_the_grid_refuses_a_broken_arrival(body: Any) -> None:
    with _grid_process("--testbed") as base:
        assert _grid_call(f"{base}/__arrivals", body, "POST")[0] == 400
        assert _grid_call(f"{base}/__arrivals")[1] == {"count": 0}


def test_without_the_flag_the_grid_takes_no_arrival(night: ModuleType) -> None:
    documents = night.make_plan(seed=1, hours=1, rate=1)["arrivals"][0]["documents"]
    with _grid_process() as base:
        before = _grid_call(f"{base}/logs-*/_search", {})[1]
        body = {"documents": night.stamped(documents, time.time())}
        assert _grid_call(f"{base}/__arrivals", body, "POST") == (200, {"acknowledged": True})
        assert _grid_call(f"{base}/logs-*/_search", {})[1] == before


# --- one copy with the real app -------------------------------------------------


@pytest.fixture(scope="module")
def alone(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Copy]:
    """A copy with a fast night. No test presses anything in it."""
    tree = _tree(tmp_path_factory.mktemp("night") / "repo")
    watch(tree)
    data = tree / "data"
    with port_block() as base:
        start = _run(
            tree,
            *("start", "--port-base", str(base), "--data-dir", str(data), *BARE),
            *("--seed", str(SEED), "--night", "1", "--night-rate", "360"),
        )
        try:
            assert start.returncode == 0, start.stdout + start.stderr
            yield Copy(tree, data, base, start)
        finally:
            _run(tree, "stop", "--data-dir", str(data))


def _until(ready: Callable[[], Any], what: str, seconds: float = 420) -> Any:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := ready():
            return found
        time.sleep(2)
    pytest.fail(f"{what} did not come in {seconds} seconds")


def _plan(copy: Copy) -> dict[str, Any]:
    (path,) = _state(copy.tree).glob("soc-ai-testbed/key.*/night-key.json")
    assert _mode(path) == 0o600
    return json.loads(path.read_text())


def _rows(copy: Copy, query: str) -> list[tuple[Any, ...]]:
    db = sqlite3.connect(copy.data / "store" / "soc-ai.db", timeout=60)
    try:
        return db.execute(query).fetchall()
    finally:
        db.close()


def _writes(copy: Copy) -> list[dict[str, Any]]:
    with urllib.request.urlopen(f"http://127.0.0.1:{copy.base + 1}/__writes", timeout=30) as got:
        return json.load(got)["writes"]


def test_the_start_uses_the_plan_of_the_seed(alone: Copy, night: ModuleType) -> None:
    assert _plan(alone) == night.make_plan(seed=SEED, hours=1, rate=360)
    assert "360 alerts each hour" in alone.start.stdout
    for path in (alone.data / "testbed.state", alone.data / "logs" / "night.log"):
        text = path.read_text()
        assert str(SEED) not in text
        assert "key." not in text
    status = _run(alone.tree, "status", "--data-dir", str(alone.data))
    assert status.returncode == 0, status.stdout
    assert re.search(r"^night .*360 alerts each hour until ", status.stdout, re.MULTILINE)


def test_the_switches_are_on_through_the_settings_of_an_admin(alone: Copy) -> None:
    saved = {key: json.loads(value) for key, value in _rows(alone, _OVERRIDES)}
    assert saved == SWITCHES
    changed = {
        w["body"].get("payload", w["body"]).get("key", "")
        for w in _writes(alone)
        if w["ids"].get("kind") == "setting_changed"
    }
    assert set(SWITCHES) <= changed
    answer = _call(alone.sign_in("analyst1"), f"{alone.url}/api/v1/hunt-schedules")
    assert answer["masterSwitchEnabled"] is True
    assert [s["enabled"] for s in answer["schedules"]] == [True]


_OVERRIDES = "SELECT key, value FROM config_overrides"


def test_the_copy_works_alone(alone: Copy) -> None:
    plan = {a["id"]: a for a in _plan(alone)["arrivals"]}
    seat = alone.sign_in("analyst1")

    def listed() -> dict[str, int]:
        found = _call(seat, f"{alone.url}/api/v1/alerts?range=24h")["groups"]
        rules = {a["rule"] for a in plan.values() if not a["known"]}
        return {g["name"]: g["count"] for g in found if g["name"] in rules}

    _until(listed, "a new alert in the console")
    first = sum(listed().values())
    _until(lambda: sum(listed().values()) > first, "the next alert in the console")

    def investigated() -> list[tuple[Any, ...]]:
        done = "SELECT id, alert_es_id, started_by FROM investigations WHERE status = 'complete'"
        return [row for row in _rows(alone, done) if row[1] in plan]

    done = _until(investigated, "an investigation of a new alert")
    assert {row[2] for row in done} == {"auto-triage:scheduler"}

    def acknowledged() -> set[str]:
        acks = [w for w in _writes(alone) if w["type"] == "acknowledge"]
        return {i for w in acks for i in w["ids"]["alert_ids"]}

    _until(lambda: acknowledged() & set(plan), "an automatic acknowledge")

    def scheduled() -> Any:
        answer = _call(seat, f"{alone.url}/api/v1/hunt-schedules")
        return answer["schedules"][0]["lastHuntId"]

    _until(scheduled, "a hunt of the schedule")
    _until(
        lambda: _rows(alone, _HELD), "a false positive of the malware class that waits for a person"
    )

    # Each acknowledge has a record that names its reason, and no rule of the holds is broken.
    acks = acknowledged()
    reasons = _until(lambda: _reasons(alone, acks), "the record of each acknowledge", 60)
    for alert_id in acks:
        assert re.search(r"confidence|inherited_from", reasons[alert_id]), alert_id
        if alert_id in plan:
            assert plan[alert_id]["truth"] == "routine"
            assert plan[alert_id]["severity"] in {"low", "medium"}


_HELD = (
    "SELECT payload FROM investigation_events WHERE kind = 'auto_ack_skipped' "
    "AND payload LIKE '%high_stakes%'"
)


def _reasons(copy: Copy, acks: set[str]) -> dict[str, str] | None:
    """The audit record of each automatic acknowledge by alert id, or None when one is late."""
    found: dict[str, str] = {}
    for write in _writes(copy):
        if write["ids"].get("kind") in {"auto_ack", "auto_ack_inherited"}:
            text = json.dumps(write["body"])
            found |= {alert_id: text for alert_id in acks if alert_id in text}
    return found if acks <= set(found) else None


def test_the_night_makes_no_attempt_to_leave_the_machine(alone: Copy) -> None:
    """After the work above: the sweeps, a hunt of the schedule and some new alerts.

    The feed starts after the copy is up. Alone, or first on a worker, this test read
    the log before the first line of the feed.
    """
    log = alone.tree / "tools.log"
    _until(lambda: "night.py.feed" in {tool for tool, _, _ in seen(log)}, "a call of the feed")
    assert_no_way_out(alone, {"night.py.switch", "night.py.feed"})


def test_the_night_stops_with_the_copy(alone: Copy) -> None:
    """The last test of the copy, because it stops the copy."""
    pid = _pids(alone.data)["night"]
    stopped = _run(alone.tree, "stop", "--data-dir", str(alone.data))
    assert stopped.returncode == 0, stopped.stderr
    assert not Path(f"/proc/{pid}").exists()
    assert not (alone.data / "testbed.pids").exists()


def test_a_start_without_the_option_adds_nothing(tree: Path) -> None:
    data = tree / "data"
    with port_block() as base:
        try:
            start = _run(tree, "start", "--port-base", str(base), "--data-dir", str(data), *BARE)
            assert start.returncode == 0, start.stderr
            copy = Copy(tree, data, base, start)
            assert "night" not in _pids(data)
            assert "Night" not in start.stdout
            assert "night" not in (data / "testbed.state").read_text()
            assert _grid_call(f"http://127.0.0.1:{base + 1}/__arrivals")[1] == {"count": 0}
            assert _rows(copy, _OVERRIDES) == []
            assert _rows(copy, "SELECT count(*) FROM hunt_schedules") == [(0,)]
            status = _run(tree, "status", "--data-dir", str(data))
            assert "night" not in status.stdout
        finally:
            _run(tree, "stop", "--data-dir", str(data))
