"""The options --seed and --colleague of scripts/testbed/start.sh.

Two copies with one start number show the same data, and the work of the second
analyst holds the names and the times of four presses.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from scripts.demo import mock_es

from tests.ports import port_block
from tests.test_testbed_model import LOWERED
from tests.test_testbed_start import BARE, REPO, Copy, _call, _pids, _run, _state, _tree
from tests.test_testbed_watch import assert_no_way_out, watch

SEED = 20261224


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "repo")


def _load(name: str) -> ModuleType:
    folder = str(REPO / "scripts" / "testbed")
    sys.path.insert(0, folder)  # colleague.py imports start_helper beside it
    try:
        spec = importlib.util.spec_from_file_location(name, f"{folder}/{name}.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(folder)


# --- the refusals -------------------------------------------------------------


@pytest.mark.parametrize("value", ["x", "-1", "1.5", "07", "1 2", "1234567890123456789"])
def test_a_start_number_of_another_form_is_refused(tree: Path, value: str) -> None:
    result = _run(tree, "start", "--data-dir", str(tree / "data"), "--seed", value)

    assert result.returncode == 2
    assert "--seed must be a whole number" in result.stderr
    assert not (tree / "data").exists()


@pytest.mark.parametrize(
    ("options", "words"),
    [
        (("--seed", "7", "--reuse"), "keeps the choices of the first start"),
        (("--colleague", "--reuse"), "keeps the choices of the first start"),
        (("--seed", "7", "--grid-url", "http://127.0.0.1:9"), "--seed does not go with"),
        (("--colleague", "--grid-url", "http://127.0.0.1:9"), "--colleague does not go with"),
        (("--colleague", "--model-url", "http://127.0.0.1:9"), "--colleague does not go with"),
        (("--colleague", "--no-recorded"), "--colleague does not go with"),
    ],
)
def test_a_pair_of_options_that_cannot_work_is_refused(
    tree: Path, options: tuple[str, ...], words: str
) -> None:
    result = _run(tree, "start", "--data-dir", str(tree / "data"), *options)

    assert result.returncode == 2
    assert words in result.stderr
    assert not (tree / "data").exists()


@pytest.mark.parametrize("options", [("--seed", "7"), ("--colleague",)])
def test_only_start_takes_the_options(tree: Path, options: tuple[str, ...]) -> None:
    for command in ("stop", "status"):
        result = _run(tree, command, "--data-dir", str(tree / "data"), *options)
        assert result.returncode == 2
        assert f"{command} takes no {options[0]}" in result.stderr


@pytest.mark.parametrize("options", [("--seed", "7"), ("--colleague",)])
@pytest.mark.parametrize("word", ["1", "true", "YES", "on"])
def test_the_options_are_refused_in_the_public_demo(
    tree: Path, options: tuple[str, ...], word: str
) -> None:
    data = tree / "data"
    result = _run(tree, "start", "--data-dir", str(data), *options, SOC_AI_DEMO=word)

    assert result.returncode == 2
    assert "SOC_AI_DEMO is on" in result.stderr
    assert not data.exists()


@pytest.mark.parametrize("flag", ["--whole-hours", "--fixed-ids"])
def test_the_flags_of_the_grid_are_refused_in_the_public_demo(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    monkeypatch.setenv("SOC_AI_DEMO", "true")
    monkeypatch.setattr(sys, "argv", ["mock_es.py", flag])
    with pytest.raises(SystemExit) as stopped:
        mock_es.main()
    assert stopped.value.code == 2
    assert f"{flag} is refused, because SOC_AI_DEMO is on" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--base", "--grid"])
def test_the_colleague_tool_refuses_a_remote_address(tmp_path: Path, option: str) -> None:
    given = {"--base": "http://127.0.0.1:9", "--grid": "http://127.0.0.1:9"}
    given[option] = "https://192.0.2.53:9200"
    result = _tool(tmp_path, given)
    assert result.returncode == 2
    assert "not on this machine" in result.stderr


def test_the_colleague_tool_refuses_the_demo_and_another_grid(tmp_path: Path) -> None:
    given = {"--base": "http://127.0.0.1:9", "--grid": "http://127.0.0.1:9"}
    demo = _tool(tmp_path, given, SOC_AI_DEMO="true")
    assert demo.returncode == 2
    assert "SOC_AI_DEMO is on" in demo.stderr
    other = _tool(tmp_path, given)
    assert other.returncode == 2
    assert "not a fake grid" in other.stderr


def _tool(folder: Path, given: dict[str, str], **env: str) -> subprocess.CompletedProcess[str]:
    words = [word for pair in given.items() for word in pair]
    words += ["--file", str(folder / "none.txt"), "--store", str(folder / "none.db")]
    return subprocess.run(
        [sys.executable, str(REPO / "scripts" / "testbed" / "colleague.py"), *words],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_the_help_names_the_two_options(tree: Path) -> None:
    text = _run(tree, "--help").stdout
    assert "--seed N" in text
    assert "--colleague" in text


# --- the parts ------------------------------------------------------------------


def test_the_times_can_move_by_whole_hours(tmp_path: Path) -> None:
    file = tmp_path / "grid.json"
    alert = {
        "_index": "logs-suricata.alerts-so",
        "_id": "a",
        "_source": {"@timestamp": "2030-01-03T16:12:13.456Z"},
    }
    file.write_text(json.dumps({"version": 2, "anchor": "2030-01-03T17:00:00Z", "alerts": [alert]}))
    now = datetime(2026, 12, 24, 9, 41, 7, tzinfo=UTC)

    def time_of(**options: Any) -> str:
        return mock_es.load_fixture(file, now=now, **options).docs[0]["_source"]["@timestamp"]

    assert time_of() == "2026-12-24T08:53:20.456Z"
    assert time_of(whole_hours=True) == "2026-12-24T08:12:13.456Z"


def test_the_ids_of_the_grid_can_repeat(monkeypatch: pytest.MonkeyPatch) -> None:
    def three(fixed: bool) -> list[str]:
        monkeypatch.setattr(mock_es, "FIXED_IDS", mock_es.itertools.count() if fixed else None)
        return [mock_es._new_id() for _ in range(3)]

    first = three(fixed=True)
    assert len(set(first)) == 3
    assert {len(one) for one in first} == {20}
    assert three(fixed=True) == first
    assert not set(three(fixed=False)) & set(first)


def test_only_the_time_of_an_action_moves() -> None:
    tool = _load("colleague")
    start = datetime(2026, 12, 24, 9, 0, 0)
    move = tool.Move(start, start + timedelta(seconds=5), timedelta(hours=-3))

    text = '{"at": "2026-12-24T09:00:01.250000", "event": "2026-12-24T08:59:59", "x": 1}'
    assert tool.move_text(text, [move]) == text.replace("T09:00:01.250000", "T06:00:01.250000")
    # The store writes a blank, and some columns hold full seconds.
    assert tool.move_text("2026-12-24 09:00:05", [move]) == "2026-12-24 06:00:05"
    assert tool.move_text("2026-12-24T09:00:01.250Z", [move]) == "2026-12-24T06:00:01.250Z"
    assert tool.move_text("2026-12-24 09:00:06", [move]) == "2026-12-24 09:00:06"


def test_the_work_waits_for_a_sweep_that_writes(tmp_path: Path) -> None:
    """The app answers 500 after five seconds, when its first sweep holds the store."""
    tool = _load("colleague")
    store = tmp_path / "soc-ai.db"
    sweep = sqlite3.connect(store, isolation_level=None, check_same_thread=False)
    sweep.execute("BEGIN IMMEDIATE")
    release = threading.Timer(1.0, sweep.rollback)
    release.start()
    began = time.monotonic()
    tool.wait_for_store(store)
    assert time.monotonic() - began > 0.9
    release.join()

    sweep.execute("BEGIN IMMEDIATE")
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        tool.wait_for_store(store, seconds=0.2)
    sweep.rollback()
    tool.wait_for_store(store, seconds=0.2)  # and it leaves no lock
    sweep.execute("BEGIN IMMEDIATE")
    sweep.close()


def test_a_record_between_two_actions_moves_with_the_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The app forms the campaign by itself, while the tool waits to begin its next action."""
    tool = _load("colleague")
    store = tmp_path / "soc-ai.db"
    db = sqlite3.connect(store, isolation_level=None)
    db.execute("CREATE TABLE campaign_changes (campaign_id INTEGER, created_at TEXT)")
    work = tool.Work(None, None, store)
    with work.action("campaign_investigation"):
        pass

    def the_app_writes(_store: Path) -> None:
        now = datetime.now(UTC).replace(tzinfo=None).isoformat(sep=" ", timespec="microseconds")
        db.execute("INSERT INTO campaign_changes VALUES (1, ?)", (now,))

    monkeypatch.setattr(tool, "wait_for_store", the_app_writes)
    with work.action("campaign"):
        pass
    tool.move_store(store, [("campaign_changes", "campaign_id", 1)], work.moves)

    ((formed,),) = db.execute("SELECT created_at FROM campaign_changes")
    db.close()
    investigated = work.began - tool.PLAN["campaign_investigation"]
    assert investigated <= datetime.fromisoformat(formed) < work.began - tool.PLAN["campaign"]


def test_the_work_waits_longer_than_other_tools_for_an_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A busy machine can hold one answer of the app for more than 30 seconds."""
    tool = _load("colleague")
    file = tmp_path / "credentials.txt"
    tool.start_helper.write_credentials(file, "http://127.0.0.1:9/app/login")
    monkeypatch.setattr(tool.start_helper.Api, "call", lambda *_: {})
    waits: list[float] = []

    def answer(_request: Any, timeout: float) -> Any:
        waits.append(timeout)
        raise TimeoutError

    api = tool._signed_in("http://127.0.0.1:9", file, tool.COLLEAGUE)
    monkeypatch.undo()
    api._opener.open = answer
    with pytest.raises(tool.start_helper.ApiError, match="TimeoutError"):
        api.call("/campaigns")
    assert waits == [tool.WAIT_S]
    assert tool.WAIT_S > 120


def test_the_work_uses_recorded_alerts_that_are_older_than_it() -> None:
    tool = _load("colleague")
    data = json.loads((REPO / "soc_ai" / "demo" / "fixtures.json").read_text())
    alerts = {alert["_id"]: alert["_source"] for alert in data["alerts"]}
    recorded = {row["alert_es_id"] for row in data["investigations"]}
    assert {tool.VERDICT_ALERT, tool.CAMPAIGN_ALERT} <= recorded
    end = datetime.fromisoformat(data["anchor"])

    def age(rule: str) -> list[timedelta]:
        return [
            end - datetime.fromisoformat(source["@timestamp"])
            for source in alerts.values()
            if source.get("rule", {}).get("name") == rule
        ]

    for alert_id, name in (
        (tool.VERDICT_ALERT, "verdict_investigation"),
        (tool.CAMPAIGN_ALERT, "campaign_investigation"),
    ):
        assert min(age(alerts[alert_id]["rule"]["name"])) > tool.PLAN[name]
    assert min(age(tool.OWNED_RULE)) > tool.PLAN["owner"]
    assert len(age(tool.CASE_RULE)) == 1
    # The Alerts page hides an acknowledged alert.
    for alert_id in (tool.VERDICT_ALERT, tool.CAMPAIGN_ALERT):
        assert not alerts[alert_id]["event"]["acknowledged"]
    assert min(age(tool.CASE_RULE)) > tool.PLAN["case"]


# --- two whole copies with one start number ---------------------------------------


@pytest.fixture(scope="module")
def twins(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Copy, Copy]]:
    """Two copies with one start number and the work of the colleague.

    Nothing of the start is replaced. The first leads need the baselines, and the
    start builds them before the app opens.
    """
    tree = _tree(tmp_path_factory.mktemp("twins") / "repo")
    watch(tree)
    copies = []
    try:
        for name, mode in (("one", "slow"), ("two", "normal")):
            data = tree / name
            with port_block() as base:
                start = _run(
                    tree,
                    *("start", "--port-base", str(base), "--data-dir", str(data)),
                    *("--seed", str(SEED), "--colleague", "--model-mode", mode),
                )
                copies.append(Copy(tree, data, base, start))
                assert start.returncode == 0, start.stdout + start.stderr
        yield copies[0], copies[1]
    finally:
        for copy in copies:
            _run(tree, "stop", "--data-dir", str(copy.data))


def test_the_model_answers_for_the_campaign_from_the_script(twins: tuple[Copy, Copy]) -> None:
    """A gate lowers the recorded verdict, and a campaign needs a true positive."""
    tool = _load("colleague")
    answers = REPO / "scripts" / "testbed" / "fixtures" / "colleague_script.json"
    assert set(json.loads(answers.read_text())) == {tool.CAMPAIGN_ALERT}
    assert tool.CAMPAIGN_ALERT in LOWERED
    for copy in twins:
        db = sqlite3.connect(copy.data / "store" / "soc-ai.db")
        try:
            ((verdict,),) = db.execute(
                "SELECT verdict FROM investigations WHERE alert_es_id = ?", (tool.CAMPAIGN_ALERT,)
            )
        finally:
            db.close()
        assert verdict == "true_positive"


def _env(copy: Copy, name: str) -> dict[str, str]:
    raw = Path(f"/proc/{_pids(copy.data)[name]}/environ").read_text()
    return dict(item.split("=", 1) for item in raw.split("\0") if item)


def _keys(copy: Copy, name: str) -> dict[str, Any]:
    line = next(line for line in copy.start.stdout.splitlines() if line.startswith(f"  {name} "))
    return json.loads(Path(line.split()[-1]).read_text())


def test_the_seed_reaches_each_seeder(twins: tuple[Copy, Copy]) -> None:
    for copy in twins:
        assert _keys(copy, "Answer key")["seed"] == SEED
        assert _keys(copy, "History key")["seed"] == SEED
        assert _env(copy, "grid")["PYTHONHASHSEED"] == "0"
        assert _env(copy, "app")["PYTHONHASHSEED"] == "0"
        assert f"Start number {SEED}\n" in copy.start.stdout


def test_one_seed_gives_the_same_files(twins: tuple[Copy, Copy]) -> None:
    one, two = twins
    for name in ("fixtures/joined.json", "questions.json"):
        assert (one.data / name).read_bytes() == (two.data / name).read_bytes()
    assert _keys(one, "Answer key") == _keys(two, "Answer key")
    assert _keys(one, "History key") == _keys(two, "History key")


def test_the_data_folder_does_not_hold_the_seed(twins: tuple[Copy, Copy]) -> None:
    """The seed gives each answer to a reader of the repository."""
    for copy in twins:
        held = [p for p in copy.data.rglob("*") if p.is_file()]
        assert len(held) > 5
        assert not [p for p in held if str(SEED).encode() in p.read_bytes()]


def test_one_seed_gives_the_same_console(twins: tuple[Copy, Copy]) -> None:
    def shown(copy: Copy) -> list[Any]:
        seat = copy.sign_in("analyst1")
        api = f"{copy.url}/api/v1"
        # 30 days hold each alert of the history and each blind alert.
        groups = _call(seat, f"{api}/alerts?range=30d")["groups"]
        campaigns = _call(seat, f"{api}/campaigns")["rows"]
        return [
            sorted((g["name"], g["count"], g["sev"], g.get("owner") or "") for g in groups),
            [(c["title"], c["state"], c["alerts"]) for c in campaigns],
        ]

    one, two = map(shown, twins)
    assert len(one[0]) > 40
    assert one == two


def test_the_baselines_come_before_the_app(twins: tuple[Copy, Copy]) -> None:
    """An app with no baseline finds no lead in its first sweep. The next one is an hour later."""
    for copy in twins:
        built = (copy.data / "logs" / "warm-profiles.log").read_text()
        measured = re.search(r"(\d+) host keys have a measured baseline", built)
        assert measured is not None, built
        assert int(measured[1]) > 10
        assert "profiles never built" not in (copy.data / "logs" / "app.log").read_text()


def test_one_seed_gives_the_same_leads(twins: tuple[Copy, Copy]) -> None:
    """The baselines give one lead, the closed campaign two, and the first sweep of the app one."""

    def leads(copy: Copy) -> list[Any]:
        db = sqlite3.connect(copy.data / "store" / "soc-ai.db")
        try:
            return sorted(db.execute("SELECT entities_json, kinds_json FROM leads"))
        finally:
            db.close()

    deadline = time.monotonic() + 240
    while (one := leads(twins[0])) != (two := leads(twins[1])) or len(one) < 4:
        assert time.monotonic() < deadline, (one, two)
        time.sleep(1)


def test_the_records_keep_the_working_day(twins: tuple[Copy, Copy]) -> None:
    """The history ends at the full hour, and that hour is 17 in the zone of the copy."""
    from zoneinfo import ZoneInfo

    for copy in twins:
        zone = ZoneInfo(_env(copy, "app")["SO_TIMEZONE"])
        body = {
            "size": 1,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"prefix": {"source.ip": "10.20.50."}},
        }
        grid = f"http://127.0.0.1:{copy.base + 1}/logs-zeek*/_search"
        (hit,) = _call(urllib.request.build_opener(), grid, body)["hits"]["hits"]
        last = datetime.fromisoformat(hit["_source"]["@timestamp"]).astimezone(zone)
        assert last.hour == 16
        assert last.minute > 30


def _colleague_records(copy: Copy) -> dict[str, tuple[str, datetime]]:
    """Each action of the colleague: the name and the time that the copy holds."""
    seat = copy.sign_in("analyst1")
    api = f"{copy.url}/api/v1"
    db = sqlite3.connect(copy.data / "store" / "soc-ai.db")
    try:
        ((owner, owned),) = db.execute("SELECT owner, assigned_at FROM alert_assignments")
        ((actor, opened, case),) = db.execute(
            "SELECT escalated_by, created_at, case_id FROM alert_escalations"
        )
        ((found,),) = db.execute(
            "SELECT id FROM investigations WHERE json_extract(report, '$.resolution') IS NOT NULL"
        )
        ((report,),) = db.execute("SELECT report FROM investigations WHERE id = ?", (found,))
    finally:
        db.close()
    resolution = json.loads(report)["resolution"]
    assert _call(seat, f"{api}/investigations/{found}")["verdict"] == "false_positive"
    assert resolution["original_verdict"] == "needs_more_info"
    (campaign,) = _call(seat, f"{api}/campaigns")["rows"]
    assert campaign["state"] == "closed"
    decided = campaign["decided"]
    page = _call(urllib.request.build_opener(), f"http://127.0.0.1:{copy.base + 1}/api/case/{case}")
    assert abs(_utc(page["createTime"]) - _utc(opened)) < timedelta(seconds=5)
    return {
        "owner": (owner, _utc(owned)),
        "verdict": (resolution["resolved_by"], _utc(resolution["resolved_at"])),
        "campaign": (decided["by"], _utc(decided["at"])),
        "case": (actor, _utc(opened)),
    }


def _utc(text: str) -> datetime:
    at = datetime.fromisoformat(text)
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def test_the_colleague_did_four_things_at_four_times(twins: tuple[Copy, Copy]) -> None:
    now = datetime.now(UTC)
    for copy in twins:
        records = _colleague_records(copy)
        assert {name for name, _ in records.values()} == {"analyst2"}
        times = [at for _, at in records.values()]
        assert len({at.hour for at in times}) == 4
        assert all(timedelta(hours=1) < now - at < timedelta(hours=10) for at in times)


def test_the_colleague_leaves_no_record_after_the_start(twins: tuple[Copy, Copy]) -> None:
    """A lead or an investigation of the work with the time of the start would show the tool."""
    latest = (datetime.now(UTC) - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")
    for copy in twins:
        db = sqlite3.connect(copy.data / "store" / "soc-ai.db")
        try:
            assert db.execute("SELECT count(*) FROM investigations").fetchone() == (2,)
            for table, column in (
                ("investigations", "created_at"),
                ("investigations", "finished_at"),
                ("campaigns", "decided_at"),
                ("campaign_changes", "created_at"),
                # The app forms the other leads by itself, at the time of the start.
                ("leads WHERE campaign_id IS NOT NULL", "formed_at"),
                ("leads WHERE campaign_id IS NOT NULL", "dismissed_at"),
            ):
                newest = db.execute(f"SELECT max({column}) FROM {table}").fetchone()[0]
                assert newest is not None, table
                assert newest < latest, (table, column)
        finally:
            db.close()


def test_the_case_has_the_same_id_in_each_copy(twins: tuple[Copy, Copy]) -> None:
    def case(copy: Copy) -> str:
        writes = _call(urllib.request.build_opener(), f"http://127.0.0.1:{copy.base + 1}/__writes")[
            "writes"
        ]
        (one,) = [w for w in writes if w["type"] == "case"]
        return str(one["ids"]["case_id"])

    assert case(twins[0]) == case(twins[1])


def test_the_colleague_makes_no_attempt_to_leave_the_machine(twins: tuple[Copy, Copy]) -> None:
    for copy in twins:
        assert_no_way_out(copy, {"colleague.py"})


def _guide() -> str:
    """The guide section about the colleague, on one line."""
    text = (REPO / "scripts" / "testbed" / "README.md").read_text()
    return " ".join(text.split("\n## Work of a colleague\n")[1].split("\n## ")[0].split())


def test_the_guide_describes_the_list_of_writes_after_the_work(twins: tuple[Copy, Copy]) -> None:
    """The start writes first. The tool itself writes the new times of the case."""
    for copy in twins:
        url = f"http://127.0.0.1:{copy.base + 1}/__writes"
        writes = _call(urllib.request.build_opener(), url)["writes"]
        assert "analyst2" not in json.dumps(writes[0])
        (case,) = [w["ids"] for w in writes if w["type"] == "case"]
        (link,) = [w["ids"] for w in writes if w["type"] == "case_event"]
        moved = [w["ids"]["id"] for w in writes if w["type"] == "document"]
        assert sorted(moved) == sorted([case["case_id"], link["event_id"]])
        users = {
            w["body"]["user"]
            for w in writes
            if w["type"] == "audit" and w["body"]["payload"].get("tool") == "open_group_case"
        }
        assert users == {"analyst2"}
    guide = _guide()
    assert "starts with the writes of the colleague" not in guide
    assert "already holds the writes of the start and of the colleague" in guide
    assert "Two writes of the type `document` are the new times of the case" in guide
    assert '"open_group_case"' in guide


def test_the_guide_names_each_group_with_an_escalated_alert(twins: tuple[Copy, Copy]) -> None:
    """The sample data holds escalated alerts too. Only the colleague's group has a case."""
    guide = _guide()
    for copy in twins:
        seat = copy.sign_in("analyst1")
        api = f"{copy.url}/api/v1/alerts?range=7d&links=true"
        groups = _call(seat, api)["groups"]
        escalated = {g["name"]: g for g in groups if g["escalatedCount"]}
        assert len(escalated) == 3
        assert [name for name, g in escalated.items() if g["cases"]] == [
            "ET INFO Packed Executable Download"
        ]
        for name in escalated:
            assert f'"{name}"' in guide, name
        # The Alerts page hides the group, because the escalation acknowledged its alert.
        case = escalated["ET INFO Packed Executable Download"]
        assert case["ackedCount"] == case["count"] == 1
    assert '"Hide acknowledged"' in guide


def test_the_model_gets_the_chosen_mode_after_the_work(twins: tuple[Copy, Copy]) -> None:
    """A slow model would hold the two investigations of the colleague for minutes."""
    for copy, mode in zip(twins, ("slow", "normal"), strict=True):
        state = _call(urllib.request.build_opener(), f"http://127.0.0.1:{copy.base + 2}/__mode")
        assert state["mode"] == mode


# --- off by default ---------------------------------------------------------------


def test_a_start_without_the_options_is_as_before(tree: Path) -> None:
    data = tree / "data"
    with port_block() as base:
        try:
            start = _run(tree, "start", "--port-base", str(base), "--data-dir", str(data), *BARE)
            assert start.returncode == 0, start.stderr
            copy = Copy(tree, data, base, start)
            assert "Start number" not in start.stdout
            assert _env(copy, "app")["SO_TIMEZONE"] == "UTC"
            for name in ("app", "grid", "model"):
                assert "PYTHONHASHSEED" not in _env(copy, name)
            grid = Path(f"/proc/{_pids(data)['grid']}/cmdline").read_text()
            assert "--whole-hours" not in grid
            assert "--fixed-ids" not in grid
            db = sqlite3.connect(data / "store" / "soc-ai.db")
            for table in ("investigations", "alert_assignments", "alert_escalations", "campaigns"):
                assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), table
            db.close()
        finally:
            _run(tree, "stop", "--data-dir", str(data))
    assert not _state(tree).exists()
