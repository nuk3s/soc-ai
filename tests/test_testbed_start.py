"""scripts/testbed/start.sh starts, states and stops one throwaway copy.

The tests copy the tools into a small tree, so that a test can break one part.
Each part of a copy is the real one. The copy that most tests share has no
history, because the baselines take most of the time of a start. One test starts
a copy with the history.
"""

from __future__ import annotations

import http.cookiejar
import importlib.util
import json
import os
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from scripts.demo import mock_es

from tests.ports import port_block
from tests.testbed_guard import guard_process, guard_tree
from tests.testbed_server import serve_in_thread

REPO = Path(__file__).resolve().parent.parent
BARE = ("--no-history", "--no-blind")
DEMO_NOTICES = ["4N6cTp8BwxVkvmc70vqu", "yd6cTp8BwxVkvmc70vpY"]
ADDRESS_NAMES = {"es_hosts", "so_host", "litellm_base_url"}
# Each outside program that start.sh may call. curl and git are not here.
PROGRAMS = (
    *("awk", "cat", "chmod", "date", "env", "head", "ls", "mkdir", "mktemp"),
    *("realpath", "rm", "sed", "setsid", "sleep", "stat", "wc"),
)


def _tree(root: Path) -> Path:
    """A copy of the repository layout that start.sh reads."""
    for name in ("testbed", "demo", "scale"):
        shutil.copytree(
            REPO / "scripts" / name,
            root / "scripts" / name,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    (root / "frontend" / "dist").mkdir(parents=True)
    (root / "frontend" / "dist" / "index.html").write_text("<!doctype html>")
    (root / "soc_ai").symlink_to(REPO / "soc_ai")
    (root / ".venv").symlink_to(sys.prefix)
    return root


def _run(tree: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    if args[0] == "start":
        guard_tree(tree)
    clean = {k: v for k, v in os.environ.items() if k.lower() not in ADDRESS_NAMES}
    # seed_blind.py refuses a key inside its repository, so the state is beside the tree.
    clean |= {"HOME": str(tree / "home"), "XDG_STATE_HOME": str(_state(tree))}
    return subprocess.run(
        ["bash", str(tree / "scripts" / "testbed" / "start.sh"), *args],
        env=clean | env,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )


def _path_of(folder: Path, *programs: str) -> str:
    """A PATH that holds bash and only these programs."""
    folder.mkdir()
    for name in ("bash", *programs):
        found = shutil.which(name)
        assert found, name
        (folder / name).symlink_to(found)
    return str(folder)


def _state(tree: Path) -> Path:
    return tree.parent / "state"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _alive(pid: int) -> bool:
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    except OSError:
        return False
    return fields[0] != "Z"


def _pids(data: Path) -> dict[str, int]:
    rows = [line.split() for line in (data / "testbed.pids").read_text().splitlines()]
    return {row[0]: int(row[1]) for row in rows}


def _call(opener: Any, url: str, body: dict[str, str] | None = None) -> Any:
    parts = urlsplit(url)
    request = urllib.request.Request(
        url,
        data=None if body is None else json.dumps(body).encode(),
        # The app refuses a cookie write without the origin of its own console.
        headers={
            "Content-Type": "application/json",
            "Origin": f"{parts.scheme}://{parts.netloc}",
        },
    )
    with opener.open(request, timeout=30) as answer:
        return json.load(answer)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "repo")


@pytest.fixture
def base() -> Iterator[int]:
    """The port base of a copy. No other test on this machine gets it meanwhile."""
    with port_block() as first:
        yield first


# --- the refusals -----------------------------------------------------------


@pytest.mark.parametrize("name", ["ES_HOSTS", "SO_HOST", "LITELLM_BASE_URL", "es_hosts"])
@pytest.mark.parametrize(
    "value",
    [
        "https://192.0.2.53:9200",
        "http://127.0.0.1.example.com:9200",
        "http://127.0.0.1:9200,https://grid.example.com:9200",
        "http://127.0.0.1:changeme@grid.example.com",
    ],
)
def test_a_remote_address_in_the_environment_is_refused(tree: Path, name: str, value: str) -> None:
    data = tree / "data"

    result = _run(tree, "start", "--data-dir", str(data), **{name: value})

    assert result.returncode == 2
    assert f"REFUSED: {name} in the environment" in result.stderr
    assert "changeme" not in result.stdout + result.stderr
    assert not data.exists()


@pytest.mark.parametrize("option", ["--grid-url", "--model-url"])
def test_a_remote_address_in_an_option_is_refused(tree: Path, option: str) -> None:
    result = _run(tree, "start", option, "https://192.0.2.53:9200")

    assert result.returncode == 2
    assert "not an address of this machine" in result.stderr


@pytest.mark.parametrize(
    ("option", "words"),
    [("--grid-url", "not a fake grid"), ("--model-url", "not the scripted model")],
)
@pytest.mark.parametrize("server", ["none", "redirect", "wrong json", "plain fake grid"])
def test_a_loopback_address_that_is_not_a_fake_is_refused(
    tree: Path, option: str, words: str, server: str
) -> None:
    """A loopback port can be a tunnel to a real grid."""
    with _other_server(server) as port:
        result = _run(tree, "start", option, f"http://127.0.0.1:{port}")

    assert result.returncode == 2
    assert words in result.stderr


@contextmanager
def _other_server(kind: str) -> Iterator[int]:
    """A server on loopback that is none of the fakes of the testbed."""

    class Other(mock_es.Handler):
        def _route(self) -> None:
            if kind == "plain fake grid":  # mock_es.py without --testbed
                super()._route()
            elif kind == "wrong json":
                self._send({"writes": "all", "count": 3, "mode": "production"})
            elif kind == "slow body":
                self.send_response(200)
                self.send_header("Content-Length", "100")
                self.end_headers()
                with suppress(OSError):  # the client leaves early
                    for _ in range(100):
                        self.wfile.write(b".")
                        time.sleep(0.2)
            else:
                self.send_response(302)
                self.send_header("Location", "/login/")
                self.send_header("Content-Length", "0")
                self.end_headers()

    if kind == "none":
        with port_block() as port:
            yield port
        return
    with ThreadingHTTPServer(("127.0.0.1", 0), Other) as server:
        serve_in_thread(server)
        try:
            yield server.server_port
        finally:
            server.shutdown()


@pytest.mark.parametrize("offset", [0, 1, 2])
def test_a_port_in_use_is_refused(tree: Path, offset: int, base: int) -> None:
    with socket.create_server(("127.0.0.1", base + offset)):
        result = _run(tree, "start", "--port-base", str(base))

    assert result.returncode == 2
    assert f"port {base + offset} is in use" in result.stderr


def test_a_data_folder_with_a_file_is_refused(tree: Path, base: int) -> None:
    data = tree / "data"
    data.mkdir()
    (data / "soc-ai.db").write_text("the store of somebody")
    where = ("--port-base", str(base), "--data-dir", str(data))

    fresh = _run(tree, "start", *where)
    reuse = _run(tree, "start", *where, "--reuse")

    assert fresh.returncode == reuse.returncode == 2
    assert "is not empty" in fresh.stderr
    assert "not a data folder of this script" in reuse.stderr
    assert [p.name for p in data.iterdir()] == ["soc-ai.db"]


def test_a_reused_store_with_a_remote_address_is_refused(tree: Path, base: int) -> None:
    """An admin seat can save another grid address in the settings."""
    data = tree / "data"
    (data / "store").mkdir(parents=True)
    (data / "testbed.state").write_text("")
    db = sqlite3.connect(data / "store" / "soc-ai.db")
    db.execute("CREATE TABLE config_overrides (key TEXT, value TEXT)")
    db.execute(
        "INSERT INTO config_overrides VALUES (?, ?)", ("es_hosts", '["https://192.0.2.53:9200"]')
    )
    db.commit()
    db.close()

    result = _run(tree, "start", "--port-base", str(base), "--data-dir", str(data), "--reuse")

    assert result.returncode == 2
    assert "the saved setting es_hosts" in result.stderr


@pytest.mark.parametrize("option", ["--no-history", "--no-blind", "--no-recorded"])
def test_reuse_takes_no_other_choice_of_alerts(tree: Path, option: str) -> None:
    result = _run(tree, "start", "--data-dir", str(tree / "data"), "--reuse", option)

    assert result.returncode == 2
    assert "keeps the choices of the first start" in result.stderr


def test_a_start_that_leaves_out_each_alert_is_refused(tree: Path) -> None:
    result = _run(tree, "start", "--data-dir", str(tree / "data"), *BARE, "--no-recorded")

    assert result.returncode == 2
    assert "leave out each alert" in result.stderr
    assert not (tree / "data").exists()


def test_the_help_states_the_limit_of_the_key(tree: Path) -> None:
    result = _run(tree, "--help")

    assert result.returncode == 0
    assert "A test agent with the same Unix user can read the keys" in result.stdout
    assert "Move the keys off this machine" in result.stdout


def test_an_unknown_model_mode_is_refused(tree: Path) -> None:
    result = _run(tree, "start", "--model-mode", "loud")

    assert result.returncode == 2
    assert "loud" in result.stderr


def test_a_bad_model_script_stops_the_start(tree: Path, base: int) -> None:
    data = tree / "data"
    where = ("--data-dir", str(data), "--port-base", str(base))
    missing = _run(tree, "start", *where, "--model-script", str(tree / "none.json"))
    assert missing.returncode == 2
    assert "none.json is not a file" in missing.stderr
    sample = str(tree / "scripts" / "testbed" / "fixtures" / "case_script.json")
    both = _run(tree, "start", "--model-script", sample, "--model-url", "http://127.0.0.1:9")
    assert both.returncode == 2
    assert "does not go with --model-url" in both.stderr

    bad = tree / "bad.json"
    bad.write_text('{"a": {"verdict": "benign"}}')
    result = _run(tree, "start", *where, *BARE, "--model-script", str(bad))
    assert result.returncode == 1
    assert "model stopped at start" in result.stderr
    assert "needs for verdict" in (data / "logs" / "model.log").read_text()


def test_the_model_of_a_copy_reads_its_script(tree: Path, base: int) -> None:
    sample = "scripts/testbed/fixtures/case_script.json"
    where = ("--data-dir", str(tree / "data"))
    try:
        start = _run(
            tree,
            "start",
            *where,
            "--port-base",
            str(base),
            *BARE,
            "--model-script",
            str(tree / sample),
        )
        assert start.returncode == 0, start.stderr
        cmdline = Path(f"/proc/{_pids(tree / 'data')['model']}/cmdline").read_text()
        assert f"--script\0{tree / sample}\0" in cmdline
    finally:
        _run(tree, "stop", *where)


def test_each_missing_part_is_named(tree: Path) -> None:
    testbed = tree / "scripts" / "testbed"
    for name in ("mock_llm.py", "warm_profiles.py", "seed_blind.py"):
        (testbed / name).unlink()
    (tree / "soc_ai").unlink()
    (tree / "scripts" / "demo" / "mock_es.py").write_text("print('no such flag')\n")
    data = tree / "data"

    result = _run(tree, "start", "--data-dir", str(data))

    assert result.returncode == 3
    for part in (
        "--testbed",
        "mock_llm.py",
        "warm_profiles.py",
        "seed_blind.py",
        "soc_ai/demo/fixtures.json",
    ):
        assert part in result.stderr
    assert not data.exists()


# --- the outside programs ------------------------------------------------------


def test_a_copy_needs_no_curl(tree: Path, base: int) -> None:
    """python:3.12-slim has no curl, and each start there waited 180 seconds."""
    path = _path_of(tree / "bin", *PROGRAMS)
    assert shutil.which("curl", path=path) is None
    where = ("--data-dir", str(tree / "data"))
    try:
        start = _run(tree, "start", *where, "--port-base", str(base), *BARE, PATH=path)
        assert start.returncode == 0, start.stderr
        status = _run(tree, "status", *where, PATH=path)
        assert status.returncode == 0, status.stdout
        assert status.stdout.count("up, pid") == 3
        pids = _pids(tree / "data")
        stop = _run(tree, "stop", *where, PATH=path)
        assert stop.returncode == 0, stop.stderr
        assert not [name for name, pid in pids.items() if _alive(pid)]
    finally:
        _run(tree, "stop", *where)


@pytest.mark.parametrize("missing", PROGRAMS)
def test_a_missing_program_is_refused_by_name(tree: Path, missing: str) -> None:
    path = _path_of(tree / "bin", *(name for name in PROGRAMS if name != missing))
    data = tree / "data"

    for command in ("start", "status", "stop"):
        result = _run(tree, command, "--data-dir", str(data), PATH=path)
        assert result.returncode == 2
        assert result.stderr == (
            f"REFUSED: these programs are not on PATH: {missing}. Install them first.\n"
        )
        assert result.stdout == ""
    assert not data.exists()


def test_status_without_the_python_of_the_checkout_fails(tree: Path) -> None:
    data = tree / "data"
    data.mkdir()
    (data / "testbed.state").write_text("")
    (tree / ".venv").unlink()

    result = _run(tree, "status", "--data-dir", str(data))

    assert result.returncode == 1
    assert ".venv/bin/python is missing" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize(
    ("server", "code"), [("plain fake grid", 0), ("redirect", 1), ("none", 1), ("slow body", 1)]
)
def test_the_probe_counts_only_a_whole_200(tree: Path, server: str, code: int) -> None:
    """The limit covers the whole answer, also when each byte comes in time."""
    probe = (
        "import sys, start_helper; start_helper.PROBE_LIMIT_S = int(sys.argv[2]); "
        "sys.exit(start_helper.answers(sys.argv[1]))"
    )
    limit = "1" if server == "slow body" else "5"
    dead_proxy = {"http_proxy": "http://127.0.0.1:9", "no_proxy": ""}
    with _other_server(server) as port:
        began = time.monotonic()
        result = subprocess.run(
            [sys.executable, "-c", probe, f"http://127.0.0.1:{port}/", limit],
            cwd=tree / "scripts" / "testbed",
            env=os.environ | dead_proxy,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        took = time.monotonic() - began

    assert (result.returncode, result.stderr) == (code, "")
    if server == "slow body":
        assert took >= 1


# --- the pid file -------------------------------------------------------------


def test_stop_leaves_a_process_that_got_an_old_pid(tree: Path) -> None:
    data = tree / "data"
    data.mkdir()
    (data / "testbed.state").write_text("")
    with subprocess.Popen(["sleep", "60"]) as other:
        (data / "testbed.pids").write_text(f"app {other.pid} 1\n")
        try:
            result = _run(tree, "stop", "--data-dir", str(data))
            assert result.returncode == 0, result.stderr
            assert other.poll() is None
        finally:
            other.kill()


def test_a_failed_start_leaves_no_process(tree: Path, base: int) -> None:
    (tree / "scripts" / "testbed" / "mock_llm.py").write_text("raise SystemExit(1)\n")
    data = tree / "data"

    result = _run(tree, "start", "--port-base", str(base), "--data-dir", str(data), *BARE)

    assert result.returncode == 1
    assert "model stopped at start" in result.stderr
    assert not (data / "testbed.pids").exists()
    with socket.socket() as probe:
        assert probe.connect_ex(("127.0.0.1", base + 1)) != 0


def test_a_grid_without_the_joined_alerts_fails_the_start(tree: Path, base: int) -> None:
    """The fake grid answers with an empty grid when it cannot read its file."""
    data = tree / "data"
    joined = data / "fixtures" / "joined.json"
    grid = tree / "scripts" / "demo" / "mock_es.py"
    text = grid.read_text()
    assert "load_fixture(args.fixtures," in text
    grid.write_text(text.replace("load_fixture(args.fixtures,", "load_fixture(Path('missing'),"))

    result = _run(tree, "start", "--port-base", str(base), "--data-dir", str(data), *BARE)

    grid_file = json.loads(joined.read_text())
    count = len(grid_file["alerts"]) + len(grid_file["documents"])
    assert count > 100
    assert result.returncode == 1
    assert f"the grid holds 0 of {count} documents" in result.stderr
    assert "is up" not in result.stdout
    assert not (data / "testbed.pids").exists()


# --- one whole copy with the real app ------------------------------------------


@dataclass
class Copy:
    tree: Path
    data: Path
    base: int
    start: subprocess.CompletedProcess[str]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.base}"

    def passwords(self) -> dict[str, tuple[str, str]]:
        rows = [
            line.split()
            for line in (self.data / "credentials.txt").read_text().splitlines()
            if not line.startswith("#")
        ]
        return {name: (role, password) for name, role, password in rows}

    def sign_in(self, name: str) -> Any:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )
        password = self.passwords()[name][1]
        _call(opener, f"{self.url}/api/v1/login", {"username": name, "password": password})
        return opener


@pytest.fixture(scope="module")
def copy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Copy]:
    tree = _tree(tmp_path_factory.mktemp("testbed") / "repo")
    data = tree / "data"
    with port_block() as base:
        where = ("--port-base", str(base), "--data-dir", str(data))
        start = _run(tree, "start", *where, "--no-history", "--offline")
        try:
            assert start.returncode == 0, start.stderr
            yield Copy(tree, data, base, start)
        finally:
            _run(tree, "stop", "--data-dir", str(data))


def test_start_makes_the_three_seats(copy: Copy) -> None:
    assert copy.start.returncode == 0, copy.start.stderr
    assert {name: role for name, (role, _) in copy.passwords().items()} == {
        "admin": "admin",
        "analyst1": "analyst",
        "analyst2": "analyst",
    }
    for name, (role, _) in copy.passwords().items():
        me = _call(copy.sign_in(name), f"{copy.url}/api/v1/me")
        assert (me["username"], me["role"]) == (name, role)
    with pytest.raises(urllib.error.HTTPError) as refused:
        _call(urllib.request.build_opener(), f"{copy.url}/api/v1/me")
    assert refused.value.code == 401


def test_the_passwords_stay_in_the_locked_file(copy: Copy) -> None:
    passwords = [password for _, password in copy.passwords().values()]
    assert len(set(passwords)) == 3
    assert min(map(len, passwords)) >= 20
    assert _mode(copy.data / "credentials.txt") == 0o600
    assert _mode(copy.data) == 0o700
    assert str(copy.data / "credentials.txt") in copy.start.stdout
    texts = [copy.start.stdout, copy.start.stderr]
    texts += [log.read_text() for log in (copy.data / "logs").iterdir()]
    texts += [Path(f"/proc/{pid}/environ").read_text() for pid in _pids(copy.data).values()]
    texts += [Path(f"/proc/{pid}/cmdline").read_text() for pid in _pids(copy.data).values()]
    assert not [p for p in passwords for text in texts if p in text]
    # The first password of the app is dead, and its file is gone.
    assert not (copy.data / "store" / "bootstrap-admin-password.txt").exists()


def _alerts(copy: Copy) -> set[str]:
    grid = f"http://127.0.0.1:{copy.base + 1}"
    # Two alerts of the demo come from Zeek and have no tag "alert".
    shoulds = [{"term": {"tags": "alert"}}, {"terms": {"_id": DEMO_NOTICES}}]
    body: Any = {"size": 5000, "_source": False, "query": {"bool": {"should": shoulds}}}
    answer = _call(urllib.request.build_opener(), f"{grid}/logs-*/_search", body)
    return {hit["_id"] for hit in answer["hits"]["hits"]}


def test_the_answer_key_is_outside_the_data_folder(copy: Copy) -> None:
    (key,) = _state(copy.tree).rglob("answer-key.json")
    answers = json.loads(key.read_text())
    secrets = [str(answers["seed"]), str(key)]
    secrets += [a["reason"] for a in answers["alerts"].values() if a["role"] == "judge"]
    assert len(secrets) == 32
    assert _mode(key.parent) == 0o700
    assert _mode(key) == 0o600
    assert f"Answer key   {key}\n" in copy.start.stdout
    assert "History key  none\n" in copy.start.stdout
    assert "Before a blind test, hide the answer keys." in copy.start.stdout
    held = [p.read_bytes() for p in copy.data.rglob("*") if p.is_file()]
    assert not [s for s in secrets for raw in held if s.encode() in raw]
    assert not [s for s in secrets if s in copy.start.stdout and s != str(key)]


def test_a_seat_gets_the_alerts_to_judge_and_no_answer(copy: Copy) -> None:
    questions = json.loads((copy.data / "questions.json").read_text())
    assert f"Questions    {copy.data / 'questions.json'}\n" in copy.start.stdout
    assert len(questions) == 30
    assert "verdict" not in json.dumps(questions)
    assert {q["alert_id"] for q in questions} <= _alerts(copy)


def test_the_queue_holds_the_recorded_alerts_and_the_blind_alerts(copy: Copy) -> None:
    joined = json.loads((copy.data / "fixtures" / "joined.json").read_text())
    demo = json.loads((REPO / "soc_ai/demo/fixtures.json").read_text())
    recordings = {row["alert_es_id"] for row in demo["replays"]}
    recorded = [alert for alert in demo["alerts"] if alert["_id"] in recordings]
    assert len(recorded) == 3
    assert _alerts(copy) == {alert["_id"] for alert in joined["alerts"]}
    assert {alert["_id"] for alert in recorded} <= _alerts(copy)
    groups = _call(copy.sign_in("analyst1"), f"{copy.url}/api/v1/alerts?range=7d")["groups"]
    names = {group["name"] for group in groups}
    questions = json.loads((copy.data / "questions.json").read_text())
    assert {alert["_source"]["rule"]["name"] for alert in recorded} <= names
    assert {question["rule"] for question in questions} <= names


def test_the_app_loads_the_feeds_of_the_blind_alerts(copy: Copy) -> None:
    folder = copy.data / "enrichment" / "blocklists"
    raw = Path(f"/proc/{_pids(copy.data)['app']}/environ").read_text()
    assert f"BLOCKLIST_DATA_DIR={folder}\0" in raw
    assert {p.name for p in folder.iterdir()} >= {"feodo.csv", "tor_exits.txt", "urlhaus.csv"}


def test_the_app_reaches_only_this_machine(copy: Copy) -> None:
    raw = Path(f"/proc/{_pids(copy.data)['app']}/environ").read_text()
    env = dict(item.split("=", 1) for item in raw.split("\0") if item)
    # The fake grid holds the Security Onion API too.
    assert env["ES_HOSTS"] == env["SO_HOST"] == f"http://127.0.0.1:{copy.base + 1}"
    assert env["LITELLM_BASE_URL"] == f"http://127.0.0.1:{copy.base + 2}"
    # A proxy hides the address that a client wants from the guard and its log.
    assert not [name for name in env if name.lower().endswith("_proxy")]
    for name in (
        "ALLOW_ONLINE_ENRICHMENT",
        "WEB_SEARCH_ENABLED",
        "UPDATE_CHECK_ENABLED",
        "ORACLE_ENABLED",
        "NOTIFY_ENABLED",
        "PCAP_ENABLED",
        "EVAL_NIGHTLY_ENABLED",
    ):
        assert env[name] == "false", name


def test_an_admin_seat_cannot_reach_another_machine(copy: Copy) -> None:
    """The settings do not hold the grid client, so the guard of local_app.py must."""
    admin = copy.sign_in("admin")
    test = f"{copy.url}/api/v1/config/danger/test/es"
    grid = f"http://127.0.0.1:{copy.base + 1}"

    near = _call(admin, test, {"key": "es_hosts", "value": grid})
    far = _call(admin, test, {"key": "es_hosts", "value": "http://192.0.2.53:30230"})

    assert near["ok"] is True, near
    assert far["ok"] is False
    # The console says only that nothing answers. The log tells a refusal from a timeout.
    log = (copy.data / "logs" / "app.log").read_text()
    assert "BLOCKED: socket.connect '192.0.2.53'" in log


def test_the_offline_copy_writes_and_refuses_each_outside_attempt(copy: Copy) -> None:
    """The fixture gives --offline. The addresses are documentation addresses."""
    cmdline = Path(f"/proc/{_pids(copy.data)['app']}/cmdline").read_text()
    assert "\0--offline\0" in cmdline
    log = copy.data / "outbound.log"
    before = len(log.read_text().splitlines())
    admin = copy.sign_in("admin")
    test = f"{copy.url}/api/v1/config/danger/test/es"

    for value in ("http://192.0.2.54:9200", "http://grid.example.com:9200/x?key=changeme"):
        assert _call(admin, test, {"key": "es_hosts", "value": value})["ok"] is False

    lines = log.read_text().splitlines()
    new = "\n".join(lines[before:])
    assert " refused socket.connect host=192.0.2.54 port=9200 at=soc_ai/" in new
    assert " refused socket.getaddrinfo host=grid.example.com port=9200 at=" in new
    assert "changeme" not in new
    status = _run(copy.tree, "status", "--data-dir", str(copy.data))
    assert f"Outside attempts: {len(lines)} lines in {log}\n" in status.stdout


def test_a_second_copy_can_share_the_fakes(copy: Copy, base: int) -> None:
    data = copy.tree / "second"
    where = ("--data-dir", str(data))
    grid, model = (f"http://127.0.0.1:{copy.base + offset}" for offset in (1, 2))

    try:
        start = _run(
            copy.tree,
            "start",
            *("--port-base", str(base), "--grid-url", grid, "--model-url", model),
            *("--no-blind", *where),
        )
        assert start.returncode == 0, start.stderr
        assert _pids(data).keys() == {"app"}
        status = _run(copy.tree, "status", *where)
        assert status.returncode == 0
        assert status.stdout.count("not started by this script") == 2
    finally:
        stop = _run(copy.tree, "stop", *where)
    assert stop.returncode == 0
    assert all(_alive(pid) for pid in _pids(copy.data).values())


def test_status_stop_and_reuse(copy: Copy, base: int) -> None:
    """The last test of the module: it ends the copy and starts it again."""
    pids = _pids(copy.data)
    before = copy.passwords()
    where = ("--data-dir", str(copy.data))

    up = _run(copy.tree, "status", *where)
    assert up.returncode == 0, up.stdout
    assert up.stdout.count("up, pid") == 3

    os.kill(pids["model"], signal.SIGKILL)
    deadline = time.monotonic() + 10
    while _alive(pids["model"]) and time.monotonic() < deadline:
        time.sleep(0.05)
    part = _run(copy.tree, "status", *where)
    assert part.returncode == 1
    assert part.stdout.count("up, pid") == 2

    second = _run(copy.tree, "start", "--port-base", str(base), *where, "--reuse")
    assert second.returncode == 2
    assert "already up" in second.stderr

    with subprocess.Popen(["sleep", "60"]) as other:
        stopped = _run(copy.tree, "stop", *where)
        assert other.poll() is None
        other.kill()
    assert stopped.returncode == 0, stopped.stderr
    assert not [name for name, pid in pids.items() if _alive(pid)]
    assert _run(copy.tree, "status", *where).returncode == 1

    again = _run(copy.tree, "start", "--port-base", str(copy.base), *where, "--reuse")
    assert again.returncode == 0, again.stderr
    assert copy.passwords() == before
    copy.sign_in("analyst2")
    (key,) = _state(copy.tree).rglob("answer-key.json")
    assert f"Answer key   {key}\n" in again.stdout
    assert _sweeps(copy.data) == {"off"}


def test_a_blind_copy_can_leave_out_the_recorded_alerts(tree: Path, base: int) -> None:
    where = ("--data-dir", str(tree / "data"), "--port-base", str(base))
    joined = tree / "data" / "fixtures" / "joined.json"
    fixtures = json.loads((REPO / "soc_ai/demo/fixtures.json").read_text())
    demo = {alert["_id"] for alert in fixtures["alerts"]}
    try:
        for more in (("--no-history", "--no-recorded"), ("--reuse",)):
            start = _run(tree, "start", *where, *more)
            assert start.returncode == 0, start.stderr
            alerts = json.loads(joined.read_text())["alerts"]
            assert len(alerts) > 700
            assert not demo & {alert["_id"] for alert in alerts}
            assert "recorded=no\n" in (tree / "data" / "testbed.state").read_text()
            _run(tree, "stop", *where[:2])
    finally:
        _run(tree, "stop", *where[:2])


def _sweeps(data: Path) -> set[str]:
    """The values of the three local jobs that read the history."""
    raw = Path(f"/proc/{_pids(data)['app']}/environ").read_text()
    env = dict(item.split("=", 1) for item in raw.split("\0") if item)
    names = ("DOSSIER_SCHEDULE_ENABLED", "ENTITY_PROFILES_ENABLED", "HUNT_SPEC_SWEEPS_ENABLED")
    return {env.get(name, "off") for name in names}


def test_reuse_keeps_the_choices_of_the_first_start(tree: Path, base: int) -> None:
    """A second start with other sweeps than its alerts would test nothing."""
    where = ("--data-dir", str(tree / "data"), "--port-base", str(base))
    try:
        for more, guard in (
            ((*BARE, "--no-offline"), "--no-offline"),
            (("--reuse",), "--offline"),  # the default
        ):
            start = _run(tree, "start", *where, *more)
            assert start.returncode == 0, start.stderr
            app = Path(f"/proc/{_pids(tree / 'data')['app']}/cmdline").read_text()
            assert f"\0{guard}\0" in app
            assert ("Outside      refused," in start.stdout) is (guard == "--offline")
            assert (tree / "data" / "outbound.log").read_text() == ""
            assert "Answer key   none\n" in start.stdout
            assert _sweeps(tree / "data") == {"off"}
            _run(tree, "stop", *where[:2])
    finally:
        _run(tree, "stop", *where[:2])
    assert not _state(tree).exists()


# --- the history ----------------------------------------------------------------


def test_a_copy_with_history_opens_with_baselines(tree: Path, base: int) -> None:
    """The app builds a baseline hours after its start, so the start command does it."""
    data = tree / "data"
    where = ("--data-dir", str(data))
    try:
        start = _run(tree, "start", *where, "--port-base", str(base), "--no-blind")
        assert start.returncode == 0, start.stderr
        assert _sweeps(data) == {"true"}
        db = sqlite3.connect(data / "store" / "soc-ai.db")
        measured = db.execute(
            "SELECT count(DISTINCT entity_key) FROM entity_profiles WHERE coverage = 'measured'"
        ).fetchone()[0]
        assert measured >= 26
        # The history has its working day in UTC, so soc-ai must read it in UTC.
        summaries = [row[0] for row in db.execute("SELECT summary FROM entity_observations")]
        hours = [s for s in summaries if "active around" in s]
        assert hours
        assert all(" UTC." in s for s in hours), hours
        db.close()
        has_ml = importlib.util.find_spec("sklearn") is not None
        assert ("Group model  on\n" in start.stdout) is has_ml
        assert ("uv sync --extra ml" in start.stdout) is not has_ml

        (key,) = _state(tree).rglob("history-key.json")
        assert _mode(key) == 0o600
        assert f"History key  {key}\n" in start.stdout
        assert "Answer key   none\n" in start.stdout
        # A tester can get the data folder, for example the logs of a defect report.
        held = [p for p in data.rglob("*") if p.is_file()]
        assert len(held) > 5
        assert not [p for p in held if str(key.parent).encode() in p.read_bytes()]

        _run(tree, "stop", *where)
        again = _run(tree, "start", *where, "--port-base", str(base), "--reuse")
        assert again.returncode == 0, again.stderr
        assert "Building the baseline" not in again.stdout
        assert f"History key  {key}\n" in again.stdout

        _run(tree, "stop", *where)
        late = time.time() - 2 * 3600
        os.utime(data / "fixtures" / "history.json", (late, late))
        old = _run(tree, "start", *where, "--port-base", str(base), "--reuse")
        assert old.returncode == 2
        assert "more than one hour old" in old.stderr
    finally:
        _run(tree, "stop", *where)


def test_a_failed_warm_up_fails_the_start(tree: Path, base: int) -> None:
    (tree / "scripts" / "testbed" / "warm_profiles.py").write_text("raise SystemExit(3)\n")
    data = tree / "data"

    result = _run(tree, "start", "--port-base", str(base), "--data-dir", str(data), "--no-blind")

    assert result.returncode == 1
    assert "warm_profiles.py failed" in result.stderr
    assert not (data / "testbed.pids").exists()


def test_a_given_grid_with_no_history_gives_a_warning(tree: Path, base: int) -> None:
    grid = tree / "scripts" / "demo" / "mock_es.py"
    where = ("--data-dir", str(tree / "data"))
    with subprocess.Popen([sys.executable, str(grid), "--testbed", "--port", str(base + 1)]) as up:
        guard_process(up.pid)
        try:
            _wait_for_port(base + 1)
            url = f"http://127.0.0.1:{base + 1}"
            start = _run(tree, "start", *where, "--port-base", str(base), "--grid-url", url)
            assert start.returncode == 0, start.stderr
            assert "WARNING: the given grid has no usable history" in start.stderr
        finally:
            _run(tree, "stop", *where)
            up.terminate()


def _wait_for_port(port: int) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    pytest.fail(f"nothing answers on port {port}")
