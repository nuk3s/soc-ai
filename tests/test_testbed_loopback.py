"""Each tool of the testbed that sends a request refuses an address outside this machine.

The refusal comes before any connection and any name lookup, so no test here waits for a
time limit. The addresses are documentation addresses.
"""

from __future__ import annotations

import json
import os
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from tests.test_testbed_seed_colleague import _load
from tests.test_testbed_start import REPO, _run, _tree
from tests.test_testbed_watch import outside, seen, watch

REMOTE = (
    "http://192.0.2.9:1",
    "https://192.0.2.9:9200",
    "http://bench.example.com:30202",
    "http://127.0.0.1.example.com:30202",
    "http://127.0.0.1:changeme@bench.example.com",
    # urllib keeps the user name in the host, and it then looks up the whole text as a name.
    "http://bench.example.com@127.0.0.1:1",
    "http://bench.example.com:changeme@localhost:1",
    "http://@127.0.0.1:1",
    "http://10.20.10.21:30202",
    "http://0.0.0.0:30202",
    "http://[2001:db8::1]:30202",
    "file:///etc/hostname",
    "127.0.0.1:30202",
)


def _fault(address: str) -> str:
    return "holds a user name" if "@" in address else "is not on this machine"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "repo")


@pytest.fixture
def helper() -> ModuleType:
    return _load("start_helper")


@pytest.fixture
def attempts(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The addresses outside this machine that the code asks for. None gets a packet."""
    found: list[Any] = []
    connect, lookup = socket.socket.connect, socket.getaddrinfo

    def no_connect(self: socket.socket, address: Any) -> None:
        if address[0] != "127.0.0.1":
            found.append(address)
            raise OSError("refused by the test")
        connect(self, address)

    def no_lookup(host: Any, *rest: Any, **more: Any) -> Any:
        if host != "127.0.0.1":
            found.append(host)
            raise OSError("refused by the test")
        return lookup(host, *rest, **more)

    monkeypatch.setattr(socket.socket, "connect", no_connect)
    monkeypatch.setattr(socket, "getaddrinfo", no_lookup)
    return found


def _commands(folder: Path, address: str) -> dict[str, list[str]]:
    """Each command of start_helper.py that sends a request."""
    fixtures = folder / "joined.json"
    fixtures.write_text(json.dumps({"alerts": [], "documents": []}))
    credentials = folder / "credentials.txt"
    credentials.write_text("admin admin x\nanalyst1 analyst x\nanalyst2 analyst x\n")
    return {
        "answers": ["answers", address],
        "check-fake grid": ["check-fake", "grid", address],
        "check-fake model": ["check-fake", "model", address],
        "check-alerts": ["check-alerts", "--url", address, "--fixtures", str(fixtures)],
        "model-state": ["model-state", address],
        "model-mode": ["model-mode", address, "normal"],
        "accounts": [
            *("accounts", "--file", str(credentials), "--base", address),
            *("--store-dir", str(folder)),
        ],
    }


COMMANDS = (
    *("answers", "check-fake grid", "check-fake model", "check-alerts", "model-mode"),
    *("model-state", "accounts"),
)


def _main(helper: ModuleType, monkeypatch: pytest.MonkeyPatch, given: list[str]) -> int:
    monkeypatch.setattr("sys.argv", ["start_helper.py", *given])
    return int(helper.main())


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("address", REMOTE)
def test_a_command_that_sends_a_request_refuses_another_machine(
    tmp_path: Path,
    helper: ModuleType,
    attempts: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    address: str,
) -> None:
    code = _main(helper, monkeypatch, _commands(tmp_path, address)[command])

    assert attempts == []
    assert code == 2
    err = capsys.readouterr().err
    assert err == f"REFUSED: the given address {_fault(address)}. No request was sent.\n"


@pytest.mark.parametrize("address", REMOTE)
def test_the_night_and_the_colleague_refuse_another_machine(
    attempts: list[Any], address: str
) -> None:
    night, colleague = _load("night"), _load("colleague")
    local, reason = "http://127.0.0.1:30201", f"an address {_fault(address)}."
    assert night.refusal(iter([local, address])) == reason
    assert colleague.refusal(address, local) == colleague.refusal(local, address) == reason
    assert night.refusal(iter([local])) is colleague.refusal(local, local) is None
    assert attempts == []


def test_the_list_of_the_commands_is_complete(helper: ModuleType) -> None:
    """A later command with an address must get the check, or say why it needs none."""
    source = Path(str(helper.__file__)).read_text()
    names = {line.split('"')[1] for line in source.splitlines() if "sub.add_parser(" in line}
    no_request = {"check-addresses", "check-ports", "check-demo", "check-store", "credentials"}
    assert names - no_request == {command.split()[0] for command in COMMANDS}


@pytest.mark.parametrize("address", ["http://127.0.0.1", "http://127.8.9.10", "http://[::1]"])
def test_each_loopback_address_passes_the_check(helper: ModuleType, address: str) -> None:
    assert helper.is_loopback(f"{address}:30202")
    assert helper.is_loopback("http://localhost:30202")


@contextmanager
def _redirects() -> Iterator[str]:
    """A server of this machine that sends each request to another machine."""

    class Away(BaseHTTPRequestHandler):
        def _away(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.9:1/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_PUT = _away

        def log_message(self, format: str, *args: Any) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Away) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()


@pytest.mark.parametrize("command", COMMANDS)
def test_a_command_follows_no_redirect(
    tmp_path: Path,
    helper: ModuleType,
    attempts: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    command: str,
) -> None:
    with _redirects() as address:
        code = _main(helper, monkeypatch, _commands(tmp_path, address)[command])
    assert attempts == []
    assert code != 0


def test_the_night_and_the_colleague_follow_no_redirect(attempts: list[Any]) -> None:
    night, colleague = _load("night"), _load("colleague")
    with _redirects() as address:
        assert night.sender(address)([]) is False
        with pytest.raises(colleague.ColleagueError):
            colleague._grid_call(f"{address}/so-case/_search", {}, "POST")
    assert attempts == []


def test_the_status_sends_nothing_to_an_address_of_the_state_file(tree: Path) -> None:
    """The state file is in the data folder, and a person can change it."""
    log = watch(tree)
    data = tree / "data"
    data.mkdir()
    names = ("app", "grid", "model")
    lines = [f"{n}=http://192.0.2.9:1\nown_{n}=no\n" for n in names]
    (data / "testbed.state").write_text("".join(lines))

    status = _run(tree, "status", "--data-dir", str(data))

    assert status.returncode == 1
    assert status.stdout.count(" down\n") == 3
    assert seen(log) == []

    # The same log shows a request to this machine, so it can see one.
    (data / "testbed.state").write_text("".join(lines).replace("192.0.2.9", "127.0.0.1"))
    _run(tree, "status", "--data-dir", str(data))
    assert {row[0] for row in seen(log)} == {"start_helper.py.answers"}
    assert outside(log) == []


def test_the_guide_names_each_tool_that_refuses_such_an_address() -> None:
    """The list left out the profile tool, which has the same check and exit code 2."""
    folder = REPO / "scripts" / "testbed"
    guide = " ".join((folder / "README.md").read_text("utf-8").split())
    said = guide.partition("Each tool of the testbed that sends a request has the same check.")[2]
    said = said.partition("refuse an address outside this machine")[0]
    texts = {path.name: path.read_text("utf-8") for path in folder.glob("*.py")}
    tools = {name for name, text in texts.items() if "address_fault(" in text}
    assert "warm_profiles.py" in tools
    assert not [name for name in sorted(tools) if f"`{name}`" not in said]


def test_the_status_of_a_live_part_sends_nothing_to_another_machine(tree: Path) -> None:
    """The process is up, but the state file names another machine. The guide says what shows."""
    log = watch(tree)
    data = tree / "data"
    data.mkdir()
    names = ("app", "grid", "model")
    (data / "testbed.state").write_text("".join(f"{n}=http://192.0.2.9:1\n" for n in names))
    # This process stands for the three parts. The status only reads its start time.
    pid = os.getpid()
    started = Path(f"/proc/{pid}/stat").read_text().rpartition(") ")[2].split()[19]
    (data / "testbed.pids").write_text("".join(f"{n} {pid} {started}\n" for n in names))

    status = _run(tree, "status", "--data-dir", str(data))

    assert status.returncode == 1
    assert status.stdout.count(f" no answer, pid {pid}\n") == 3
    assert seen(log) == []
    guide = " ".join((REPO / "scripts/testbed/README.md").read_text("utf-8").split())
    assert (
        "When the state file names another machine, `status` sends no request to it. It shows the "
        "part as `no answer` when the process of the copy is up, and as `down` in each other case."
    ) in guide
