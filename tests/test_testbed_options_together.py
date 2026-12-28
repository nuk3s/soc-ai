"""The option --varied-answers of scripts/testbed/start.sh, and all new options in one copy.

The model of a copy follows the start number of its data. One copy of the real app has
the work of a colleague, the varied answers and a night at the same time.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from tests.ports import port_block
from tests.test_testbed_model import _http, _serving
from tests.test_testbed_night import _plan, _rows, _until
from tests.test_testbed_start import BARE, REPO, Copy, _call, _mode, _pids, _run, _state, _tree
from tests.test_testbed_varied_answers import ALERTS, _report, _varied
from tests.test_testbed_watch import assert_no_way_out, seen, watch

SEED = 202612250417
FIXED_TEXT = "The scripted model read the prompt"
RECORDED = {
    alert_id
    for investigation in json.loads((REPO / "soc_ai/demo/fixtures.json").read_text())[
        "investigations"
    ]
    if (alert_id := investigation.get("alert_es_id"))
}


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "repo")


def _model_flags(copy: Copy) -> list[str]:
    return Path(f"/proc/{_pids(copy.data)['model']}/cmdline").read_text().split("\0")


def _number_file(copy: Copy) -> Path:
    """The one file of the key folders that holds the start number of the answers."""
    (path,) = _state(copy.tree).rglob("answer-seed")
    assert _mode(path) == 0o600
    return path


def _seed_of(copy: Copy) -> str:
    """The number that the model of the copy follows. The key folder holds it."""
    number = _number_file(copy).read_text().strip()
    assert _probe(copy.base + 2) == _probe_of(int(number))
    return number


def _printed(output: str) -> str:
    """The start number of the answers that a start prints."""
    return output.partition("varied, start number ")[2].split()[0]


def _probe(port: int) -> list[Any]:
    """The answers of a model to alerts that no grid holds. A second probe differs."""
    server = cast("Any", SimpleNamespace(server_address=("127.0.0.1", port)))
    return [_report(server, alert) for alert in ALERTS]


def _probe_of(seed: int) -> list[Any]:
    with _serving(_varied(seed)) as server:
        return _probe(server.server_port)


def _command_lines(copy: Copy) -> list[str]:
    """The command line of each process that comes from the tree of the copy."""
    found = []
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        with suppress(OSError):  # the process ended
            line = path.read_bytes().replace(b"\0", b" ").decode(errors="replace")
            if str(copy.tree) in line:
                found.append(line)
    return found


def _answers(copy: Copy) -> str:
    found = _call(urllib.request.build_opener(), f"http://127.0.0.1:{copy.base + 2}/__answers")
    return str(found["answers"])


# --- the refusals -------------------------------------------------------------


def test_the_option_does_not_go_with_a_given_model(tree: Path) -> None:
    given = ("--data-dir", str(tree / "data"), "--model-url", "http://127.0.0.1:9")
    result = _run(tree, "start", *given, "--varied-answers")
    assert result.returncode == 2
    assert "--varied-answers does not go with --model-url" in result.stderr
    assert not (tree / "data").exists()


def test_only_start_takes_the_option(tree: Path) -> None:
    for command in ("stop", "status"):
        result = _run(tree, command, "--data-dir", str(tree / "data"), "--varied-answers")
        assert result.returncode == 2
        assert f"{command} takes no --varied-answers" in result.stderr


@pytest.mark.parametrize("name", ["SOC_AI_DEMO", "soc_ai_demo"])
@pytest.mark.parametrize("word", ["1", "true", "YES", "on"])
def test_the_option_is_refused_in_the_public_demo(tree: Path, name: str, word: str) -> None:
    given = ("--data-dir", str(tree / "data"), "--varied-answers")
    result = _run(tree, "start", *given, **{name: word})
    assert result.returncode == 2
    assert "SOC_AI_DEMO is on" in result.stderr
    assert "--varied-answers" in result.stderr
    assert not (tree / "data").exists()


def test_the_help_and_the_guide_name_each_new_option(tree: Path) -> None:
    text = _run(tree, "--help").stdout
    guide = (REPO / "scripts/testbed/README.md").read_text()
    section = guide.split("## Data and activity of a copy\n")[1].split("\n## ")[0]
    command = section.split("```bash\n")[1].split("```")[0]
    for option in ("--seed", "--colleague", "--varied-answers", "--night", "--night-rate"):
        assert f"  {option} " in text, option
        assert f"| `{option}" in section, option
        assert option in command.split(), option


# --- the start number of the answers ----------------------------------------------


def test_the_answers_are_fixed_by_default_and_follow_a_drawn_number(tree: Path) -> None:
    """Without --seed the start draws a number. A start with --reuse finds the same one."""
    data = tree / "data"
    where = ("--data-dir", str(data))
    with port_block() as base:
        given = ("start", "--port-base", str(base), *where)
        try:
            plain = _run(tree, *given, *BARE)
            assert plain.returncode == 0, plain.stderr
            copy = Copy(tree, data, base, plain)
            assert "--answers" not in _model_flags(copy)
            assert _answers(copy) == "fixed"
            assert "Model mode: normal. Answers: fixed.\n" in _run(tree, "status", *where).stdout
            _run(tree, "stop", *where)
            assert "Model mode" not in _run(tree, "status", *where).stdout

            # The first start kept no number, so this one draws it and says so.
            first = _run(tree, *given, "--reuse", "--varied-answers")
            assert first.returncode == 0, first.stderr
            assert "holds no start number of this copy" in first.stderr
            assert _answers(copy) == "varied"
            number = _printed(first.stdout)
            assert _probe(base + 2) == _probe_of(int(number))
            _run(tree, "stop", *where)

            second = _run(tree, *given, "--reuse", "--varied-answers")
            assert second.returncode == 0, second.stderr
            assert "holds no start number" not in second.stderr
            assert _printed(second.stdout) == _seed_of(copy) == number
        finally:
            _run(tree, "stop", *where)


def test_a_copy_with_a_given_grid_keeps_its_drawn_number(tree: Path) -> None:
    with port_block() as base, port_block() as other:
        given = ("start", "--port-base", str(base), "--data-dir", str(tree / "grid"), *BARE)
        where = ("--data-dir", str(tree / "data"))
        second = ("start", "--port-base", str(other), *where)
        grid = ("--grid-url", f"http://127.0.0.1:{base + 1}", "--varied-answers")
        try:
            assert _run(tree, *given).returncode == 0
            first = _run(tree, *second, *BARE, *grid)
            assert first.returncode == 0, first.stderr
            assert "WARNING" not in first.stderr
            _run(tree, "stop", *where)

            again = _run(tree, *second, *grid, "--reuse")
            assert again.returncode == 0, again.stderr
            assert "holds no start number" not in again.stderr
            copy = Copy(tree, tree / "data", other, again)
            assert _printed(again.stdout) == _seed_of(copy) == _printed(first.stdout)
        finally:
            _run(tree, "stop", *where)
            _run(tree, "stop", "--data-dir", str(tree / "grid"))


def test_a_moved_key_folder_can_come_back_after_a_new_number(tree: Path) -> None:
    """The guide says to move the keys off the machine for a blind test."""
    where = ("--data-dir", str(tree / "data"))
    with port_block() as base:
        given = ("start", "--port-base", str(base), *where, "--varied-answers")
        try:
            first = _run(tree, *given, "--no-history", "--no-recorded")
            assert first.returncode == 0, first.stderr
            _run(tree, "stop", *where)
            (key,) = _state(tree).rglob("answer-key.json")
            away = key.parent.rename(tree / "away")

            moved = _run(tree, *given, "--reuse")
            assert moved.returncode == 0, moved.stderr
            assert "holds no start number of this copy" in moved.stderr
            assert "Somebody moved it or deleted it" in moved.stdout
            _run(tree, "stop", *where)

            away.rename(key.parent)
            back = _run(tree, *given, "--reuse")
            assert back.returncode == 0, back.stderr
            assert f"Answer key   {key}\n" in back.stdout
            assert _printed(back.stdout) == _printed(moved.stdout)
        finally:
            _run(tree, "stop", *where)


@pytest.mark.parametrize(
    "held",
    [
        *("", "\n", "hello\n", "-5\n", "007\n", "1234567890123456789012\n", "7\n8\n"),
        *("--no-recordings\n", "7 --mode garbage\n", "; touch PROOF\n", "$(touch PROOF)\n"),
    ],
)
def test_a_bad_number_file_is_refused_by_name(tree: Path, held: str) -> None:
    """The refusal comes before the first process, and nothing executes the text."""
    data = tree / "data"
    data.mkdir()
    (data / "testbed.state").write_text("copy=copy-of-the-test\n")
    folder = _state(tree) / "soc-ai-testbed" / "key.AAAAAA"
    folder.mkdir(parents=True)
    (folder / "copy-id").write_text("copy-of-the-test\n")
    number, proof = folder / "answer-seed", tree / "proof"
    number.write_text(held.replace("PROOF", str(proof)))
    with port_block() as base:
        given = ("--port-base", str(base), "--data-dir", str(data))
        try:
            result = _run(tree, "start", *given, "--reuse", "--varied-answers")
        finally:
            _run(tree, "stop", "--data-dir", str(data))
    assert result.returncode == 2, result.stdout + result.stderr
    assert f"REFUSED: {number} does not hold a start number" in result.stderr
    assert not proof.exists()
    assert not list((data / "logs").iterdir())
    assert number.read_text() == held.replace("PROOF", str(proof))


# --- all options in one copy ------------------------------------------------------


@pytest.fixture(scope="module")
def full(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Copy]:
    tree = _tree(tmp_path_factory.mktemp("full") / "repo")
    watch(tree)
    data = tree / "data"
    with port_block() as base:
        start = _run(
            tree,
            *("start", "--port-base", str(base), "--data-dir", str(data), *BARE),
            *("--seed", str(SEED), "--colleague", "--varied-answers"),
            *("--night", "1", "--night-rate", "360"),
        )
        try:
            assert start.returncode == 0, start.stdout + start.stderr
            yield Copy(tree, data, base, start)
        finally:
            _run(tree, "stop", "--data-dir", str(data))


def test_the_model_follows_the_seed_of_the_copy(full: Copy) -> None:
    assert _seed_of(full) == str(SEED)
    assert _answers(full) == "varied"
    assert f"varied, start number {SEED}\n" in full.start.stdout


def test_the_status_follows_the_answers_and_the_mode_of_the_model(full: Copy) -> None:
    """The switches of the model change them in a copy that is up. No line has the number."""

    def shown() -> str:
        status = _run(full.tree, "status", "--data-dir", str(full.data))
        assert status.returncode == 0, status.stdout
        assert str(SEED) not in status.stdout + status.stderr
        (line,) = [x for x in status.stdout.splitlines() if x.startswith("Model mode: ")]
        return line

    assert shown() == "Model mode: normal. Answers: varied."
    at = f"http://127.0.0.1:{full.base + 2}/__mode"
    try:
        assert _http(f"{at}/slow?seconds=1", post=True)[0] == 200
        assert shown() == "Model mode: slow. Answers: varied."
    finally:
        _http(f"{at}/normal", post=True)


def test_no_command_line_shows_the_number(full: Copy) -> None:
    """Each Unix user can read a command line, and the number gives the answer key."""
    lines = _command_lines(full)
    for tool in ("mock_es.py", "mock_llm.py", "local_app.py", "night.py"):
        assert [line for line in lines if tool in line], tool
    assert [line for line in lines if str(SEED) in line] == []


def test_the_data_folder_does_not_hold_the_number(full: Copy) -> None:
    held = [p for p in full.data.rglob("*") if p.is_file()]
    assert len(held) > 5
    assert not [p for p in held if str(SEED).encode() in p.read_bytes()]


def test_the_colleague_did_the_work_with_the_varied_answers(full: Copy) -> None:
    queries = (
        "SELECT owner FROM alert_assignments",
        "SELECT escalated_by FROM alert_escalations",
        "SELECT decided_by FROM campaigns WHERE decided_by IS NOT NULL",
        "SELECT json_extract(report, '$.resolution.resolved_by') FROM investigations "
        "WHERE json_extract(report, '$.resolution') IS NOT NULL",
    )
    for query in queries:
        assert _rows(full, query) == [("analyst2",)], query


def test_the_night_and_the_older_alerts_each_get_their_answers(full: Copy) -> None:
    """The script of the night wins for its alerts. The other alerts get a varied answer."""
    planned = {a["id"] for a in _plan(full)["arrivals"]}

    def reports(of_the_night: bool) -> list[dict[str, Any]]:
        done = _rows(
            full, "SELECT alert_es_id, report FROM investigations WHERE status = 'complete'"
        )
        return [
            json.loads(report)
            for alert_id, report in done
            if alert_id not in RECORDED and report and (alert_id in planned) is of_the_night
        ]

    _until(lambda: reports(True), "an investigation of an alert of the night")
    _until(lambda: len(reports(False)) >= 2, "two investigations of older alerts")
    script = json.dumps(
        json.loads(next(_state(full.tree).rglob("night-script.json")).read_text()),
        ensure_ascii=False,
    )
    assert all(r["summary"] in script for r in reports(True))
    older = [r["summary"] for r in reports(False)]
    assert not [text for text in older if text.startswith(FIXED_TEXT) or text in script]
    assert len(set(older)) > 1


def test_the_varied_answers_make_no_attempt_to_leave_the_machine(full: Copy) -> None:
    """The model only binds its port. The feed connects with its first alert."""
    tools = {"mock_llm.py", "colleague.py", "night.py.switch", "night.py.feed"}
    log = full.tree / "tools.log"
    _until(lambda: tools <= {tool for tool, _, _ in seen(log)}, "a request of each tool", 60)
    assert_no_way_out(full, tools)


def test_reuse_finds_the_number_of_the_copy(full: Copy) -> None:
    """The last test of the copy: it stops the copy and starts it again."""
    where = ("--data-dir", str(full.data))
    assert _run(full.tree, "stop", *where).returncode == 0
    again = _run(
        full.tree, "start", "--port-base", str(full.base), *where, "--reuse", "--varied-answers"
    )
    assert again.returncode == 0, again.stderr
    assert "holds no start number" not in again.stderr
    assert _seed_of(full) == str(SEED)
