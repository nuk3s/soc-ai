"""The plan and the count of the load check (scripts/loaded_gate.py)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "loaded_gate.py"

IDS = [
    "tests/test_a.py::test_one",
    "tests/test_a.py::TestGroup::test_two[a/b::c.py]",
    "tests/test_b.py::test_three",
]
ROWS = [{"file": nodeid.partition("::")[0], "id": nodeid} for nodeid in IDS]
ONE = '<testcase classname="tests.test_a" name="test_one" time="1.5">{}</testcase>'
TWO = '<testcase classname="tests.test_a.TestGroup" name="test_two[a/b::c.py]" time="2"/>'
THREE = (
    '<testcase classname="tests.test_b" name="test_three" time="3">'
    '<skipped message="no server"/></testcase>'
)


@pytest.fixture
def gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("loaded_gate", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _shard(out: Path, number: int, cases: str | None, code: str = "0") -> None:
    base = out / "repeat-1"
    folder = base / f"shard-{number:02d}"
    folder.mkdir(parents=True)
    (base / f"files-{number:02d}.txt").write_text("")
    (folder / "exit").write_text(code)
    (folder / "seconds").write_text(str(number * 10))
    if cases is not None:
        (folder / "junit.xml").write_text(
            f"<testsuites><testsuite>{cases}</testsuite></testsuites>"
        )


def _summary(gate: ModuleType, out: Path) -> int:
    (out / "collected.json").write_text(json.dumps(ROWS))
    return int(gate.summary(out, 1))


def test_the_check_passes_when_each_collected_test_has_a_result(
    gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _shard(tmp_path, 1, ONE.format("") + TWO)
    _shard(tmp_path, 2, THREE)
    assert _summary(gate, tmp_path) == 0
    out = capsys.readouterr().out
    assert "2 passed, 0 failed, 1 skipped. 3 of 3 expected" in out
    assert "Slowest shard: repeat 1, shard-02, 20 s." in out
    times = gate.read_times(tmp_path / "repeat-1" / "times.tsv")
    assert times == {"tests/test_a.py": 3.5, "tests/test_b.py": 3.0}


def test_a_failed_test_fails_the_check_and_counts_once(
    gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A failure in the test and an error in its teardown make two entries.
    twice = ONE.format("<failure/>") + ONE.format("<error/>")
    _shard(tmp_path, 1, twice + TWO, code="1")
    _shard(tmp_path, 2, THREE)
    assert _summary(gate, tmp_path) == 1
    out = capsys.readouterr().out
    assert "1 passed, 1 failed, 1 skipped. 3 of 3 expected" in out
    assert "tests.test_a::test_one" in out


def test_a_test_without_a_result_fails_the_check(
    gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _shard(tmp_path, 1, ONE.format(""))
    _shard(tmp_path, 2, THREE)
    assert _summary(gate, tmp_path) == 1
    out = capsys.readouterr().out
    assert "2 of 3 expected" in out
    assert "tests.test_a.TestGroup::test_two[a/b::c.py]" in out


def test_a_shard_that_stops_early_fails_the_check(
    gate: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _shard(tmp_path, 1, ONE.format("") + TWO)
    _shard(tmp_path, 2, None, code="124")
    assert _summary(gate, tmp_path) == 1
    out = capsys.readouterr().out
    assert "shard-02: exit code 124 (time limit of the shard)" in out
    assert "tests.test_b::test_three" in out


def test_the_exit_code_of_a_shard_counts_when_each_test_passed(
    gate: ModuleType, tmp_path: Path
) -> None:
    _shard(tmp_path, 1, ONE.format("") + TWO)
    _shard(tmp_path, 2, THREE, code="3")
    assert _summary(gate, tmp_path) == 1


def test_the_plan_holds_each_file_once_and_balances_the_time(gate: ModuleType) -> None:
    rows = [{"file": f"f{n}.py", "id": f"f{n}.py::t{i}"} for n in range(6) for i in range(n + 1)]
    times = {"f0.py": 100.0, **{f"f{n}.py": 10.0 for n in range(1, 5)}}
    split = gate.plan(rows, times, 2)
    assert sorted(name for files in split for name in files) == [f"f{n}.py" for n in range(6)]
    # f0 holds one test and takes 100 s. f5 has no time, so its 6 tests count as 56 s.
    assert split[0] == ["f0.py"]
    assert len(gate.plan(rows, times, 50)) == 6
