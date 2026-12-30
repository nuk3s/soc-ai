"""The split of the backend suite into shards (``tests/backend_shard.py``).

The backend job of a pipeline runs as N jobs at the same time. A split that loses a file
leaves a green pipeline with tests that no job ran. The first test reads the names of all
backend test files. The tests that start pytest collect a few short files only, because one
collection of the whole suite takes a minute.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

from tests.backend_shard import SHORT, measured, read_backend_shard, weigh
from tests.browser.shard import INDEX, TOTAL, Shard, split

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
# tests/test_contributing_matches_ci.py and the pin test of the internal CI file read these.
SHARD_OPTIONS = (
    "-p tests.backend_shard",
    "--cov-fail-under=0",
)
# Each file loads in less than a second. Only the last one is in the table of weights.
FILES = [
    "tests/test_contributing_matches_ci.py",
    "tests/test_pg_driver.py",
    "tests/test_prose_style.py",
]


def suite_limit() -> str:
    """The coverage limit of a run of the whole suite, from pyproject.toml."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    options: str = pyproject["tool"]["pytest"]["ini_options"]["addopts"]
    [limit] = re.findall(r"--cov-fail-under=(\S+)", options)
    return str(limit)


def _collect(*arguments: str, **setting: str) -> subprocess.CompletedProcess[str]:
    # No file of these needs a fixture of tests/conftest.py, and its imports take seconds.
    drop = (INDEX, TOTAL, "PYTEST_ADDOPTS")
    env = {name: value for name, value in os.environ.items() if name not in drop}
    options = ["--noconftest", "--no-cov", "-p", "no:cacheprovider", "-p", "tests.backend_shard"]
    options += ["--collect-only", "-q"]
    return subprocess.run(
        [sys.executable, "-m", "pytest", *options, *arguments],
        cwd=ROOT,
        env=env | setting,
        capture_output=True,
        text=True,
        check=False,
    )


def _tests(run: subprocess.CompletedProcess[str]) -> list[str]:
    assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
    return [line for line in run.stdout.splitlines() if re.match(r"tests/\S+\.py::", line)]


def _files(tests: list[str]) -> list[str]:
    return list(dict.fromkeys(test.split("::")[0] for test in tests))


def test_each_backend_file_is_in_exactly_one_shard() -> None:
    apart = (ROOT / "tests" / "browser", ROOT / "tests" / "scale")
    files = [
        str(path.relative_to(ROOT))
        for path in (ROOT / "tests").rglob("test_*.py")
        if not any(directory in path.parents for directory in apart)
    ]
    assert len(files) > 900
    weights = weigh(files)
    for total in (1, 2, 3, 4, 6, 8):
        shards = split(weights, total)
        assert len(shards) == total
        assert sorted(file for shard in shards for file in shard) == sorted(files)

        loads = [sum(weights[file] for file in shard) for shard in shards]
        assert (max(loads) - min(loads)) / max(loads) < 0.15


def test_the_shards_together_run_each_test_one_time() -> None:
    whole = _tests(_collect(*FILES))
    assert _files(whole) == FILES

    kept: list[str] = []
    for index in (1, 2):
        run = _collect(*FILES, CI_NODE_INDEX=str(index), CI_NODE_TOTAL="2")
        tests = _tests(run)
        assert 0 < len(tests) < len(whole)
        # The order of the suite stays.
        assert tests == [test for test in whole if test in set(tests)]
        kept += tests

    # Equal lists: no test is missing, and no test is in two shards.
    assert sorted(kept) == sorted(whole)


def test_an_empty_shard_or_a_wrong_setting_fails_the_job() -> None:
    file = FILES[0]
    empty = _collect(file, CI_NODE_INDEX="2", CI_NODE_TOTAL="2")
    assert empty.returncode == pytest.ExitCode.NO_TESTS_COLLECTED, empty.stdout + empty.stderr

    wrong = _collect(file, CI_NODE_INDEX="3", CI_NODE_TOTAL="2")
    assert wrong.returncode == pytest.ExitCode.USAGE_ERROR, wrong.stdout + wrong.stderr
    assert "CI_NODE_INDEX is 3. It must be 1 to 2." in wrong.stdout + wrong.stderr


def test_the_setting_names_the_shard() -> None:
    assert read_backend_shard({}) is None
    assert read_backend_shard({TOTAL: "1"}) is None
    assert read_backend_shard({INDEX: "1", TOTAL: "1"}) == Shard(1, 1)
    assert read_backend_shard({INDEX: "2", TOTAL: "3"}) == Shard(2, 3)
    with pytest.raises(pytest.UsageError, match="CI_NODE_INDEX is not"):
        read_backend_shard({TOTAL: "2"})


def test_a_file_without_a_weight_counts_as_a_short_file() -> None:
    assert weigh(["tests/test_not_in_the_table.py"]) == {"tests/test_not_in_the_table.py": SHORT}


def test_the_weights_come_from_a_report_of_the_suite(tmp_path: Path) -> None:
    report = tmp_path / "report.xml"
    report.write_text(
        '<testsuites><testsuite><testcase file="tests/test_b.py" time="6.1"/>'
        '<testcase file="tests/test_a.py" time="9.4"/>'
        '<testcase file="tests/test_b.py" time="6.2"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    assert measured(report) == {"tests/test_b.py": 12}


def test_the_public_workflow_runs_each_shard_and_one_coverage_gate() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    backend, coverage = workflow["jobs"]["backend"], workflow["jobs"]["coverage"]

    shards = backend["strategy"]["matrix"]["shard"]
    assert list(backend["strategy"]["matrix"]) == ["shard"]
    assert shards == list(range(1, len(shards) + 1))
    # A failed shard must not stop the others.
    assert backend["strategy"]["fail-fast"] is False
    # Only these keys: a condition can leave out a job, and another key can hide its failure.
    assert set(backend) == {"name", "runs-on", "timeout-minutes", "strategy", "steps"}
    [run, keep] = backend["steps"][-2:]
    assert set(run) == {"name", "env", "run"}
    assert run["run"] == f"uv run pytest -n auto --dist loadfile {' '.join(SHARD_OPTIONS)}"
    assert run["env"] == {
        INDEX: "${{ matrix.shard }}",
        TOTAL: "${{ strategy.job-total }}",
        "COVERAGE_FILE": "coverage-data/shard-${{ matrix.shard }}",
    }
    assert keep["with"]["path"] == "coverage-data/"
    assert keep["with"]["if-no-files-found"] == "error"

    assert set(coverage) == {"name", "runs-on", "timeout-minutes", "needs", "steps"}
    assert coverage["needs"] == ["backend"]
    [fetch, combine, report] = coverage["steps"][-3:]
    assert fetch["with"] == {
        "pattern": "coverage-shard-*",
        "path": "coverage-data",
        "merge-multiple": True,
    }
    assert keep["with"]["name"] == "coverage-shard-${{ matrix.shard }}"
    assert set(combine) == set(report) == {"name", "run"}
    assert combine["run"] == "uv run coverage combine coverage-data/*"
    assert report["run"] == (f"uv run coverage report --show-missing --fail-under={suite_limit()}")
