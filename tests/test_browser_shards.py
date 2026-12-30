"""The split of the browser tests into shards (``tests/browser/shard.py``).

The browser job of a pipeline runs as N jobs at the same time. A split that loses a
file leaves a green pipeline with tests that no job ran, so these tests read the real
collection of ``tests/browser``. They start no browser and no server: ``--collect-only``.

Each collection is a pytest process of its own. The import of the product took two
thirds of the time of each, so one parent process imports it, and each collection is a
fork of that parent. The parent never runs pytest itself, so no collection sees another.
"""

from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
import yaml

from tests.browser.shard import INDEX, TOTAL, Shard, read_shard, split

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SUITE = "tests/browser/"
SMOKE = "tests/browser/test_smoke.py"  # one test
RINGS = "tests/browser/test_focus_ring_rows.py"  # three tests, one of them on the palette


# The parent. It reads one job for each line, forks, and answers with the exit code. The
# child takes the environment, the output files and the arguments of the job, and then it
# does what ``python -m pytest`` does.
_PARENT = """
import json, os, sys, traceback
import pytest
import soc_ai.main

for line in sys.stdin:
    job = json.loads(line)
    pid = os.fork()
    if pid == 0:
        os.environ.clear()
        os.environ.update(job["env"])
        for fd, path in ((1, job["stdout"]), (2, job["stderr"])):
            os.dup2(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), fd)
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
        code = 70  # an exception that leaves pytest is no exit code of pytest
        try:
            sys.argv = ["pytest", *job["args"]]
            code = int(pytest.main(job["args"]))
        except BaseException:
            traceback.print_exc()
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(code)
    print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), flush=True)
"""


@functools.cache
def _parent() -> subprocess.Popen[str]:
    """The parent process. The first collection starts it."""
    return subprocess.Popen(
        [sys.executable, "-c", _PARENT],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )


@pytest.fixture(scope="module", autouse=True)
def _stop_the_parent() -> Iterator[None]:
    yield
    if _parent.cache_info().currsize:
        with _parent() as process:  # closes the pipes, which ends the loop, and waits
            pass
        assert process.returncode == 0
    _parent.cache_clear()
    _whole_suite.cache_clear()


def _collect(path: str, *select: str, **setting: str) -> subprocess.CompletedProcess[str]:
    """Collect browser tests as the job does, with only this shard setting.

    GitLab sets CI_NODE_TOTAL in each job, so the variables of this process go away.
    """
    drop = (INDEX, TOTAL, "PYTEST_ADDOPTS")
    env = {name: value for name, value in os.environ.items() if name not in drop}
    options = ["--override-ini", "addopts=", "--no-header", "-q", "-p", "no:cacheprovider"]
    options += ["-m", "browser"]
    args = [*options, *select, "--collect-only", path]
    with TemporaryDirectory() as out:
        stdout, stderr = Path(out, "stdout"), Path(out, "stderr")
        job = {"args": args, "env": env | setting, "stdout": str(stdout), "stderr": str(stderr)}
        parent = _parent()
        assert parent.stdin
        assert parent.stdout
        parent.stdin.write(json.dumps(job) + "\n")
        parent.stdin.flush()
        code = parent.stdout.readline()
        assert code, "the parent of the collections ended"
        return subprocess.CompletedProcess(args, int(code), stdout.read_text(), stderr.read_text())


@functools.cache
def _whole_suite() -> tuple[str, ...]:
    """Each test of the suite with no shard. Two tests compare with it."""
    return tuple(_tests(_collect(SUITE)))


def _tests(run: subprocess.CompletedProcess[str]) -> list[str]:
    assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
    return [line for line in run.stdout.splitlines() if line.startswith(SUITE) and "::" in line]


def _files(tests: list[str]) -> Counter[str]:
    return Counter(test.split("::")[0] for test in tests)


def test_each_browser_file_is_in_exactly_one_shard() -> None:
    files = _files(list(_whole_suite()))
    on_disk = {str(p.relative_to(ROOT)) for p in (ROOT / SUITE).glob("test_*.py")}
    assert set(files) == on_disk

    for total in (1, 2, 3, 4):
        shards = split(files, total)
        assert len(shards) == total
        assert sorted(file for shard in shards for file in shard) == sorted(files)

        loads = [sum(files[file] for file in shard) for shard in shards]
        assert (max(loads) - min(loads)) / max(loads) < 0.15


def public_shards() -> list[int]:
    """The numbers of the browser jobs of the public workflow."""
    job = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["browser-smoke"]
    shards: list[int] = job["strategy"]["matrix"]["shard"]
    return shards


def test_the_jobs_together_run_the_whole_suite() -> None:
    total = len(public_shards())
    whole = list(_whole_suite())
    kept: list[str] = []
    for index in range(1, total + 1):
        run = _collect(SUITE, CI_NODE_INDEX=str(index), CI_NODE_TOTAL=str(total))
        tests = _tests(run)
        rest = len(whole) - len(tests)
        files = len(_files(tests))
        assert (
            f"Browser shard {index} of {total}. Files: {files}, tests: {len(tests)}. "
            f"Left to the other shards: files: {len(_files(whole)) - files}, tests: {rest}."
        ) in run.stdout.splitlines()
        # The order of the suite stays.
        assert tests == [test for test in whole if test in set(tests)]
        kept += tests

    # Equal lists: no test is missing, and no test is in two shards.
    assert sorted(kept) == sorted(whole)


def test_the_split_does_not_follow_the_order_of_the_files() -> None:
    files = {"c.py": 5, "a.py": 5, "d.py": 1, "b.py": 9}
    assert split(files, 2) == [["b.py", "d.py"], ["a.py", "c.py"]]
    assert split(dict(reversed(files.items())), 2) == split(files, 2)


def test_no_setting_is_the_whole_suite() -> None:
    assert read_shard({}) is None
    run = _collect(SMOKE)
    assert len(_tests(run)) == 1
    assert "Browser tests with no shard. Files: 1, tests: 1." in run.stdout.splitlines()


def test_a_shard_counts_the_tests_that_the_selection_keeps() -> None:
    """``-k`` works before the split, so the line never counts a test that cannot run."""
    run = _collect(RINGS, "-k", "palette", CI_NODE_INDEX="1", CI_NODE_TOTAL="1")
    assert len(_tests(run)) == 1
    line = "Browser shard 1 of 1. Files: 1, tests: 1. Left to the other shards: files: 0, tests: 0."
    assert line in run.stdout.splitlines()


def test_the_split_leaves_the_tests_of_other_directories_alone() -> None:
    """A command with a second path and no ``-m browser`` keeps the tests of that path."""
    other = "tests/test_browser_shards.py"
    # The last -m counts, so this command has no marker.
    run = _collect(SMOKE, "-m", "", other, CI_NODE_INDEX="1", CI_NODE_TOTAL="1")
    line = "Browser shard 1 of 1. Files: 1, tests: 1. Left to the other shards: files: 0, tests: 0."
    assert line in run.stdout.splitlines()
    assert f"{other}::test_a_right_setting_names_the_shard" in run.stdout.splitlines()


def test_a_right_setting_names_the_shard() -> None:
    assert read_shard({INDEX: "2", TOTAL: "3"}) == Shard(2, 3)


@pytest.mark.parametrize(
    ("setting", "message"),
    [
        ({INDEX: "0", TOTAL: "2"}, "CI_NODE_INDEX is 0. It must be 1 to 2."),
        ({INDEX: "3", TOTAL: "2"}, "CI_NODE_INDEX is 3. It must be 1 to 2."),
        ({INDEX: "1", TOTAL: "0"}, "CI_NODE_TOTAL is 0. It must be 1 or more."),
        ({INDEX: "one", TOTAL: "2"}, "CI_NODE_INDEX is 'one'. It must be a whole number."),
        ({INDEX: "-1", TOTAL: "2"}, "CI_NODE_INDEX is '-1'. It must be a whole number."),
        ({INDEX: "1", TOTAL: "2.0"}, "CI_NODE_TOTAL is '2.0'. It must be a whole number."),
        ({INDEX: "", TOTAL: ""}, "CI_NODE_INDEX is ''. It must be a whole number."),
        ({INDEX: "1"}, "CI_NODE_INDEX is set, but CI_NODE_TOTAL is not."),
        ({TOTAL: "2"}, "CI_NODE_TOTAL is set, but CI_NODE_INDEX is not."),
    ],
)
def test_a_wrong_setting_is_an_error(setting: dict[str, str], message: str) -> None:
    with pytest.raises(pytest.UsageError, match=re.escape(message)):
        read_shard(setting)


@pytest.mark.parametrize(
    ("setting", "message"),
    [
        ({INDEX: "3", TOTAL: "2"}, "CI_NODE_INDEX is 3."),
        ({TOTAL: "1"}, "CI_NODE_TOTAL is set, but CI_NODE_INDEX is not."),
        # One file for two shards: the second shard has no test.
        ({INDEX: "2", TOTAL: "2"}, "Browser shard 2 of 2 has no test."),
    ],
)
def test_a_wrong_setting_or_an_empty_shard_ends_the_run(
    setting: dict[str, str], message: str
) -> None:
    run = _collect(SMOKE, **setting)
    assert run.returncode == pytest.ExitCode.USAGE_ERROR, run.stdout + run.stderr
    assert f"ERROR: {message}" in run.stderr


def test_the_public_workflow_starts_each_shard_one_time() -> None:
    """The total is the count of matrix jobs, so the file cannot name another total."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"]["browser-smoke"]
    run = job["steps"][-1]

    shards = public_shards()
    assert list(job["strategy"]["matrix"]) == ["shard"]
    assert shards == list(range(1, len(shards) + 1))
    assert len(shards) >= 2
    # A failed shard must not stop the others: each trace proves its part.
    assert job["strategy"]["fail-fast"] is False
    assert run["env"] == {INDEX: "${{ matrix.shard }}", TOTAL: "${{ strategy.job-total }}"}
    # The exact commands: an earlier step can delete a test file or write to GITHUB_ENV.
    assert [step["run"] for step in job["steps"] if "run" in step] == [
        "uv python install 3.12",
        "npm ci\nnpm run build\n",
        "uv sync --all-extras --dev",
        "uv run playwright install --with-deps chromium",
        'uv run pytest --override-ini "addopts=" -p tests.hang_limit --timeout=600 '
        "--timeout-method=signal --no-header -v -m browser tests/browser/",
    ]
    # Only these keys: a condition can leave out a shard, and another shell can hide its failure.
    assert set(run) == {"name", "env", "run"}
    assert set(job) == {"name", "runs-on", "timeout-minutes", "needs", "strategy", "steps"}
    assert "defaults" not in workflow
    assert "PYTEST_ADDOPTS" not in workflow.get("env", {})
