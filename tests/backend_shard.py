"""The split of the backend suite into shards, one for each job of a pipeline.

The CI jobs load this module as a plugin: ``-p tests.backend_shard``. The two variables of
``tests/browser/shard.py`` name the shard: CI_NODE_INDEX (1 to N) and CI_NODE_TOTAL (N).
With neither variable, the whole suite runs. A run without the plugin never splits.

A file is never cut, so each test is in the shard of its file and in no other. The split
reads the names of the collected files and ``backend_weights.json``, and nothing else, so
each job of a pipeline computes the same split.

``backend_weights.json`` holds the seconds of each file that needs 10 seconds or more.
Each other file has the weight of an average short file. An old weight makes the shards
less equal, and it never loses a test. To write the weights again, run the suite one time
and read its report:

    uv run pytest -n auto --dist loadfile -o junit_family=xunit1 --junitxml=/tmp/backend.xml
    uv run python -m tests.backend_shard /tmp/backend.xml
"""

from __future__ import annotations

import json
import os
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from pathlib import Path

import pytest

from tests.browser.shard import INDEX, TOTAL, Shard, read_shard, split

WEIGHTS = Path(__file__).with_name("backend_weights.json")
LONG = 10  # seconds
SHORT = 2  # the weight of a file that the table does not name


def read_backend_shard(environ: Mapping[str, str]) -> Shard | None:
    """The shard of this run, or None for the whole suite."""
    # GitLab sets the total to 1, and no index, in a job that it does not split.
    if environ.get(TOTAL) == "1" and INDEX not in environ:
        return None
    return read_shard(environ)


def weigh(files: Iterable[str]) -> dict[str, int]:
    table: dict[str, int] = json.loads(WEIGHTS.read_text(encoding="utf-8"))
    return {file: table.get(file, SHORT) for file in files}


def _file(item: pytest.Item) -> str:
    return item.nodeid.split("::")[0]


# trylast: `-m` and `-k` select first.
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Keep the tests of this shard. The order of the suite stays."""
    shard = read_backend_shard(os.environ)
    if shard is None:
        return
    weights = weigh({_file(item) for item in items})
    mine = set(split(weights, shard.total)[shard.index - 1])
    config.hook.pytest_deselected(items=[item for item in items if _file(item) not in mine])
    items[:] = [item for item in items if _file(item) in mine]


def pytest_report_header() -> str:
    shard = read_backend_shard(os.environ)
    if shard is None:
        return "Backend tests with no shard."
    return f"Backend shard {shard.index} of {shard.total}."


def measured(report: Path) -> dict[str, int]:
    """The seconds of each long file of a JUnit report."""
    seconds: dict[str, float] = {}
    for case in ET.parse(report).iter("testcase"):
        file = case.attrib["file"]
        seconds[file] = seconds.get(file, 0) + float(case.attrib["time"])
    return {file: round(took) for file, took in sorted(seconds.items()) if took >= LONG}


if __name__ == "__main__":
    WEIGHTS.write_text(json.dumps(measured(Path(sys.argv[1])), indent=1) + "\n", encoding="utf-8")
