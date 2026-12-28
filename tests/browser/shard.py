"""The split of the browser tests into shards, one for each job of a pipeline.

GitLab starts N jobs from ``parallel: N`` and gives each job CI_NODE_INDEX (1 to N) and
CI_NODE_TOTAL (N). The matrix of the GitHub workflow sets the same two variables. With
neither variable, the whole suite runs.

A file is never cut: the stacks have session scope, and a module can stop its own stack.
The split reads the names of the files and their counts of tests, and nothing else, so
each job of a pipeline computes the same split.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

import pytest

INDEX = "CI_NODE_INDEX"
TOTAL = "CI_NODE_TOTAL"


@dataclass(frozen=True)
class Shard:
    index: int  # the first shard is 1
    total: int


def _number(name: str, text: str) -> int:
    if not re.fullmatch(r"[0-9]+", text):
        raise pytest.UsageError(f"{name} is {text!r}. It must be a whole number.")
    return int(text)


def read_shard(environ: Mapping[str, str]) -> Shard | None:
    """The shard of this run, or None for the whole suite. A wrong setting is an error."""
    given = [name for name in (INDEX, TOTAL) if name in environ]
    if not given:
        return None
    if len(given) == 1:
        [missing] = {INDEX, TOTAL} - set(given)
        # GitLab sets the total to 1, and no index, in a job without `parallel:`.
        raise pytest.UsageError(
            f"{given[0]} is set, but {missing} is not. Set both for one shard, or neither "
            "for the whole suite. A GitLab job needs the key parallel: to get both."
        )
    index, total = _number(INDEX, environ[INDEX]), _number(TOTAL, environ[TOTAL])
    if total < 1:
        raise pytest.UsageError(f"{TOTAL} is {total}. It must be 1 or more.")
    if not 1 <= index <= total:
        raise pytest.UsageError(f"{INDEX} is {index}. It must be 1 to {total}.")
    return Shard(index, total)


def split(files: Mapping[str, int], total: int) -> list[list[str]]:
    """The files of each shard. ``files`` holds the count of tests of each file.

    The largest file goes first, each one to the shard with the fewest tests. The name
    decides between two files of one size, and the first shard between two of one load.
    """
    shards: list[list[str]] = [[] for _ in range(total)]
    loads = [0] * total
    for file in sorted(files, key=lambda file: (-files[file], file)):
        place = loads.index(min(loads))
        shards[place].append(file)
        loads[place] += files[file]
    return shards
