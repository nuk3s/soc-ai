"""What ``scripts/demo/load_check.py`` judges: the memory that can end a process.

The script itself loads a running demo, so no test starts it.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from scripts.demo import load_check
from scripts.demo.load_check import MAX_GROUP_MB, MAX_OWN_MB, Group, Meter, memory_faults
from soc_ai.demo import limits

HOST_MB = 512


def faults(own: float, group: float, kills: int | None) -> list[str]:
    return memory_faults(own, group, kills, max_own=MAX_OWN_MB, max_group=MAX_GROUP_MB)


def test_the_memory_that_ends_a_process_breaks_a_bound() -> None:
    assert faults(MAX_OWN_MB, MAX_GROUP_MB, 0) == []
    assert faults(MAX_OWN_MB + 1, 0, None) == [
        f"the memory without the pages of files reached {MAX_OWN_MB + 1} MB"
    ]
    assert faults(1, MAX_GROUP_MB + 1, 0) == [
        f"the control group without the pages of files reached {MAX_GROUP_MB + 1} MB"
    ]
    assert faults(1, 1, 2) == ["the system ended 2 processes for lack of memory"]


def test_the_limits_fit_the_stop_for_new_copies_and_the_host() -> None:
    assert limits.NEW_COPY_RSS_STOP_BYTES / 2**20 < MAX_OWN_MB < MAX_GROUP_MB < HOST_MB


LOAD_PAGE = Path(__file__).parents[1] / "docs" / "dev" / "demo-load.md"


@pytest.mark.skipif(not LOAD_PAGE.exists(), reason="docs/dev is not part of the public tree")
def test_the_page_of_the_load_check_states_its_limits() -> None:
    text = " ".join(LOAD_PAGE.read_text(encoding="utf-8").split())
    assert f"Of the app and the grid, without the pages of files | {MAX_OWN_MB} MiB |" in text
    assert f"Of the control group, without the pages of files | {MAX_GROUP_MB} MiB |" in text


def test_the_meter_counts_the_pages_of_files_apart() -> None:
    meter = Meter([os.getpid()])
    meter.megabytes()
    assert 0 < meter.highest_own < meter.highest
    meter.highest = meter.highest_own = 0  # a new phase
    assert 0 < meter.most_own < meter.most


def _group(folder: Path, monkeypatch: pytest.MonkeyPatch, limit: str) -> Group:
    for name, value in {
        "memory.max": limit,
        "memory.peak": str(512 * 2**20),
        "memory.current": str(512 * 2**20),
        "memory.stat": f"anon 1\nfile {110 * 2**20}\nshmem {2 * 2**20}",
        "memory.events": "low 0\nmax 0\noom 1\noom_kill 1\n",
    }.items():
        (folder / name).write_text(f"{value}\n", encoding="utf-8")
    monkeypatch.setattr(load_check, "_group_folder", lambda _pid: folder)
    return Group(1)


def test_the_control_group_counts_only_with_a_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    group = _group(tmp_path, monkeypatch, str(512 * 2**20))
    assert (group.limit, group.peak(), group.kills()) == (512, 512, 0)
    group.sample()
    assert group.most_own == 404  # the pages of files do not count, and shared memory does
    # A kill before the check is no result of the check.
    (tmp_path / "memory.events").write_text("oom_kill 3\n", encoding="utf-8")
    assert group.kills() == 2
    # With no limit, other programs can be in the group.
    group = _group(tmp_path, monkeypatch, "max")
    group.sample()
    assert (group.limit, group.peak(), group.most_own) == (None, None, 0)
    (tmp_path / "memory.events").unlink()
    assert group.kills() is None
