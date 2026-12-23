"""Harness for scripts/consolidate-audit-indices.sh: the real script under bash.

The script merges soc-ai's daily audit indices into monthly ones and deletes a
daily index only after it proves the copy. It talks to Elasticsearch through
one command, ``so-elasticsearch-query`` on a Security Onion manager. Here
``ES_QUERY`` points at :mod:`tests.fake_so_es_query`, which answers from a
JSON state file, applies the one-node shard limit, and logs every request. So
the tests read what the script DID to the grid, and above all which indices
it deleted.

Production, 2026-12-12: 184 daily indices and 1000 of 1000 shards. The tests
build that shape small: a few days, a few records, and a shard limit the test
sets.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from soc_ai.audit.chain import GENESIS_PREV_HASH, compute_hash, verify_chain
from soc_ai.audit.logger import _AUDIT_INDEX_MAPPINGS, _AUDIT_INDEX_SETTINGS
from soc_ai.audit.verify import ChainVerifyResult, verify_audit_chain
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient

from tests.test_audit_verify import _FakeES

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "consolidate-audit-indices.sh"
FAKE = Path(__file__).resolve().parent / "fake_so_es_query.py"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not installed")

_MAY = "soc-ai-audit-2026.05"
_JUNE = "soc-ai-audit-2026.06"
_DAYS = ("soc-ai-audit-2026.05.29", "soc-ai-audit-2026.05.30", "soc-ai-audit-2026.05.31")
_JUNE_DAY = "soc-ai-audit-2026.06.01"
# Names the pattern matches that are not this trail's daily indices.
_DECOYS = (
    "soc-ai-audit-vm-2026.05.30",
    "soc-ai-audit-2026.05.31-restore",
    "soc-ai-audit-000001",
)


def _chain(start_seq: int, n: int, prev_hash: str, start: datetime) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(n):
        seq = start_seq + i
        content: dict[str, Any] = {
            "session_id": f"s{seq}",
            "kind": "tool_call",
            "payload": {"i": seq},
            "seq": seq,
            "prev_hash": prev_hash,
            "timestamp": (start + timedelta(minutes=i)).isoformat(),
        }
        digest = compute_hash(content, prev_hash)
        out.append({**content, "hash": digest})
        prev_hash = digest
    return out


def _trail() -> dict[str, dict[str, Any]]:
    """Three May days and one June day, one chain, ids as the logger writes them."""
    indices: dict[str, dict[str, Any]] = {}
    prev = GENESIS_PREV_HASH
    seq = 0
    for name, start in (
        (_DAYS[0], datetime(2026, 5, 29, 10, tzinfo=UTC)),
        (_DAYS[1], datetime(2026, 5, 30, 10, tzinfo=UTC)),
        (_DAYS[2], datetime(2026, 5, 31, 10, tzinfo=UTC)),
        (_JUNE_DAY, datetime(2026, 6, 1, 10, tzinfo=UTC)),
    ):
        records = _chain(seq, 3, prev, start)
        indices[name] = {"status": "open", "docs": {f"seq-{r['seq']}": r for r in records}}
        prev = records[-1]["hash"]
        seq += 3
    # A record from before the hash chain: an auto id, no seq, no hash.
    indices[_DAYS[0]]["docs"]["Xq3autoid0"] = {
        "session_id": "legacy",
        "kind": "tool_call",
        "timestamp": "2026-05-29T09:00:00+00:00",
    }
    for decoy in _DECOYS:
        indices[decoy] = {"status": "open", "docs": {"seq-0": {"kind": "other"}}}
    return indices


def _state(
    indices: dict[str, dict[str, Any]],
    *,
    limit: int = 1000,
    persistent: dict[str, str] | None = None,
    faults: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    return {
        "indices": indices,
        "settings": {
            "persistent": dict(persistent or {}),
            "transient": {},
            "defaults": {"cluster.max_shards_per_node": str(limit)},
        },
        "faults": dict(faults or {}),
    }


class _Run:
    def __init__(self, proc: subprocess.CompletedProcess[str], tmp_path: Path) -> None:
        self.proc = proc
        self.out = proc.stdout + proc.stderr
        self.state: dict[str, Any] = json.loads((tmp_path / "state.json").read_text())
        log = tmp_path / "calls.jsonl"
        lines = log.read_text().splitlines() if log.exists() else []
        self.calls: list[dict[str, Any]] = [json.loads(line) for line in lines]

    @property
    def indices(self) -> dict[str, Any]:
        result: dict[str, Any] = self.state["indices"]
        return result

    def deleted(self) -> list[str]:
        return [c["path"] for c in self.calls if c["method"] == "DELETE" and "/" not in c["path"]]

    def mutations(self) -> list[dict[str, Any]]:
        """Requests that change an index or a setting. Clearing a scroll changes neither."""
        return [
            c
            for c in self.calls
            if (c["method"] in {"PUT", "DELETE"} and c["path"] != "_search/scroll")
            or c["path"].startswith("_reindex")
        ]

    def limit_puts(self) -> list[Any]:
        puts = [c for c in self.calls if c["method"] == "PUT"]
        return [c["body"] for c in puts if c["path"] == "_cluster/settings"]


def _run(tmp_path: Path, state: dict[str, Any], *args: str) -> _Run:
    (tmp_path / "state.json").write_text(json.dumps(state))
    (tmp_path / "calls.jsonl").unlink(missing_ok=True)
    wrapper = tmp_path / "fake-es-query"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" "$@"\n')
    wrapper.chmod(0o755)
    env = {
        # python3 must resolve; the interpreter running this suite exists.
        "PATH": f"{Path(sys.executable).parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
        "ES_QUERY": str(wrapper),
        "FAKE_ES_STATE": str(tmp_path / "state.json"),
        "FAKE_ES_LOG": str(tmp_path / "calls.jsonl"),
        # Two records per lookup and three per read page, so the comparison
        # has to page, and a read page splits into lookups of two sizes.
        "PAGE_SIZE": "2",
        "READ_SIZE": "3",
    }
    proc = subprocess.run(
        ["bash", str(SCRIPT), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return _Run(proc, tmp_path)


def test_the_dry_run_prints_the_plan_and_changes_nothing(tmp_path: Path) -> None:
    state = _state(_trail())
    run = _run(tmp_path, state)
    assert run.proc.returncode == 0, run.out
    for name in (*_DAYS, _JUNE_DAY):
        assert name in run.out
    assert "dry run" in run.out
    assert "The merge frees 2 shards." in run.out
    assert run.mutations() == []
    assert run.indices == state["indices"]


def test_apply_merges_each_day_into_its_month_with_the_same_ids(tmp_path: Path) -> None:
    trail = _trail()
    run = _run(tmp_path, _state(trail), "--apply")
    assert run.proc.returncode == 0, run.out

    assert sorted(run.deleted()) == sorted([*_DAYS, _JUNE_DAY])
    for decoy in _DECOYS:
        assert run.indices[decoy] == trail[decoy]
    may = run.indices[_MAY]
    # The settings and the mapping of the logger's own create. The logger
    # finds this index and uses it as it is, so the two must agree.
    assert may["created_with"] == {
        "settings": _AUDIT_INDEX_SETTINGS["index"],
        "mappings": _AUDIT_INDEX_MAPPINGS,
    }
    expected = {k: v for day in _DAYS for k, v in trail[day]["docs"].items()}
    assert may["docs"] == expected
    assert run.indices[_JUNE]["docs"] == trail[_JUNE_DAY]["docs"]

    chained = [d for i in (_MAY, _JUNE) for d in run.indices[i]["docs"].values() if "seq" in d]
    ok, broken = verify_chain(sorted(chained, key=lambda r: int(r["seq"])))
    assert (ok, broken) == (True, None)

    # A second run finds nothing to do and deletes nothing.
    again = _run(tmp_path, run.state, "--apply")
    assert again.proc.returncode == 0, again.out
    assert "There is no daily audit index to merge." in again.out
    assert again.deleted() == []


def test_a_lost_record_keeps_its_daily_index(tmp_path: Path) -> None:
    """The copy loses one record: the count does not prove, so no delete."""
    trail = _trail()
    state = _state(trail, faults={"reindex_drop_last": [_DAYS[1]]})
    run = _run(tmp_path, state, "--apply")

    assert run.proc.returncode == 1, run.out
    assert _DAYS[1] not in run.deleted()
    assert run.indices[_DAYS[1]] == trail[_DAYS[1]]
    assert f"Kept: {_DAYS[1]}" in run.out
    assert "Missing: 1." in run.out
    # The other days are proven and merged.
    assert sorted(run.deleted()) == sorted([_DAYS[0], _DAYS[2], _JUNE_DAY])


def test_a_record_written_during_the_merge_keeps_its_daily_index(tmp_path: Path) -> None:
    trail = _trail()
    state = _state(trail, faults={"write_during_merge": [_DAYS[2]]})
    run = _run(tmp_path, state, "--apply")

    assert run.proc.returncode == 1, run.out
    assert _DAYS[2] not in run.deleted()
    assert "late-write" in run.indices[_DAYS[2]]["docs"]


def test_a_record_with_the_same_id_and_other_content_keeps_its_daily_index(
    tmp_path: Path,
) -> None:
    """The monthly index already holds ``seq-3`` with other content.

    The copy refuses the second ``seq-3`` as a conflict. A check on the id
    alone would call the copy complete and delete the only copy of the daily
    record. The script finds the clash before the copy, so it copies none of
    the other records of that day either.
    """
    trail = _trail()
    other = dict(trail[_DAYS[1]]["docs"]["seq-3"], session_id="another-writer", hash="f" * 64)
    trail[_MAY] = {"status": "open", "docs": {"seq-3": other}}
    run = _run(tmp_path, _state(trail), "--apply")

    assert run.proc.returncode == 1, run.out
    assert _DAYS[1] not in run.deleted()
    assert run.indices[_DAYS[1]] == trail[_DAYS[1]]
    assert run.indices[_MAY]["docs"]["seq-3"] == other
    assert "seq-4" not in run.indices[_MAY]["docs"]
    assert "seq-5" not in run.indices[_MAY]["docs"]
    assert f"Kept: {_DAYS[1]}. The index {_MAY} holds 1 of its ids with other content." in run.out
    assert "Look at the record with the id seq-3." in run.out


def _two_epochs_in_one_month() -> dict[str, dict[str, Any]]:
    """Two chain epochs whose ids meet in one month.

    Epoch A holds seq 0 to 2 on 05.29 and seq 3 to 5 on 05.30. A restart whose
    head read failed starts epoch B at genesis on 05.30, with seq 0 and 1, and
    B continues with seq 2 and 3 on 05.31. The ids are ``seq-N`` since
    2026-09-06, so B's ids are A's ids. Each daily index holds each id once,
    and the verifier reads the trail as two intact epochs.
    """
    a1 = _chain(0, 3, GENESIS_PREV_HASH, datetime(2026, 5, 29, 10, tzinfo=UTC))
    a2 = _chain(3, 3, a1[-1]["hash"], datetime(2026, 5, 30, 8, tzinfo=UTC))
    b1 = _chain(0, 2, GENESIS_PREV_HASH, datetime(2026, 5, 30, 20, tzinfo=UTC))
    b2 = _chain(2, 2, b1[-1]["hash"], datetime(2026, 5, 31, 9, tzinfo=UTC))

    def docs(records: list[dict[str, Any]]) -> dict[str, Any]:
        return {f"seq-{r['seq']}": r for r in records}

    return {
        _DAYS[0]: {"status": "open", "docs": docs(a1)},
        _DAYS[1]: {"status": "open", "docs": docs([*a2, *b1])},
        _DAYS[2]: {"status": "open", "docs": docs(b2)},
    }


async def _verify_all(settings: Settings, indices: dict[str, Any]) -> ChainVerifyResult:
    records = [doc for index in indices.values() for doc in index["docs"].values()]
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=_FakeES(records)):
        elastic = ElasticClient(settings)
    return await verify_audit_chain(elastic, "soc-ai-audit")


async def test_two_epochs_in_one_month_copy_nothing_they_cannot_merge(
    tmp_path: Path, settings_kratos: Settings
) -> None:
    """A clash on an id keeps its daily index, and copies none of its records.

    The script compares each daily index with the monthly index BEFORE the
    copy. Before that order, the copy put epoch A's seq 3 to 5 into the
    monthly index, the comparison then found B's seq-0 and seq-1 there with
    other content and kept 05.30, and A's records existed twice under
    ``soc-ai-audit-*``. The verifier reported three duplicate positions, and
    each rerun left the same state.
    """
    trail = _two_epochs_in_one_month()
    before = await _verify_all(settings_kratos, trail)
    assert (before.ok, before.records_verified, before.duplicate_seqs) == (True, 10, 0)

    run = _run(tmp_path, _state(trail), "--apply")

    assert run.proc.returncode == 1, run.out
    assert run.deleted() == [_DAYS[0]]
    assert run.indices[_DAYS[1]] == trail[_DAYS[1]]
    assert run.indices[_DAYS[2]] == trail[_DAYS[2]]
    # No record of a kept daily index exists in the monthly index.
    assert run.indices[_MAY]["docs"] == trail[_DAYS[0]]["docs"]
    copies = [c["body"]["source"]["index"] for c in run.calls if c["path"].startswith("_reindex")]
    assert copies == [_DAYS[0]]
    assert f"Kept: {_DAYS[1]}" in run.out
    assert f"Kept: {_DAYS[2]}" in run.out
    assert "seq-0" in run.out

    after = await _verify_all(settings_kratos, run.indices)
    assert (after.ok, after.records_verified, after.duplicate_seqs) == (True, 10, 0)
    assert after.epochs == before.epochs

    # A second run copies nothing, deletes nothing, and changes nothing.
    again = _run(tmp_path, run.state, "--apply")
    assert again.proc.returncode == 1, again.out
    assert again.deleted() == []
    assert not [c for c in again.calls if c["path"].startswith("_reindex")]
    assert again.indices == run.indices


def test_the_dry_run_names_the_ids_that_clash_in_a_month(tmp_path: Path) -> None:
    """The operator sees each clash before --apply, also before the monthly index exists."""
    trail = _two_epochs_in_one_month()
    run = _run(tmp_path, _state(trail))

    assert run.proc.returncode == 0, run.out
    assert run.mutations() == []
    assert run.indices == trail
    lines = run.out.splitlines()
    day_29 = next(line for line in lines if _DAYS[0] in line)
    day_30 = next(line for line in lines if _DAYS[1] in line)
    day_31 = next(line for line in lines if _DAYS[2] in line)
    assert "other content" not in day_29
    # 05.30 meets 05.29 on seq-0 and seq-1. 05.30 stays, so 05.31 meets only
    # 05.29, on seq-2: the plan is what --apply then does.
    assert "holds 2 of its ids with other content" in day_30
    assert "holds 1 of its ids with other content" in day_31
    assert "Look at the record with the id seq-0." in run.out
    assert "Look at the record with the id seq-2." in run.out


def test_a_full_grid_stops_with_the_command_that_raises_the_limit(tmp_path: Path) -> None:
    trail = _trail()
    full = len(trail)
    run = _run(tmp_path, _state(trail, limit=full), "--apply")

    assert run.proc.returncode == 3, run.out
    assert "no free shard" in run.out
    command = (
        "sudo so-elasticsearch-query _cluster/settings -X PUT -d "
        f'\'{{"persistent":{{"cluster.max_shards_per_node":{full + 50}}}}}\''
    )
    assert command in run.out
    assert '{"persistent":{"cluster.max_shards_per_node":null}}' in run.out
    # Other index creations take shards of a raised limit too: the advice leaves a margin.
    assert f"--raise-limit {full + 50}" in run.out
    assert run.deleted() == []
    assert not [c for c in run.calls if c["path"].startswith("_reindex")]
    assert run.indices == trail


def test_raise_limit_merges_and_restores_the_default(tmp_path: Path) -> None:
    trail = _trail()
    full = len(trail)
    run = _run(tmp_path, _state(trail, limit=full), "--apply", "--raise-limit", str(full + 5))

    assert run.proc.returncode == 0, run.out
    assert sorted(run.deleted()) == sorted([*_DAYS, _JUNE_DAY])
    assert run.limit_puts() == [
        {"persistent": {"cluster.max_shards_per_node": full + 5}},
        {"persistent": {"cluster.max_shards_per_node": None}},
    ]
    assert run.state["settings"]["persistent"] == {}


def test_raise_limit_restores_an_earlier_value_after_a_failure(tmp_path: Path) -> None:
    trail = _trail()
    full = len(trail)
    state = _state(
        trail,
        persistent={"cluster.max_shards_per_node": str(full)},
        faults={"reindex_drop_last": [_DAYS[0]]},
    )
    run = _run(tmp_path, state, "--apply", "--raise-limit", str(full + 5))

    assert run.proc.returncode == 1, run.out
    assert _DAYS[0] not in run.deleted()
    assert run.limit_puts()[-1] == {"persistent": {"cluster.max_shards_per_node": str(full)}}
    assert run.state["settings"]["persistent"] == {"cluster.max_shards_per_node": str(full)}


def test_raise_limit_needs_apply_and_a_higher_number(tmp_path: Path) -> None:
    trail = _trail()
    dry = _run(tmp_path, _state(trail), "--raise-limit", "2000")
    assert dry.proc.returncode == 2
    assert dry.calls == []
    lower = _run(tmp_path, _state(trail, limit=1000), "--apply", "--raise-limit", "900")
    assert lower.proc.returncode == 2
    assert lower.limit_puts() == []
    assert lower.deleted() == []


def test_a_daily_index_with_a_recent_record_waits_for_a_later_run(tmp_path: Path) -> None:
    """soc-ai can still write to the newest daily index in the shard-limit fallback."""
    trail = _trail()
    fresh = _chain(12, 1, "0" * 64, datetime.now(UTC) - timedelta(minutes=1))
    trail["soc-ai-audit-2026.12.07"] = {"status": "open", "docs": {"seq-12": fresh[0]}}
    run = _run(tmp_path, _state(trail), "--apply")

    assert run.proc.returncode == 0, run.out
    assert "soc-ai-audit-2026.12.07" not in run.deleted()
    assert "Kept: soc-ai-audit-2026.12.07 took a record in the last 15 minutes." in run.out
    assert not [
        c
        for c in run.calls
        if c["path"].startswith("_reindex") and c["body"]["source"]["index"].endswith("12.07")
    ]
    assert sorted(run.deleted()) == sorted([*_DAYS, _JUNE_DAY])


def test_each_read_of_a_daily_index_follows_a_refresh_of_it(tmp_path: Path) -> None:
    """A search sees a record after the next refresh.

    soc-ai can write to the newest daily index in the shard-limit fallback. A
    record it wrote less than a second before the recent check or the final
    count is invisible to both without a refresh, and the delete then takes it.
    """
    run = _run(tmp_path, _state(_trail()), "--apply")
    assert run.proc.returncode == 0, run.out

    for day in _DAYS:
        calls = [c for c in run.calls if c["path"].split("/", 1)[0] == day]
        steps = [c["path"].split("/", 1)[-1] if "/" in c["path"] else c["method"] for c in calls]
        # The merge of the day opens with a refresh and the recent check.
        first_refresh = steps.index("_refresh")
        assert steps[first_refresh + 1] == "_count", steps
        # It closes with a refresh, the final count, and the delete.
        assert steps[-3:] == ["_refresh", "_count", "DELETE"], steps


def test_a_stopped_merge_completes_on_the_next_run(tmp_path: Path) -> None:
    """An earlier run copied part of a day and stopped before the delete."""
    trail = _trail()
    copied = dict(list(trail[_DAYS[0]]["docs"].items())[:2])
    trail[_MAY] = {"status": "open", "docs": copied}
    run = _run(tmp_path, _state(trail), "--apply")

    assert run.proc.returncode == 0, run.out
    assert _DAYS[0] in run.deleted()
    assert "Copies already there: 2." in run.out
    expected = {k: v for day in _DAYS for k, v in trail[day]["docs"].items()}
    assert run.indices[_MAY]["docs"] == expected
    assert not [c for c in run.calls if c["method"] == "PUT" and c["path"] == _MAY]


def test_a_closed_daily_index_is_left_alone(tmp_path: Path) -> None:
    trail = _trail()
    trail[_DAYS[2]]["status"] = "close"
    run = _run(tmp_path, _state(trail), "--apply")

    assert run.proc.returncode == 0, run.out
    assert _DAYS[2] not in run.deleted()
    assert f"Skipped: {_DAYS[2]} is closed." in run.out


# ── the usage and the cost of a run (range verification, 2026-12-12) ─────────


def test_help_through_stdin_prints_the_usage(tmp_path: Path) -> None:
    """The documented form pipes the script into bash, so "$0" is "bash".

    usage() read the header of "$0", and --help printed nothing.
    """
    proc = subprocess.run(
        ["bash", "-s", "--", "--help"],
        stdin=SCRIPT.open(encoding="utf-8"),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        cwd=tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert "consolidate-audit-indices.sh" in proc.stdout
    assert "--apply" in proc.stdout
    assert "--raise-limit N" in proc.stdout
    assert "RECENT_MINUTES" in proc.stdout


def _searches(run: _Run) -> list[str]:
    return [c["path"] for c in run.calls if c["path"].split("?", 1)[0].endswith("/_search")]


def test_the_dry_run_reads_each_index_once(tmp_path: Path) -> None:
    """The clash check of the dry run read every earlier day of the month for each day.

    On the range 34 daily indices and 14,918 records took 101.9 s and 179
    calls, with searches across up to 21 indices. The calls grew with the
    square of the days of a month. The dry run now reads each index of a
    month once and compares the ids in memory.
    """
    trail = _trail()
    trail[_MAY] = {"status": "open", "docs": {}}
    run = _run(tmp_path, _state(trail))

    assert run.proc.returncode == 0, run.out
    searches = _searches(run)
    assert not [path for path in searches if "," in path.split("/", 1)[0]], searches
    opened = sorted(path.split("/", 1)[0] for path in searches)
    assert opened == sorted([_MAY, *_DAYS, _JUNE_DAY]), opened
    assert run.mutations() == []


def test_the_dry_run_finds_the_same_clashes_with_the_monthly_index(tmp_path: Path) -> None:
    """A clash with a record of the monthly index, in one read of each index."""
    trail = _trail()
    other = dict(trail[_DAYS[1]]["docs"]["seq-3"], session_id="another-writer", hash="f" * 64)
    trail[_MAY] = {"status": "open", "docs": {"seq-3": other}}
    run = _run(tmp_path, _state(trail))

    assert run.proc.returncode == 0, run.out
    day_30 = next(line for line in run.out.splitlines() if _DAYS[1] in line)
    assert "holds 1 of its ids with other content" in day_30
    assert "Look at the record with the id seq-3." in run.out


def test_a_run_states_the_work_before_it_starts(tmp_path: Path) -> None:
    """The operator learns the size of the work and a time before the first index."""
    run = _run(tmp_path, _state(_trail()))
    assert run.proc.returncode == 0, run.out
    lines = run.out.splitlines()
    work = next(i for i, line in enumerate(lines) if line.startswith("The work:"))
    first_month = next(i for i, line in enumerate(lines) if line.startswith("Month "))
    assert work < first_month
    # 3 May days and 1 June day. The first May day holds a record from before
    # the chain, so 13 records. A read page holds 3 records: 2 pages for the
    # first day, and 1 page for each other day.
    assert lines[work] == "The work: 4 daily indices in 2 months, with 13 records."
    assert "takes 5 pages of 3 records" in run.out
    assert "The dry run sends about" in run.out
    assert "One request took" in run.out

    apply = _run(tmp_path, _state(_trail()), "--apply")
    assert apply.proc.returncode == 0, apply.out
    assert "The merge sends at least" in apply.out
