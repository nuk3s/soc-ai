"""scripts/testbed/build_fixtures.py joins fixture files into one grid."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import mock_es

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "scripts" / "testbed" / "build_fixtures.py"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _doc(doc_id: str, stamp: str) -> dict[str, Any]:
    return {"_index": "logs-x", "_id": doc_id, "_source": {"@timestamp": stamp}}


def _file(path: Path, **data: Any) -> Path:
    path.write_text(json.dumps(data))
    return path


def _join(out: Path, *inputs: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), "--out", str(out), *map(str, inputs)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def _stamps(path: Path) -> dict[str, str]:
    grid = mock_es.load_fixture(path, now=NOW)
    return {doc["_id"]: doc["_source"]["@timestamp"] for doc in grid.docs}


def test_each_file_keeps_the_times_it_has_alone(tmp_path: Path) -> None:
    """Two files with anchors months apart both land at now, as they do alone."""
    old = _file(
        tmp_path / "old.json",
        version=2,
        anchor="2026-01-05T12:00:00Z",
        alerts=[_doc("old-1", "2026-01-05T11:00:00.000Z")],
        documents=[_doc("old-2", "2025-12-20T12:00:00.000Z")],
    )
    new = _file(
        tmp_path / "new.json",
        version=2,
        anchor="2026-03-09T08:00:00.250Z",
        alerts=[_doc("new-1", "2026-03-09T07:30:00.250Z")],
    )
    out = tmp_path / "joined.json"

    result = _join(out, old, new)

    assert result.returncode == 0, result.stderr
    joined = _stamps(out)
    alone = {**_stamps(old), **_stamps(new)}
    assert joined.keys() == alone.keys() == {"old-1", "old-2", "new-1"}
    for doc_id, stamp in alone.items():
        gap = datetime.fromisoformat(joined[doc_id]) - datetime.fromisoformat(stamp)
        assert abs(gap.total_seconds()) <= 1, doc_id


def test_the_newest_alert_of_a_version_1_file_lands_at_now(tmp_path: Path) -> None:
    v1 = _file(
        tmp_path / "v1.json",
        alerts=[_doc("a", "2025-02-01T00:00:00.000Z"), _doc("b", "2025-02-01T06:00:00.000Z")],
    )
    v2 = _file(
        tmp_path / "v2.json",
        version=2,
        anchor="2026-03-09T08:00:00Z",
        alerts=[_doc("c", "2026-03-09T08:00:00.000Z")],
    )
    out = tmp_path / "joined.json"

    assert _join(out, v1, v2).returncode == 0

    stamps = _stamps(out)
    assert stamps["b"] == stamps["c"] == "2026-06-01T12:00:00.000Z"
    assert stamps["a"] == "2026-06-01T06:00:00.000Z"


def test_the_traffic_of_two_files_is_joined(tmp_path: Path) -> None:
    host = {"pattern": "office", "peers": []}
    silent = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z"}
    one = _file(tmp_path / "1.json", version=2, alerts=[], traffic={"hosts": {"192.0.2.1": host}})
    two = _file(
        tmp_path / "2.json",
        version=2,
        anchor="2026-01-02T00:00:00Z",
        alerts=[],
        traffic={"hosts": {"192.0.2.2": host}, "silent": [silent]},
    )
    out = tmp_path / "joined.json"

    assert _join(out, one, two).returncode == 0

    traffic = json.loads(out.read_text())["traffic"]
    assert traffic["hosts"].keys() == {"192.0.2.1", "192.0.2.2"}
    assert len(traffic["silent"]) == 1


def test_a_key_that_the_grid_does_not_read_is_dropped_and_named(tmp_path: Path) -> None:
    one = _file(tmp_path / "1.json", version=2, alerts=[], answers={"a": "sealed"})
    out = tmp_path / "joined.json"

    result = _join(out, one)

    assert result.returncode == 0
    assert "answers" in result.stderr
    assert "sealed" not in result.stderr + out.read_text()


@pytest.mark.parametrize("section", ["alerts", "documents"])
def test_two_documents_with_one_id_fail_and_write_nothing(tmp_path: Path, section: str) -> None:
    one = _file(tmp_path / "1.json", version=2, alerts=[_doc("same", "2026-01-01T00:00:00Z")])
    two = _file(tmp_path / "2.json", version=2, **{section: [_doc("same", "2026-01-02T00:00:00Z")]})
    out = tmp_path / "joined.json"

    result = _join(out, one, two)

    assert result.returncode == 1
    assert "same" in result.stderr
    assert not out.exists()


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("{", "not a readable JSON file"),
        ('{"key": 1}', "not a fixture file"),
        ('{"alerts": [{"_source": {}}]}', "alerts[0] has no _id"),
        ('{"alerts": [], "anchor": "soon"}', "the anchor is not an instant"),
    ],
)
def test_a_bad_input_fails_with_its_name(tmp_path: Path, text: str, words: str) -> None:
    """The loader of the fake grid serves an empty grid for such a file. The join must not."""
    bad = tmp_path / "bad.json"
    bad.write_text(text)
    out = tmp_path / "joined.json"

    result = _join(out, bad)

    assert result.returncode == 1
    assert str(bad) in result.stderr
    assert words in result.stderr
    assert not out.exists()


def test_two_descriptions_of_one_host_fail(tmp_path: Path) -> None:
    files = [
        _file(
            tmp_path / f"{pattern}.json",
            version=2,
            alerts=[],
            traffic={"hosts": {"192.0.2.1": {"pattern": pattern}}},
        )
        for pattern in ("office", "server")
    ]

    result = _join(tmp_path / "joined.json", *files)

    assert result.returncode == 1
    assert "192.0.2.1" in result.stderr


def test_an_output_in_a_missing_folder_gives_one_error_line(tmp_path: Path) -> None:
    one = _file(tmp_path / "1.json", version=2, alerts=[])
    out = tmp_path / "missing" / "joined.json"

    result = _join(out, one)

    assert result.returncode == 1
    assert result.stderr == f"ERROR: {out}: the write failed (FileNotFoundError)\n"


def test_the_build_knows_each_section_of_the_sample_data(tmp_path: Path) -> None:
    """A new section goes to the grid of the testbed, or the build names it as demo data."""
    sample = REPO / "soc_ai" / "demo" / "fixtures.json"
    done = _join(tmp_path / "out.json", sample)
    assert (done.returncode, done.stderr) == (0, "")
    # The control: a section that the build does not know.
    odd = _file(tmp_path / "odd.json", documents=[], planted=1)
    assert "not carried: planted" in _join(tmp_path / "out.json", odd).stderr
