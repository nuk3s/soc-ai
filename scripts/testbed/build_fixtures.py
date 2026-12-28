"""Join fixture files into one file for ``scripts/demo/mock_es.py --fixtures``.

Run: .venv/bin/python scripts/testbed/build_fixtures.py --out FILE IN1 IN2 ...

The output is a version 2 file. The fake grid moves its times one time at load,
so that its ``anchor`` lands at now. Each input has its own anchor, so the join
first moves the times of each input to one common anchor. A version 1 file has no
anchor, and the fake grid moves its newest alert to now. So the newest alert is
the anchor of such a file here.

The join carries ``alerts``, ``documents`` and ``traffic``. It drops the sections
of the demo fixture file that fill the store of the public demo. It names each
other key on stderr and drops it, because the fake grid does not read it.

The join fails, and it writes no file, when:
  - an input is not a fixture file, or a document in it has no usable ``_id``
  - two documents have the same ``_id``
  - two inputs describe the traffic of one host differently
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from datetime import timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = Path(__file__).resolve().parents[2]
CARRIED = {"version", "anchor", "alerts", "documents", "traffic"}
# The sections of soc_ai/demo/fixtures.json for the store and the console of the
# demo. A copy makes its own investigations, so none of them goes to the grid.
DEMO_ONLY = {
    "autotriage",
    "backtests",
    "chats",
    "hunt_schedules",
    "hunts",
    "investigations",
    "quality_snapshots",
    "replays",
    "tables",
    "weekly_profiles",
}


class JoinError(ValueError):
    """The inputs do not make one grid."""


def _load_mock() -> ModuleType:
    """The fake grid itself, so that both read a time with the same code."""
    name = "soc_ai_testbed_mock_es"
    folder = str(REPO / "scripts" / "demo")
    if folder not in sys.path:
        sys.path.insert(0, folder)  # mock_es imports demo_dataset beside it
    spec = importlib.util.spec_from_file_location(name, Path(folder) / "mock_es.py")
    if spec is None or spec.loader is None:
        raise JoinError("scripts/demo/mock_es.py does not load")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up here
    spec.loader.exec_module(module)
    return module


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise JoinError(f"{path}: not a readable JSON file ({type(exc).__name__})") from None
    if not isinstance(data, dict) or not ({"alerts", "documents"} & data.keys()):
        raise JoinError(f"{path}: not a fixture file, no alerts and no documents")
    return data


def _docs(path: Path, data: dict[str, Any], section: str) -> list[dict[str, Any]]:
    docs = data.get(section, [])
    if not isinstance(docs, list):
        raise JoinError(f"{path}: {section} is not a list")
    for number, doc in enumerate(docs):
        usable = isinstance(doc, dict) and isinstance(doc.get("_source"), dict)
        if not usable or not isinstance(doc.get("_id"), str) or not doc["_id"]:
            raise JoinError(f"{path}: {section}[{number}] has no _id or no _source")
    return docs


def _anchor_ms(mock: ModuleType, path: Path, data: dict[str, Any], docs: list[Any]) -> int | None:
    """The instant of the file that lands at now. None for a file with no document."""
    anchor = data.get("anchor")
    if anchor is not None:
        found = mock._text_ms(anchor) if isinstance(anchor, str) else None
        if found is None:
            raise JoinError(f"{path}: the anchor is not an instant")
        return int(found)
    stamps = [mock._value_ms(doc["_source"].get("@timestamp")) for doc in docs]
    return max((int(stamp) for stamp in stamps if stamp is not None), default=None)


def _join_traffic(path: Path, joined: dict[str, Any], extra: Any) -> None:
    if not isinstance(extra, dict) or extra.keys() - {"hosts", "silent"}:
        raise JoinError(f"{path}: the traffic model has an unknown form")
    hosts = joined.setdefault("hosts", {})
    for address, model in (extra.get("hosts") or {}).items():
        if hosts.setdefault(address, model) != model:
            raise JoinError(f"{path}: another file describes the traffic of {address} differently")
    joined.setdefault("silent", []).extend(extra.get("silent") or [])


def join(paths: list[Path]) -> dict[str, Any]:
    """The one grid of ``paths``."""
    mock = _load_mock()
    files: list[tuple[Path, dict[str, Any], int | None]] = []
    owner: dict[str, Path] = {}
    for path in paths:
        data = _read(path)
        docs = _docs(path, data, "alerts") + _docs(path, data, "documents")
        for doc in docs:
            if doc["_id"] in owner:
                raise JoinError(f"{path}: the _id {doc['_id']} is also in {owner[doc['_id']]}")
            owner[doc["_id"]] = path
        dropped = sorted(data.keys() - CARRIED - DEMO_ONLY)
        if dropped:
            print(f"{path}: not carried: {', '.join(dropped)}", file=sys.stderr)
        files.append((path, data, _anchor_ms(mock, path, data, docs)))

    # A common anchor on a whole second keeps the shift of the loader exact.
    common = -(-max((ms for _, _, ms in files if ms is not None), default=0) // 1000) * 1000
    out: dict[str, Any] = {
        "version": 2,
        "anchor": mock._ms_text(common),
        "alerts": [],
        "documents": [],
        "traffic": {},
    }
    for path, data, anchor in files:
        # Whole seconds, as in the loader, so that two forms of one instant agree.
        delta = timedelta(seconds=(common - anchor) // 1000 if anchor is not None else 0)
        for section in ("alerts", "documents"):
            out[section].extend(mock.shift_times(data.get(section, []), delta))
        if data.get("traffic"):
            _join_traffic(path, out["traffic"], mock.shift_times(data["traffic"], delta))
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Join fixture files into one file.")
    parser.add_argument("--out", type=Path, required=True, metavar="FILE")
    parser.add_argument("inputs", type=Path, nargs="+", metavar="IN")
    args = parser.parse_args()
    try:
        joined = join(args.inputs)
    except JoinError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    fresh = args.out.with_name(f".{args.out.name}.new")
    try:
        fresh.write_text(json.dumps(joined), encoding="utf-8")
        fresh.replace(args.out)
    except OSError as exc:
        print(f"ERROR: {args.out}: the write failed ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(
        f"{args.out}: {len(joined['alerts'])} alerts and {len(joined['documents'])} documents "
        f"from {len(args.inputs)} file{'' if len(args.inputs) == 1 else 's'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
