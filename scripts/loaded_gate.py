"""Plan and count the shards of ``scripts/loaded-gate.sh``.

``collect`` writes the list of collected tests, ``plan`` splits the test files into
shards, and ``summary`` compares the junit files of all shards with that list.
"""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LISTED_NAMES = 40


def test_key(nodeid: str) -> str:
    """Return the name that the junit file gives to a test."""
    address, bracket, params = nodeid.partition("[")
    names = address.split("::")
    names[0] = names[0].replace("/", ".").removesuffix(".py")
    names[-1] += bracket + params
    return ".".join(names[:-1]) + "::" + names[-1]


def collect(out: Path, args: list[str]) -> int:
    """Collect the tests and write ``[{"file", "id"}, ...]``."""
    import pytest

    class Collector:
        def pytest_collection_finish(self, session: pytest.Session) -> None:
            rows = []
            for item in session.items:
                path = item.path
                name = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
                rows.append({"file": name, "id": item.nodeid})
            out.write_text(json.dumps(rows))

    return int(pytest.main([*args, "--collect-only", "-qqq"], plugins=[Collector()]))


def read_times(path: Path | None) -> dict[str, float]:
    """Read seconds per file from a table with the columns ``seconds`` and ``file``."""
    if path is None or not path.is_file():
        return {}
    lines = path.read_text().splitlines()
    columns = lines[0].split("\t")
    seconds, name = columns.index("seconds"), columns.index("file")
    rows = [line.split("\t") for line in lines[1:] if line]
    return {row[name]: float(row[seconds]) for row in rows}


def plan(rows: list[dict[str, str]], times: dict[str, float], shards: int) -> list[list[str]]:
    """Give each file to the shard with the least work, the slowest file first.

    A file without a time counts with the mean time of a test of the known files.
    """
    tests = Counter(row["file"] for row in rows)
    known = [name for name in tests if name in times]
    known_tests = sum(tests[name] for name in known)
    mean = sum(times[name] for name in known) / known_tests if known_tests else 1.0
    weight = {name: times.get(name, count * mean) for name, count in tests.items()}
    split: list[list[str]] = [[] for _ in range(min(shards, len(tests)))]
    load = [0.0] * len(split)
    for name in sorted(weight, key=lambda n: (-weight[n], n)):
        target = load.index(min(load))
        split[target].append(name)
        load[target] += weight[name]
    return split


class Result:
    """The outcome of one repeat over all of its shards."""

    def __init__(self) -> None:
        self.outcomes: Counter[str] = Counter()
        self.problems: list[str] = []
        self.failed: list[str] = []
        self.missing: list[str] = []
        self.seconds: Counter[str] = Counter()
        self.expected = 0

    @property
    def total(self) -> int:
        return self.outcomes.total()

    @property
    def ok(self) -> bool:
        return not (self.failed or self.problems or self.missing) and self.total == self.expected


def _outcome(case: ET.Element) -> str:
    if case.find("failure") is not None or case.find("error") is not None:
        return "failed"
    return "skipped" if case.find("skipped") is not None else "passed"


def read_shard(folder: Path, result: Result) -> list[tuple[str, str]]:
    """Return (test, outcome) for each entry of the junit file of one shard."""
    code = (folder / "exit").read_text().strip() if (folder / "exit").is_file() else "none"
    # 1 means that a test failed, and the junit file then names that test.
    if code not in {"0", "1"}:
        reason = " (time limit of the shard)" if code in {"124", "137"} else ""
        result.problems.append(f"{folder.name}: exit code {code}{reason}, see {folder}/log")
    try:
        cases = list(ET.parse(folder / "junit.xml").iter("testcase"))
    except (OSError, ET.ParseError) as exc:
        result.problems.append(f"{folder.name}: no readable junit file: {exc}")
        return []
    entries = []
    for case in cases:
        if not case.get("name"):  # pytest writes such an entry when a signal stops it
            continue
        name = f"{case.get('classname', '')}::{case.get('name', '')}"
        entries.append((name, _outcome(case)))
        result.seconds[case.get("classname", "")] += float(case.get("time") or 0)
    if code == "1" and not any(outcome == "failed" for _, outcome in entries):
        result.problems.append(f"{folder.name}: exit code 1 without a failed test")
    return entries


def count(rows: list[dict[str, str]], folders: list[Path]) -> Result:
    """Compare the junit entries of all shards with the collected tests."""
    result = Result()
    result.expected = len(rows)
    wanted = Counter(test_key(row["id"]) for row in rows)
    seen: dict[str, list[str]] = {}
    for folder in folders:
        for name, outcome in read_shard(folder, result):
            seen.setdefault(name, []).append(outcome)
    for name, outcomes in seen.items():
        failures = outcomes.count("failed")
        if failures:
            result.failed.append(name)
        if name not in wanted:
            # A skip of a whole module is an entry that the collection does not list.
            if set(outcomes) - {"failed", "skipped"}:
                result.problems.append(f"the collection does not list {name}")
            continue
        # A test that fails and then fails again in its teardown has two entries.
        extra = len(outcomes) - wanted[name]
        for _ in range(min(max(extra, 0), failures - 1)):
            outcomes.remove("failed")
        result.outcomes.update(outcomes)
    for name, number in wanted.items():
        if len(seen.get(name, [])) < number:
            result.missing.append(name)
    return result


def write_times(rows: list[dict[str, str]], seconds: Counter[str], out: Path) -> None:
    """Write the seconds of each file. The next plan reads them."""
    files = Counter(row["file"] for row in rows)
    by_module: Counter[str] = Counter()
    modules = {name.replace("/", ".").removesuffix(".py"): name for name in files}
    for classname, value in seconds.items():
        module = classname
        while module and module not in modules:
            module = module.rpartition(".")[0]
        if module:
            by_module[modules[module]] += value
    lines = ["seconds\ttests\tfile"]
    lines += [f"{value:.1f}\t{files[name]}\t{name}" for name, value in by_module.most_common()]
    out.write_text("\n".join(lines) + "\n")


def _listed(title: str, names: list[str]) -> None:
    if names:
        print(f"{title}:")
        print("\n".join(f"  {name}" for name in names[:LISTED_NAMES]))
        if len(names) > LISTED_NAMES:
            print(f"  and {len(names) - LISTED_NAMES} more")


def summary(out: Path, repeats: int) -> int:
    rows = json.loads((out / "collected.json").read_text())
    good = True
    totals: Counter[str] = Counter()
    slowest = (0, "none")
    print("\n== Loaded gate ==")
    for repeat in range(1, repeats + 1):
        base = out / f"repeat-{repeat}"
        folders = [
            base / f"shard-{path.stem.split('-')[1]}" for path in sorted(base.glob("files-*.txt"))
        ]
        result = count(rows, folders)
        write_times(rows, result.seconds, base / "times.tsv")
        good = good and result.ok
        totals.update(result.outcomes)
        numbers = ", ".join(f"{result.outcomes[k]} {k}" for k in ("passed", "failed", "skipped"))
        print(
            f"Repeat {repeat}: {numbers}. "
            f"{result.total} of {result.expected} expected tests have a result."
        )
        _listed("Failed tests", result.failed)
        _listed("Tests without a result", result.missing)
        _listed("Problems", result.problems)
        for folder in folders:
            if (folder / "seconds").is_file():
                seconds = int((folder / "seconds").read_text())
                slowest = max(slowest, (seconds, f"repeat {repeat}, {folder.name}"))
    numbers = ", ".join(f"{totals[k]} {k}" for k in ("passed", "failed", "skipped"))
    print(f"All repeats: {numbers}. Expected: {len(rows) * repeats}.")
    print(f"Slowest shard: {slowest[1]}, {slowest[0]} s.")
    print("PASS" if good else "FAIL")
    return 0 if good else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sub = commands.add_parser("collect")
    sub.add_argument("out", type=Path)
    sub.add_argument("args", nargs=argparse.REMAINDER)
    sub = commands.add_parser("plan")
    sub.add_argument("collected", type=Path)
    sub.add_argument("out", type=Path)
    sub.add_argument("shards", type=int)
    sub.add_argument("times", type=Path, nargs="?")
    sub = commands.add_parser("times")
    sub.add_argument("collected", type=Path)
    sub.add_argument("folder", type=Path)
    sub = commands.add_parser("summary")
    sub.add_argument("out", type=Path)
    sub.add_argument("repeats", type=int)
    args = parser.parse_args()

    if args.command == "collect":
        return collect(args.out, args.args)
    if args.command == "summary":
        return summary(args.out, args.repeats)
    rows = json.loads(args.collected.read_text())
    if args.command == "times":
        folders = sorted(args.folder.glob("shard-*"))
        write_times(rows, count(rows, folders).seconds, args.folder / "times.tsv")
        return 0
    if not rows:
        print("error: the collection found no test", file=sys.stderr)
        return 1
    for number, files in enumerate(plan(rows, read_times(args.times), args.shards), start=1):
        (args.out / f"files-{number:02d}.txt").write_text("\n".join(files) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
