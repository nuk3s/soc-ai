"""``soc-ai eval-hunt-replay``: replay stored hunt transcripts through the report writer.

The harness is :mod:`soc_ai.eval.hunt_replay`. This module holds the command
group and imports the harness when a subcommand runs, so the other commands
of the CLI do not load the hunt agent.

``export`` reads a store file and writes a corpus. ``run`` writes the reports
of one arm with the analyst model. ``compare`` scores two arms. ``run`` builds
no grid client: the model calls are the only requests it sends.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

__all__ = ["register_subparser"]


def _export(args: argparse.Namespace) -> int:
    """Write the corpus of the id list.

    Exit codes:
      0   the corpus file holds every id of the list
      2   an id cannot join the corpus, or a file cannot be read
    """
    from soc_ai.eval import hunt_replay  # noqa: PLC0415 - lazy

    db = Path(args.db)
    if not db.is_file():
        print(f"The store file {db} does not exist.", file=sys.stderr)
        return 2
    try:
        ids = hunt_replay.read_ids(Path(args.ids))
        cases = hunt_replay.export_corpus(db, ids)
    except hunt_replay.ExportRefused as exc:
        for hunt_id, reason in exc.refusals.items():
            print(f"{hunt_id}: {reason}.", file=sys.stderr)
        print("The export wrote no corpus.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"The export cannot read a file: {exc}.", file=sys.stderr)
        return 2
    hunt_replay.write_corpus(Path(args.out), cases)
    print(f"Wrote {len(cases)} cases to {args.out}.")
    return 0


def _concurrency(raw: str) -> int:
    from soc_ai.eval.hunt_replay import MAX_CONCURRENCY  # noqa: PLC0415 - lazy

    value = int(raw)
    if not 1 <= value <= MAX_CONCURRENCY:
        raise argparse.ArgumentTypeError(f"give a value from 1 to {MAX_CONCURRENCY}")
    return value


async def _guard_factory(
    settings: Any,
) -> tuple[Callable[[], Awaitable[Any]] | None, Callable[[], Awaitable[None]]]:
    """The egress guard of each write, and the close of the store it reads.

    The hunt runner builds one guard for each hunt when
    ``analyst_cloud_redaction`` is on, with the internal names of the store
    (:func:`soc_ai.api.hunt_runner._egress_guard_for`). The replay does the
    same for each write. With redaction off, no guard is built.
    """

    async def _nothing() -> None:
        return None

    if settings.analyst_cloud_redaction is not True:
        return None, _nothing
    from soc_ai.agent.egress_guard import EgressGuard  # noqa: PLC0415 - lazy
    from soc_ai.store.db import make_engine, make_sessionmaker  # noqa: PLC0415 - lazy

    engine = make_engine(settings)
    maker = make_sessionmaker(engine)

    async def _guard() -> Any:
        return await EgressGuard.for_settings(settings, maker)

    return _guard, engine.dispose


def _run(args: argparse.Namespace) -> int:
    """Write the reports of one arm.

    Exit codes:
      0   the arm ended, and at least one write has a report
      1   no write has a report
      2   the corpus or a case id is wrong
    """
    from soc_ai import __version__  # noqa: PLC0415 - lazy
    from soc_ai.agent.models import build_investigator_model  # noqa: PLC0415 - lazy
    from soc_ai.config import get_settings  # noqa: PLC0415 - lazy
    from soc_ai.eval import hunt_replay  # noqa: PLC0415 - lazy

    corpus = Path(args.corpus)
    try:
        cases = hunt_replay.select_cases(
            hunt_replay.load_corpus(corpus), ids=args.case, limit=args.limit
        )
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not cases:
        print("The selection holds no case.", file=sys.stderr)
        return 2
    settings = get_settings()
    if settings.analyst_cloud_redaction is True:
        # The guard reads the internal names of the configured store. A corpus
        # can come from another store, and its names would then go to the
        # model with no label (review 2026-11-25).
        print(
            "The replay does not run with analyst_cloud_redaction on. The guard reads the "
            "internal names of the configured store, and the corpus can come from another "
            "store. Run the replay against a local model with the redaction off.",
            file=sys.stderr,
        )
        return 2
    model = build_investigator_model(settings)
    corpus_path = str(corpus.resolve())

    def _emit(line: str) -> None:
        print(line, file=sys.stderr, flush=True)

    async def _go() -> list[dict[str, Any]]:
        factory, close = await _guard_factory(settings)
        try:
            return await hunt_replay.run_arm(
                cases,
                model=model,
                out_dir=Path(args.out),
                runs=args.runs,
                concurrency=args.concurrency,
                guard_factory=factory,
                fail_closed=settings.analyst_redaction_fail_closed is True,
                write_timeout_s=args.write_timeout,
                meta={
                    "corpus": corpus_path,
                    "model": settings.analyst_model,
                    "version": __version__,
                    "redaction": settings.analyst_cloud_redaction is True,
                },
                emit=_emit,
            )
        finally:
            await close()

    _emit(
        f"{len(cases)} cases, {args.runs} runs, {args.concurrency} writes at a time, "
        f"model {settings.analyst_model}."
    )
    records = asyncio.run(_go())
    landed = [r for r in records if r.get("ok")]
    times = [float(r["seconds"]) for r in records]
    median = f"{statistics.median(times):.1f} s" if times else "no write"
    print(
        f"{len(records)} new writes, {len(landed)} with a report. "
        f"The median time of a write is {median}. The records are in {args.out}."
    )
    meta = json.loads((Path(args.out) / hunt_replay.META_FILE).read_text(encoding="utf-8"))
    return 0 if int(meta.get("reports") or 0) > 0 else 1


def _compare(args: argparse.Namespace) -> int:
    """Score arm B against arm A.

    Exit codes:
      0   each pass rule passes
      1   a pass rule fails
      2   an arm folder or the target file cannot be read
    """
    from soc_ai.eval import hunt_replay  # noqa: PLC0415 - lazy

    dir_a, dir_b = Path(args.dir_a), Path(args.dir_b)
    targets_path = Path(args.targets) if args.targets else None
    try:
        a = hunt_replay.load_arm(dir_a)
        b = hunt_replay.load_arm(dir_b)
        if targets_path is None:
            meta = json.loads((dir_b / hunt_replay.META_FILE).read_text(encoding="utf-8"))
            targets_path = Path(str(meta["corpus"])).parent / "targets.json"
        targets = hunt_replay.load_targets(targets_path)
    except (OSError, KeyError, ValueError) as exc:
        print(f"The compare cannot read its input: {exc}.", file=sys.stderr)
        return 2
    result = hunt_replay.compare_arms(a, b, targets)
    print(hunt_replay.render_comparison(result))
    return 0 if result.passed else 1


def register_subparser(sub: Any) -> None:
    """Register the ``eval-hunt-replay`` command group: ``export``, ``run`` and ``compare``."""
    p_replay = sub.add_parser(
        "eval-hunt-replay",
        help="Replay stored hunt transcripts through the hunt report writer. Subcommands: "
        "`export` writes a corpus from a store file. `run` writes the reports of one arm. "
        "`compare` scores two arms",
    )
    replay_sub = p_replay.add_subparsers(dest="hunt_replay_cmd")

    p_export = replay_sub.add_parser(
        "export",
        help="Write a corpus of stored hunts from a store file",
        description="Write a corpus of stored hunts from a store file. The store opens in "
        "read-only mode. The export refuses a catalog run, an evaluation row, a hunt that did "
        "not complete, a degraded hunt and a partial hunt, and then writes no file. Exit "
        "codes: 0 the corpus holds every id. 2 an id cannot join the corpus.",
    )
    p_export.add_argument("--db", required=True, help="The store file to read, for example a copy")
    p_export.add_argument(
        "--ids", required=True, help="A file with one hunt id on each line. A # line is a comment"
    )
    p_export.add_argument("--out", required=True, help="The corpus file to write, as JSON lines")
    p_export.set_defaults(func=_export)

    p_run = replay_sub.add_parser(
        "run",
        help="Write the reports of one arm with the analyst model",
        description="Write the reports of one arm. The command sends each case to the analyst "
        "model with the hunt prompt of this build and records each write in writes.jsonl. It "
        "builds no grid client. A second start with the same folder writes only the missing "
        "writes. Exit codes: 0 the arm ended. 1 no write has a report. 2 the input is wrong.",
    )
    p_run.add_argument("--corpus", required=True, help="The corpus file that export wrote")
    p_run.add_argument("--out", required=True, help="The folder of the arm")
    p_run.add_argument(
        "--runs", type=int, default=3, help="How many writes of each case. The default is 3"
    )
    p_run.add_argument(
        "--concurrency",
        type=_concurrency,
        default=2,
        help="How many writes run at a time, from 1 to 3. The default is 2",
    )
    p_run.add_argument(
        "--case",
        action="append",
        default=None,
        help="Write only this hunt id. Give the flag again for more ids",
    )
    p_run.add_argument("--limit", type=int, default=None, help="Write only the first N cases")
    p_run.add_argument(
        "--write-timeout",
        type=float,
        default=900.0,
        help="The time limit of one write in seconds. The default is 900",
    )
    p_run.set_defaults(func=_run)

    p_compare = replay_sub.add_parser(
        "compare",
        help="Score arm B against arm A with the pass rules P1 to P4",
        description="Score arm B against arm A. The command prints a table, the pass rules P1 "
        "to P4 with their numbers, each disagreement between the field and the first "
        "sentence, and each first sentence with no class. Exit codes: 0 each rule passes. "
        "1 a rule fails. 2 the input cannot be read.",
    )
    p_compare.add_argument("dir_a", help="The folder of arm A")
    p_compare.add_argument("dir_b", help="The folder of arm B")
    p_compare.add_argument(
        "--targets",
        default=None,
        help="The target readings file. The default is targets.json beside the corpus of arm B",
    )
    p_compare.set_defaults(func=_compare)
    # `soc-ai eval-hunt-replay` with no subcommand: print the group help.
    p_replay.set_defaults(func=lambda _a: (p_replay.print_help(), 2)[1])
