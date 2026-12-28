"""Put the work of the second analyst into a fresh copy of the testbed.

``start.sh start --colleague`` calls this tool after it makes the accounts::

    .venv/bin/python scripts/testbed/colleague.py --base http://127.0.0.1:30200 \\
        --grid http://127.0.0.1:30201 --file DATA/credentials.txt --store DATA/store/soc-ai.db

The tool signs in as ``analyst2`` and does four actions through the API of the
app, so each record equals the record of a press in the console:

1. it investigates one alert and changes the verdict, with a reason;
2. it becomes the owner of one alert group;
3. it investigates one alert, and closes the campaign that follows;
4. it opens one case from an alert group with one alert.

No route of the app takes a time. So the tool then moves the times of these
records back in the store, and the times of the case in the fake grid. The four
times are hours before the start (:data:`PLAN`). The audit records keep the real
time, because each one holds the hash of the record before it.

The work is always the same. It uses the alerts of the public demo, and the
scripted model replays their recordings.

For testing only. The tool refuses an address that is not on this machine, a grid
that is not the fake grid with ``--testbed``, and a start with SOC_AI_DEMO on.
Standard library only. It prints no password.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import start_helper

COLLEAGUE = "analyst2"
# The machine can be busy. A copy without the history looks for its machines here.
WAIT_S = 300
_POLL_S = 0.3

# The alerts of the work. Each one is in soc_ai/demo/fixtures.json.
VERDICT_ALERT = "O9oxTp8BwxVkvmc71EWd"  # recorded verdict: needs more info
VERDICT = "false_positive"
VERDICT_REASON = (
    "This server sends a backup to an outside store each night. Its owner confirmed the transfer."
)
OWNED_RULE = "ET WEB_SERVER Tomcat Manager WAR Upload"
# An evidence gate lowers the recorded verdict of this alert, and no campaign follows then.
# fixtures/colleague_script.json gives it an answer that reads records first.
CAMPAIGN_ALERT = "XvDRLPU7COGGpU1nT4Ug"
CAMPAIGN_ENDS = ("10.20.0.60", "10.20.0.30")
CLOSE_REASON = "handled_outside"
CLOSE_NOTE = "The system team installed the update for the web server. The attempt had no effect."
CASE_RULE = "ET INFO Packed Executable Download"  # a group with one alert

# How long before the start each action ends. Each alert is older than its action, also
# with --seed, which can make each alert one hour older.
PLAN = {
    "verdict_investigation": timedelta(hours=8, minutes=42),
    "verdict": timedelta(hours=8, minutes=20),
    "owner": timedelta(hours=5, minutes=45),
    "campaign_investigation": timedelta(hours=3, minutes=36),
    "campaign": timedelta(hours=3, minutes=10),
    "case": timedelta(hours=1, minutes=5),
}

_STAMP = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,6})?")
_CASE_INDEX = "so-case"


class ColleagueError(RuntimeError):
    """The copy did not take one of the actions."""


@dataclass(frozen=True)
class Move:
    """The real time of one action, and how far its records move."""

    start: datetime
    end: datetime
    delta: timedelta


def move_text(text: str, moves: list[Move]) -> str:
    """``text`` with each UTC time of an action moved. Each other time stays."""

    def moved(found: re.Match[str]) -> str:
        stamp = found.group()
        try:
            at = datetime.fromisoformat(stamp)
        except ValueError:
            return stamp
        for move in moves:
            if move.start <= at <= move.end:
                new = (at + move.delta).isoformat(sep=stamp[10], timespec="microseconds")
                return new[: len(stamp)]
        return stamp

    return _STAMP.sub(moved, text)


def wait_for_store(store: Path, seconds: float = WAIT_S) -> None:
    """Wait until no sweep of the app writes to the store.

    The first sweep starts one minute after the app. On a busy machine it holds the store
    for longer than the app waits, and a press then gets the answer 500.
    """
    db = sqlite3.connect(store, timeout=seconds, isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("ROLLBACK")
    finally:
        db.close()


def move_store(store: Path, rows: list[tuple[str, str, Any]], moves: list[Move]) -> None:
    """Move the times of ``rows``: the table, the column that selects, and its value."""
    db = sqlite3.connect(store, timeout=WAIT_S, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        # The app is up. The lock comes before the read, so no write of the app is lost.
        db.execute("BEGIN IMMEDIATE")
        for table, column, value in rows:
            found = db.execute(
                f"SELECT rowid AS place, * FROM {table} WHERE {column} = ?", (value,)
            ).fetchall()
            for row in found:
                new = {
                    name: after
                    for name in row.keys()  # noqa: SIM118 - a Row iterates over its values
                    if isinstance(row[name], str)
                    and (after := move_text(row[name], moves)) != row[name]
                }
                if new:
                    names = ", ".join(f"{name} = ?" for name in new)
                    db.execute(
                        f"UPDATE {table} SET {names} WHERE rowid = ?", (*new.values(), row["place"])
                    )
        db.execute("COMMIT")
    finally:
        db.close()  # an open transaction rolls back


class Work:
    """The four actions of the colleague on one copy."""

    def __init__(self, api: start_helper.Api, admin: start_helper.Api, store: Path) -> None:
        self.api, self.admin, self.store = api, admin, store
        self.began = _now()
        self.moves: list[Move] = []
        self.rows: list[tuple[str, str, Any]] = []

    @contextmanager
    def action(self, name: str) -> Iterator[None]:
        """Note the real time of one action. No second belongs to two actions.

        The app can write a record of an action after its end. For example, it forms the
        campaign by itself after the investigation. So the time until the next action
        belongs to the action before it.
        """
        wait_for_store(self.store)
        # The store keeps some times as full seconds, so an action starts on a new one.
        time.sleep(1 - time.time() % 1)
        start = _now().replace(microsecond=0)
        if self.moves:
            self.moves[-1] = replace(self.moves[-1], end=start - timedelta(microseconds=1))
        yield
        end = _now()
        self.moves.append(Move(start, end, self.began - PLAN[name] - end))

    def find_machines(self) -> None:
        """Let the app find its machines. A campaign needs both ends of its alert.

        A copy with the history has them, because warm_profiles.py found them.
        """
        db = sqlite3.connect(f"{self.store.resolve().as_uri()}?mode=ro", uri=True)
        try:
            known = db.execute(
                "SELECT count(DISTINCT primary_ip) FROM host_machine WHERE primary_ip IN (?, ?)",
                CAMPAIGN_ENDS,
            ).fetchone()[0]
        finally:
            db.close()
        if known == len(CAMPAIGN_ENDS):
            return
        self.admin.call("/dossiers/refresh", {})
        _until(
            lambda: not self.admin.call("/dossiers/refresh")["running"], "the search for machines"
        )

    def investigate(self, alert_id: str) -> str:
        found = str(self.api.call("/hunt", {"alert_id": alert_id})["investigation_id"])
        self.rows += [("investigations", "id", found), ("campaign_run_facts", "run_id", found)]

        def ended() -> Any:
            status = self.api.call(f"/investigations/{found}")["status"]
            return None if status in {"running", "investigating"} else status

        status = _until(ended, "an investigation")
        if status != "complete":
            raise ColleagueError(f"an investigation ended with the status {status}")
        return found

    def change_verdict(self) -> None:
        with self.action("verdict_investigation"):
            found = self.investigate(VERDICT_ALERT)
        with self.action("verdict"):
            self.api.call(
                f"/investigations/{found}/override",
                {"verdict": VERDICT, "rationale": VERDICT_REASON},
            )

    def own_group(self) -> None:
        with self.action("owner"):
            self.api.call("/alerts/assign", {"rule_name": OWNED_RULE})
        self.rows.append(("alert_assignments", "rule_name", OWNED_RULE))

    def close_campaign(self) -> None:
        with self.action("campaign_investigation"):
            seed = self.investigate(CAMPAIGN_ALERT)

        def formed() -> Any:
            for row in self.api.call("/campaigns")["rows"]:
                members = self.api.call(f"/campaigns/{row['id']}")["members"]
                if seed in {member["runId"] for member in members}:
                    return row["id"]
            return None

        with self.action("campaign"):
            campaign = _until(formed, "the campaign")
            self.api.call(
                f"/campaigns/{campaign}/close", {"reason": CLOSE_REASON, "note": CLOSE_NOTE}
            )
        self.rows += [
            ("campaigns", "id", campaign),
            ("campaign_changes", "campaign_id", campaign),
            ("leads", "campaign_id", campaign),
            # The two observations of this verdict. The changed verdict makes none.
            ("entity_observations", "spec_id", "alert"),
        ]

    def open_case(self) -> str:
        groups = self.api.call("/alerts?range=7d")["groups"]
        count = next((g["count"] for g in groups if g["name"] == CASE_RULE), 0)
        if count != 1:  # each alert of the group gets its own case
            raise ColleagueError(f"the group of the case holds {count} alerts, not 1")
        with self.action("case"):
            answer = self.api.call(
                "/alerts/escalate-group", {"rule_name": CASE_RULE, "range": "7d"}
            )
        if len(answer["cases"]) != 1:
            raise ColleagueError("the escalation opened no case")
        case = str(answer["cases"][0]["id"])
        self.rows.append(("alert_escalations", "case_id", case))
        return case


def _now() -> datetime:
    """The UTC time with no zone, the form of the store."""
    return datetime.now(UTC).replace(tzinfo=None)


def _until(ready: Callable[[], Any], what: str) -> Any:
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        if found := ready():
            return found
        time.sleep(_POLL_S)
    raise ColleagueError(f"{what} did not end in {WAIT_S} seconds")


def _grid_call(url: str, body: dict[str, Any], method: str) -> Any:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method=method,
    )
    opener = start_helper.local_opener()
    try:
        with opener.open(request, timeout=30) as answer:
            return json.load(answer)
    except (OSError, ValueError) as exc:
        raise ColleagueError(f"the fake grid gave no answer: {type(exc).__name__}") from None


def move_case(grid: str, case: str, moves: list[Move]) -> None:
    """Move the times of the case in the fake grid. The page of the case shows them."""
    body = {"size": 100, "query": {"bool": {"filter": [{"match_all": {}}]}}}
    hits = _grid_call(f"{grid}/{_CASE_INDEX}/_search", body, "POST")["hits"]["hits"]
    held = [h for h in hits if case in (h["_id"], h["_source"].get("so_related", {}).get("caseId"))]
    if len(held) != 2:  # the case, and the link to its alert
        raise ColleagueError("the fake grid does not hold the case")
    for hit in held:
        source = json.loads(move_text(json.dumps(hit["_source"]), moves))
        _grid_call(f"{grid}/{_CASE_INDEX}/_doc/{quote(hit['_id'], safe='')}", source, "PUT")


def _signed_in(base: str, file: Path, name: str) -> start_helper.Api:
    api = start_helper.Api(base, wait_s=WAIT_S)
    password = start_helper.read_credentials(file)[name]
    api.call("/login", {"username": name, "password": password})
    return api


def do_work(base: str, grid: str, file: Path, store: Path) -> None:
    """Do the four actions, then move their times."""
    wait_for_store(store)
    api = _signed_in(base, file, COLLEAGUE)
    wait_for_store(store)
    admin = _signed_in(base, file, "admin")
    work = Work(api, admin, store)
    work.find_machines()
    work.change_verdict()
    work.own_group()
    work.close_campaign()
    case = work.open_case()
    move_store(store, work.rows, work.moves)
    move_case(grid, case, work.moves)
    api.call("/campaigns")  # the app builds its campaigns again, because a time changed
    for seat in (api, admin):
        seat.call("/logout", {})


def refusal(base: str, grid: str) -> str | None:
    """The reason to do nothing, or None."""
    if start_helper.demo_is_on():
        return "SOC_AI_DEMO is on. The testbed is not for the public demo."
    if (fault := start_helper.address_fault((base, grid))) is not None:
        return f"an address {fault}."
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Put the work of the second analyst into a fresh copy of the testbed."
    )
    parser.add_argument("--base", required=True, metavar="URL", help="the address of the app")
    parser.add_argument("--grid", required=True, metavar="URL", help="the address of the fake grid")
    parser.add_argument("--file", type=Path, required=True, help="credentials.txt of the copy")
    parser.add_argument("--store", type=Path, required=True, help="the store file of the copy")
    args = parser.parse_args(argv)
    reason = refusal(args.base, args.grid)
    if reason is not None:
        print(f"REFUSED: {reason}", file=sys.stderr)
        return 2
    if start_helper.check_fake("grid", args.grid):
        return 2
    try:
        do_work(args.base, args.grid, args.file, args.store)
    except (ColleagueError, start_helper.ApiError, sqlite3.Error, OSError, KeyError) as exc:
        print(f"ERROR: the work of {COLLEAGUE} is not complete: {exc}.", file=sys.stderr)
        return 1
    print(
        f"{COLLEAGUE} changed one verdict, owns one alert group, closed one campaign and "
        "opened one case."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
