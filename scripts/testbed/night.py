"""Let a copy of the testbed work alone for some hours.

``start.sh start --night HOURS`` uses the three commands of this tool:

  plan     write the alerts of the night, and an answer of the scripted model for
           each one. The seed decides both, and one seed gives the same plan.
  switch   sign in as ``admin`` and switch on automatic acknowledge, the schedule of
           hunts and Continuous Auto-Investigate, through the settings of the console.
  feed     add each alert to the fake grid at its time, and end after the hours.

The plan is an answer key: it names the threats. So start.sh puts it in the key
folder, and no text of this tool names an answer or the path of the plan.

Each block of twelve alerts holds ten routine alerts and two threats
(:data:`ROUTINE`, :data:`THREATS`). Each hour gets exactly the stated number of
alerts. Each alert comes with the sensor records of its connection. The machines are
the machines of seed_history.py.

For testing only. The tool refuses an address that is not on this machine, a grid
that is not the fake grid with ``--testbed``, and a start with SOC_AI_DEMO on. It
opens no listener. It prints no password.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import secrets
import sqlite3
import sys
import time
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import colleague
import seed_history
import start_helper

MAX_HOURS = 24
MAX_RATE = 600
DEFAULT_RATE = 12
RETRY_S = 5.0

# The switches of the night, in their order. The level comes first: the default sweep
# takes high alerts only, and no high alert gets an automatic acknowledge.
SWITCHES = (
    ("auto_triage_min_severity", "low"),
    ("auto_ack_fp_enabled", "true"),
    ("hunt_schedules_enabled", "true"),
    ("auto_triage_schedule_enabled", "true"),
)
# The route gives each schedule its shortest interval, 60 minutes, when none is named.
HUNT = "Look for new outside connections of srv-file-01 at 10.20.50.41 in the last 24 hours."

# The plan counts from this time. The feed moves each time to the clock.
_BASE = datetime(2030, 1, 3, 17, tzinfo=UTC)
_WORKSTATIONS = tuple(m.name for m in seed_history.network() if m.role == "workstation")
_TROJAN = "A Network Trojan was detected"


@dataclass(frozen=True)
class Rule:
    """One rule of the night, with the answer of the scripted model.

    ``known`` marks a rule of the history or of the public demo. ``to`` is a machine,
    a site of the history, or an address of ``OUTSIDE``. The grid gets one connection for
    each alert, so ``answer`` states one and claims no repetition.
    """

    name: str
    uuid: str
    severity: str
    service: str
    port: int
    sources: tuple[str, ...]
    to: tuple[str, ...]
    verdict: str
    confidence: float
    answer: str
    known: bool = False
    category: str = ""
    site: str = ""
    uri: str = ""
    impact: str | None = None


# The two outside machines of the threats.
OUTSIDE = {"outside-1": "192.0.2.77", "outside-2": "192.0.2.140"}
_SERVERS = ("srv-web-01", "srv-web-02", "srv-app-01", "srv-app-02", "srv-db-01", "srv-mon-01")
_FP, _TP, _NMI = "false_positive", "true_positive", "needs_more_info"

ROUTINE = (
    Rule(
        "ET INFO Software Update Host in TLS SNI",
        *("2099801", "low", "ssl", 443, _WORKSTATIONS, ("updates.example.net",), _FP, 0.86),
        "{src} opens one TLS session with {site}. The name of the site fits software updates.",
        known=True,
    ),
    Rule(
        "ET INFO Unencrypted HTTP Request to Web Portal",
        *("2099802", "low", "http", 80, _WORKSTATIONS, ("www.example.com",), _FP, 0.82),
        "{src} sends one HTTP request for the public page of {site}. The request has no form data.",
        known=True,
    ),
    Rule(
        "ET INFO SNMP Read Request to Network Device",
        *("2099803", "low", "snmp", 161, ("srv-mon-01",), ("sw-01", "hv-01"), _NMI, 0.45),
        "{src} opens one SNMP session with {dst}. The grid does not show who started it.",
        known=True,
    ),
    Rule(
        "ET POLICY SMB2 File Share Session",
        *("2099804", "medium", "smb", 445, _WORKSTATIONS, ("srv-file-01",), _FP, 0.62),
        "{src} opens one file share session on {dst}. This is probably ordinary work.",
        known=True,
    ),
    Rule(
        "ET POLICY SSH Session to Internal Server",
        *("2099805", "medium", "ssh", 22, ("ws-13", "ws-14"), _SERVERS, _FP, 0.8),
        "{src} opens one SSH session on {dst}, and the session ends normally.",
        known=True,
    ),
    Rule(
        "ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup",
        *("2047702", "low", "dns", 53, _WORKSTATIONS, ("dc-01", "dc-02"), _FP, 0.84),
        "{src} sends one lookup to {dst}. It asks for the name of a public address service.",
        known=True,
        site="api.ipify.org",
    ),
    Rule(
        "ET POLICY Cloud Backup Upload Session",
        *("2099811", "medium", "ssl", 443, ("srv-file-01", "srv-db-01"), ("cdn.example.net",)),
        *(_FP, 0.88),
        "{src} opens one TLS session with {site} for a backup. The session ends normally.",
    ),
    Rule(
        "ET INFO Remote Support Tool Keepalive",
        *("2099812", "low", "ssl", 443, _WORKSTATIONS, ("docs.example.net",), _FP, 0.79),
        "The support tool on {src} opens one TLS session with {site}.",
    ),
    Rule(
        "ET INFO Video Meeting Client Session",
        *("2099813", "low", "ssl", 443, _WORKSTATIONS, ("news.example.org",), _FP, 0.9),
        "{src} joins a video meeting at {site} with one TLS session.",
    ),
    Rule(
        "ET MALWARE Software Updater With Rare User-Agent",
        *("2099814", "high", "http", 80, _WORKSTATIONS, ("updates.example.net",), _FP, 0.85),
        "The updater on {src} sends one HTTP request to {site}. The answer has the status 200.",
        category=_TROJAN,
        uri="/channel/stable.json",
    ),
)
# Each block of twelve takes one threat of each row.
THREATS = (
    (
        Rule(
            "ET MALWARE Possible Cobalt Strike Beacon (GET)",
            *("2027000", "high", "http", 80, _WORKSTATIONS, ("outside-1",), _TP, 0.88),
            "{src} sends one HTTP request for /pixel.gif to {dst}, and {dst} answers.",
            known=True,
            category=_TROJAN,
            site="status.example.org",
            uri="/pixel.gif",
            impact="succeeded",
        ),
        Rule(
            "ET MALWARE Quasar RAT CnC Checkin",
            *("2027619", "high", "ssl", 4782, _WORKSTATIONS, ("outside-2",), _TP, 0.91),
            "{src} opens one control session with {dst}, and {dst} answers.",
            known=True,
            category=_TROJAN,
            site="relay.example.org",
            impact="succeeded",
        ),
    ),
    (
        Rule(
            "ET EXPLOIT Web Portal Path Traversal Attempt",
            *("2099821", "high", "http", 80, ("outside-1", "outside-2")),
            *(("srv-web-01", "srv-web-02"), _TP, 0.83),
            "{src} sends {dst} one HTTP request for a file outside the folder of the portal.",
            category="Web Application Attack",
            site="portal.corp.example.com",
            uri="/portal/..%2f..%2fsettings",
            impact="attempted",
        ),
        Rule(
            "ET SCAN Internal Host Sweep on Port 445",
            *("2099822", "medium", "smb", 445, _WORKSTATIONS, _SERVERS, _NMI, 0.5),
            "{src} opens one file sharing connection to {dst}. A person must ask the user of {src}.",
            category="Attempted Information Leak",
        ),
    ),
)


class NightError(RuntimeError):
    """The night cannot start."""


# --- the plan -----------------------------------------------------------------


def _deck(rng: random.Random) -> list[tuple[Rule, str]]:
    """Twelve alerts in a random order: each routine rule, and two threats."""
    cards = [(rule, "routine") for rule in ROUTINE]
    cards += [(rng.choice(row), "threat") for row in THREATS]
    rng.shuffle(cards)
    return cards


def _address(name: str) -> str:
    known = {m.name: m.ip for m in seed_history.network()}
    return {**seed_history.EXTERNAL, **OUTSIDE, **known}[name]


def _alert_source(rule: Rule, flow: Any, site: str) -> dict[str, Any]:
    """The alert in the shape of the history, with the class and the level of its rule."""
    level = "low" if rule.severity == "low" else "medium"
    source = seed_history._ordinary_alert(flow, rule.name, rule.uuid, level, site)
    message = json.loads(source["message"])
    if rule.severity == "high":
        metadata = {"signature_severity": ["Major"]}
        source |= {"event.severity": 3, "event.severity_label": "high"}
        source |= {"rule.severity": 1, "rule.metadata": metadata}
        message["alert"] |= {"severity": 1, "metadata": metadata}
    if rule.category:
        source["rule.category"] = rule.category
        message["alert"]["category"] = rule.category
    source["message"] = json.dumps(message)
    del source["@timestamp"]  # the feed writes it
    return source


def _arrival(
    rng: random.Random, card: tuple[Rule, str], seed: int, n: int, after_s: float
) -> dict[str, Any]:
    """Alert ``n`` with its sensor records, its truth and the answer of the model."""
    rule, truth = card
    src, dst = rng.choice(rule.sources), rng.choice(rule.to)
    site = rule.site or (dst if dst in seed_history.EXTERNAL else "")
    at = _BASE + timedelta(seconds=after_s)
    writer = seed_history._Writer(_BASE - timedelta(days=1), _BASE + timedelta(days=2), rng)
    before = timedelta(milliseconds=rng.randint(200, 1900))
    if rule.service == "dns":
        flow = writer.dns(at - before, _address(src), _address(dst), site, "192.0.2.10")[0]
    else:
        transport = "udp" if rule.service == "snmp" else "tcp"
        flow = writer.flow(
            *(at - before, _address(src), _address(dst), rule.port),
            transport=transport,
            service=rule.service,
            site=site,
        )[0]
    documents = []
    for part, record in enumerate(writer.records):
        if rule.uri and "http.uri" in record.fields:
            record.fields["http.uri"] = rule.uri
        source = {
            "event.dataset": record.dataset,
            "event.module": "zeek",
            "event.category": "network",
            "observer.name": seed_history.SENSOR,
            **record.fields,
        }
        documents.append(
            {
                "_index": f"logs-{record.dataset}-default",
                "_id": seed_history._doc_id(f"{seed}:night:{n}:{part}"),
                "_source": seed_history._nest(source),
                "after_s": round((record.at - _BASE).total_seconds(), 3),
            }
        )
    alert_id = seed_history._doc_id(f"{seed}:night:{n}")
    documents.append(
        {
            "_index": "logs-suricata.alerts-so",
            "_id": alert_id,
            "_source": seed_history._nest(_alert_source(rule, flow, site)),
            "after_s": after_s,
        }
    )
    # The addresses, because soc-ai takes a machine name that no record holds out of a report.
    answer = rule.answer.format(src=_address(src), dst=_address(dst), site=site)
    entry: dict[str, Any] = {
        "verdict": rule.verdict,
        "confidence": rule.confidence,
        "summary": answer,
        "impact": rule.impact,
    }
    if rule.verdict == _TP:
        entry["recommended_actions"] = [
            {
                "tool_name": "escalate_to_case",
                "tool_args": {
                    "alert_id": alert_id,
                    "case_title": rule.name,
                    "case_description": answer,
                },
                # The first reason is the headline of a row, so it states what the machine did.
                "rationale": answer,
            }
        ]
    return {
        "after_s": after_s,
        "id": alert_id,
        "rule": rule.name,
        "known": rule.known,
        "severity": rule.severity,
        "source": _address(src),
        "destination": _address(dst),
        "truth": truth,
        "answer_of_the_model": entry,
        "documents": documents,
    }


def _flow_id(arrival: dict[str, Any]) -> str:
    return str(arrival["documents"][-1]["_source"]["network"]["community_id"])


def make_plan(*, seed: int, hours: int, rate: int) -> dict[str, Any]:
    """The arrivals of the night. The same arguments give the same result."""
    rng = random.Random(f"{seed}:night")
    cards: list[tuple[Rule, str]] = []
    arrivals = []
    flows: set[str] = set()
    slot = 3600 / rate  # one alert in each slot, so each hour holds the same number
    for n in range(hours * rate):
        cards = cards or _deck(rng)
        after_s = int((n + rng.random()) * slot * 1000) / 1000
        card = cards.pop()
        arrival = _arrival(rng, card, seed, n, after_s)
        # Two alerts with one source port would share a network session.
        while (flow := _flow_id(arrival)) in flows:
            arrival = _arrival(rng, card, seed, n, after_s)
        flows.add(flow)
        arrivals.append(arrival)
    return {"seed": seed, "hours": hours, "rate": rate, "arrivals": arrivals}


def answers_of(plan: dict[str, Any], mine: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The script file of the model. An entry of the tester wins, by alert id or by rule."""
    night = {a["id"]: a["answer_of_the_model"] for a in plan["arrivals"] if a["rule"] not in mine}
    return night | mine


def _write_locked(path: Path, value: Any) -> None:
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(value, out, indent=1)
        out.write("\n")


def write_plan(args: argparse.Namespace) -> None:
    mine: Any = {}
    if args.script is not None:
        try:
            mine = json.loads(args.script.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise NightError(f"{args.script} is no JSON file ({type(exc).__name__})") from None
        if not isinstance(mine, dict):
            raise NightError(f"{args.script} must hold one JSON object")
    seed = secrets.randbits(48) if args.seed is None else args.seed
    plan = make_plan(seed=seed, hours=args.hours, rate=args.rate)
    _write_locked(args.out, plan)
    _write_locked(args.script_out, answers_of(plan, mine))


# --- the switches ---------------------------------------------------------------


def switch_on(base: str, file: Path, store: Path) -> None:
    """Save the settings and the schedule as an admin does on the Settings page."""
    colleague.wait_for_store(store)
    api = colleague._signed_in(base, file, "admin")
    colleague.wait_for_store(store)
    api.call("/hunt-schedules", {"objective": HUNT})
    for key, value in SWITCHES:
        colleague.wait_for_store(store)
        api.call("/config/setting", {"key": key, "value": value})
    api.call("/logout", {})


# --- the feed -------------------------------------------------------------------


def stamped(documents: list[dict[str, Any]], start: float) -> list[dict[str, Any]]:
    """The documents with their real times, for a night that began at ``start``."""
    return [
        {
            "_index": doc["_index"],
            "_id": doc["_id"],
            "_source": {
                "@timestamp": seed_history._iso(
                    datetime.fromtimestamp(start + doc["after_s"], tz=UTC)
                ),
                **doc["_source"],
            },
        }
        for doc in documents
    ]


def sender(grid: str) -> Callable[[list[dict[str, Any]]], bool]:
    """A function that gives the documents to the fake grid, and says whether it took them."""
    opener = start_helper.local_opener()

    def send(documents: list[dict[str, Any]]) -> bool:
        request = urllib.request.Request(
            f"{grid}/__arrivals",
            data=json.dumps({"documents": documents}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(request, timeout=30) as answer:
                return "count" in json.load(answer)
        except (OSError, ValueError):
            return False

    return send


def feed(
    plan: dict[str, Any],
    send: Callable[[list[dict[str, Any]]], bool],
    *,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Give each alert to the grid at its time. The answer is their count.

    The feed ends after the hours of the plan. An alert that the grid does not take
    keeps its time, and the feed tries it again until the end.
    """
    start = clock()
    end = start + plan["hours"] * 3600

    def wait_until(moment: float) -> None:
        while (left := min(moment, end) - clock()) > 0:
            sleep(left)

    count = 0
    for arrival in plan["arrivals"]:
        wait_until(start + arrival["after_s"])
        documents = stamped(arrival["documents"], start)
        while clock() < end and not send(documents):
            wait_until(clock() + RETRY_S)
        if clock() >= end:  # also after a sleep of the whole machine
            return count
        count += 1
        print(f"Alert {count} of {len(plan['arrivals'])}: {arrival['id']}", flush=True)
    wait_until(end)
    return count


# --- the command line -------------------------------------------------------------


def _limited(limit: int) -> Callable[[str], int]:
    def read(text: str) -> int:
        value = int(text)
        if not 1 <= value <= limit:
            raise argparse.ArgumentTypeError(f"use a whole number from 1 to {limit}")
        return value

    return read


def refusal(addresses: Iterator[str]) -> str | None:
    """The reason to do nothing, or None."""
    if start_helper.demo_is_on():
        return "SOC_AI_DEMO is on. The testbed is not for the public demo."
    if (fault := start_helper.address_fault(addresses)) is not None:
        return f"an address {fault}."
    return None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Let a copy of the testbed work alone for some hours."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan", help="write the alerts of the night and the model answers")
    plan.add_argument("--hours", type=_limited(MAX_HOURS), required=True)
    plan.add_argument("--rate", type=_limited(MAX_RATE), default=DEFAULT_RATE, help="alerts/hour")
    plan.add_argument("--seed", type=int, help="the default is random. The plan holds it.")
    plan.add_argument("--out", type=Path, required=True, help="the plan, for the operator only")
    plan.add_argument("--script", type=Path, help="a script file of the tester to join")
    plan.add_argument("--script-out", type=Path, required=True, help="the script of the model")
    switch = sub.add_parser("switch", help="switch on the automatic work of the copy")
    switch.add_argument("--base", required=True, metavar="URL", help="the address of the app")
    switch.add_argument("--file", type=Path, required=True, help="credentials.txt of the copy")
    switch.add_argument("--store", type=Path, required=True, help="the store file of the copy")
    feeder = sub.add_parser("feed", help="add the alerts of the plan to the fake grid")
    feeder.add_argument("--grid", required=True, metavar="URL", help="the fake grid")
    feeder.add_argument("--plan", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    given = (getattr(args, name, None) for name in ("base", "grid"))
    reason = refusal(address for address in given if address is not None)
    if reason is not None:
        print(f"REFUSED: {reason}", file=sys.stderr)
        return 2
    if args.command == "feed" and start_helper.check_fake("grid", args.grid):
        return 2
    try:
        if args.command == "plan":
            write_plan(args)
        elif args.command == "switch":
            switch_on(args.base, args.file, args.store)
        else:
            plan = json.loads(args.plan.read_text(encoding="utf-8"))
            count = feed(plan, sender(args.grid))
            print(f"The night is over. The grid got {count} alert{'' if count == 1 else 's'}.")
    except (NightError, start_helper.ApiError, sqlite3.Error, OSError, KeyError) as exc:
        # An OSError can name the plan, and a tester can read this text.
        text = type(exc).__name__ if isinstance(exc, OSError) else str(exc)
        print(f"ERROR: the night did not start: {text}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
