"""Each count, period and "first seen" statement of the sample data, against the grid.

:data:`CLAIM` finds the statements in what an investigation states: its summary, its report,
its evidence and its open questions. Each one needs a check in :data:`CHECKS`, or a reason in
:data:`UNPROVEN`. So a new report with a new number fails here until a person decides. The
steps of an investigation are no part of it.

A hunt has the same rule (:data:`HUNT_CHECKS`), with its steps and its recorded chat answers.
Each observation of a lead has a check by its type, and the lead answers are counted again.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from itertools import pairwise
from types import SimpleNamespace
from typing import Any

import pytest
from scripts.demo import build_history as hist
from scripts.demo import build_story, story_states
from scripts.demo import story as st
from soc_ai.api.webui._timeline import _gate_summary_out
from soc_ai.demo import fixtures as fx
from soc_ai.demo.model import load_script, rule_of

_NUMBER = r"(?:\d[\d,.]*|one|two|three|four|five|six)"
_UNIT = (
    r"(?:connections?|requests?|alerts?|(?:recent )?firings|fires|records?|workstations|hours?"
    r"|minutes?|days?|seconds?|sessions?|times|escalations|GB|MB|KB|B\b|s\b|h\b|d\b"
    r"|service ticket)"
)
CLAIM = re.compile(
    rf"\b{_NUMBER}(?:[ -]|(?=[KMG]B|s\b|h\b|d\b))(?:more )?{_UNIT}(?!\w)"
    r"|\bfirst[- ]seen|\bnever fired|\bno older|\b(?:each|every) (?:night|day)|\bnightly"
    r"|\bmany days|\bearlier (?:alerts?|traffic)|\bsame (?:week|query|time)"
    r"|\bfirst (?:alert|traffic)"
    r"|\bno (?:other|HTTP|DNS|process|file|endpoint|later|logon)[^.;,(]*"
    r"|\bfor the first time|\bnever\b|\bonce\b|\beach (?:hour|week)|\d\d:\d\d UTC"
    r"|\bone (?:burst|session|transfer|hour|more)|\bin a row|\bcadence|\bbursts\b"
    # An account, a group, a result, a hash, or a kind of address.
    r"|\bsame account|\b(?:domain|enterprise) admins|\breturned an? [^.;,(]*|\bprocess id\b"
    r"|\bcommand (?:worked|started)|\bservice then started|\bhash(?:es)?\b|\bbroadband"
    r"|\bknown tool|\bthe members of [^.;,(]*"
    r"|\bnone before|\bagain\b|\bzero\b|\bno (?:high-entropy|algorithmically|host pair|failed)",
    re.IGNORECASE,
)


class Grid:
    """The records of the demo grid, and one investigation that reads them."""

    def __init__(self) -> None:
        self.doc = fx.load_fixtures()
        self.runs = {i["id"]: i for i in self.doc["investigations"]}
        # What the replay demo plays for a new investigation of an alert, at the start.
        self.replays = {
            r["alert_es_id"]: {
                **r["investigation"],
                "id": r["alert_es_id"],
                "events": r["events"],
                "created_at": self.doc["anchor"][:19],
            }
            for r in self.doc["replays"]
        }
        self.alerts = {a["_id"]: a["_source"] for a in self.doc["alerts"]}
        self.records = [
            d["_source"] for d in [*hist.documents(), *self.doc["documents"], *self.doc["alerts"]]
        ]
        # A documented record of a hunt finding is the start of its investigation.
        self.by_id = {d["_id"]: d["_source"] for d in self.doc["documents"]} | self.alerts

    def at(self, run: dict[str, Any]) -> str:
        """The time of the record that the investigation reads."""
        return str(self.by_id[run["alert_es_id"]]["@timestamp"])

    def find(
        self,
        *datasets: str,
        src: str = "",
        dst: str = "",
        pair: tuple[str, str] | None = None,
        since: str = "",
        until: str = "9",
        **words: str,
    ) -> list[dict[str, Any]]:
        out = []
        for s in self.records:
            a, b = ((s.get(end) or {}).get("ip") for end in ("source", "destination"))
            if (
                (not datasets or s["event"]["dataset"] in datasets)
                and (not src or a == src)
                and (not dst or b == dst)
                and (pair is None or {a, b} == set(pair))
                and since <= s["@timestamp"] < until
                and all(word in str(s.get(key)) for key, word in words.items())
            ):
                out.append(s)
        return sorted(out, key=lambda s: str(s["@timestamp"]))

    def fired(self, rule: str, *, until: str = "9", src: str = "") -> list[dict[str, Any]]:
        return [
            a
            for a in sorted(self.alerts.values(), key=lambda a: str(a["@timestamp"]))
            if rule_of(a) == rule
            and a["@timestamp"] < until
            and (not src or a["source"]["ip"] == src)
        ]


def _shift(at: str, **delta: float) -> str:
    return st.es_time(datetime.fromisoformat(at).replace(tzinfo=None) + timedelta(**delta))


def _apart(a: str, b: str) -> timedelta:
    return datetime.fromisoformat(b) - datetime.fromisoformat(a)


Check = Callable[[Grid, dict[str, Any]], bool]


def _alone(hours: float) -> Check:
    """No other alert of the source host in the hours before."""

    def check(g: Grid, run: dict[str, Any]) -> bool:
        at = g.at(run)
        return not [
            a
            for a in g.alerts.values()
            if _shift(at, hours=-hours) <= a["@timestamp"] < at
            and run["src_ip"] in (a["source"]["ip"], a["destination"]["ip"])
        ]

    return check


def _new_pair(g: Grid, run: dict[str, Any]) -> bool:
    """The first traffic of the pair came less than one day before the alert."""
    at = g.at(run)
    pair = (run["src_ip"], run["dest_ip"])
    return not g.find(pair=pair, until=_shift(at, days=-1))


def _never_fired(g: Grid, run: dict[str, Any]) -> bool:
    return not g.fired(run["rule_name"], until=g.at(run))


def _common(g: Grid, run: dict[str, Any]) -> bool:
    found = g.find(pair=(run["src_ip"], run["dest_ip"]), until=g.at(run))
    return len({s["@timestamp"][:10] for s in found}) > 7


def _each_night(source: str, target: str) -> Check:
    def check(g: Grid, _run: dict[str, Any]) -> bool:
        found = g.find("zeek.conn", src=st.ip_of(source), dst=target)
        nights = {s["@timestamp"][:10] for s in found if s["@timestamp"][11:13] in ("01", "02")}
        return len(nights) == hist.DAYS

    return check


def _beacon(name: str) -> Check:
    def check(g: Grid, run: dict[str, Any]) -> bool:
        beacon = build_story.BEACONS[name]
        flows = g.find("zeek.conn", src=run["src_ip"], dst=run["dest_ip"], until=run["created_at"])
        gaps = {_apart(a["@timestamp"], b["@timestamp"]) for a, b in pairwise(flows)}
        small = all(s["network"]["bytes"] < 2048 for s in flows)
        return len(flows) == beacon.count and gaps == {timedelta(seconds=beacon.period_s)} and small

    return check


def _no_record(*datasets: str, port: bool = True) -> Check:
    """No record of these datasets holds the connection of the alert."""

    def check(g: Grid, run: dict[str, Any]) -> bool:
        alert = g.by_id[run["alert_es_id"]]
        found = g.find(*datasets, pair=(run["src_ip"], run["dest_ip"]))
        ports = {end["port"] for s in found for end in (s["source"], s["destination"])}
        return alert["source"]["port"] not in ports if port else not found

    return check


def _no_start(host: str, program: str) -> Check:
    def check(g: Grid, _run: dict[str, Any]) -> bool:
        starts = [
            s for s in g.records if "process" in s and (s.get("host") or {}).get("name") == host
        ]
        return len(starts) > 50 and not [s for s in starts if program in s["process"]["name"]]

    return check


def _emotet_first(g: Grid, run: dict[str, Any]) -> bool:
    fired = g.fired(run["rule_name"], until=g.at(run))
    return _apart(fired[0]["@timestamp"], g.at(run)) < timedelta(hours=2)


def _last_emotet_alert(g: Grid, run: dict[str, Any]) -> bool:
    last = g.fired("ETPRO TROJAN Win32/Emotet CnC Activity (POST)", until=g.at(run))[-1]
    gap = _apart(last["@timestamp"], g.at(run))
    return timedelta(hours=1.5) < gap < timedelta(hours=2.5)


def _upload(g: Grid, run: dict[str, Any]) -> bool:
    [flow] = g.find("zeek.conn", src=run["src_ip"], dst=run["dest_ip"])
    conn = flow["zeek"]["conn"]
    return (conn["duration"], conn["orig_bytes"], conn["resp_bytes"]) == (
        9 * 3600,
        4_200_000_000,
        4_100_000,
    )


def _upload_order(g: Grid, run: dict[str, Any]) -> bool:
    """The logon, the upload, its end, the alert, and then each investigation of it."""
    logons = sorted(
        s["@timestamp"]
        for s in g.records
        if (s.get("user") or {}).get("name") == st.ADMIN_ACCOUNT
        and (s.get("host") or {}).get("name") == "bkp01"
    )
    [flow] = g.find("zeek.conn", src=st.ip_of("bkp01"), dst=st.R2_STORAGE)
    start = str(flow["@timestamp"])
    end = _shift(start, seconds=flow["zeek"]["conn"]["duration"])
    times = [logons[0], start, end, g.at(run), run["created_at"]]
    return (
        len(logons) == 2
        and logons[1] > end
        and _apart(logons[0], start) == timedelta(minutes=10)
        and times == sorted(times)
    )


def _dcsync(g: Grid, run: dict[str, Any]) -> bool:
    [first, *_] = [s for s in g.records if (s.get("winlog") or {}).get("event_id") == "4662"]
    return timedelta(days=1) < _apart(first["@timestamp"], g.at(run)) < timedelta(days=2.5)


def _wmi_before_psexec(g: Grid, run: dict[str, Any]) -> bool:
    [alert] = g.fired("ATTACK::Execution_Service_Creation", src=run["src_ip"])
    return round(_apart(g.at(run), alert["@timestamp"]).total_seconds() / 60) == 6


def _dns_names(host: str, word: str) -> Callable[[Grid, str, str], list[dict[str, Any]]]:
    def find(g: Grid, since: str, until: str) -> list[dict[str, Any]]:
        return g.find("zeek.dns", src=st.ip_of(host), since=since, until=until, dns=word)

    return find


def _no_lookup(host: str, word: str, hours: float) -> Check:
    def check(g: Grid, run: dict[str, Any]) -> bool:
        at = g.at(run)
        return not _dns_names(host, word)(g, _shift(at, hours=-hours), at)

    return check


def _bonjour_days(g: Grid, run: dict[str, Any]) -> bool:
    found = _dns_names("mac-design-01", "_dns-sd")(g, "", g.at(run))
    return len({s["@timestamp"][:10] for s in found}) > 2


def _hosts_of_rule(count: int) -> Check:
    def check(g: Grid, run: dict[str, Any]) -> bool:
        since = _shift(g.at(run), days=-7)
        fired = [a for a in g.fired(run["rule_name"]) if a["@timestamp"] >= since]
        return len({a["source"]["ip"] for a in fired}) == count

    return check


def _day_is_silent(g: Grid, run: dict[str, Any]) -> bool:
    """The alert is the only record of its source host on its day."""
    alert = g.by_id[run["alert_es_id"]]
    day = alert["@timestamp"][:10]
    return g.find(src=run["src_ip"], since=day, until=_shift(day, days=1)) == [alert]


def _hash_is_in_a_record(g: Grid, run: dict[str, Any]) -> bool:
    """Each hash value of the report stands in the records that the investigation read."""
    read = str([e["payload"] for e in run["events"] if e["kind"] == "enriched_alert_context"])
    stated = set(re.findall(r"\b[0-9a-f]{32,64}\b", str(run["report"]) + str(_transcript(run))))
    return bool(stated) and all(value in read for value in stated)


def _transcript(run: dict[str, Any]) -> list[Any]:
    return [e["payload"] for e in run["events"] if e["kind"] == "investigation_transcript"]


def _group_call(g: Grid, run: dict[str, Any]) -> bool:
    """The record of the call that reads the members of a group. It names no group."""
    [call] = g.find("zeek.dce_rpc", src=run["dest_ip"], dst=st.ip_of("dc02"), dce_rpc="Samr")
    return _apart(g.at(run), call["@timestamp"]) < timedelta(minutes=2)


def _service_after_wmi(g: Grid, run: dict[str, Any]) -> bool:
    ends = {"src": run["src_ip"], "dst": run["dest_ip"]}
    [wmi] = g.find("zeek.dce_rpc", **ends, zeek="ExecMethod")
    [start] = g.find("zeek.dce_rpc", **ends, zeek="StartServiceW")
    return bool(wmi["@timestamp"] == g.at(run) < start["@timestamp"])


def _ticket_account(g: Grid, _hunt: dict[str, Any]) -> bool:
    """The account of the ticket request is the one that logged on to fs01 after PsExec."""
    [ticket] = g.find("zeek.kerberos", src=st.ip_of("jump01"), zeek="rc4-hmac")
    [logon] = [
        s
        for s in g.records
        if (s.get("user") or {}).get("name") == st.KERBEROAST_ACCOUNT
        and (s.get("host") or {}).get("name") == "fs01"
    ]
    return ticket["user"]["name"] == logon["user"]["name"] == st.KERBEROAST_ACCOUNT


def _certutil(g: Grid, run: dict[str, Any]) -> dict[str, Any]:
    """The download of certutil. Its program started less than two minutes before."""
    download = g.by_id[run["alert_es_id"]]
    [start] = [s for s in g.records if (s.get("process") or {}).get("name") == "certutil.exe"]
    gap = _apart(start["@timestamp"], download["@timestamp"])
    assert timedelta(0) < gap < timedelta(minutes=2), gap
    return download


W, J, Q, B = (
    "01DEMOW495Q7GD3D8WTEJ934AY",
    build_story.CTL_INV,
    "01DEMOQ4AEYPXS2WFB1DGEAD7G",
    build_story.BONJOUR_INV,
)
_SYNC: dict[str, Check] = {"many days": _common}
_NO_ANSWER: dict[str, Check] = {"no http record": _no_record("zeek.http")}

# A part of a statement, and what holds it. The first part that fits decides.
CHECKS: dict[str, dict[str, Check]] = {
    W: {
        "same week": _hosts_of_rule(3),
        "earlier alert": lambda g, r: (
            not any(a["event"]["escalated"] for a in g.fired(r["rule_name"]))
        ),
    },
    J: {
        "no other alert": _alone(6),
        "6 hours": _alone(6),
        "cadence": lambda g, r: (
            len(
                {
                    _apart(a["@timestamp"], b["@timestamp"])
                    for a, b in pairwise(g.find("zeek.ssl", src=r["src_ip"], dst=r["dest_ip"]))
                }
            )
            > 10
        ),
        "6-hour": _no_lookup("ws-fin-02", "ctldl", 6),
        "no dns": _no_lookup("ws-fin-02", "ctldl", 6),
    },
    Q: {
        "earlier alerts": lambda g, r: len(g.fired(r["rule_name"], until=g.at(r))) > 1,
        "earlier traffic": _common,
    },
    B: {
        "0 escalations": lambda g, r: (
            not any(a["event"]["escalated"] for a in g.fired(r["rule_name"]))
        ),
        "zero": lambda g, r: not any(a["event"]["escalated"] for a in g.fired(r["rule_name"])),
        "22 recent firings": lambda g, r: len(g.fired(r["rule_name"])) == 22,
        "7 days": lambda g, r: not any(a["event"]["escalated"] for a in g.fired(r["rule_name"])),
        "same query": _bonjour_days,
    },
    build_story.EMOTET_INV: {
        "30 days": _emotet_first,
        "first time": _emotet_first,
        "two hours": _emotet_first,
        "90": _new_pair,
        "first-seen": _new_pair,
    },
    build_story.URLHAUS_INV: {
        "never fired": _never_fired,
        "30": _never_fired,
        "first-seen": _never_fired,
        "24h": _alone(24),
        "no other alerts": _alone(24),
        "no other sightings": lambda g, r: not g.find("zeek.files", until=g.at(r)),
        "no dns": lambda g, _r: not g.find("zeek.dns", dns=st.DROPPER_HOST),
        "no process": _no_start("ws-sales-02", "preview"),
        "hash": _hash_is_in_a_record,
    },
    build_story.BZAR_INV: {
        "first alert": lambda g, r: not g.fired(r["rule_name"], until=g.at(r), src=r["src_ip"]),
        "30d": lambda g, r: not g.fired(r["rule_name"], until=g.at(r), src=r["src_ip"]),
        "no process": _no_start("fs01", "PSEXESVC"),
        "first": _new_pair,
        "90d": _new_pair,
        "one day": _new_pair,
    },
    build_story.NMI_INV: {
        "gb": _upload,
        " mb": _upload,
        "9-hour": _upload,
        "32400s": _upload,
        "24h": _alone(24),
        "no other alerts": _alone(24),
        "30 days": _never_fired,
        "never fired": _never_fired,
        "first-seen": _new_pair,
        "90-day": _new_pair,
        "no older": _new_pair,
        "no dns": _no_lookup("bkp01", "storage.example.net", 24),
        "no http": _no_record("zeek.http", "zeek.files", port=False),
        "night": _each_night("bkp01", st.BACKUP_PROVIDER),
    },
    build_story.BEACON_INV: {
        "61 connections": _beacon("emotet"),
        "120 s": _beacon("emotet"),
        "2 kb": _beacon("emotet"),
        "cadence": _beacon("emotet"),
        "two hours": _last_emotet_alert,
    },
    build_story.FOLLOWUP_INV: {
        "4.2 gb": _upload,
        "9 hours": _upload,
        "nightly": _each_night("bkp01", st.BACKUP_PROVIDER),
        "10 minutes": _upload_order,
        # The title of the case is the name of the rule.
        "first-seen": _new_pair,
    },
    **{
        build_story.demo_id(f"dropbox-{name}"): _SYNC
        for name in ("ws-mkt-01", "ws-hr-01", "ws-eng-03")
    },
    story_states.ACT_FP_INV: {
        "no http": _no_record("zeek.http", "zeek.files"),
        "no file": _no_record("zeek.http", "zeek.files"),
        "one more connection": lambda g, r: len(g.fired(r["rule_name"], until=g.at(r))) == 1,
    },
    "01DEMOQJYD4QKXZYF4QBMJ7W5V": {"no endpoint record": _no_start("ws-sales-02", "preview")},
    story_states.OLD_RULE_INV: {"nightly": _each_night("bkp01", st.BACKUP_PROVIDER)},
    story_states.NC_INV: {
        "no process": _no_start("ws-fin-02", "tool"),
        "no other host has traffic": lambda g, r: g.find(dst=r["dest_ip"]) == [_certutil(g, r)],
    },
    "01DEMOSB74E7R9D0CPQKFHVMD3": _NO_ANSWER,
    "01DEMO6QGRPTFQQ8X2EWN2YSBW": _NO_ANSWER,
    story_states.X_FP: {"each night": _each_night("bkp01", st.ip_of("fs01"))},
    story_states.X_TP: {
        "six minutes": _wmi_before_psexec,
        "service then started": _service_after_wmi,
    },
    story_states.OLD_NMI_INV: {"no other record": _day_is_silent},
    "01DEMOD76ECJH7M1PRCCFE1TEM": {"the members of a group of the domain": _group_call},
    story_states.LATER_INV: {
        "52 requests": lambda g, r: (
            len(g.find("zeek.http", src=r["src_ip"], dst=r["dest_ip"])) == 52
        ),
        "60 s": _beacon("cobalt"),
    },
    "01DEMO1AMEBD8YFTQW60TC5A33": {
        "no logon": lambda g, r: (
            not [
                s
                for s in g.find(src=r["src_ip"])
                if s["event"]["dataset"] in ("system.auth", "windows.security")
            ]
        )
    },
    "01DEMOSBZH61MSV6HB09DN93SB": {
        "one": lambda g, r: len(g.fired(r["rule_name"], src=r["src_ip"])) == 1
    },
}

QUASAR, LONG_LABEL, COBALT = (
    "9N6cTp8BwxVkvmc70vrs",
    build_story.LONG_LABEL_ALERT,
    "9F4kTp8BwxVkvmc70zZ9",
)
# The records that the replay demo plays, by the id of the alert.
REPLAY_CHECKS: dict[str, dict[str, Check]] = {
    QUASAR: {
        "first traffic": _new_pair,
        "90 days": _new_pair,
        "one day": _new_pair,
        "first-seen": _new_pair,
        "no dns": lambda g, _r: not g.find("zeek.dns", dns=st.QUASAR_C2),
        "no other internal host": lambda g, r: (
            {s["source"]["ip"] for s in g.find(dst=st.QUASAR_C2)} == {r["src_ip"]}
        ),
        "no process record names": lambda g, _r: (
            not [s for s in g.records if "process" in s and "destination" in s]
        ),
    },
    LONG_LABEL: {
        "3 hours": _alone(3),
        "3h": _alone(3),
        "no other alerts": _alone(3),
        "never fired": _never_fired,
        "30d": _never_fired,
        "first-seen": _never_fired,
    },
    COBALT: {
        "52 requests": _beacon("cobalt"),
        "60 s": _beacon("cobalt"),
        "first traffic": _new_pair,
        "one day": _new_pair,
    },
}

_AGAIN = "The replay reached the verdict of the analyst again. No record states a verdict."
_SESSION = "The recording holds the session record in its context, and the grid holds no copy."
# What no record of the grid can prove or contradict, with the reason.
UNPROVEN: dict[str, dict[str, str]] = {
    **{build_story.demo_id(f"backtest-replay-{n}"): {"again": _AGAIN} for n in (7, 8)},
    J: {"0.4": _SESSION},
    Q: {"0.12s": _SESSION},
    build_story.EMOTET_INV: {"320-second": _SESSION, "kb": _SESSION},
    build_story.URLHAUS_INV: {"mb": _SESSION, "4.2s": _SESSION, "412 b": _SESSION},
    story_states.NC_INV: {"410 kb": "The HTTP record of the download holds no size."},
    build_story.FALLBACK_INV: {"again": "It asks for a new investigation. It states no record."},
    build_story.BZAR_INV: {"hash": "An open question asks for the hash. It states no value."},
}


@pytest.fixture(scope="module")
def grid() -> Grid:
    return Grid()


def _texts(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _texts(value)
    elif isinstance(node, list):
        for value in node:
            yield from _texts(value)


_NOT_STATED = frozenset({"citations", "authorized_activity", "follow_up", "resolution"})


def claims(run: dict[str, Any]) -> list[str]:
    stated: list[Any] = [run["summary"]]
    stated.append({k: v for k, v in (run["report"] or {}).items() if k not in _NOT_STATED})
    for event in run["events"]:
        if event["kind"] == "investigation_transcript":
            keys = ("evidence", "tentative_summary", "open_questions")
            stated.append([event["payload"].get(key) for key in keys])
    return sorted({m[0] for text in _texts(stated) for m in CLAIM.finditer(text)})


@pytest.mark.parametrize(
    ("section", "checks", "least"), [("runs", CHECKS, 71), ("replays", REPLAY_CHECKS, 12)]
)
def test_each_statement_of_a_sample_investigation_agrees_with_the_grid(
    grid: Grid, section: str, checks: dict[str, dict[str, Check]], least: int
) -> None:
    wrong, unknown, held = [], [], 0
    for run in getattr(grid, section).values():
        for claim in claims(run):
            word = claim.lower()
            check = next((c for k, c in checks.get(run["id"], {}).items() if k in word), None)
            if any(key in word for key in UNPROVEN.get(run["id"], {})):
                continue
            if check is None:
                unknown.append((run["id"], claim))
            elif check(grid, run):
                held += 1
            else:
                wrong.append((run["id"], claim))
    assert unknown == []
    assert wrong == []
    assert held >= least


def test_each_outside_address_of_a_threat_has_one_role(grid: Grid) -> None:
    """An address of an open or a confirmed threat is no address of a false positive.

    A rule that fires on the address alone is the exception: its two investigations read two
    connections of one host, and the page shows both.
    """
    threat, normal = set(), set()
    for run in grid.runs.values():
        outside = {run["src_ip"], run["dest_ip"]} - set(st.BY_IP)
        if run["id"] == story_states.ACT_FP_INV or not run["verdict"]:
            continue
        (normal if run["verdict"] == "false_positive" else threat).update(outside)
    assert st.DOWNLOAD_HOST in threat and st.REMOTE_TOOL_HOST in normal
    assert threat & normal == set()


def test_the_upload_ends_before_a_report_states_its_size(grid: Grid) -> None:
    """The logon that explains the upload comes first, and no report comes before the end."""
    runs = [grid.runs[i] for i in (build_story.NMI_INV, build_story.FOLLOWUP_INV)]
    for run in runs:
        assert "4.2 GB" in run["summary"]
        assert _upload_order(grid, run)
    # The recorded chat of the second one says that the account ran DCSync two days ago.
    assert _dcsync(grid, runs[1])
    # The control: a report one hour before the alert is one before the end of the upload.
    early = {**runs[0], "created_at": _shift(grid.at(runs[0]), hours=-1)[:19]}
    assert not _upload_order(grid, early)
    # The context of the alert dates the session by its start too.
    [context] = [e["payload"] for e in runs[0]["events"] if e["kind"] == "enriched_alert_context"]
    assert {r["timestamp"] for r in context["community_id_events"]} == {
        st.es_time(build_story.UPLOAD_AT)
    }


# The verdicts that each proposed action of an authored record can follow.
_ACTION_OF = {
    "ack_alert": {"false_positive"},
    "escalate_to_case": {"true_positive", "needs_more_info"},
    "add_case_comment": {"true_positive"},
}
_FOUND = re.compile(r"found the threat|active infection|Data left the network", re.IGNORECASE)


def _action_fits(verdict: str, action: dict[str, Any]) -> bool:
    """Whether the action and its reason agree with the verdict of the record."""
    settled = verdict == "true_positive" or not _FOUND.search(action["rationale"])
    return verdict in _ACTION_OF[action["tool_name"]] and settled


def test_each_action_agrees_with_the_verdict_of_its_record(grid: Grid) -> None:
    held = 0
    for run in grid.runs.values():
        for action in (run["report"] or {}).get("recommended_actions") or []:
            assert _action_fits(run["verdict"], action), (run["id"], action["rationale"])
            held += 1
    assert held >= 29
    # The control: the text that stood on a replay with no settled verdict.
    old = {"tool_name": "escalate_to_case", "rationale": "The replay found the threat again."}
    assert _action_fits("true_positive", old)
    assert not _action_fits("needs_more_info", old)


def test_the_checks_fail_on_a_wrong_number(grid: Grid) -> None:
    """The control: the same checks on another host, another rule or another time."""
    beacon = grid.runs[build_story.BEACON_INV]
    scan = grid.runs[Q]
    assert not _beacon("cobalt")(grid, beacon)
    assert not _new_pair(grid, scan)
    assert not _never_fired(grid, scan)
    assert not _alone(6)(grid, scan)
    assert not _common(grid, beacon)
    assert not _no_start("ws-fin-02", "certutil")(grid, beacon)
    assert not _each_night("ws-fin-02", st.BACKUP_PROVIDER)(grid, beacon)
    assert not _no_record("zeek.http")(grid, grid.runs["01DEMO5F4S9F3TKV6JQNTAE8MT"])


def _http_before(g: Grid, run: dict[str, Any]) -> list[dict[str, Any]]:
    return g.find("zeek.http", src=run["src_ip"], dst=run["dest_ip"], until=run["created_at"])


def _of_pair(*datasets: str) -> Callable[[Grid, dict[str, Any]], list[dict[str, Any]]]:
    return lambda g, r: g.find(*datasets, src=r["src_ip"], dst=r["dest_ip"], until=r["created_at"])


# The read of the grid behind the last step of each investigation that settled on it.
READS: dict[str, Callable[[Grid, dict[str, Any]], list[dict[str, Any]]]] = {
    story_states.B_RUNS["b1b"]: _http_before,
    story_states.FP_INVS[0]: _of_pair("zeek.conn"),
    story_states.FP_INVS[1]: _of_pair("zeek.conn"),
    story_states.X_TP: _of_pair("zeek.dce_rpc"),
    # The backup job reads the shares from the other end.
    story_states.X_FP: lambda g, r: g.find(
        "zeek.conn", src=r["dest_ip"], dst=r["src_ip"], until=r["created_at"]
    ),
}
# A person wrote these two with one search of zero hits. The grid holds no other
# record that supports the verdict, so the page states that no tool call
# returned data. A live deployment ends such an investigation in Needs more info.
NO_DATA = {story_states.ACT_FP_INV, story_states.C_RUN}


def test_each_settled_verdict_of_the_sample_data_rests_on_a_read(grid: Grid) -> None:
    """The evidence gate settles no verdict with no data, so the sample data shows none."""
    without = set()
    for run in grid.runs.values():
        events = [SimpleNamespace(kind=e["kind"], payload=e["payload"]) for e in run["events"]]
        words = _gate_summary_out(run["report"] or {}, events, run["verdict"]) or ""
        if "No tool call returned data for this verdict." in words:
            without.add(run["id"])
    assert without == NO_DATA


def test_each_read_of_a_settled_verdict_is_the_one_of_the_grid(grid: Grid) -> None:
    for inv_id, read in READS.items():
        run = grid.runs[inv_id]
        totals = [
            e["payload"]["result"]["total"] for e in run["events"] if e["kind"] == "tool_result"
        ]
        found = read(grid, run)
        assert found, inv_id
        assert totals and totals[-1] == len(found), (inv_id, totals, len(found))


def test_each_total_of_an_authored_step_is_the_one_of_the_grid(grid: Grid) -> None:
    """The recordings keep the steps of the test grid. A person wrote the other steps."""
    held = 0
    for run in grid.runs.values():
        if run["origin"] != "sample":
            continue
        for event in run["events"]:
            result = event["payload"].get("result")
            if event["kind"] != "tool_result" or not isinstance(result, dict):
                continue
            before = run["created_at"]
            if "total_fires" in result:
                assert result["total_fires"] == len(grid.fired(run["rule_name"], until=before))
            elif run["id"] == story_states.LEFT_OPEN_INV:
                found = grid.find(src=run["src_ip"], dst=run["dest_ip"], until=before)
                assert result["total"] == len(found)
            elif result.get("rarity") == "common":
                assert _common(grid, run)
            elif run["id"] == build_story.FOLLOWUP_INV:
                assert result["total"] == (2 if "logged on" in result["summary"] else 1)
                assert _upload(grid, run)
                assert _upload_order(grid, run)
            else:
                continue
            held += 1
    assert held >= 17


# --- the hunts ------------------------------------------------------------------


def _hours(hours: float) -> Callable[[dict[str, Any]], tuple[str, str]]:
    def window(hunt: dict[str, Any]) -> tuple[str, str]:
        return _shift(hunt["created_at"], hours=-hours), hunt["created_at"]

    return window


_DAY = _hours(24)
_SSH_HOSTS = frozenset(st.ip_of(name) for name in ("web01", "bkp01", "build01"))


def _pairs(records: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {(s["source"]["ip"], s["destination"]["ip"]) for s in records}


def _ssh_pairs_are_old(g: Grid, hunt: dict[str, Any]) -> bool:
    since, until = _DAY(hunt)
    flows = [
        s
        for s in g.find("zeek.conn", "zeek.ssh", until=until)
        if s["destination"]["port"] == 22 and s["destination"]["ip"] in _SSH_HOSTS
    ]
    now = [s for s in flows if s["@timestamp"] >= since]
    logons = [
        s
        for s in g.find("system.auth", since=since, until=until)
        if (s.get("source") or {}).get("ip")
    ]
    users = {s["user"]["name"] for s in logons}
    return (
        len(now) > 10
        and _pairs(now) <= _pairs([s for s in flows if s["@timestamp"] < since])
        and users == {"deploy", st.BACKUP_ACCOUNT}
    )


def _no_failed_logon(g: Grid, hunt: dict[str, Any]) -> bool:
    since, until = _DAY(hunt)
    return not [
        s
        for s in g.find("system.auth", "zeek.ssh", since=since, until=until)
        if s["event"].get("outcome", "success") != "success"
    ]


def _poll(g: Grid, hunt: dict[str, Any]) -> bool:
    since, until = _DAY(hunt)
    found = g.find(
        "zeek.dns", src=st.ip_of("prn-02"), since=since, until=until, dns=build_story.POLL_NAME
    )
    gaps = {_apart(a["@timestamp"], b["@timestamp"]) for a, b in pairwise(found)}
    [total] = [
        e["payload"]["result"]["total"]
        for e in hunt["events"]
        if "total" in (e["payload"].get("result") or {})
    ]
    [chart] = hunt["report"]["charts"]
    per_hour = 3600 / build_story.POLL_PERIOD_S
    return (
        gaps == {timedelta(seconds=300)}
        and len(found) == total
        and {point["y"] for point in chart["series"]} == {per_hour}
    )


def _no_long_label(g: Grid, hunt: dict[str, Any]) -> bool:
    since, until = _DAY(hunt)
    found = g.find("zeek.dns", since=since, until=until)
    names = {str((s.get("dns") or s["zeek"]["dns"])["query"]) for s in found}
    names = {re.sub(r"^.*'name': '|'.*$", "", name) for name in names}
    return len(names) > 5 and max(len(name.split(".")[0]) for name in names) < 20


def _mirror(g: Grid, hunt: dict[str, Any]) -> bool:
    found = g.find(dst=st.PYPI_MIRROR, until=hunt["created_at"])
    span = _apart(found[0]["@timestamp"], found[-1]["@timestamp"])
    return (
        len(found) == 37
        and span < timedelta(hours=2)
        and {s["source"]["ip"] for s in found} == {st.ip_of("build01")}
        and {s["destination"]["port"] for s in found} == {3141}
    )


def _alone_with(address: str) -> Check:
    def check(g: Grid, _hunt: dict[str, Any]) -> bool:
        return _pairs(g.find(dst=address)) == {(st.ip_of("ws-sales-04"), address)}

    return check


def _hunt_beacon(g: Grid, _hunt: dict[str, Any]) -> bool:
    return _beacon("emotet")(g, g.runs[build_story.BEACON_INV])


def _bzar(g: Grid) -> dict[str, Any]:
    return g.alerts[g.runs[build_story.BZAR_INV]["alert_es_id"]]


def _no_psexec_before(g: Grid, _hunt: dict[str, Any]) -> bool:
    first = _shift(_bzar(g)["@timestamp"], minutes=-1)
    found = g.find("zeek.dce_rpc", "zeek.smb_files", "zeek.smb_mapping", src=st.ip_of("jump01"))
    before = [s for s in found if s["@timestamp"] < first]
    return len(found) > 5 and [s["zeek"]["dce_rpc"]["operation"] for s in before] == ["ExecMethod"]


def _ticket_before(g: Grid, _hunt: dict[str, Any]) -> bool:
    [ticket] = g.find("zeek.kerberos", src=st.ip_of("jump01"), zeek="rc4-hmac")
    [alert] = g.fired("SIGMA Kerberos Network Traffic RC4 Ticket Encryption")
    gap = _apart(ticket["@timestamp"], _bzar(g)["@timestamp"])
    same = abs(_apart(ticket["@timestamp"], alert["@timestamp"])) < timedelta(seconds=5)
    return same and round(gap.total_seconds() / 60) == 35


def _service_file_on_fs01(g: Grid, _hunt: dict[str, Any]) -> bool:
    found = [s for s in g.records if "PSEXESVC" in str(s)]
    return bool(found) and {s["destination"]["ip"] for s in found} == {st.ip_of("fs01")}


def _quasar(g: Grid, hunt: dict[str, Any]) -> bool:
    since, until = _shift(hunt["created_at"], hours=-1.1), hunt["created_at"]
    return len(g.find("zeek.conn", dst=st.QUASAR_C2, since=since, until=until)) == 96


def _two_bursts(g: Grid, hunt: dict[str, Any]) -> bool:
    """The addresses of the day that the grid did not know before are the two of the text."""
    since, until = _DAY(hunt)
    flows = [
        s
        for s in g.find("zeek.conn", until=until)
        if not s["destination"]["ip"].startswith("10.") and not s["source"]["ip"].startswith("203.")
    ]
    known = _pairs([s for s in flows if s["@timestamp"] < since])
    fresh = [s for s in flows if _pairs([s]) - known]
    ends = {
        8: (st.ip_of("prn-02"), st.FIRMWARE_CDN),
        10: (st.ip_of("build01"), st.PYPI_MIRROR),
    }
    if _pairs(fresh) != set(ends.values()):
        return False
    for oid, pair in ends.items():
        spike = build_story.SPIKES[oid]
        times = [s["@timestamp"] for s in fresh if _pairs([s]) == {pair}]
        hour = [t for t in times if _shift(times[-1], hours=-1) <= t]
        if len(hour) != spike.count or f"made {spike.count} connections" not in str(hunt["report"]):
            return False
    return True


def _four_failures(g: Grid, hunt: dict[str, Any]) -> bool:
    since, until = _hours(6)(hunt)
    found = g.find("zeek.kerberos", since=since, until=until, zeek="PREAUTH")
    clients = {s["zeek"]["kerberos"]["client"] for s in found}
    every = g.find("zeek.kerberos", zeek="PREAUTH")
    return len(found) == len(clients) == len(every) == 4 and {s["source"]["ip"] for s in found} == {
        st.ip_of("vpn01")
    }


def _one_executable(g: Grid, _hunt: dict[str, Any]) -> bool:
    found = g.find("zeek.files", zeek="dosexec")
    sales02 = st.ip_of("ws-sales-02")
    return all(sales02 in (s["source"]["ip"], s["destination"]["ip"]) for s in found) and bool(
        found
    )


def _count(number: int, *datasets: str, src: str, dst: str, port: int) -> Check:
    """The records of a pair on a port before the end of a hunt, and none older than a day."""

    def check(g: Grid, hunt: dict[str, Any]) -> bool:
        found = [
            s
            for s in g.find(*datasets, src=st.ip_of(src), dst=dst, until=hunt["finished_at"])
            if s["destination"]["port"] == port
        ]
        return len(found) == number and found[0]["@timestamp"] > _DAY(hunt)[0]

    return check


def _team_viewer_minutes(g: Grid, _hunt: dict[str, Any]) -> bool:
    [flow] = g.find("zeek.conn", dst=st.REMOTE_TOOL_HOST)
    return bool(flow["zeek"]["conn"]["duration"] == 38 * 60)


def _copy_size(g: Grid, _hunt: dict[str, Any]) -> bool:
    [copy] = g.find("zeek.smb_files", src=st.ip_of("fs01"), dst=st.ip_of("bkp01"))
    return bool(copy["zeek"]["smb_files"]["size"] == 3_100_000_000)


def _backup_logons(g: Grid, _hunt: dict[str, Any]) -> bool:
    """One logon on fs01 in each night of the history, and one more in the story."""
    of_story = [d["_source"] for d in g.doc["documents"]]

    def logons(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            s
            for s in records
            if (s.get("user") or {}).get("name") == st.BACKUP_ACCOUNT
            and s["host"].get("name") == "fs01"
        ]

    more = logons(of_story)
    every = logons(g.records)
    nights = {s["@timestamp"][:10] for s in every if s not in more}
    return (
        len(more) == 1
        and more[0]["source"]["ip"] == st.ip_of("bkp01")
        and len(nights) == len(every) - 1 == hist.DAYS
    )


def _no_file_after_logon(g: Grid, _hunt: dict[str, Any]) -> bool:
    return not g.find("zeek.smb_files", src=st.ip_of("bkp01"))


def _mac_uses_fs01(g: Grid, hunt: dict[str, Any]) -> bool:
    found = g.find(
        src=st.ip_of("mac-design-01"),
        dst=st.ip_of("fs01"),
        until=_shift(hunt["created_at"], hours=-2),
    )
    return len({s["@timestamp"][:10] for s in found}) > 7


_PRN = st.ip_of("prn-02")
HUNT_CHECKS: dict[str, dict[str, Check]] = {
    "01DEMOHUNT000000000000SSH1": {
        # The chat answers of the hunt use the first three.
        "burst": _no_failed_logon,
        "zero": _no_failed_logon,
        "first": _ssh_pairs_are_old,
        "no failed": _no_failed_logon,
        "no host pair": _ssh_pairs_are_old,
    },
    "01DEMOHUNT000000000000DNS2": {
        "300": _poll,
        "cadence": _poll,
        "no high-entropy": _no_long_label,
        "no algorithmically": _no_long_label,
    },
    build_story.H_BUILD: {
        "37 connections": _mirror,
        "no other host talks": _mirror,
        "none before": _mirror,
        "two hours": _mirror,
    },
    build_story.H_BEACON: {
        "120 s": _hunt_beacon,
        "2 kb": _hunt_beacon,
        "61 times": _hunt_beacon,
        "in a row": _hunt_beacon,
        "7 days": _alone_with(st.EMOTET_C2),
        "no other host talks": _alone_with(st.EMOTET_C2),
        "no other internal host": _alone_with(st.EMOTET_C2),
    },
    build_story.H_JUMP: {
        "30 days": _no_psexec_before,
        "35 minutes": _ticket_before,
        "same account": _ticket_account,
        "no other host received": _service_file_on_fs01,
    },
    build_story.H_ENG: {"96 connections": _quasar},
    build_story.demo_id("schedule-run-beacons"): {
        key: _two_bursts
        for key in ("connections", "24 hours", "again", "burst", "cadence", "one hour")
    },
    build_story.demo_id("schedule-run-kerberos"): {
        "6 hours": _four_failures,
        "once": _four_failures,
    },
    story_states.ACT_HUNT: {
        "no other host fetched": _one_executable,
        "no process": _no_start("ws-sales-02", "preview"),
    },
    story_states.H_NOT_CONFIRMED: {
        "once": _count(1, src="ws-fin-02", dst=st.ip_of("cam-lobby"), port=8000)
    },
    story_states.H_REOPENED: {"many days": _mac_uses_fs01},
    story_states.H_ALL_FP: {
        "2 connections": _count(2, src="ws-mkt-01", dst=_PRN, port=515),
        "none before": _count(2, src="ws-mkt-01", dst=_PRN, port=515),
        "one session": _count(1, src="ws-mkt-01", dst=st.REMOTE_TOOL_HOST, port=5938),
        "38 minutes": _team_viewer_minutes,
    },
    story_states.H_CAMPAIGN_FP: {
        "3.1 gb": _copy_size,
        "one transfer": _count(1, "zeek.smb_files", src="fs01", dst=st.ip_of("bkp01"), port=445),
    },
    story_states.H_CAMPAIGN_TP: {
        "six minutes": lambda g, _r: _wmi_before_psexec(g, g.runs[story_states.X_TP])
    },
    story_states.H_SUSPICIOUS: {
        "each night": _backup_logons,
        "nightly": _backup_logons,
        "one more": _backup_logons,
        "no file after": _no_file_after_logon,
    },
}

HUNT_UNPROVEN: dict[str, dict[str, str]] = {
    build_story.H_BEACON: {"12 kb": _SESSION},
    story_states.ACT_HUNT: {"3 mb": _SESSION},
    story_states.H_NOT_CONFIRMED: {"410 kb": "The HTTP record of the download holds no size."},
    "01DEMOHUNT000000000000SSH1": {
        "no lateral movement": "It is the conclusion of the hunt from its two searches."
    },
}

# The hunt steps with a total, and the search that gives the same number.
HUNT_TOTALS: dict[str, Callable[[Grid, dict[str, Any]], list[int]]] = {
    "01DEMOHUNT000000000000SSH1": lambda _g, _h: [0],
    "01DEMOHUNT000000000000DNS2": lambda g, h: [
        len(
            g.find(
                "zeek.dns",
                src=_PRN,
                dns=build_story.POLL_NAME,
                since=_DAY(h)[0],
                until=h["created_at"],
            )
        )
    ],
    build_story.H_BUILD: lambda g, h: [len(g.find(dst=st.PYPI_MIRROR, until=h["created_at"]))],
    build_story.H_BEACON: lambda g, h: [
        len(g.find("zeek.conn", "suricata.alert", dst=st.EMOTET_C2, until=h["created_at"]))
    ],
    build_story.H_JUMP: lambda g, h: [
        len(
            g.find(
                "zeek.smb_mapping",
                "zeek.dce_rpc",
                "zeek.smb_files",
                src=st.ip_of("jump01"),
                until=h["created_at"],
            )
        ),
        len(g.find("zeek.kerberos", until=h["created_at"], user=st.KERBEROAST_ACCOUNT)),
    ],
    build_story.H_ENG: lambda g, h: [
        len(g.find("zeek.conn", dst=st.QUASAR_C2, until=h["created_at"]))
    ],
    build_story.demo_id("schedule-run-kerberos"): lambda g, h: [
        len(g.find("zeek.kerberos", zeek="PREAUTH", until=h["created_at"]))
    ],
    story_states.ACT_HUNT: lambda g, h: [
        len(g.find("zeek.files", zeek="dosexec", until=h["created_at"]))
    ],
    story_states.H_NOT_CONFIRMED: lambda g, h: [
        len(g.find("zeek.http", src=st.ip_of("ws-fin-02"), until=h["created_at"]))
    ],
    story_states.H_ALL_FP: lambda g, h: [
        len(g.find(dst=st.REMOTE_TOOL_HOST, src=st.ip_of("ws-mkt-01"), until=h["created_at"]))
    ],
    story_states.H_CAMPAIGN_FP: lambda g, h: [
        sum(
            (s.get("destination") or {}).get("port") == 445
            for s in g.find(src=st.ip_of("fs01"), until=h["created_at"])
        )
    ],
    story_states.H_CAMPAIGN_TP: lambda g, h: [
        len(g.find("zeek.dce_rpc", src=st.ip_of("jump01"), until=h["created_at"][:18]))
    ],
}


def _results(hunt: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        e["payload"]["result"]
        for e in hunt["events"]
        if e["kind"] == "tool_result" and e["payload"].get("result")
    ]


def test_each_statement_of_a_sample_hunt_agrees_with_the_grid(grid: Grid) -> None:
    wrong, unknown, held = [], [], 0
    for hunt in grid.doc["hunts"]:
        report = {k: v for k, v in (hunt["report"] or {}).items() if k != "charts"}
        reports = [e["payload"] for e in hunt["events"] if e["kind"] == "hunt_report"]
        answers = [
            m["content"]
            for chat in grid.doc["chats"]
            if chat["id"] == hunt["id"]
            for m in chat["messages"]
            if m["role"] == "assistant"
        ]
        stated = [hunt["narrative"], report, reports, _results(hunt), answers]
        found = {m[0] for text in _texts(stated) for m in CLAIM.finditer(text)}
        for claim in sorted(found):
            word = claim.lower()
            checks = HUNT_CHECKS.get(hunt["id"], {})
            check = next((c for k, c in checks.items() if k in word), None)
            if check is not None:
                held += 1
                if not check(grid, hunt):
                    wrong.append((hunt["id"], claim))
            elif not any(key in word for key in HUNT_UNPROVEN.get(hunt["id"], {})):
                unknown.append((hunt["id"], claim))
    assert unknown == []
    assert wrong == []
    assert held >= 50


def test_each_total_of_a_hunt_step_is_the_one_of_the_grid(grid: Grid) -> None:
    for hunt in grid.doc["hunts"]:
        totals = [r["total"] for r in _results(hunt) if "total" in r]
        assert totals == HUNT_TOTALS.get(hunt["id"], lambda _g, _h: [])(grid, hunt), hunt["id"]


# --- the leads ------------------------------------------------------------------


def _first(records: list[dict[str, Any]], born: str) -> bool:
    """The earliest record came less than one day before the observation."""
    return bool(records) and _shift(born, days=-1) < records[0]["@timestamp"] <= _shift(
        born, seconds=0
    )


def test_each_first_time_of_an_observation_is_the_first_time_of_the_grid(grid: Grid) -> None:
    """The tests of the history hold the counts of a spike and the hours of a silence."""
    held = 0
    for row in grid.doc["tables"]["entity_observations"]:
        text, ip, born = row["summary"], row["entity_key"], row["born_at"]
        if row["kind"] == "novel_process":
            program = re.search(r"ran (\S+?)[, ]", text)
            assert program is not None
            found = [
                s
                for s in grid.records
                if "process" in s
                and ip in s["host"].get("ip", [])
                and program[1] == s["process"]["name"]
            ]
        elif row["kind"] in ("novel_served_port", "novel_consumed_port"):
            port = int(re.findall(r"tcp/(\d+)", text)[0])
            target = re.search(r"(?:reached|connected to) (\S+)", text)
            assert target is not None
            name = target[1]
            address = st.ip_of(name) if name in st.BY_NAME else name
            found = [s for s in grid.find(dst=address) if s["destination"]["port"] == port]
        elif row["kind"] == "logon_chain":
            first, second = {
                16: ("ws-it-02", "fs01"),
                17: ("vpn01", "bkp01"),
            }[row["id"]]
            middle = "jump01" if row["id"] == 16 else "ws-it-02"
            sessions = [
                s
                for s in grid.find(src=st.ip_of(first), dst=st.ip_of(middle))
                if s["destination"]["port"] == 3389
            ]
            user = st.KERBEROAST_ACCOUNT if row["id"] == 16 else st.ADMIN_ACCOUNT
            found = [
                s
                for s in sorted(grid.records, key=lambda s: str(s["@timestamp"]))
                if ((s.get("user") or {}).get("name") == user and s["host"].get("name") == second)
                or (
                    s["event"]["dataset"] == "zeek.ssh"
                    and s["destination"]["ip"] == st.ip_of(second)
                )
            ]
            assert sessions[0]["@timestamp"] < found[0]["@timestamp"], text
        elif row["kind"] == "below_baseline":
            hour = grid.find(
                "zeek.conn", src=ip, since=_shift(born, hours=-1), until=_shift(born, seconds=0)
            )
            assert " made 0 connections in an hour." in text
            assert [s for s in hour if s in [d["_source"] for d in grid.doc["documents"]]] == []
            continue
        elif row["kind"] == "alert":
            run = next(
                r
                for r in grid.runs.values()
                if r["alert_es_id"] == row["evidence_json"]["alert_id"]
                and r["confidence"] == row["evidence_json"]["confidence"]
            )
            assert text == f"{run['rule_name']}: true positive at {run['confidence']:.2f}"
            continue
        else:
            continue
        assert _first(found, born), (row["id"], text)
        held += 1
    assert held == 12


def test_each_number_of_a_lead_answer_is_the_one_of_the_sample_data(grid: Grid) -> None:
    week = _shift(grid.doc["anchor"], days=-7)
    checked = 0
    for lead in grid.doc["tables"]["leads"]:
        hosts = {str(entity[1]) for entity in lead["entities_json"]}
        [text] = [
            m["content"]
            for chat in grid.doc["chats"]
            if chat["target"] == "lead" and chat["id"] == str(lead["id"])
            for m in chat["messages"]
            if "In the last 7 days, " in m["content"]
        ]
        ends = [
            (a["source"]["ip"], a["destination"]["ip"])
            for a in grid.alerts.values()
            if a["@timestamp"] >= week
        ]
        alerts = sum(bool(set(pair) & hosts) for pair in ends)
        runs = sum(bool({r["src_ip"], r["dest_ip"]} & hosts) for r in grid.runs.values())
        assert f"In the last 7 days, {alerts} alert" in text
        assert f"soc-ai holds {runs} investigation" in text
        checked += 1
    assert checked == 9
    closed = [c for c in grid.doc["chats"] if c["target"] == "lead" and c["id"] == "1"]
    assert "An analyst dismissed" not in str(closed)


# --- the runbooks ------------------------------------------------------------------


def _books(g: Grid) -> dict[str, dict[str, Any]]:
    return {row["title"]: row for row in g.doc["tables"]["runbook"]}


# Each statement of a runbook about the days, the counts and the times of the network.
_BOOK_CLAIM = re.compile(
    r"\b(?:each|every) (?:day|week|night)|\bnightly backup|\bweekly\b"
    r"|\b(?:Mon|Tues|Wednes|Thurs|Fri)day"
    r"|\b(?:\d+|[Oo]ne|[Tt]wo|[Ee]leven) (?:investigations|verdicts)"
)


def _scan_each_day(g: Grid) -> bool:
    days = {
        s["@timestamp"][:10]
        for s in g.find("zeek.conn", src=st.ip_of("scan01"), dst=st.ip_of("web01"))
    }
    return len(days) >= hist.DAYS


def _two_false_positives(g: Grid) -> bool:
    [rule] = _books(g)["IP lookup services"]["linked_rules"]
    verdicts = [r["verdict"] for r in g.runs.values() if r["rule_name"] == rule]
    return verdicts == ["false_positive"] * 2


def _backup_at_one(g: Grid) -> bool:
    """The first records of the backup come after 01:00, and it goes to one provider."""
    shares = g.find("zeek.conn", src=st.ip_of("bkp01"), dst=st.ip_of("fs01"))
    sent = {s["destination"]["ip"] for s in g.find("zeek.conn", src=st.ip_of("bkp01"))}
    ordinary = {ip for ip in sent if ip not in st.BY_IP} - {st.R2_STORAGE, st.UPDATE_SERVICE[1]}
    nights = {s["@timestamp"][11:13] for s in shares}
    return min(nights) == "01" and nights <= {"01", "02"} and ordinary == {st.BACKUP_PROVIDER}


BOOK_CHECKS: dict[str, dict[str, Callable[[Grid], bool]]] = {
    "Vulnerability scanner noise": {"each day": _scan_each_day},
    "Data leaving through cloud storage": {"nightly backup": _backup_at_one},
    "IP lookup services": {"2 investigations": _two_false_positives},
}
# The change window is a rule of the IT team. No record states it.
_BOOK_RULES = {"Lateral movement with PsExec": {"Tuesday"}}


def test_each_statement_of_a_runbook_agrees_with_the_grid(grid: Grid) -> None:
    held = 0
    for title, row in _books(grid).items():
        for found in {m[0] for m in _BOOK_CLAIM.finditer(row["content"])}:
            if found in _BOOK_RULES.get(title, set()):
                continue
            assert BOOK_CHECKS.get(title, {}).get(found, lambda _g: False)(grid), (title, found)
            held += 1
    assert held == 3
    # The control: the statements that the grid contradicted.
    old = "the authorized weekly scan on Wednesday. Eleven verdicts on this rule"
    assert _BOOK_CLAIM.findall(old) == ["weekly", "Wednesday", "Eleven verdicts"]


# --- the rule decisions ------------------------------------------------------------


def _decided(g: Grid, row: dict[str, Any]) -> tuple[int, int]:
    """The acknowledged alerts of the rule before the decision, and those after it."""
    at = _shift(row["decided_at"], seconds=0)
    done = [a["@timestamp"] for a in g.fired(row["rule_name"]) if a["event"]["acknowledged"]]
    return sum(t < at for t in done), sum(t >= at for t in done)


def test_each_standing_decision_agrees_with_the_alerts_of_its_rule(grid: Grid) -> None:
    rows = [r for r in grid.doc["tables"]["rule_decisions"] if r["decision"] == "standing"]
    assert rows
    for row in rows:
        fired = grid.fired(row["rule_name"])
        assert (row["alerts"], row["acknowledged"]) == _decided(grid, row)
        assert row["alerts"] + row["acknowledged"] == len(fired) > 10
        assert row["detail"]["selected"] + row["detail"]["cluster"] == row["alerts"]
        # The control: a decision one day later covers one alert more.
        later = {**row, "decided_at": _shift(row["decided_at"], days=1)[:19]}
        assert _decided(grid, later) != _decided(grid, row)


# --- the scripted answers to "Resolve in chat" -----------------------------------


def _pair_is_silent(g: Grid, alert: dict[str, Any]) -> bool:
    ends = (alert["source"]["ip"], alert["destination"]["ip"])
    return not g.find("zeek.conn", pair=ends)


def _host_is_silent(g: Grid, alert: dict[str, Any]) -> bool:
    day = alert["@timestamp"][:10]
    own = g.find(src=alert["source"]["ip"], since=day, until=_shift(day, days=1))
    return own == [alert]


def _service_started(g: Grid, alert: dict[str, Any]) -> bool:
    found = g.find(src=alert["source"]["ip"], dst=alert["destination"]["ip"], zeek="StartServiceW")
    return [s["network"]["community_id"] for s in found] == [alert["network"]["community_id"]]


def _no_service_record(g: Grid, alert: dict[str, Any]) -> bool:
    ends = (alert["source"]["ip"], alert["destination"]["ip"])
    return not g.find("zeek.dce_rpc", "zeek.smb_files", pair=ends)


def _one_txt_lookup(g: Grid, alert: dict[str, Any]) -> bool:
    return len(g.find("zeek.dns", src=alert["source"]["ip"], dns="'TXT'")) == 1


# What the resolve text of each entry states of the grid, by the rule.
RESOLVE_FACTS: dict[str, tuple[str, Callable[[Grid, dict[str, Any]], bool]]] = {
    "ET HUNTING Possible Cobalt Strike Extra Whitespace HTTP Response": (
        "no connection of this pair",
        _pair_is_silent,
    ),
    story_states.OLD_NMI_RULE: ("no other record", _host_is_silent),
    build_story.SMB_RULE: ("started a service", _service_started),
    "ATTACK::Execution_Service_Creation": ("holds no record of them", _no_service_record),
    "SOC-AI ANALYTIC DNS TXT Query With Long Random Label": (
        "holds one TXT lookup",
        _one_txt_lookup,
    ),
}


def test_each_scripted_resolve_answer_states_a_fact_of_the_grid(grid: Grid) -> None:
    script = load_script()
    texts = {rule: entry.resolve for rule, entry in script.rules.items() if entry.resolve}
    assert set(texts) == set(RESOLVE_FACTS)
    assert not [alert_id for alert_id, entry in script.alerts.items() if entry.resolve]
    for rule, (words, check) in RESOLVE_FACTS.items():
        assert words in str(texts[rule]), rule
        [alert] = [
            source
            for alert_id, source in grid.alerts.items()
            if rule_of(source) == rule and alert_id not in script.alerts
        ]
        assert check(grid, alert), rule


def test_each_reason_for_no_proof_names_a_statement_that_is_there(grid: Grid) -> None:
    """A reason goes stale when its statement leaves the report."""
    hunts = {hunt["id"]: hunt for hunt in grid.doc["hunts"]}
    for run_id, reasons in UNPROVEN.items():
        found = " | ".join(claims(grid.runs[run_id])).lower()
        assert reasons, run_id
        for key, reason in reasons.items():
            assert key in found and len(reason.split()) > 5, (run_id, key)
    for hunt_id, reasons in HUNT_UNPROVEN.items():
        text = " ".join(_texts([hunts[hunt_id]["narrative"], hunts[hunt_id]["report"]])).lower()
        for key, reason in reasons.items():
            assert key in text and len(reason.split()) > 5, (hunt_id, key)


def test_the_accepted_statements_with_no_proof_have_their_reason() -> None:
    """The owner accepted these: session sizes of 4 recordings, and 410 KB."""
    recordings = {J, Q, build_story.EMOTET_INV, build_story.URLHAUS_INV}
    assert {run_id for run_id, r in UNPROVEN.items() if _SESSION in r.values()} == recordings
    assert "410 kb" in UNPROVEN[story_states.NC_INV]


def test_a_statement_that_no_record_supports_fails(grid: Grid) -> None:
    """The control: the sentences that stood in the sample data and that no record holds."""
    removed = {
        story_states.X_TP: "The same account ran both. The command worked on fs01.",
        "01DEMOD76ECJH7M1PRCCFE1TEM": "It asked for the members of the Domain Admins group.",
        "01DEMO7C4TTN4E7W99ZWHG3MTX": "The name points to a home broadband address.",
        story_states.LEFT_OPEN_INV: "The files match the hashes of the build manifest.",
    }
    for run_id, text in removed.items():
        run = {**grid.runs[run_id], "summary": text}
        found = [c.lower() for c in claims(run)]
        checks = CHECKS.get(run_id, {})
        assert [c for c in found if not any(key in c for key in checks)], run_id
    # A hash that no record holds, and a call that no record holds.
    urlhaus = grid.runs[build_story.URLHAUS_INV]
    assert not _hash_is_in_a_record(grid, {**urlhaus, "report": {"summary": "ab" * 32}})
    assert not _day_is_silent(grid, urlhaus)
