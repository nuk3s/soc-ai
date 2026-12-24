#!/usr/bin/env python3
"""Write the 28 days of ordinary history behind the public demo, and what it says.

Usage::

    .venv/bin/python scripts/demo/build_history.py --out history.db   # for the fake grid
    .venv/bin/python scripts/demo/build_history.py --facts            # after a change here
    .venv/bin/python scripts/demo/build_story.py                      # then, always

**The history file.** The machines are the machines of ``scripts/demo/story.py``, so no
address has two machines. The records are flows, DNS, TLS, Kerberos, DHCP, process starts
and logons. Workstations work in office hours and rest at the weekend. The record writer
is the one of the test harness (``scripts/testbed/seed_history.py``). The same seed gives
the same bytes. A build stage of the image runs the first command, because the file has
about 40 MB. The first command needs no package outside the standard library.
``scripts/demo/history_file.py`` states the form of the file and how its clock moves.

The history holds the ordinary days only. Each attack, each departure and each alert of
the demo stays in ``soc_ai/demo/fixtures.json``, which moves by the exact time of the
start. One machine is not in the history: the unknown address of the camera network
appeared three days before the start, and the history moves by whole weeks. The story
holds its records.

**The facts.** ``--facts`` runs the profile build of soc-ai
(``soc_ai.dossier.profile_job.build_profiles``) over the records and writes
``scripts/demo/history_facts.json``: the profile row of each host, plus the counts that
the host page shows. ``build_story.py`` reads that file, so a baseline, the host page and
the records behind both state one number. ``tests/test_demo_history.py`` fails when the
file is stale.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import random
import sys
import tempfile
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.demo import history_file  # noqa: E402
from scripts.demo import story as st  # noqa: E402
from scripts.demo.frames import flow_problems  # noqa: E402
from scripts.testbed import seed_history as sh  # noqa: E402

FACTS = REPO / "scripts" / "demo" / "history_facts.json"

DAYS = 28
SEED = 20261022
END = st.ANCHOR.replace(tzinfo=UTC)
START = END - timedelta(days=DAYS)
# The office of the story works in UTC. The start files of the demo set SO_TIMEZONE to it.
TIME_ZONE = "UTC"

_HOUR = timedelta(hours=1)
REALM = st.ORG_DOMAIN.upper()
INTRANET = f"intranet.{st.ORG_DOMAIN}"

# (weight, target, port, transport, service). A target is a machine of the story, or
# "web" for a site, "updates" for the update service and "time" for the time server.
_Menu = tuple[tuple[int, str, int, str, str], ...]


@dataclass(frozen=True)
class _Habit:
    """What a machine does in an ordinary hour: the flows it opens, and how many."""

    menu: _Menu
    busy: tuple[int, int]
    quiet: tuple[int, int] = (0, 0)
    processes: tuple[tuple[str, str], ...] = ()
    # The hours of the day with no job. A baseline then has an hour that is not usual.
    idle: tuple[int, ...] = ()


_OFFICE: _Menu = (
    (5, "web", 443, "tcp", "ssl"),
    (3, "fs01", 445, "tcp", "smb"),
    (3, "web01", 443, "tcp", "ssl"),
    (1, "app01", 443, "tcp", "ssl"),
    (1, "dc01", 88, "tcp", "krb"),
    (1, "dc02", 389, "tcp", "ldap"),
)
_OFFICE_APPS = (
    ("explorer.exe", "userinit.exe"),
    ("msedge.exe", "explorer.exe"),
    ("msedge.exe", "explorer.exe"),
    ("outlook.exe", "explorer.exe"),
    ("svchost.exe", "services.exe"),
)
_PRINTER: _Menu = ((1, "prn-02", 9100, "tcp", ""),)
# What a workstation does on top of the office menu, and its own programs.
_DESKS: dict[str, tuple[_Menu, tuple[tuple[str, str], ...]]] = {
    "ws-it-02": (
        ((3, "jump01", 3389, "tcp", "rdp"), (1, "vpn01", 22, "tcp", "ssh")),
        (("mmc.exe", "explorer.exe"), ("mstsc.exe", "explorer.exe")),
    ),
    "ws-ops-01": (
        ((1, "jump01", 3389, "tcp", "rdp"), (1, "app01", 1433, "tcp", "")),
        (("mmc.exe", "explorer.exe"),),
    ),
    "ws-mkt-01": (_PRINTER, (("powerpnt.exe", "explorer.exe"),)),
    "ws-fin-02": (_PRINTER, (("excel.exe", "explorer.exe"),)),
    "ws-hr-01": (((1, "prn-02", 631, "tcp", ""),), (("winword.exe", "explorer.exe"),)),
    "ws-eng-03": (((3, "build01", 8080, "tcp", "http"),), (("code.exe", "explorer.exe"),)),
    "ws-eng-05": (((3, "build01", 22, "tcp", "ssh"),), (("git.exe", "code.exe"),)),
}
_MAC_APPS = (("Safari", "launchd"), ("Sketch", "launchd"), ("mdworker", "launchd"))
_WINDOWS_SERVER = (("svchost.exe", "services.exe"), ("wmiprvse.exe", "svchost.exe"))
_LINUX = (("sshd", "systemd"), ("cron", "systemd"))

_SERVERS: dict[str, _Habit] = {
    "dc01": _Habit(
        (
            (3, "dc02", 389, "tcp", "ldap"),
            (1, "dc02", 53, "udp", "dns"),
            (1, "time", 123, "udp", "ntp"),
        ),
        (7, 11),
        (5, 8),
        _WINDOWS_SERVER,
    ),
    "dc02": _Habit(
        (
            (3, "dc01", 389, "tcp", "ldap"),
            (1, "dc01", 53, "udp", "dns"),
            (1, "time", 123, "udp", "ntp"),
        ),
        (6, 10),
        (5, 8),
        _WINDOWS_SERVER,
    ),
    "fs01": _Habit(
        (
            (3, "dc01", 88, "tcp", "krb"),
            (2, "dc02", 389, "tcp", "ldap"),
            (1, "updates", 443, "tcp", "ssl"),
        ),
        (9, 14),
        (1, 3),
        _WINDOWS_SERVER,
    ),
    "app01": _Habit(
        (
            (2, "dc01", 389, "tcp", "ldap"),
            (2, "fs01", 445, "tcp", "smb"),
            (1, "updates", 443, "tcp", "ssl"),
        ),
        (5, 9),
        (1, 2),
        (*_WINDOWS_SERVER, ("sqlservr.exe", "services.exe")),
    ),
    "web01": _Habit(
        (
            (3, "app01", 1433, "tcp", ""),
            (2, "dc01", 53, "udp", "dns"),
            (1, "updates", 443, "tcp", "ssl"),
        ),
        (8, 12),
        (1, 3),
        (*_LINUX, ("nginx", "systemd")),
    ),
    "jump01": _Habit(
        ((2, "dc01", 88, "tcp", "krb"), (1, "app01", 3389, "tcp", "rdp")),
        (4, 7),
        (0, 0),
        _WINDOWS_SERVER,
    ),
    "bkp01": _Habit(
        ((1, "dc01", 53, "udp", "dns"), (1, "updates", 443, "tcp", "ssl")),
        (1, 3),
        (1, 3),
        (*_LINUX, ("rsync", "cron")),
    ),
    "build01": _Habit(
        (
            (2, "web01", 22, "tcp", "ssh"),
            (1, "dc02", 53, "udp", "dns"),
            (1, "updates", 443, "tcp", "ssl"),
        ),
        (3, 6),
        (2, 4),
        (*_LINUX, ("java", "systemd"), ("make", "bash")),
        (3, 4, 5),
    ),
    "scan01": _Habit(
        (
            (2, "web01", 443, "tcp", "ssl"),
            (2, "app01", 443, "tcp", "ssl"),
            (1, "fs01", 135, "tcp", "dce_rpc"),
            (1, "fs01", 445, "tcp", "smb"),
            (1, "bkp01", 22, "tcp", "ssh"),
            (1, "prn-02", 631, "tcp", ""),
            (1, "10.20.0.5", 443, "tcp", "ssl"),
        ),
        (3, 6),
        (3, 6),
        (*_LINUX, ("nessusd", "systemd")),
        (5, 6),
    ),
    "vpn01": _Habit(
        ((2, "dc01", 389, "tcp", "ldap"), (1, "web01", 443, "tcp", "ssl")),
        (2, 4),
        (1, 2),
        (*_LINUX, ("openvpn", "systemd")),
    ),
    # No agent runs on the four machines below.
    "10.20.0.5": _Habit(
        ((1, "updates", 443, "tcp", "ssl"), (1, "time", 123, "udp", "ntp")), (1, 2), (1, 2)
    ),
    "prn-02": _Habit(((1, "dc01", 53, "udp", "dns"),), (1, 2)),
    "cam-lobby": _Habit(((1, "time", 123, "udp", "ntp"),), (1, 1), (1, 1)),
}
# What a script on one machine reads from another: (source, target, port, service).
_POLLS = (
    ("bkp01", "10.20.0.5", 902, ""),
    ("build01", "cam-lobby", 554, "rtsp"),
)
# The busy hours of the servers.
_BUSY_FROM, _BUSY_TO = 7, 18
_BACKUP_HOUR = 1


@dataclass(frozen=True)
class _Host(sh.Machine):
    """A machine of the story, in the form that the record writer of the harness takes."""

    hardware: str = ""
    agent_id: str = ""

    @property
    def mac(self) -> str:
        return self.hardware


def hosts() -> list[_Host]:
    """The machines of the history: each one of the story but the new address."""
    out = []
    for n, m in enumerate(st.MACHINES, 1):
        if m.first_days < DAYS:
            continue
        out.append(
            _Host(
                index=n,
                name=m.name or m.ip,
                ip=m.ip,
                role=m.kind,
                group=m.pattern,
                os=m.os_detail or "",
                agent=m.agent,
                user=m.owner or "",
                hardware=st.mac_of(m) or "",
                agent_id=st.agent_id_of(m) or "",
            )
        )
    return out


class Writer(sh._Writer):
    """The record writer of the harness, with the agent and the systems of the story."""

    def host_record(
        self, at: datetime, machine: sh.Machine, dataset: str, fields: dict[str, Any]
    ) -> list[sh._Record]:
        assert isinstance(machine, _Host)
        os_type = (
            "windows" if machine.windows else "macos" if machine.os.startswith("mac") else "linux"
        )
        extra = {"agent.id": machine.agent_id, "host.os.type": os_type}
        return super().host_record(at, machine, dataset, {**extra, **fields})


class _Office:
    """The ordinary days of the network of the story."""

    def __init__(self, writer: Writer) -> None:
        self.w, self.rng = writer, writer.rng
        self.hosts = hosts()
        self.by_name = {h.name: h for h in self.hosts}
        # One start and one end of the working day for each workstation.
        self.day_of = {
            h.name: (self.rng.randint(7, 8), self.rng.randint(17, 18))
            for h in self.hosts
            if h.role == "workstation"
        }

    def hour(self, hour: datetime) -> None:
        for host in self.hosts:
            if host.role == "workstation":
                self._desk(host, hour)
            else:
                self._server(host, hour)
        self._shared(hour)

    def _flows(self, host: _Host, hour: datetime, menu: _Menu, count: int) -> None:
        for _, target, port, transport, service in self.rng.choices(
            menu, [row[0] for row in menu], k=count
        ):
            at = self.w.moment(hour)
            site = ""
            if target == "web":
                site, dst = self.rng.choice(st.OFFICE_SITES)
            elif target == "updates":
                site, dst = st.UPDATE_SERVICE
            elif target == "time":
                dst = st.TIME_SERVER
            else:
                dst = self.by_name[target].ip
                if target == "web01" and service == "ssl":
                    site = INTRANET
            if service == "dns":
                self.w.dns(at, host.ip, dst, INTRANET, self.by_name["web01"].ip)
            elif site and self.rng.random() < 0.25:
                self._lookup(host, at - timedelta(milliseconds=40), site, dst)
            self.w.flow(at, host.ip, dst, port, transport=transport, service=service, site=site)

    def _lookup(self, host: _Host, at: datetime, name: str, answer: str) -> None:
        """A DNS question, and the flow that carries it."""
        resolver = self.by_name[self.rng.choice(("dc01", "dc01", "dc02"))].ip
        self.w.dns(at, host.ip, resolver, name, answer)
        self.w.flow(at, host.ip, resolver, 53, transport="udp", service="dns")

    def _desk(self, host: _Host, hour: datetime) -> None:
        start, end = self.day_of[host.name]
        if hour.weekday() >= 5 or not start <= hour.hour < end:
            return
        extra, programs = _DESKS.get(host.name, ((), ()))
        self._flows(host, hour, (*_OFFICE, *extra), self.rng.randint(5, 8))
        apps = (*_OFFICE_APPS, *programs) if host.windows else _MAC_APPS
        name, parent = self.rng.choice(apps)
        self.w.process(self.w.moment(hour), host, name, parent, host.user)
        if hour.hour != start:
            return
        at = self.w.moment(hour)
        self.w.logon(at, host, host.user, kind="2")
        self._ticket(host, at, host.user)
        if host.name == "ws-it-02":
            # The administrator opens a session on the jump host each morning.
            jump = self.by_name["jump01"]
            later = self.w.moment(hour + _HOUR)
            self.w.logon(later, jump, st.ADMIN_ACCOUNT, src=host.ip, kind="10")
            for name in ("dc01", "dc02"):
                self.w.logon(
                    self.w.moment(hour + _HOUR), self.by_name[name], st.ADMIN_ACCOUNT, src=jump.ip
                )
        if host.name == "ws-ops-01":
            self.w.logon(
                self.w.moment(hour + _HOUR),
                self.by_name["jump01"],
                host.user,
                src=host.ip,
                kind="10",
            )
        if host.name.startswith("ws-eng"):
            self.w.logon(
                self.w.moment(hour + _HOUR), self.by_name["build01"], "deploy", src=host.ip
            )

    def _ticket(self, host: _Host, at: datetime, user: str) -> None:
        dc = self.by_name["dc01"]
        self.w.logon(at + timedelta(seconds=1), dc, user, src=host.ip)
        self.w.add(
            at,
            "zeek.kerberos",
            {
                "source.ip": host.ip,
                "destination.ip": dc.ip,
                "destination.port": 88,
                "kerberos.client": f"{user}/{REALM}",
                "kerberos.service": f"krbtgt/{REALM}",
                "kerberos.request_type": "AS",
                "kerberos.success": True,
            },
        )

    def _server(self, host: _Host, hour: datetime) -> None:
        habit = _SERVERS[host.name]
        if hour.hour in habit.idle:
            return
        busy = hour.weekday() < 5 and _BUSY_FROM <= hour.hour < _BUSY_TO
        self._flows(
            host, hour, habit.menu, self.rng.randint(*(habit.busy if busy else habit.quiet))
        )
        if habit.processes and self.rng.random() < 0.5:
            name, parent = self.rng.choice(habit.processes)
            self.w.process(self.w.moment(hour), host, name, parent)

    def _shared(self, hour: datetime) -> None:
        for source, target, port, service in _POLLS:
            if hour.hour % 4 == 0:
                self.w.flow(
                    self.w.moment(hour),
                    self.by_name[source].ip,
                    self.by_name[target].ip,
                    port,
                    service=service,
                )
        working = hour.weekday() < 5 and _BUSY_FROM <= hour.hour < _BUSY_TO
        vpn = self.by_name["vpn01"]
        for _ in range(self.rng.randint(2, 5) if working else self.rng.randint(0, 1)):
            self.w.flow(
                self.w.moment(hour),
                self.rng.choice(st.REMOTE_WORKERS),
                vpn.ip,
                1194,
                transport="udp",
                service="openvpn",
            )
        if working and hour.hour == 9:
            self.w.flow(
                self.w.moment(hour),
                self.by_name["ws-it-02"].ip,
                self.by_name["scan01"].ip,
                8834,
                service="ssl",
                site=f"scan01.{st.ORG_DOMAIN}",
            )
        if working and hour.hour == 10:
            # The configuration job of the build server.
            for name in ("scan01", "vpn01", "web01"):
                build, target = self.by_name["build01"], self.by_name[name]
                at = self.w.moment(hour)
                self.w.logon(at, target, "deploy", src=build.ip)
                self.w.flow(at, build.ip, target.ip, 22, service="ssh")
        if hour.hour == 6:
            for name in ("prn-02", "cam-lobby"):
                host = self.by_name[name]
                self.w.add(
                    self.w.moment(hour),
                    "zeek.dhcp",
                    {
                        "client.address": host.ip,
                        "dhcp.assigned_ip": host.ip,
                        "host.hostname": host.name,
                        "host.mac": host.mac,
                    },
                )
        if hour.hour == _BACKUP_HOUR:
            self._backup(hour)

    def _backup(self, hour: datetime) -> None:
        """The nightly backup: file shares to bkp01, then bkp01 to its provider."""
        bkp = self.by_name["bkp01"]
        for name in ("fs01", "app01", "web01"):
            source = self.by_name[name]
            at = self.w.moment(hour)
            self.w.logon(at, source, st.BACKUP_ACCOUNT, src=bkp.ip)
            for _ in range(3):
                self.w.flow(
                    at + timedelta(seconds=self.rng.randint(1, 900)),
                    bkp.ip,
                    source.ip,
                    22 if name == "web01" else 445,
                    service="ssh" if name == "web01" else "smb",
                    sent=self.rng.randint(4_000, 90_000),
                )
        at = self.w.moment(hour)
        self.w.logon(at, bkp, st.BACKUP_ACCOUNT, src=self.by_name["fs01"].ip)
        self.w.flow(at, self.by_name["fs01"].ip, bkp.ip, 873, service="rsync")
        for _ in range(6):
            self.w.flow(
                self.w.moment(hour + _HOUR),
                bkp.ip,
                st.BACKUP_PROVIDER,
                443,
                service="ssl",
                site="vault.example.net",
                sent=self.rng.randint(4_000_000, 9_000_000),
            )


def documents(*, days: int = DAYS, seed: int = SEED) -> list[dict[str, Any]]:
    """The records in time order, against the anchor. The same seed gives the same list."""
    start = END - timedelta(days=days)
    writer = Writer(start, END, random.Random(seed))
    office = _Office(writer)
    hour = start
    while hour < END:
        office.hour(hour)
        hour += _HOUR
    return finish(writer, str(seed))


def finish(writer: Writer, key: str) -> list[dict[str, Any]]:
    """The records of a writer as documents of the grid."""
    out = []
    for n, record in enumerate(sorted(writer.records, key=lambda r: (r.at, r.order))):
        record.id = sh._doc_id(f"{key}:{n}")
        source: dict[str, Any] = {
            "@timestamp": sh._iso(record.at),
            "event.dataset": record.dataset,
            "event.module": record.dataset.split(".", maxsplit=1)[0],
        }
        if record.dataset.startswith("zeek."):
            source |= {"event.category": "network", "observer.name": st.SENSOR}
            source["host.name"] = st.SENSOR
        out.append(
            {
                "_index": f"logs-{record.dataset}-default",
                "_id": record.id,
                "_source": sh._nest(source | record.fields),
            }
        )
    return out


def newcomer_documents() -> list[dict[str, Any]]:
    """The records of the address that the network has known for three days.

    They go into the fixture file, because they move by the exact time of the start.
    """
    new = next(m for m in st.MACHINES if m.first_days < DAYS)
    rng = random.Random(f"{SEED}:newcomer")
    writer = Writer(START, END, rng)
    first = END - timedelta(days=new.first_days)
    last = END - timedelta(minutes=new.last_minutes)
    step = (last - first) / 17
    for n in range(18):
        at = first + step * n
        if st.GAP_START <= at.replace(tzinfo=None) < st.GAP_END:
            continue
        if n % 3 == 0:
            writer.dns(at, new.ip, st.ip_of("dc01"), "time.example.net", st.TIME_SERVER)
        writer.flow(at, new.ip, st.TIME_SERVER, 123, transport="udp", service="ntp")
    return finish(writer, "newcomer")


def _stamp(doc: dict[str, Any]) -> int:
    return history_file.to_ms(datetime.fromisoformat(doc["_source"]["@timestamp"]))


def digest(docs: list[dict[str, Any]]) -> str:
    """A name for the records that does not depend on the version of SQLite."""
    out = hashlib.sha256()
    for doc in docs:
        out.update(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode())
    return out.hexdigest()


def write_history(path: Path, docs: list[dict[str, Any]]) -> None:
    def rows() -> Iterator[tuple[int, str, str, dict[str, Any]]]:
        for doc in docs:
            yield _stamp(doc), doc["_index"], doc["_id"], doc["_source"]

    history_file.write(
        path,
        rows(),
        {
            "anchor_ms": str(history_file.to_ms(END)),
            "first_ms": str(_stamp(docs[0])),
            "last_ms": str(_stamp(docs[-1])),
            "days": str(DAYS),
            "seed": str(SEED),
            "records": str(len(docs)),
            "digest": digest(docs),
            "origin": history_file.ORIGIN,
        },
    )


# ---------------------------------------------------------------------------
# The facts: the baselines that soc-ai computes, and the counts of the host page
# ---------------------------------------------------------------------------

# The accounts of one host that the traffic model of the grid holds. It holds each peer,
# because the volume of the host page is the sum of the peers.
_MAX_USERS = 4
# The columns that build_story.py writes itself.
_NOT_FACTS = frozenset({"id", "built_at"})


@dataclass
class _Counts:
    events: int = 0
    agent_events: int = 0
    peers: Counter[tuple[str, str, int]] = field(default_factory=Counter)
    hours: Counter[tuple[str, int]] = field(default_factory=Counter)
    services: Counter[tuple[str, int]] = field(default_factory=Counter)
    users: Counter[str] = field(default_factory=Counter)


def _host_counts(docs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """What the host page shows of each machine.

    ``peers`` holds the connections of an ordinary weekday, the rate that the traffic
    model of the fake grid takes. ``hours`` holds the connections of each hour of the day,
    for a mean weekday and for a mean day of the weekend. ``events`` and ``agent_events``
    cover the days that the host page names, and the services and the accounts cover the last seven days.
    """
    from soc_ai.config import Settings

    counts = {h.ip: _Counts() for h in hosts()}
    week = END - timedelta(days=7)
    page = END - timedelta(days=Settings.model_fields["dossier_lookback_days"].default)
    weekdays = sum((START + timedelta(days=n)).weekday() < 5 for n in range(DAYS))
    for doc in docs:
        source = doc["_source"]
        at = datetime.fromisoformat(source["@timestamp"])
        src = (source.get("source") or {}).get("ip")
        dst = (source.get("destination") or {}).get("ip")
        on = [*(source["host"].get("ip") or ())] if "agent" in source else []
        if at >= page:
            for address in {src, dst, *on} & set(counts):
                counts[address].events += 1
            for address in on:
                counts[address].agent_events += 1
        if at >= week and source["event"]["dataset"] in ("system.security", "system.auth"):
            counts[on[0]].users[source["user"]["name"]] += 1
        if source["event"]["dataset"] != "zeek.conn":
            continue
        port, proto = source["destination"]["port"], source["network"]["transport"]
        for address in {src, dst} & set(counts):
            counts[address].hours[("weekday" if at.weekday() < 5 else "weekend", at.hour)] += 1
        if at.weekday() < 5:
            if src in counts:
                counts[src].peers[(dst, "out", port)] += 1
            if dst in counts:
                counts[dst].peers[(src, "in", port)] += 1
        if at >= week and dst in counts:
            counts[dst].services[(proto, port)] += 1
    out: dict[str, dict[str, Any]] = {}
    for address, host in counts.items():
        ranked = sorted(host.peers.items(), key=lambda item: (-item[1], item[0]))
        out[address] = {
            "events": host.events,
            "agent_events": host.agent_events,
            "peers": [
                {"ip": ip, "direction": way, "port": port, "per_day": round(n / weekdays, 2)}
                for (ip, way, port), n in ranked
            ],
            "hours": {
                part: [round(host.hours[(part, hour)] / days, 2) for hour in range(24)]
                for part, days in (("weekday", weekdays), ("weekend", DAYS - weekdays))
            },
            "services": [
                [proto, port, n]
                for (proto, port), n in sorted(
                    host.services.items(), key=lambda item: (-item[1], item[0])
                )
            ],
            "users": [
                [name, n]
                for name, n in sorted(host.users.items(), key=lambda i: (-i[1], i[0]))[:_MAX_USERS]
            ],
        }
    return out


class _Pages:
    """The fake grid as the profile build reads it: the search engine over the records."""

    def __init__(self, docs: list[dict[str, Any]]) -> None:
        from scripts.demo import mock_es

        self._mock = mock_es
        self._docs = docs
        self._terms = mock_es.TermIndex(docs)

    async def search(self, *, body: dict[str, Any], **_: Any) -> dict[str, Any]:
        docs = self._terms.candidates(body.get("query"))
        return self._mock.search_docs(body, docs, now=END)

    async def field_caps(self, **_: Any) -> dict[str, Any]:
        return {}

    async def close(self) -> None:
        return None


async def _profiles(docs: list[dict[str, Any]], data_dir: Path) -> list[dict[str, Any]]:
    """The rows that the profile build of soc-ai writes for the records, at the anchor."""
    from unittest.mock import patch

    from scripts.demo import build_story, mock_es
    from soc_ai.config import Settings
    from soc_ai.dossier import profile_job
    from soc_ai.so_client import fields, inventory
    from soc_ai.so_client.elastic import ElasticClient
    from soc_ai.store.db import make_engine, make_sessionmaker
    from soc_ai.store.models import EntityProfile
    from sqlalchemy import select

    settings = Settings(
        so_host="https://so.example.com",
        so_username="demo",
        so_password="demo-placeholder-unused",
        es_hosts=["http://127.0.0.1:9200"],
        litellm_base_url="http://127.0.0.1:9200",
        soc_ai_data_dir=data_dir,
        entity_profiles_enabled=True,
        so_timezone=TIME_ZONE,
        _env_file=None,  # type: ignore[call-arg]
    )
    fields._clear_agg_field_cache()
    inventory._clear_cache()
    # The build reads the hosts, their agents and their roles from the store.
    await build_story._build_estate(data_dir, _host_counts(docs))
    engine = make_engine(settings)
    try:
        maker = make_sessionmaker(engine)
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=_Pages(docs)),
            # The engine answers a composite aggregation in the mode of the harness only.
            patch.object(mock_es, "MEMORY", object()),
        ):
            build = await profile_job.build_profiles(
                ElasticClient(settings), maker, settings, [ip_network(st.NETWORK)], now=END
            )
        if build.errors:
            raise RuntimeError("; ".join(build.errors))
        async with maker() as db:
            rows = (await db.execute(select(EntityProfile.__table__))).all()
    finally:
        await engine.dispose()
        fields._clear_agg_field_cache()
        inventory._clear_cache()
    out = [
        {
            key: st.iso(value) if isinstance(value, datetime) else value
            for key, value in row._mapping.items()
            if key not in _NOT_FACTS
        }
        for row in rows
    ]
    return sorted(out, key=lambda r: (r["entity_kind"], r["entity_key"], r["dimension"]))


def facts(docs: list[dict[str, Any]]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="soc-ai-history-") as tmp:
        profiles = asyncio.run(_profiles([*docs, *newcomer_documents()], Path(tmp)))
    return {
        "anchor": st.iso(st.ANCHOR),
        "days": DAYS,
        "records": len(docs),
        "digest": digest(docs),
        "hosts": _host_counts(docs),
        "profiles": profiles,
    }


def render_facts(found: dict[str, Any]) -> str:
    """The facts as text, with one host and one profile row on each line."""
    head = {k: v for k, v in found.items() if k not in ("hosts", "profiles")}
    host_lines = ",\n".join(
        f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in found["hosts"].items()
    )
    rows = ",\n".join(f"  {json.dumps(row)}" for row in found["profiles"])
    return (
        json.dumps(head, indent=1)[:-2]
        + f',\n "hosts": {{\n{host_lines}\n }},\n "profiles": [\n{rows}\n ]\n}}\n'
    )


def load_facts() -> dict[str, Any]:
    out: dict[str, Any] = json.loads(FACTS.read_text(encoding="utf-8"))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the history of the public demo.")
    parser.add_argument("--out", type=Path, metavar="FILE", help="write the history file")
    parser.add_argument(
        "--facts", action="store_true", help=f"compute the baselines and write {FACTS.name}"
    )
    args = parser.parse_args(argv)
    if args.out is None and not args.facts:
        parser.error("give --out FILE, --facts, or both")
    docs = documents()
    if found := flow_problems([doc["_source"] for doc in docs]):
        print(f"{len(found)} community ids of no flow, the first: {found[0]}", file=sys.stderr)
        return 1
    if args.out is not None:
        write_history(args.out, docs)
        size = args.out.stat().st_size / 1e6
        print(f"Wrote {len(docs)} records of {DAYS} days to {args.out}, {size:.1f} MB.")
    if args.facts:
        found = facts(docs)
        FACTS.write_text(render_facts(found), encoding="utf-8")
        print(f"Wrote {len(found['profiles'])} profile rows to {FACTS}. Now run build_story.py.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
