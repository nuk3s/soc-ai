#!/usr/bin/env python3
"""Write three weeks of records for the fake grid of the testbed.

Usage::

    .venv/bin/python scripts/testbed/seed_history.py --days 21 --out history.json
    .venv/bin/python scripts/demo/mock_es.py --port 9200 --fixtures history.json

A fresh copy of soc-ai has no history, so a host baseline and a group
comparison stay in the state "learning". A host baseline needs 7 days with
records, and a workstation has none at the weekend. The learned logon paths of
the network need 14 days. This tool writes 21 days that end at the time of the
call. The minimum is 17 days.

The output is one version 2 fixture file, the form that
``scripts/demo/mock_es.py --fixtures`` reads. ``documents`` holds the records
in time order and ``anchor`` holds the time of the call. The fake grid moves
each time by ``now - anchor`` when it loads the file, so the records end at the
start of the fake grid. The fake grid adds no later records, so after some hours
the network looks silent.

Write a new file for each start, and use a fresh store. The fake grid moves an
old file by the time since its anchor, and the working day moves too. A file
that is 12 hours old shows its workstations at work at night and at the
weekend. A baseline of an earlier start then disagrees with the records.

The network has 26 invented machines: 14 workstations in three groups, 7
servers, 2 domain controllers, a hypervisor, a switch and a printer. The
internal addresses are in 10.20.0.0/16, the range of the demo data. The
external addresses are in the documentation ranges, and the names are in
``example.com``, ``example.net`` and ``example.org``. The records are flows,
DNS, TLS, HTTP, Kerberos, DHCP, process starts and logons. Workstations follow
the working day and rest at the weekend. Servers work all day, with a backup
at 01:00 UTC.

The machines also raise some ordinary alerts of low and medium severity. Each
one belongs to an ordinary flow, so a queue with the blind alerts holds other
alerts too. The key lists them with the role "context". They have no verdict.

The last two days hold a few departures that a hunt can find. The file does
not mark them. The seed chooses their hosts, their destinations, their accounts
and their tools. Without ``--seed`` the tool draws a random seed, so this source
does not tell a tester where they are. ``--key-out KEYFILE`` writes them, with
the seed, the document ids and the expected observations, to a separate file for
the operator. That file opens for its owner only. A tester must not read it, and
a tester must not read the history file.

The generator of ``scripts/scale/estate.py`` gives the hardware addresses. Its
network does not fit here: it draws the roles at random, it repeats one day
with no weekend, and its hours count from the anchor and not from the clock.

The same ``--seed``, ``--days`` and ``--anchor`` write the same bytes. The output
of the tool does not state the seed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import random
import secrets
import struct
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.scale.estate import _mac  # noqa: E402

DEFAULT_DAYS = 21
# The baseline of a host needs 7 days with records, and it stops 24 hours before
# now. The workstations rest at the weekend, so 9 days can hold 5 working days
# before that point. The learned logon paths need 14 days after the first logon,
# and that logon can come three days after the start of the file.
MIN_DAYS = 17
DEFAULT_SEED = 20261222
DOMAIN = "corp.example.com"
SENSOR = "sensor-01"
_ALERT_SENSOR = "so-sensor-1"  # the sensor of the blind alerts and the demo alerts

_HOUR = timedelta(hours=1)
_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0"

# Where the network goes on the internet, by name.
EXTERNAL: dict[str, str] = {
    "www.example.com": "203.0.113.10",
    "mail.example.com": "203.0.113.25",
    "cdn.example.net": "203.0.113.40",
    "docs.example.net": "203.0.113.41",
    "news.example.org": "203.0.113.60",
    "updates.example.net": "198.51.100.20",
}
_TIME_SERVER = "198.51.100.123"
# The departures draw their hosts, their destinations and these values from the seed.
_SITE_WORDS = ("archive", "atlas", "basin", "depot", "meadow", "relay", "storage", "sync", "vault")
_LABEL_WORDS = ("amber", "birch", "cedar", "delta", "ember", "fjord", "grove", "heron", "iris")
# The sites that the odd group member visits on the day before. Its profile then
# holds several times the names and the peers of its group.
_NEW_SITES = 70
_NEW_PORTS = (4443, 8443, 9443, 10443)
# The analytic of remote execution tools knows each of these names.
_REMOTE_TOOLS = ("paexec.exe", "psexec.exe", "winrs.exe", "wmic.exe")
_NEW_ACCOUNTS = ("svc-audit", "svc-deploy", "svc-inventory", "svc-report", "svc-scan")


@dataclass(frozen=True)
class Machine:
    """One invented machine. ``agent`` is False for a machine that ships no host log."""

    index: int
    name: str
    ip: str
    role: str
    group: str
    os: str = ""
    agent: bool = True
    user: str = ""

    @property
    def windows(self) -> bool:
        return self.os.startswith("Windows")

    @property
    def mac(self) -> str:
        return _mac(self.index)


def network() -> list[Machine]:
    """The machines, in a fixed order."""
    rows: list[tuple[str, str, str, str, str, bool]] = []
    for n in range(1, 15):
        group, subnet = (
            ("finance", 41) if n <= 6 else ("engineering", 42) if n <= 12 else ("operations", 43)
        )
        rows.append(
            (f"ws-{n:02d}", f"10.20.{subnet}.{10 + n}", "workstation", group, "Windows 11", True)
        )
    linux = "Debian GNU/Linux"
    for name, last in (
        ("srv-web-01", 11),
        ("srv-web-02", 12),
        ("srv-app-01", 21),
        ("srv-app-02", 22),
        ("srv-db-01", 31),
        ("srv-file-01", 41),
        ("srv-mon-01", 51),
    ):
        rows.append((name, f"10.20.50.{last}", "server", "servers", linux, True))
    for n in (1, 2):
        rows.append(
            (
                f"dc-{n:02d}",
                f"10.20.50.{1 + n}",
                "domain_controller",
                "directory",
                "Windows Server 2022",
                True,
            )
        )
    rows += [
        ("hv-01", "10.20.60.10", "hypervisor", "infrastructure", "Proxmox VE", False),
        ("sw-01", "10.20.60.2", "network_device", "infrastructure", "", False),
        ("prn-01", "10.20.41.200", "printer", "infrastructure", "", False),
    ]
    return [
        Machine(
            index=n,
            name=name,
            ip=ip,
            role=role,
            group=group,
            os=os_name,
            agent=agent,
            user=f"user{n:02d}" if role == "workstation" else "",
        )
        for n, (name, ip, role, group, os_name, agent) in enumerate(rows, 1)
    ]


# What a machine does in one flow: (weight, target, port, transport, service).
# A target is a machine name, or "external" for one of the sites above.
_Menu = tuple[tuple[int, str, int, str, str], ...]

_OFFICE: _Menu = (
    (5, "external", 443, "tcp", "ssl"),
    (1, "external", 80, "tcp", "http"),
    (1, "dc-01", 88, "tcp", "krb"),
    (1, "dc-01", 389, "tcp", "ldap"),
    (1, "dc-02", 88, "tcp", "krb"),
    (1, "dc-02", 389, "tcp", "ldap"),
)
_MENUS: dict[str, _Menu] = {
    "finance": (
        *_OFFICE,
        (4, "srv-app-01", 443, "tcp", "ssl"),
        (2, "srv-file-01", 445, "tcp", "smb"),
        (1, "prn-01", 9100, "tcp", ""),
    ),
    "engineering": (
        *_OFFICE,
        (3, "srv-app-02", 443, "tcp", "ssl"),
        (2, "srv-db-01", 5432, "tcp", ""),
        (1, "srv-app-02", 22, "tcp", "ssh"),
        (1, "srv-file-01", 445, "tcp", "smb"),
        (1, "srv-web-02", 443, "tcp", "ssl"),
    ),
    "operations": (
        *_OFFICE,
        (2, "hv-01", 8006, "tcp", "ssl"),
        (1, "sw-01", 22, "tcp", "ssh"),
        (1, "srv-mon-01", 443, "tcp", "ssl"),
        (1, "srv-web-01", 443, "tcp", "ssl"),
        (1, "srv-file-01", 445, "tcp", "smb"),
    ),
    "srv-web-01": (
        (3, "srv-app-01", 443, "tcp", "ssl"),
        (1, "srv-mon-01", 443, "tcp", "ssl"),
        (1, "external", 443, "tcp", "ssl"),
        (1, "time", 123, "udp", "ntp"),
    ),
    "srv-web-02": (
        (3, "srv-app-02", 443, "tcp", "ssl"),
        (1, "srv-mon-01", 443, "tcp", "ssl"),
        (1, "external", 443, "tcp", "ssl"),
        (1, "time", 123, "udp", "ntp"),
    ),
    "srv-app-01": (
        (3, "srv-db-01", 5432, "tcp", ""),
        (1, "external", 443, "tcp", "ssl"),
        (1, "dc-01", 389, "tcp", "ldap"),
    ),
    "srv-app-02": (
        (3, "srv-db-01", 5432, "tcp", ""),
        (1, "external", 443, "tcp", "ssl"),
        (1, "dc-02", 389, "tcp", "ldap"),
    ),
    "srv-db-01": (
        (2, "external", 443, "tcp", "ssl"),
        (1, "srv-mon-01", 443, "tcp", "ssl"),
        (1, "time", 123, "udp", "ntp"),
    ),
    "srv-file-01": (
        (2, "external", 443, "tcp", "ssl"),
        (1, "srv-mon-01", 443, "tcp", "ssl"),
        (1, "dc-01", 88, "tcp", "krb"),
    ),
    "srv-mon-01": (
        (4, "sw-01", 161, "udp", "snmp"),
        (2, "hv-01", 8006, "tcp", "ssl"),
        (1, "srv-web-01", 443, "tcp", "ssl"),
        (1, "srv-web-02", 443, "tcp", "ssl"),
        (1, "external", 443, "tcp", "ssl"),
    ),
    "dc-01": ((2, "dc-02", 389, "tcp", "ldap"), (1, "time", 123, "udp", "ntp")),
    "dc-02": ((2, "dc-01", 389, "tcp", "ldap"), (1, "time", 123, "udp", "ntp")),
    "hv-01": ((1, "external", 443, "tcp", "ssl"), (1, "time", 123, "udp", "ntp")),
    "sw-01": ((1, "time", 123, "udp", "ntp"),),
}

# The rules of the ordinary alerts: (name, id, severity label, service of the flow).
# No rule has the name or the id of a rule in the evaluation scenarios.
_ORDINARY_RULES = (
    ("ET INFO Software Update Host in TLS SNI", "2099801", "low", "ssl"),
    ("ET INFO Unencrypted HTTP Request to Web Portal", "2099802", "low", "http"),
    ("ET INFO SNMP Read Request to Network Device", "2099803", "low", "snmp"),
    ("ET POLICY SMB2 File Share Session", "2099804", "medium", "smb"),
    ("ET POLICY SSH Session to Internal Server", "2099805", "medium", "ssh"),
)
# label -> (event.severity, category, signature_severity, Suricata severity), as
# seed_blind.py writes them, so the shape of an alert does not tell its source.
_ALERT_LEVELS = {
    "low": (1, "Misc activity", "Informational", 3),
    "medium": (2, "Potential Corporate Privacy Violation", "Minor", 2),
}
# For each rule: the alerts of the last two days, and the alerts of the days before.
_NEW_ALERTS, _OLD_ALERTS = 4, 12

# (process, parent) per kind of machine.
_WORKSTATION_PROCESSES = (
    ("chrome.exe", "explorer.exe"),
    ("outlook.exe", "explorer.exe"),
    ("svchost.exe", "services.exe"),
    ("onedrive.exe", "explorer.exe"),
)
_GROUP_PROCESSES = {
    "finance": (("excel.exe", "explorer.exe"),),
    "engineering": (("code.exe", "explorer.exe"), ("git.exe", "code.exe")),
    "operations": (("mmc.exe", "explorer.exe"), ("putty.exe", "explorer.exe")),
}
_WINDOWS_SERVER_PROCESSES = (("svchost.exe", "services.exe"), ("lsass.exe", "wininit.exe"))
_LINUX_PROCESSES = (("sshd", "systemd"), ("sudo", "sshd"))
# The daily jobs of a Linux server: the minutes after 03:00 UTC, then the process.
_DAILY_JOBS = ((10, "cron", "systemd"), (10, "logrotate", "cron"), (25, "apt-get", "cron"))
_DAILY_HOUR = 3
_SERVER_PROCESS = {
    "srv-web-01": ("nginx", "systemd"),
    "srv-web-02": ("nginx", "systemd"),
    "srv-app-01": ("java", "systemd"),
    "srv-app-02": ("java", "systemd"),
    "srv-db-01": ("postgres", "systemd"),
    "srv-file-01": ("smbd", "systemd"),
    "srv-mon-01": ("prometheus", "systemd"),
}


def _community_id(src: str, sport: int, dst: str, dport: int, transport: str) -> str:
    """The Community ID (version 1, seed 0) of one IPv4 flow. It joins the sensor records."""
    a = (ipaddress.IPv4Address(src).packed, sport)
    b = (ipaddress.IPv4Address(dst).packed, dport)
    low, high = min(a, b), max(a, b)
    proto = 6 if transport == "tcp" else 17
    data = struct.pack("!H", 0) + low[0] + high[0]
    data += struct.pack("!BBHH", proto, 0, low[1], high[1])
    return "1:" + base64.b64encode(hashlib.sha1(data, usedforsecurity=False).digest()).decode()


def _nest(flat: dict[str, Any]) -> dict[str, Any]:
    """Dotted names as nested objects, the form a stored document has."""
    out: dict[str, Any] = {}
    for path, value in flat.items():
        node = out
        *parents, leaf = path.split(".")
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = value
    return out


@dataclass
class _Record:
    at: datetime
    order: int
    dataset: str
    fields: dict[str, Any]
    id: str = ""


@dataclass
class Departure:
    """One planted departure, for the key file of the operator.

    ``expected`` names the types of observation that the profile sweep writes for it.
    """

    host: str
    address: str
    what: str
    expected: tuple[str, ...]
    records: list[_Record] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        times = sorted(r.at for r in self.records)
        return {
            "host": self.host,
            "address": self.address,
            "what": self.what,
            "expected": list(self.expected),
            "first": _iso(times[0]),
            "last": _iso(times[-1]),
            "document_ids": sorted(r.id for r in self.records),
        }


def _iso(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}Z"


class _Writer:
    """Collects the records inside the window. Each method writes one kind of record."""

    def __init__(self, start: datetime, end: datetime, rng: random.Random) -> None:
        self.start, self.end, self.rng = start, end, rng
        self.records: list[_Record] = []

    def exact(self, at: datetime) -> datetime:
        """``at`` with a random part of a second. The end of the history is a full second.

        A time that is a full number of minutes before the end would mark its
        record: the fake grid moves each time by full seconds.
        """
        return at + timedelta(milliseconds=self.rng.randrange(1000))

    def moment(self, hour: datetime) -> datetime:
        return hour + timedelta(milliseconds=self.rng.randrange(3_600_000))

    def add(self, at: datetime, dataset: str, fields: dict[str, Any]) -> list[_Record]:
        if not self.start <= at <= self.end:
            return []
        record = _Record(at=at, order=len(self.records), dataset=dataset, fields=fields)
        self.records.append(record)
        return [record]

    def flow(
        self,
        at: datetime,
        src: str,
        dst: str,
        port: int,
        *,
        transport: str = "tcp",
        service: str = "",
        site: str = "",
        sent: int = 0,
    ) -> list[_Record]:
        """A flow record, and the TLS or HTTP record of the same connection."""
        rng = self.rng
        sport = rng.randint(49152, 65535)
        sent = sent or rng.randint(400, 9_000)
        received = rng.randint(600, 60_000)
        ends = {
            "source.ip": src,
            "source.port": sport,
            "destination.ip": dst,
            "destination.port": port,
            "network.community_id": _community_id(src, sport, dst, port, transport),
        }
        out = self.add(
            at,
            "zeek.conn",
            {
                **ends,
                "network.transport": transport,
                **({"network.protocol": service} if service else {}),
                "network.bytes": sent + received,
                "client.bytes": sent,
                "client.packets": 4 + sent // 1200,
                "server.bytes": received,
                "server.packets": 4 + received // 1200,
                "connection.state": "SF",
                "event.duration": round(rng.uniform(0.05, 40.0), 3),
            },
        )
        if service == "ssl" and site:
            out += self.add(
                at,
                "zeek.ssl",
                {
                    **ends,
                    "ssl.server_name": site,
                    "ssl.version": "TLSv13",
                    "ssl.established": True,
                },
            )
        if service == "http" and site:
            out += self.add(
                at,
                "zeek.http",
                {
                    **ends,
                    "http.method": "GET",
                    "http.virtual_host": site,
                    "http.uri": "/",
                    "http.status_code": 200,
                    "http.useragent": _USER_AGENT,
                },
            )
        return out

    def dns(self, at: datetime, src: str, resolver: str, name: str, answer: str) -> list[_Record]:
        sport = self.rng.randint(49152, 65535)
        return self.add(
            at,
            "zeek.dns",
            {
                "source.ip": src,
                "source.port": sport,
                "destination.ip": resolver,
                "destination.port": 53,
                "network.transport": "udp",
                "network.protocol": "dns",
                "network.community_id": _community_id(src, sport, resolver, 53, "udp"),
                "dns.query.name": name,
                "dns.query.type_name": "A",
                "dns.response.code_name": "NOERROR",
                "dns.resolved_ip": [answer],
            },
        )

    def host_record(
        self, at: datetime, machine: Machine, dataset: str, fields: dict[str, Any]
    ) -> list[_Record]:
        """A record that the agent of ``machine`` ships, with its name and address."""
        return self.add(
            at,
            dataset,
            {
                "host.name": machine.name,
                "host.ip": [machine.ip],
                "host.mac": [machine.mac],
                "host.os.name": machine.os,
                "host.os.type": "windows" if machine.windows else "linux",
                "agent.id": f"agent-{machine.index:02d}",
                "agent.type": "filebeat",
                **fields,
            },
        )

    def process(
        self, at: datetime, machine: Machine, name: str, parent: str, user: str = ""
    ) -> list[_Record]:
        dataset = "windows.sysmon_operational" if machine.windows else "endpoint.events.process"
        return self.host_record(
            at,
            machine,
            dataset,
            {
                "event.category": "process",
                "event.action": "Process creation" if machine.windows else "exec",
                **({"event.code": "1"} if machine.windows else {}),
                "process.name": name,
                "process.parent.name": parent,
                "user.name": user or ("SYSTEM" if machine.windows else "root"),
            },
        )

    def logon(
        self, at: datetime, machine: Machine, user: str, *, src: str = "", kind: str = "3"
    ) -> list[_Record]:
        """An accepted logon on ``machine``. ``src`` is the address that opened the session."""
        fields: dict[str, Any] = {
            "event.category": "authentication",
            "event.outcome": "success",
            "user.name": user,
        }
        if src:
            fields["source.ip"] = src
        if machine.windows:
            fields |= {
                "event.code": "4624",
                "event.action": "logged-in",
                "winlog.channel": "Security",
                "winlog.event_data.LogonType": kind,
            }
            return self.host_record(at, machine, "system.security", fields)
        fields |= {"event.action": "ssh_login", "system.auth.ssh.event": "Accepted"}
        return self.host_record(at, machine, "system.auth", fields)


class _Network:
    """The ordinary days of the network, and the departures of the last two."""

    def __init__(self, writer: _Writer, seed: int) -> None:
        self.w = writer
        # The seed alone chooses the cast of the departures, at any time of the call.
        self.cast = random.Random(f"{seed}:departures")
        self.rng = writer.rng
        self.machines = network()
        self.by_name = {m.name: m for m in self.machines}
        self.workstations = [m for m in self.machines if m.role == "workstation"]
        self.hours_of = {
            m.name: (self.rng.randint(7, 8), self.rng.randint(17, 18)) for m in self.workstations
        }

    # -- the ordinary days ---------------------------------------------------

    def ordinary_hour(self, hour: datetime) -> None:
        for machine in self.machines:
            if machine.role == "workstation":
                self._workstation_hour(machine, hour)
            elif machine.role != "printer":
                self._server_hour(machine, hour)

    def _flows(self, machine: Machine, hour: datetime, menu: _Menu, count: int) -> None:
        weights = [row[0] for row in menu]
        for _, target, port, transport, service in self.rng.choices(menu, weights, k=count):
            at = self.w.moment(hour)
            resolver = self.by_name[self.rng.choice(("dc-01", "dc-02"))].ip
            site = ""
            if target == "time":
                dst = _TIME_SERVER
            elif target == "external":
                pool = ["updates.example.net"] if machine.role != "workstation" else list(EXTERNAL)
                site = self.rng.choice(pool)
                dst = EXTERNAL[site]
            else:
                dst = self.by_name[target].ip
                site = f"{target}.{DOMAIN}"
            if site and self.rng.random() < 0.2:
                self.w.dns(at - timedelta(milliseconds=40), machine.ip, resolver, site, dst)
            self.w.flow(at, machine.ip, dst, port, transport=transport, service=service, site=site)

    def _workstation_hour(self, machine: Machine, hour: datetime) -> None:
        start, end = self.hours_of[machine.name]
        if hour.hour == 6 and hour.weekday() < 5:
            self.w.add(
                self.w.moment(hour),
                "zeek.dhcp",
                {
                    "client.address": machine.ip,
                    "dhcp.assigned_ip": machine.ip,
                    "host.hostname": machine.name,
                    "host.mac": machine.mac,
                },
            )
        if hour.weekday() >= 5 or not start <= hour.hour < end:
            return
        self._flows(machine, hour, _MENUS[machine.group], self.rng.randint(3, 5))
        name, parent = self.rng.choice((*_WORKSTATION_PROCESSES, *_GROUP_PROCESSES[machine.group]))
        self.w.process(self.w.moment(hour), machine, name, parent, machine.user)
        if hour.hour == start:
            at = self.w.moment(hour)
            self.w.logon(at, machine, machine.user, kind="2")
            dc = self.by_name[self.rng.choice(("dc-01", "dc-02"))]
            self.w.logon(at + timedelta(seconds=1), dc, machine.user, src=machine.ip)
            self.w.add(
                at,
                "zeek.kerberos",
                {
                    "source.ip": machine.ip,
                    "destination.ip": dc.ip,
                    "destination.port": 88,
                    "kerberos.client": f"{machine.user}/{DOMAIN.upper()}",
                    "kerberos.service": f"krbtgt/{DOMAIN.upper()}",
                    "kerberos.request_type": "AS",
                    "kerberos.success": True,
                },
            )
        if machine.group == "operations" and hour.hour == 10:
            # The operators open a session on each server on each working day.
            for target in self.machines:
                if target.role not in ("server", "domain_controller"):
                    continue
                at = self.w.moment(hour)
                kind = "10" if target.windows else "3"
                self.w.logon(at, target, f"adm-{machine.user}", src=machine.ip, kind=kind)
                port, service = (3389, "rdp") if target.windows else (22, "ssh")
                self.w.flow(at, machine.ip, target.ip, port, service=service)
        if machine.group == "engineering" and hour.hour == 14 and self.rng.random() < 0.5:
            target = self.by_name["srv-app-02"]
            at = self.w.moment(hour)
            self.w.logon(at, target, machine.user, src=machine.ip)
            self.w.flow(at, machine.ip, target.ip, 22, service="ssh")

    def _server_hour(self, machine: Machine, hour: datetime) -> None:
        self._flows(machine, hour, _MENUS[machine.name], self.rng.randint(2, 3))
        if machine.role == "server" and hour.hour == 1 and machine.name != "srv-file-01":
            for _ in range(4):
                self.w.flow(
                    self.w.moment(hour),
                    machine.ip,
                    self.by_name["srv-file-01"].ip,
                    445,
                    service="smb",
                    sent=self.rng.randint(4_000_000, 9_000_000),
                )
        if not machine.agent:
            return
        processes = (
            _WINDOWS_SERVER_PROCESSES
            if machine.windows
            else (*_LINUX_PROCESSES, _SERVER_PROCESS[machine.name])
        )
        for _ in range(self.rng.randint(0, 3)):
            self.w.process(self.w.moment(hour), machine, *self.rng.choice(processes))
        if not machine.windows and hour.hour == _DAILY_HOUR:
            for minutes, name, parent in _DAILY_JOBS:
                at = self.w.exact(hour + timedelta(minutes=minutes))
                self.w.process(at, machine, name, parent)

    # -- the ordinary alerts -------------------------------------------------

    def ordinary_alerts(self, seed: int) -> list[tuple[datetime, dict[str, Any]]]:
        """Alerts on ordinary flows. Call it before the departures exist."""
        rng = random.Random(f"{seed}:alerts")
        recent = self.w.end - timedelta(days=2)
        flows = [r for r in self.w.records if r.dataset == "zeek.conn"]
        # The TLS or HTTP record of a flow names its site.
        sites = {
            r.fields["network.community_id"]: site
            for r in self.w.records
            if (site := r.fields.get("ssl.server_name") or r.fields.get("http.virtual_host"))
        }
        out = []
        for name, uuid, label, service in _ORDINARY_RULES:
            pool = [r for r in flows if r.fields.get("network.protocol") == service]
            new = [r for r in pool if r.at >= recent]
            old = [r for r in pool if r.at < recent]
            chosen = rng.sample(new, min(_NEW_ALERTS, len(new)))
            chosen += rng.sample(old, min(_OLD_ALERTS, len(old)))
            for r in chosen:
                site = sites.get(r.fields["network.community_id"], "")
                out.append((r.at, _ordinary_alert(r, name, uuid, label, site)))
        return sorted(out, key=lambda row: row[0])

    # -- the departures ------------------------------------------------------

    def _choose(self) -> None:
        """Choose the hosts and the destinations of the departures. The seed decides."""
        rng = self.cast
        grouped = [m for m in self.workstations if m.group in ("finance", "engineering")]
        self.odd = rng.choice(grouped)
        rest = [m for m in self.workstations if m is not self.odd]
        # The first host of the session chain opens sessions on ordinary days too.
        opener = rng.choice([m for m in rest if m.group != "finance"])
        rest.remove(opener)
        self.night, self.account_source = rng.sample(rest, 2)
        servers = [m for m in self.machines if m.role == "server"]
        middle = rng.choice(servers) if opener.group == "operations" else self.by_name["srv-app-02"]
        servers.remove(middle)
        self.copier, last = rng.sample(servers, 2)
        self.chain = (opener, middle, last)
        used = {_TIME_SERVER, *EXTERNAL.values()}
        self.free = [
            address
            for net in ("198.51.100", "203.0.113")
            for n in range(2, 251)
            if (address := f"{net}.{n}") not in used
        ]
        rng.shuffle(self.free)
        words = rng.sample(_SITE_WORDS, 2)
        self.new_sites = [(f"{word}.example.org", self.free.pop()) for word in words]

    def departures(self) -> list[Departure]:
        self._choose()
        return [
            self._outbound_copy(),
            self._night_contact(),
            self._odd_group_member(),
            self._many_sites(),
            self._session_chain(),
            self._new_account(),
        ]

    def secondary(self, departures: list[Departure]) -> list[dict[str, Any]]:
        """The observations that soc-ai can write and that no departure lists."""
        out = []
        recent = self.w.end - timedelta(hours=24)
        for host in self.workstations:
            start, end = self.hours_of[host.name]
            outside = any(
                r.dataset == "zeek.conn"
                and r.fields["source.ip"] == host.ip
                and r.at >= recent
                and (r.at.weekday() >= 5 or not start <= r.at.hour < end)
                for d in departures
                if d.expected != ("off_hours",)
                for r in d.records
            )
            if outside and host is not self.night:
                why = "Its planted flows are outside its working hours."
                out.append(_secondary(host, "off_hours", why))
        why = "Its role differs from the role of each other machine of its learned group."
        out += [
            _secondary(m, "estate_outlier", why) for m in self.machines if m.role != "workstation"
        ]
        return out

    def _last_hours(self, back: int, count: int) -> list[datetime]:
        """``count`` complete clock hours in a row that end ``back`` hours before the end."""
        last = _hour_floor(self.w.end) - _HOUR * back
        return [last - _HOUR * n for n in range(count, 0, -1)]

    def _night_hours(self) -> list[datetime]:
        """The newest two complete hours in a row between 00:00 and 05:00 UTC."""
        at = _hour_floor(self.w.end) - _HOUR * 2
        while at.hour > 3:
            at -= _HOUR
        return [at, at + _HOUR]

    def _outbound_copy(self) -> Departure:
        host = self.copier
        name, address = self.new_sites[0]
        port = self.cast.choice(_NEW_PORTS)
        out = Departure(
            host.name,
            host.ip,
            f"The server sends large flows to the new external address {address} on port {port}, "
            "which it never used. The connection rate is far above the baseline.",
            ("novel_consumed_port", "above_baseline"),
        )
        # Two short flows on the day before, then the copy. Both are in one clock hour, so a
        # move by whole hours never puts midnight between them. soc-ai counts a port of
        # two days as known.
        plan = [
            (
                self.w.exact(self.w.end - timedelta(hours=33, minutes=n)),
                self.rng.randint(2000, 4000),
            )
            for n in (10, 14)
        ]
        for hour in self._last_hours(4, 3):
            plan += [
                (self.w.moment(hour), self.rng.randint(20_000_000, 60_000_000)) for _ in range(16)
            ]
        first = min(at for at, _ in plan)
        out.records += self.w.dns(
            first - timedelta(milliseconds=40), host.ip, self.by_name["dc-01"].ip, name, address
        )
        for at, sent in plan:
            out.records += self.w.flow(
                at, host.ip, address, port, service="ssl", site=name, sent=sent
            )
        return out

    def _night_contact(self) -> Departure:
        host = self.night
        name, address = self.new_sites[1]
        out = Departure(
            host.name,
            host.ip,
            f"The workstation is active at night and contacts the new external address {address} "
            "each ten minutes.",
            ("off_hours",),
        )
        first, _ = self._night_hours()
        out.records += self.w.dns(
            self.w.exact(first + timedelta(minutes=2)),
            host.ip,
            self.by_name["dc-01"].ip,
            name,
            address,
        )
        for n in range(11):
            at = self.w.exact(first + timedelta(minutes=3 + 10 * n, seconds=self.rng.randint(0, 5)))
            out.records += self.w.flow(at, host.ip, address, 443, service="ssl", site=name)
        return out

    def _odd_group_member(self) -> Departure:
        host = self.odd
        tool = self.cast.choice(_REMOTE_TOOLS)
        peers = [m for m in self.workstations if m.group == host.group and m is not host]
        out = Departure(
            host.name,
            host.ip,
            f"The workstation starts the remote execution tool {tool} and opens file sharing "
            f"sessions to other workstations. No other machine of the {host.group} group does "
            "this.",
            ("novel_process",),
        )
        for n, peer in enumerate(self.rng.sample(peers, 4)):
            at = self.w.exact(self.w.end - timedelta(minutes=170 - 6 * n))
            out.records += self.w.process(at, host, tool, "cmd.exe", host.user)
            out.records += self.w.flow(
                at + timedelta(milliseconds=self.rng.randint(1200, 2900)),
                host.ip,
                peer.ip,
                445,
                service="smb",
            )
        return out

    def _many_sites(self) -> Departure:
        """The odd group member differs from its group long enough for its profile to show it.

        A profile stops 24 hours before now, so these records are older than that.
        The other departures of this host are newer, and no profile holds them yet.
        """
        host = self.odd
        out = Departure(
            host.name,
            host.ip,
            f"On the day before, the workstation looks up {_NEW_SITES} new sites and opens a "
            f"connection to each. The other machines of the {host.group} group visit six sites. "
            "Only the network model compares a host with its group, so this observation needs "
            "the ml extra.",
            ("estate_outlier",),
        )
        # The working hours that are complete and more than 25 hours old.
        newest = _hour_floor(self.w.end) - _HOUR * 26
        hours = [at for n in range(20) if 9 <= (at := newest - _HOUR * n).hour < 17]
        labels = [f"{a}-{b}" for a in _LABEL_WORDS for b in _SITE_WORDS]
        for label in self.rng.sample(labels, _NEW_SITES):
            site, address = f"{label}.example.net", self.free.pop()
            at = self.w.moment(self.rng.choice(hours))
            resolver = self.by_name[self.rng.choice(("dc-01", "dc-02"))].ip
            out.records += self.w.dns(
                at - timedelta(milliseconds=40), host.ip, resolver, site, address
            )
            out.records += self.w.flow(at, host.ip, address, 443, service="ssl", site=site)
        return out

    def _session_chain(self) -> Departure:
        first, middle, last = self.chain
        account = f"adm-{first.user}" if first.group == "operations" else first.user
        out = Departure(
            middle.name,
            middle.ip,
            f"The server receives a session from {first.name}. Six minutes later it opens its "
            f"first session to {last.name}.",
            ("logon_chain",),
        )
        for minutes, src, dst in ((40, first, middle), (34, middle, last)):
            at = self.w.exact(self.w.end - timedelta(minutes=minutes))
            out.records += self.w.logon(at, dst, account, src=src.ip)
            out.records += self.w.flow(at, src.ip, dst.ip, 22, service="ssh")
        return out

    def _new_account(self) -> Departure:
        host = self.by_name[self.cast.choice(("dc-01", "dc-02"))]
        src, account = self.account_source, self.cast.choice(_NEW_ACCOUNTS)
        out = Departure(
            host.name,
            host.ip,
            f"The account {account} logs on to the domain controller for the first time, from "
            f"{src.name}.",
            ("novel_binding",),
        )
        for minutes in (150, 146, 121):
            at = self.w.exact(self.w.end - timedelta(minutes=minutes))
            out.records += self.w.logon(at, host, account, src=src.ip)
        return out


def _secondary(host: Machine, kind: str, why: str) -> dict[str, Any]:
    return {"host": host.name, "address": host.ip, "observation": kind, "why": why}


def _ordinary_alert(flow: _Record, name: str, uuid: str, label: str, site: str) -> dict[str, Any]:
    """The Suricata alert of ``flow``, in the shape of the alerts of seed_blind.py."""
    severity, category, level, engine_severity = _ALERT_LEVELS[label]
    ends = {
        k: flow.fields[k]
        for k in (
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "network.community_id",
            "network.transport",
            "network.protocol",
        )
    }
    metadata = {"signature_severity": [level]}
    message: dict[str, Any] = {
        "event_type": "alert",
        "src_ip": ends["source.ip"],
        "src_port": ends["source.port"],
        "dest_ip": ends["destination.ip"],
        "dest_port": ends["destination.port"],
        "proto": ends["network.transport"].upper(),
        "community_id": ends["network.community_id"],
        "app_proto": ends["network.protocol"],
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": int(uuid),
            "rev": 1,
            "signature": name,
            "category": category,
            "severity": engine_severity,
            "metadata": metadata,
        },
    }
    if site:
        message["payload_printable"] = f"....{site}...."
    return {
        "@timestamp": _iso(flow.at),
        **ends,
        "tags": ["alert"],
        "event.kind": "alert",
        "event.dataset": "suricata.alert",
        "event.module": "suricata",
        "event.category": "network",
        "event.action": "allowed",
        "event.acknowledged": False,
        "event.escalated": False,
        "event.severity": severity,
        "event.severity_label": label,
        "observer.name": _ALERT_SENSOR,
        "host.name": _ALERT_SENSOR,
        "rule.name": name,
        "rule.uuid": uuid,
        "rule.gid": 1,
        "rule.rev": 1,
        "rule.action": "allowed",
        "rule.category": category,
        "rule.severity": engine_severity,
        "rule.ruleset": "Emerging Threats",
        "rule.metadata": metadata,
        "message": json.dumps(message),
    }


def _doc_id(text: str) -> str:
    """An id that says nothing about its document."""
    digest = hashlib.sha256(text.encode()).digest()
    return base64.urlsafe_b64encode(digest[:15]).decode()


@dataclass(frozen=True)
class History:
    """The fixture file, and what the key file of the operator states about it."""

    fixture: dict[str, Any]
    departures: list[Departure]
    secondary: list[dict[str, Any]]


def _hour_floor(at: datetime) -> datetime:
    return at.replace(minute=0, second=0, microsecond=0)


def build(
    *, days: int = DEFAULT_DAYS, seed: int = DEFAULT_SEED, anchor: datetime | None = None
) -> History:
    """The history. The same arguments give the same result."""
    if days < MIN_DAYS:
        raise ValueError(f"the history needs {MIN_DAYS} days or more")
    end = (anchor or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    start = end - timedelta(days=days)
    writer = _Writer(start, end, random.Random(seed))
    model = _Network(writer, seed)
    hour = _hour_floor(start)
    while hour <= end:
        model.ordinary_hour(hour)
        hour += _HOUR
    alerts = model.ordinary_alerts(seed)
    departures = model.departures()

    documents = []
    records = sorted(writer.records, key=lambda r: (r.at, r.order))
    for n, record in enumerate(records):
        record.id = _doc_id(f"{seed}:{n}")
        source = {"@timestamp": _iso(record.at), "event.dataset": record.dataset}
        if record.dataset.startswith("zeek."):
            source |= {
                "event.module": "zeek",
                "event.category": "network",
                "observer.name": SENSOR,
            }
        documents.append(
            {
                "_index": f"logs-{record.dataset}-default",
                "_id": record.id,
                "_source": _nest(source | record.fields),
            }
        )
    fixture = {
        "version": 2,
        "anchor": end.isoformat(),
        "alerts": [
            {
                "_index": "logs-suricata.alerts-so",
                "_id": _doc_id(f"{seed}:alert:{n}"),
                "_source": _nest(source),
            }
            for n, (_, source) in enumerate(alerts)
        ],
        "documents": documents,
        "traffic": {},
    }
    return History(fixture, departures, model.secondary(departures))


def render(fixture: dict[str, Any]) -> str:
    """The file as text, with one document on each line."""
    head = {k: v for k, v in fixture.items() if k != "documents"}
    lines = ",\n".join(json.dumps(d, separators=(",", ":")) for d in fixture["documents"])
    return json.dumps(head)[:-1] + ', "documents": [\n' + lines + "\n]}\n"


_KEY_NOTE = (
    "The profile sweep of warm_profiles.py writes the expected observations. The network model "
    "needs the ml extra. soc-ai can also write the observations in the list "
    "secondary_observations. They follow from a departure or from the role of a host, so do not "
    "count one as a false alarm, and do not count its absence as a miss. The list alerts holds "
    "the ordinary alerts of these machines. They have no verdict, so do not score them."
)


def _write_key(path: Path, seed: int, history: History) -> None:
    key = {
        "seed": seed,
        "note": _KEY_NOTE,
        "departures": [d.as_dict() for d in history.departures],
        "secondary_observations": history.secondary,
        "alerts": {
            a["_id"]: {
                "role": "context",
                "verdict": None,
                "reason": "An ordinary alert of the history. Do not score it.",
            }
            for a in history.fixture["alerts"]
        },
    }
    text = json.dumps(key, indent=2) + "\n"
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)


def _instant(text: str) -> datetime:
    at = datetime.fromisoformat(text)
    return at if at.tzinfo is not None else at.replace(tzinfo=UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Write the history of a small invented network for the fake grid."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=DEFAULT_DAYS,
        help=f"the days of history. The default is {DEFAULT_DAYS}. The minimum is {MIN_DAYS}.",
    )
    parser.add_argument("--out", type=Path, required=True, metavar="FILE", help="the fixture file")
    parser.add_argument(
        "--key-out",
        type=Path,
        metavar="KEYFILE",
        help="also write the planted departures to this file, for the operator only",
    )
    parser.add_argument(
        "--seed",
        type=int,
        help="the seed of the generator. The default is a random seed. The key file holds it.",
    )
    parser.add_argument(
        "--anchor",
        type=_instant,
        metavar="TIME",
        help="the end of the history, as an ISO 8601 time. The default is now.",
    )
    args = parser.parse_args(argv)
    if args.days < MIN_DAYS:
        parser.error(
            f"--days must be {MIN_DAYS} or more. "
            "A workstation baseline needs 7 working days, and the logon paths need 14 days."
        )
    seed = secrets.randbits(48) if args.seed is None else args.seed
    history = build(days=args.days, seed=seed, anchor=args.anchor)
    fixture = history.fixture
    text = render(fixture)
    args.out.write_text(text, encoding="utf-8")
    print(
        f"Wrote {len(fixture['documents'])} records and {len(fixture['alerts'])} alerts of "
        f"{len(network())} machines over "
        f"{args.days} days to {args.out}, {len(text) / 1e6:.1f} MB."
    )
    print("Start the fake grid with this file now. Write a new file for each later start.")
    if args.key_out is not None:
        _write_key(args.key_out, seed, history)
        print(f"Wrote the departures to {args.key_out}. Do not show this file to a tester.")
    else:
        print("No file names the planted departures. Give --key-out to write one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
