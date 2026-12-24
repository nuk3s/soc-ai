"""Load the interactive public demo as many visitors and as one abuser, and measure it.

Start the demo with ``SOC_AI_DEMO_COPIES`` above 0 first. Then give the script the
address and the ids of the two processes, so it can read their memory and CPU time::

    python scripts/demo/load_check.py --url http://127.0.0.1:8080 \\
        --pids <app>,<grid> --copies 30

Each phase prints what the demo answered, the memory of both processes together, and
the CPU seconds of the phase. The script stops with exit code 1 when a bound does not
hold: a process ended, the system ended a process of the control group, the memory went
above a limit, an active copy ended, more copies or investigations started than the
limit permits, one client kept the pages from another visitor, a slow connection stayed
open past its limit, a slow client kept the place of a file from a visitor, the app kept
the places of clients that are gone, a new connection of a visitor closed with no answer,
or the server gave a 500.

The memory has two limits, ``MAX_OWN_MB`` and ``MAX_GROUP_MB``. Both leave out the pages of
files, because the system drops them when it needs the memory. The memory with these pages
and the peak of the control group are in the output, and no limit holds them. The control
group counts only when it has a memory limit, see docs/dev/demo-load.md.

The script sends requests to a loopback address only. It gives each visitor an own
source address in 127.0.0.0/8, because the demo counts the calls of each address.

A container behind a published port sees one address for all visitors. The option
``--one-address`` states that case. The script then uses one source address, names the
bounds that cannot hold, and checks all others.

A port forward of a container can take a large part of an answer for a client that takes
nothing. The option ``--forwarded`` states that case. The app then sees a client that reads
and is right to keep it for longer, so the script uses the longest time that the limits of
the app permit. An attack that the forward takes away is in ``not_judged``.

The option ``--phases`` selects phases by their names in ``PHASES``, so a person can start
one attack alone. The first visit and the checks at the end are always there.

The script reads the connections and the counts of the app from /proc, and only the user of
the app can do that. A bound that the script cannot judge is in ``not_judged`` of the output,
with the reason. It is then neither held nor broken.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import functools
import ipaddress
import itertools
import json
import math
import os
import random
import re
import resource
import socket
import struct
import sys
import time
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from soc_ai.demo import limits  # noqa: E402
from soc_ai.demo.sandbox import resident_bytes  # noqa: E402

API = "/api/v1/"
STATUS = "demo-status"
# What the console asks for on the pages of a first visit.
PAGES = (
    "needs-you",
    "needs-you/items",
    "notifications",
    "alerts?range=30d",
    "investigations?range=30d&limit=100",
    "campaigns",
    "campaigns/1",
    "hosts",
    "dossiers/10.20.0.20",
    "dossiers/10.20.0.20/activity?range=7d",
    "leads",
    "hunts",
    "threats",
    "rule-decisions",
)
# The console page, and the files that it names.
CONSOLE = "/app/"
_FILE_OF_PAGE = re.compile(r'(?:src|href)="(/app/assets/[^"]+)"')
# A script of the console names each script that it can load later.
_FILE_OF_SCRIPT = re.compile(r"""["'`/]([\w.-]+\.js)["'`]""")
_GOOD = b"HTTP/1.1 200"
# The longest wait for all copies. The demo makes 10 in one minute at most.
FILL_SECONDS = 20 * 60
# A write that makes the copy and changes no record.
TOUCH = ("alerts/assign", {"rule_name": "no such rule", "unassign": True})
# A small read that keeps a copy active. The question for the state of the copy does not.
ACTIVE = "me"
# The filters of the Investigations page. Each combination is a new SQL statement.
FILTERS: dict[str, tuple[str, ...]] = {
    "archived": ("exclude", "only", "include"),
    "primary_only": ("", "true"),
    "waits": ("", "true"),
    "tp_parts": ("", "true"),
    "include_backtest": ("", "true"),
    "clock": ("", "investigated"),
    "since": ("", "2026-11-01T00:00:00Z"),
    "until": ("", "2026-12-22T00:00:00Z"),
    "q": ("", "a"),
    "entity": ("", "10.20.0.20"),
    "impact": ("", "succeeded"),
}


_MIB = 1024 * 1024
# The host has 512 MiB, and these two values are in MiB. The processes use about 45 MiB of
# pages of their libraries, and these pages need room. The rest is 467 MiB for all other
# memory of the group. The highest measured value is 445 MiB.
MAX_GROUP_MB = 465
# The two processes alone. The stop for new copies is 420 MiB, and copies that work can go
# above it, here by 30 MiB. The highest measured value is 433 MiB.
MAX_OWN_MB = 450


# The buffers of the sockets. 328 answers at one time have 64 KiB each, which is 21 MiB.
MAX_SOCKET_MB = 32
# The longest life of a connection whose client is slow, with 15 s more for a busy CPU. The
# server ends a connection with an unfinished body after 15 s.
MAX_BODY_SECONDS = limits.BODY_STOP_SECONDS + 15
# A file waits for its place first. Its client then has a time with no demand, and the time
# for the bytes that it took. The system of a client that reads nothing takes 64 KB at most.
MAX_ANSWER_SECONDS = (
    limits.FILE_WAIT_SECONDS + limits.TAKE_SECONDS + 64 * 1024 / limits.TAKE_BYTES_PER_SECOND + 15
)


def forwarded_seconds(size: int) -> float:
    """The longest life of the request of a file when a forward takes the first part of it."""
    slowest = limits.TAKE_SECONDS + size / limits.TAKE_BYTES_PER_SECOND
    return min(limits.REQUEST_SECONDS, limits.FILE_WAIT_SECONDS + slowest) + 15


# The attacks on the connections. ``soc_ai/demo/limits.py`` holds the limits of the server,
# and it has no value for these two bounds.
#
# The app releases the places of a client that is gone in this time. It looks at each
# connection one time in a second, so 2 s are enough. The rest is for a busy CPU.
GONE_CLIENT_SECONDS = 15.0
# A visitor who comes during an attack has the console page and its files in this time.
VISITOR_CONSOLE_SECONDS = 20.0
# The app writes its counts one time in a second, and one CPU can be busy.
COUNTS_LATE_SECONDS = 2.0
# The server looks at each connection one time in a second, and so does the slow client.
HOLDER_LATE_SECONDS = 5.0
# The time between two reads of a slow client, and the time until its attack is complete.
SLOW_READ_SECONDS = 1.0
ATTACK_START_SECONDS = 4.0
# The cookies of one address in the attacks. The demo gives 30 in one minute.
ATTACK_COOKIES = 24
# A visitor on a real line has this time between the connection and its request.
LINE_SECONDS = 0.05
# The time of the attack with all connections, and the longest wait for one answer.
FULL_SECONDS = 15.0
ANSWER_SECONDS = 30.0
# A slow reader takes this many bytes each second, a little more than the lowest speed.
SLOW_READ_BYTES = limits.TAKE_BYTES_PER_SECOND * 11 // 10


def holders_title(count: int, addresses: int, bytes_each_time: int) -> str:
    speed = f"{bytes_each_time} bytes each second" if bytes_each_time else "no bytes"
    return f"{count} files at {speed} from {addresses} address{'es' if addresses > 1 else ''}"


def connections_title(count: int, more: int) -> str:
    return f"{count} connections at work, {more} more each second"


# With one address for all visitors, one client with many cookies can use up what all
# visitors share. The script names these bounds and does not check them.
CANNOT_HOLD = (
    "one client leaves a new copy of the minute for another visitor",
    "one client leaves an open copy for another visitor",
    "one client leaves an investigation for another visitor",
    "one client leaves a place of the queue for another visitor",
    "one client that takes more than 16 KB each second on each connection leaves a place of the"
    " files for another visitor",
    "one client that opens connections without a pause leaves a connection for another visitor",
)


# The names for ``--phases``, in the order of the check. A mixed load needs ``--minutes`` too.
PHASES = (
    "readers",
    "fill",
    "work",
    "investigations",
    "cookies",
    "bodies",
    "flood",
    "unfinished",
    "slow",
    "reads",
    "filters",
    "mixed",
    "connections",
    "holders",
    "gone",
)
# The attacks on the connections. They come last, because one of them can leave places behind.
ATTACKS = frozenset({"connections", "holders", "gone"})
# The phases that need a copy for each visitor. Each of them selects "fill" too.
NEED_COPIES = frozenset({"work", "investigations", "bodies", "mixed"})
# The phases that ask for the largest file of the console.
NEED_CONSOLE = ATTACKS | {"slow"}


def chosen_phases(text: str) -> frozenset[str]:
    """The phases of ``--phases``, with the phase that makes the copies when one needs it."""
    names = frozenset(name.strip() for name in text.split(","))
    if unknown := names - set(PHASES):
        raise argparse.ArgumentTypeError(
            f"no such phase: {', '.join(sorted(unknown))}. The names are {', '.join(PHASES)}."
        )
    return names | {"fill"} if names & NEED_COPIES else names


def door_counts(pid: int) -> dict[str, int] | None:
    """The connections and the requests that the app holds, from its open file.

    None: the app has no such file. The file has no path, so only a process of the same user
    can read it.
    """
    for link in Path(f"/proc/{pid}/fd").iterdir():
        with contextlib.suppress(OSError):
            if "/soc-ai-demo-counts" in str(link.readlink()):
                counts: dict[str, int] = json.loads(link.read_text())
                return counts
    return None


class AppConnections:
    """The connections that the app holds, and their age, from /proc.

    The life of the socket of a client is another thing. A port forward or a proxy can end
    the connection of the app long before that of the client, or long after it.
    """

    def __init__(self, pid: int) -> None:
        self._pid = pid
        self._since: dict[str, float] = {}
        self.longest = 0.0

    def live(self) -> set[str]:
        """The sockets of clients that the system still has.

        A connection that the client reset is not here, also when the app counts it.
        """
        rows = [
            line.split()
            for name in ("tcp", "tcp6")
            if (table := Path(f"/proc/{self._pid}/net/{name}")).exists()
            for line in table.read_text().splitlines()[1:]
        ]
        owned = self._sockets()
        mine = [row for row in rows if row[9] in owned]
        ports = {row[1].rpartition(":")[2] for row in mine if row[3] == _LISTEN}
        # The app has connections to the grid too, and those have a port of their own.
        return {row[9] for row in mine if row[3] != _LISTEN and row[1].rpartition(":")[2] in ports}

    def _sockets(self) -> set[str]:
        """The numbers of the sockets that the app has open."""
        found = set()
        for link in Path(f"/proc/{self._pid}/fd").iterdir():
            with contextlib.suppress(OSError):
                kind, _, number = str(link.readlink()).partition(":[")
                if kind == "socket":
                    found.add(number.rstrip("]"))
        return found

    def look(self) -> None:
        """Note the age of each connection. A socket that the app keeps open still counts."""
        now = time.monotonic()
        live, owned = self.live(), self._sockets()
        self._since = {
            number: self._since.get(number, now)
            for number in live | self._since.keys()
            if number in owned
        }
        self.longest = max([self.longest, *(now - start for start in self._since.values())])

    async def watch(self) -> None:
        while True:
            self.look()
            await asyncio.sleep(1)


def can_read(pid: int) -> bool:
    """Whether this user can see the open files of the app, and thus its connections."""
    try:
        return any(Path(f"/proc/{pid}/fd").iterdir())
    except PermissionError:
        return False


# The state of a listener in /proc/net/tcp.
_LISTEN = "0A"


@dataclass(frozen=True)
class ConsoleFile:
    path: str
    size: int


class NoConsole(Exception):
    """The app gives no console, so an attack on its files is not possible."""


def _group_folder(pid: int) -> Path:
    name = Path(f"/proc/{pid}/cgroup").read_text().rpartition("::")[2].strip()
    return Path("/sys/fs/cgroup") / name.lstrip("/")


class Group:
    """The control group of a process, which is what a host with a memory limit judges.

    Without a memory limit, the group can hold other programs. Its numbers then say
    nothing about the demo, and ``limit`` is None.
    """

    def __init__(self, pid: int) -> None:
        self._folder = _group_folder(pid)
        text = self._text("max") or "max"
        self.limit = None if text == "max" else int(text) / _MIB
        self._kills_before = self._kills() or 0
        self.most_own = self.most_sockets = 0.0

    def _text(self, name: str) -> str | None:
        """The text of one memory file of the group. None: the group has no such file."""
        try:
            return (self._folder / f"memory.{name}").read_text().strip()
        except OSError:
            return None

    def _kills(self) -> int | None:
        text = self._text("events")
        return None if text is None else int(dict(map(str.split, text.splitlines()))["oom_kill"])

    def sample(self) -> None:
        """Note the memory of the group that the system cannot drop."""
        now, stat = self._text("current"), self._text("stat")
        if self.limit is None or now is None or stat is None:
            return
        fields = {name: int(size) for name, size in map(str.split, stat.splitlines())}
        # The buffers of the sockets are in this memory too. A client that takes no answer
        # fills them.
        self.most_sockets = max(self.most_sockets, fields.get("sock", 0) / _MIB)
        # Shared memory counts as a file, but the system cannot drop it.
        pages_of_files = fields["file"] - fields["shmem"]
        self.most_own = max(self.most_own, (int(now) - pages_of_files) / _MIB)

    def peak(self) -> float | None:
        """The highest memory of the group since its start, with the pages of files.

        No limit holds it. The pages of files fill the group up to its limit when the
        cache of the host does not hold them yet, and that harms nothing.
        """
        text = self._text("peak") if self.limit is not None else None
        return None if text is None else int(text) / _MIB

    def kills(self) -> int | None:
        """The processes that the system ended for lack of memory. None: the group is gone."""
        now = self._kills()
        return None if now is None else now - self._kills_before


class Meter:
    """The memory and the CPU time of the processes, from /proc."""

    def __init__(self, pids: list[int]) -> None:
        self.pids = pids
        self.group = Group(pids[0])
        # The highest memory of the phase and of the whole check, with the pages of files
        # and without them.
        self.highest = self.highest_own = 0.0
        self.most = self.most_own = 0.0

    def megabytes(self) -> float:
        pages = sum(int(Path(f"/proc/{p}/statm").read_text().split()[1]) for p in self.pids)
        now = pages * os.sysconf("SC_PAGE_SIZE") / _MIB
        self.highest = max(self.highest, now)
        self.group.sample()
        # Counted as the stop for new copies counts it.
        self.highest_own = max(self.highest_own, resident_bytes(self.pids) / _MIB)
        self.most = max(self.most, self.highest)
        self.most_own = max(self.most_own, self.highest_own)
        return now

    def ended(self) -> bool:
        return not all(Path(f"/proc/{pid}/statm").exists() for pid in self.pids)

    def cpu(self) -> float:
        ticks = 0
        for pid in self.pids:
            fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
            ticks += int(fields[11]) + int(fields[12])
        return ticks / os.sysconf("SC_CLK_TCK")

    async def watch(self) -> None:
        while True:
            self.megabytes()
            await asyncio.sleep(0.25)


def _ended(line: socket.socket) -> bool:
    """Whether the server ended the connection. This takes what the server sent."""
    try:
        while line.recv(65_536):
            pass
    except BlockingIOError:
        return False
    return True


async def _stop(tasks: list[asyncio.Task[None]]) -> None:
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def _abort(line: socket.socket) -> None:
    """Reset the connection, as the system of a client does that ends at once."""
    line.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    line.close()


def _reset(line: socket.socket) -> bool:
    """Whether the connection is gone. The client takes nothing with this question."""
    return line.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] != _ESTABLISHED


# An option of Linux that the module socket has no name for.
_IP_BIND_ADDRESS_NO_PORT = 24
# The state in the first byte of TCP_INFO.
_ESTABLISHED = 1


@dataclass
class Holder:
    """A slow client that got the first bytes of a file, and thus holds a place."""

    started: float
    ended: float = math.inf
    taken: int = 0

    def kept_from(self, asked: float, answered: float) -> float:
        """The seconds that it held the place while the request of a visitor waited."""
        return min(self.ended, answered) - max(self.started, asked)

    def may_keep(self) -> float:
        """The limit of the app for a slow client, while a request waits for its place."""
        needed = self.taken / limits.FILE_BYTES_PER_SECOND
        return limits.FILE_FREE_SECONDS + needed + HOLDER_LATE_SECONDS


class Load:
    """The phases, their answers, and the bounds that did not hold."""

    def __init__(
        self,
        url: str,
        meter: Meter,
        copies: int,
        alerts: list[str],
        *,
        one_address: bool = False,
        forwarded: bool = False,
    ) -> None:
        self.url = url
        self.one_address = one_address
        self.forwarded = forwarded
        self.meter = meter
        self.copies = copies
        self.alerts = alerts
        self.broken: list[str] = []
        # The bounds that this check could not judge, each with its reason.
        self.not_judged: list[str] = []
        self.readable = can_read(meter.pids[0])
        self._addresses = iter(range(1, 60_000))
        # The size of a page that no kept answer has.
        self._sizes = iter(range(9, 100))
        self.largest: ConsoleFile | None = None
        # The cookies of the attackers of each address.
        self._cookies: dict[str, list[str]] = {}

    def visitor(self, address: str | None = None) -> httpx.AsyncClient:
        """A browser with a cookie jar and an address of its own."""
        if self.one_address:
            address = "127.0.0.1"
        elif address is None:
            number = next(self._addresses)
            address = f"127.1.{number // 250}.{number % 250 + 1}"
        return httpx.AsyncClient(
            base_url=self.url,
            headers={"Origin": self.url, "Sec-Fetch-Site": "same-origin"},
            transport=httpx.AsyncHTTPTransport(local_address=address, retries=1),
            timeout=180,
        )

    async def ask(
        self, client: httpx.AsyncClient, path: str, body: Any = None, *, seen: Counter[str]
    ) -> httpx.Response | None:
        """One request. ``seen`` counts the status, and the reason of a refusal."""
        try:
            answer = await client.request("GET" if body is None else "POST", API + path, json=body)
        except httpx.HTTPError as error:
            seen[type(error).__name__] += 1
            return None
        reason = ""
        if answer.is_error and "json" in answer.headers.get("content-type", ""):
            detail = answer.json().get("detail")
            reason = f" {detail['reason']}" if isinstance(detail, dict) else ""
        seen[f"{answer.status_code}{reason}"] += 1
        if answer.status_code == httpx.codes.INTERNAL_SERVER_ERROR:
            self.broken.append(f"{path} gave 500")
        return answer

    async def phase(self, name: str, work: Any) -> Any:
        seen: Counter[str] = Counter()
        self.meter.highest = self.meter.highest_own = 0
        started, cpu = time.monotonic(), self.meter.cpu()
        result = await work(seen)
        now = self.meter.megabytes()
        line = {
            "phase": name,
            "seconds": round(time.monotonic() - started, 1),
            "cpu_seconds": round(self.meter.cpu() - cpu, 1),
            "mb_end": round(now),
            "mb_highest": round(self.meter.highest),
            "own_mb_highest": round(self.meter.highest_own),
            "answers": dict(seen.most_common()),
        }
        print(json.dumps(line), flush=True)
        return result

    async def state(self, client: httpx.AsyncClient) -> str:
        """The state of the copy of a visitor."""
        while True:
            answer = await client.get(API + STATUS)
            if answer.status_code == httpx.codes.OK:
                return str(answer.json()["copy"])
            await asyncio.sleep(2)

    async def keep(self, clients: list[httpx.AsyncClient]) -> None:
        """Read a page in each copy again and again. These reads have no mark, so the demo
        takes them for actions. A copy with no action for 5 minutes is not active, and a
        full demo can end it."""
        while True:
            for client in clients:
                await self.ask(client, ACTIVE, seen=Counter())
            await asyncio.sleep(60)

    # -- the phases ------------------------------------------------------------

    async def first_visit(self, seen: Counter[str]) -> None:
        async with self.visitor() as client:
            for page in (STATUS, *PAGES):
                await self.ask(client, page, seen=seen)

    async def readers(self, seen: Counter[str], count: int, rounds: int) -> None:
        """Visitors who read at the same time, and who come with no pause."""

        async def one() -> None:
            async with self.visitor() as client:
                for _ in range(rounds):
                    for page in (STATUS, *random.sample(PAGES, len(PAGES))):
                        await self.ask(client, page, seen=seen)

        await asyncio.gather(*(one() for _ in range(count)))

    async def cookies(self, seen: Counter[str], count: int) -> None:
        """One address that throws each cookie away and asks for a copy each time."""
        for _ in range(count):
            async with self.visitor("127.2.0.1") as client:
                await self.ask(client, STATUS, seen=seen)
                await self.ask(client, *TOUCH, seen=seen)
        await self.other_visitor(seen, "the cookies")

    async def fill(self, seen: Counter[str]) -> list[httpx.AsyncClient]:
        """One visitor for each place of the demo, each with a copy."""
        clients: list[httpx.AsyncClient] = []
        end = time.monotonic() + FILL_SECONDS
        for _ in range(self.copies):
            client = self.visitor()
            while True:
                if not client.cookies:  # the demo gives few cookies to one address
                    await self.ask(client, STATUS, seen=seen)
                answer = await self.ask(client, *TOUCH, seen=seen)
                if answer is not None and answer.is_success:
                    break
                if time.monotonic() > end:
                    self.broken.append(f"the demo made {len(clients)} copies only")
                    await client.aclose()
                    return clients
                # The demo makes few copies in one minute. A present one must stay active.
                for held in clients:
                    await self.ask(held, ACTIVE, seen=Counter())
                await asyncio.sleep(5)
            clients.append(client)
        late = self.visitor()
        await self.ask(late, STATUS, seen=seen)
        answer = await self.ask(late, *TOUCH, seen=seen)
        if answer is not None and answer.is_success:
            self.broken.append("a visitor got a copy above the limit")
        await late.aclose()
        return clients

    async def work(self, seen: Counter[str], clients: list[httpx.AsyncClient]) -> None:
        """Each visitor with a copy reads and acts."""

        async def one(client: httpx.AsyncClient) -> None:
            leads = await self.ask(client, "leads", seen=seen)
            await self.ask(client, "alerts/ack-events", {"es_ids": self.alerts[:20]}, seen=seen)
            if leads is not None and leads.is_success and leads.json():
                lead = leads.json()[0]["id"]
                body = {"reason": "known_change", "note": "A planned change."}
                await self.ask(client, f"hunts/leads/{lead}/dismiss", body, seen=seen)
            await self.ask(client, "campaigns/1/case", {"note": "One case."}, seen=seen)
            for page in PAGES:
                await self.ask(client, page, seen=seen)

        await asyncio.gather(*(one(client) for client in clients))

    async def investigations(
        self, seen: Counter[str], clients: list[httpx.AsyncClient], count: int
    ) -> None:
        """Visitors who press Investigate at the same moment."""
        chosen = clients[:count]
        answers = await asyncio.gather(
            *(
                self.ask(client, "hunt", {"alert_id": alert}, seen=seen)
                for client, alert in zip(chosen, self.alerts[40:], strict=False)
            )
        )
        started = [
            (client, answer.json()["investigation_id"])
            for client, answer in zip(chosen, answers, strict=True)
            if answer is not None and answer.is_success
        ]
        if len(started) > limits.INVESTIGATIONS_AT_ONCE:
            self.broken.append(f"{len(started)} investigations ran at one time")
        if not started:
            self.broken.append("no investigation started")
        for client, inv_id in started:
            while True:
                answer = await self.ask(client, f"investigations/{inv_id}", seen=Counter())
                if answer is not None and answer.is_success:
                    status = answer.json()["status"]
                    if status != "investigating":
                        seen[f"ended {status}"] += 1
                        break
                await asyncio.sleep(2)

    async def large_bodies(self, seen: Counter[str], clients: list[httpx.AsyncClient]) -> None:
        """Bodies at the limit and above it, from each visitor, as fast as they go."""
        note = "x" * limits.TYPED_TEXT_CHARS
        bodies: list[Any] = [
            {"reason": "handled_outside", "note": note},
            {"reason": "handled_outside", "note": note * 2},
            {"reason": "handled_outside", "note": "y" * limits.WRITE_BODY_BYTES},
        ]

        async def one(client: httpx.AsyncClient) -> None:
            for number in range(15):
                await self.ask(client, "campaigns/1/close", bodies[number % 3], seen=seen)
                await self.ask(client, "campaigns/1/reopen", {"note": note}, seen=seen)

        await asyncio.gather(*(one(client) for client in clients))

    async def flood(self, seen: Counter[str], count: int) -> None:
        """Requests that all arrive at the same time, each with a search of its own."""

        async def one(number: int) -> None:
            async with self.visitor() as client:
                page = f"alerts?range=30d&q=source.ip:10.20.{number % 250}.{number % 200 + 1}"
                await self.ask(client, page, seen=seen)

        await asyncio.gather(*(one(number) for number in range(count)))

    async def unfinished(self, seen: Counter[str], count: int) -> None:
        """Connections that announce a body and never send it. The app stays reachable."""
        parts = urlsplit(self.url)
        cookies = []
        for _ in range(6):
            async with self.visitor("127.2.0.2") as client:
                await self.ask(client, STATUS, seen=seen)
                cookies.append("; ".join(f"{k}={v}" for k, v in client.cookies.items()))
        opened = []
        for number in range(count):
            _, writer = await asyncio.open_connection(
                parts.hostname,
                parts.port,
                local_addr=("127.0.0.1" if self.one_address else "127.2.0.2", 0),
            )
            head = (
                f"POST {API}{TOUCH[0]} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
                f"Origin: {self.url}\r\nCookie: {cookies[number % 6]}\r\n"
                "Sec-Fetch-Site: same-origin\r\nContent-Length: 30000\r\n\r\n{"
            )
            writer.write(head.encode())
            opened.append(writer)
        await self.other_visitor(seen, "the unfinished bodies")
        async with self.visitor() as client:
            health = await client.get("/healthz")
            seen[f"healthz {health.status_code}"] += 1
        for writer in opened:
            writer.close()

    async def _slow_client(
        self, seen: Counter[str], count: int, seconds: float, most: float, play: Any
    ) -> None:
        """A client with ``count`` slow connections. It keeps each one that the server does
        not end, and opens a new one in its place, so a leak piles up."""
        source = "127.0.0.1" if self.one_address else "127.2.0.3"
        end = time.monotonic() + seconds
        opened: dict[socket.socket, float] = {}
        kept: set[socket.socket] = set()
        longest, pile = 0.0, 0
        ended_before = self.counts().get("ended_by_a_limit", 0)
        app = AppConnections(self.meter.pids[0])

        async def one() -> None:
            nonlocal longest
            while time.monotonic() < end:
                line = socket.socket()
                line.setblocking(False)
                started = time.monotonic()
                try:
                    # A small buffer, so the client takes nothing on its own.
                    line.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4_096)
                    line.bind((source, 0))
                    await asyncio.wait_for(
                        asyncio.get_running_loop().sock_connect(line, self._place), 30
                    )
                    opened[line] = started
                    async for _ in play(line):
                        now = time.monotonic()
                        if now >= end:
                            break
                        if now - started > most and line not in kept:
                            kept.add(line)
                            others.append(asyncio.create_task(one()))
                    else:
                        seen["the server ended the connection"] += 1
                except (OSError, TimeoutError) as error:
                    seen[f"ended with {type(error).__name__}"] += 1
                finally:
                    longest = max(longest, time.monotonic() - started)
                    opened.pop(line, None)
                    kept.discard(line)
                    line.close()
                await asyncio.sleep(1)

        others: list[asyncio.Task[None]] = []
        if self.readable:
            others.append(asyncio.create_task(app.watch()))
        clients = [asyncio.create_task(one()) for _ in range(count)]
        while time.monotonic() < end and not self.meter.ended():
            await asyncio.sleep(min(20, max(0.1, end - time.monotonic())))
            pile = max(pile, len(kept))
            if time.monotonic() < end:
                await self.other_visitor(seen, "a slow client")
        await _stop([*clients, *others])
        ended = self.counts().get("ended_by_a_limit", 0) - ended_before
        line = {
            "longest connection of the app": round(app.longest, 1) if self.readable else None,
            "ended by a limit of the app": ended if self.readable else None,
            "longest connection of the client": round(longest, 1),
            "kept": pile,
        }
        print(json.dumps(line), flush=True)
        self._judge_life(app.longest, most, seconds)

    def _judge_life(self, longest: float, most: float, seconds: float) -> None:
        """The bound on the life of a slow connection. Only the app knows that life."""
        bound = f"a slow connection of the app stays open for {most:.0f} s at most"
        if not self.readable:
            self.not_judged.append(f"{bound}: the script cannot read the connections of the app")
        elif longest > most:
            self.broken.append(
                f"a slow connection stayed open for {longest:.0f} s, and {most:.0f} s is the limit"
            )
        elif seconds <= most:
            self.not_judged.append(f"{bound}: the attack took {seconds:.0f} s only")

    @property
    def _place(self) -> tuple[str, int]:
        parts = urlsplit(self.url)
        return parts.hostname or "", parts.port or 80

    async def slow_bodies(self, seen: Counter[str], count: int, seconds: float) -> None:
        """Bodies that send one byte each second. One half of them has no stated size."""
        cookies = []
        for _ in range(20):
            async with self.visitor("127.2.0.3") as client:
                await self.ask(client, STATUS, seen=seen)
                cookies.append("; ".join(f"{k}={v}" for k, v in client.cookies.items()))
        numbers = itertools.count()

        async def play(line: socket.socket) -> AsyncIterator[None]:
            number = next(numbers)
            chunked = number % 2 == 1
            length = "Transfer-Encoding: chunked" if chunked else "Content-Length: 30000"
            line.send(
                f"POST {API}{TOUCH[0]} HTTP/1.1\r\nHost: {urlsplit(self.url).netloc}\r\n"
                f"Origin: {self.url}\r\nCookie: {cookies[number % 20]}\r\n"
                f"Sec-Fetch-Site: same-origin\r\n{length}\r\n\r\n".encode()
            )
            while True:
                yield
                await asyncio.sleep(1)
                if _ended(line):
                    return
                line.send(b"1\r\nx\r\n" if chunked else b"x")

        await self._slow_client(seen, count, seconds, MAX_BODY_SECONDS, play)

    async def slow_readers(self, seen: Counter[str], count: int, seconds: float) -> None:
        """Connections that ask for a large file 25 times. One half of them reads nothing,
        and the other half reads one byte each second."""
        file = await self.largest_file()
        numbers = itertools.count()

        async def play(line: socket.socket) -> AsyncIterator[None]:
            reads = next(numbers) % 2 == 1
            line.send(self._get(file.path) * 25)
            while True:
                yield
                await asyncio.sleep(1)
                if _reset(line):
                    return
                if reads:
                    with contextlib.suppress(BlockingIOError):
                        line.recv(1)

        most = forwarded_seconds(file.size) if self.forwarded else MAX_ANSWER_SECONDS
        await self._slow_client(seen, count, seconds, most, play)

    # -- the attacks on the connections -------------------------------------------

    def _no_effect(self, text: str) -> None:
        """An attack that did not reach the app. A good result would then prove nothing."""
        if self.forwarded:
            self.not_judged.append(f"{text}, and the port forward can be the cause")
        else:
            self.broken.append(text)

    async def largest_file(self) -> ConsoleFile:
        """The largest script of the console, from the app and from no checkout.

        The page names its first scripts, and each script names those that it loads later.
        """
        if self.largest is not None:
            return self.largest
        sizes: dict[str, int] = {}
        async with self.visitor() as client:
            page = await client.get(CONSOLE)
            left = {path for path in _FILE_OF_PAGE.findall(page.text) if path.endswith(".js")}
            while left:
                path = left.pop()
                answer = await client.get(path)
                sizes[path] = len(answer.content) if answer.is_success else 0
                if answer.is_success:
                    folder = path.rpartition("/")[0]
                    names = {f"{folder}/{name}" for name in _FILE_OF_SCRIPT.findall(answer.text)}
                    left |= names - sizes.keys()
        path = max(sizes, key=sizes.__getitem__, default="")
        if not sizes.get(path):
            raise NoConsole(
                f"The app names no script on the page {CONSOLE} (status {page.status_code}). "
                "The phases that ask for the largest file of the console need a built console."
            )
        self.largest = ConsoleFile(path, sizes[path])
        print(json.dumps({"largest file": path, "bytes": sizes[path]}), flush=True)
        return self.largest

    def counts(self) -> dict[str, int]:
        """What the app holds at its last look, see ``door_counts``."""
        return (door_counts(self.meter.pids[0]) or {}) if self.readable else {}

    def live(self) -> int:
        return len(AppConnections(self.meter.pids[0]).live())

    async def _connect(self, source: str, buffer: int = 0) -> socket.socket:
        """A plain connection from an address. ``buffer`` keeps the system from taking much."""
        line = socket.socket()
        line.setblocking(False)
        try:
            if buffer:
                line.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
                # The parts of a real network. Those of the loopback interface have 64 KB.
                line.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1_400)
            # The system chooses the port with the connection. A plain bind looks for a port
            # that no other connection of the address has, and one address can have none left.
            line.setsockopt(socket.IPPROTO_IP, _IP_BIND_ADDRESS_NO_PORT, 1)
            line.bind(("127.0.0.1" if self.one_address else source, 0))
            async with asyncio.timeout(30):
                await asyncio.get_running_loop().sock_connect(line, self._place)
        except BaseException:
            line.close()
            raise
        return line

    def _get(self, path: str, *more: str) -> bytes:
        host = f"Host: {urlsplit(self.url).netloc}"
        return "\r\n".join([f"GET {path} HTTP/1.1", host, *more, "", ""]).encode()

    async def console(self, seen: Counter[str], attack: str) -> list[tuple[float, float]]:
        """The console page and the files that it names, for a visitor who comes now.

        Each answer must be good, and all of them must come in the time of the limit. The
        result is the start and the end of each request.
        """
        waits: list[tuple[float, float]] = []
        most = VISITOR_CONSOLE_SECONDS
        refused: list[str] = []
        started = time.monotonic()

        async def load(client: httpx.AsyncClient, path: str) -> str:
            asked = time.monotonic()
            try:
                answer = await client.get(path)
            except httpx.HTTPError as error:
                refused.append(f"{path} {type(error).__name__}")
                return ""
            finally:
                waits.append((asked, time.monotonic()))
            seen[f"console {answer.status_code}"] += 1
            if not answer.is_success:
                refused.append(f"{path} {answer.status_code}")
            return answer.text

        async with self.visitor() as client:
            # A file that finds no place gets its refusal after the wait of the app.
            client.timeout = httpx.Timeout(limits.FILE_WAIT_SECONDS + 5)
            page = await load(client, CONSOLE)
            files = sorted(set(_FILE_OF_PAGE.findall(page)))
            await asyncio.gather(*(load(client, path) for path in files))
        seconds = time.monotonic() - started
        print(json.dumps({"console of another visitor": round(seconds, 1)}), flush=True)
        if refused:
            self.broken.append(f"{attack} kept the console from another visitor: {refused}")
        elif seconds > most:
            self.broken.append(
                f"{attack} held the console of another visitor for {seconds:.0f} s, "
                f"and {most:.0f} s is the limit"
            )
        return waits

    async def _attackers(self, source: str, path: str) -> list[bytes]:
        """The requests of one address for a file, each with a cookie of its own.

        A server can give each cookie a share, so a client with one cookie proves little.
        """
        if source not in self._cookies:
            found = self._cookies[source] = []
            for _ in range(ATTACK_COOKIES):
                async with self.visitor(source) as client:
                    await self.ask(client, STATUS, seen=Counter())
                    found.append("; ".join(f"{k}={v}" for k, v in client.cookies.items()))
        return [self._get(path, f"Cookie: {cookie}") for cookie in self._cookies[source]]

    async def _take_slowly(
        self, source: str, request: bytes, bytes_each_time: int, holders: list[Holder]
    ) -> None:
        """One slow connection after the other. ``holders`` gets each one with an answer."""
        while True:
            holder: Holder | None = None
            line: socket.socket | None = None
            try:
                line = await self._connect(source, 2_304)
                line.send(request)
                while not _reset(line):
                    await asyncio.sleep(SLOW_READ_SECONDS)
                    try:
                        # A client that reads nothing looks at the bytes and leaves them.
                        if holder is None:
                            if not line.recv(len(_GOOD), socket.MSG_PEEK).startswith(_GOOD):
                                break
                            holder = Holder(time.monotonic())
                            holders.append(holder)
                        if bytes_each_time:
                            holder.taken += len(line.recv(bytes_each_time))
                    except BlockingIOError:
                        continue
            except (OSError, TimeoutError):
                await asyncio.sleep(SLOW_READ_SECONDS)
            finally:
                if holder is not None:
                    holder.ended = time.monotonic()
                if line is not None:
                    _abort(line)

    async def file_holders(
        self, seen: Counter[str], count: int, addresses: int, bytes_each_time: int
    ) -> None:
        """Clients that take a large file slowly, and hold the places of all files.

        A client that the server ends comes back at once. A visitor comes in this time.
        """
        attack = holders_title(count, addresses, bytes_each_time)
        file = await self.largest_file()
        sources = [f"127.2.2.{number + 1}" for number in range(addresses)]
        requests = [await self._attackers(source, file.path) for source in sources]
        holders: list[Holder] = []
        clients = []
        for number in range(count):
            place = number % addresses
            request = requests[place][number // addresses % ATTACK_COOKIES]
            attacker = self._take_slowly(sources[place], request, bytes_each_time, holders)
            clients.append(asyncio.create_task(attacker))
        try:
            await asyncio.sleep(ATTACK_START_SECONDS)
            if not holders:
                self._no_effect(f"{attack}: no client got a place")
            print(json.dumps({"held": self.counts()}), flush=True)
            waits = await self.console(seen, attack)
        finally:
            await _stop(clients)
        kept, most = max(
            ((holder.kept_from(*wait), holder.may_keep()) for holder in holders for wait in waits),
            key=lambda pair: pair[0] - pair[1],
            default=(0.0, 0.0),
        )
        seen["held a file"] += len(holders)
        print(json.dumps({"held a file while a visitor waited": round(max(kept, 0), 1)}))
        if kept > most:
            self.broken.append(
                f"{attack}: one kept its place for {kept:.0f} s while a visitor waited, "
                f"and {most:.0f} s is the limit"
            )
        await self._quiet()

    async def _new_connections(
        self, seen: Counter[str], name: str, path: str, pause: float, headers: tuple[str, ...]
    ) -> None:
        """A new connection for each request, again and again. The caller stops it."""
        loop = asyncio.get_running_loop()
        while True:
            result = "closed with no answer"
            with contextlib.suppress(OSError, TimeoutError):
                line = await self._connect("127.2.4.1")
                try:
                    async with asyncio.timeout(ANSWER_SECONDS):
                        await asyncio.sleep(pause)
                        await loop.sock_sendall(line, self._get(path, *headers))
                        if first := await loop.sock_recv(line, 300):
                            result = first[9:12].decode(errors="replace")
                finally:
                    line.close()
            seen[f"{name} {result}"] += 1
            # 300 calls in one minute is the limit of a cookie.
            await asyncio.sleep(0.25)

    async def all_connections(self, seen: Counter[str], count: int, more: int) -> None:
        """One client with a request at work on each connection that the server permits.

        ``more`` is the number of connections that it also opens in each second. A visitor
        opens new connections in this time, and so does the liveness check.
        """
        attack = connections_title(count, more)
        file = await self.largest_file()
        source = "127.2.3.1"
        requests = await self._attackers(source, file.path)
        cookies = []
        for _ in range(2):
            async with self.visitor("127.2.4.1") as client:
                await self.ask(client, STATUS, seen=seen)
                cookies.append("; ".join(f"{k}={v}" for k, v in client.cookies.items()))
        attackers = [
            asyncio.create_task(
                self._take_slowly(source, requests[number % len(requests)], SLOW_READ_BYTES, [])
            )
            for number in range(count)
        ]
        visitors: list[asyncio.Task[None]] = []
        held: Counter[str] = Counter()

        async def bare() -> None:
            """A connection with no request, until the server ends it."""
            with contextlib.suppress(OSError, TimeoutError):
                line = await self._connect(source)
                try:
                    await asyncio.get_running_loop().sock_recv(line, 1)
                finally:
                    line.close()

        try:
            await asyncio.sleep(ATTACK_START_SECONDS)
            for cookie in cookies:
                visitors.append(
                    asyncio.create_task(
                        self._new_connections(
                            seen, "visitor", f"{API}{ACTIVE}", LINE_SECONDS, (f"Cookie: {cookie}",)
                        )
                    )
                )
            visitors.append(
                asyncio.create_task(self._new_connections(seen, "healthz", "/healthz", 0, ()))
            )
            started = time.monotonic()
            opened = 0
            while (passed := time.monotonic() - started) < FULL_SECONDS:
                while opened < more * passed:
                    opened += 1
                    attackers.append(asyncio.create_task(bare()))
                held |= Counter(self.counts())
                await asyncio.sleep(0.1)
        finally:
            await _stop([*visitors, *attackers])
        print(json.dumps({"most held": held}), flush=True)
        if self.readable and held["connections"] < count / 2:
            self._no_effect(f"{attack}: the app held {held['connections']} connections at most")
        self.broken += connection_faults(attack, seen)
        await self._quiet()

    async def _quiet(self) -> None:
        """Wait until the app let go of an attack, so the next one starts with free places."""
        end = time.monotonic() + limits.HEAD_SECONDS
        while time.monotonic() < end:
            counts = self.counts()
            if not counts.get("files") and not counts.get("files_waiting"):
                return
            await asyncio.sleep(0.25)

    async def gone_clients(self, seen: Counter[str], count: int) -> None:
        """Clients that take most of a large file and are then gone.

        One half of them closes its side of the connection first. The other half sends a
        second request on the connection. The server watches neither of them for an end.
        """
        attack = f"{count} gone clients"
        file = await self.largest_file()
        most = file.size * 9 // 10
        sources = [f"127.2.1.{number + 1}" for number in range(3)]
        requests = [await self._attackers(source, file.path) for source in sources]
        loop = asyncio.get_running_loop()

        async def one(number: int) -> socket.socket | None:
            line = await self._connect(sources[number % 3], 4_096)
            request = requests[number % 3][number // 3 % ATTACK_COOKIES]
            closes = number % 2 == 0
            try:
                async with asyncio.timeout(60):
                    await loop.sock_sendall(line, request if closes else request * 2)
                    first = await loop.sock_recv(line, 300)
                    if not first.startswith(_GOOD):
                        raise ConnectionRefusedError
                    taken = len(first)
                    if closes:
                        line.shutdown(socket.SHUT_WR)
                    while taken < most:
                        part = await loop.sock_recv(line, min(65_536, most - taken))
                        if not part:
                            break
                        taken += len(part)
            except (OSError, TimeoutError):
                taken = 0
            if taken < most:
                seen["did not get the file"] += 1
                line.close()
                return None
            seen["took most of the file"] += 1
            return line

        lines = await asyncio.gather(*(one(number) for number in range(count)))
        await asyncio.sleep(COUNTS_LATE_SECONDS)
        before = self.counts()
        for line in lines:
            if line is not None:
                _abort(line)
        if None in lines:
            # With fewer clients, a good result would prove nothing.
            self._no_effect(f"{attack}: {lines.count(None)} of them did not get the file")
        await self._judge_gone(attack, before)
        await self.console(seen, attack)

    async def _judge_gone(self, attack: str, before: dict[str, int]) -> None:
        """The bound on the time until the app gives the places of gone clients back."""
        most_seconds = GONE_CLIENT_SECONDS
        if not self.readable:
            self.not_judged.append(
                f"{attack} give their places back: the script cannot read the counts of the app"
            )
            await asyncio.sleep(most_seconds)
        started = time.monotonic()
        while left := self._left_by_gone(self.counts()) if self.readable else {}:
            if time.monotonic() - started > most_seconds + COUNTS_LATE_SECONDS:
                self.broken.append(
                    f"{attack} kept their places for more than {most_seconds:.0f} s: {left}"
                )
                break
            await asyncio.sleep(0.25)
        waited = round(time.monotonic() - started, 1)
        print(json.dumps({"held before": before, "held after": left, "seconds": waited}))

    def _left_by_gone(self, counts: dict[str, int]) -> dict[str, int]:
        """What the app holds for no client. Other visitors can have a connection open."""
        if not counts:
            return {"no counts of the app": 1}
        left = {
            "connections": counts["connections"] - self.live(),
            "requests": counts["requests"],
            "files": counts["files"],
        }
        return {name: number for name, number in left.items() if number > 0}

    async def other_visitor(self, seen: Counter[str], attack: str) -> None:
        """The pages of a visitor who comes during an attack. The demo must serve each one."""
        slowest = 0.0
        size = next(self._sizes)
        async with self.visitor() as client:
            for page in (STATUS, f"notifications?limit={size}", f"needs-you/items?limit={size}"):
                started = time.monotonic()
                answer = await self.ask(client, page, seen=seen)
                slowest = max(slowest, time.monotonic() - started)
                if answer is None or not answer.is_success:
                    self.broken.append(f"{attack} kept {page} from another visitor")
        print(json.dumps({"slowest page of another visitor": round(slowest, 2)}), flush=True)

    async def slow_reads(self, seen: Counter[str], count: int) -> None:
        """One visitor who keeps ``count`` costly reads open at the same time."""
        addresses = "&".join(f"ip=10.20.0.{number}" for number in range(1, 200))
        stop = False

        async with self.visitor() as client:
            await self.ask(client, STATUS, seen=seen)

            async def one() -> None:
                while not stop:
                    answer = await self.ask(client, f"hosts/last-events?{addresses}", seen=seen)
                    if answer is None or not answer.is_success:
                        await asyncio.sleep(1)

            readers = [asyncio.create_task(one()) for _ in range(count)]
            await asyncio.sleep(2)
            await self.other_visitor(seen, "the slow reads")
            stop = True
            await asyncio.gather(*readers)

    async def filters(
        self, seen: Counter[str], count: int, writer: httpx.AsyncClient | None
    ) -> None:
        """Many combinations of the filters of one page, from readers and from a copy."""
        ways = [
            "&".join(f"{k}={v}" for k, v in zip(FILTERS, row, strict=True) if v)
            for row in itertools.product(*FILTERS.values())
        ]
        for start in range(0, count, 250):
            async with self.visitor() as client:
                await self.ask(client, STATUS, seen=seen)
                for number, way in enumerate(ways[start : min(start + 250, count)]):
                    path = f"investigations?limit=1&{way}"
                    await self.ask(client, path, seen=seen)
                    if writer is not None and number % 5 == 0:
                        await self.ask(writer, path, seen=seen)


async def play(load: Load, args: argparse.Namespace, clients: list[httpx.AsyncClient]) -> None:
    """The phases that the caller selected. ``clients`` gets the visitors with a copy."""
    ended = time.monotonic() + args.minutes * 60

    async def fill(seen: Counter[str]) -> None:
        clients.extend(await load.fill(seen))

    phases: tuple[tuple[str, str, Any], ...] = (
        ("readers", f"{args.readers} readers", lambda s: load.readers(s, args.readers, 2)),
        ("fill", f"fill {args.copies} copies", fill),
        ("work", "each copy works", lambda s: load.work(s, clients)),
        (
            "investigations",
            "10 investigations at once",
            lambda s: load.investigations(s, clients, 10),
        ),
        (
            "cookies",
            f"one client, {args.cookies} cookies",
            lambda s: load.cookies(s, args.cookies),
        ),
        ("bodies", "largest bodies", lambda s: load.large_bodies(s, clients)),
        ("flood", "flood, 400 searches", lambda s: load.flood(s, 400)),
        ("unfinished", "270 unfinished bodies", lambda s: load.unfinished(s, 270)),
        (
            "slow",
            f"{args.slow} bodies, 1 byte each second",
            lambda s: load.slow_bodies(s, args.slow, args.slow_seconds),
        ),
        (
            "slow",
            f"{args.slow} clients that take no file",
            lambda s: load.slow_readers(s, args.slow, args.slow_seconds),
        ),
        ("reads", "one client, 60 slow reads", lambda s: load.slow_reads(s, 60)),
        (
            "filters",
            f"{args.filters} filter combinations",
            lambda s: load.filters(s, args.filters, clients[0] if clients else None),
        ),
    )
    for name, title, work in phases:
        if name in args.phases:
            await load.phase(title, work)
    turn = 0
    while "mixed" in args.phases and time.monotonic() < ended:
        turn += 1
        await load.phase(f"mixed load {turn}", lambda s: mixed(load, s, clients))
    if not args.phases.isdisjoint(ATTACKS):
        # What the phases above left behind is no result of an attack.
        load.broken += await left_open(load)
    if "connections" in args.phases:
        for more in (0, 100):
            await load.phase(
                connections_title(limits.CONNECTIONS, more),
                functools.partial(load.all_connections, count=limits.CONNECTIONS, more=more),
            )
    if "holders" in args.phases:
        for addresses, each_time in itertools.product(
            (1,) if load.one_address else (1, 3), (SLOW_READ_BYTES, 0)
        ):
            await load.phase(
                holders_title(args.holders, addresses, each_time),
                functools.partial(
                    load.file_holders,
                    count=args.holders,
                    addresses=addresses,
                    bytes_each_time=each_time,
                ),
            )
    if "gone" in args.phases:
        await load.phase(f"{args.gone} gone clients", lambda s: load.gone_clients(s, args.gone))


async def run(args: argparse.Namespace) -> int:
    host = urlsplit(args.url).hostname or ""
    if not ipaddress.ip_address(host).is_loopback:
        print("The script loads a loopback address only.", file=sys.stderr)
        return 2
    fixtures = json.loads((_ROOT / "soc_ai/demo/fixtures.json").read_text(encoding="utf-8"))
    meter = Meter([int(pid) for pid in args.pids.split(",")])
    load = Load(
        args.url.rstrip("/"),
        meter,
        args.copies,
        [a["_id"] for a in fixtures["alerts"]],
        one_address=args.one_address,
        forwarded=args.forwarded,
    )
    print(json.dumps({"phase": "start", "mb_end": round(meter.megabytes())}), flush=True)
    watch = asyncio.create_task(meter.watch())
    states: Counter[str] = Counter()
    clients: list[httpx.AsyncClient] = []
    keep = asyncio.create_task(load.keep(clients))
    phase = load.phase
    try:
        if not args.phases.isdisjoint(NEED_CONSOLE):
            await load.largest_file()  # now, and not after 10 minutes of other phases
        await phase("first visit, 1 visitor", load.first_visit)
        await play(load, args, clients)
        states = Counter([await load.state(client) for client in clients])
        if states["active"] < len(clients):
            load.broken.append(f"an active copy ended: {dict(states)}")
        await asyncio.sleep(5)
        await phase("after the load", load.first_visit)
        load.broken += await left_open(load)
    except NoConsole as error:
        print(error, file=sys.stderr)
        return 2
    except (OSError, httpx.HTTPError):
        if not meter.ended():
            raise
        load.broken.append("a process ended")
    finally:
        watch.cancel()
        keep.cancel()
        for client in clients:
            await client.aclose()
    group, peak, kills = meter.group, meter.group.peak(), meter.group.kills()
    load.broken += memory_faults(
        meter.most_own,
        group.most_own,
        kills,
        max_own=args.max_mb,
        max_group=args.max_group_mb,
        sockets=group.most_sockets,
    )
    print(
        json.dumps(
            {
                "highest_mb": round(meter.most),
                "highest_own_mb": round(meter.most_own),
                "group_own_mb": round(group.most_own) if group.limit else None,
                "sockets_mb": round(group.most_sockets) if group.limit else None,
                "group_peak_mb": None if peak is None else round(peak),
                "group_limit_mb": None if peak is None else round(group.limit or 0),
                "oom_kills": kills,
                "copies": dict(states),
                "setup": {"one_address": args.one_address, "forwarded": args.forwarded},
                "broken": sorted(set(load.broken)),
                "not_judged": sorted(set(load.not_judged)),
                "cannot_hold": list(CANNOT_HOLD) if args.one_address else [],
            }
        )
    )
    return 1 if load.broken else 0


async def left_open(load: Load) -> list[str]:
    """The requests that the app still holds after the load. Each count must be zero."""
    pid = load.meter.pids[0]
    if not load.readable:
        load.not_judged.append(
            "the app holds no request after the load: the script cannot read its counts"
        )
        return []
    # With a forward, the app can wait for a client that is gone as for a slow one.
    size = load.largest.size if load.largest is not None else 0
    most = forwarded_seconds(size) if load.forwarded else limits.HEAD_SECONDS + 10
    end = time.monotonic() + most
    while True:
        counts = door_counts(pid)
        if counts is None:
            return ["the app has no limit for its connections, see DemoProtocol"]
        # The counts of requests. A connection of a browser can be idle.
        left = {name: counts.get(name, 0) for name in ("requests", "held", "files", "bodies")}
        if not any(left.values()):
            print(json.dumps({"counts at the end": counts}), flush=True)
            return []
        if time.monotonic() > end:
            return [f"the app still holds requests after the load: {left}"]
        await asyncio.sleep(1)


def connection_faults(attack: str, seen: Counter[str]) -> list[str]:
    """What the new connections of the visitor and of the liveness check did not get."""
    faults = []
    for name, good in (("visitor", None), ("healthz", "healthz 200")):
        all_of_it = sum(number for key, number in seen.items() if key.startswith(f"{name} "))
        # A refusal is an answer for a visitor. The liveness check has one good answer.
        bad = seen[f"{name} closed with no answer"] if good is None else all_of_it - seen[good]
        if bad or not all_of_it:
            faults.append(f"{attack}: {bad} of {all_of_it} connections of {name} got no answer")
    return faults


def memory_faults(
    own: float,
    group: float,
    kills: int | None,
    *,
    max_own: float,
    max_group: float,
    sockets: float = 0,
) -> list[str]:
    """The limits of the memory that did not hold. The group is 0 when it has no limit."""
    faults = []
    if own > max_own:
        faults.append(f"the memory without the pages of files reached {own:.0f} MB")
    if group > max_group:
        faults.append(f"the control group without the pages of files reached {group:.0f} MB")
    if sockets > MAX_SOCKET_MB:
        faults.append(f"the buffers of the sockets reached {sockets:.0f} MB")
    if kills:
        faults.append(f"the system ended {kills} processes for lack of memory")
    return faults


async def mixed(load: Load, seen: Counter[str], clients: list[httpx.AsyncClient]) -> None:
    """Readers, visitors who act, investigations, and an abuser at the same time."""
    await asyncio.gather(
        load.readers(seen, 6, 1),
        load.work(seen, clients[:10]),
        load.investigations(seen, clients[-10:], 10),
        load.cookies(seen, 20),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    parser.add_argument("--url", required=True, help="the address of the demo, on loopback")
    parser.add_argument("--pids", required=True, help="the ids of the app and of the grid")
    parser.add_argument(
        "--copies",
        type=int,
        default=limits.HOSTED_COPIES,
        help="the value of SOC_AI_DEMO_COPIES of the demo",
    )
    parser.add_argument(
        "--one-address",
        action="store_true",
        help="all visitors share one address, as behind a published port of a container",
    )
    parser.add_argument(
        "--forwarded",
        action="store_true",
        help="the port forward of a container takes answers for a client that takes none",
    )
    parser.add_argument(
        "--phases",
        type=chosen_phases,
        default=frozenset(PHASES),
        help=f"the phases to play, with commas between them: {', '.join(PHASES)}",
    )
    parser.add_argument("--readers", type=int, default=20)
    parser.add_argument("--cookies", type=int, default=500)
    parser.add_argument("--filters", type=int, default=3000, help="at most 6144")
    parser.add_argument("--slow", type=int, default=400, help="the connections of a slow client")
    parser.add_argument(
        "--slow-seconds", type=float, default=200, help="the time of each of its two attacks"
    )
    parser.add_argument(
        "--holders", type=int, default=limits.FILES_HELD, help="the clients that hold a file"
    )
    parser.add_argument(
        "--gone", type=int, default=limits.FILES_HELD, help="the clients that are gone"
    )
    parser.add_argument("--minutes", type=float, default=0, help="keep a mixed load this long")
    parser.add_argument(
        "--max-mb",
        type=float,
        default=MAX_OWN_MB,
        help="the highest memory of the two processes, without the pages of files",
    )
    parser.add_argument(
        "--max-group-mb",
        type=float,
        default=MAX_GROUP_MB,
        help="the same for the control group, when it has a memory limit",
    )
    args = parser.parse_args()
    # A slow client keeps each connection that the demo does not end.
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    raise SystemExit(asyncio.run(run(args)))


if __name__ == "__main__":
    main()
