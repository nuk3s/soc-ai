"""The second stop for egress in the interactive demo: one audit hook of the process.

:mod:`soc_ai.demo.guard` refuses a client that asks first. This hook refuses a
client that nobody taught to ask. Python raises an audit event before a socket
connects, before a name lookup, and before a new process starts. The hook lets
one address through, the fake grid on a loopback address, and refuses the rest.

Python has no call that removes an audit hook, so the hook stays for the life of
the process. :func:`install` arms it and :func:`release` disarms it. Only the
demo with private copies arms it. A real deployment never adds the hook.

Python raises no event for one way to start a process: ``multiprocessing`` calls
``_posixsubprocess.fork_exec`` for its start methods ``spawn`` and ``forkserver``.
:func:`install` puts a check in front of that function, and :func:`release` takes it away.

The hook sees the connections of the asyncio event loop. It does not see those
of uvloop, so the start of the demo refuses uvloop.
"""

from __future__ import annotations

import _posixsubprocess
import ipaddress
import logging
import sys
from collections import Counter
from typing import Any

from soc_ai.demo.guard import DemoEgressBlocked

_LOGGER = logging.getLogger(__name__)

# The number of different targets that the two records hold.
_RECORDED = 100
_TARGET_CHARS = 200

# Each event that starts a process or replaces this one.
_PROCESS_EVENTS = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.forkpty",
        "pty.spawn",
    }
)
# Each event that can ask a name server.
_LOOKUP_EVENTS = frozenset(
    {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"}
)
# Each event that names a peer. ``args`` is the socket and the address.
_SEND_EVENTS = frozenset({"socket.connect", "socket.sendto", "socket.sendmsg"})


class EgressRefused(DemoEgressBlocked, PermissionError):
    """The hook refused a connection, a name lookup, or a new process.

    It is a ``PermissionError`` too, so an HTTP client reports a failed
    connection, as it does for a host that does not answer.
    """


_allowed: frozenset[tuple[str, int]] | None = None
_added = False
_fork_exec = _posixsubprocess.fork_exec
# What the hook let through and what it refused, for the tests of the demo.
seen: Counter[str] = Counter()
refused: Counter[str] = Counter()


def _is_address(host: Any) -> bool:
    text = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _note(record: Counter[str], line: str) -> None:
    if line in record or len(record) < _RECORDED:
        record[line] += 1


def _refuse(event: str, target: str) -> None:
    line = f"{event} {target[:_TARGET_CHARS]}"
    first = line not in refused
    _note(refused, line)
    if first and len(refused) < _RECORDED:
        _LOGGER.warning("demo: refused %s", line)
    raise EgressRefused(line)


def _hook(event: str, args: tuple[Any, ...]) -> None:
    allowed = _allowed
    if allowed is None:
        return
    if event in _SEND_EVENTS:
        address = args[1]
        if address is None:  # a sendmsg on a socket that is connected
            return
        peer = address[:2] if isinstance(address, tuple) else address
        if peer in allowed:
            _note(seen, f"{peer[0]}:{peer[1]}")
            return
        _refuse(event, repr(peer))
    elif event in _LOOKUP_EVENTS:
        host = args[0][0] if event == "socket.getnameinfo" else args[0]
        # An address needs no name server. No host names the own machine. A
        # reverse lookup asks a name server for an address.
        reverse = event in ("socket.gethostbyaddr", "socket.getnameinfo")
        if not reverse and (host is None or _is_address(host)):
            return
        _refuse(event, repr(host))
    elif event in _PROCESS_EVENTS:
        _refuse(event, repr(args[0]) if args else "")


def _refuse_fork_exec(*args: Any) -> int:
    if _allowed is None:  # another thread took the function before the release
        return _fork_exec(*args)
    _refuse("_posixsubprocess.fork_exec", repr(args[0]) if args else "")
    raise AssertionError  # not reached, because _refuse always raises


def install(host: str, port: int) -> None:
    """Arm the hook. Only ``host`` and ``port`` stay reachable from this process."""
    global _allowed, _added  # noqa: PLW0603 - one hook for each process
    seen.clear()
    refused.clear()
    _allowed = frozenset({(host, port)})
    _posixsubprocess.fork_exec = _refuse_fork_exec
    if not _added:
        sys.addaudithook(_hook)
        _added = True


def release() -> None:
    """Disarm the hook at the shutdown of the app."""
    global _allowed  # noqa: PLW0603 - one hook for each process
    _allowed = None
    _posixsubprocess.fork_exec = _fork_exec


def is_armed() -> bool:
    return _allowed is not None


__all__ = ["EgressRefused", "install", "is_armed", "refused", "release", "seen"]
