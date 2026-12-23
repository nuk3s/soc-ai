"""Serve soc-ai for scripts/testbed/start.sh, with a guard on each way out.

Run: .venv/bin/python scripts/testbed/local_app.py --port N --outbound-log FILE

The settings do not hold a copy on this machine. An admin seat can save another
grid address, and the Elasticsearch client reads no proxy setting. So this module
puts a guard below the settings, and then it starts the app.

The guard is an audit hook of Python. The interpreter calls it before each
connection, each datagram, each name lookup and each new process, and no code can
remove it. It sees:
  - an address that is not a loopback address
  - a lookup of a name other than localhost, because the lookup itself is traffic
  - a reverse lookup of an address of another machine, for the same reason
  - a new process, because the guard does not hold in a program such as ssh

The guard has two modes. The offline mode is the default:
  --offline     refuse each of these attempts. The guard also writes one BLOCKED
                line to the log of the app, because the console shows only a
                connection that failed.
  --no-offline  let the attempt go on, so the settings of the product decide.

Both modes write one line for each attempt to the file of --outbound-log::

    2026-12-22T21:04:05.678Z refused socket.connect host=192.0.2.53 port=9200 at=soc_ai/x.py:12

The line holds the host or the address, and never a URL, a header or a body.
``at`` is the line of soc_ai that made the attempt. It is ``-`` for a name lookup
of asyncio, because that lookup is in another thread. One request can give more
than one line: the lookup of the name, and then each address that it tries.

uvloop opens its sockets in C with no audit event. So the app runs on the event
loop of the standard library here, and an import of uvloop fails.

The interpreter does not audit two ways out, so this module puts a wrapper around
each one. The wrapper raises an event, and then the guard decides:
  - A socket method that gets a name looks the name up in C.
  - The spawn method and the forkserver method of multiprocessing start a process with
    fork_exec. A process of the fork method keeps the guard.

A socket or a process that a C extension opens by itself gives no event, so the
guard does not see it.
"""

from __future__ import annotations

import _posixsubprocess
import argparse
import contextlib
import errno
import functools
import ipaddress
import os
import re
import socket
import subprocess  # noqa: F401  # before the wrapper around fork_exec
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from typing import Any

REFUSAL = "the testbed reaches only this machine"
_LOOKUPS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"}
_SENDS = {"socket.connect", "socket.sendto", "socket.sendmsg"}
_FORK_EXEC = "_posixsubprocess.fork_exec"  # the interpreter has no event for it
_PROCESSES = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", _FORK_EXEC}
# The socket methods that take an address, and the position of that address.
_NAME_METHODS = {"connect": 0, "connect_ex": 0, "bind": 0, "sendto": -1, "sendmsg": 3}
# A value of another form can hold a query string or a secret, so it stays out.
_HOST = re.compile(r"[\w.:%-]{1,255}")
_PROGRAM = re.compile(r"[\w./+-]{1,255}")
_PACKAGE = f"{os.sep}soc_ai{os.sep}"


def _text(host: Any) -> str:
    return (
        bytes(host).decode("ascii", "replace") if isinstance(host, bytes | bytearray) else str(host)
    )


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def is_local(host: Any) -> bool:
    """True when ``host`` is a loopback address or localhost."""
    host = _text(host)
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _raises_a_lookup(method: Any, position: int) -> Any:
    """``method`` of a socket, with the event of a lookup before a lookup in C."""

    @functools.wraps(method)
    def wrapper(self: socket.socket, *args: Any) -> Any:
        given = args[position] if len(args) > max(position, 0) else None
        # A Unix socket has a path as its address.
        address = given if isinstance(given, tuple) and len(given) > 1 else ("", 0)
        host = _text(address[0])
        # C looks up no name for an empty host, for <broadcast> or for an address.
        if host not in ("", "<broadcast>") and not _is_address(host):
            sys.audit("socket.getaddrinfo", host, address[1], self.family, self.type, self.proto)
        return method(self, *args)

    return wrapper


def outside(event: str, args: tuple[Any, ...]) -> tuple[Any, Any] | None:
    """The host and the port of an attempt to leave this machine, or None."""
    if event in _SENDS or event == "socket.getnameinfo":
        address = args[0] if event == "socket.getnameinfo" else args[1]
        # A Unix socket has a path as its address. A connected socket has None.
        if isinstance(address, tuple) and address and not is_local(address[0]):
            return address[0], address[1] if len(address) > 1 else None
    elif event in _LOOKUPS and args[0] is not None and not is_local(args[0]):
        # No host means an address of this machine.
        return args[0], args[1] if event == "socket.getaddrinfo" else None
    return None


def _call_site() -> str:
    """The nearest line of soc_ai on the stack, or ``-``."""
    frame: FrameType | None = sys._getframe(1)
    while frame is not None:
        name = frame.f_code.co_filename
        if _PACKAGE in name:
            return f"soc_ai/{name.rpartition(_PACKAGE)[2]}:{frame.f_lineno}"
        frame = frame.f_back
    return "-"


def make_guard(*, offline: bool, log: int | None) -> Callable[[str, tuple[Any, ...]], None]:
    """The audit hook. An exception from it stops the audited call.

    ``log`` is an open file descriptor. A write to it never stops the refusal.
    """

    def note(event: str, target: str) -> None:
        if log is not None:
            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
            word = "refused" if offline else "allowed"
            with contextlib.suppress(OSError):
                os.write(log, f"{now}Z {word} {event} {target} at={_call_site()}\n".encode())

    def guard(event: str, args: tuple[Any, ...]) -> None:
        found = outside(event, args)
        if found is not None:
            host = _text(found[0])
            host = host if _HOST.fullmatch(host) else "invalid"
            port = "-" if found[1] is None else _text(found[1])
            port = port if re.fullmatch(r"-|\w{1,32}", port) else "invalid"
            note(event, f"host={host} port={port}")
            if offline:
                _blocked(event, host)
                if event in _SENDS:
                    raise PermissionError(errno.EPERM, REFUSAL)
                raise socket.gaierror(socket.EAI_NONAME, REFUSAL)
        elif event in _PROCESSES:
            # The first word only, because an argument can hold a secret. The first
            # word of a shell line can be a variable with its value.
            word = "sh" if event == "os.system" else (_text(args[0]).split() or ["-"])[0]
            program = word if _PROGRAM.fullmatch(word) else "invalid"
            note(event, f"program={program}")
            if offline:
                _blocked(event, program)
                raise PermissionError(errno.EPERM, REFUSAL)

    return guard


def _blocked(event: str, target: str) -> None:
    print(f"BLOCKED: {event} {target!r}, because {REFUSAL}.", file=sys.stderr, flush=True)


def _guarded_methods() -> None:
    """Raise an event for the lookups and the processes that have none."""
    for name, position in _NAME_METHODS.items():
        setattr(socket.socket, name, _raises_a_lookup(getattr(socket.socket, name), position))
    # The import of subprocess above took the first form, and it has its own event.
    start = _posixsubprocess.fork_exec

    def fork_exec(args: Any, programs: Any, *rest: Any) -> int:
        sys.audit(_FORK_EXEC, programs[0])
        return start(args, programs, *rest)

    _posixsubprocess.fork_exec = fork_exec


def install(*, offline: bool = True, log: Path | None = None) -> None:
    sys.modules["uvloop"] = None  # type: ignore[assignment]  # an import of it now fails
    # A reused copy adds to the lines of its earlier start.
    handle = None if log is None else os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    _guarded_methods()
    sys.addaudithook(make_guard(offline=offline, log=handle))


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve soc-ai on 127.0.0.1 for the testbed.")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument(
        "--offline",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="refuse each attempt to leave this machine. This is the default.",
    )
    parser.add_argument("--outbound-log", type=Path, default=None, metavar="FILE")
    args = parser.parse_args()
    install(offline=args.offline, log=args.outbound_log)
    import uvicorn  # the guard is in place before the app loads

    uvicorn.run(
        "soc_ai.main:app",
        host="127.0.0.1",
        port=args.port,
        loop="asyncio",
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
