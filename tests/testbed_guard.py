"""End the processes of a test copy when the test session is gone.

``start.sh`` puts each process of a copy into its own session, so a copy outlives a
test session that is killed: no fixture reaches its ``stop`` then. One time, the feed of
``--night`` and its two servers stayed up for 32 hours.

This file is also a program. Each pytest process starts it one time, in a session of its
own, and holds the write end of its standard input. The kernel closes that end when the
pytest process ends for any reason. The program then ends each process that is left. It
knows them by the folder of their copy, which only one test has, or by pid and start time.
"""

from __future__ import annotations

import atexit
import functools
import os
import signal
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

GRACE_S = 10.0  # the time that a process has to end by itself
LIMIT_S = 60.0


def guard_tree(tree: Path) -> None:
    """End each process that a file of ``tree`` starts, at the latest with this session."""
    _tell(f"tree {tree}")


def guard_process(pid: int) -> None:
    """End this process at the latest with this session."""
    _tell(f"pid {pid} {_start_time(pid)}")


def _tell(line: str) -> None:
    pipe = _program().stdin
    assert pipe is not None
    pipe.write(f"{line}\n".encode())
    pipe.flush()


@functools.cache
def _program() -> subprocess.Popen[bytes]:
    program = subprocess.Popen(
        [sys.executable, "-I", "-S", __file__],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd="/",
        start_new_session=True,  # a signal to the group of pytest must not end it
    )
    atexit.register(_finish, program)
    return program


def _finish(program: subprocess.Popen[bytes]) -> None:
    assert program.stdin is not None
    program.stdin.close()
    with suppress(subprocess.TimeoutExpired):
        program.wait(timeout=LIMIT_S)


# --- the program --------------------------------------------------------------


def _start_time(pid: int) -> str:
    """The start time of a process, or an empty text when it is gone."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    except OSError:
        return ""
    return "" if fields[0] == "Z" else fields[19]


def _left(trees: set[str], pids: set[tuple[int, str]]) -> set[int]:
    found = {pid for pid, started in pids if started and _start_time(pid) == started}
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        with suppress(OSError):  # the process ended, or it belongs to another user
            words = path.read_bytes().decode(errors="replace").split("\0")
            if any(word.startswith(tree) for word in words for tree in trees):
                found.add(int(path.parent.name))
    return found - {os.getpid()}


def main() -> None:
    trees: set[str] = set()
    pids: set[tuple[int, str]] = set()
    for line in sys.stdin:  # until the pytest process is gone
        kind, _, rest = line.rstrip("\n").partition(" ")
        if kind == "tree":
            trees.add(f"{rest}/")
        else:
            pid, _, started = rest.partition(" ")
            pids.add((int(pid), started))
    began = time.monotonic()
    # A start that goes on alone can launch one more process, so one empty look is not enough.
    empty = 0
    while empty < 2 and time.monotonic() - began < LIMIT_S:
        left = _left(trees, pids)
        empty = 0 if left else empty + 1
        late = time.monotonic() - began > GRACE_S
        for pid in left:
            with suppress(OSError):
                os.kill(pid, signal.SIGKILL if late else signal.SIGTERM)
        time.sleep(0.2)


if __name__ == "__main__":
    main()
