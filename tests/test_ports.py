"""tests/ports.py gives each caller on the machine its own block of ports."""

from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

from tests.ports import SIZE, port_block

REPO = Path(__file__).resolve().parent.parent
HOLD = """
from tests.ports import port_block
with port_block() as base:
    print(base, flush=True)
    input()
"""


def test_another_process_gets_another_block() -> None:
    """Two runs of the suite on one machine have the same worker names."""
    with (
        port_block() as mine,
        subprocess.Popen(
            [sys.executable, "-c", HOLD],
            cwd=REPO,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as other,
    ):
        assert other.stdout is not None
        theirs = int(other.stdout.readline())
        with port_block() as third:
            bases = sorted([mine, theirs, third])
        other.communicate("\n")
    assert other.returncode == 0
    assert bases[1] - bases[0] > SIZE
    assert bases[2] - bases[1] > SIZE


def test_a_block_with_a_listener_is_skipped() -> None:
    """A server of another program does not hold the guard."""
    with port_block() as base:
        listener = socket.create_server(("127.0.0.1", base + SIZE - 1))
    # The guard is free again, and the last port of the block is not.
    with listener, port_block() as other:
        assert other != base


def test_a_server_can_bind_each_port_of_the_block() -> None:
    with port_block() as base:
        for port in range(base, base + SIZE):
            with socket.create_server(("127.0.0.1", port)):
                pass
