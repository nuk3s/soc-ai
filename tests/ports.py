"""Ports for a test that starts a server in another process.

Such a test must know the port before the server binds it. A port that a test
probes and closes is free for each other process on the machine too, so two
runs of the suite can pick the same one. ``port_block`` holds a guard port for
as long as the test uses the block, and each other caller skips a held block.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager

import pytest

# Below 32768, where Linux starts to pick the local port of a connection.
FIRST, LAST = 30300, 32700
SIZE = 3
STEP = SIZE + 1  # the guard port and the block


@contextmanager
def port_block() -> Iterator[int]:
    """The first of three free ports in a row, which no other caller gets meanwhile."""
    for guard_port in range(FIRST, LAST, STEP):
        with socket.socket() as guard:
            try:
                # Without SO_REUSEADDR, one process at a time can bind the guard.
                guard.bind(("127.0.0.1", guard_port))
                for port in range(guard_port + 1, guard_port + STEP):
                    _probe(port)
            except OSError:
                continue
            yield guard_port + 1
            return
    pytest.fail(f"no {SIZE} free ports in a row from {FIRST} to {LAST}")


def _probe(port: int) -> None:
    with socket.socket() as probe:
        # Without this option a port that closed a moment ago looks busy.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
