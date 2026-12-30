"""A clock that a test moves, for a deadline that must fire at a known step.

A short real deadline measures the machine. On a busy CPU it fires before the
work that must come first. With :func:`pass_time` the double that hangs moves the
clock of its event loop past the deadline, so the deadline fires at that step.
"""

from __future__ import annotations

import asyncio


def pass_time(seconds: float) -> None:
    """Move the clock of the running event loop forward by ``seconds``.

    Each timer that is due by the new time fires at the next step of the loop. A
    timer that starts after the call counts from the new time. ``time.monotonic``
    does not move. The loop belongs to one test, so nothing puts the clock back.
    Do not call this on the loop of a whole app: its background jobs would start.
    """
    loop = asyncio.get_running_loop()
    clock = loop.time
    loop.time = lambda: clock() + seconds  # type: ignore[method-assign]
