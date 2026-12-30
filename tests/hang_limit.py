"""Keep the time limit of a test active until the test is over.

``pytest-timeout`` with the ``signal`` method fails a stuck test inside its
worker, so the worker lives and the session goes on. The ``thread`` method calls
``os._exit``, and pytest-xdist with ``--dist loadfile`` gives the rest of the
queue of a dead worker to nobody.

The ``signal`` method alone has a hole. It fires once, and it stops at the first
exception of the test. The cleanup that follows then has no limit. A request
that hangs inside ``with TestClient(app)`` shows it: the alarm ends the request,
and the exit of the ``with`` block waits for the same request with no end.

This plugin replaces the timer of that method. The alarm repeats until the test
is over, and it raises only inside the setup, the call, or the teardown, where
pytest turns the exception into a failure of the test. ``addopts`` in
``pyproject.toml`` loads the plugin and sets the limit.
"""

from __future__ import annotations

import signal
import threading
from collections.abc import Generator
from types import FrameType
from typing import Any

import pytest
import pytest_timeout

# The wait before the next alarm, once the limit has passed.
REPEAT_SECONDS = 30.0
# The wait after an alarm that arrives between two phases of a test.
BETWEEN_PHASES_SECONDS = 0.5

_OWN_TIMER = pytest.StashKey[bool]()
_state = {"in_phase": False}


@pytest.hookimpl(tryfirst=True)
def pytest_timeout_set_timer(item: pytest.Item, settings: Any) -> bool | None:
    if settings.method != "signal" or settings.func_only:
        return None
    if threading.current_thread() is not threading.main_thread():
        return None
    repeat = min(REPEAT_SECONDS, settings.timeout)

    def handler(signum: int, frame: FrameType | None) -> None:
        __tracebackhide__ = True
        if not _state["in_phase"]:
            signal.setitimer(signal.ITIMER_REAL, BETWEEN_PHASES_SECONDS)
            return
        signal.setitimer(signal.ITIMER_REAL, repeat)
        # Writes the stack of each other thread, then fails the test.
        pytest_timeout.timeout_sigalrm(item, settings)

    item.stash[_OWN_TIMER] = True
    signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, settings.timeout)
    return True


@pytest.hookimpl(tryfirst=True)
def pytest_timeout_cancel_timer(item: pytest.Item) -> bool | None:
    """Keep the timer when pytest-timeout asks for its end after an exception."""
    if not item.stash.get(_OWN_TIMER, False) or item.config.getoption("usepdb"):
        return None
    return True


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item) -> Generator[None, object, object]:
    try:
        return (yield)
    finally:
        if item.stash.get(_OWN_TIMER, False):
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)


def _phase() -> Generator[None, object, object]:
    _state["in_phase"] = True
    try:
        return (yield)
    finally:
        _state["in_phase"] = False


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_setup() -> Generator[None, object, object]:
    return (yield from _phase())


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_call() -> Generator[None, object, object]:
    return (yield from _phase())


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_teardown() -> Generator[None, object, object]:
    return (yield from _phase())
