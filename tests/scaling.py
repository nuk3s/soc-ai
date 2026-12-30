"""The time checks of a calculation, in CPU time.

The tests that bound the cost of a calculation use this file. A wall clock also
counts the time that other processes take, so a wall time measures the machine.
:func:`cpu_seconds` reads the CPU time of the thread of the test, and it keeps
the smallest of some repeats.

:func:`scaling` runs the same work on a small input and on an input
:data:`SCALE_STEP` times larger, and returns the ratio of the two CPU times. A
linear cost reads about 4, and a quadratic cost reads about 16.
:data:`LINEAR_BOUND` sits between them with room for noise on both sides.

A ratio of two wall times is not safe under load. The small input can end inside
one time slice of the scheduler, and the large input cannot. Then each run of
the large input holds the slices of the other processes, and no number of
repeats removes them. Linear patterns read 8.36 and 8.51 in that way, with one
busy process on each CPU.

The CPU time of a thread does not hold the work of another thread, and it does
not hold a wait. Use these checks only for a calculation in the thread of the
test. The control in tests/test_narrative_grounding.py proves that the same
check fails a quadratic pattern.
"""

from __future__ import annotations

import time
from collections.abc import Callable

SCALE_STEP = 4
LINEAR_BOUND = 8.0


def _one_run[T](run: Callable[[T], object], value: T) -> float:
    start = time.thread_time()
    run(value)
    return time.thread_time() - start


def cpu_seconds[T](run: Callable[[T], object], value: T, *, rounds: int = 3) -> float:
    """The CPU time of ``run`` on ``value``: the smallest of ``rounds`` runs."""
    return min(_one_run(run, value) for _ in range(rounds))


def scaling[T](run: Callable[[T], object], small: T, large: T, *, rounds: int = 7) -> float:
    """How much more CPU time ``run`` takes on ``large`` than on ``small``.

    The best of ``rounds`` interleaved runs: each round measures the small input
    and then the large one, so a change of the CPU speed meets both.
    """
    best_small = best_large = float("inf")
    for _ in range(rounds):
        best_small = min(best_small, _one_run(run, small))
        best_large = min(best_large, _one_run(run, large))
    return best_large / max(best_small, 1e-6)
