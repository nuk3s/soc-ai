"""The wall clock limit of one agent run.

``asyncio.timeout`` alone is not enough around a pydantic-ai run. On the deadline it
cancels the run, and pydantic_graph closes the stream between its steps. A step that
is handing over its result at that moment then raises ``anyio.ClosedResourceError``.
That error takes the place of the cancel, so no ``TimeoutError`` leaves the block. The
caller then reads a run that ran out of time as a crash, and it drops what the run
found so far.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from anyio import ClosedResourceError


@asynccontextmanager
async def run_deadline(seconds: float) -> AsyncIterator[None]:
    """Bound an agent run. Raise ``TimeoutError`` when the limit ends it, at any step.

    Only the closed stream of a run past its deadline changes. The same error before
    the deadline is a real fault, and each other error keeps its type.
    """
    deadline = asyncio.timeout(seconds)
    try:
        async with deadline:
            yield
    except ClosedResourceError as closed:
        if not deadline.expired():
            raise
        raise TimeoutError from closed
