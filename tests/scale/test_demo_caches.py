"""The memory of the interactive demo under several thousand different reads.

One visitor with read requests ended the app at 512 MB in 26 seconds (review of
2026-12-23), because the cache of the compiled statements had no bound. The test takes
some minutes, so it runs with the scale tests.
``scripts/demo/load_check.py`` does the same against the two processes.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from soc_ai.demo import sandbox
from soc_ai.demo.sandbox import resident_bytes

from tests.demo_abuse import assert_caches_in_bounds, read_different_pages
from tests.demo_app import Demo, running_demo

pytestmark = [pytest.mark.scale, pytest.mark.asyncio(loop_scope="module")]


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("caches")) as made:
        yield made


async def test_3000_different_reads_stay_in_the_bounds_of_the_caches(demo: Demo) -> None:
    async with demo.arrived() as reader, demo.with_copy() as (writer, _):
        assert await read_different_pages(demo, reader, writer, 3_000) == {200: 3_000}
        assert_caches_in_bounds(demo)
        sandbox._give_back_memory()
        before = resident_bytes([os.getpid()])
        # The control is in the size: each of these reads added 0.1 MB with no bound.
        assert await read_different_pages(demo, reader, writer, 1_000) == {200: 1_000}
        sandbox._give_back_memory()
        grown = resident_bytes([os.getpid()]) - before
    assert_caches_in_bounds(demo)
    assert grown < 40 * 1024 * 1024, f"{grown / 1024 / 1024:.0f} MB"
