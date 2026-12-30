"""The isolation of the interactive demo, for each open write route on its own.

The rule of the demo: a route whose test fails here stays closed in
``soc_ai/demo/open_routes.py``. Two visitors use the route at the same time on equal
ids, with two different texts. A third visitor reads each GET route of the app before
and after. The write must leave a record in its own copy, or the test proves nothing.

``tests/test_demo_abuse_visitors.py`` holds the same rule for all routes together in
the default run. This file takes some minutes, so it runs with the scale tests::

    uv run pytest --override-ini "addopts=" -m scale tests/scale/test_demo_isolation.py
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass
from functools import cache

import httpx
import pytest
import pytest_asyncio
from soc_ai.store import investigations as inv_svc

from tests.demo_abuse import (
    NO_TRACE,
    RECIPES,
    SEEN_BY_ALL,
    Writer,
    base_print,
    changed_by_others,
    differences,
    left_a_trace,
    page_list,
    read_pages,
    reader_pages,
    roomy_demo,
    use,
)
from tests.demo_app import Demo
from tests.test_demo_model import write_history

pytestmark = [pytest.mark.scale, pytest.mark.asyncio(loop_scope="module")]

MARK = "zebra-marker-7"
OTHER_MARK = "walrus-marker-8"


@dataclass
class Watched:
    """The demo, the visitor who only reads, and the pages as this visitor saw them last."""

    demo: Demo
    client: httpx.AsyncClient
    pages: dict[str, str]


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def watched(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Watched]:
    folder = tmp_path_factory.mktemp("isolation")
    # The pages build this SQL expression again for each read, and that took a third of
    # the time of each case. It holds no data: it is the same for each visitor and each time.
    # So one expression serves all reads, and the queries and their answers stay real.
    real = inv_svc.superseded_sql
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(inv_svc, "superseded_sql", cache(real))
        async with (
            roomy_demo(folder, write_history(folder)) as demo,
            demo.with_copy() as (client, _),
        ):
            yield Watched(demo, client, await read_pages(client, page_list(demo.app)))


@pytest.mark.parametrize(("method", "path"), sorted(RECIPES))
async def test_a_write_changes_no_answer_of_another_visitor(
    watched: Watched, method: str, path: str
) -> None:
    demo, watcher = watched.demo, watched.client
    frozen = await base_print(demo)
    async with demo.with_copy() as (one, held), demo.with_copy() as (two, other):
        reader_before = await reader_pages(demo, SEEN_BY_ALL)
        writers = [Writer(demo, one, held, MARK), Writer(demo, two, other, OTHER_MARK)]
        try:
            await asyncio.gather(*(use(w, method, path) for w in writers))
            traces = [await left_a_trace(w) for w in writers]
            changed, now = await changed_by_others(demo, watcher, watched.pages)
            watched.pages = now
            assert changed == []
            reader_now = await reader_pages(demo, SEEN_BY_ALL)
            seen = [await read_pages(w.client, [*SEEN_BY_ALL, *w.own]) for w in writers]
            for mark in (MARK, OTHER_MARK):
                assert not [page for page, text in (now | reader_now).items() if mark in text]
            assert not [page for page, text in seen[0].items() if OTHER_MARK in text]
            assert not [page for page, text in seen[1].items() if MARK in text]
            for page in [*writers[0].own, *writers[1].own]:
                assert (await watcher.get(page)).status_code == 404, page
            if (method, path) not in NO_TRACE:
                assert traces == [True, True]
            assert differences(reader_before, reader_now) == []
        finally:  # a copy that stays would fail each later case too
            for writer in writers:
                await demo.registry.end(writer.held, "test")
    assert await base_print(demo) == frozen
