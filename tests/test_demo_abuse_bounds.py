"""Hard requirement 4 of the interactive demo: memory, disk, and work stay bounded.

The limits have tests of their own in ``test_demo_sandbox.py`` and ``test_demo_edge.py``.
Here, a client that wants to do harm meets all of them together.
``scripts/demo/load_check.py`` measures the memory and the CPU of the two processes.
"""

from __future__ import annotations

import asyncio
import gc
import os
import secrets
from collections import Counter
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from soc_ai.demo import limits
from soc_ai.demo.guard import (
    REFUSE_COOKIE,
    REFUSE_FULL,
    REFUSE_ORIGIN,
    REFUSE_VISITOR_LIMIT,
)

from tests.demo_app import RESET, STATUS, Demo, refused, running_demo, touch

pytestmark = pytest.mark.asyncio(loop_scope="module")

OVERRIDE = "/api/v1/investigations/{}/override"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("bounds")) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()


async def test_reads_forged_posts_and_false_cookies_make_no_copy(demo: Demo) -> None:
    body = {"rule_name": "a rule", "unassign": True}
    async with demo.arrived() as reader, demo.visitor() as nobody:
        for number in range(1_000):
            demo.clock.now += 1.1  # below the calls of one minute
            assert (await reader.get("/api/v1/me")).status_code == 200
            forged = await reader.post(
                "/api/v1/alerts/assign", json=body, headers={"Origin": "https://example.com"}
            )
            assert refused(forged, REFUSE_ORIGIN)
            value = f"{secrets.token_urlsafe(16)}.{secrets.token_urlsafe(32)}"
            false = await nobody.post(
                "/api/v1/alerts/assign",
                json=body,
                headers={"Cookie": f"{limits.COOKIE_NAME}={value}"},
            )
            assert refused(false, REFUSE_COOKIE), number
    assert demo.registry.copies == 0
    assert demo.files() == []
    assert demo.grid.views == {}
    assert demo.grid.reader_writes == []


async def test_one_client_with_500_cookies_gets_a_bounded_number_of_copies(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client throws each cookie away. An active copy of another visitor stays."""
    async with demo.with_copy() as (other, held):
        made = Counter[str]()
        started = demo.clock.now
        for _ in range(500):
            demo.clock.now += 0.5
            async with demo.visitor() as client:
                await client.get(STATUS)
                answer = await touch(client)
                made[answer.json()["detail"]["reason"] if answer.is_error else "copy"] += 1
            if made.total() % 40 == 0:  # the other visitor reads a page now and then
                assert (await other.get("/api/v1/me")).status_code == 200
        minutes = (demo.clock.now - started) / 60
        assert made["copy"] <= limits.NEW_COPIES_PER_MINUTE * (minutes + 1)
        assert demo.registry.copies <= 5
        assert len(demo.files()) == demo.registry.copies == len(demo.grid.views)
        assert set(made) <= {"copy", "demo_full", "demo_rate"}
        assert made["demo_full"] > 0
        assert not held.closed
        assert (await touch(other)).status_code == 200


async def test_the_largest_texts_of_all_writes_stay_in_the_file_of_the_copy(demo: Demo) -> None:
    rows = demo.app.state.demo_fixtures["investigations"]
    ids = [row["id"] for row in rows if row["status"] == "complete"]
    text = "x" * limits.TYPED_TEXT_CHARS
    codes = Counter[int]()
    async with demo.with_copy() as (client, copy):
        for number in range(limits.WRITES_PER_COPY + 20):
            demo.clock.now += 60 / limits.WRITES_PER_MINUTE + 0.1
            answer = await client.post(
                OVERRIDE.format(ids[number % len(ids)]),
                json={
                    "verdict": ("false_positive", "needs_more_info")[number % 2],
                    "rationale": f"{number} {text}"[: limits.TYPED_TEXT_CHARS],
                },
            )
            codes[answer.status_code] += 1
        assert codes[200] > 200, codes
        assert refused(answer, REFUSE_VISITOR_LIMIT)
        on_disk = sum(path.stat().st_size for path in demo.folder.glob(f"{copy.path.name}*"))
        assert on_disk <= limits.STORE_FILE_BYTES + limits.STORE_JOURNAL_BYTES
        view = demo.grid.views[copy.token]
        assert len(view._docs) - len(demo.grid.base.docs) <= limits.GRID_VIEW_DOCUMENTS
        # A visitor at the limit still reads. A reset does not start the count again.
        assert (await client.get("/api/v1/investigations")).status_code == 200
        assert (await client.post(RESET)).status_code == 200
        assert refused(await touch(client), REFUSE_VISITOR_LIMIT)
        assert demo.registry.copies == 0


async def test_full_demos_one_after_another_leave_nothing(demo: Demo) -> None:
    """Handles, files, views, and tasks return to the start count."""

    def counts() -> tuple[int, int, int, int]:
        gc.collect()
        handles = len(os.listdir("/proc/self/fd"))
        return handles, len(demo.files()), len(demo.grid.views), len(asyncio.all_tasks())

    async def fill() -> None:
        clients = [demo.visitor() for _ in range(6)]
        for client in clients:
            await client.get(STATUS)
        answers = await asyncio.gather(*(touch(client) for client in clients))
        assert sum(answer.status_code == 200 for answer in answers) == 5
        assert sum(refused(answer, REFUSE_FULL) for answer in answers) == 1
        for client in clients:
            await client.aclose()
        demo.clock.now += limits.COPY_IDLE_SECONDS + 1
        await demo.registry.sweep()
        assert demo.registry.copies == 0

    await fill()  # the first one fills the pools of connections
    before = counts()
    for _ in range(10):
        await fill()
    after = counts()
    assert after[1:] == before[1:]
    assert after[0] <= before[0] + 5
