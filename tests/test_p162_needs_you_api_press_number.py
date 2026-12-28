"""A count of the alert groups from before a press is not kept (dogfood of 1.6.3, obs-10).

A read that started before the end of a press stored its old count after the press cleared
the cache. Needs you then stated the old count for up to 30 seconds.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from soc_ai.api.webui import routes_alerts, routes_meta
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
from soc_ai.webui import bulk_verbs

_START, _END = datetime(2026, 12, 1), datetime(2026, 12, 8)

Read = Callable[[Any], Awaitable[UntriagedGroups]]


async def _badge(request: Any) -> UntriagedGroups:
    return await routes_meta._cached_untriaged_groups(request)


async def _window(request: Any) -> UntriagedGroups:
    return await routes_meta._window_untriaged_groups(request, _START, _END)


READS = pytest.mark.parametrize("read", [_badge, _window], ids=["badge", "window"])


def _request() -> Any:
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))


@READS
async def test_a_count_from_before_a_press_is_not_kept(read: Read) -> None:
    request = _request()
    started, release = asyncio.Event(), asyncio.Event()
    counts = iter([6, 0])

    async def grid(*_a: Any, **_k: Any) -> UntriagedGroups:
        count = next(counts)
        if count == 6:
            started.set()
            await release.wait()
        return UntriagedGroups(count=count)

    with patch.object(routes_alerts, "untriaged_group_count", grid):
        early = asyncio.create_task(read(request))
        await started.wait()
        bulk_verbs._after_press(request.app.state)
        release.set()
        assert (await early).count == 6
        assert (await read(request)).count == 0
        # The count from after the press is kept.
        assert (await read(request)).count == 0


@READS
async def test_a_press_clears_the_kept_count(read: Read) -> None:
    request = _request()
    counts = iter([6, 0])

    async def grid(*_a: Any, **_k: Any) -> UntriagedGroups:
        return UntriagedGroups(count=next(counts))

    with patch.object(routes_alerts, "untriaged_group_count", grid):
        assert (await read(request)).count == 6
        bulk_verbs._after_press(request.app.state)
        assert (await read(request)).count == 0


@READS
async def test_with_no_press_the_second_call_reads_the_kept_count(read: Read) -> None:
    """NEGATIVE CONTROL."""
    request = _request()
    counts = iter([6, 0])

    async def grid(*_a: Any, **_k: Any) -> UntriagedGroups:
        return UntriagedGroups(count=next(counts))

    with patch.object(routes_alerts, "untriaged_group_count", grid):
        assert (await read(request)).count == 6
        assert (await read(request)).count == 6


async def test_the_count_is_dropped_before_the_end_state_shows() -> None:
    """The console reads Needs you when it sees the end state of the press.

    The audit record of the end came after that state and before the drop, so a read in
    between got the count from before the press (review 1 of needs-you-api).
    """
    request = _request()
    counts = iter([6, 0])
    seen: list[tuple[str, int]] = []

    async def grid(*_a: Any, **_k: Any) -> UntriagedGroups:
        return UntriagedGroups(count=next(counts))

    async def look(step: str) -> None:
        seen.append((step, (await _badge(request)).count))

    async def save(*_a: Any, **kw: Any) -> None:
        await look(str(kw["final"]))

    async def record(*_a: Any, **_k: Any) -> None:
        await look("audit")

    async def end_of_undo(*_a: Any, **_k: Any) -> None:
        return None

    ctx: Any = SimpleNamespace(
        state=request.app.state, press_id=1, by="analyst1", cause_answered=False
    )
    results: dict[str, Any] = {"items": [{"type": "alert", "id": "a1", "result": "done"}]}
    with (
        patch.object(routes_alerts, "untriaged_group_count", grid),
        patch.object(bulk_verbs, "_save", save),
        patch.object(bulk_verbs, "_record", record),
        patch.object(bulk_verbs, "_end_of_undo", end_of_undo),
    ):
        assert (await _badge(request)).count == 6
        await bulk_verbs._end_press(ctx, "acknowledge", results, cause=None, proposal_id=None)
    assert [count for _step, count in seen] == [0, 0], seen
