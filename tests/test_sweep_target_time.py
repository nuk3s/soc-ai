"""The first investigation of a swept alert looks it up around its own time.

Review 2026-12-12: the sweep planner reads each alert with its ``@timestamp``,
but a target carried no time. The prefetch of the investigation read a time
from the store only, and a new alert has none there. So the most frequent
lookup by id searched every shard: 37.8 s on the range, before any model call.

The target now carries the time of its alert, the worker puts it on the
context of the run, and the prefetch searches a window around it.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.agent.orchestrator import StepEvent
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_autotriage import _FakeState, _make_es_side_effect

# The @timestamp of ev1 in the grid double of tests.test_autotriage.
EV1_AT = "2026-06-12T06:41:00.000Z"


@pytest.fixture
def settings(settings_kratos: Settings) -> Settings:
    return settings_kratos.model_copy(
        update={
            "bootstrap_admin_password": SecretStr("test-pw"),
            "webui_extra_detections": False,
        }
    )


def test_a_planned_target_carries_the_time_of_its_alert(settings: Settings) -> None:
    from soc_ai.webui import autotriage as at

    es = AsyncMock()
    es.search.side_effect = _make_es_side_effect()
    state = _FakeState(settings, es)

    targets, _skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))

    (target,) = targets
    assert target.alert_es_id == "ev1"
    assert target.event_time == EV1_AT


def test_the_worker_gives_the_run_the_time_of_its_target(settings: Settings) -> None:
    from soc_ai.webui import autotriage as at

    seen: list[Any] = []

    async def investigate(alert_id: str, *, ctx: Any, **_kw: Any) -> AsyncIterator[StepEvent]:
        seen.append(ctx.alert_time_hint)
        yield StepEvent(kind="session_start", session_id="s", sequence=1, payload={})

    fake_es = AsyncMock()
    fake_es.search.side_effect = _make_es_side_effect()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.api.runner.investigate", investigate),
    ):
        app = create_app()
        with TestClient(app):
            targets = [
                at.Target(alert_es_id="a1", rule_name="R", src_ip="", dst_ip="", event_time=EV1_AT),
                at.Target(alert_es_id="a2", rule_name="R", src_ip="", dst_ip=""),
            ]
            at.get_status(app.state).reset(active=True, total=2, skipped=0)
            asyncio.run(at.run_auto_triage(app.state, targets=targets, started_by="test"))

    # The second target has no time, and the first time does not leak to it.
    assert seen == [EV1_AT, None]


@pytest.mark.asyncio
async def test_the_prefetch_time_is_the_time_of_the_target_first() -> None:
    from soc_ai.agent import orchestrator

    ctx = SimpleNamespace(db_sessionmaker=None, alert_time_hint=EV1_AT)
    assert await orchestrator._prefetch_time(ctx, "ev1") == datetime(  # type: ignore[arg-type]
        2026, 6, 12, 6, 41, tzinfo=UTC
    )


@pytest.mark.asyncio
async def test_with_no_target_time_the_prefetch_time_comes_from_the_store(
    settings: Settings,
) -> None:
    from soc_ai.agent import orchestrator

    from tests.test_rule_decision_selection import maker_for, seed_fp

    maker = await maker_for(settings)
    await seed_fp(maker, "ev-judged", report_extra={"event_time": "2026-12-01T12:00:00Z"})
    ctx = SimpleNamespace(db_sessionmaker=maker, alert_time_hint=None)
    got = await orchestrator._prefetch_time(ctx, "ev-judged")  # type: ignore[arg-type]
    assert got is not None
    assert got.replace(tzinfo=UTC) == datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    # A new alert with no target time has no time: the lookup searches every shard.
    assert await orchestrator._prefetch_time(ctx, "ev-new") is None  # type: ignore[arg-type]
