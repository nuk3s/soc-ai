"""A cancel at the moment an investigation finishes keeps the completed verdict (review 3, R16a).

Review 3, R16a: ``recorded_run`` awaited ``recorder.finish("complete")``
with no shield, and the recorder set ``_finished`` before its commit. A
cancel during that commit stopped the finalize, and each later finish call
returned at once. The row stayed ``running`` until the reaper wrote
``error``, and the verdict note and the notification never ran. A cancel
during the flush of the triage_report event also lost that event.

These tests drive the real ``recorded_run`` and the real
``InvestigationRecorder``. The store calls are stand-ins that wait a short
time, as a commit does. The data is synthetic.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from soc_ai.agent.context import StepEvent
from soc_ai.api import runner


class _Store:
    """The store calls of the recorder. ``hold`` names the call that signals ``entered``."""

    def __init__(self, hold: str | None) -> None:
        self.hold = hold
        self.entered = asyncio.Event()
        self.events: list[str] = []
        self.finalized: list[tuple[str, Any]] = []

    async def create(self, _db: Any, **_kw: Any) -> Any:
        return SimpleNamespace(id="inv-r16a")

    async def append_events(self, _db: Any, _inv_id: str, batch: list[dict[str, Any]]) -> None:
        if self.hold == "flush" and any(e["kind"] == "triage_report" for e in batch):
            self.entered.set()
        await asyncio.sleep(0.05)
        self.events.extend(str(e["kind"]) for e in batch)

    async def set_alert_fields(self, *_a: Any, **_kw: Any) -> None:
        return None

    async def finalize(self, _db: Any, _inv_id: str, **kw: Any) -> None:
        if self.hold == "finalize" and kw["status"] == "complete":
            self.entered.set()
        await asyncio.sleep(0.05)
        self.finalized.append((kw["status"], kw["verdict"]))


class _Session:
    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_a: Any) -> bool:
        return False


class _Marker:
    def __init__(self, *_a: Any, **_k: Any) -> None:
        return None

    async def see(self, _kind: str, _sid: str, payload: dict[str, Any]) -> dict[str, Any]:
        return payload


async def _stream() -> AsyncIterator[StepEvent]:
    yield StepEvent(
        kind="triage_report",
        session_id="s",
        sequence=1,
        payload={"verdict": "false_positive", "confidence": 0.9, "summary": "benign"},
    )


async def _scenario(hold: str | None, token: Any = None) -> tuple[_Store, list[str]]:
    store = _Store(hold)
    notes: list[str] = []
    state = SimpleNamespace(
        db_sessionmaker=_Session, settings=SimpleNamespace(investigation_run_timeout_s=60)
    )

    async def notify(*_a: Any, **_k: Any) -> None:
        notes.append("notify")

    with (
        patch.object(runner.inv_svc, "create", store.create),
        patch.object(runner.inv_svc, "append_events", store.append_events),
        patch.object(runner.inv_svc, "set_alert_fields", store.set_alert_fields),
        patch.object(runner.inv_svc, "finalize", store.finalize),
        patch.object(runner, "_note_verdict", lambda *_a, **_k: notes.append("verdict")),
        patch.object(runner, "_maybe_notify_investigation", notify),
        patch.object(runner.authorized_activity, "RunMarker", _Marker),
    ):

        async def consume() -> None:
            async for _ in runner.recorded_run(
                state,
                alert_id="a-r16a",
                started_by="tester",
                event_stream=_stream(),
                cancel_token=token,
            ):
                pass

        task = asyncio.create_task(consume())
        if hold is not None:
            await store.entered.wait()
            if token is not None:
                token.requested = True
            task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.3)  # a shielded write ends after the cancel
    return store, notes


@pytest.mark.asyncio
async def test_control_no_cancel_lands_the_verdict() -> None:
    store, notes = await _scenario(None)
    assert store.finalized == [("complete", "false_positive")]
    assert notes == ["verdict", "notify"]


@pytest.mark.asyncio
async def test_a_cancel_during_the_finalize_keeps_the_verdict() -> None:
    store, notes = await _scenario("finalize")
    assert store.finalized == [("complete", "false_positive")]
    # No error event goes on a completed run, and the side effects run once.
    assert "error" not in store.events
    assert notes == ["verdict", "notify"]


@pytest.mark.asyncio
async def test_a_cancel_during_the_flush_of_the_report_keeps_the_report() -> None:
    store, _notes = await _scenario("flush")
    assert "triage_report" in store.events
    assert len(store.finalized) == 1
    status, verdict = store.finalized[0]
    assert verdict == "false_positive"
    # The stream did not reach its end, so the run is no completed run.
    assert status == "error"


@pytest.mark.asyncio
async def test_an_operator_cancel_at_the_finish_keeps_the_verdict() -> None:
    """Review 3, T6: an operator cancel that comes during the final write of a
    completed run lands the verdict, and no status "cancelled" follows it."""
    token = runner.CancelToken()
    store, notes = await _scenario("finalize", token)
    assert store.finalized == [("complete", "false_positive")]
    assert "error" not in store.events
    assert notes == ["verdict", "notify"]


async def _operator_cancel(events: list[StepEvent]) -> tuple[_Store, list[str]]:
    """An operator cancel while the stream waits after *events*.

    The real pipeline waits there for the automatic acknowledge and for the
    audit write of ``done``, both after the report.
    """
    store = _Store(None)
    notes: list[str] = []
    waits = asyncio.Event()
    token = runner.CancelToken()
    state = SimpleNamespace(
        db_sessionmaker=_Session, settings=SimpleNamespace(investigation_run_timeout_s=60)
    )

    async def stream() -> AsyncIterator[StepEvent]:
        for ev in events:
            yield ev
        waits.set()
        await asyncio.Event().wait()

    async def notify(*_a: Any, **_k: Any) -> None:
        notes.append("notify")

    async def consume() -> None:
        async for _ in runner.recorded_run(
            state, alert_id="a-m19", started_by="tester", event_stream=stream(), cancel_token=token
        ):
            pass

    with (
        patch.object(runner.inv_svc, "create", store.create),
        patch.object(runner.inv_svc, "append_events", store.append_events),
        patch.object(runner.inv_svc, "set_alert_fields", store.set_alert_fields),
        patch.object(runner.inv_svc, "finalize", store.finalize),
        patch.object(runner, "_note_verdict", lambda *_a, **_k: notes.append("verdict")),
        patch.object(runner, "_maybe_notify_investigation", notify),
        patch.object(runner.authorized_activity, "RunMarker", _Marker),
    ):
        task = asyncio.create_task(consume())
        await asyncio.wait_for(waits.wait(), 10)
        token.requested = True
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.3)  # a shielded write ends after the cancel
    return store, notes


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [{}, {"is_fallback": True}])
async def test_an_operator_cancel_after_the_report_keeps_the_verdict(extra: dict[str, Any]) -> None:
    """Panel of 1.6.2, M19: the row held "cancelled" and a verdict at once.

    A fallback report ends in the same way as with no cancel: the row is
    complete, and the mark of the fallback stays in the report.
    """
    report = {"verdict": "true_positive", "confidence": 0.9, "summary": "a beacon", **extra}
    store, notes = await _operator_cancel(
        [StepEvent(kind="triage_report", session_id="s", sequence=1, payload=report)]
    )
    assert store.finalized == [("complete", "true_positive")]
    assert "error" not in store.events
    assert notes == ["verdict", "notify"]


@pytest.mark.asyncio
async def test_an_operator_cancel_before_the_report_is_cancelled() -> None:
    """The control: with no report there is no verdict to keep."""
    store, notes = await _operator_cancel(
        [StepEvent(kind="session_start", session_id="s", sequence=1, payload={})]
    )
    assert store.finalized == [("cancelled", None)]
    assert notes == []
