"""A stop of soc-ai during a write to Security Onion leaves no open intent (P-13).

A stop is a task that hangs at one step and gets no cleanup, as a killed
process does. The next process is a new logger and a new outbox on the same
store and the same grid. The tests count the writes that reach Security Onion.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from soc_ai import main
from soc_ai.api.webui.routes_meta import _so_leg
from soc_ai.audit.chain import verify_chain
from soc_ai.audit.logger import AuditLogger
from soc_ai.campaigns import case_comments, decisions
from soc_ai.config import Settings
from soc_ai.errors import SoApiError, SoAuthError
from soc_ai.so_client.auth import GENERIC_400_TEXT
from soc_ai.store.audit_outbox import (
    LANDED,
    NOT_KNOWN,
    OPEN_WRITE,
    SHOWN_FOR,
    WAITING,
    AuditOutbox,
    StoppedWrite,
)
from soc_ai.store.models import Campaign, CampaignChange
from soc_ai.tools import write_exec
from soc_ai.tools.write_exec import (
    HELD_AFTER_STOP,
    NOT_SAVED,
    execute_write_tool,
    held_after_stop,
)
from soc_ai.webui import audit_late
from soc_ai.webui.audit_late import flush
from sqlalchemy import select

from tests.es_doubles import _bad_request
from tests.test_audit_outbox import _Grid, _logger, _rows, fast, outbox  # noqa: F401 - fixtures

ALERT = "alert-1234567890"


def _ack(alert_id: str = ALERT) -> dict[str, Any]:
    return {"alert_id": alert_id, "alert_time": datetime.now(UTC).isoformat()}


class _World(_Grid):
    """The grid of the audit records and of the alerts, and the writes that Security Onion got."""

    def __init__(self) -> None:
        super().__init__()
        self.writes: list[str] = []
        self.acknowledged: bool | None = False
        # The error of a write, after Security Onion got it.
        self.error: Exception | None = None
        self.stop_at = ""
        self.stopped = asyncio.Event()

    async def halt(self, step: str) -> None:
        if self.stop_at == step:
            self.stopped.set()
            await asyncio.sleep(3600)

    async def index(self, **kw: Any) -> dict[str, Any]:
        phase = kw["body"]["payload"].get("phase", "")
        await self.halt(f"{phase} not sent")
        answer = await super().index(**kw)
        await self.halt(f"{phase} landed")
        return answer

    async def search(self, *, index: str, body: dict[str, Any], **kw: Any) -> dict[str, Any]:
        if "audit" not in index:
            if self.acknowledged is None:
                raise TimeoutError
            source = {"event": {"acknowledged": self.acknowledged}}
            hits = [{"_id": ALERT, "_index": "events", "_source": source}]
            return {"took": 1, "hits": {"total": {"value": 1}, "hits": hits}}
        term = (body.get("query") or {}).get("term") or {}
        if "payload.write_id" not in term:
            return await super().search(index=index, body=body, **kw)
        wanted = term["payload.write_id"]
        found = [d for d in self.stored() if d["payload"].get("write_id") == wanted]
        return {"hits": {"hits": [{"_source": d} for d in found]}}

    async def tool(self, *, auth: Any, **args: Any) -> dict[str, Any]:
        await self.halt("before the write")
        self.writes.append(str(args.get("alert_id") or args.get("case_id")))
        await self.halt("after the write")
        if self.error is not None:
            raise self.error
        return {"ok": True}

    def of(self, phase: str) -> list[dict[str, Any]]:
        return [d["payload"] for d in self.stored() if d["payload"].get("phase") == phase]


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> _World:
    grid = _World()

    async def ack_alert(alert_id: str, *, alert_time: str = "", auth: Any) -> Any:
        return await grid.tool(auth=auth, alert_id=alert_id)

    async def add_case_comment(case_id: str, comment: str, *, auth: Any) -> Any:
        return await grid.tool(auth=auth, case_id=case_id)

    tools = {"ack_alert": ack_alert, "add_case_comment": add_case_comment}
    monkeypatch.setattr(write_exec, "get_tool", lambda name: SimpleNamespace(func=tools[name]))
    # A write that hangs must reach its stop before the logger gives up on it.
    monkeypatch.setattr(AuditLogger, "_write_timeout_s", lambda _self, *, mutating: 30.0)
    return grid


async def _write(
    audit: AuditLogger, tool: str = "ack_alert", args: Any = None, user: str = "casey"
) -> Any:
    return await execute_write_tool(
        tool,
        args or _ack(),
        auth=MagicMock(),
        settings=audit._settings,
        audit=audit,
        user=user,
    )


async def _killed_at(world: _World, audit: AuditLogger, step: str, **kw: Any) -> asyncio.Task[Any]:
    """A write whose process stops at *step*. The caller holds the task, which never ends."""
    world.stop_at = step
    task = asyncio.create_task(_write(audit, **kw))
    async with asyncio.timeout(10):
        await world.stopped.wait()
    world.stop_at = ""
    world.stopped.clear()
    return task


async def _restart(world: _World, settings: Settings, box: AuditOutbox) -> tuple[Any, Any]:
    """The start of the next process, by the code of the server."""
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=world):
        from soc_ai.so_client.elastic import ElasticClient

        audit = await main._make_audit(settings, ElasticClient(settings), box._sessionmaker)
    state = SimpleNamespace(audit=audit)
    main._share_stopped_writes(state, audit)
    return audit, state


def _one_result_for_each_intent(world: _World) -> None:
    intents = [p["write_id"] for p in world.of("intent")]
    results = Counter(p["write_id"] for p in world.of("result"))
    assert results == Counter(intents)
    ok, broken = verify_chain(world.stored())
    assert ok, broken


@pytest.fixture
def stops() -> Any:
    tasks: list[asyncio.Task[Any]] = []
    yield tasks
    for task in tasks:
        task.cancel()


@pytest.mark.parametrize(
    ("step", "writes"),
    [
        ("intent landed", 0),
        ("before the write", 0),
        ("after the write", 1),
        ("result not sent", 1),
    ],
)
async def test_a_stop_with_no_result_gets_one_result_and_no_second_write(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    step: str,
    writes: int,
) -> None:
    stops.append(await _killed_at(world, _logger(world, settings_kratos, outbox), step))
    assert (len(world.of("intent")), len(world.of("result"))) == (1, 0)

    audit, state = await _restart(world, settings_kratos, outbox)
    assert await flush(audit) == 1
    assert await flush(audit) == 0
    _one_result_for_each_intent(world)
    (result,) = world.of("result")
    assert (result["ok"], result["outcome"]) == (None, "not_known")
    assert result["grid_acknowledged"] is False
    assert world.stored()[-1]["user"] == "casey"
    assert len(world.writes) == writes

    leg = _so_leg(state, {"ok": True})
    assert leg["kind"] == "writes_unconfirmed"
    assert "soc-ai stopped during an acknowledge at " in leg["detail"]
    assert f"Check that the alert {ALERT} is acknowledged." in leg["detail"]
    # A second restart keeps the row on the Status page and writes nothing more.
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await flush(audit) == 0
    assert _so_leg(state, {"ok": True})["kind"] == "writes_unconfirmed"
    _one_result_for_each_intent(world)
    assert len(world.writes) == writes


async def test_a_stop_after_the_result_landed_adds_no_second_result(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    first = _logger(world, settings_kratos, outbox)
    stops.append(await _killed_at(world, first, "result landed"))
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await flush(audit) == 0
    _one_result_for_each_intent(world)
    assert world.of("result")[0]["ok"] is True
    assert _so_leg(state, {"ok": True}) == {"ok": True}
    assert await _rows(outbox) == []


async def test_a_stop_before_the_intent_landed_closes_nothing(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = _logger(world, settings_kratos, outbox)
    stops.append(await _killed_at(world, first, "intent not sent"))
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await flush(audit) == 0
    # The intent can still land, so the row waits first.
    assert [r.state for r in await _rows(outbox)] == [WAITING]
    monkeypatch.setattr(audit_late, "_LANDS_WITHIN", timedelta(0))
    assert await flush(audit) == 0
    assert await _rows(outbox) == []
    assert world.stored() == []
    assert world.writes == []
    assert _so_leg(state, {"ok": True}) == {"ok": True}


async def test_a_stop_during_the_late_send_writes_the_record_one_time(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    first = _logger(world, settings_kratos, outbox)
    stops.append(await _killed_at(world, first, "after the write"))
    for step in ("result not sent", "result landed"):
        audit, _state = await _restart(world, settings_kratos, outbox)
        world.stop_at = step
        stops.append(asyncio.create_task(flush(audit)))
        async with asyncio.timeout(10):
            await world.stopped.wait()
        world.stop_at = ""
        world.stopped.clear()
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await flush(audit) == 0
    _one_result_for_each_intent(world)
    assert [r.state for r in await _rows(outbox)] == [NOT_KNOWN]
    assert "Check that" in _so_leg(state, {"ok": True})["detail"]
    assert world.writes == [ALERT]


async def test_an_intent_that_waits_in_the_store_goes_before_its_result(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    """With fail-closed off, the intent itself can wait while the write goes out."""
    open_settings = settings_kratos.model_copy(update={"audit_fail_closed": False})
    world.refuse = TimeoutError()
    first = _logger(world, open_settings, outbox)
    stops.append(await _killed_at(world, first, "after the write"))
    world.heal()
    audit, _state = await _restart(world, open_settings, outbox)
    assert await flush(audit) == 2
    assert [d["payload"]["phase"] for d in world.stored()] == ["intent", "result"]
    _one_result_for_each_intent(world)


async def test_a_real_result_that_waits_in_the_store_is_the_only_result(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit = _logger(world, settings_kratos, outbox)
    real = AuditOutbox.end_write

    async def dies(self: AuditOutbox, row_id: int) -> None:
        return None

    monkeypatch.setattr(AuditOutbox, "end_write", dies)
    original = world.tool

    async def then_stall(**kw: Any) -> Any:
        answer = await original(**kw)
        world.refuse = TimeoutError()
        return answer

    monkeypatch.setattr(world, "tool", then_stall)
    await _write(audit)
    monkeypatch.setattr(AuditOutbox, "end_write", real)
    assert sorted(r.state for r in await _rows(outbox)) == [OPEN_WRITE, WAITING]
    world.heal()
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await flush(audit) == 1
    _one_result_for_each_intent(world)
    assert world.of("result")[0]["ok"] is True
    assert _so_leg(state, {"ok": True}) == {"ok": True}


async def test_a_write_that_ends_leaves_no_row(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
) -> None:
    audit = _logger(world, settings_kratos, outbox)
    assert (await _write(audit))[1] is None
    assert await _rows(outbox) == []
    _one_result_for_each_intent(world)


@pytest.mark.parametrize(
    ("step", "results"), [("before the write", 1), ("after the write", 1), ("result not sent", 1)]
)
async def test_a_cancelled_write_gets_its_result_with_no_restart(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    step: str,
    results: int,
) -> None:
    audit = _logger(world, settings_kratos, outbox)
    task = await _killed_at(world, audit, step)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await flush(audit)
    assert len(world.of("result")) == results
    _one_result_for_each_intent(world)
    shown = audit.outbox is not None and bool(audit.outbox.stopped.shown())
    assert shown is (step != "result not sent")


async def test_an_automatic_writer_sends_no_second_write(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    first = _logger(world, settings_kratos, outbox)
    stops.append(await _killed_at(world, first, "after the write", user="auto-ack"))
    for _ in range(2):
        audit, state = await _restart(world, settings_kratos, outbox)
        for user in ("auto-ack", "auto-ack:inherited"):
            assert await _write(audit, user=user) == (None, HELD_AFTER_STOP)
        await flush(audit)
    assert world.writes == [ALERT]
    # Another alert is another write, and a person can send the first one again.
    assert (await _write(audit, args=_ack("alert-0987654321"), user="auto-ack"))[1] is None
    assert _so_leg(state, {"ok": True})["kind"] == "writes_unconfirmed"
    assert (await _write(audit))[1] is None
    assert _so_leg(state, {"ok": True}) == {"ok": True}
    await flush(audit)
    assert await _rows(outbox) == []


async def test_a_comment_that_a_stop_cut_does_not_go_again(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def never(*_a: Any) -> bool:
        return False

    monkeypatch.setattr(case_comments, "_recorded", never)
    first = _logger(world, settings_kratos, outbox)

    def item(text: str) -> Any:
        return SimpleNamespace(
            campaign_id="c", case_id="case-7", change_id=5, kind="grew", text=text
        )

    def app(audit: Any) -> Any:
        return SimpleNamespace(audit=audit, auth=MagicMock(), settings=settings_kratos)

    db: Any = MagicMock()
    world.stop_at = "after the write"
    stops.append(asyncio.create_task(case_comments._comment(db, app(first), item("one title"))))
    async with asyncio.timeout(10):
        await world.stopped.wait()
    world.stop_at = ""
    audit, state = await _restart(world, settings_kratos, outbox)
    # The title of the campaign changed, so the text is another one.
    assert await case_comments._comment(db, app(audit), item("a new title")) is False
    await flush(audit)
    assert world.writes == ["case-7"]
    assert "Check that the case case-7 holds the comment." in _so_leg(state, {"ok": True})["detail"]


async def test_a_read_that_finds_the_alert_acknowledged_settles_the_write(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    first = _logger(world, settings_kratos, outbox)
    stops.append(await _killed_at(world, first, "after the write"))
    audit, state = await _restart(world, settings_kratos, outbox)
    world.acknowledged = None
    await flush(audit)
    # A failed read says nothing, and the record goes with no fact of the alert.
    assert "grid_acknowledged" not in world.of("result")[0]
    assert _so_leg(state, {"ok": True})["kind"] == "writes_unconfirmed"
    world.acknowledged = True
    audit.outbox.reread_at = 0.0
    await flush(audit)
    assert _so_leg(state, {"ok": True}) == {"ok": True}
    assert not held_after_stop(audit, "ack_alert", _ack())
    assert await _rows(outbox) == []
    assert world.writes == [ALERT]


async def test_status_names_a_stopped_write_for_one_day_and_the_hold_stays(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    first = _logger(world, settings_kratos, outbox)
    stops.append(await _killed_at(world, first, "after the write"))
    audit, _state = await _restart(world, settings_kratos, outbox)
    await flush(audit)
    (row,) = await _rows(outbox)
    old = datetime.now(UTC).replace(tzinfo=None) - SHOWN_FOR - timedelta(minutes=1)
    await outbox.change(row.id, first_at=old)
    audit, state = await _restart(world, settings_kratos, outbox)
    assert _so_leg(state, {"ok": True}) == {"ok": True}
    assert held_after_stop(audit, "ack_alert", _ack())


async def test_a_store_that_fails_stops_no_write_of_a_person(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
) -> None:
    box = AuditOutbox(MagicMock(side_effect=OSError("the store does not answer")))
    assert (await _write(_logger(world, settings_kratos, box)))[1] is None
    assert world.writes == [ALERT]


async def test_the_journal_works_with_the_redaction(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
) -> None:
    settings = settings_kratos.model_copy(update={"audit_redact": True})
    secret = {"case_id": "case-7", "comment": "password=hunter22 on the host"}
    first = _logger(world, settings, outbox)
    stops.append(
        await _killed_at(world, first, "after the write", tool="add_case_comment", args=secret)
    )
    assert "hunter22" not in str([r.event for r in await _rows(outbox)])
    audit, _state = await _restart(world, settings, outbox)
    assert await flush(audit) == 1
    _one_result_for_each_intent(world)


@pytest.mark.parametrize(
    ("tool", "args", "check"),
    [
        ("escalate_to_case", {"alert_id": "a1"}, "Check if a case holds the alert a1."),
        ("open_group_case", {"alert_ids": ["a1", "a2"]}, "a case holds the alerts a1, a2."),
        (
            "attach_to_case",
            {"case_id": "c1", "alert_ids": ["a1"]},
            "Check that the case c1 holds the alert a1.",
        ),
        ("open_campaign_case", {"case_title": "T"}, 'Check if the case "T" exists.'),
    ],
)
def test_each_type_of_write_says_what_to_check(tool: str, args: Any, check: str) -> None:
    text = write_exec.stopped_text(StoppedWrite("w", tool, args, datetime.now(UTC)))
    assert text.endswith(check)


class _CampaignStep:
    """One campaign change that waits on its comment, and the step that sends it."""

    def __init__(self, box: AuditOutbox, settings: Settings) -> None:
        self.box = box
        self.settings = settings
        self.campaign_id = 0
        self.auth: Any = MagicMock()

    async def seed(self) -> None:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with self.box._sessionmaker() as db:
            row = Campaign(
                seed_run_id="seed",
                title="actor-a against web-1",
                bottom_line="actor-a acted against web-1.",
                first_event=now,
                last_event=now,
                member_count=1,
                detail={},
                built_at=now,
            )
            db.add(row)
            await db.commit()
            self.campaign_id = row.id

    async def step(self, audit: Any, text: str = "The stage is higher.") -> bool:
        item = case_comments._Due(self.campaign_id, "case-7", 5, "stage", text)
        app = SimpleNamespace(audit=audit, auth=self.auth, settings=self.settings)
        async with self.box._sessionmaker() as db:
            return await case_comments._comment(db, app, item)

    async def recorded(self) -> int:
        async with self.box._sessionmaker() as db:
            rows = await db.scalars(
                select(CampaignChange).where(
                    CampaignChange.type == decisions.CHANGE_CASE_COMMENT,
                    CampaignChange.campaign_id == self.campaign_id,
                )
            )
            return len(rows.all())


@pytest.fixture
async def campaign(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
) -> _CampaignStep:
    made = _CampaignStep(outbox, settings_kratos)
    await made.seed()
    return made


@pytest.mark.parametrize("step", ["result landed", "result waits", "before the record"])
async def test_a_stop_before_the_campaign_records_its_comment_sends_no_second_one(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    campaign: _CampaignStep,
    step: str,
) -> None:
    first = _logger(world, settings_kratos, outbox)
    with monkeypatch.context() as patched:
        if step != "result landed":

            async def halt(*_a: Any) -> None:
                await world.halt("before the record")

            patched.setattr(AuditOutbox, "recorded_in", halt)
        if step == "result waits":
            original = world.tool

            async def then_stall(**kw: Any) -> Any:
                answer = await original(**kw)
                world.refuse = TimeoutError()
                return answer

            patched.setattr(world, "tool", then_stall)
        world.stop_at = "result landed" if step == "result landed" else "before the record"
        stops.append(asyncio.create_task(campaign.step(first)))
        async with asyncio.timeout(10):
            await world.stopped.wait()
    world.stop_at = ""
    world.heal()
    assert await campaign.recorded() == 0

    # The step can come before the late send, and a second restart can come after it.
    audit, _state = await _restart(world, settings_kratos, outbox)
    if step != "result waits":
        assert await campaign.step(audit) is False
    await flush(audit)
    audit, state = await _restart(world, settings_kratos, outbox)
    assert [r.state for r in await _rows(outbox)] == [LANDED]
    # Its result is known, so Status asks nothing of the analyst.
    assert _so_leg(state, {"ok": True}) == {"ok": True}

    assert await campaign.step(audit) is True
    assert await campaign.step(audit) is False
    assert await campaign.recorded() == 1
    assert await _rows(outbox) == []
    assert world.writes == ["case-7"]
    _one_result_for_each_intent(world)


async def test_a_campaign_comment_ends_its_row_with_its_record(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    monkeypatch: pytest.MonkeyPatch,
    campaign: _CampaignStep,
) -> None:
    audit = _logger(world, settings_kratos, outbox)
    real = AuditOutbox.recorded_in

    async def fails(*_a: Any) -> None:
        raise OSError("the store does not answer")

    # A store that fails after the write brings no second comment either.
    monkeypatch.setattr(AuditOutbox, "recorded_in", fails)
    with pytest.raises(OSError):
        await campaign.step(audit)
    monkeypatch.setattr(AuditOutbox, "recorded_in", real)
    assert await campaign.step(audit) is True
    assert await campaign.recorded() == 1
    assert await _rows(outbox) == []
    assert audit.outbox is not None
    assert audit.outbox.stopped.writes == {}
    assert world.writes == ["case-7"]


async def test_a_held_comment_reads_as_no_refusal_of_security_onion(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    campaign: _CampaignStep,
    caplog: pytest.LogCaptureFixture,
) -> None:
    world.stop_at = "after the write"
    stops.append(asyncio.create_task(campaign.step(_logger(world, settings_kratos, outbox))))
    async with asyncio.timeout(10):
        await world.stopped.wait()
    world.stop_at = ""
    audit, _state = await _restart(world, settings_kratos, outbox)
    await flush(audit)
    assert await campaign.step(audit) is False
    assert "did not take the comment" not in caplog.text
    assert await campaign.recorded() == 0
    assert world.writes == ["case-7"]


@pytest.mark.parametrize("user", ["auto-ack", "auto-ack:inherited", "system:campaign"])
async def test_an_automatic_write_that_the_journal_cannot_hold_does_not_go(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    monkeypatch: pytest.MonkeyPatch,
    user: str,
) -> None:
    """The next start would not know of it, and the automatic writer would send it again."""
    audit = _logger(world, settings_kratos, outbox)
    maker = outbox._sessionmaker
    monkeypatch.setattr(outbox, "_sessionmaker", MagicMock(side_effect=OSError("no store")))
    result, error = await _write(audit, user=user)
    assert (result, error) == (None, NOT_SAVED)
    # The sweep stops, because the next write meets the same store.
    assert write_exec.systemic_failure(error) == write_exec.SYSTEMIC_AUDIT
    assert (world.writes, world.stored()) == ([], [])
    monkeypatch.setattr(outbox, "_sessionmaker", maker)
    assert (await _write(audit, user=user))[1] is None
    assert world.writes == [ALERT]


async def test_a_write_whose_intent_is_lost_stays_held(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With fail-closed off, the write goes also when the grid refuses the intent for good."""
    settings = settings_kratos.model_copy(update={"audit_fail_closed": False})
    world.refuse = _bad_request("document_parsing_exception", "failed to parse")
    first = _logger(world, settings, outbox)
    stops.append(await _killed_at(world, first, "after the write", user="auto-ack"))
    world.heal()
    audit, _state = await _restart(world, settings, outbox)
    assert await flush(audit) == 0
    monkeypatch.setattr(audit_late, "_LANDS_WITHIN", timedelta(0))
    assert await flush(audit) == 1
    assert (len(world.of("intent")), len(world.of("result"))) == (0, 1)
    assert world.of("result")[0]["outcome"] == "not_known"
    for _ in range(2):
        assert await _write(audit, user="auto-ack") == (None, HELD_AFTER_STOP)
        assert "Check that the alert" in _so_leg(_state, {"ok": True})["detail"]
        audit, _state = await _restart(world, settings, outbox)
        assert await flush(audit) == 0
    assert world.writes == [ALERT]


def _answer(status: int, body: str = "x") -> SoApiError:
    return SoApiError(f"add_case_comment returned {status}: {body}", status_code=status)


@pytest.mark.parametrize("step", ["result not sent", "result landed", "result waits", "no stop"])
async def test_a_comment_that_landed_with_no_answer_does_not_go_again(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    campaign: _CampaignStep,
    monkeypatch: pytest.MonkeyPatch,
    step: str,
) -> None:
    """The result of the write is an error, and the case holds the comment."""
    first = _logger(world, settings_kratos, outbox)
    world.error = httpx.ReadTimeout("no answer")
    with monkeypatch.context() as patched:
        if step == "result waits":
            original = world.tool

            async def then_stall(**kw: Any) -> Any:
                world.refuse = TimeoutError()
                return await original(**kw)

            async def halt(*_a: Any) -> None:
                await world.halt("before the hold")

            patched.setattr(world, "tool", then_stall)
            patched.setattr(AuditOutbox, "hold", halt)
        if step == "no stop":
            assert await campaign.step(first) is False
            # The same process sends no second one either.
            assert await campaign.step(first) is False
        else:
            world.stop_at = "before the hold" if step == "result waits" else step
            stops.append(asyncio.create_task(campaign.step(first)))
            async with asyncio.timeout(10):
                await world.stopped.wait()
    world.stop_at = ""
    world.error = None
    world.heal()

    for _ in range(2):
        audit, state = await _restart(world, settings_kratos, outbox)
        # The step can come before the late send and after it. The title of the
        # campaign can change too, so the text is another one.
        assert await campaign.step(audit, "A new title.") is False
        await flush(audit)
        assert await campaign.step(audit, "A new title.") is False
        leg = _so_leg(state, {"ok": True})
        assert leg["kind"] == "writes_unconfirmed"
        assert "Check that the case case-7 holds the comment." in leg["detail"]
    assert world.writes == ["case-7"]
    assert await campaign.recorded() == 0
    _one_result_for_each_intent(world)
    (result,) = world.of("result")
    assert (result["ok"], result["outcome"]) == (
        None if step == "result not sent" else False,
        "not_known",
    )


@pytest.mark.parametrize(
    ("error", "held"),
    [
        (httpx.ReadTimeout("x"), True),
        (httpx.RemoteProtocolError("x"), True),
        (httpx.DecodingError("x"), True),
        (TypeError("the answer is no object"), True),
        (_answer(500), True),
        (_answer(502), True),
        (_answer(400, GENERIC_400_TEXT), True),
        (_answer(400), False),
        (_answer(403), False),
        (_answer(404), False),
        (httpx.ConnectError("x"), False),
        (SoAuthError("the login failed"), False),
    ],
)
async def test_only_a_clear_refusal_lets_a_comment_go_again(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    campaign: _CampaignStep,
    error: Exception,
    held: bool,
) -> None:
    world.error = error
    assert await campaign.step(_logger(world, settings_kratos, outbox)) is False
    world.error = None
    audit, state = await _restart(world, settings_kratos, outbox)
    await flush(audit)
    assert await campaign.step(audit) is not held
    assert len(world.writes) == (1 if held else 2)
    assert ("did not confirm a comment at" in _so_leg(state, {"ok": True}).get("detail", "")) is (
        held
    )
    assert len(await _rows(outbox)) == (1 if held else 0)
    _one_result_for_each_intent(world)


async def test_a_held_comment_stands_one_time_on_status(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
) -> None:
    audit, state = await _restart(world, settings_kratos, outbox)
    world.error = _answer(500)
    await execute_write_tool(
        "add_case_comment",
        {"case_id": "case-7", "comment": "x", "change_id": 5},
        auth=MagicMock(),
        settings=settings_kratos,
        audit=audit,
        user="system:campaign",
        grid_record=write_exec.grid_write_record(state),
    )
    leg = _so_leg(state, {"ok": True})
    assert leg["kind"] == "writes_unconfirmed"
    assert leg["detail"].count("a comment at") == 1


@pytest.mark.parametrize("step", ["result landed", "no stop"])
@pytest.mark.parametrize("user", ["auto-ack", "casey"])
async def test_an_acknowledge_with_no_answer_is_held_after_a_restart(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    stops: list[Any],
    step: str,
    user: str,
) -> None:
    first = _logger(world, settings_kratos, outbox)
    world.error = httpx.ReadTimeout("no answer")
    if step == "no stop":
        assert (await _write(first, user=user))[1] is not None
    else:
        stops.append(await _killed_at(world, first, step, user=user))
    world.error = None
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await _write(audit, user="auto-ack") == (None, HELD_AFTER_STOP)
    await flush(audit)
    assert await _write(audit, user="auto-ack") == (None, HELD_AFTER_STOP)
    assert (
        f"Check that the alert {ALERT} is acknowledged." in _so_leg(state, {"ok": True})["detail"]
    )
    assert world.writes == [ALERT]
    _one_result_for_each_intent(world)
    # A person's try that gets no answer does not end the hold.
    world.error = httpx.ReadTimeout("no answer")
    await _write(audit)
    world.error = None
    assert await _write(audit, user="auto-ack") == (None, HELD_AFTER_STOP)
    # The read that finds the alert acknowledged ends it.
    world.acknowledged = True
    audit.outbox.reread_at = 0.0
    await flush(audit)
    assert not held_after_stop(audit, "ack_alert", _ack())
    assert await _rows(outbox) == []


async def test_the_same_process_sends_an_acknowledge_again(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
) -> None:
    """A second acknowledge changes nothing on the grid, and a slow grid is common."""
    audit, state = await _restart(world, settings_kratos, outbox)
    world.error = httpx.ReadTimeout("no answer")
    for _ in range(2):
        await _write(audit, user="auto-ack")
    world.error = None
    assert _so_leg(state, {"ok": True}) == {"ok": True}
    assert (await _write(audit, user="auto-ack"))[1] is None
    await flush(audit)
    assert await _rows(outbox) == []
    assert audit.outbox.stopped.writes == {}
    _one_result_for_each_intent(world)


async def test_two_tries_with_no_answer_stand_one_time_on_status(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
) -> None:
    first = _logger(world, settings_kratos, outbox)
    world.error = httpx.ReadTimeout("no answer")
    for _ in range(2):
        await _write(first, user="auto-ack")
    assert len(await _rows(outbox)) == 2
    audit, state = await _restart(world, settings_kratos, outbox)
    assert _so_leg(state, {"ok": True})["detail"].count(ALERT) == 1
    await flush(audit)
    assert len(await _rows(outbox)) == 1
    assert held_after_stop(audit, "ack_alert", _ack())


_CASE = {"case_title": "Beacon", "case_description": "One host."}


@pytest.mark.parametrize(
    "tool", ["escalate_to_case", "open_group_case", "open_finding_case", "open_campaign_case"]
)
@pytest.mark.parametrize("answer", [None, 500, 400], ids=["timeout", "5xx", "general 400"])
async def test_a_case_with_no_clear_answer_keeps_no_journal_row(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    answer: int | None,
) -> None:
    """The result says ``create_unknown``, and Status names the write until a restart.

    docs/AUDIT-CHAIN.md, section "Writes with no clear answer".
    """

    async def create(*, auth: Any, **args: Any) -> Any:
        return await world.tool(auth=auth, case_id=tool)

    monkeypatch.setattr(write_exec, "get_tool", lambda _name: SimpleNamespace(func=create))
    world.error = (
        httpx.ReadTimeout("no answer")
        if answer is None
        else SoApiError(f"{tool} returned {answer}: {GENERIC_400_TEXT}", status_code=answer)
    )
    audit, state = await _restart(world, settings_kratos, outbox)

    async def press() -> None:
        await execute_write_tool(
            tool,
            dict(_CASE),
            auth=MagicMock(),
            settings=settings_kratos,
            audit=audit,
            user="casey",
            grid_record=write_exec.grid_write_record(state),
        )

    await press()
    (result,) = world.of("result")
    assert (result["ok"], result["create_unknown"]) == (False, True)
    assert "outcome" not in result
    assert await _rows(outbox) == []
    assert "Security Onion did not confirm a" in _so_leg(state, {"ok": True})["detail"]
    # A restart ends the text, and so does a later write that lands.
    _audit, after = await _restart(world, settings_kratos, outbox)
    assert _so_leg(after, {"ok": True}) == {"ok": True}
    world.error = None
    await press()
    assert _so_leg(state, {"ok": True}) == {"ok": True}


async def test_a_comment_of_a_person_with_no_answer_keeps_no_journal_row(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    world: _World,
) -> None:
    world.error = httpx.ReadTimeout("no answer")
    await _write(
        _logger(world, settings_kratos, outbox),
        "add_case_comment",
        {"case_id": "case-7", "comment": "x"},
    )
    (result,) = world.of("result")
    assert result["ok"] is False
    assert "outcome" not in result
    assert await _rows(outbox) == []
