"""The pause of the unattended acknowledge of auto-triage.

Production, 27 hours to 2026-12-12: the audit trail could not take a record,
so each fail-closed acknowledge aborted. The inherited acknowledge loop went
on to the next candidate, and the next sweep tried the full list again. The
same alerts were tried about 270 times each: 125,843 aborted writes and
127,628 dropped audit records, about one failed index request each second
against a grid at its shard limit. Each candidate also made a second failed
provenance write, and the auto-triage status showed nothing.

These tests use the real write path (soc_ai.tools.write_exec) with an audit
logger that raises AuditWriteError, the error that the fail-closed audit trail
raises when a mutating record does not land.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from pydantic import SecretStr
from soc_ai.audit.logger import AuditLogger, AuditWriteError
from soc_ai.config import Settings
from soc_ai.errors import SoAuthError
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store.audit_outbox import AuditOutbox, StoppedWrite
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.tools import write_exec
from soc_ai.webui import autotriage as at
from soc_ai.webui import autotriage_health as ah

from tests.es_doubles import DynamicMappingES
from tests.test_analyst_verdict_guard import cite_source

RULE = "ET SCAN thing"
IDS = [f"ev-candidate-{i}" for i in range(5)]
T0 = datetime(2026, 12, 12, 8, 0, tzinfo=UTC)


@pytest.fixture
def settings(settings_kratos: Settings) -> Settings:
    return settings_kratos.model_copy(
        update={
            "bootstrap_admin_password": SecretStr("test-pw"),
            "webui_extra_detections": False,
            "auto_ack_fp_enabled": True,
        }
    )


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    """The clock of the pause. Set ``clock[0]`` to move the time."""
    now = [T0]
    monkeypatch.setattr(ah, "_now", lambda: now[0])
    return now


class _State:
    """app.state with the real ElasticClient over a fake low-level client."""

    def __init__(self, settings: Settings, low_level_es: Any) -> None:
        from soc_ai.so_client.elastic import ElasticClient

        self.settings = settings
        with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=low_level_es):
            self.elastic = ElasticClient(settings)
        engine = make_engine(settings)
        asyncio.run(run_migrations(engine))
        self.db_sessionmaker = make_sessionmaker(engine)


class _Audit:
    """An audit logger. While ``down`` a mutating record raises AuditWriteError."""

    def __init__(self, *, down: bool) -> None:
        self.down = down
        self.calls: list[tuple[str, bool]] = []

    async def log_kind(
        self, session_id: str, kind: str, payload: dict[str, Any], **kwargs: Any
    ) -> None:
        mutating = bool(kwargs.get("mutating", False))
        self.calls.append((kind, mutating))
        if self.down and mutating:
            raise AuditWriteError(failure="shard_limit")

    def intents(self) -> int:
        return sum(1 for kind, mutating in self.calls if kind == "tool_call" and mutating)

    def provenance(self) -> int:
        return sum(1 for kind, _m in self.calls if kind == "auto_ack_inherited")


def _hit(es_id: str, *, acknowledged: bool = False, severity: str = "low") -> dict[str, Any]:
    event: dict[str, Any] = {"severity_label": severity}
    if acknowledged:
        event["acknowledged"] = True
    return {
        "_id": es_id,
        "_source": {
            "@timestamp": "2026-12-12T06:41:00.000Z",
            "source": {"ip": "10.0.0.41"},
            "destination": {"ip": "10.0.0.1"},
            "rule": {"name": RULE},
            "event": event,
        },
    }


def _answer(hits: list[dict[str, Any]]) -> dict[str, Any]:
    return {"took": 1, "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}


def _es() -> AsyncMock:
    es = AsyncMock()
    es.search.return_value = _answer([_hit(i) for i in IDS])
    return es


def _grounded_source(settings: Settings) -> str:
    """A complete false positive whose run retrieved evidence."""

    async def _go() -> str:
        engine = make_engine(settings)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="src-ev", started_by="admin")
            await inv_svc.set_rule_name(db, inv.id, RULE)
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.9,
                rationale="Internal scanner.",
            )
            await cite_source(db, inv.id)
            await inv_svc.append_events(
                db,
                inv.id,
                [
                    {
                        "sequence": 1,
                        "kind": "tool_result",
                        "payload": {
                            "tool_name": "t_query_events",
                            "result": {"total": 3, "hits": [{"_id": "x"}]},
                        },
                    }
                ],
            )
        await engine.dispose()
        return inv.id

    return asyncio.run(_go())


def _so(*, missing: str | None = None, unreachable: bool = False) -> AsyncMock:
    """The Security Onion client. ``missing`` answers 404, ``unreachable`` raises."""

    async def request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if unreachable:
            raise httpx.ConnectError("All connection attempts failed")
        alert_id = kwargs["json"]["eventFilter"]["soc_id"]
        if alert_id == missing:
            return httpx.Response(404, text="not found")
        return httpx.Response(200, json={"updatedCount": 1})

    auth = AsyncMock()
    auth.request.side_effect = request
    return auth


class _Sweep:
    """One inherited acknowledge pass per call, on one status, like the scheduler."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.es = _es()
        self.state = _State(settings, self.es)
        self.source = _grounded_source(settings)
        self.status = at.AutoTriageStatus()

    def acks(self) -> list[at.InheritedAck]:
        return [
            at.InheritedAck(
                alert_es_id=i, rule_name=RULE, inherited_from=self.source, confidence=0.9
            )
            for i in IDS
        ]

    def run(
        self,
        audit: _Audit,
        auth: AsyncMock,
        acks: list[at.InheritedAck] | None = None,
        *,
        scheduled: bool = True,
    ) -> None:
        """One pass. ``scheduled`` is the pass of the scheduler, else of a press."""
        # The worker resets the per-batch counters before each batch.
        self.status.reset(active=True, total=0, skipped=0)
        ctx = SimpleNamespace(auth=auth, settings=self.settings, audit=audit)
        batch = self.acks() if acks is None else acks
        whole = {"ends_write_pause": True} if scheduled else {}
        asyncio.run(at._ack_inherited_fps(self.state, ctx, batch, self.status, **whole))

    def grid_holds(self, hits: list[dict[str, Any]]) -> None:
        self.es.search.return_value = _answer(hits)


def test_an_audit_outage_makes_one_write_and_opens_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=True)
    auth = _so()

    sweep.run(audit, auth)

    # One aborted write, and the sweep stops. Before the fix: 5 and 5.
    assert audit.intents() == 1
    # The audit write failed, so no second provenance write follows.
    assert audit.provenance() == 0
    # Fail-closed: no write reached Security Onion.
    auth.request.assert_not_awaited()
    assert sweep.status.inherited_acked == 0
    # The failed candidate and the 4 that were not tried wait.
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 5}
    pause = sweep.status.write_pause
    assert pause.cause == ah.WRITE_CAUSE_AUDIT
    assert pause.pause_since == T0
    assert pause.paused_until == T0 + ah.WRITE_PAUSE_FIRST


def test_a_sweep_inside_the_wait_makes_no_write_and_no_grid_read(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=True)
    auth = _so()
    sweep.run(audit, auth)
    searches = sweep.es.search.await_count

    clock[0] = T0 + ah.WRITE_PAUSE_FIRST - timedelta(seconds=1)
    sweep.run(audit, auth)

    assert audit.intents() == 1
    assert audit.provenance() == 0
    # The paused pass reads nothing off the grid either.
    assert sweep.es.search.await_count == searches
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 5}


def test_a_sweep_after_the_wait_tries_one_probe_and_the_wait_doubles(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=True)
    auth = _so()
    sweep.run(audit, auth)

    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    sweep.run(audit, auth)

    assert audit.intents() == 2
    assert audit.provenance() == 0
    pause = sweep.status.write_pause
    # The pause stays open from its first failure, and the next wait doubles.
    assert pause.pause_since == T0
    assert pause.paused_until == clock[0] + 2 * ah.WRITE_PAUSE_FIRST


def test_the_wait_stops_at_its_cap(settings: Settings, clock: list[datetime]) -> None:
    pause = ah.WritePause()
    at_time = T0
    for _ in range(12):
        pause.record_failure(ah.WRITE_CAUSE_AUDIT, at=at_time)
        at_time = pause.paused_until or at_time
    assert pause.paused_until is not None
    assert pause.paused_until - at_time <= ah.WRITE_PAUSE_MAX
    pause.record_failure(ah.WRITE_CAUSE_AUDIT, at=at_time)
    assert pause.paused_until == at_time + ah.WRITE_PAUSE_MAX


def test_a_probe_that_passes_closes_the_pause_and_resumes_all(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=True)
    auth = _so()
    sweep.run(audit, auth)

    audit.down = False
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    sweep.run(audit, auth)

    # The probe passed, so the same sweep acknowledges every candidate.
    assert auth.request.await_count == len(IDS)
    assert sweep.status.inherited_acked == len(IDS)
    assert sweep.status.inherited_refused == {}
    pause = sweep.status.write_pause
    assert pause.pause_since is None
    assert pause.paused_until is None
    assert pause.cause is None


def test_one_alert_that_fails_does_not_open_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=False)
    auth = _so(missing=IDS[1])

    sweep.run(audit, auth)

    # Every candidate was tried: a 404 for one alert says nothing of the others.
    assert auth.request.await_count == len(IDS)
    assert sweep.status.inherited_acked == len(IDS) - 1
    assert audit.provenance() == len(IDS)
    assert sweep.status.write_pause.pause_since is None
    assert at.ACK_PAUSED not in sweep.status.inherited_refused


def test_an_unreachable_grid_opens_the_pause(settings: Settings, clock: list[datetime]) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=False)
    auth = _so(unreachable=True)

    sweep.run(audit, auth)

    # A second alert confirms that the grid, and not one alert, failed.
    assert auth.request.await_count == 2
    assert sweep.status.write_pause.cause == ah.WRITE_CAUSE_GRID
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 5}
    # The audit trail took the intent records, so the provenance record of
    # each failed acknowledge lands too.
    assert audit.provenance() == 2


def _open_pause(sweep: _Sweep) -> None:
    sweep.run(_Audit(down=True), _so())
    assert sweep.status.write_pause.pause_since == T0


def test_a_pass_after_the_wait_with_nothing_to_write_ends_the_pause(
    settings: Settings, clock: list[datetime], caplog: pytest.LogCaptureFixture
) -> None:
    """Review 2026-12-12: the pause closed only on a write, so it stayed open with no end."""
    sweep = _Sweep(settings)
    _open_pause(sweep)
    # An analyst acknowledges the waiting alerts by hand. The planner feed
    # still lists them, so the candidates come back acknowledged.
    sweep.grid_holds([_hit(i, acknowledged=True) for i in IDS])
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    caplog.set_level(logging.INFO)
    auth = _so()

    sweep.run(_Audit(down=True), auth)

    auth.request.assert_not_awaited()
    pause = sweep.status.write_pause
    assert pause.pause_since is None
    assert pause.paused_until is None
    assert pause.cause is None
    assert at.ACK_PAUSED not in sweep.status.inherited_refused
    ends = [r for r in caplog.records if "The pause ends" in r.getMessage()]
    assert [r.levelno for r in ends] == [logging.INFO]


_NO_GROUPS: dict[str, Any] = {
    "took": 1,
    "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
    "aggregations": {"rules": {"buckets": []}},
}


def _plan(
    settings: Settings,
    status: at.AutoTriageStatus,
    *,
    blind: bool = False,
    groups: dict[str, Any] | None = None,
    press: dict[str, Any] | None = None,
) -> list[Any]:
    """One planning pass on ``status``, over the grid double of test_autotriage.

    The scheduled sweep (start_config_sweep) with a worker that does nothing,
    by default. ``press`` holds the arguments that POST /auto-triage gives
    plan_targets. ``groups`` is the answer of the group query. The default
    holds one group. Returns the planned inherited acknowledges.
    """
    from tests.test_autotriage import GROUPS_ES_RESPONSE, _FakeState, _make_es_side_effect

    es = AsyncMock()
    es.search.side_effect = (
        httpx.ConnectError("All connection attempts failed")
        if blind
        else _make_es_side_effect(groups_resp=GROUPS_ES_RESPONSE if groups is None else groups)
    )
    state = _FakeState(settings, es)
    setattr(state, at._STATE_ATTR, status)
    # The last pass left the slot claimed. The planner takes a free slot.
    status.active = False
    if press is not None:
        with contextlib.suppress(Exception):
            _targets, _skipped, acks = asyncio.run(at.plan_targets(state, **press))
            return list(acks)
        return []
    planned: list[Any] = []

    async def _worker(_s: Any, *, inherited_acks: Any = None, **_kw: Any) -> None:
        planned.extend(inherited_acks or [])
        status.active = False

    async def _scheduled() -> None:
        await at.start_config_sweep(state, started_by="auto-triage:scheduler")
        if status._task is not None:
            await status._task

    with patch.object(at, "run_auto_triage", _worker):
        asyncio.run(_scheduled())
    return planned


def test_a_sweep_with_no_candidate_after_the_wait_ends_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    """The operator turns auto_ack_fp_enabled off, so a sweep plans no candidate."""
    sweep = _Sweep(settings)
    _open_pause(sweep)
    off = settings.model_copy(update={"auto_ack_fp_enabled": False})

    clock[0] = T0 + ah.WRITE_PAUSE_FIRST - timedelta(seconds=1)
    assert _plan(off, sweep.status) == []
    # Inside the wait the pause holds: the audit trail failed a minute ago.
    assert sweep.status.write_pause.pause_since == T0

    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    assert _plan(off, sweep.status) == []
    assert sweep.status.write_pause.pause_since is None


def test_a_sweep_that_reads_an_empty_backlog_after_the_wait_ends_the_pause(
    settings: Settings, clock: list[datetime], caplog: pytest.LogCaptureFixture
) -> None:
    """Review 2026-12-12: the planner returned on an empty backlog before the pause check.

    The waiting alerts leave the window of the sweep, so the grid answers with
    no group. No alert waits, and the pause ends with its INFO line.
    """
    sweep = _Sweep(settings)
    _open_pause(sweep)

    clock[0] = T0 + ah.WRITE_PAUSE_FIRST - timedelta(seconds=1)
    assert _plan(settings, sweep.status, groups=_NO_GROUPS) == []
    # Inside the wait the pause holds: the audit trail failed a minute ago.
    assert sweep.status.write_pause.pause_since == T0

    clock[0] = T0 + timedelta(hours=2)
    caplog.set_level(logging.INFO)
    assert _plan(settings, sweep.status, groups=_NO_GROUPS) == []
    pause = sweep.status.write_pause
    assert pause.pause_since is None
    assert pause.paused_until is None
    assert pause.cause is None
    ends = [r for r in caplog.records if "The pause ends" in r.getMessage()]
    assert [r.levelno for r in ends] == [logging.INFO]


def test_a_blind_sweep_does_not_end_the_pause(settings: Settings, clock: list[datetime]) -> None:
    sweep = _Sweep(settings)
    _open_pause(sweep)
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    _plan(settings.model_copy(update={"auto_ack_fp_enabled": False}), sweep.status, blind=True)
    assert sweep.status.write_pause.pause_since == T0


def test_a_selection_with_no_inherited_candidate_does_not_end_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    """An explicit selection plans no inherited acknowledge.

    So an empty list says nothing of the alerts that wait.
    """
    sweep = _Sweep(settings)
    _open_pause(sweep)
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    sweep.run(_Audit(down=False), _so(), acks=[])
    assert sweep.status.write_pause.pause_since == T0


@pytest.mark.parametrize(
    "press",
    [
        {"time_range": "24h", "oql": 'rule.name:"ET POLICY other"'},
        {"time_range": "24h", "oql": None, "severities": ("critical",)},
    ],
    ids=["filter", "narrow band"],
)
def test_a_filtered_press_with_no_inherited_candidate_does_not_end_the_pause(
    settings: Settings, clock: list[datetime], press: dict[str, Any]
) -> None:
    """Review 2026-12-12: POST /auto-triage plans with the filter of the analyst.

    Its plan sees part of the backlog. So an empty list says nothing of the
    alerts that wait, and the pause holds after its wait.
    """
    sweep = _Sweep(settings)
    _open_pause(sweep)
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    assert _plan(settings, sweep.status, press=press) == []
    pause = sweep.status.write_pause
    assert pause.pause_since == T0
    assert pause.failures == 1


def test_a_filtered_press_whose_candidates_need_no_write_does_not_end_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    """The pass of a press acknowledges part of the backlog.

    Its candidates are acknowledged already, so it makes no write. Other
    alerts can still wait, and the pause holds.
    """
    sweep = _Sweep(settings)
    _open_pause(sweep)
    sweep.grid_holds([_hit(i, acknowledged=True) for i in IDS])
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    auth = _so()

    sweep.run(_Audit(down=False), auth, scheduled=False)

    auth.request.assert_not_awaited()
    assert sweep.status.write_pause.pause_since == T0


def test_a_cancelled_pass_does_not_end_the_pause(settings: Settings, clock: list[datetime]) -> None:
    sweep = _Sweep(settings)
    _open_pause(sweep)
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    sweep.status.reset(active=True, total=0, skipped=0)
    sweep.status.cancelled = True
    ctx = SimpleNamespace(auth=_so(), settings=settings, audit=_Audit(down=False))
    asyncio.run(at._ack_inherited_fps(sweep.state, ctx, sweep.acks(), sweep.status))
    assert sweep.status.write_pause.pause_since == T0


def test_the_waiting_count_leaves_out_acknowledged_and_refused_alerts(
    settings: Settings, clock: list[datetime]
) -> None:
    """Review 2026-12-12: the count changed meaning between the sweeps.

    The opening sweep counted the candidates from the failed one on. A sweep
    inside the wait counted every candidate, acknowledged ones too. The
    planner feed does not hide an acknowledged alert, so on prod the count
    held the earlier inherited acknowledges of the window.
    """
    sweep = _Sweep(settings)
    # Three alerts are acknowledged already, and one is high stakes.
    sweep.grid_holds(
        [
            _hit(IDS[0], acknowledged=True),
            _hit(IDS[1]),
            _hit(IDS[2], acknowledged=True),
            _hit(IDS[3], severity="critical"),
            _hit(IDS[4], acknowledged=True),
        ]
    )
    audit = _Audit(down=True)

    sweep.run(audit, _so())
    assert audit.intents() == 1
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 1, "high_stakes": 1}

    clock[0] = T0 + timedelta(seconds=30)
    sweep.run(audit, _so())
    # Inside the wait the count is the count of the sweep that tried.
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 1}
    assert audit.intents() == 1


def test_the_pause_logs_one_warning_and_one_info(
    settings: Settings, clock: list[datetime], caplog: pytest.LogCaptureFixture
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=True)
    auth = _so()
    caplog.set_level(logging.DEBUG)

    for minutes in (0, 0.5, 1, 2, 3, 10):
        clock[0] = T0 + timedelta(minutes=minutes)
        sweep.run(audit, auth)
    audit.down = False
    clock[0] = T0 + timedelta(hours=1)
    sweep.run(audit, auth)
    sweep.run(audit, auth)

    about = [r for r in caplog.records if "Automatic acknowledge" in r.getMessage()]
    assert [r.levelno for r in about if r.levelno >= logging.INFO] == [
        logging.WARNING,
        logging.INFO,
    ]
    # No line for each candidate for each sweep.
    assert not [r for r in caplog.records if "inherited-FP ack failed" in r.getMessage()]


def test_the_status_names_the_pause(settings: Settings, clock: list[datetime]) -> None:
    from soc_ai.api.webui.routes_autotriage import _at_status

    sweep = _Sweep(settings)
    sweep.run(_Audit(down=True), _so())
    sweep.status.active = False

    wire = _at_status(sweep.status)

    assert wire.ack_paused_since == "2026-12-12T08:00:00Z"
    assert wire.ack_paused_until == "2026-12-12T08:01:00Z"
    assert wire.ack_pause_cause == "audit"
    assert wire.inherited_refused == {at.ACK_PAUSED: 5}
    # A new batch keeps the pause: it spans batches.
    sweep.status.reset(active=False, total=0, skipped=0)
    assert _at_status(sweep.status).ack_paused_since == "2026-12-12T08:00:00Z"


def test_the_status_of_no_pause_is_empty(clock: list[datetime]) -> None:
    from soc_ai.api.webui.routes_autotriage import _at_status

    wire = _at_status(at.AutoTriageStatus())
    assert wire.ack_paused_since is None
    assert wire.ack_paused_until is None
    assert wire.ack_pause_cause is None


def _so_answers(effect: BaseException | httpx.Response) -> AsyncMock:
    """A Security Onion client whose every request raises ``effect`` or answers it."""

    async def request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if isinstance(effect, BaseException):
            raise effect
        return effect

    auth = AsyncMock()
    auth.request.side_effect = request
    return auth


# Review 2026-12-12: the class name of the error string missed most ways that a
# grid refuses or does not answer a write. Each of these fails the next write too.
_GRID_DOWN: dict[str, BaseException | httpx.Response] = {
    # KratosAuth.login when the manager does not answer the login flow.
    "login unreachable": SoAuthError(
        "Kratos login flow init failed: All connection attempts failed"
    ),
    # KratosAuth holds the login after SOC refused a session (prod, 2026-09-19).
    "login held": SoAuthError(
        "SOC refused the last session. soc-ai holds the login for 118 more seconds. "
        "Check the SO version and the login flow.",
        status_code=401,
    ),
    "credentials refused": SoAuthError("Kratos rejected credentials (HTTP 400)"),
    "401 on a held session": httpx.Response(401, text="Unauthorized"),
    "429": httpx.Response(429, text="Too Many Requests"),
    "502": httpx.Response(502, text="Bad Gateway"),
    "503": httpx.Response(503, text="Service Unavailable"),
    "504": httpx.Response(504, text="Gateway Timeout"),
    "connect error": httpx.ConnectError("All connection attempts failed"),
    "read timeout": httpx.ReadTimeout("timed out"),
    "builtin timeout": TimeoutError(),
    "os error": OSError(113, "No route to host"),
}

# A failure of one alert. The next alert can pass.
_ONE_ALERT: dict[str, BaseException | httpx.Response] = {
    "404": httpx.Response(404, text="not found"),
    "400": httpx.Response(400, text="The request could not be processed"),
    "bad argument": AttributeError("'NoneType' object has no attribute 'strip'"),
}


def _write_error(auth: AsyncMock, alert_id: str = "ev-candidate-0") -> str | None:
    async def go() -> str | None:
        _r, error = await write_exec.execute_write_tool(
            "ack_alert",
            {"alert_id": alert_id},
            auth=auth,
            settings=SimpleNamespace(so_timezone="UTC"),  # type: ignore[arg-type]
            audit=_Audit(down=False),
            user="auto-ack:inherited",
        )
        return error

    return asyncio.run(go())


@pytest.mark.parametrize("name", sorted(_GRID_DOWN))
def test_a_grid_that_refuses_or_does_not_answer_is_a_failure_of_every_write(name: str) -> None:
    error = _write_error(_so_answers(_GRID_DOWN[name]))
    assert error
    assert write_exec.systemic_failure(error) == "grid"


@pytest.mark.parametrize("name", sorted(_ONE_ALERT))
def test_a_failure_of_one_alert_is_not_a_failure_of_every_write(name: str) -> None:
    error = _write_error(_so_answers(_ONE_ALERT[name]))
    assert error
    assert write_exec.systemic_failure(error) is None


def test_a_bad_alert_id_is_not_a_failure_of_every_write() -> None:
    error = _write_error(_so(), alert_id="x y")
    assert error
    assert write_exec.systemic_failure(error) is None


def test_no_error_is_no_failure() -> None:
    assert write_exec.systemic_failure(None) is None
    assert write_exec.systemic_failure("") is None


@pytest.mark.parametrize("name", ["login unreachable", "502", "builtin timeout"])
def test_three_sweeps_with_the_grid_down_make_two_writes(
    name: str, settings: Settings, clock: list[datetime]
) -> None:
    """The first write fails, and the write of a second alert confirms the cause."""
    sweep = _Sweep(settings)
    audit = _Audit(down=False)
    auth = _so_answers(_GRID_DOWN[name])

    for _ in range(3):
        sweep.run(audit, auth)

    assert auth.request.await_count == 2
    assert audit.intents() == 2
    assert sweep.status.write_pause.cause == ah.WRITE_CAUSE_GRID
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 5}


def _so_one_bad(bad: str, effect: BaseException | httpx.Response) -> AsyncMock:
    """A Security Onion client that fails each write of the alert ``bad`` with ``effect``."""

    async def request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if kwargs["json"]["eventFilter"]["soc_id"] != bad:
            return httpx.Response(200, json={"updatedCount": 1})
        if isinstance(effect, BaseException):
            raise effect
        return effect

    auth = AsyncMock()
    auth.request.side_effect = request
    return auth


@pytest.mark.parametrize(
    ("position", "name"),
    [(0, "502"), (2, "read timeout"), (len(IDS) - 1, "502")],
    ids=["first", "middle", "last"],
)
def test_one_alert_that_fails_on_each_sweep_holds_back_no_other_alert(
    position: int,
    name: str,
    settings: Settings,
    clock: list[datetime],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Review 2026-12-12: one failed write opened the pause for each alert.

    The test write after the wait is the first candidate that passes the
    guards, so each test wrote the same alert and failed. The alerts behind
    it waited for as long as it stayed in the plan.
    """
    sweep = _Sweep(settings)
    audit = _Audit(down=False)
    auth = _so_one_bad(IDS[position], _GRID_DOWN[name])
    caplog.set_level(logging.WARNING)

    for n in range(4):
        clock[0] = T0 + n * timedelta(minutes=45)
        sweep.run(audit, auth)
        assert sweep.status.inherited_acked == len(IDS) - 1, n
        assert at.ACK_PAUSED not in sweep.status.inherited_refused
        assert sweep.status.write_pause.pause_since is None

    # Each sweep wrote each alert one time.
    assert auth.request.await_count == 4 * len(IDS)
    assert audit.provenance() == 4 * len(IDS)
    failed = [r for r in caplog.records if "inherited-FP ack failed" in r.getMessage()]
    assert len(failed) == 4
    assert all(IDS[position] in r.getMessage() for r in failed)


def test_a_failed_test_write_with_no_second_alert_keeps_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    """The test write of an open pause fails, and no other alert can tell the grid apart."""
    sweep = _Sweep(settings)
    _open_pause(sweep)
    only = sweep.acks()[:1]
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    auth = _so_answers(_GRID_DOWN["502"])

    sweep.run(_Audit(down=False), auth, acks=only)

    assert auth.request.await_count == 1
    pause = sweep.status.write_pause
    assert pause.pause_since == T0
    assert pause.failures == 2
    assert pause.paused_until == clock[0] + 2 * ah.WRITE_PAUSE_FIRST
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: 1}


def test_a_failed_test_write_and_an_answered_second_write_end_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    _open_pause(sweep)
    clock[0] = T0 + ah.WRITE_PAUSE_FIRST
    auth = _so_one_bad(IDS[0], _GRID_DOWN["504"])

    sweep.run(_Audit(down=False), auth)

    assert auth.request.await_count == len(IDS)
    assert sweep.status.inherited_acked == len(IDS) - 1
    assert sweep.status.write_pause.pause_since is None
    assert at.ACK_PAUSED not in sweep.status.inherited_refused


def test_the_real_write_path_names_its_own_failures() -> None:
    """The classes come from the strings that execute_write_tool builds."""

    async def go(audit: Any, auth: Any) -> str | None:
        _r, error = await write_exec.execute_write_tool(
            "ack_alert",
            {"alert_id": "ev-candidate-0"},
            auth=auth,
            settings=SimpleNamespace(so_timezone="UTC"),  # type: ignore[arg-type]
            audit=audit,
            user="auto-ack:inherited",
        )
        return error

    assert write_exec.systemic_failure(asyncio.run(go(_Audit(down=True), _so()))) == "audit"
    unreachable = asyncio.run(go(_Audit(down=False), _so(unreachable=True)))
    assert write_exec.systemic_failure(unreachable) == "grid"
    missing = asyncio.run(go(_Audit(down=False), _so(missing="ev-candidate-0")))
    assert missing is not None
    assert write_exec.systemic_failure(missing) is None


# ── The real audit logger at the shard limit ─────────────────────────────────
#
# Production, 2026-12-12: the grid held 1000 of 1000 shards and refused each new
# audit index. The audit logger now writes such a record to the newest audit
# index that exists, and it keeps a record of its own writes. These tests join
# that real logger to the write pause. A record that lands in the older index
# is a success, so the pause stays closed. A refusal with no index to fall back
# to raises AuditWriteError, so the pause opens, and the record of the writes
# counts one aborted write.

_DAILY_AUDIT_INDEX = "soc-ai-audit-2026.12.07"


def _audit_logger_on(grid: DynamicMappingES, settings: Settings) -> AuditLogger:
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=grid):
        elastic = ElasticClient(settings)
    return AuditLogger(settings, elastic)


def test_an_acknowledge_through_the_shard_limit_fallback_keeps_the_pause_closed(
    settings: Settings, clock: list[datetime]
) -> None:
    assert settings.audit_fail_closed is True
    grid = DynamicMappingES(free_shards=0)
    grid.make_index(_DAILY_AUDIT_INDEX)
    audit = _audit_logger_on(grid, settings)
    sweep = _Sweep(settings)
    auth = _so()

    sweep.run(audit, auth)  # type: ignore[arg-type]

    assert auth.request.await_count == len(IDS)
    assert sweep.status.inherited_acked == len(IDS)
    assert sweep.status.write_pause.pause_since is None
    # The intent, the result and the provenance of each acknowledge are in the
    # older index. The grid made no new index.
    assert sorted(grid.store) == [_DAILY_AUDIT_INDEX]
    assert len(grid.store[_DAILY_AUDIT_INDEX]) == 3 * len(IDS)
    health = audit.write_health
    assert (health.aborted, health.dropped) == (0, 0)
    assert health.component()["kind"] == "fallback"


def test_a_shard_limit_refusal_with_no_index_to_fall_back_to_opens_the_pause(
    settings: Settings, clock: list[datetime]
) -> None:
    grid = DynamicMappingES(free_shards=0)
    audit = _audit_logger_on(grid, settings)
    sweep = _Sweep(settings)
    auth = _so()

    sweep.run(audit, auth)  # type: ignore[arg-type]

    auth.request.assert_not_awaited()
    pause = sweep.status.write_pause
    assert pause.cause == ah.WRITE_CAUSE_AUDIT
    assert pause.pause_since == T0
    assert sweep.status.inherited_refused == {at.ACK_PAUSED: len(IDS)}
    health = audit.write_health
    assert (health.aborted, health.dropped) == (1, 0)
    assert health.last_failure == "shard_limit"
    assert health.state() == "failing"


def test_the_sweep_leaves_the_alert_of_a_stopped_acknowledge_open(
    settings: Settings,
) -> None:
    sweep = _Sweep(settings)
    audit = _Audit(down=False)
    box = AuditOutbox(sweep.state.db_sessionmaker)
    box.stopped.writes["w"] = StoppedWrite(
        "w", "ack_alert", {"alert_id": IDS[0]}, datetime.now(UTC)
    )
    audit.outbox = box  # type: ignore[attr-defined]
    auth = _so()
    sweep.run(audit, auth)
    sent = [c.kwargs["json"]["eventFilter"]["soc_id"] for c in auth.request.await_args_list]
    assert sent == IDS[1:]
    assert sweep.status.inherited_refused == {at.WRITE_NOT_KNOWN: 1}
