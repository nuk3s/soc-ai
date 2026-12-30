"""A failed investigation lends no automatic acknowledge (X-03, review 3 finding 1).

An investigation can fail after its report, so it can hold its evidence and its
citations. A verdict that a person then sets travels along the pair. The sweep
wrote an acknowledge to Security Onion for each open alert of that pair, with
no press of a person on those alerts. A complete investigation still lends it.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.api.recorder import InvestigationRecorder
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from soc_ai.webui import autotriage as at
from soc_ai.webui.alerts_query import AlertEvent

from tests.test_analyst_verdict_guard import _hit, _maker, _State
from tests.test_inherited_ack_verdict_hold import CITED, RULE, _acked, _coverage, _source

_SRC, _DST = "10.20.50.41", "198.51.100.249"
_KEY = inv_svc.pair_key(RULE, _SRC, _DST, None)
_OPEN = ["ev-sib-1", "ev-sib-2"]


def _event(es_id: str) -> AlertEvent:
    return AlertEvent(
        es_id=es_id,
        timestamp=datetime.now(UTC).isoformat(),
        src=_SRC,
        dst=_DST,
        severity="low",
        host="-",
        src_ip=_SRC,
        dst_ip=_DST,
    )


async def _seed(maker: Any, status: str, *, person: bool, older: str | None) -> None:
    """The source holds its report, its citations and its evidence, whatever its status."""
    if older is not None:
        async with maker() as db:
            inv = await inv_svc.create(
                db,
                alert_es_id="ev-old",
                started_by="t",
                rule_name=RULE,
                src_ip=_SRC,
                dest_ip=_DST,
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict=older,
                confidence=0.9,
                report={"verdict": older},
            )
    source = await _source(maker, citations=CITED, events=[_coverage(1.0)])
    async with maker() as db:
        row = await db.get(Investigation, source)
        row.status, row.src_ip, row.dest_ip = status, _SRC, _DST
        await db.commit()
        if person:
            await inv_svc.resolve(
                db,
                source,
                verdict="false_positive",
                confidence=1.0,
                rationale=None,
                recommended_actions=None,
                resolved_by="analyst1",
                resolved_via="manual",
            )


def _sweep(settings: Settings, maker: Any) -> tuple[list[Any], list[str]]:
    """One plan of the sweep and its acknowledges: the targets, and the alerts written."""
    settings.auto_ack_fp_enabled = True
    es = AsyncMock()
    es.search.return_value = {
        "took": 1,
        "hits": {"total": {"value": 2, "relation": "eq"}, "hits": [_hit(i) for i in _OPEN]},
    }
    state = _State(settings, maker, es)
    backlog = ({RULE: [_event(i) for i in _OPEN]}, [], 0)
    write = AsyncMock(return_value=({"ok": True}, None))

    async def go() -> list[Any]:
        with patch.object(at, "_read_backlog", AsyncMock(return_value=backlog)):
            targets, _skipped, acks = await at.plan_targets(
                state, time_range="24h", oql=None, severities=("low",)
            )
        ctx = SimpleNamespace(auth=AsyncMock(), settings=settings, audit=None)
        await at._ack_inherited_fps(state, ctx, acks, at.AutoTriageStatus())
        return targets

    with patch("soc_ai.tools.write_exec.execute_write_tool", write):
        targets = asyncio.run(go())
    return targets, _acked(write)


@pytest.mark.parametrize("status", ["error", "cancelled", "interrupted"])
@pytest.mark.parametrize("older", [None, "needs_more_info", "false_positive"])
def test_a_sweep_acknowledges_no_alert_for_a_failed_investigation(
    settings_kratos: Settings, older: str | None, status: str
) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    asyncio.run(_seed(maker, status, person=True, older=older))
    targets, written = _sweep(settings_kratos, maker)
    assert written == []
    # The verdict of the analyst still travels, so the sweep investigates none of them.
    assert targets == []


@pytest.mark.parametrize("person", [True, False], ids=["person", "model"])
def test_a_complete_investigation_still_lends_its_acknowledge(
    settings_kratos: Settings, person: bool
) -> None:
    """The control: the same source, complete, closes both open alerts."""
    maker = asyncio.run(_maker(settings_kratos))
    asyncio.run(_seed(maker, "complete", person=person, older="needs_more_info"))
    _targets, written = _sweep(settings_kratos, maker)
    assert sorted(written) == _OPEN


def test_the_pair_still_gives_the_verdict_of_the_analyst(settings_kratos: Settings) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    asyncio.run(_seed(maker, "error", person=True, older="needs_more_info"))

    async def read() -> tuple[str, str | None]:
        async with maker() as db:
            inv = (await inv_svc.latest_for_pairs(db, [_KEY], window_days=7))[_KEY]
            return inv.status, inv.verdict

    assert asyncio.run(read()) == ("error", "false_positive")


def test_an_investigation_that_fails_after_its_report_keeps_the_report(
    settings_kratos: Settings,
) -> None:
    """The route to the state of these tests: a time limit or a disconnect after the report."""
    maker = asyncio.run(_maker(settings_kratos))

    async def go() -> tuple[str, str | None, Any]:
        rec = InvestigationRecorder(maker, alert_id="src-ev", started_by="t", rule_name=RULE)
        run_id = await rec.start()
        report = {"verdict": "false_positive", "confidence": 0.9, "citations": CITED}
        await rec.record("triage_report", 1, report)
        await rec.finish("error")
        async with maker() as db:
            row = await db.get(Investigation, run_id)
            return row.status, row.verdict, row.report["citations"]

    assert asyncio.run(go()) == ("error", "false_positive", CITED)
