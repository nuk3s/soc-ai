"""The inherited acknowledge asks the verdict checks of the direct path (review 2026-12-21, Q4).

The direct auto-ack (``orchestrator.maybe_auto_ack_fp``) holds a false
positive whose report cites nothing, or none of whose citations resolved. The
inheritance fan-out (``autotriage._ack_inherited_fps``) lent the same verdict
to every alert of its group with no such check, the source alert included.
Both paths now ask ONE function, ``orchestrator.auto_ack_verdict_hold``.

Each hold has a negative control: a source that passes every check still
acknowledges each alert of its group.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent
from sqlalchemy import select

from tests.test_analyst_verdict_guard import _fan_out, _hit, _maker

RULE = "ET SCAN thing"
IDS = ["src-ev", "ev-sib-1", "ev-sib-2"]


async def _source(
    maker: Any,
    *,
    citations: list[str],
    events: list[dict[str, Any]] | None = None,
    local_verdict: str | None = None,
    context: dict[str, Any] | None = None,
    no_context: bool = False,
) -> str:
    """A complete false positive at 0.9 whose investigation retrieved evidence.

    The investigation records its indicator enrichment, with no hit unless
    *context* gives one. *no_context* leaves the record out.
    """
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id="src-ev", started_by="t", rule_name=RULE)
        await inv_svc.finalize(
            db,
            inv.id,
            status="complete",
            verdict="false_positive",
            confidence=0.9,
            rationale="The model read the flow.",
            report={
                "verdict": "false_positive",
                "confidence": 0.9,
                "citations": citations,
                "local_verdict": local_verdict,
            },
        )
        trail = [
            {
                "sequence": 1,
                "kind": "tool_result",
                "payload": {
                    "tool_name": "t_query_events",
                    "result": {"total": 1, "hits": [{"_id": "a"}]},
                },
            }
        ]
        if not no_context:
            trail.append(
                {
                    "sequence": 2,
                    "kind": "enriched_alert_context",
                    "payload": context if context is not None else {"enrichments": {}},
                }
            )
        for n, ev in enumerate(events or [], start=3):
            trail.append({"sequence": n, **ev})
        await inv_svc.append_events(db, inv.id, trail)
        return str(inv.id)


def _skips(maker: Any, inv_id: str) -> list[dict[str, Any]]:
    async def _go() -> list[dict[str, Any]]:
        async with maker() as db:
            rows = await db.scalars(
                select(InvestigationEvent.payload)
                .where(
                    InvestigationEvent.investigation_id == inv_id,
                    InvestigationEvent.kind == "auto_ack_skipped",
                )
                .order_by(InvestigationEvent.sequence)
            )
            return [dict(p) for p in rows.all()]

    return asyncio.run(_go())


def _acked(write: Any) -> list[str]:
    return [c.args[1]["alert_id"] for c in write.await_args_list]


def _coverage(ratio: float) -> dict[str, Any]:
    return {"kind": "citation_validation", "payload": {"round": 1, "coverage_ratio": ratio}}


# ── The note of a Zeek notice (sem-hold-5) ──────────────────────────────────


def _notice(es_id: str, note: str) -> dict[str, Any]:
    hit = _hit(es_id)
    hit["_source"].update({"rule": {}, "notice": {"note": note}})
    hit["_source"]["event"]["dataset"] = "zeek.notice"
    return hit


@pytest.mark.parametrize("read", [True, False])
def test_a_false_positive_on_one_note_closes_no_notice_of_another_note(
    settings_kratos: Settings, read: bool
) -> None:
    """One group holds each note of a pair. The operational note closed the ATTACK notice."""
    from tests import test_analyst_verdict_guard as guard

    notes = {
        "src-ev": "SSL::Invalid_Server_Cert",
        "op-2": "SSL::Invalid_Server_Cert",
        "atk-1": "ATTACK::Execution_Service_Creation",
    }
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=["(tool t_query_events)"], events=[_coverage(1.0)])
    )

    async def rename() -> None:
        async with maker() as db:
            row = await db.get(Investigation, source)
            row.rule_name = "zeek.notice"
            await db.commit()

    asyncio.run(rename())
    # Without the alert of the source, soc-ai cannot say that a note is its note.
    ids = ["src-ev", "op-2", "atk-1"] if read else ["op-2", "atk-1"]
    with patch.object(guard, "_hit", lambda i: _notice(i, notes[i])):
        write, status = _fan_out(settings_kratos, maker, source, ids)
    assert _acked(write) == (["src-ev", "op-2"] if read else [])
    assert status.inherited_refused == {"other_notice": 1 if read else 2}


# ── The shared function ─────────────────────────────────────────────────────


def test_the_shared_function_answers_the_reasons_of_the_direct_path() -> None:
    from soc_ai.agent.orchestrator import auto_ack_verdict_hold

    base: dict[str, Any] = {
        "confidence": 0.9,
        "threshold": 0.7,
        "investigated": True,
        "citations": 2,
        "coverage": 1.0,
        "oracle_dissent": False,
        "ioc_hit": False,
        "ioc_unread": False,
    }
    assert auto_ack_verdict_hold(**base) is None
    assert auto_ack_verdict_hold(**{**base, "confidence": 0.5}) == "below_threshold"
    assert auto_ack_verdict_hold(**{**base, "investigated": False}) == "no_investigation"
    assert auto_ack_verdict_hold(**{**base, "citations": 0}) == "uncited"
    assert auto_ack_verdict_hold(**{**base, "coverage": 0.0}) == "uncited"
    assert auto_ack_verdict_hold(**{**base, "coverage": None}) is None
    # The Oracle dissent comes first, as on the direct path.
    assert (
        auto_ack_verdict_hold(**{**base, "oracle_dissent": True, "citations": 0, "confidence": 0.1})
        == "oracle_dissent"
    )


def test_the_fan_out_asks_the_function_of_the_direct_path(settings_kratos: Settings) -> None:
    """One function for both writers: a stand-in answer of it reaches the fan-out."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=["(tool t_query_events)"]))
    with patch("soc_ai.agent.orchestrator.auto_ack_verdict_hold", return_value="uncited"):
        write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"uncited": 3}


# ── The citation check on the inherited path ────────────────────────────────


def test_a_source_that_cites_nothing_closes_no_alert(settings_kratos: Settings) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=[]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"uncited": 3}


def test_a_source_with_no_resolved_citation_closes_no_alert(settings_kratos: Settings) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=["flow 42"], events=[_coverage(0.0)]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"uncited": 3}


def test_the_hold_is_recorded_on_the_source_one_time(settings_kratos: Settings) -> None:
    """The source gets the ``auto_ack_skipped`` event of the direct path, with
    its reason. A second sweep adds no second event."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=[]))
    _fan_out(settings_kratos, maker, source, IDS)
    _fan_out(settings_kratos, maker, source, IDS)
    skips = _skips(maker, source)
    assert len(skips) == 1
    assert skips[0]["reason"] == "uncited"
    assert skips[0]["es_id"] == "src-ev"
    assert skips[0]["inherited"] is True
    assert skips[0]["citations"] == 0


def test_a_source_that_soc_ai_cannot_read_is_logged_one_time(
    settings_kratos: Settings, caplog: Any
) -> None:
    """The hold writes no event, so it leaves one log line for the source,
    and not one line on each sweep."""
    from soc_ai.webui import autotriage as at

    at._HOLD_LOGGED.clear()
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=["(tool t_query_events)"]))
    caplog.set_level("INFO", logger=at._LOGGER.name)
    with patch.object(inv_svc, "ack_source_facts", AsyncMock(return_value={})):
        _fan_out(settings_kratos, maker, source, IDS)
        write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"source_unread": 3}
    lines = [r.getMessage() for r in caplog.records if "source_unread" in r.getMessage()]
    assert len(lines) == 1
    assert source in lines[0]


def test_a_source_keeps_its_own_record_of_the_direct_path(settings_kratos: Settings) -> None:
    """The direct path decided first. Its record stands, and no second one follows."""
    maker = asyncio.run(_maker(settings_kratos))
    own = {"kind": "auto_ack_skipped", "payload": {"es_id": "src-ev", "reason": "uncited"}}
    source = asyncio.run(_source(maker, citations=[], events=[own]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"uncited": 3}
    assert [s["reason"] for s in _skips(maker, source)] == ["uncited"]
    assert "inherited" not in _skips(maker, source)[0]


def test_a_source_that_cites_resolved_evidence_still_closes_its_group(
    settings_kratos: Settings,
) -> None:
    """The negative control: every check passes, and each alert is acknowledged."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=["(tool t_query_events)"], events=[_coverage(1.0)])
    )
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == IDS
    assert status.inherited_refused == {}
    assert _skips(maker, source) == []


def test_the_coverage_of_a_report_the_oracle_wrote_is_not_read(
    settings_kratos: Settings,
) -> None:
    """The direct path passes no coverage when the Oracle wrote the report,
    because the local resolution measured other citations. The fan-out reads
    the coverage the same way."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(
            maker,
            citations=["(tool t_query_events)"],
            events=[_coverage(0.0)],
            local_verdict="needs_more_info",
        )
    )
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == IDS
    assert status.inherited_refused == {}


def test_a_store_that_cannot_read_the_source_refuses_every_write(
    settings_kratos: Settings,
) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=["(tool t_query_events)"]))
    boom = AsyncMock(side_effect=RuntimeError("db down"))
    with patch.object(inv_svc, "ack_source_facts", boom, create=True):
        write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"source_unread": 3}


# ── The Oracle dissent on the inherited path ────────────────────────────────


def _oracle(**payload: Any) -> dict[str, Any]:
    return {"kind": "oracle_adjudication", "payload": payload}


CITED = ["(tool t_query_events)"]


def test_a_source_the_oracle_disputed_closes_no_alert(settings_kratos: Settings) -> None:
    """The override gate withheld an Oracle true positive. The direct path
    held the source alert as ``oracle_dissent``, and the fan-out holds each
    alert of the group, the source alert included."""
    maker = asyncio.run(_maker(settings_kratos))
    withheld = _oracle(
        oracle_verdict="true_positive",
        override_withheld=True,
        withheld_reason="no_resolving_evidence",
        local_verdict="false_positive",
    )
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0), withheld]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"oracle_dissent": 3}
    skips = _skips(maker, source)
    assert [s["reason"] for s in skips] == ["oracle_dissent"]
    assert skips[0]["inherited"] is True


def test_a_stored_oracle_answer_of_another_class_holds_the_group(
    settings_kratos: Settings,
) -> None:
    """The shape of the review: an Oracle true positive with no withheld mark
    on a source that reads false positive. The fan-out holds it with its own
    reason. The words of ``oracle_dissent`` say that the Oracle cited no
    evidence, and that is false here."""
    maker = asyncio.run(_maker(settings_kratos))
    answer = _oracle(oracle_verdict="true_positive", local_verdict="false_positive")
    source = asyncio.run(_source(maker, citations=CITED, events=[answer]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"oracle_other_verdict": 3}
    skips = _skips(maker, source)
    assert [s["reason"] for s in skips] == ["oracle_other_verdict"]
    assert skips[0]["inherited"] is True


def test_each_surface_names_an_oracle_answer_of_another_verdict() -> None:
    """The texts of ``oracle_other_verdict`` say no word of missing evidence."""
    from soc_ai.api.webui._timeline import _ack_pending_note, _auto_ack_skip_reason
    from soc_ai.webui import rule_decisions as rd

    held = [
        type("E", (), {"kind": "auto_ack_skipped", "payload": {"reason": "oracle_other_verdict"}})()
    ]
    note = _ack_pending_note(held)
    assert note == (
        "The automatic acknowledge is on. The Oracle gave a verdict that is not a false positive. "
        "A person must acknowledge it."
    )
    dissent = [
        type("E", (), {"kind": "auto_ack_skipped", "payload": {"reason": "oracle_dissent"}})()
    ]
    assert "The Oracle gave another verdict and cited no evidence" in _ack_pending_note(dissent)
    assert _auto_ack_skip_reason({"reason": "oracle_other_verdict"}) == (
        "the Oracle gave another verdict"
    )
    label = rd.hold_label("oracle_other_verdict")
    assert label == "The Oracle gave a verdict that is not a false positive."
    assert rd.group_of("oracle_other_verdict") == rd.WEAK
    for text in (note, label):
        assert "cited no evidence" not in text
        assert "stands" not in text


def test_an_oracle_that_agrees_still_lets_the_group_close(settings_kratos: Settings) -> None:
    """The negative control: an Oracle false positive is no dissent."""
    maker = asyncio.run(_maker(settings_kratos))
    agrees = _oracle(oracle_verdict="false_positive", oracle_tool_calls=1)
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0), agrees]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == IDS
    assert status.inherited_refused == {}


# ── The direct path asks the same function ──────────────────────────────────


def _direct(report_kw: dict[str, Any] | None = None, **kw: Any) -> tuple[Any, Any]:
    """One call of the direct auto-ack on a benign alert. Returns (event, write)."""
    from soc_ai.agent.orchestrator import maybe_auto_ack_fp

    from tests.test_autotriage import TestMaybeAutoAckFp as T

    ctx = T._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
    report = T._make_report(verdict="false_positive", confidence=0.85)
    if report_kw:
        report = report.model_copy(update=report_kw)
    _ev, _audit, _captured = T._make_emit_audit()
    write = AsyncMock(return_value=({"ok": True}, None))
    # A read of the blocklist and MISP results with no hit, unless the test
    # names the indicators.
    kw.setdefault("ioc_indicators", [])
    with patch("soc_ai.agent.orchestrator.execute_write_tool", write):
        ev = asyncio.run(
            maybe_auto_ack_fp(
                report,
                "ev-abc",
                alert=T._make_alert(),
                ctx=ctx,
                emit_ev=_ev,
                audit_ev=_audit,
                investigated=True,
                **kw,
            )
        )
    return ev, write


def test_the_direct_path_asks_the_shared_function() -> None:
    with patch("soc_ai.agent.orchestrator.auto_ack_verdict_hold", return_value="uncited"):
        ev, write = _direct()
    write.assert_not_awaited()
    assert ev.kind == "auto_ack_skipped"
    assert ev.payload["reason"] == "uncited"


def test_the_direct_path_holds_a_reason_that_it_does_not_name() -> None:
    """A later reason of the shared function holds the fan-out. The direct
    path holds on it too, and never falls through to the write."""
    with patch("soc_ai.agent.orchestrator.auto_ack_verdict_hold", return_value="a_new_reason"):
        ev, write = _direct(citation_coverage=1.0)
    write.assert_not_awaited()
    assert ev.kind == "auto_ack_skipped"
    assert ev.payload["reason"] == "a_new_reason"


def test_the_direct_path_still_acknowledges_a_cited_report() -> None:
    ev, write = _direct(citation_coverage=1.0)
    write.assert_awaited_once()
    assert ev.kind == "auto_ack"


def test_the_direct_path_still_holds_an_uncited_report() -> None:
    ev, write = _direct({"citations": []})
    write.assert_not_awaited()
    assert ev.payload["reason"] == "uncited"
    assert ev.payload["citations"] == 0


def test_the_direct_path_still_holds_an_oracle_dissent_first() -> None:
    """The dissent comes before the citation check, as before the shared function."""
    ev, write = _direct({"citations": []}, oracle_dissent=True)
    write.assert_not_awaited()
    assert ev.payload["reason"] == "oracle_dissent"


# ── An alert with a verdict of its own ──────────────────────────────────────


async def _own_run(maker: Any, alert_es_id: str, verdict: str, status: str = "complete") -> str:
    """One model investigation of the alert itself, with no analyst on it."""
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id=alert_es_id, started_by="t", rule_name=RULE)
        await inv_svc.finalize(
            db,
            inv.id,
            status=status,
            verdict=verdict if status == "complete" else None,
            confidence=0.6,
            rationale="The model read the flow.",
            report={"verdict": verdict, "citations": CITED},
        )
        return str(inv.id)


def test_an_alert_whose_own_investigation_needs_more_info_stays_open(
    settings_kratos: Settings,
) -> None:
    """The group acknowledge and the rule decision hold such an alert. The
    fan-out holds it too. The other alerts of the group close."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    asyncio.run(_own_run(maker, "ev-sib-1", "needs_more_info"))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == ["src-ev", "ev-sib-2"]
    assert status.inherited_refused == {"own_verdict": 1}


def test_an_own_false_positive_or_a_running_investigation_holds_nothing(
    settings_kratos: Settings,
) -> None:
    """The negative control: only a complete verdict of its own that is not a
    false positive holds the alert."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    asyncio.run(_own_run(maker, "ev-sib-1", "false_positive"))
    asyncio.run(_own_run(maker, "ev-sib-2", "needs_more_info", status="running"))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == IDS
    assert status.inherited_refused == {}


async def _own_fp_with(maker: Any, alert_es_id: str, events: list[dict[str, Any]]) -> str:
    """The alert's own complete false positive at 0.9, with its auto-ack *events*."""
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id=alert_es_id, started_by="t", rule_name=RULE)
        await inv_svc.finalize(
            db,
            inv.id,
            status="complete",
            verdict="false_positive",
            confidence=0.9,
            rationale="The model read the flow.",
            report={"verdict": "false_positive", "confidence": 0.9, "citations": CITED},
        )
        await inv_svc.append_events(
            db, inv.id, [{"sequence": n, **ev} for n, ev in enumerate(events, start=1)]
        )
        return str(inv.id)


def _skip(reason: str, es_id: str) -> dict[str, Any]:
    return {"kind": "auto_ack_skipped", "payload": {"es_id": es_id, "reason": reason}}


def test_an_alert_whose_own_acknowledge_the_direct_path_held_stays_open(
    settings_kratos: Settings,
) -> None:
    """Review 2026-12-22, AA-2. The direct path held the acknowledge of the
    alert's own false positive, here for a blocklist hit in the Zeek records
    of its flow. The card of the alert says that a person must acknowledge
    it. A later verdict of a sibling does not close it."""
    maker = asyncio.run(_maker(settings_kratos))
    asyncio.run(_own_fp_with(maker, "ev-sib-1", [_skip("ioc_hit", "ev-sib-1")]))
    asyncio.run(_own_fp_with(maker, "ev-sib-2", [_skip("uncited", "ev-sib-2")]))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == ["src-ev"]
    assert status.inherited_refused == {"own_hold": 2}


def test_an_own_acknowledge_that_landed_or_a_high_stakes_hold_holds_nothing(
    settings_kratos: Settings,
) -> None:
    """The negative controls. An own acknowledge that landed is no hold. The
    fan-out asks the high-stakes guard again, with the standing rule
    decisions, so an own ``high_stakes`` hold does not hold the alert here."""
    maker = asyncio.run(_maker(settings_kratos))
    landed = {"kind": "auto_ack", "payload": {"es_id": "ev-sib-1", "success": True}}
    asyncio.run(_own_fp_with(maker, "ev-sib-1", [landed]))
    asyncio.run(_own_fp_with(maker, "ev-sib-2", [_skip("high_stakes", "ev-sib-2")]))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == IDS
    assert status.inherited_refused == {}


def test_a_store_that_cannot_read_the_own_verdicts_refuses_every_write(
    settings_kratos: Settings,
) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    boom = AsyncMock(side_effect=RuntimeError("db down"))
    with patch.object(inv_svc, "complete_verdicts_for_alerts", boom):
        write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"own_verdict_unread": 3}


@pytest.mark.parametrize("later", ["error", "running", "cancelled", "fallback", "old_fallback"])
def test_a_later_investigation_with_no_verdict_hides_no_own_hold(
    settings_kratos: Settings, later: str
) -> None:
    """A later attempt that gave no verdict removes neither the needs more info
    of the alert nor the hold of its own false positive. An older fallback
    row holds no ``is_fallback`` mark."""
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    asyncio.run(_own_run(maker, "ev-sib-1", "needs_more_info"))
    asyncio.run(_own_fp_with(maker, "ev-sib-2", [_skip("ioc_hit", "ev-sib-2")]))

    async def _unmark(run_id: str) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == run_id).values(is_fallback=None)
            )
            await db.commit()

    for alert_id in ("ev-sib-1", "ev-sib-2"):
        if "fallback" in later:
            run_id = asyncio.run(_own_fallback(maker, alert_id))
            if later == "old_fallback":
                asyncio.run(_unmark(run_id))
        else:
            asyncio.run(_own_run(maker, alert_id, "false_positive", status=later))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == ["src-ev"]
    assert status.inherited_refused == {"own_verdict": 1, "own_hold": 1}


def test_an_older_needs_more_info_of_the_alert_holds_the_inherited_acknowledge(
    settings_kratos: Settings,
) -> None:
    """The safety model names each complete investigation, and not the newest."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    asyncio.run(_own_run(maker, "ev-sib-1", "needs_more_info"))
    asyncio.run(_own_run(maker, "ev-sib-1", "false_positive"))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == ["src-ev", "ev-sib-2"]
    assert status.inherited_refused == {"own_verdict": 1}


async def _own_fallback(maker: Any, alert_es_id: str) -> str:
    """A pipeline fallback of the alert itself: ``complete`` with a placeholder
    ``needs_more_info`` that the model never reasoned to."""
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id=alert_es_id, started_by="t", rule_name=RULE)
        await inv_svc.finalize(
            db,
            inv.id,
            status="complete",
            verdict="needs_more_info",
            confidence=0.0,
            rationale="The gateway did not answer.",
            report={
                "verdict": "needs_more_info",
                "citations": [],
                "resolution": {"provenance": "pipeline_fallback"},
            },
        )
        return str(inv.id)


def test_an_own_pipeline_fallback_holds_nothing(settings_kratos: Settings) -> None:
    """A fallback is a failure, and the planner lets the sibling verdict
    cover the failed alert. The fan-out acknowledges it, as before."""
    from soc_ai.store.models import Investigation

    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    fallback = asyncio.run(_own_fallback(maker, "ev-sib-1"))

    async def _row() -> Any:
        async with maker() as db:
            return await db.get(Investigation, fallback)

    row = asyncio.run(_row())
    assert row.is_fallback is True
    assert inv_svc.blocks_rehunt(row) is False
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == IDS
    assert status.inherited_refused == {}


def test_an_own_verdict_hold_is_logged_one_time_for_each_alert(
    settings_kratos: Settings, caplog: Any
) -> None:
    """The hold writes no event, so it leaves one log line for the alert,
    and not one line on each sweep."""
    from soc_ai.webui import autotriage as at

    at._HOLD_LOGGED.clear()
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    asyncio.run(_own_run(maker, "ev-sib-1", "needs_more_info"))
    caplog.set_level("INFO", logger=at._LOGGER.name)
    _fan_out(settings_kratos, maker, source, IDS)
    _fan_out(settings_kratos, maker, source, IDS)
    lines = [r.getMessage() for r in caplog.records if "own_verdict" in r.getMessage()]
    assert len(lines) == 1
    assert "ev-sib-1" in lines[0]


# ── The store reads follow the grid lookup (review 2026-12-22, AA-4) ────────


def _fan_out_acked(
    settings: Settings, maker: Any, source: str, acked: set[str]
) -> tuple[Any, Any, dict[str, Any]]:
    """The fan-out over IDS, where the grid holds each id of *acked* as acknowledged.

    Returns the write, the status and a spy on each store read of the facts."""
    from types import SimpleNamespace

    from soc_ai.webui import autotriage as at

    from tests.test_analyst_verdict_guard import _hit, _State

    settings.auto_ack_fp_enabled = True
    hits = []
    for i in IDS:
        h = _hit(i)
        if i in acked:
            h["_source"]["event"]["acknowledged"] = True
        hits.append(h)
    es = AsyncMock()
    es.search.return_value = {
        "took": 1,
        "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits},
    }
    state = _State(settings, maker, es)
    status = at.AutoTriageStatus()
    acks = [
        at.InheritedAck(alert_es_id=i, rule_name=RULE, inherited_from=source, confidence=0.9)
        for i in IDS
    ]
    ctx = SimpleNamespace(auth=AsyncMock(), settings=settings, audit=None)
    write = AsyncMock(return_value=({"ok": True}, None))
    spies = {
        "ack_source_facts": AsyncMock(side_effect=inv_svc.ack_source_facts),
        "complete_verdicts_for_alerts": AsyncMock(side_effect=inv_svc.complete_verdicts_for_alerts),
    }
    with (
        patch("soc_ai.tools.write_exec.execute_write_tool", write),
        patch.object(inv_svc, "ack_source_facts", spies["ack_source_facts"]),
        patch.object(
            inv_svc, "complete_verdicts_for_alerts", spies["complete_verdicts_for_alerts"]
        ),
    ):
        asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))
    return write, status, spies


def test_a_sweep_whose_candidates_are_all_acknowledged_reads_no_source(
    settings_kratos: Settings,
) -> None:
    """The planner feed does not hide acknowledged alerts. A steady sweep
    plans mostly such alerts, and it read the stored payload of each source."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    write, status, spies = _fan_out_acked(settings_kratos, maker, source, set(IDS))
    write.assert_not_awaited()
    assert status.inherited_refused == {}
    spies["ack_source_facts"].assert_not_awaited()
    spies["complete_verdicts_for_alerts"].assert_not_awaited()


def test_the_store_reads_name_only_the_open_candidates(settings_kratos: Settings) -> None:
    """The negative control: the open alert still gets every check and its write."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    write, _status, spies = _fan_out_acked(settings_kratos, maker, source, {"src-ev", "ev-sib-1"})
    assert _acked(write) == ["ev-sib-2"]
    spies["ack_source_facts"].assert_awaited_once()
    asked = [c.args[1] for c in spies["complete_verdicts_for_alerts"].await_args_list]
    assert asked and all(ids == ["ev-sib-2"] for ids in asked)


@pytest.mark.parametrize("reason", ["below_threshold", "analyst_verdict", "earlier_true_positive"])
def test_a_source_alert_that_the_direct_path_held_stays_open(
    settings_kratos: Settings, reason: str
) -> None:
    """The safety page said that a later sweep can acknowledge the source alert
    itself. Its own hold stops that (lens-docs-5)."""
    maker = asyncio.run(_maker(settings_kratos))
    held = [_coverage(1.0), _skip(reason, "src-ev")]
    source = asyncio.run(_source(maker, citations=CITED, events=held))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert "src-ev" not in _acked(write)
    assert status.inherited_refused.get("own_hold") == 1
