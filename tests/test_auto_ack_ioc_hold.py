"""A blocklist or MISP hit on the alert holds the unattended acknowledge (review 2026-12-21, Q4).

A hit is evidence for escalation and never for clearing. The direct path and
the inheritance fan-out both ask ``orchestrator.auto_ack_verdict_hold``, and
both read the hits through ``gates.ioc_hit_indicators``. This is an owner
decision: hold the write, or only flag it. The default is hold.

Each hold has a negative control: an alert with no hit is still acknowledged.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.config import Settings

from tests.test_analyst_verdict_guard import _fan_out, _maker
from tests.test_inherited_ack_verdict_hold import (
    CITED,
    IDS,
    RULE,
    _acked,
    _coverage,
    _direct,
    _skips,
    _source,
)

HIT_IP = "198.51.100.7"


def _hit_context(kind: str = "blocklist_hits") -> dict[str, Any]:
    hit: dict[str, Any] = (
        {"indicator": HIT_IP, "indicator_type": "ip", "source": "internal_seed", "tags": ["test"]}
        if kind == "blocklist_hits"
        else {"source": "misp", "category": "ioc_match", "description": "test event"}
    )
    return {
        "enrichments": {
            "192.0.2.41": {
                "indicator": "192.0.2.41",
                "indicator_type": "ip",
                "blocklist_hits": [],
                "misp_hits": [],
            },
            HIT_IP: {"indicator": HIT_IP, "indicator_type": "ip", kind: [hit]},
        }
    }


def test_the_shared_function_holds_an_ioc_hit_after_the_citation_check() -> None:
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
    assert auto_ack_verdict_hold(**{**base, "ioc_hit": True}) == "ioc_hit"
    assert auto_ack_verdict_hold(**{**base, "ioc_hit": True, "citations": 0}) == "uncited"


def test_the_reading_of_a_stored_record_matches_the_live_reading() -> None:
    """One reading of the hits: the live context and its stored dump agree."""
    from soc_ai.agent.gates import _has_ioc_hit, ioc_hit_indicators
    from soc_ai.tools.get_alert_context import EnrichedAlertContext

    from tests.test_agent import _non_malware_benign_enriched

    for kind in ("blocklist_hits", "misp_hits"):
        dump = _non_malware_benign_enriched("ev-x").model_dump(mode="json")
        dump.update(_hit_context(kind))
        live = EnrichedAlertContext.model_validate(dump)
        assert _has_ioc_hit(live) is True
        assert ioc_hit_indicators(dump) == [HIT_IP]
    clean = _non_malware_benign_enriched("ev-x")
    assert _has_ioc_hit(clean) is False
    assert ioc_hit_indicators(clean.model_dump(mode="json")) == []
    assert ioc_hit_indicators(None) == []


def test_a_source_with_an_ioc_hit_closes_no_alert(settings_kratos: Settings) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_hit_context())
    )
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"ioc_hit": 3}
    skips = _skips(maker, source)
    assert [s["reason"] for s in skips] == ["ioc_hit"]
    assert skips[0]["indicators"] == [HIT_IP]
    assert skips[0]["indicator_feeds"] == [{"indicator": HIT_IP, "feeds": ["internal_seed"]}]


def test_the_feeds_of_a_hit_name_each_feed_and_misp() -> None:
    """The record of a hold names what lists the indicator (answer 15)."""
    from soc_ai.agent.gates import ioc_hit_feeds

    both = _hit_context()
    both["enrichments"][HIT_IP]["blocklist_hits"].append({"source": "abuse.ch ThreatFox"})
    both["enrichments"][HIT_IP]["misp_hits"] = [{"source": "misp"}]
    assert ioc_hit_feeds(both) == [
        {"indicator": HIT_IP, "feeds": ["MISP", "abuse.ch ThreatFox", "internal_seed"]}
    ]
    assert ioc_hit_feeds(_clean_pair_context()) == []
    assert ioc_hit_feeds(None) == []


def test_a_source_with_a_misp_hit_closes_no_alert(settings_kratos: Settings) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_hit_context("misp_hits"))
    )
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"ioc_hit": 3}


def test_a_source_with_no_enrichment_record_closes_no_alert(settings_kratos: Settings) -> None:
    """soc-ai cannot say that no indicator matched, so the group stays open."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)], no_context=True))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"ioc_unread": 3}
    assert _skips(maker, source) == []


def test_the_direct_path_holds_an_ioc_hit() -> None:
    feeds = [{"indicator": HIT_IP, "feeds": ["internal_seed"]}]
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=[HIT_IP], ioc_feeds=feeds)
    write.assert_not_awaited()
    assert ev.payload["indicator_feeds"] == feeds
    assert ev.kind == "auto_ack_skipped"
    assert ev.payload["reason"] == "ioc_hit"
    assert ev.payload["indicators"] == [HIT_IP]


def test_an_investigation_with_an_ioc_hit_on_its_alert_is_not_acknowledged(
    settings_kratos: Settings,
) -> None:
    """End to end: the run reads the hit of its own enrichment and passes it
    to the direct path. The verdict stays a false positive."""
    from soc_ai.tools.get_alert_context import EnrichedAlertContext

    from tests import test_analyst_verdict_guard as guard
    from tests.test_agent import _non_malware_benign_enriched

    def _with_hit(alert_id: str) -> Any:
        dump = _non_malware_benign_enriched(alert_id).model_dump(mode="json")
        dump["enrichments"].update(_hit_context()["enrichments"])
        return EnrichedAlertContext.model_validate(dump)

    maker = asyncio.run(_maker(settings_kratos))
    with patch.object(guard, "_non_malware_benign_enriched", _with_hit):
        events, write, _inv, _synth = asyncio.run(guard._rerun(settings_kratos, maker))
    write.assert_not_awaited()
    assert guard._payload(events, "triage_report")["verdict"] == "false_positive"
    skipped = guard._payload(events, "auto_ack_skipped")
    assert skipped["reason"] == "ioc_hit"
    assert skipped["indicators"] == [HIT_IP]
    assert skipped["indicator_feeds"] == [{"indicator": HIT_IP, "feeds": ["internal_seed"]}]


def test_an_investigation_with_no_ioc_hit_is_still_acknowledged(
    settings_kratos: Settings,
) -> None:
    """The negative control of the end to end test."""
    from tests import test_analyst_verdict_guard as guard

    maker = asyncio.run(_maker(settings_kratos))
    events, write, _inv, _synth = asyncio.run(guard._rerun(settings_kratos, maker))
    write.assert_awaited_once()
    assert [e.kind for e in events if e.kind.startswith("auto_ack")] == ["auto_ack"]


def test_each_surface_names_the_hold_of_an_ioc_hit() -> None:
    from soc_ai.api.webui._timeline import _ack_pending_note, _auto_ack_skip_reason
    from soc_ai.webui import rule_decisions as rd

    held = [type("E", (), {"kind": "auto_ack_skipped", "payload": {"reason": "ioc_hit"}})()]
    note = _ack_pending_note(held)
    # The hit is a reason to examine the alert, so the card orders no acknowledge.
    assert note == (
        "The automatic acknowledge is on. An indicator of this alert matched a blocklist or a "
        "MISP event. "
        "Examine the hit before you acknowledge the alert."
    )
    assert (
        _auto_ack_skip_reason({"reason": "ioc_hit"}) == "an indicator matched a blocklist or MISP"
    )
    assert rd.hold_label("ioc_hit") == (
        "An indicator of the alert matched a blocklist or a MISP event."
    )
    assert rd.group_of("ioc_hit") == rd.WEAK


# ── The own indicators of each alert on the inherited path ──────────────────

BAD_NAME = "listed.example.test"


def _clean_pair_context(*names: str) -> dict[str, Any]:
    """The enrichment of a source that read both addresses of the pair, and
    *names*, with no hit."""
    read = ["192.0.2.41", "192.0.2.1", *names]
    return {
        "enrichments": {i: {"indicator": i, "blocklist_hits": [], "misp_hits": []} for i in read}
    }


def _fan_out_alerts(
    settings: Settings,
    maker: Any,
    source: str,
    sni: dict[str, str],
    **ctx_extra: Any,
) -> tuple[Any, Any]:
    """The fan-out over IDS, where an alert of *sni* carries that SNI."""
    from types import SimpleNamespace

    from soc_ai.webui import autotriage as at

    from tests.test_analyst_verdict_guard import _hit, _State

    settings.auto_ack_fp_enabled = True
    hits = []
    for i in IDS:
        h = _hit(i)
        if i in sni:
            h["_source"]["ssl"] = {"server_name": sni[i]}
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
    ctx = SimpleNamespace(auth=AsyncMock(), settings=settings, audit=None, **ctx_extra)
    write = AsyncMock(return_value=({"ok": True}, None))
    with patch("soc_ai.tools.write_exec.execute_write_tool", write):
        asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))
    return write, status


def _listed() -> Any:
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit

    hit = BlocklistHit(indicator=BAD_NAME, indicator_type="domain", source="test", tags=())
    return BlocklistDB(domains={BAD_NAME: [hit]}, loaded_sources=["test"])


def test_a_sibling_whose_own_indicator_is_on_a_blocklist_stays_open(
    settings_kratos: Settings, caplog: Any
) -> None:
    """The source has no hit. A sibling of the same pair names a listed SNI.
    The fan-out reads the indicators of the sibling and holds it. The hold
    leaves one log line, and not one line on each sweep."""
    from soc_ai.webui import autotriage as at

    at._HOLD_LOGGED.clear()
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_clean_pair_context())
    )
    caplog.set_level("INFO", logger=at._LOGGER.name)
    write, status = _fan_out_alerts(
        settings_kratos, maker, source, {"ev-sib-1": BAD_NAME}, blocklist=_listed()
    )
    _fan_out_alerts(settings_kratos, maker, source, {"ev-sib-1": BAD_NAME}, blocklist=_listed())
    assert _acked(write) == ["src-ev", "ev-sib-2"]
    assert status.inherited_refused == {"ioc_hit": 1}
    lines = [r.getMessage() for r in caplog.records if "ioc_hit" in r.getMessage()]
    assert len(lines) == 1
    assert "ev-sib-1" in lines[0] and f"{BAD_NAME} (feed test)" in lines[0]


def test_a_sibling_with_an_unlisted_indicator_is_still_acknowledged(
    settings_kratos: Settings,
) -> None:
    """The negative control: the blocklist does not hold the name, and MISP is off."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_clean_pair_context())
    )
    write, status = _fan_out_alerts(
        settings_kratos, maker, source, {"ev-sib-1": "other.example.test"}, blocklist=_listed()
    )
    assert _acked(write) == IDS
    assert status.inherited_refused == {}


@pytest.mark.parametrize("misp", [None, object()])
@pytest.mark.parametrize("address", ["192.0.2.41", "192.0.2.1"])
def test_an_address_that_a_feed_lists_after_the_source_investigation_stays_open(
    settings_kratos: Settings, address: str, misp: Any
) -> None:
    """The source read both addresses with no hit. The blocklist of the sweep
    lists one of them, so each alert of the pair waits for a person."""
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit

    hit = BlocklistHit(indicator=address, indicator_type="ip", source="test", tags=())
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_clean_pair_context())
    )
    write, status = _fan_out_alerts(
        settings_kratos,
        maker,
        source,
        {},
        blocklist=BlocklistDB(ips={address: [hit]}, loaded_sources=["test"]),
        misp=misp,
    )
    write.assert_not_awaited()
    assert status.inherited_refused == {"ioc_hit": 3}


def test_a_name_that_a_feed_lists_after_the_source_investigation_stays_open(
    settings_kratos: Settings,
) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(
            maker, citations=CITED, events=[_coverage(1.0)], context=_clean_pair_context(BAD_NAME)
        )
    )
    write, status = _fan_out_alerts(
        settings_kratos, maker, source, {"ev-sib-1": BAD_NAME}, blocklist=_listed()
    )
    assert _acked(write) == ["src-ev", "ev-sib-2"]
    assert status.inherited_refused == {"ioc_hit": 1}


def test_a_lookup_that_raises_for_an_address_that_the_source_read_holds(
    settings_kratos: Settings,
) -> None:
    class _Broken:
        def lookup_ip(self, _ip: str) -> list[Any]:
            raise RuntimeError("test failure")

    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_clean_pair_context())
    )
    write, status = _fan_out_alerts(settings_kratos, maker, source, {}, blocklist=_Broken())
    write.assert_not_awaited()
    assert status.inherited_refused == {"ioc_unread": 3}


def test_with_misp_on_a_sibling_indicator_that_the_source_did_not_read_stays_open(
    settings_kratos: Settings,
) -> None:
    """soc-ai cannot say that MISP has no event for the name, so the sibling
    is held as ``ioc_unread``. A name that the source read holds nothing."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(
            maker,
            citations=CITED,
            events=[_coverage(1.0)],
            context=_clean_pair_context("seen.example.test"),
        )
    )
    write, status = _fan_out_alerts(
        settings_kratos,
        maker,
        source,
        {"ev-sib-1": "new.example.test", "ev-sib-2": "seen.example.test"},
        misp=object(),
    )
    assert _acked(write) == ["src-ev", "ev-sib-2"]
    assert status.inherited_refused == {"ioc_unread": 1}


def test_a_source_with_no_enrichment_record_is_logged_one_time(
    settings_kratos: Settings, caplog: Any
) -> None:
    from soc_ai.webui import autotriage as at

    at._HOLD_LOGGED.clear()
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)], no_context=True))
    caplog.set_level("INFO", logger=at._LOGGER.name)
    _fan_out(settings_kratos, maker, source, IDS)
    _fan_out(settings_kratos, maker, source, IDS)
    lines = [r.getMessage() for r in caplog.records if "ioc_unread" in r.getMessage()]
    assert len(lines) == 1
    assert source in lines[0]


# ── The direct path fails closed ────────────────────────────────────────────


def test_the_direct_path_holds_when_it_cannot_read_the_hits() -> None:
    """None means the enrichment did not dump. The write waits for a person."""
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=None)
    write.assert_not_awaited()
    assert ev.kind == "auto_ack_skipped"
    assert ev.payload["reason"] == "ioc_unread"


def test_an_enrichment_that_does_not_dump_reads_as_unread() -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators

    class _Broken:
        def model_dump(self, **_kw: Any) -> Any:
            raise ValueError("no dump")

    assert _ioc_indicators(_Broken()) is None
    assert _ioc_indicators(type("Ok", (), {"model_dump": lambda self, **_k: {}})()) == []


def test_each_surface_names_the_hold_of_unread_results() -> None:
    from soc_ai.api.webui._timeline import _ack_pending_note, _auto_ack_skip_reason
    from soc_ai.webui import rule_decisions as rd

    held = [type("E", (), {"kind": "auto_ack_skipped", "payload": {"reason": "ioc_unread"}})()]
    note = _ack_pending_note(held)
    assert note is not None and "could not read the blocklist and MISP results" in note
    assert _auto_ack_skip_reason({"reason": "ioc_unread"}) == (
        "soc-ai could not read the blocklist and MISP results"
    )
    assert rd.hold_label("ioc_unread") == (
        "soc-ai could not read the blocklist and MISP results of the alert."
    )
    assert rd.group_of("ioc_unread") == rd.WEAK


# ── A failed lookup is no hit (review 2026-12-22, AA-1) ─────────────────────
#
# The enrichment catches a blocklist or MISP failure, writes it to ``errors``
# and leaves both hit lists empty. That read as "no hit" on both paths.

FAILED_IP = "203.0.113.9"


class _MispDown:
    """A MISP client whose every search raises, as a MISP that times out does."""

    async def search_ioc(self, *_args: Any, **_kwargs: Any) -> list[Any]:
        raise TimeoutError("ReadTimeout")


def _failed_record(address: str = FAILED_IP) -> dict[str, Any]:
    """The dump of an IP enrichment whose MISP lookup raised."""
    from soc_ai.tools.enrichment import enrich_ip

    from tests.test_agent import _oracle_settings

    settings = _oracle_settings()
    record = asyncio.run(enrich_ip(address, settings=settings, misp=_MispDown()))  # type: ignore[arg-type]
    assert record.misp_hits == [] and record.blocklist_hits == []
    assert any(e.startswith("misp lookup failed") for e in record.errors)
    return record.model_dump(mode="json")


def _failed_context() -> dict[str, Any]:
    return {
        "enrichments": {
            "192.0.2.41": {"blocklist_hits": [], "misp_hits": []},
            FAILED_IP: _failed_record(),
        }
    }


def test_a_failed_lookup_is_an_unread_indicator() -> None:
    from soc_ai.agent.gates import ioc_hit_indicators, ioc_unread_indicators

    ctx = _failed_context()
    assert ioc_hit_indicators(ctx) == []
    assert ioc_unread_indicators(ctx) == [FAILED_IP]
    blocklist_failed = {
        "enrichments": {
            "x.example.test": {
                "not_checked_reason": "lookup_failed",
                "errors": ["blocklist lookup failed: boom"],
            }
        }
    }
    assert ioc_unread_indicators(blocklist_failed) == ["x.example.test"]
    # Negative controls: a clean record, a failure of another lookup and no dump.
    other = {
        "enrichments": {
            FAILED_IP: {"errors": ["maxmind lookup failed: gone"], "not_checked_reason": "no_feed"}
        }
    }
    assert ioc_unread_indicators(other) == []
    assert ioc_unread_indicators(_clean_pair_context()) == []
    assert ioc_unread_indicators(None) == []


def test_a_source_with_a_failed_misp_lookup_closes_no_alert(settings_kratos: Settings) -> None:
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(maker, citations=CITED, events=[_coverage(1.0)], context=_failed_context())
    )
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()
    assert status.inherited_refused == {"ioc_unread": 3}
    skips = _skips(maker, source)
    assert [s["reason"] for s in skips] == ["ioc_unread"]
    assert skips[0]["indicators"] == [FAILED_IP]


def _benign_with(enrichments: dict[str, Any], alert_id: str = "ev-x") -> Any:
    from soc_ai.tools.get_alert_context import EnrichedAlertContext

    from tests.test_agent import _non_malware_benign_enriched

    dump = _non_malware_benign_enriched(alert_id).model_dump(mode="json")
    dump["enrichments"] = enrichments
    return EnrichedAlertContext.model_validate(dump)


def _both_addresses_clean() -> dict[str, Any]:
    # The two addresses of _non_malware_benign_enriched.
    return {
        a: {"indicator": a, "indicator_type": "ip", "blocklist_hits": [], "misp_hits": []}
        for a in ("10.0.0.1", "8.8.8.8")
    }


def test_the_direct_path_reads_a_failed_lookup_as_unread() -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators

    assert _ioc_indicators(_benign_with(_both_addresses_clean())) == []
    failed = {**_both_addresses_clean(), "8.8.8.8": _failed_record("8.8.8.8")}
    assert _ioc_indicators(_benign_with(failed)) is None


def test_the_direct_path_holds_an_address_with_no_enrichment_record() -> None:
    """The stored map does not name the address, so soc-ai did not read it."""
    from soc_ai.agent.orchestrator import _ioc_indicators

    only_source = {"10.0.0.1": _both_addresses_clean()["10.0.0.1"]}
    assert _ioc_indicators(_benign_with(only_source)) is None


def test_an_investigation_whose_misp_lookup_failed_is_not_acknowledged(
    settings_kratos: Settings,
) -> None:
    """End to end: MISP raised during the enrichment. The verdict stays a
    false positive, and the write waits for a person."""
    from tests import test_analyst_verdict_guard as guard

    failed = {**_both_addresses_clean(), "8.8.8.8": _failed_record("8.8.8.8")}

    def _with_failure(alert_id: str) -> Any:
        return _benign_with(failed, alert_id)

    maker = asyncio.run(_maker(settings_kratos))
    with patch.object(guard, "_non_malware_benign_enriched", _with_failure):
        events, write, _inv, _synth = asyncio.run(guard._rerun(settings_kratos, maker))
    write.assert_not_awaited()
    assert guard._payload(events, "triage_report")["verdict"] == "false_positive"
    skipped = guard._payload(events, "auto_ack_skipped")
    assert skipped["reason"] == "ioc_unread"
    # The event names the lookup that failed (rv-hold-3).
    assert skipped["indicators"] == ["8.8.8.8"]


# ── An omitted feed argument holds (review 2026-12-22, AA-3) ────────────────


def test_an_omitted_feed_argument_holds_the_direct_write() -> None:
    """A caller that drops the keyword gets ``ioc_unread``, and no write."""
    from soc_ai.agent.orchestrator import _maybe_auto_ack_fp_gated, maybe_auto_ack_fp

    from tests.test_autotriage import TestMaybeAutoAckFp as T

    for fn in (maybe_auto_ack_fp, _maybe_auto_ack_fp_gated):
        ctx = T._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        _ev, _audit, _captured = T._make_emit_audit()
        omitted_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", omitted_write):
            held = asyncio.run(
                fn(  # type: ignore[operator]
                    T._make_report(verdict="false_positive", confidence=0.85),
                    "ev-abc",
                    alert=T._make_alert(),
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    citation_coverage=1.0,
                )
            )
        omitted_write.assert_not_awaited()
        assert held is not None and held.payload["reason"] == "ioc_unread", fn.__name__
    # The negative control: an empty list is a read with no hit.
    _ev, write = _direct(citation_coverage=1.0, ioc_indicators=[])
    write.assert_awaited_once()


def test_the_shared_function_takes_no_default_for_the_feed_facts() -> None:
    import inspect

    from soc_ai.agent.orchestrator import auto_ack_verdict_hold

    params = inspect.signature(auto_ack_verdict_hold).parameters
    for name in ("ioc_hit", "ioc_unread", "oracle_dissent"):
        assert params[name].default is inspect.Parameter.empty, name
    with pytest.raises(TypeError):
        auto_ack_verdict_hold(  # type: ignore[call-arg]
            confidence=0.9,
            threshold=0.7,
            investigated=True,
            citations=1,
            coverage=1.0,
            oracle_dissent=False,
            ioc_hit=False,
        )


# ── The indicator types of the direct path (answer 15 of 2026-12-22) ────────
#
# The hold covers the two addresses of the alert and the DNS name, the DNS
# answer, the TLS name, the HTTP host and the file hash of the same connection.
# Each case runs the real enrichment over the Zeek records of the flow.

FLOW_ID = "1:h2feedflowtest="
SRC_IP = "192.0.2.41"
DST_IP = "198.51.100.20"
DNS_NAME = "name.example.test"
DNS_ANSWER_IP = "203.0.113.77"
DNS_ANSWER_NAME = "alias.example.test"
TLS_NAME = "tls.example.test"
HTTP_NAME = "web.example.test"
ALERT_SHA256 = "a" * 64
FLOW_SHA256 = "b" * 64
FLOW_MD5 = "c" * 32
FLOW_SHA1 = "9" * 40
# A name of another connection of the same host. The hold must not read it.
OTHER_NAME = "other-flow.example.test"

# The cases: the listed indicator and its type in the blocklist.
INDICATOR_CASES = {
    "source_address": (SRC_IP, "ip"),
    "destination_address": (DST_IP, "ip"),
    "dns_name": (DNS_NAME, "domain"),
    "dns_answer_address": (DNS_ANSWER_IP, "ip"),
    "dns_answer_name": (DNS_ANSWER_NAME, "domain"),
    "tls_name": (TLS_NAME, "domain"),
    "http_host": (HTTP_NAME, "domain"),
    "file_hash_of_the_alert": (ALERT_SHA256, "sha256"),
    "file_hash_of_the_flow_sha256": (FLOW_SHA256, "sha256"),
    "file_hash_of_the_flow_md5": (FLOW_MD5, "md5"),
    "file_hash_of_the_flow_sha1": (FLOW_SHA1, "sha1"),
}


def _zeek(es_id: str, dataset: str, **extra: Any) -> dict[str, Any]:
    source = {
        "@timestamp": "2026-06-12T06:41:01.000Z",
        "event": {"dataset": dataset, "module": "zeek"},
        "network": {"community_id": FLOW_ID},
        "source": {"ip": SRC_IP},
        "destination": {"ip": DST_IP},
        **extra,
    }
    return {"_id": es_id, "_source": source}


def _flow_records(**names: str) -> list[dict[str, Any]]:
    import json

    tls_name = names.get("tls_name", TLS_NAME)
    http_name = names.get("http_name", HTTP_NAME)
    return [
        _zeek(
            "z-dns",
            "zeek.dns",
            dns={"query": {"name": DNS_NAME}},
            message=json.dumps({"query": DNS_NAME, "answers": [DNS_ANSWER_NAME, DNS_ANSWER_IP]}),
        ),
        _zeek("z-ssl", "zeek.ssl", ssl={"server_name": tls_name}),
        _zeek("z-http", "zeek.http", http={"virtual_host": http_name}),
        # The names of Security Onion: the MD5 in ``hash.md5``.
        _zeek("z-file-1", "zeek.file", hash={"md5": FLOW_MD5, "sha1": FLOW_SHA1}),
        _zeek("z-file-2", "zeek.files", file={"hash": {"sha256": FLOW_SHA256}}),
    ]


def _flow_grid(
    settings: Settings, records: Any = None, alert_extra: dict[str, Any] | None = None
) -> Any:
    """A grid that answers the flow pivot with the flow, and the host pivot
    with a record of another connection.

    *records* replaces the flow. An exception there is a flow pivot that fails.
    *alert_extra* adds fields to the alert document.
    """
    from soc_ai.so_client.elastic import ElasticClient

    alert = {
        "_id": "ev-abc",
        "_source": {
            "@timestamp": "2026-06-12T06:41:00.000Z",
            "event": {"severity_label": "low", "dataset": "endpoint.events.network"},
            "host": {"name": "ws-1"},
            "rule": {"name": RULE},
            "network": {"community_id": FLOW_ID},
            "source": {"ip": SRC_IP},
            "destination": {"ip": DST_IP},
            "file": {"hash": {"sha256": ALERT_SHA256}},
            **(alert_extra or {}),
        },
    }
    other = _zeek("z-other", "zeek.ssl", ssl={"server_name": OTHER_NAME})
    other["_source"]["network"] = {"community_id": "1:anotherflow="}

    async def _search(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        query = kwargs.get("query") or (kwargs.get("body") or {}).get("query") or {}
        must = (query.get("bool") or {}).get("must")
        first = must[0] if isinstance(must, list) and must else {}
        term = first.get("term") or {}
        if "network.community_id" in term:
            if isinstance(records, Exception):
                raise records
            hits = _flow_records() if records is None else records
        elif "host.name" in term:
            hits = [other]
        elif kwargs.get("size") == 0 or (kwargs.get("body") or {}).get("size") == 0:
            hits = []
        elif "ev-abc" in str(query) and "must_not" not in str(query):
            hits = [alert]
        else:
            hits = []
        return {"took": 1, "hits": {"total": {"value": len(hits)}, "hits": hits}}

    es = AsyncMock()
    es.search.side_effect = _search
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es):
        return ElasticClient(settings)


def _flow_context(
    settings: Settings,
    listed: dict[str, str],
    *,
    records: Any = None,
    alert_extra: dict[str, Any] | None = None,
    **kw: Any,
) -> Any:
    """The enriched context of the alert, with the indicators of *listed* on a blocklist."""
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
    from soc_ai.enrichment.cloud_tags import CloudPrefixDB
    from soc_ai.enrichment.maxmind import MaxmindReader
    from soc_ai.tools.enrichment import EnrichmentContext
    from soc_ai.tools.get_alert_context import get_enriched_alert_context

    db = BlocklistDB(loaded_sources=["threatfox"])
    tables = {"ip": db.ips, "domain": db.domains}
    for indicator, kind in listed.items():
        tables.get(kind, db.hashes)[indicator] = [
            BlocklistHit(
                indicator=indicator,
                indicator_type=kind,
                source="abuse.ch ThreatFox",
                tags=(),
            )
        ]
    return asyncio.run(
        get_enriched_alert_context(
            "ev-abc",
            elastic=_flow_grid(settings, records, alert_extra),
            settings=settings,
            enrichment=EnrichmentContext(
                blocklist=db, maxmind=MaxmindReader(), cloud=CloudPrefixDB()
            ),
            **kw,
        )
    )


@pytest.mark.parametrize("case", list(INDICATOR_CASES))
def test_the_direct_path_holds_each_indicator_type_of_the_connection(
    settings_kratos: Settings, case: str
) -> None:
    from soc_ai.agent.gates import _has_ioc_hit
    from soc_ai.agent.orchestrator import _ioc_indicators

    indicator, kind = INDICATOR_CASES[case]
    ctx = _flow_context(settings_kratos, {indicator: kind})
    assert _has_ioc_hit(ctx) is True
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_hit"
    assert ev.payload["indicators"] == [indicator]


def test_the_flow_pivot_asks_for_the_ten_oldest_documents_near_the_alert(
    settings_kratos: Settings,
) -> None:
    """docs/SAFETY_MODEL.md states these limits. A change here changes that page."""
    from soc_ai.tools.get_alert_context import get_alert_context

    grid = _flow_grid(settings_kratos)
    asyncio.run(get_alert_context("ev-abc", elastic=grid, settings=settings_kratos))
    (call,) = [
        c.kwargs
        for c in grid._client.search.await_args_list
        if "'term': {'network.community_id'" in str(c.kwargs)
    ]
    body = {**(call.get("body") or {}), **call}
    assert body["size"] == 10
    assert body["sort"] == [{"@timestamp": {"order": "asc"}}]
    (window,) = body["query"]["bool"]["filter"]
    assert window["range"]["@timestamp"] == {
        "gte": "2026-06-12T06:36:00+00:00",
        "lte": "2026-06-12T06:46:00+00:00",
    }
    # Another alert of the flow is not left out, so it counts toward the ten.
    assert "event.kind" not in str(body["query"]) and "suricata" not in str(body["query"])


def test_a_listed_name_of_another_connection_of_the_host_holds_nothing(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: the host pivot read the listed name, and the write goes out."""
    from soc_ai.agent.orchestrator import _ioc_indicators

    ctx = _flow_context(settings_kratos, {OTHER_NAME: "domain"})
    assert [e.zeek_ssl_server_name for e in ctx.host_events] == [OTHER_NAME]
    assert _ioc_indicators(ctx) == []
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_awaited_once()
    assert ev.kind == "auto_ack"


def test_a_flow_file_hash_with_no_hit_adds_no_record(settings_kratos: Settings) -> None:
    """The record of a clean flow hash would read as an unresolved indicator
    in the decision templates and in the web search condition."""
    ctx = _flow_context(settings_kratos, {})
    assert ctx.typed_zeek.file_md5s == [FLOW_MD5]
    assert {FLOW_MD5, FLOW_SHA1, FLOW_SHA256}.isdisjoint(ctx.enrichments)
    assert ALERT_SHA256 in ctx.enrichments


def test_a_failed_misp_lookup_of_a_flow_file_hash_reads_as_unread(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.gates import ioc_unread_indicators
    from soc_ai.agent.orchestrator import _ioc_indicators

    class _MispFailsForTheHash:
        async def search_ioc(self, value: str, **_kwargs: Any) -> list[Any]:
            if value == FLOW_MD5:
                raise TimeoutError("ReadTimeout")
            return []

    ctx = _flow_context(settings_kratos, {}, misp=_MispFailsForTheHash())
    assert ioc_unread_indicators(ctx.model_dump(mode="json")) == [FLOW_MD5]
    assert _ioc_indicators(ctx) is None


@pytest.mark.parametrize(
    ("indicator", "lookup"),
    [
        (DNS_NAME, "enrich_domain"),
        (DNS_ANSWER_NAME, "enrich_domain"),
        (DNS_ANSWER_IP, "enrich_ip"),
        (DST_IP, "enrich_ip"),
        (TLS_NAME, "enrich_domain"),
        (HTTP_NAME, "enrich_domain"),
        (ALERT_SHA256, "enrich_hash"),
        (FLOW_MD5, "enrich_hash"),
    ],
)
def test_the_direct_path_holds_an_indicator_whose_enrichment_raised(
    settings_kratos: Settings, indicator: str, lookup: str
) -> None:
    """The enrichment dropped the indicator, and the hold read that as no hit."""
    from soc_ai.agent.gates import ioc_unread_indicators
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.tools import enrichment

    real = getattr(enrichment, lookup)

    async def _raises(value: str, *args: Any, **kwargs: Any) -> Any:
        if value == indicator:
            raise RuntimeError("test failure")
        return await real(value, *args, **kwargs)

    with patch(f"soc_ai.tools.get_alert_context.{lookup}", _raises):
        ctx = _flow_context(settings_kratos, {})
    assert ioc_unread_indicators(ctx.model_dump(mode="json")) == [indicator]
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_unread"


@pytest.mark.parametrize(("cidr", "internal"), [("203.0.113.0/24", True), ("10.0.0.0/8", False)])
def test_the_record_of_an_enrichment_that_raised_states_internal_or_external(
    settings_kratos: Settings, cidr: str, internal: bool
) -> None:
    """An internal address marked external would go to the web search."""
    from ipaddress import ip_network

    from soc_ai.tools.enrichment import enrich_ip

    async def _raises(value: str, **kwargs: Any) -> Any:
        if value == DNS_ANSWER_IP:
            raise RuntimeError("test failure")
        return await enrich_ip(value, **kwargs)

    with patch("soc_ai.tools.get_alert_context.enrich_ip", _raises):
        ctx = _flow_context(settings_kratos, {}, internal_cidrs=[ip_network(cidr)])
    record = ctx.enrichments[DNS_ANSWER_IP]
    assert record.internal is internal
    assert record.not_checked_reason == "lookup_failed"


def test_the_graph_draws_no_listed_file_hash_as_a_peer() -> None:
    """The step of the timeline names the hold. No host contacted a file hash."""
    from types import SimpleNamespace

    from soc_ai.api.webui._timeline import _entity_graph

    hit = [{"source": "abuse.ch ThreatFox"}]
    enrichments = {
        SRC_IP: {"indicator_type": "ip"},
        DST_IP: {"indicator_type": "ip"},
        FLOW_MD5: {"indicator_type": "md5", "blocklist_hits": hit},
        TLS_NAME: {"indicator_type": "domain", "blocklist_hits": hit},
    }
    inv: Any = SimpleNamespace(src_ip=SRC_IP, dest_ip=DST_IP, verdict="false_positive")
    alert = {"source_ip": SRC_IP, "destination_ip": DST_IP}
    nodes, _edges, note = _entity_graph(alert, enrichments, inv)
    assert [n["id"] for n in nodes] == [SRC_IP, DST_IP, TLS_NAME]
    assert note is not None and "contacted 2 peers" in note and FLOW_MD5 not in note


# ── A MISP outage through the real client (review 2026-12-22) ───────────────


def _context_with_real_misp(settings: Settings, answer: Any) -> Any:
    """The enriched context of the alert, with the real client over a mocked transport."""
    import httpx
    import respx
    from pydantic import HttpUrl, SecretStr
    from soc_ai.tools.enrichment import MispClient

    settings.misp_url = HttpUrl("https://misp.example.com")
    settings.misp_api_key = SecretStr("placeholder")
    with respx.mock(base_url="https://misp.example.com") as mock:
        route = mock.post("/attributes/restSearch")
        if isinstance(answer, httpx.Response):
            route.mock(return_value=answer)
        else:
            route.mock(side_effect=answer)
        return _flow_context(settings, {}, misp=MispClient(settings))


def _misp_answers() -> dict[str, Any]:
    import httpx

    return {
        "server_error": httpx.Response(503),
        "revoked_key": httpx.Response(403),
        "timeout": httpx.ReadTimeout("slow"),
        "no_connection": httpx.ConnectError("refused"),
        "clean": httpx.Response(200, json={"response": {"Attribute": []}}),
    }


@pytest.mark.parametrize("case", list(_misp_answers()))
def test_a_misp_outage_holds_both_paths(settings_kratos: Settings, case: str) -> None:
    """``clean`` is the negative control: MISP answers with no attribute."""
    from soc_ai.agent.orchestrator import _ioc_indicators

    ctx = _context_with_real_misp(settings_kratos, _misp_answers()[case])
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(
            maker,
            citations=CITED,
            events=[_coverage(1.0)],
            context=ctx.model_dump(mode="json"),
        )
    )
    inherited, status = _fan_out(settings_kratos, maker, source, IDS)
    if case == "clean":
        write.assert_awaited_once()
        assert _acked(inherited) == IDS
        return
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_unread"
    inherited.assert_not_awaited()
    assert status.inherited_refused == {"ioc_unread": 3}


# ── A server that the client names by address ───────────────────────────────

LITERAL = "203.0.113.200"


@pytest.mark.parametrize(
    ("field", "value", "indicator", "kind"),
    [
        ("http_name", LITERAL, LITERAL, "ip"),
        ("http_name", f"{LITERAL}:8080", LITERAL, "ip"),
        ("http_name", "[2001:db8::7]:8443", "2001:db8::7", "ip"),
        ("http_name", f"{HTTP_NAME}:8080", HTTP_NAME, "domain"),
        ("tls_name", LITERAL, LITERAL, "ip"),
        # A name can end with a dot. The client writes the HTTP host.
        ("http_name", f"{HTTP_NAME}.", HTTP_NAME, "domain"),
        ("http_name", f"{HTTP_NAME}.:8080", HTTP_NAME, "domain"),
        ("http_name", f"{LITERAL}.", LITERAL, "ip"),
        ("http_name", f"{LITERAL}.:8080", LITERAL, "ip"),
        ("tls_name", f"{TLS_NAME}.", TLS_NAME, "domain"),
    ],
)
def test_a_name_that_is_an_address_is_looked_up_as_one_on_both_paths(
    settings_kratos: Settings, field: str, value: str, indicator: str, kind: str
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    ctx = _flow_context(settings_kratos, {indicator: kind}, records=_flow_records(**{field: value}))
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_hit"
    assert ev.payload["indicators"] == [indicator]

    # The inherited path reads the same field of the alert document.
    hit = BlocklistHit(indicator=indicator, indicator_type=kind, source="test", tags=())
    db = BlocklistDB(loaded_sources=["test"])
    (db.ips if kind == "ip" else db.domains)[indicator] = [hit]
    names = {"http": {"virtual_host": value}} if field == "http_name" else {}
    names = names or {"ssl": {"server_name": value}}
    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": names})
    assert _candidate_ioc_hold(alert, {}, blocklist=db, misp_on=False) == ("ioc_hit", [indicator])


# ── The names of the alert document on the direct path ──────────────────────


@pytest.mark.parametrize(
    "document",
    [
        {"tls": {"client": {"server_name": TLS_NAME}}},
        {"url": {"domain": TLS_NAME}},
        {"http": {"virtual_host": f"{TLS_NAME}:8443"}},
    ],
)
def test_the_direct_path_reads_the_names_of_a_suricata_alert_with_no_flow_record(
    settings_kratos: Settings, document: dict[str, Any]
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators

    suricata = {"event": {"severity_label": "low", "dataset": "suricata.alert"}, **document}
    ctx = _flow_context(settings_kratos, {TLS_NAME: "domain"}, records=[], alert_extra=suricata)
    assert ctx.community_id_events == []
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_hit"
    assert ev.payload["indicators"] == [TLS_NAME]


def test_the_dns_block_of_a_suricata_alert_is_no_indicator(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL: Suricata writes the rule content there (issue #20)."""
    from soc_ai.agent.orchestrator import _ioc_indicators

    suricata = {
        "event": {"severity_label": "low", "dataset": "suricata.alert"},
        "dns": {"query": {"name": DNS_NAME}},
    }
    ctx = _flow_context(settings_kratos, {DNS_NAME: "domain"}, records=[], alert_extra=suricata)
    assert _ioc_indicators(ctx) == []


# ── A flow pivot that failed ────────────────────────────────────────────────


@pytest.mark.parametrize("failed", [True, False])
def test_a_failed_read_of_the_flow_holds_both_paths(
    settings_kratos: Settings, failed: bool
) -> None:
    """A flow with no record is the negative control: the grid answered."""
    from soc_ai.agent.orchestrator import _ioc_indicators, _ioc_unread_cause

    settings_kratos.es_max_retries = 0
    ctx = _flow_context(
        settings_kratos,
        {TLS_NAME: "domain"},
        records=RuntimeError("test failure") if failed else [],
    )
    assert ("network.community_id" in ctx.prefetch_gaps) is failed
    ev, write = _direct(
        citation_coverage=1.0,
        ioc_indicators=_ioc_indicators(ctx),
        ioc_unread_cause=_ioc_unread_cause(ctx),
    )
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(
        _source(
            maker,
            citations=CITED,
            events=[_coverage(1.0)],
            context=ctx.model_dump(mode="json"),
        )
    )
    inherited, status = _fan_out(settings_kratos, maker, source, IDS)
    if not failed:
        write.assert_awaited_once()
        assert _acked(inherited) == IDS
        return
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_unread"
    inherited.assert_not_awaited()
    assert status.inherited_refused == {"ioc_unread": 3}
    (skip,) = _skips(maker, source)
    assert skip["reason"] == "ioc_unread"
    # Both paths name the grid as the cause, and not the blocklist or MISP.
    assert ev.payload["cause"] == skip["cause"] == "flow_unread"


def test_an_investigation_whose_flow_was_not_read_records_the_cause(
    settings_kratos: Settings,
) -> None:
    """The whole pipeline passes the cause to the event of the direct path."""
    from tests import test_analyst_verdict_guard as guard

    def _with_gap(alert_id: str) -> Any:
        context = _benign_with(_both_addresses_clean(), alert_id)
        return context.model_copy(
            update={"prefetch_gaps": {"network.community_id": "TimeoutError"}}
        )

    maker = asyncio.run(_maker(settings_kratos))
    with patch.object(guard, "_non_malware_benign_enriched", _with_gap):
        events, write, _inv, _synth = asyncio.run(guard._rerun(settings_kratos, maker))
    write.assert_not_awaited()
    skipped = guard._payload(events, "auto_ack_skipped")
    assert (skipped["reason"], skipped["cause"]) == ("ioc_unread", "flow_unread")


def test_a_hold_for_a_failed_lookup_names_no_flow_cause(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL: the flow answered and MISP did not."""
    from soc_ai.agent.orchestrator import _ioc_indicators, _ioc_unread_cause

    ctx = _benign_with({**_both_addresses_clean(), FAILED_IP: _failed_record()})
    assert _ioc_indicators(ctx) is None
    assert _ioc_unread_cause(ctx) is None
    ev, _write = _direct(citation_coverage=1.0, ioc_indicators=None)
    assert ev.payload["reason"] == "ioc_unread" and "cause" not in ev.payload


def test_each_surface_names_a_flow_that_soc_ai_did_not_read() -> None:
    from soc_ai.api.webui._timeline import _ack_pending_note, _auto_ack_skip_reason
    from soc_ai.webui import rule_decisions as rd

    payload = {"reason": "ioc_unread", "cause": "flow_unread"}
    held = [type("E", (), {"kind": "auto_ack_skipped", "payload": payload})()]
    note = _ack_pending_note(held)
    assert note is not None and "blocklist" not in note
    assert "soc-ai could not read the records of the connection of this alert." in note
    assert "Investigate the alert again." in note
    assert _auto_ack_skip_reason(payload) == "soc-ai could not read the records of the connection"
    code = rd._reason_of(held, confidence=0.9, threshold=0.7, empty_read=False)
    assert code == "flow_unread"
    assert rd.hold_label(code) == (
        "soc-ai could not read the records of the connection of the alert. "
        "Investigate the alert again."
    )
    assert rd.group_of(code) == rd.WEAK


# ── A DNS record that holds its answers in its fields ───────────────────────


@pytest.mark.parametrize(
    ("answer_fields", "listed", "kind"),
    [
        ({"dns": {"resolved_ip": [DNS_ANSWER_IP]}}, DNS_ANSWER_IP, "ip"),
        ({"dns": {"answers": {"name": [DNS_ANSWER_NAME]}}}, DNS_ANSWER_NAME, "domain"),
        ({"dns.answers.name": DNS_ANSWER_IP}, DNS_ANSWER_IP, "ip"),
        ({"zeek": {"dns": {"answers": [DNS_ANSWER_IP]}}}, DNS_ANSWER_IP, "ip"),
    ],
)
def test_the_direct_path_reads_a_dns_answer_with_no_message(
    settings_kratos: Settings, answer_fields: dict[str, Any], listed: str, kind: str
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators

    record = _zeek("z-dns", "zeek.dns", **answer_fields)
    assert "message" not in record["_source"]
    ctx = _flow_context(settings_kratos, {listed: kind}, records=[record])
    assert ctx.typed_zeek.dns_answers == [listed]
    ev, write = _direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_not_awaited()
    assert ev.payload["reason"] == "ioc_hit"
    assert ev.payload["indicators"] == [listed]


def test_the_direct_path_reads_a_dns_answer_that_ends_with_a_dot(
    settings_kratos: Settings,
) -> None:
    """MISP gets the name with no dot too, because it compares the exact text."""
    from soc_ai.agent.orchestrator import _ioc_indicators

    asked: list[str] = []

    class _Misp:
        async def search_ioc(self, value: str, **_kwargs: Any) -> list[Any]:
            asked.append(value)
            return []

    record = _zeek("z-dns", "zeek.dns", dns={"answers": {"name": [f"{DNS_ANSWER_NAME}."]}})
    ctx = _flow_context(
        settings_kratos, {DNS_ANSWER_NAME: "domain"}, records=[record], misp=_Misp()
    )
    assert _ioc_indicators(ctx) == [DNS_ANSWER_NAME]
    assert DNS_ANSWER_NAME in asked and f"{DNS_ANSWER_NAME}." not in asked


# ── The web search and the file hash of the flow ────────────────────────────


@pytest.mark.parametrize(("indicator", "searched"), [(FLOW_MD5, False), (ALERT_SHA256, True)])
def test_a_failed_lookup_of_a_flow_file_hash_starts_no_web_search(
    settings_kratos: Settings, indicator: str, searched: bool
) -> None:
    """The file hash of the alert document is the negative control."""
    from soc_ai.agent.prompts import case_conditions, unresolved_external_indicator

    class _MispFails:
        async def search_ioc(self, value: str, **_kwargs: Any) -> list[Any]:
            if value == indicator:
                raise TimeoutError("ReadTimeout")
            return []

    ctx = _flow_context(settings_kratos, {}, misp=_MispFails())
    # The other indicators of the alert are answered.
    ctx.enrichments = {indicator: ctx.enrichments[indicator]}
    conditions = case_conditions(ctx, playbooks_available=False, web_search_available=True)
    assert conditions.web_search is searched
    assert unresolved_external_indicator(ctx) == (indicator if searched else None)


# ── The hold for each kind of alert record ──────────────────────────────────
#
# A Suricata alert carries its fields at the top level. A Sigma alert nests the
# matched document under ``event_data``. A Zeek ATTACK notice has no ``rule``
# block, so soc-ai reads no rule name for it. The hold must read all three.

ALERT_RECORDS: dict[str, dict[str, Any]] = {
    "suricata": {
        "event": {"dataset": "suricata.alert", "module": "suricata", "severity_label": "low"},
        "rule": {"name": RULE},
    },
    "sigma": {
        "event": {"dataset": "sigma.alert", "module": "sigma", "severity_label": "low"},
        "rule": {"name": RULE},
    },
    "notice": {
        "event": {"dataset": "zeek.notice", "module": "zeek"},
        "notice": {"note": "ATTACK::Discovery"},
        "rule": None,
    },
}
_FLOW_KEYS = ("network", "source", "destination", "file")


def _record(kind: str, **document: Any) -> dict[str, Any]:
    """The fields of one alert record of *kind*, with *document* where the grid has it."""
    evidence = {
        "network": {"community_id": FLOW_ID},
        "source": {"ip": SRC_IP},
        "destination": {"ip": DST_IP},
        "file": {"hash": {"sha256": ALERT_SHA256}},
        **document,
    }
    if kind != "sigma":
        return {**ALERT_RECORDS[kind], **evidence}
    top: dict[str, Any] = dict.fromkeys(_FLOW_KEYS)
    evidence.setdefault("event", {"dataset": "zeek.conn", "module": "zeek"})
    return {**top, **ALERT_RECORDS[kind], "event_data": evidence}


@pytest.mark.parametrize("case", list(INDICATOR_CASES))
@pytest.mark.parametrize("kind", list(ALERT_RECORDS))
def test_the_direct_path_reads_the_flow_of_each_kind_of_alert_record(
    settings_kratos: Settings, kind: str, case: str
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.so_client.fields import detection_kind_of_source

    indicator, listed_as = INDICATOR_CASES[case]
    ctx = _flow_context(settings_kratos, {indicator: listed_as}, alert_extra=_record(kind))
    assert detection_kind_of_source(_record(kind)) == kind
    assert _ioc_indicators(ctx) == [indicator]
    clean = _flow_context(settings_kratos, {}, alert_extra=_record(kind))
    assert _ioc_indicators(clean) == []
    failed = _flow_context(
        settings_kratos, {}, records=RuntimeError("test failure"), alert_extra=_record(kind)
    )
    assert _ioc_indicators(failed) is None


@pytest.mark.parametrize(
    "document", [{"ssl": {"server_name": TLS_NAME}}, {"url": {"domain": TLS_NAME}}]
)
@pytest.mark.parametrize("kind", list(ALERT_RECORDS))
def test_the_inherited_path_reads_the_document_of_each_kind_of_alert_record(
    kind: str, document: dict[str, Any]
) -> None:
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": _record(kind, **document)})
    for indicator, listed_as in (
        (SRC_IP, "ip"),
        (DST_IP, "ip"),
        (ALERT_SHA256, "sha256"),
        (TLS_NAME, "domain"),
    ):
        db = BlocklistDB(loaded_sources=["test"])
        table = {"ip": db.ips, "domain": db.domains, "sha256": db.hashes}[listed_as]
        table[indicator] = [
            BlocklistHit(indicator=indicator, indicator_type=listed_as, source="test", tags=())
        ]
        assert _candidate_ioc_hold(alert, {}, blocklist=db, misp_on=False) == (
            "ioc_hit",
            [indicator],
        )
    assert _candidate_ioc_hold(alert, {}, blocklist=BlocklistDB(), misp_on=False) is None


@pytest.mark.parametrize(
    "names",
    [
        {"tls": {"client": {"server_name": TLS_NAME}}},
        {"url": {"domain": TLS_NAME}},
        {"http": {"virtual_host": f"{TLS_NAME}:8443"}},
    ],
)
@pytest.mark.parametrize("dataset", ["suricata.alert", "endpoint.events.network", "squid.access"])
def test_both_paths_read_the_names_of_the_document_that_a_sigma_rule_matched(
    settings_kratos: Settings, dataset: str, names: dict[str, Any]
) -> None:
    """The nested document is no Zeek record, so no typed field holds its names."""
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    document = _record("sigma", event={"dataset": dataset}, **names)
    ctx = _flow_context(settings_kratos, {TLS_NAME: "domain"}, records=[], alert_extra=document)
    assert _ioc_indicators(ctx) == [TLS_NAME]

    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": document})
    hit = BlocklistHit(indicator=TLS_NAME, indicator_type="domain", source="test", tags=())
    db = BlocklistDB(domains={TLS_NAME: [hit]}, loaded_sources=["test"])
    assert _candidate_ioc_hold(alert, {}, blocklist=db, misp_on=False) == ("ioc_hit", [TLS_NAME])


# ── The names and the hashes of an endpoint document (sem-hold-3) ───────────

PROCESS_SHA256 = "d" * 64
PROCESS_MD5 = "e" * 32
FILE_MD5 = "f" * 32
FILE_SHA1 = "8" * 40

ENDPOINT_FIELDS: dict[str, tuple[dict[str, Any], str, str]] = {
    "dns_name": ({"dns": {"question": {"name": DNS_NAME}}}, DNS_NAME, "domain"),
    "dns_answer": ({"dns": {"resolved_ip": ["192.0.2.9", DNS_ANSWER_IP]}}, DNS_ANSWER_IP, "ip"),
    "process_sha256": ({"process": {"hash": {"sha256": PROCESS_SHA256}}}, PROCESS_SHA256, "sha256"),
    "process_md5": ({"process": {"hash": {"md5": PROCESS_MD5}}}, PROCESS_MD5, "md5"),
    "file_md5": ({"file": {"hash": {"md5": FILE_MD5}}}, FILE_MD5, "md5"),
    "file_sha1": ({"file": {"hash": {"sha1": FILE_SHA1}}}, FILE_SHA1, "sha1"),
    "process_sha1": ({"process": {"hash": {"sha1": FILE_SHA1}}}, FILE_SHA1, "sha1"),
}


def _endpoint_record(level: str, dataset: str, document: dict[str, Any]) -> dict[str, Any]:
    """*document* in a Sigma alert, or at the top level of an endpoint alert."""
    if level == "sigma":
        return _record("sigma", event={"dataset": dataset}, **document)
    top: dict[str, Any] = {"file": None}
    return {**top, "event": {"dataset": dataset, "severity_label": "low"}, **document}


def _on_blocklist(indicator: str, kind: str) -> Any:
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit

    db = BlocklistDB(loaded_sources=["test"])
    hit = BlocklistHit(indicator=indicator, indicator_type=kind, source="test", tags=())
    {"ip": db.ips, "domain": db.domains}.get(kind, db.hashes)[indicator] = [hit]
    return db


@pytest.mark.parametrize("case", list(ENDPOINT_FIELDS))
@pytest.mark.parametrize(
    ("level", "dataset"),
    [
        ("sigma", "endpoint.events.network"),
        ("sigma", "windows.sysmon_operational"),
        ("top", "endpoint.alerts"),
    ],
)
def test_both_paths_read_the_names_and_the_hashes_of_an_endpoint_document(
    settings_kratos: Settings, level: str, dataset: str, case: str
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    document, indicator, kind = ENDPOINT_FIELDS[case]
    record = _endpoint_record(level, dataset, document)
    ctx = _flow_context(settings_kratos, {indicator: kind}, records=[], alert_extra=record)
    assert _ioc_indicators(ctx) == [indicator]
    clean = _flow_context(settings_kratos, {}, records=[], alert_extra=record)
    assert _ioc_indicators(clean) == []

    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": record})
    listed = _on_blocklist(indicator, kind)
    assert _candidate_ioc_hold(alert, {}, blocklist=listed, misp_on=False) == (
        "ioc_hit",
        [indicator],
    )


@pytest.mark.parametrize("end", ["source", "destination"])
@pytest.mark.parametrize("level", ["sigma", "top"])
def test_both_paths_read_each_address_of_a_list(
    settings_kratos: Settings, level: str, end: str
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    second = "203.0.113.78"
    record = _endpoint_record(level, "endpoint.alerts", {end: {"ip": ["192.0.2.200", second]}})
    ctx = _flow_context(settings_kratos, {second: "ip"}, records=[], alert_extra=record)
    assert _ioc_indicators(ctx) == [second]
    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": record})
    # The pair key keeps the first address.
    assert getattr(alert, f"{end}_ip") == "192.0.2.200"
    listed = _on_blocklist(second, "ip")
    assert _candidate_ioc_hold(alert, {}, blocklist=listed, misp_on=False) == ("ioc_hit", [second])


@pytest.mark.parametrize("dataset", ["zeek.file", "zeek.files", "zeek.ssl"])
def test_the_plain_hash_names_are_read_on_a_file_record_only(
    settings_kratos: Settings, dataset: str
) -> None:
    """``hash.sha1`` on a TLS record is the hash of a certificate."""
    from soc_ai.enrichment.zeek_parser import parse_typed_zeek_fields
    from soc_ai.so_client.models import SoAlert
    from soc_ai.tools.get_alert_context import alert_document_indicators

    read = dataset != "zeek.ssl"
    hashes = {"hash": {"sha1": FILE_SHA1, "md5": FILE_MD5}}
    record = _record("sigma", event={"dataset": dataset}, **hashes)
    named = alert_document_indicators(SoAlert.from_es_hit({"_id": "ev-x", "_source": record}))
    assert (FILE_SHA1 in named, FILE_MD5 in named) == (read, read)
    typed = parse_typed_zeek_fields([SoAlert.from_es_hit(_zeek("z-1", dataset, **hashes))])
    assert typed.file_sha1s == ([FILE_SHA1] if read else [])
    assert "file_sha1s" not in typed.model_dump()


def test_the_dns_block_of_a_nested_suricata_record_is_no_indicator() -> None:
    """Suricata writes the rule content into that block, on each level."""
    from soc_ai.so_client.models import SoAlert
    from soc_ai.tools.get_alert_context import alert_document_indicators

    document = {"dns": {"question": {"name": DNS_NAME}}}
    for dataset, read in (("suricata.alert", False), ("endpoint.events.network", True)):
        record = _record("sigma", event={"dataset": dataset}, **document)
        alert = SoAlert.from_es_hit({"_id": "ev-x", "_source": record})
        assert (DNS_NAME in alert_document_indicators(alert)) is read


def test_a_process_hash_with_no_hit_adds_no_record_and_counts_as_read(
    settings_kratos: Settings,
) -> None:
    """A clean process hash stops no template. With MISP on, the inherited path
    knows that the source read it, so a sibling with the same process passes."""
    from soc_ai.so_client.models import SoAlert
    from soc_ai.webui.autotriage import _candidate_ioc_hold

    record = _endpoint_record("sigma", "endpoint.events.process", ENDPOINT_FIELDS["process_md5"][0])
    ctx = _flow_context(settings_kratos, {}, records=[], alert_extra=record)
    assert PROCESS_MD5 not in ctx.enrichments
    assert ctx.hashes_checked == [PROCESS_MD5]
    assert "hashes_checked" not in ctx.model_dump(mode="json")

    alert = SoAlert.from_es_hit({"_id": "ev-sib", "_source": record})
    source = dict.fromkeys([*ctx.enrichments, *ctx.hashes_checked])
    listed = _on_blocklist("198.51.100.99", "ip")
    assert _candidate_ioc_hold(alert, source, blocklist=listed, misp_on=True) is None
    assert _candidate_ioc_hold(alert, dict(ctx.enrichments), blocklist=listed, misp_on=True) == (
        "ioc_unread",
        [PROCESS_MD5],
    )


def test_the_fan_out_reads_the_checked_hashes_of_the_source(settings_kratos: Settings) -> None:
    """From the stored event of the source to the write, with MISP on."""
    from tests import test_analyst_verdict_guard as guard

    hit = guard._hit

    def _with_process(alert_id: str) -> dict[str, Any]:
        found = hit(alert_id)
        found["_source"]["process"] = {"hash": {"md5": PROCESS_MD5}}
        return found

    for checked, acked in (([PROCESS_MD5], IDS), ([], [])):
        maker = asyncio.run(_maker(settings_kratos))
        context = {**_clean_pair_context(), "hashes_checked": checked}
        source = asyncio.run(
            _source(maker, citations=CITED, events=[_coverage(1.0)], context=context)
        )
        with patch.object(guard, "_hit", _with_process):
            write, _status = _fan_out_alerts(settings_kratos, maker, source, {}, misp=object())
        assert _acked(write) == acked
