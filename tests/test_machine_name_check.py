"""A machine name that no record holds does not reach the analyst or a case (F3).

The 1.6.2 panel read "vpn01 (10.20.0.60) sent an OGNL expression to web01
(10.20.0.30)" on a stage ladder and in a Security Onion case. No record had
either name. The address now takes the place of the name. A name with no
address loses its sentence. A report with no reason left ends in needs more
info.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    RetryPromptPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.test import TestModel
from soc_ai.agent.gates import verdict_change_from_audit
from soc_ai.agent.narrative_grounding import tool_answers
from soc_ai.agent.orchestrator import investigate
from soc_ai.agent.triage import RecommendedAction, TriageReport
from soc_ai.config import Settings
from soc_ai.oracle.client import OracleResult
from soc_ai.so_client.models import SoAlert
from soc_ai.store.models import Base, HostDossier, HostDossierField, HostMachine
from soc_ai.webui.timeline_labels import title_for
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from tests.test_agent import (
    _fake_loop_investigator_with_zeek_call,
    _install_fake_iter,
    _make_ctx,
    _malware_signal_enriched,
    _run_synth_first,
    _strong_benign_candidate,
    _stub_enriched_alert_context,
)

STRUTS = (
    "vpn01 (10.20.0.60) sent an OGNL expression to web01 (10.20.0.30) on port 8080. "
    "No HTTP record shows an answer."
)
STRUTS_GROUNDED = (
    "10.20.0.60 sent an OGNL expression to 10.20.0.30 on port 8080. No HTTP record shows an answer."
)


def _report(summary: str, **over: Any) -> TriageReport:
    fields: dict[str, Any] = {
        "verdict": "false_positive",
        "confidence": 0.85,
        "summary": summary,
        "citations": ["alert.severity_label"],
        "recommended_actions": [],
    }
    return TriageReport(**{**fields, **over})


async def _final(settings: Settings, report: TriageReport, enriched: Any = None) -> list[Any]:
    settings.investigate_when_unsure = False
    return await _run_synth_first(
        _make_ctx(settings),
        report=report,
        candidate=_strong_benign_candidate(),
        enriched_factory=enriched,
    )


def _payload(events: list[Any], kind: str) -> dict[str, Any]:
    found: dict[str, Any] = next(e.payload for e in events if e.kind == kind)
    return found


@pytest.mark.asyncio
async def test_the_report_carries_the_address_and_an_event_names_the_names(
    settings_kratos: Settings,
) -> None:
    ack = RecommendedAction(
        tool_name="ack_alert",
        tool_args={"alert_id": "alert-001", "comment": "vpn01 is the VPN gateway."},
        rationale="The probe of vpn01 got no answer.",
    )
    events = await _final(settings_kratos, _report(STRUTS, recommended_actions=[ack]))
    report = _payload(events, "triage_report")
    assert report["summary"] == STRUTS_GROUNDED
    action = report["recommended_actions"][0]
    assert action["rationale"] == "The probe of 10.20.0.60 got no answer."
    assert action["tool_args"]["comment"] == "10.20.0.60 is the VPN gateway."
    assert report["verdict"] == "false_positive"
    assert _payload(events, "machine_name_grounding")["names"] == [
        {"name": "vpn01", "address": "10.20.0.60"},
        {"name": "web01", "address": "10.20.0.30"},
    ]
    assert "machine_name_downgrade" not in [e.kind for e in events]


@pytest.mark.asyncio
async def test_a_name_of_the_alert_stays(settings_kratos: Settings) -> None:
    def _enriched(alert_id: str) -> Any:
        enriched = _stub_enriched_alert_context(alert_id)
        enriched.alert = SoAlert(id=alert_id, severity_label="low", host_name="VPN01")
        enriched.host_events = [
            SoAlert(id="e1", severity_label="low", raw={"dns": {"answers": "web01.example.com"}})
        ]
        return enriched

    events = await _final(settings_kratos, _report(STRUTS), _enriched)
    assert _payload(events, "triage_report")["summary"] == STRUTS
    assert "machine_name_grounding" not in [e.kind for e in events]


@pytest.mark.asyncio
async def test_a_name_of_the_dossier_stays(settings_kratos: Settings) -> None:
    block = "\n\n## Host dossier\n- 10.20.0.60: hostname vpn01\n- 10.20.0.30: hostname web01"
    with patch(
        "soc_ai.agent.orchestrator.host_dossier_prompt_block", AsyncMock(return_value=block)
    ):
        events = await _final(settings_kratos, _report(STRUTS))
    assert _payload(events, "triage_report")["summary"] == STRUTS


@pytest.mark.asyncio
async def test_no_reason_left_ends_in_needs_more_info(settings_kratos: Settings) -> None:
    ack = RecommendedAction(
        tool_name="ack_alert", tool_args={"alert_id": "alert-001"}, rationale="Known scanner."
    )
    events = await _final(
        settings_kratos,
        _report("scan01 is the vulnerability scanner of the IT team.", recommended_actions=[ack]),
    )
    report = _payload(events, "triage_report")
    assert report["verdict"] == "needs_more_info"
    assert report["confidence"] <= 0.4
    assert report["recommended_actions"] == []
    assert "scan01" not in report["summary"]
    change = report["verdict_change"]
    assert change["gate"] == "machine_name_downgrade"
    assert change["from_verdict"] == "false_positive"
    assert change["missing"] == ["A record that holds the machine name scan01."]
    assert "auto_ack" not in [e.kind for e in events]


@pytest.mark.asyncio
async def test_a_report_whose_citation_resolves_is_not_said_to_have_no_record(
    settings_kratos: Settings,
) -> None:
    """The check knows that each sentence named a machine. It knows nothing of the evidence."""
    events = await _final(
        settings_kratos,
        _report("scan01 sent one probe.", field_reconciliation="vpn01 (10.20.0.60) is the source."),
    )
    checked = _payload(events, "citation_validation")
    assert checked["counts"]["valid"] == checked["total"] == 1
    report = _payload(events, "triage_report")
    assert report["verdict"] == "needs_more_info"
    assert report["summary"] == (
        "No sentence of the reason is left. Each sentence named a machine that no record holds."
    )
    # The reason names the machines of the summary only.
    assert report["verdict_change"]["reason"] == (
        "Each sentence of the summary named a machine that no record holds: scan01."
    )
    assert report["verdict_change"]["missing"] == ["A record that holds the machine name scan01."]
    names = _payload(events, "machine_name_grounding")["names"]
    assert [entry["name"] for entry in names] == ["scan01", "vpn01"]


async def _loop_run(settings: Settings, summary: str, investigator: Any) -> list[Any]:
    settings.investigate_when_unsure = True
    result = MagicMock()
    result.output = _report(
        summary, verdict="true_positive", confidence=0.9, citations=["(tool t_query_zeek_logs)"]
    )
    result.usage = MagicMock(side_effect=RuntimeError("no usage in stub"))
    synth = MagicMock()
    synth.run = AsyncMock(return_value=result)

    async def _enriched(alert_id: str, **_kw: Any) -> Any:
        return _malware_signal_enriched(alert_id)

    with (
        patch("soc_ai.tools.get_alert_context.get_enriched_alert_context", side_effect=_enriched),
        patch(
            "soc_ai.agent.orchestrator.build_synthesizer_model",
            return_value=TestModel(call_tools=[]),
        ),
        patch("soc_ai.agent.orchestrator.build_investigator", return_value=investigator),
        patch("soc_ai.agent.orchestrator.build_synthesizer", return_value=synth),
    ):
        return [e async for e in investigate("beacon-001", ctx=_make_ctx(settings))]


@pytest.mark.asyncio
@pytest.mark.parametrize("held", [True, False])
async def test_a_name_of_a_tool_result_of_the_loop_stays(
    settings_kratos: Settings, held: bool
) -> None:
    investigator = _fake_loop_investigator_with_zeek_call()
    result = investigator.run.return_value
    message = result.all_messages()[0]
    if held:
        message.parts[1].content = {"conn": [{"host": "vpn01"}, {"host": "web01"}]}
        _install_fake_iter(investigator, [message], result)
    events = await _loop_run(settings_kratos, STRUTS, investigator)
    expected = STRUTS if held else STRUTS_GROUNDED
    assert _payload(events, "triage_report")["summary"] == expected


async def _oracle_run(settings: Settings, answer: OracleResult) -> list[Any]:
    settings.oracle_enabled = True
    settings.oracle_escalate_malware_non_tp = True
    settings.investigate_when_unsure = False
    ctx = _make_ctx(settings)

    with patch("soc_ai.oracle.client.adjudicate", new=AsyncMock(return_value=answer)):
        return await _run_synth_first(
            ctx,
            report=_report("The rule matched one request.", confidence=0.75),
            enriched_factory=_malware_signal_enriched,
            alert_id="beacon-001",
        )


def _oracle_answer(**over: Any) -> OracleResult:
    fields: dict[str, Any] = {
        "report": _report(STRUTS, verdict="true_positive", confidence=0.92),
        "redaction_summary": {},
        "oracle_model": "oracle-test",
        "oracle_citations": ["beacon-001"],
        "analyst_summary": STRUTS,
        "oracle_reasoning": "The request of vpn01 holds an OGNL expression.",
    }
    return OracleResult(**{**fields, **over})


@pytest.mark.asyncio
async def test_the_report_and_the_reasoning_of_the_oracle_are_checked(
    settings_kratos: Settings,
) -> None:
    report = _payload(await _oracle_run(settings_kratos, _oracle_answer()), "triage_report")
    assert report["verdict"] == "true_positive"
    assert report["summary"] == STRUTS_GROUNDED
    assert report["oracle_reasoning"] == "The request of 10.20.0.60 holds an OGNL expression."
    # The Escalate that the Oracle true positive gets takes the corrected text.
    case = next(a for a in report["recommended_actions"] if a["tool_name"] == "escalate_to_case")
    assert "vpn01" not in str(case)


@pytest.mark.asyncio
async def test_a_name_that_the_oracle_read_with_its_own_tool_stays(
    settings_kratos: Settings,
) -> None:
    answers = [
        {
            "tool_name": "t_host_summary",
            "args": {"ip": "10.20.0.60"},
            "result": {"ip": "10.20.0.60", "hostname": "vpn01", "peers": ["web01"]},
        }
    ]
    events = await _oracle_run(settings_kratos, _oracle_answer(tool_answers=answers))
    assert _payload(events, "triage_report")["summary"] == STRUTS


@pytest.mark.asyncio
async def test_an_oracle_report_with_no_reason_left_ends_in_needs_more_info(
    settings_kratos: Settings,
) -> None:
    text = "scan01 sent a hostile request."
    events = await _oracle_run(
        settings_kratos,
        _oracle_answer(
            report=_report(text, verdict="true_positive", confidence=0.92), analyst_summary=text
        ),
    )
    report = _payload(events, "triage_report")
    assert report["verdict"] == "needs_more_info"
    assert report["verdict_change"]["from_verdict"] == "true_positive"
    assert report["recommended_actions"] == []


@pytest.mark.asyncio
async def test_the_withheld_opinion_of_the_oracle_is_checked(settings_kratos: Settings) -> None:
    answer = _oracle_answer(
        report=_report("The rule matched one request.", verdict="needs_more_info", confidence=0.4),
        override_withheld=True,
        raw_oracle_verdict="true_positive",
        raw_oracle_summary=STRUTS,
    )
    events = await _oracle_run(settings_kratos, answer)
    assert _payload(events, "oracle_adjudication")["oracle_summary"] == STRUTS_GROUNDED


def test_tool_answers_pairs_a_return_with_its_call_and_leaves_out_a_retry() -> None:
    history = [
        ModelResponse(
            parts=[
                ToolCallPart("t_host_summary", {"ip": "10.20.0.60"}, tool_call_id="a"),
                ToolCallPart("t_query_events_oql", {"query": "host.name:vpn01"}, tool_call_id="b"),
            ]
        ),
        ModelRequest(
            parts=[
                ToolReturnPart("t_host_summary", {"hostname": "app-01"}, tool_call_id="a"),
                RetryPromptPart(
                    "bad query vpn01", tool_name="t_query_events_oql", tool_call_id="b"
                ),
            ]
        ),
        SimpleNamespace(),
    ]
    assert tool_answers(history) == [
        {
            "tool_name": "t_host_summary",
            "args": {"ip": "10.20.0.60"},
            "result": {"hostname": "app-01"},
        }
    ]


def test_the_change_and_the_steps_have_words_for_the_analyst() -> None:
    entry = {
        "original_verdict": "true_positive",
        "capped_verdict": "needs_more_info",
        "names": ["scan01", "scan02"],
    }
    change = verdict_change_from_audit({"machine_name_downgrade": entry})
    assert change is not None
    assert change["reason"] == (
        "Each sentence of the summary named a machine that no record holds: scan01, scan02."
    )
    assert title_for("machine_name_grounding", {}) == (
        "Corrected the machine names that no record holds"
    )
    assert title_for("machine_name_downgrade", {}).startswith("Verdict downgraded:")


@pytest.mark.asyncio
@pytest.mark.parametrize("held", ["machine", "note", "nothing", "broken store"])
async def test_the_hosts_data_holds_each_name_and_each_note(
    settings_kratos: Settings, held: str
) -> None:
    """The prompt names the hosts of the alert only. A report can name another host.

    A store that cannot be read stops the check, because a true name must not go."""
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as db:
        host = HostDossier(ip="10.20.0.60", host_key="10.20.0.60")
        db.add(host)
        await db.flush()
        if held == "machine":
            db.add(HostMachine(machine_key="ip:10.20.0.60", names_json=[{"value": "vpn01"}]))
            db.add(HostMachine(machine_key="ip:10.20.0.30", name="web01"))
        if held == "note":
            note = "This is vpn01. It publishes web01."
            db.add(HostDossierField(dossier_id=host.id, field="role", operator_note=note))
        await db.commit()
    if held == "broken store":
        async with engine.begin() as conn:
            await conn.execute(text("DROP TABLE host_machine"))
    settings_kratos.investigate_when_unsure = False
    ctx = _make_ctx(settings_kratos)
    ctx.db_sessionmaker = maker
    events = await _run_synth_first(
        ctx, report=_report(STRUTS), candidate=_strong_benign_candidate()
    )
    await engine.dispose()
    expected = STRUTS_GROUNDED if held == "nothing" else STRUTS
    assert _payload(events, "triage_report")["summary"] == expected
