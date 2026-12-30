"""A machine name that no record holds does not reach the analyst or a case (F3).

The 1.6.2 panel read "vpn01 (10.20.0.60) sent an OGNL expression to web01
(10.20.0.30)" on a stage ladder and in a Security Onion case. No record had
either name. The address now takes the place of the name. A name with no
address loses its sentence, and so does a name beside an address that no record
holds. A sentence with such a name goes for each address that no record holds. A
report with no reason left ends in needs more info.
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
from soc_ai.agent.narrative_grounding import (
    NO_REASON_LEFT,
    MachineNameCheck,
    ground_machine_names,
    machine_name_records,
    tool_answers,
)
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


def _holding_the_addresses(factory: Any) -> Any:
    """The alert context of ``factory`` with a record of the two addresses of STRUTS."""

    def _enriched(alert_id: str, **_kw: Any) -> Any:
        enriched = factory(alert_id)
        raw = {"related": {"ip": ["10.20.0.60", "10.20.0.30"]}}
        enriched.host_events = [SoAlert(id="e0", severity_label="low", raw=raw)]
        return enriched

    return _enriched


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
        enriched_factory=enriched or _holding_the_addresses(_stub_enriched_alert_context),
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
        return _holding_the_addresses(_malware_signal_enriched)(alert_id)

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
            enriched_factory=_holding_the_addresses(_malware_signal_enriched),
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
        ctx,
        report=_report(STRUTS),
        candidate=_strong_benign_candidate(),
        enriched_factory=_holding_the_addresses(_stub_enriched_alert_context),
    )
    await engine.dispose()
    expected = STRUTS_GROUNDED if held == "nothing" else STRUTS
    assert _payload(events, "triage_report")["summary"] == expected


# ── An address takes the place of a name only when a record holds it ─────────

PAIR_FORMS = [
    "scan01 ({}) sent it.",
    "scan01 [{}] sent it.",
    "scan01 (the scanner, {}:443) sent it.",
    "scan01 at {} sent it.",
    "{} (scan01) sent it.",
    "{} [scan01, the scanner] sent it.",
    "scan01/{} sent it.",
    "{}/scan01 sent it.",
    "{}, known as scan01, sent it.",
    "The host at {}, scan01, sent it.",
    "The host scan01, {}, sent it.",
]


def _corrected(text: str, records: str) -> str:
    return MachineNameCheck(records, [text]).text(text)


@pytest.mark.parametrize("form", PAIR_FORMS)
def test_each_pair_form_needs_a_record_of_its_address(form: str) -> None:
    pair = form.format("10.20.0.99")
    text = f"One probe. {pair} Later scan01 stopped."
    assert _corrected(text, "10.20.0.40") == "One probe."
    held = _corrected(text, "10.20.0.99")
    assert "scan01" not in held
    assert held.count("10.20.0.99") == 2


@pytest.mark.parametrize("form", PAIR_FORMS)
def test_a_name_that_a_record_holds_stays_beside_any_address(form: str) -> None:
    """The check corrects names. It does not judge an address beside a true name."""
    text = form.format("10.20.0.99")
    assert _corrected(text, "host.name scan01") == text


@pytest.mark.parametrize(
    ("address", "record", "held"),
    [
        ("10.20.0.4", "10.20.0.4", True),
        ("10.20.0.4", "10.20.0.40", False),
        ("10.20.0.4", "110.20.0.4", False),
        ("10.20.0.40", "10.20.0.40:443", True),
        ("10.20.0.4", "The source is 10.20.0.4.", True),
        ("10.20.0.4", "1.10.20.0.4", False),
        ("10.20.0.4", "10.20.0.4.5", False),
        ("10.20.0.4", "4.0.20.10.in-addr.arpa", False),
        ("4.0.20.10", "4.0.20.10.in-addr.arpa", False),
        ("10.20.0.0", "10.20.0.0/24", False),
        # A network holds no address, with each character that can follow its size.
        ("10.20.0.0", "The scan network is 10.20.0.0/24.", False),
        ("10.20.0.99", "The host net is 10.20.0.99/24. More.", False),
        ("10.20.0.0", "10.20.0.0/24.More", False),
        ("10.20.0.0", "10.20.0.0/24-10.30.0.0/24", False),
        ("10.20.0.0", "10.20.0.0/24/10.30.0.0/24", False),
        ("10.20.0.0", "10.20.0.0/24_lan", False),
        ("10.20.0.0", r'"net":"10.20.0.0\/24."', False),
        ("10.20.0.0", "10.20.0.0/255.255.255.0", False),
        ("fd00::", "net fd00::/64.", False),
        ("fd00::", "net fd00::/64-a", False),
        # A number above the host size is no size of a network.
        ("10.20.0.40", "10.20.0.40/443", True),
        ("10.20.0.40", "10.20.0.40/80", True),
        ("10.20.0.40", r"10.20.0.40\/443", True),
        ("10.20.0.40", "10.20.0.40/33", True),
        ("10.20.0.40", "10.20.0.40/32", False),
        ("10.20.0.40", "10.20.0.40/24", False),
        ("10.20.0.40", "10.20.0.40/024", False),
        ("fd00::5", "fd00::5/443", True),
        ("fd00::5", "fd00::5/129", True),
        ("fd00::5", "fd00::5/128", False),
        ("fd00::5", "fd00::5/80", False),
        # A pair of two addresses and a path of a URL are no network.
        ("10.20.0.4", "10.20.0.4/10.20.0.5", True),
        ("10.20.0.5", "10.20.0.4/10.20.0.5.", True),
        ("10.20.0.4", "http://10.20.0.4/24/a.html", True),
        ("10.20.0.4", r"http:\/\/10.20.0.4\/24", True),
        ("10.20.0.4", "10.20.0.0/24, 10.20.0.4", True),
        ("10.20.0.4", "http://10.20.0.4/1.jsp", True),
        # JSON inside a string: the two characters of a line break stand before it.
        ("10.20.0.4", r"GET\n10.20.0.4\r", True),
        ("fd00::5", "fd00:0:0:0:0:0:0:5", True),
        ("FD00:0::5", "fd00::5", True),
        ("fd00::5", "[fd00::5]:443", True),
        ("fd00::5", "fd00::50", False),
        ("fd00::5", "1fd00::5", False),
        ("fd00::5", "fd00::5:1", False),
    ],
)
def test_a_record_holds_an_address_as_a_whole_value(address: str, record: str, held: bool) -> None:
    text = f"One probe. scan01 ({address}) sent it."
    expected = f"One probe. {address} sent it." if held else "One probe."
    assert _corrected(text, record) == expected


def test_two_forms_of_one_ipv6_address_are_one_address() -> None:
    text = "scan01 (fd00::5) sent it. FD00:0:0::5 (scan01) is new. Later scan01 stopped."
    assert _corrected(text, "fd00::5") == (
        "fd00::5 sent it. FD00:0:0::5 is new. Later fd00::5 stopped."
    )


def test_each_address_of_the_brackets_needs_a_record() -> None:
    text = "One probe. scan01 (10.20.0.40, 10.20.0.99) sent it."
    assert _corrected(text, "10.20.0.40") == "One probe."
    assert _corrected(text, "10.20.0.40 10.20.0.99") == (
        "One probe. 10.20.0.40, 10.20.0.99 sent it."
    )


def test_a_name_beside_a_held_and_an_invented_address_has_no_address() -> None:
    """Nothing says which address the later mention means."""
    text = "scan01 (10.20.0.40) sent it. scan01 (10.20.0.99) sent more. Later scan01 stopped."
    assert _corrected(text, "10.20.0.40") == "10.20.0.40 sent it."


def test_only_the_name_with_a_held_address_keeps_its_sentence() -> None:
    report = _report("web01 (10.20.0.30) got a probe. scan01 (10.20.0.99) sent it.")
    out, check = ground_machine_names(report, "10.20.0.30")
    assert (out.summary, out.verdict) == ("10.20.0.30 got a probe.", "false_positive")
    assert check is not None
    assert check.names == {"scan01": None, "web01": "10.20.0.30"}


def _ack(rationale: str) -> RecommendedAction:
    return RecommendedAction(
        tool_name="ack_alert", tool_args={"alert_id": "alert-001"}, rationale=rationale
    )


@pytest.mark.parametrize(
    ("summary", "reason"),
    [
        ("scan01 (10.20.0.99) is the scanner.", "One probe."),
        # The invented pair stands in the reason of an action only.
        ("scan01 is the vulnerability scanner of the IT team.", "scan01 (10.20.0.99) scans."),
        # Only the address says that "acme7" names a machine.
        ("acme7 (10.20.0.99) is the scanner.", "One probe."),
        ("acme7 is the scanner.", "acme7 (10.20.0.99) scans."),
    ],
)
def test_an_invented_address_does_not_keep_the_verdict(summary: str, reason: str) -> None:
    enriched = _stub_enriched_alert_context()
    enriched.alert = SoAlert(id="alert-001", severity_label="low", source_ip="10.20.0.40")
    report = _report(summary, recommended_actions=[_ack(reason)])
    out, _ = ground_machine_names(report, machine_name_records(enriched))
    assert (out.verdict, out.summary) == ("needs_more_info", NO_REASON_LEFT)
    assert out.confidence <= 0.4
    assert out.recommended_actions == []


def test_a_network_in_a_note_does_not_keep_the_verdict() -> None:
    """The address of a network is no address of a machine, also before a full stop."""
    records = machine_name_records(
        _stub_enriched_alert_context(), known=["The scan network is 10.20.0.0/24."]
    )
    out, _ = ground_machine_names(_report("scan01 (10.20.0.0) is the scanner."), records)
    assert (out.summary, out.verdict) == (NO_REASON_LEFT, "needs_more_info")


def test_a_held_address_in_the_reason_of_an_action_keeps_the_verdict() -> None:
    """The control: the same report with the address of the alert."""
    enriched = _stub_enriched_alert_context()
    enriched.alert = SoAlert(id="alert-001", severity_label="low", source_ip="10.20.0.40")
    report = _report("scan01 sent it.", recommended_actions=[_ack("scan01 (10.20.0.40) scans.")])
    out, _ = ground_machine_names(report, machine_name_records(enriched))
    assert (out.verdict, out.summary) == ("false_positive", "10.20.0.40 sent it.")
    assert out.recommended_actions[0].rationale == "10.20.0.40 scans."


@pytest.mark.asyncio
async def test_the_pipeline_stops_an_invented_address(settings_kratos: Settings) -> None:
    text = "scan01 is the scanner."
    ack = _ack("scan01 (10.20.0.99) scans each night.")
    events = await _final(settings_kratos, _report(text, recommended_actions=[ack]))
    report = _payload(events, "triage_report")
    assert report["verdict"] == "needs_more_info"
    assert report["recommended_actions"] == []
    assert "10.20.0.99" not in report["summary"]
    assert _payload(events, "machine_name_grounding")["names"] == [
        {"name": "scan01", "address": None}
    ]


# ── A sentence with a name of the check holds no invented address ────────────

TWO_HELD = "10.20.0.40 10.20.0.30"


@pytest.mark.parametrize(
    ("summary", "left"),
    [
        ("10.20.0.40 (scan01, 10.20.0.99) sent it.", None),
        ("10.20.0.40 (scan01; also 10.20.0.99) sent it.", None),
        ("scan01 (10.20.0.40) (10.20.0.99) sent it.", None),
        ("10.20.0.40 (scan01) (10.20.0.99) sent it.", None),
        ("scan01 (10.20.0.40, 10.20.0.99/32) sent it.", None),
        ("The job scan01 (10.20.0.99) sent it. scan01 (10.20.0.40) is it.", "10.20.0.40 is it."),
        (
            "scan01 (10.20.0.40) sent it. scan01 (10.20.0.99/32) is the vulnerability scanner.",
            "10.20.0.40 sent it.",
        ),
        # A stop in the brackets or after a short form does not end the sentence.
        ("10.20.0.40 (scan01, i.e. 10.20.0.99) sent it.", None),
        (
            "scan01 (10.20.0.40) sent it. The host scan01, i.e. 10.20.0.99, is the scanner.",
            "10.20.0.40 sent it.",
        ),
    ],
)
def test_a_sentence_with_a_name_and_an_invented_address_goes(
    summary: str, left: str | None
) -> None:
    out, check = ground_machine_names(_report(summary), TWO_HELD)
    assert check is not None
    assert "10.20.0.99" not in out.model_dump_json()
    if left is None:
        assert (out.summary, out.verdict) == (NO_REASON_LEFT, "needs_more_info")
    else:
        assert (out.summary, out.verdict) == (left, "false_positive")


def test_a_word_that_is_not_sure_does_not_keep_an_invented_address() -> None:
    """The second pass keeps the sentence of such a word, but never with that address."""
    pair = "acme7 (10.20.0.40) sent it with 10.20.0.99."
    out, _ = ground_machine_names(_report(pair), TWO_HELD)
    assert (out.summary, out.verdict) == (NO_REASON_LEFT, "needs_more_info")
    check = MachineNameCheck(TWO_HELD, [pair])
    assert check.text(pair, keep_unsure=True) == ""
    # The control: "acme7" has two addresses, so only the second pass keeps its sentence.
    two = "acme7 (10.20.0.40, 10.20.0.30) sent it."
    assert MachineNameCheck(TWO_HELD, [two]).text(two, keep_unsure=True) == (
        "10.20.0.40, 10.20.0.30 sent it."
    )


@pytest.mark.parametrize(
    ("more", "record", "stays"),
    [
        ("10.20.0.99:443", "", False),
        ("10.20.0.30:443", "", True),
        ("fd00::99", "", False),
        ("fd00::99: a host", "", False),
        ("source:fd00::99", "", False),
        ("_10.20.0.99_", "", False),
        ("FD00:0::99", "fd00::99", True),
        # The host size of a network is one address. A larger number is a port.
        ("10.20.0.99/32", "", False),
        ("10.20.0.30/32", "", True),
        ("fd00::99/128", "", False),
        ("10.20.0.99/443", "", False),
        ("10.20.0.30/10.20.0.99", "", False),
        ("http://10.20.0.99/24/a", "", False),
        # Four number groups that are no valid address.
        ("010.20.0.99", "", False),
        ("010.20.0.99", "src 010.20.0.99.", True),
        ("300.20.0.99", "", False),
        ("300.20.0.99", "300.20.0.99", True),
        ("300.20.0.99", "300.20.0.990", False),
        # A network is no address of a machine.
        ("10.20.0.0/24", "", True),
        ("10.20.0.0/255.255.255.0", "", True),
        ("fd00::/64", "", True),
        # These hold no address.
        ("the OID 1.3.6.1.4.1", "", True),
        ("99.0.20.10.in-addr.arpa", "", True),
        ("[Convert]::FromBase64String", "", True),
        ("a request at 12:30:45", "", True),
    ],
)
def test_the_sentence_rule_reads_each_address(more: str, record: str, stays: bool) -> None:
    text = f"One probe. scan01 (10.20.0.40) sent {more}."
    expected = f"One probe. 10.20.0.40 sent {more}." if stays else "One probe."
    assert _corrected(text, f"{TWO_HELD} {record}") == expected


def test_a_network_stays_beside_the_address_of_the_name() -> None:
    text = "scan01 (10.20.0.40) scans 10.20.0.0/24."
    assert _corrected(text, TWO_HELD) == "10.20.0.40 scans 10.20.0.0/24."


def test_a_sentence_with_no_name_of_the_check_is_out_of_scope() -> None:
    text = "scan01 (10.20.0.40) met 10.20.0.30. 10.20.0.99 sent it. See scan01.pdf of 10.20.0.99."
    assert _corrected(text, TWO_HELD) == (
        "10.20.0.40 met 10.20.0.30. 10.20.0.99 sent it. See scan01.pdf of 10.20.0.99."
    )


def test_the_sentence_rule_reads_the_reason_and_the_case_text() -> None:
    bad = "10.20.0.40 (scan01, 10.20.0.99) sent it."
    case = RecommendedAction(
        tool_name="escalate_to_case",
        tool_args={"alert_id": "a", "case_title": bad, "case_description": f"One probe. {bad}"},
        rationale=bad,
    )
    report = _report("One probe.", field_reconciliation=bad, recommended_actions=[case])
    out, check = ground_machine_names(report, TWO_HELD, extra_texts=[bad])
    action = out.recommended_actions[0]
    assert action.tool_args == {"alert_id": "a", "case_description": "One probe."}
    assert action.rationale == NO_REASON_LEFT
    assert (out.field_reconciliation, out.verdict) == (None, "false_positive")
    assert check is not None
    assert check.text(bad) == ""
