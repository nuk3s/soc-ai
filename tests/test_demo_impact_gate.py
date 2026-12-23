"""The impact of each scripted demo report stands at the impact gate.

A live deployment changes ``succeeded`` to ``attempted`` when the report cites
no fetched record with content of the event by its id. Three scripted demo
records stated ``succeeded`` and cited the step in prose, so the demo showed an
impact that soc-ai does not state (audit of review 1, D5). Each stored report
now goes through the gate, with the records that its own steps fetched.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.agent.gates import _settle_impact
from soc_ai.so_client.models import SoAlert
from soc_ai.tools.get_alert_context import EnrichedAlertContext
from soc_ai.triage_models import TriageReport

_FIXTURES = Path(__file__).resolve().parents[1] / "soc_ai" / "demo" / "fixtures.json"
TOMCAT_LOGIN = "01DEMO5F4S9F3TKV6JQNTAE8MT"
WAR_UPLOAD = "01DEMODAT70FZBV1ZM2781ZRZR"
WEB_SHELL = "01DEMOD76ECJH7M1PRCCFE1TEM"

_DATA = json.loads(_FIXTURES.read_text(encoding="utf-8"))
_RUNS = {i["id"]: i for i in _DATA["investigations"]}
_GRID = {d["_id"]: d for d in _DATA["documents"]}
# The Emotet and the service creation reports are recordings of real
# investigations. They are older than the impact, and the build adds it
# (``_IMPACTS`` in scripts/demo/build_story.py). The other reports are scripted.
_RECORDED = {
    "01DEMOPGZVMA2X3SZFE25S10GS",
    "01DEMOP3XD42HDDHRAK52AD0PH",
    "01DEMOMN84EQQ566EMY50AFMFS",
}
_SCRIPTED = sorted(
    i for i, run in _RUNS.items() if (run.get("report") or {}).get("impact") and i not in _RECORDED
)


def _payloads(run: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [e["payload"] for e in run["events"] if e["kind"] == kind]


def _messages(run: dict[str, Any]) -> list[Any]:
    calls = [
        SimpleNamespace(
            tool_name=p["tool_name"],
            args=p["args"],
            tool_call_id=p["tool_call_id"],
            part_kind="tool-call",
        )
        for p in _payloads(run, "tool_call")
    ]
    returns = [
        SimpleNamespace(
            tool_name=p["tool_name"],
            content=p["result"],
            tool_call_id=p["tool_call_id"],
            part_kind="tool-return",
        )
        for p in _payloads(run, "tool_result")
    ]
    return [SimpleNamespace(parts=calls), SimpleNamespace(parts=returns)]


def _settled(run: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    # A scripted context stores an empty value for each block that it leaves out.
    context = _payloads(run, "enriched_alert_context")[0]
    enriched = EnrichedAlertContext.model_validate({k: v for k, v in context.items() if v})
    if run.get("kind") == "hunt":
        # The prefetch of a finding holds the grid documents that the finding cites.
        cited = [_GRID[c] for c in run["report"]["citations"] if c in _GRID]
        enriched.subject_documents = [SoAlert.from_es_hit(doc) for doc in cited]
        enriched.subject_focus_document_ids = [doc["_id"] for doc in cited]
    report = TriageReport.model_validate(
        {k: v for k, v in run["report"].items() if k in TriageReport.model_fields}
    )
    audit: dict[str, Any] = {}
    return _settle_impact(report, enriched, audit, messages=_messages(run)).impact, audit


@pytest.mark.parametrize("run_id", _SCRIPTED)
def test_each_scripted_report_keeps_its_impact_at_the_gate(run_id: str) -> None:
    run = _RUNS[run_id]
    impact, audit = _settled(run)
    assert audit == {}
    assert impact == run["report"]["impact"]


@pytest.mark.parametrize("run_id", [TOMCAT_LOGIN, WAR_UPLOAD, WEB_SHELL])
def test_the_report_cites_each_zeek_row_by_id_and_the_mock_grid_holds_it(run_id: str) -> None:
    run = _RUNS[run_id]
    rows = [h for p in _payloads(run, "tool_result") for h in p["result"]["hits"]]
    ids = [r["_id"] for r in rows]
    assert len(set(ids)) == len(ids) >= 3
    assert set(ids) <= set(run["report"]["citations"])
    for row in rows:
        assert _GRID[row["_id"]]["_source"]["source"] == row["source"]
        assert _GRID[row["_id"]]["_source"]["destination"] == row["destination"]


def test_the_scripted_reports_hold_the_three_records_and_the_finding() -> None:
    assert {TOMCAT_LOGIN, WAR_UPLOAD, WEB_SHELL} < set(_SCRIPTED)
    assert len(_SCRIPTED) == 6


def test_the_web_shell_record_shows_the_group_query_to_dc02() -> None:
    run = _RUNS[WEB_SHELL]
    assert "dc02" in run["report"]["summary"]
    rows = [h for p in _payloads(run, "tool_result") for h in p["result"]["hits"]]
    query = [r for r in rows if r["destination"]["ip"] == "10.20.0.11"]
    assert len(query) == 1
    assert query[0]["source"]["ip"] == run["dest_ip"]
    assert query[0]["dce_rpc"]["operation"] == "SamrGetMembersInGroup"


def test_negative_control_a_report_with_no_cited_id_is_lowered() -> None:
    run = json.loads(json.dumps(_RUNS[WEB_SHELL]))
    run["report"]["citations"] = ["tool t_query_zeek_logs returned 3 hits", "path alert.rule_name"]
    impact, audit = _settled(run)
    assert impact == "attempted"
    assert audit
