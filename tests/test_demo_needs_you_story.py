"""What Needs you shows of the demo: the cited records, the counts line, the work of soc-ai,
and the persons. Each fact comes from the demo data."""

from __future__ import annotations

from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio
from soc_ai.api.webui._event_timeline import investigation_event_timeline
from soc_ai.api.webui._timeline import _citations_out
from soc_ai.api.webui.needs_you_facts import ALERT_VERDICTS, group_outcome
from soc_ai.demo.fixtures import load_fixtures

from tests.demo_app import Demo, running_demo

DOC = load_fixtures()
RUNS = [
    *DOC["investigations"],
    *(
        {**r["investigation"], "id": r["alert_es_id"], "events": r["events"]}
        for r in DOC["replays"]
    ),
]
# The types of work that ``GET /by-itself`` can list (soc_ai/store/by_itself.py).
WORK = {
    "investigation",
    "acknowledge",
    "campaign",
    "hunt_schedule",
    "hunt_lead",
    "hunt_campaign",
    "lead_opened",
    "lead_closed",
}


def _bare_ids(run: dict[str, Any]) -> tuple[int, list[str]]:
    """How many records the verdict cites, and the ids that the page shows with no line."""
    events = [SimpleNamespace(investigation_id=run["id"], **e) for e in run["events"]]
    citations = _citations_out(run.get("report") or {}, events)
    cited = [str(c.target) for c in citations if c.kind == "id"]
    timeline = investigation_event_timeline(events, citations, run.get("status") or "complete")
    entries = timeline.entries if timeline else []
    # A line with no label and no ends states a time and a type alone.
    held = {i for e in entries if e.label for i in (e.id, *e.citedAs)}
    return len(cited), [i for i in cited if i not in held]


def test_each_cited_id_of_the_demo_has_a_readable_line() -> None:
    counts = {run["id"]: _bare_ids(run) for run in RUNS}
    assert {run_id: bare for run_id, (_n, bare) in counts.items() if bare} == {}
    # The recordings alone cite 8 records, so the walk read the scripted ones too.
    assert sum(n for n, _bare in counts.values()) >= 25


def test_no_stored_record_leaves_the_ids_bare() -> None:
    """The negative control of the test above.

    The context and the answers of the tools hold the records. Each of the two is enough.
    """
    [run] = [r for r in RUNS if r["rule_name"] == "ET WEB_SERVER JSP Webshell Command Execution"]
    empty: dict[str, dict[str, Any]] = {
        "enriched_alert_context": {"community_id_events": [], "host_events": []},
        "tool_result": {"result": []},
    }

    def without(*kinds: str) -> list[str]:
        events = [
            {**e, "payload": {**e["payload"], **empty[e["kind"]]}} if e["kind"] in kinds else e
            for e in run["events"]
        ]
        return _bare_ids({**run, "events": events})[1]

    assert without("enriched_alert_context") == []
    assert without("tool_result") == []
    assert len(without("enriched_alert_context", "tool_result")) == 4


def test_each_document_of_the_grid_has_one_id() -> None:
    ids = Counter(d["_id"] for d in [*DOC["alerts"], *DOC["documents"]])
    assert [i for i, n in ids.items() if n > 1] == []


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as running:
        yield running


async def _get(demo: Demo, path: str, **params: str) -> dict[str, Any]:
    demo.clock.now += 2  # under the calls of one minute
    async with demo.arrived() as client:
        answer = await client.get(f"/api/v1/{path}", params=params)
    assert answer.status_code == 200, answer.text
    body: dict[str, Any] = answer.json()
    return body


async def _alert_rows(demo: Demo, days: int) -> list[SimpleNamespace]:
    """The rows of Alerts behind the counts line. The page hides the acknowledged groups."""
    page = await _get(demo, "alerts", range=f"{days}d", hide_acked="true")
    return [SimpleNamespace(**group) for group in page["groups"]]


@pytest.mark.parametrize("days", [3, 7, 30])
@pytest.mark.asyncio(loop_scope="module")
async def test_each_number_of_the_counts_line_equals_the_alerts_list(demo: Demo, days: int) -> None:
    since = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    line = (await _get(demo, "needs-you/items", since=since))["alerts"]
    assert line["href"] == f"/alerts?range={days}d"
    rows = await _alert_rows(demo, days)
    assert line["groups"] == len(rows)
    assert line["events"] == sum(row.count for row in rows)
    outcomes = Counter(group_outcome(row) for row in rows)
    assert line["verdicts"] == {verdict: outcomes[verdict] for verdict in ALERT_VERDICTS}


@pytest.mark.asyncio(loop_scope="module")
async def test_the_list_and_the_counts_line_tell_one_story(demo: Demo) -> None:
    """The line counts alert groups and the list holds investigations.

    Each group with a verdict names its investigation, and that one has the same verdict. An
    investigation of the list that reads an alert of the week has the verdict of its group.
    An investigation of a hunt finding reads a record that is no alert, so no group holds it.
    """
    runs = {run["id"]: run for run in DOC["investigations"]}
    rows = {row.name: row for row in await _alert_rows(demo, 7)}
    settled = {name: row for name, row in rows.items() if group_outcome(row) != "untriaged"}
    assert len(settled) >= 15
    for name, row in settled.items():
        assert runs[row.windowInvId]["verdict"] == group_outcome(row), name
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    items = (await _get(demo, "needs-you/items", since=since))["items"]
    listed = [runs[item["id"]] for item in items if item["type"] == "investigation"]
    of_alerts = [run for run in listed if run.get("kind") != "hunt"]
    of_hunts = [run for run in listed if run.get("kind") == "hunt"]
    assert len(of_alerts) >= 4
    assert len(of_hunts) >= 2
    for run in of_alerts:
        assert group_outcome(rows[run["rule_name"]]) == run["verdict"], run["id"]
    alerts = {doc["_id"] for doc in DOC["alerts"]}
    assert not [run["id"] for run in of_hunts if run["alert_es_id"] in alerts]


@pytest.mark.asyncio(loop_scope="module")
async def test_the_demo_shows_each_type_of_work_that_soc_ai_did_by_itself(demo: Demo) -> None:
    work = await _get(demo, "by-itself")
    assert {row["type"] for row in work["rows"]} == WORK
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    week = await _get(demo, "by-itself", since=since)
    assert {row["type"] for row in week["rows"]} == WORK


@pytest.mark.asyncio(loop_scope="module")
async def test_needs_you_shows_an_owner_and_a_verdict_that_a_person_changed(demo: Demo) -> None:
    items = (await _get(demo, "needs-you/items"))["items"]
    assert [i["title"] for i in items if i.get("owner") and i.get("ownerSince")]
    [changed] = [i for i in items if i.get("verdictChange")]
    change = changed["verdictChange"]
    assert (change["fromVerdict"], change["toVerdict"]) == ("needs_more_info", "true_positive")
    assert change["by"] == "r.patel"
    assert change["at"]
    assert change["reason"]
