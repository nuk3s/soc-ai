"""The leads after the second visual dogfood (lane hunts-and-leads).

HHC2-02: a lead states how many of its alerts have a true positive verdict.
P-09: Related objects states a lead with a finished hunt in the words of its
pill. The panel Related leads has each fact of that pill too.
HHC2-16: the outage card names no press.

The data is synthetic.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api import hunt_runner
from soc_ai.api.webui import routes_hunts
from soc_ai.config import Settings
from soc_ai.hunting import outcome
from soc_ai.store import leads as leads_store
from soc_ai.store.models import EntityObservation, Hunt, Lead
from soc_ai.webui import related

from tests import test_p162_hunts_api_close as verdict_seed
from tests.test_hunts_api import _seed_related_lead
from tests.test_lead_row_hunt_result import _GAP, _NOTE, _THREAT, _row, _seed_hunt, _seed_lead
from tests.test_lead_row_hunt_result import client as _client

CLEAN = "No malicious indication on the host. The flows are DNS lookups."
FRONTEND = Path(__file__).resolve().parents[1] / "frontend" / "src"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client.__wrapped__(settings_kratos)  # type: ignore[attr-defined]


def _seed_alerts(client: TestClient, lead_id: int, *alerts: tuple[str, str, str]) -> None:
    """One alert observation for each (alert, host, verdict)."""

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            for alert, host, verdict in alerts:
                db.add(
                    EntityObservation(
                        entity_kind="host",
                        entity_key=host,
                        kind="alert",
                        spec_id="alert",
                        fingerprint=alert,
                        source="alert",
                        lead_id=lead_id,
                        summary=f"ET TEST Rule: {verdict.replace('_', ' ')} at 0.84",
                        evidence_json={"alert_id": alert, "verdict": verdict},
                    )
                )
            await db.commit()

    asyncio.run(go())


def _attach(client: TestClient, lead_id: int, hunt_id: str) -> None:
    """Name a present hunt on the lead, as a hunt start does."""

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            (await db.get(Hunt, hunt_id)).lead_id = lead_id
            lead = await db.get(Lead, lead_id)
            lead.hunt_id, lead.status = hunt_id, "hunting"
            await db.commit()

    asyncio.run(go())


def _related_words(client: TestClient, lead_id: int) -> str | None:
    async def go() -> str | None:
        async with client.app.state.db_sessionmaker() as db:
            reader = related._Reader(db)
            return (await related._lead_labels(db, reader, [lead_id]))[lead_id][1]

    return asyncio.run(go())


def test_a_lead_counts_its_true_positive_alerts(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    _seed_hunt(client, lead_id, findings=[], narrative=CLEAN)
    # One alert on two hosts of the lead is one alert.
    _seed_alerts(
        client,
        lead_id,
        ("alert-1", "10.1.2.3", "true_positive"),
        ("alert-1", "10.1.2.4", "true_positive"),
        ("alert-2", "10.1.2.3", "true_positive"),
        ("alert-3", "10.1.2.3", "needs_more_info"),
    )
    other = _seed_lead(client)
    assert _row(client, lead_id)["true_positive_alerts"] == 2
    assert client.get(f"/api/v1/hunts/leads/{lead_id}").json()["true_positive_alerts"] == 2
    assert _row(client, other)["true_positive_alerts"] == 0


@pytest.mark.parametrize(
    ("hunt", "alert", "words"),
    [
        ({"findings": [], "narrative": CLEAN}, None, "No threat"),
        ({"findings": [], "narrative": CLEAN}, "true_positive", "Hunt found no threat"),
        ({"findings": [], "narrative": CLEAN}, "needs_more_info", "No threat"),
        ({"findings": [_GAP], "narrative": "Cannot determine: no data."}, None, "No answer"),
        ({"findings": [_THREAT], "narrative": "x"}, "true_positive", "Threat found"),
        ({"findings": [], "narrative": "", "status": "error"}, None, "Hunt stopped"),
        ({"findings": [], "narrative": "", "status": "running"}, None, "Hunting"),
        # The report landed, and soc-ai still investigates the findings.
        ({"findings": [_THREAT], "narrative": "x", "status": "investigating"}, None, "Hunting"),
        ({"findings": [], "narrative": "x", "status": "investigating"}, "true_positive", "Hunting"),
    ],
)
def test_related_objects_state_an_open_lead_in_the_words_of_its_pill(
    client: TestClient, hunt: dict[str, Any], alert: str | None, words: str
) -> None:
    lead_id = _seed_lead(client)
    _seed_hunt(client, lead_id, **hunt)
    if alert:
        _seed_alerts(client, lead_id, ("alert-1", "10.1.2.3", alert))
    assert _related_words(client, lead_id) == words


@pytest.mark.parametrize(
    ("alert", "words"), [("true_positive", "No threat confirmed"), ("needs_more_info", "No threat")]
)
def test_related_objects_state_the_verdicts_of_a_hunt_that_stated_a_threat(
    client: TestClient, alert: str, words: str
) -> None:
    """The hunt has a threat finding, and an investigation cleared it. "Hunt found
    no threat" was false for such a hunt (review 2)."""
    lead_id = _seed_lead(client)
    hunt_id = verdict_seed._seed_hunt(client)
    verdict_seed._investigate(client, hunt_id, hours=1, verdict="false_positive", link="ended")
    _attach(client, lead_id, hunt_id)
    _seed_alerts(client, lead_id, ("alert-1", "10.1.2.3", alert))
    assert _row(client, lead_id)["hunt_outcome"] == "no_threat_confirmed"
    assert _related_words(client, lead_id) == words


def test_related_objects_keep_an_earlier_threat_and_the_leads_with_no_hunt(
    client: TestClient,
) -> None:
    lead_id = _seed_lead(client)
    _seed_hunt(client, lead_id, findings=[_THREAT], narrative="x", hours_ago=9, attach=False)
    _seed_hunt(client, lead_id, findings=[_NOTE], narrative=CLEAN)
    assert _related_words(client, lead_id) == "Earlier threat"
    assert _related_words(client, _seed_lead(client, status="open")) == "New"
    # The hunt is in the queue.
    assert _related_words(client, _seed_lead(client)) == "Hunting"


def test_related_objects_state_the_open_hunt_before_an_earlier_threat(client: TestClient) -> None:
    lead_id = _seed_lead(client, status="open")
    _seed_hunt(client, lead_id, findings=[_THREAT], narrative="x", hours_ago=9, attach=False)
    _seed_hunt(client, lead_id, findings=[_NOTE], narrative="x", status="investigating")
    assert _related_words(client, lead_id) == "Hunting"


_PILL_FIELDS = (
    "status",
    "hunt_status",
    "hunt_outcome",
    "hunt_outcome_label",
    "hunt_answer",
    "hunt_threat_count",
    "true_positive_alerts",
    "hunt_queued",
    "reopened",
    "campaign",
)


@pytest.mark.parametrize(
    "case", ["true_positive", "earlier_threat", "confirmed", "queued", "reopened"]
)
def test_a_related_lead_has_each_fact_of_its_own_pill(client: TestClient, case: str) -> None:
    """The panel Related leads read "No threat found" over a lead that its page
    named "Hunt found no threat"."""
    born = datetime.now(UTC).replace(tzinfo=None)
    mine = _seed_related_lead(client, host="10.1.1.5", spec_id="s", born_at=born)
    other = _seed_related_lead(client, host="10.1.1.6", spec_id="s", born_at=born)
    if case == "true_positive":
        _seed_hunt(client, other, findings=[], narrative=CLEAN)
        _seed_alerts(client, other, ("alert-1", "10.1.1.6", "true_positive"))
        expected = {"hunt_outcome": "clean", "true_positive_alerts": 1}
    elif case == "earlier_threat":
        _seed_hunt(client, other, findings=[_THREAT], narrative="x", hours_ago=9, attach=False)
        _seed_hunt(client, other, findings=[_NOTE], narrative=CLEAN)
        expected = {"hunt_outcome": "clean", "hunt_threat_count": 1}
    elif case == "confirmed":
        hunt_id = verdict_seed._seed_hunt(client)
        verdict_seed._investigate(client, hunt_id, hours=1, verdict="true_positive", link="ended")
        _attach(client, other, hunt_id)
        expected = {"hunt_outcome": "threats_confirmed"}
    elif case == "queued":
        app = client.app
        app.state.settings = app.state.settings.model_copy(update={"lead_auto_hunt": True})
        expected = {"hunt_queued": True, "hunt_status": None}
    else:
        for act, body in (("dismiss", {"reason": "expected_for_role"}), ("reopen", None)):
            answer = client.post(f"/api/v1/hunts/leads/{other}/{act}", json=body)
            assert answer.status_code == 200
        expected = {"reopened": True, "hunt_status": None}
    (row,) = client.get(f"/api/v1/hunts/leads/{mine}").json()["related"]
    page = client.get(f"/api/v1/hunts/leads/{other}").json()
    listed = _row(client, other)
    assert row["lead_id"] == other
    assert {k: row[k] for k in expected} == expected
    assert {k: row[k] for k in _PILL_FIELDS} == {k: listed[k] for k in _PILL_FIELDS}
    assert {k: row[k] for k in _PILL_FIELDS} == {k: page[k] for k in _PILL_FIELDS}


def test_related_objects_keep_the_end_words_of_a_closed_lead(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    _seed_hunt(client, lead_id, findings=[], narrative=CLEAN)

    async def close() -> None:
        async with client.app.state.db_sessionmaker() as db:
            lead = await db.get(Lead, lead_id)
            lead.status = "dismissed"
            lead.dismissed_reason = "hunt_clean"
            await db.commit()

    asyncio.run(close())
    assert _related_words(client, lead_id) == "Closed. The lead hunt found no threat."


def test_the_pill_words_of_the_server_equal_those_of_the_console() -> None:
    source = (FRONTEND / "lib" / "leadState.ts").read_text()
    table = re.search(r"export const SHORT_OUTCOME[^=]*= \{(.*?)\n\};", source, re.S)
    assert table is not None
    words = dict(re.findall(r'^\s+(\w+): "([^"]+)",$', table.group(1), re.M))
    assert words == routes_hunts.LEAD_PILL_WORDS
    for name, value in (
        ("EARLIER_THREAT_SHORT", routes_hunts.LEAD_PILL_EARLIER_THREAT),
        ("HUNT_FOUND_NO_THREAT", routes_hunts.LEAD_PILL_HUNT_NO_THREAT),
    ):
        assert f'export const {name} = "{value}";' in source


def test_a_close_on_the_verdicts_reads_one_sentence_on_the_server_and_the_console() -> None:
    source = (FRONTEND / "lib" / "leadWords.ts").read_text()
    words = re.search(r"^  no_threat_confirmed: '(confirmed[^']*)',$", source, re.M)
    assert words is not None
    label = routes_hunts.closed_on_verdicts_label("No threat confirmed")
    assert label == f"Closed. The lead hunt {words.group(1)}."


def test_the_open_hunts_of_the_console_equal_those_of_the_lead_tabs() -> None:
    source = (FRONTEND / "lib" / "leadState.ts").read_text()
    found = re.search(r"export const HUNT_RUNNING = new Set\(\[(.*?)\]\)", source, re.S)
    assert found is not None
    assert set(re.findall(r'"(\w+)"', found.group(1))) == set(leads_store.HUNT_RUNNING_STATUSES)


def test_the_console_reads_the_title_of_the_outage_card() -> None:
    brief = (FRONTEND / "lib" / "huntBrief.ts").read_text()
    assert f"export const GRID_OUTAGE_TITLE = '{hunt_runner._GRID_OUTAGE_TITLE}';" in brief


def test_the_console_holds_the_sentence_of_each_stated_answer() -> None:
    """HHC2-19: the brief drops the sentence when the text of the hunt repeats it."""
    brief = (FRONTEND / "lib" / "huntBrief.ts").read_text()
    for code, sentence in outcome._STATES.items():
        assert f"  {code}: '{sentence}'," in brief
