"""The machine names that come with the rows and the events of Alerts.

The console read the names after the list. Each name added a line to a row, so
the rows moved under the pointer and a press landed on another row. The list
and the events now carry the machine of each address they show.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.webui.alerts_query import AlertEvent, AlertGroup, GroupPage

from tests.test_hosts_api import client, estate  # noqa: F401 - the shared fixtures

RULE = "ET POLICY curl User-Agent Outbound"
PROXY = {"key": "agent:a-proxy", "name": "proxy", "role": "server", "roleGuess": False}
NO_MACHINE = "192.0.2.1"


def _queue(client: TestClient, **params: Any) -> dict[str, Any]:  # noqa: F811 - the fixture
    group = AlertGroup(
        rule_name=RULE,
        count=2,
        severity="low",
        latest_ts="2026-10-19T10:00:00Z",
        latest_id="ev-1",
        kind="suricata",
        src_ip="10.40.0.119",
        dst_ip=NO_MACHINE,
    )
    page = AsyncMock(return_value=GroupPage([group], 1))
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", page),
        patch("soc_ai.api.webui.routes_alerts._read_siblings", AsyncMock(return_value=None)),
    ):
        response = client.get("/api/v1/alerts", params=params)
    assert response.status_code == 200, response.text
    return dict(response.json())


def test_the_list_carries_the_machine_of_each_address(estate: TestClient) -> None:  # noqa: F811
    # An address with no machine is present with null, so the console asks no more.
    assert _queue(estate, links=True)["hosts"] == {"10.40.0.119": PROXY, NO_MACHINE: None}


def test_the_list_names_the_ends_of_the_run_behind_the_verdict(
    estate: TestClient,  # noqa: F811
) -> None:
    """The row prints the flow of that investigation, and it can be on other machines."""

    async def investigated() -> None:
        async with estate.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await inv_svc.create(
                db,
                alert_es_id="ev-0",
                started_by="tester",
                rule_name=RULE,
                src_ip="10.40.0.129",
                dest_ip="10.99.0.1",
            )
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="false_positive", confidence=0.8
            )

    asyncio.run(investigated())
    queue = _queue(estate, links=True)
    row = queue["groups"][0]
    assert (row["verdictSrc"], row["verdictDst"]) == ("10.40.0.129", "10.99.0.1")
    assert queue["hosts"]["10.40.0.129"]["name"] == "nexus"
    assert set(queue["hosts"]) == {"10.40.0.119", NO_MACHINE, "10.40.0.129", "10.99.0.1"}


def test_control_a_list_without_links_reads_no_names(estate: TestClient) -> None:  # noqa: F811
    assert _queue(estate)["hosts"] is None


def test_each_event_carries_the_machine_of_its_ends(estate: TestClient) -> None:  # noqa: F811
    event = AlertEvent(
        es_id="ev-1",
        timestamp="2026-10-19T10:00:00Z",
        src=NO_MACHINE,
        dst="10.40.0.119",
        severity="low",
        host="—",
        src_ip=NO_MACHINE,
        dst_ip="10.40.0.119",
    )
    with patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[event])):
        response = estate.get("/api/v1/alerts/events", params={"rule_name": RULE})
    assert response.status_code == 200, response.text
    row = response.json()[0]
    assert (row["srcMachine"], row["dstMachine"]) == (None, PROXY)
