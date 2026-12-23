"""The scope of a group acknowledge states a blocklist or MISP hit (audit sem-hold-4).

The unattended acknowledge leaves an alert with a hit open. The Acknowledge of
the investigation card planned the same alert, and its scope sentence did not
name the hit. The press stays with the person: the plan keeps the alert, and
the sentence states the hit first. The data is synthetic.
"""

from __future__ import annotations

import asyncio
import dataclasses
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store import investigations as inv_svc
from soc_ai.webui import alerts_query as aq

from tests.test_dogfood_20261006_investigation import (
    _GROUP,
    _ack_fixture,
    _write_tool,
    client,
)

__all__ = ["client"]

BAD = "listed.example.test"
OWN = "198.51.100.7"


def _load(c: TestClient, *names: str) -> None:
    hits = {n: [BlocklistHit(n, "domain", "test", ())] for n in names}
    state = c.app.state  # type: ignore[attr-defined]
    state.enrichment = dataclasses.replace(
        state.enrichment, blocklist=BlocklistDB(domains=hits, loaded_sources=["test"])
    )


def _group(**names: str) -> list[aq.AlertEvent]:
    """The group of the fixture, where the alert of a key names that TLS server."""
    return [
        dataclasses.replace(ev, indicators=((names[ev.es_id], "domain"),))
        if ev.es_id in names
        else ev
        for ev in _GROUP
    ]


def _record_hit(c: TestClient, inv_id: str, *, misp: bool = False) -> None:
    lists: dict[str, Any] = (
        {"blocklist_hits": [], "misp_hits": [{"event_id": "1"}]}
        if misp
        else {"blocklist_hits": [{"source": "test"}], "misp_hits": []}
    )

    async def go() -> None:
        async with c.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await inv_svc.add_event(
                db,
                inv_id,
                "enriched_alert_context",
                {"enrichments": {OWN: lists}},
            )
            await db.commit()

    asyncio.run(go())


def _scope(c: TestClient, inv_id: str, group: list[aq.AlertEvent]) -> dict[str, Any]:
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=group)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
    ):
        body: dict[str, Any] = c.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
        return body


def test_the_scope_names_the_alert_of_the_group_with_a_hit(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    _load(client, BAD)
    body = _scope(client, inv_id, _group(e2=BAD, e1="other.example.test"))
    # The plan keeps the alert: a person decides on it.
    assert body["count"] == 3
    assert body["held"] == 1
    assert (
        f"A blocklist or a MISP event lists an indicator of 1 of these alerts: {BAD}. "
        "Examine the hit before you acknowledge." in body["sentence"]
    )


def test_a_hit_on_an_alert_that_the_plan_leaves_open_is_not_named(client: TestClient) -> None:
    """The control: e3 has a true positive of its own, so the press does not write it."""
    inv_id = _ack_fixture(client)
    _load(client, BAD)
    assert "blocklist" not in _scope(client, inv_id, _group(e3=BAD))["sentence"]


def test_the_scope_names_the_recorded_hit_of_the_own_alert(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    assert "blocklist" not in _scope(client, inv_id, _GROUP)["sentence"]
    _record_hit(client, inv_id)
    assert f"1 of these alerts: {OWN}." in _scope(client, inv_id, _GROUP)["sentence"]


def test_the_scope_counts_each_alert_that_shares_the_recorded_hit(client: TestClient) -> None:
    """A MISP hit is in no local blocklist: the record of the investigation names it."""
    inv_id = _ack_fixture(client)
    _record_hit(client, inv_id, misp=True)
    group = [
        dataclasses.replace(ev, indicators=((OWN, "ip"),)) if ev.es_id in ("e1", "e3") else ev
        for ev in _GROUP
    ]
    # e1 and the own alert. The plan leaves e3 open, and e2 does not share the address.
    sentence = _scope(client, inv_id, group)["sentence"]
    assert f"an indicator of 2 of these alerts: {OWN}." in sentence


def test_the_scope_of_one_alert_names_the_recorded_hit(client: TestClient) -> None:
    """A notice has no group read, so the scope covers the one alert."""
    inv_id = _ack_fixture(client)
    _record_hit(client, inv_id)
    body = _scope(client, inv_id, [])
    assert body["scope"] == "alert"
    assert body["sentence"] == (
        "Acknowledge this alert in Security Onion. A blocklist or a MISP event lists an "
        f"indicator of this alert: {OWN}. Examine the hit before you acknowledge."
    )


def test_the_press_still_writes_the_alert_with_the_hit(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    _load(client, BAD)
    calls: list[dict[str, Any]] = []
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_group_events",
            AsyncMock(return_value=_group(e2=BAD)),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"expected": 3}
        ).json()
    assert body["status"] == "executed"
    assert sorted(c["alert_id"] for c in calls) == ["e1", "e2", "own"]


@pytest.mark.asyncio
async def test_the_group_read_gives_the_indicators_only_when_asked(settings_kratos: Any) -> None:
    hit = {
        "_id": "e1",
        "_source": {
            "@timestamp": "2026-12-01T00:00:00Z",
            "source": {"ip": "192.0.2.1"},
            "destination": {"ip": OWN},
            "ssl": {"server_name": BAD},
            "event": {"dataset": "suricata.alert", "module": "suricata"},
        },
    }
    elastic = AsyncMock()
    elastic.search.return_value = EsSearchResult(total=1, took_ms=1, hits=[hit])
    (plain,) = await aq.fetch_group_events(elastic, settings_kratos, rule_name="R")
    (full,) = await aq.fetch_group_events(
        elastic, settings_kratos, rule_name="R", read_indicators=True
    )
    assert plain.indicators == ()
    assert dict(full.indicators) == {"192.0.2.1": "ip", OWN: "ip", BAD: "domain"}
