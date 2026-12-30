"""The attention order of Hosts puts a campaign that waits before a departure (P-03, E-25)."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.test_hosts_api import _client, _keys, _list, _seed
from tests.test_hosts_attention import _seed_attention

_DEPARTURE = "ip:10.60.0.9"
_CAMPAIGN = "ip:10.60.0.10"


@pytest.fixture
def hosts(settings_kratos: Settings) -> Iterator[TestClient]:
    for client in _client(settings_kratos):
        _seed(client)
        yield client


def _decide(client: TestClient, decision: str) -> None:
    from soc_ai.store.models import Campaign
    from sqlalchemy import update

    async def _run() -> None:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            now = datetime.now(UTC).replace(tzinfo=None)
            await db.execute(
                update(Campaign).values(decision=decision, decided_at=now + timedelta(minutes=1))
            )
            await db.commit()

    asyncio.run(_run())


def test_a_campaign_that_waits_comes_before_a_departure(hosts: TestClient) -> None:
    _seed_attention(hosts)
    keys = _keys(_list(hosts, activity="all", sort="attention"))
    assert keys[:4] == ["agent:a-proxy", "agent:a-nexus", _CAMPAIGN, _DEPARTURE]


@pytest.mark.parametrize("decision", ["closed", "authorized", "case"])
def test_a_decided_campaign_comes_after_a_departure(hosts: TestClient, decision: str) -> None:
    """NEGATIVE CONTROL. A decided campaign asks for nothing, so it stays last."""
    _seed_attention(hosts)
    _decide(hosts, decision)
    body = _list(hosts, activity="all", sort="attention")
    row = next(r for r in body["rows"] if r["key"] == _CAMPAIGN)
    assert row["campaign"]["decision"] == decision
    assert _keys(body)[:4] == ["agent:a-proxy", "agent:a-nexus", _DEPARTURE, _CAMPAIGN]
