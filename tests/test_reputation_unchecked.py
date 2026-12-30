"""The page of an investigation states that no malware feed was loaded (P-10).

The verdict stood beside no word on the reputation of the addresses, so a
reader took the silence for a clean result. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import reputation_unchecked
from soc_ai.config import Settings
from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit
from soc_ai.store import investigations as inv_svc
from soc_ai.tools.enrichment import enrich_domain, enrich_ip

from tests.test_dogfood_20261019_r2a import _run, client

__all__ = ["client"]

PEER = "198.51.100.28"


async def _records(settings: Settings, *feeds: str, on_tor_list: bool = False) -> dict[str, Any]:
    db = BlocklistDB(loaded_sources=list(feeds))
    if on_tor_list:
        db.ips[PEER] = [
            BlocklistHit(
                indicator=PEER, indicator_type="ip", source="Tor Project exit list", tags=("tor",)
            )
        ]
    return {
        PEER: (await enrich_ip(PEER, settings=settings, blocklist=db)).model_dump(mode="json"),
        "www.example.com": (
            await enrich_domain("www.example.com", settings=settings, blocklist=db)
        ).model_dump(mode="json"),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("feeds", "unchecked"),
    [((), True), (("tor",), True), (("feodo",), False), (("tor", "feodo"), False)],
)
async def test_only_a_malware_feed_checks_the_addresses(
    settings_kratos: Settings, feeds: tuple[str, ...], unchecked: bool
) -> None:
    assert reputation_unchecked(await _records(settings_kratos, *feeds)) is unchecked


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("feeds", "unchecked"),
    [(("tor",), True), (("tor", "feodo"), False)],
)
async def test_a_match_on_the_tor_list_alone_checks_no_address(
    settings_kratos: Settings, feeds: tuple[str, ...], unchecked: bool
) -> None:
    """The status of the record is ``listed``, so the page lost its line."""
    records = await _records(settings_kratos, *feeds, on_tor_list=True)
    assert records[PEER]["reputation_status"] == "listed"
    assert reputation_unchecked(records) is unchecked


@pytest.mark.parametrize(
    ("record", "unchecked"),
    [
        # The older shape affirms that no feed was loaded.
        ({"blocklist_checked": False}, True),
        # NEGATIVE CONTROL: a record with no claim, a stale feed, a failed
        # lookup, an internal address and a listed address.
        ({}, False),
        ({"reputation_status": "not_checked", "not_checked_reason": "stale_feed"}, False),
        ({"reputation_status": "not_checked", "not_checked_reason": "lookup_failed"}, False),
        ({"reputation_status": "not_checked", "not_checked_reason": "internal_address"}, False),
        ({"reputation_status": "listed", "misp_hits": [{"source": "MISP"}]}, False),
    ],
)
def test_the_stored_shapes(record: dict[str, Any], unchecked: bool) -> None:
    assert reputation_unchecked({PEER: record}) is unchecked


def test_a_domain_alone_says_nothing_of_the_addresses() -> None:
    record = {"reputation_status": "not_checked", "not_checked_reason": "no_feed"}
    assert reputation_unchecked({"www.example.com": record}) is False


@pytest.mark.parametrize(
    ("feeds", "on_tor_list", "unchecked"),
    [((), False, True), (("tor",), True, True), (("feodo",), False, False)],
)
def test_the_answer_of_the_page_states_it(
    client: TestClient,
    settings_kratos: Settings,
    feeds: tuple[str, ...],
    on_tor_list: bool,
    unchecked: bool,
) -> None:
    inv_id = _run(client, alert_es_id="ev-1")

    async def store() -> None:
        records = await _records(settings_kratos, *feeds, on_tor_list=on_tor_list)
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            payload = {"alert": {"source_ip": PEER}, "enrichments": records}
            await inv_svc.add_event(db, inv_id, "enriched_alert_context", payload)

    asyncio.run(store())
    res = client.get(f"/api/v1/investigations/{inv_id}")
    assert res.status_code == 200, res.text
    assert res.json()["reputationUnchecked"] is unchecked
