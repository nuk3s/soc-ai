"""The title of a lead names the host with its address after it (review 2 E3).

A lead stores its host entity as the address of the observation. The rows
of Hunts, the Needs you item, the bell, the bulk targets and the campaign
leads read "Lead 5 on 10.20.10.12" while the lead page named the machine.

The data is synthetic: documentation addresses and placeholder names.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from types import SimpleNamespace

import pytest
from soc_ai.config import Settings
from soc_ai.store import leads as leads_store
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Lead
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_facts import TARGET, seed_hosts


def test_the_title_puts_the_host_name_before_the_address() -> None:
    labels = {"192.0.2.12": SimpleNamespace(name="ws-it-02")}
    entities = [["ip", "192.0.2.12"], ["user", "it-admin-07"]]
    title = leads_store.lead_title(5, entities, labels)
    assert title == "Lead 5 on ws-it-02 at 192.0.2.12, it-admin-07"
    assert (
        leads_store.lead_title(5, entities, labels, verb="formed on")
        == "Lead 5 formed on ws-it-02 at 192.0.2.12, it-admin-07"
    )


def test_a_title_with_no_name_keeps_the_address() -> None:
    """NEGATIVE CONTROL: no label, a user entity and no entity keep the old words."""
    assert leads_store.lead_title(5, [["ip", "192.0.2.12"]], {}) == "Lead 5 on 192.0.2.12"
    # A user entity with the same text as a labelled address takes no name.
    labels = {"jdoe": SimpleNamespace(name="ws-1")}
    assert leads_store.lead_title(5, [["user", "jdoe"]], labels) == "Lead 5 on jdoe"
    assert leads_store.lead_title(5, [], {}) == "Lead 5 on an entity"


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def test_the_titles_read_the_host_names_of_the_hosts_data(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        await seed_hosts(db)
        await db.commit()
        lead = Lead(id=7, entities_json=[["ip", TARGET]])
        titles = await leads_store.lead_titles(db, [lead])
    assert titles == {7: f"Lead 7 on web-1 at {TARGET}"}
