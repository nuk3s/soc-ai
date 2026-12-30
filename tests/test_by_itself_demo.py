"""``GET /by-itself`` in the interactive demo: each visitor reads the store of the own copy."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation

from tests.demo_app import Demo, running_demo

pytestmark = pytest.mark.asyncio(loop_scope="module")
PATH = "/api/v1/by-itself"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as running:
        yield running


async def test_the_work_in_one_copy_is_not_in_another(demo: Demo) -> None:
    async with demo.with_copy() as (mine, copy), demo.arrived() as other:
        before = (await mine.get(PATH)).json()
        assert (await other.get(PATH)).json()["investigated"] == before["investigated"]
        async with copy.state.db_sessionmaker() as db:
            db.add(
                Investigation(
                    id="INVBYITSELF",
                    alert_es_id="alert-by-itself",
                    started_by="auto-triage:scheduler",
                    rule_name="Rule of one visitor",
                    status="complete",
                    created_at=utcnow(),
                )
            )
            await db.commit()
        after = (await mine.get(PATH)).json()
        assert after["investigated"] == before["investigated"] + 1
        assert "Rule of one visitor" in str(after["rows"])
        assert "Rule of one visitor" not in (await other.get(PATH)).text
