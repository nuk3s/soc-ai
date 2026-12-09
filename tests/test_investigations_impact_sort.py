"""The true positive list sorts as the header says (lab round 2026-11-22, WI7).

The true positive view sorted each page of 50 rows by impact in the console,
while the header showed "When" with the sort arrow. The order of one page did
not hold across the pages (study 2026-11-22, B17). ``GET /investigations``
now takes ``sort=impact``: the true positives in the order of their impact,
then the newest first, across every page. The negative controls: a run that
is no true positive sorts after the true positives, and the default order is
still the newest first.
"""

from __future__ import annotations

from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_impact_first_line import _list, _seed_run


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def test_the_impact_order_holds_across_pages(client: TestClient) -> None:
    nothing = _seed_run(client, "i-1", report={"impact": "none"}, minutes_ago=1)
    old = _seed_run(client, "i-2", minutes_ago=2)
    sent = _seed_run(client, "i-3", report={"impact": "attempted"}, minutes_ago=3)
    worked_old = _seed_run(client, "i-4", report={"impact": "succeeded"}, minutes_ago=9)
    worked_new = _seed_run(client, "i-5", report={"impact": "succeeded"}, minutes_ago=8)
    order = [worked_new, worked_old, sent, old, nothing]

    whole = [row["id"] for row in _list(client, sort="impact", verdict="true_positive")["rows"]]
    assert whole == order
    # Pages of two rows read the same order: the sort is the server's.
    paged: list[str] = []
    for offset in (0, 2, 4):
        page = _list(client, sort="impact", verdict="true_positive", limit=2, offset=offset)
        paged += [row["id"] for row in page["rows"]]
    assert paged == order


def test_a_run_that_is_no_true_positive_sorts_after_them(client: TestClient) -> None:
    """NEGATIVE CONTROL. A false positive does not read as an unknown impact."""
    old = _seed_run(client, "j-1", minutes_ago=5)
    benign = _seed_run(client, "j-2", verdict="false_positive", minutes_ago=1)
    nothing = _seed_run(client, "j-3", report={"impact": "none"}, minutes_ago=6)
    assert [row["id"] for row in _list(client, sort="impact")["rows"]] == [old, nothing, benign]
    # The default order does not change: the newest run first.
    assert [row["id"] for row in _list(client)["rows"]] == [benign, old, nothing]
