"""The last sentence of the bottom line of a campaign (WK-32, decision D-14).

The sentence stated an absence that no search proved. The stage ladder of the
same page says "Not proven".
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns import service, words
from soc_ai.campaigns.types import CampaignDraft, Link, Member, Party, RunFacts
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Campaign, Investigation
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_case import (
    _claim,
    _do,
    _press,
    client,  # noqa: F401 - the fixture
)
from tests.test_campaign_facts import seed_hosts, seed_run
from tests.test_campaign_service import _built

OLD = "No activity beyond the target."
NEW = "soc-ai has no proof of activity beyond the target."
_AT = datetime(2026, 1, 10, 1)


def _draft(beyond: int = 0) -> CampaignDraft:
    return CampaignDraft(
        seed_run_id="r1",
        members=tuple(
            Member(RunFacts(run_id=f"b{i}"), Link("target_source"), direction="beyond")
            for i in range(beyond)
        ),
        parties=(
            Party("agent:a", "actor", name="actor-a"),
            Party("agent:w", "target", name="web-1"),
        ),
        ladder=(),
        stage="attempt",
        first_event=_AT,
        last_event=_AT,
    )


def test_a_new_bottom_line_claims_no_absence() -> None:
    line = words.bottom_line(_draft())
    assert line == f"actor-a acted against web-1 on 2026-01-10. Stage reached: Attempt. {NEW}"


def test_a_stored_bottom_line_of_an_older_release_gets_the_new_sentence() -> None:
    stored = f"actor-a acted against web-1 on 2026-01-10. Stage reached: Attempt. {OLD}"
    assert words.with_present_words(stored) == words.bottom_line(_draft())


@pytest.mark.parametrize(
    "line",
    [
        words.bottom_line(_draft()),
        # A proven activity beyond the target keeps its count.
        words.bottom_line(_draft(beyond=2)),
        # Only the last sentence is a sentence of the engine.
        f"{OLD} Stage reached: Attempt.",
        "",
    ],
)
def test_each_other_line_stays_as_it_is(line: str) -> None:
    assert words.with_present_words(line) == line


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


@pytest.mark.parametrize("status", ["active", "withdrawn"])
async def test_the_view_of_a_stored_campaign_states_the_new_sentence(
    maker: async_sessionmaker[AsyncSession], status: str
) -> None:
    """A campaign that no rebuild touches keeps the old text in the store.

    The page, the API and the text of the case all read this view.
    """
    campaign_id = await _built(maker)
    async with maker() as db:
        row = await db.get(Campaign, campaign_id)
        assert row is not None
        stored = f"actor-a acted against web-1 on 2026-01-10. Stage reached: Attempt. {OLD}"
        row.bottom_line = stored
        row.status = status
        await db.commit()
        view = await service.get_campaign(db, campaign_id)
        assert view is not None
        assert view.bottom_line == stored.replace(OLD, NEW)
        # The view changes no stored text.
        await db.refresh(row)
        assert row.bottom_line == stored


# ── CI-20: a verdict of a person names the case that holds the alert ───────

_SESSION = "1:p162="


def _with_related(client: TestClient) -> int:  # noqa: F811
    """A campaign of two true positives, with one related investigation on a connection."""

    async def work(db: Any) -> None:
        await seed_hosts(db)
        await seed_run(db, "alert-0001", event_hours_ago=5, community_id=_SESSION)
        await seed_run(db, "alert-0002", event_hours_ago=4)
        await seed_run(
            db,
            "alert-0009",
            rule="ET WEB_SERVER Script tag in URI",
            verdict="needs_more_info",
            event_hours_ago=5,
            community_id=_SESSION,
        )

    _do(client, work)
    alerts = ("alert-0001", "alert-0002", "alert-0003", "alert-0009")
    client.app.state.elastic.alerts = {a: {"rule": {"name": "x"}} for a in alerts}  # type: ignore[attr-defined]
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    return int(row["id"])


def _set_verdict(client: TestClient, alert_id: str, verdict: str) -> None:  # noqa: F811
    async def work(db: Any) -> None:
        run_id = await db.scalar(
            select(Investigation.id).where(Investigation.alert_es_id == alert_id)
        )
        await inv_svc.resolve(
            db,
            run_id,
            verdict=verdict,
            confidence=1.0,
            rationale=None,
            recommended_actions=[],
            resolved_by="analyst-2",
            resolved_via="manual",
        )

    _do(client, work)


def _verdict_cases(client: TestClient, campaign_id: int) -> list[tuple[str, str, str | None]]:  # noqa: F811
    acts = client.get(f"/api/v1/campaigns/{campaign_id}").json()["memberActions"]
    return [(a["label"], a["verdict"], a["caseId"]) for a in acts if a["action"] == "verdict"]


def test_a_verdict_names_the_case_only_when_the_case_holds_the_alert(
    client: TestClient,  # noqa: F811
) -> None:
    campaign_id = _with_related(client)
    assert _press(client, campaign_id).json()["case"]["alerts"] == 2
    # NEGATIVE CONTROL: the case never held the alert of a related investigation.
    _set_verdict(client, "alert-0009", "false_positive")
    related = ("ET WEB_SERVER Script tag in URI", "false_positive", None)
    assert _verdict_cases(client, campaign_id) == [related]
    _set_verdict(client, "alert-0002", "false_positive")
    first, second = _verdict_cases(client, campaign_id)
    assert (first[1:], second) == (("false_positive", "case-77"), related)


def test_a_verdict_on_an_alert_after_the_case_names_no_case(
    client: TestClient,  # noqa: F811
) -> None:
    campaign_id = _with_related(client)
    _press(client, campaign_id)

    async def later(db: Any) -> None:
        await seed_run(db, "alert-0003", event_hours_ago=1, created_minutes_ago=0)

    _do(client, later)
    client.get(f"/api/v1/campaigns/{campaign_id}")
    _set_verdict(client, "alert-0003", "needs_more_info")
    acts = _verdict_cases(client, campaign_id)
    assert [case for _label, _verdict, case in acts] == [None]


def test_a_verdict_names_the_other_case_of_its_alert(client: TestClient) -> None:  # noqa: F811
    """An alert on another case is not on the case of the campaign."""
    campaign_id = _with_related(client)
    _claim(client, "alert-0002", "case-other")
    assert _press(client, campaign_id).json()["case"]["alerts"] == 1
    _set_verdict(client, "alert-0002", "false_positive")
    assert [case for *_rest, case in _verdict_cases(client, campaign_id)] == ["case-other"]


def test_a_verdict_on_a_replaced_investigation_names_no_case(
    client: TestClient,  # noqa: F811
) -> None:
    """A newer investigation of the same alert holds the verdict that counts."""
    campaign_id = _with_related(client)
    _press(client, campaign_id)
    _set_verdict(client, "alert-0002", "false_positive")
    assert [case for *_rest, case in _verdict_cases(client, campaign_id)] == ["case-77"]

    async def again(db: Any) -> None:
        await seed_run(db, "alert-0002", event_hours_ago=4, created_minutes_ago=0)

    _do(client, again)
    assert [case for *_rest, case in _verdict_cases(client, campaign_id)] == [None]
