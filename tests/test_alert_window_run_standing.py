"""The window run of an Alerts row is the run the alert stands on (review 2026-12-05, triage-f1).

The verdict mix ranks the runs of one rule name. A newer run of the same
alert can carry another name: a lead promotion is named for the lead. The
mix then named the replaced run, so "Open investigation" on the row and Next
in the drawer opened a superseded record. The window run now moves forward to
the standing run of its alert, as the standing run of the row does (R2-D3).
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_alerts import _VERDICT_RANK
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.triage_models import PIPELINE_FALLBACK_PROVENANCE
from soc_ai.webui.alerts_query import AlertGroup, GroupPage

_RULE = "ET EXPLOIT Possible GoldenPac Priv Esc in-use"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app()) as c,
    ):
        yield c


def _run(
    client: TestClient,
    *,
    alert_es_id: str,
    rule_name: str,
    verdict: str = "true_positive",
    kind: str = "suricata",
    age_minutes: int = 0,
    fallback: bool = False,
) -> str:
    # The report marker of a pipeline fallback. ``finalize`` reads it into
    # the ``is_fallback`` column.
    report = (
        {"verdict": verdict, "resolution": {"provenance": PIPELINE_FALLBACK_PROVENANCE}}
        if fallback
        else None
    )

    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await inv_svc.create(
                db, alert_es_id=alert_es_id, started_by="tester", rule_name=rule_name, kind=kind
            )
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict=verdict, confidence=0.7, report=report
            )
            if age_minutes:
                inv.created_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(
                    minutes=age_minutes
                )
                await db.commit()
            return str(inv.id)

    return asyncio.run(go())


def _row(client: TestClient, latest_id: str) -> dict[str, Any]:
    groups = [
        AlertGroup(
            rule_name=_RULE,
            count=1,
            severity="high",
            latest_ts=datetime.now(UTC).isoformat(),
            latest_id=latest_id,
            kind="suricata",
        )
    ]
    with patch(
        "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))
    ):
        res = client.get("/api/v1/alerts", params={"range": "24h"})
    assert res.status_code == 200, res.text
    return dict(res.json()["groups"][0])


def test_the_window_run_is_the_lead_promotion_of_the_same_alert(client: TestClient) -> None:
    """The replaced run of the rule gives way to the newer run of its alert."""
    replaced = _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=60)
    lead_run = _run(client, alert_es_id="ev-gp", rule_name="Lead 12 on 192.0.2.10", kind="lead")

    row = _row(client, "ev-gp")

    assert row["windowInvId"] == lead_run
    assert row["windowInvId"] != replaced
    # The standing run and the window run now name one run.
    assert row["invId"] == row["windowInvId"]


def test_the_window_verdict_is_the_verdict_of_the_newer_run(client: TestClient) -> None:
    """The newer run judges the same alert, so its verdict is the window verdict."""
    _run(client, alert_es_id="ev-gp", rule_name=_RULE, verdict="needs_more_info", age_minutes=60)
    lead_run = _run(
        client,
        alert_es_id="ev-gp",
        rule_name="Lead 12 on 192.0.2.10",
        verdict="true_positive",
        kind="lead",
    )

    row = _row(client, "ev-gp")

    assert (row["windowInvId"], row["windowVerdict"]) == (lead_run, "true_positive")


def test_a_newer_run_of_another_alert_leaves_the_window_run_alone(client: TestClient) -> None:
    """NEGATIVE CONTROL. Only a run of the same alert moves the window run."""
    own = _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=60)
    _run(client, alert_es_id="ev-other", rule_name="Lead 12 on 192.0.2.10", kind="lead")

    assert _row(client, "ev-gp")["windowInvId"] == own


def test_an_older_run_of_the_same_alert_leaves_the_window_run_alone(client: TestClient) -> None:
    """NEGATIVE CONTROL. An older run of the alert never replaces a newer one."""
    _run(
        client, alert_es_id="ev-gp", rule_name="Lead 12 on 192.0.2.10", kind="lead", age_minutes=90
    )
    own = _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=10)

    assert _row(client, "ev-gp")["windowInvId"] == own


# The window run moves inside the verdict mix, before the count and the
# ranking (review 2026-12-05, backend r1). A move after the ranking let a
# later pipeline fallback hide a true positive, and the moved run was not
# ranked again against the other alerts of the rule.


def test_a_later_fallback_of_the_same_alert_keeps_the_true_positive(client: TestClient) -> None:
    """A pipeline fallback decides nothing, so the true positive stays the window run."""
    true_positive = _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=120)
    fallback = _run(
        client,
        alert_es_id="ev-gp",
        rule_name=_RULE,
        verdict="needs_more_info",
        age_minutes=10,
        fallback=True,
    )

    row = _row(client, "ev-gp")

    # The standing verdict is the fallback, and it keeps its own chip.
    assert (row["invId"], row["fallback"]) == (fallback, True)
    assert (row["windowInvId"], row["windowVerdict"]) == (true_positive, "true_positive")
    assert row["worstVerdict"] == "true_positive"
    assert row["verdictCounts"] == {"true_positive": 1}


def test_a_fallback_lead_promotion_leaves_the_window_run_alone(client: TestClient) -> None:
    """A fallback with another rule name of the same alert does not move the window run."""
    true_positive = _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=120)
    _run(
        client,
        alert_es_id="ev-gp",
        rule_name="Lead 12 on 192.0.2.10",
        verdict="needs_more_info",
        kind="lead",
        fallback=True,
    )

    row = _row(client, "ev-gp")

    assert (row["windowInvId"], row["windowVerdict"]) == (true_positive, "true_positive")
    assert row["verdictCounts"] == {"true_positive": 1}


def test_a_moved_run_ranks_again_against_the_other_alerts(client: TestClient) -> None:
    """The lead promotion of alert A replaces its true positive before the ranking.

    Alert A stands on a false positive, and alert B of the same rule has
    needs_more_info. The window verdict is needs_more_info, the worst verdict
    of the counts.
    """
    _run(client, alert_es_id="ev-a", rule_name=_RULE, age_minutes=120)
    _run(
        client,
        alert_es_id="ev-a",
        rule_name="Lead 12 on 192.0.2.10",
        verdict="false_positive",
        kind="lead",
        age_minutes=30,
    )
    other = _run(
        client, alert_es_id="ev-b", rule_name=_RULE, verdict="needs_more_info", age_minutes=60
    )

    row = _row(client, "ev-b")

    assert row["verdictCounts"] == {"false_positive": 1, "needs_more_info": 1}
    assert (row["windowInvId"], row["windowVerdict"]) == (other, "needs_more_info")
    worst_of_counts = max(row["verdictCounts"], key=lambda v: _VERDICT_RANK.get(v, 0))
    assert row["windowVerdict"] == worst_of_counts


def test_a_later_real_verdict_of_the_same_alert_still_replaces_it(client: TestClient) -> None:
    """NEGATIVE CONTROL. The fallback filter keeps a newer real verdict of the alert."""
    _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=120)
    lead_run = _run(
        client,
        alert_es_id="ev-gp",
        rule_name="Lead 12 on 192.0.2.10",
        verdict="false_positive",
        kind="lead",
        age_minutes=10,
    )

    row = _row(client, "ev-gp")

    assert (row["windowInvId"], row["windowVerdict"]) == (lead_run, "false_positive")
    assert row["verdictCounts"] == {"false_positive": 1}


def test_standing_for_alerts_keeps_a_fallback_unless_asked(client: TestClient) -> None:
    """The default of ``standing_for_alerts`` is unchanged for its other callers."""
    real = _run(client, alert_es_id="ev-gp", rule_name=_RULE, age_minutes=120)
    fallback = _run(
        client,
        alert_es_id="ev-gp",
        rule_name=_RULE,
        verdict="needs_more_info",
        age_minutes=10,
        fallback=True,
    )

    async def go() -> tuple[str, str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            default = await inv_svc.standing_for_alerts(db, ["ev-gp"])
            skipped = await inv_svc.standing_for_alerts(db, ["ev-gp"], skip_fallback=True)
            return str(default["ev-gp"].id), str(skipped["ev-gp"].id)

    assert asyncio.run(go()) == (fallback, real)
