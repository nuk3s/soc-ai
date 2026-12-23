"""The window of a rule decision (bulk plan, decision 21).

A decision ``acknowledge`` takes ``since``, ``until`` and ``reasons``. The
decision keeps them in ``detail``, and the background work reads the
selection again with them. Without the window, "older than 30 days,
Acknowledge" acknowledged every age.

The negative controls: a false positive of last week and an alert of the
inherited cluster of last week stay open under "older than 30 days", and a
false positive of another hold reason stays open under a reason filter. A
standing decision and ``leave_open`` refuse a window. The grid and the
Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import RuleDecision
from soc_ai.webui import rule_decisions as rd

from tests.test_rule_bulk_handler import seed as seed_rule
from tests.test_rule_decision_api import (
    KEY,
    RULE,
    WRITE_PATH,
    _client,
    decision_row,
    grid,
    receipts,
    run,
    writer,
)

ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    """The console API with automatic acknowledge on, as a grid that uses the feature."""
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def seed(client: TestClient, alert_id: str, *, days_ago: float, **kw: Any) -> str:
    """One open false positive of RULE, its event and its grid document ``days_ago`` back."""
    run_id = seed_rule(client, alert_id, RULE, days_ago=days_ago, **kw)
    at = datetime.now(UTC) - timedelta(days=days_ago)
    grid(client).docs[alert_id]["@timestamp"] = at.isoformat()
    return run_id


def inherited(client: TestClient, alert_id: str, *, days_ago: float) -> None:
    """An open alert of RULE on the same machines with no investigation: the cluster."""
    grid(client).add(alert_id)
    at = datetime.now(UTC) - timedelta(days=days_ago)
    grid(client).docs[alert_id]["@timestamp"] = at.isoformat()


def cut_iso() -> str:
    return (datetime.now(UTC) - timedelta(days=30)).isoformat().replace("+00:00", "Z")


def decide(client: TestClient, **body: Any) -> Any:
    with patch(WRITE_PATH, writer(client)):
        return client.post(
            f"/api/v1/rule-decisions/{KEY}",
            json={"decision": "acknowledge", **body},
            headers=ORIGIN,
        )


def test_a_windowed_decision_acknowledges_only_the_alerts_in_the_window(
    client: TestClient,
) -> None:
    old = seed(client, "old-1", days_ago=40)
    new = seed(client, "new-1", days_ago=2)
    inherited(client, "cluster-old", days_ago=35)
    inherited(client, "cluster-new", days_ago=1)

    res = decide(client, until=cut_iso())

    assert res.status_code == 202, res.text
    out = res.json()
    assert out["until"] is not None
    assert out["since"] is None
    row = decision_row(client, out["id"])
    assert row.state == rd_store.STATE_DONE
    # The old false positive and the old alert of its cluster.
    assert grid(client).acked("old-1")
    assert grid(client).acked("cluster-old")
    # NEGATIVE CONTROL: the false positive and the cluster alert of the window
    # of last week stay open.
    assert not grid(client).acked("new-1")
    assert not grid(client).acked("cluster-new")
    assert row.alerts == 2
    assert set(receipts(client)) == {old}
    assert new not in receipts(client)
    # The record keeps the window.
    assert rd_store.decision_window(row).until is not None
    assert (row.detail or {}).get("until")


def test_a_decision_with_no_window_acknowledges_every_age(client: TestClient) -> None:
    """POSITIVE CONTROL: the same rule with no window."""
    seed(client, "old-1", days_ago=40)
    seed(client, "new-1", days_ago=2)

    res = decide(client)

    assert res.status_code == 202, res.text
    assert grid(client).acked("old-1")
    assert grid(client).acked("new-1")
    assert res.json()["since"] is None and res.json()["until"] is None


def test_a_reason_filter_acknowledges_only_its_reason(client: TestClient) -> None:
    seed(client, "failed-1", days_ago=3, reason=None, events=[("auto_ack", {"success": False})])
    seed(client, "stakes-1", days_ago=3, reason="high_stakes")

    res = decide(client, reasons=["auto_ack_failed"])

    assert res.status_code == 202, res.text
    assert res.json()["reasons"] == ["auto_ack_failed"]
    assert grid(client).acked("failed-1")
    assert not grid(client).acked("stakes-1")


def test_a_window_with_no_false_positive_answers_nothing_open(client: TestClient) -> None:
    seed(client, "new-1", days_ago=2)

    res = decide(client, until=cut_iso())

    assert res.status_code == 409
    assert res.json()["detail"]["reason"] == "rule_nothing_open"
    assert not grid(client).acked("new-1")


def test_execute_reads_the_window_again(client: TestClient) -> None:
    """The background work reads the selection again with the window of the record.

    The record is in the store before the work, as the route writes it. Then
    a new false positive arrives in the window and one outside it. The work
    takes the one in the window: it read the selection again. It leaves the
    other: it read the window again.
    """
    seed(client, "old-1", days_ago=40)
    cut = utcnow() - timedelta(days=30)

    async def record(maker: Any) -> int:
        async with maker() as db:
            row = rd_store.new_decision(
                rule_name=RULE,
                decision="acknowledge",
                include_weak=False,
                note="",
                by="analyst1",
                at=utcnow(),
                ends_at=None,
                window=rd_store.DecisionWindow(until=cut),
            )
            db.add(row)
            await db.commit()
            return int(row.id)

    decision_id: int = run(client, record)
    seed(client, "old-late", days_ago=50)
    seed(client, "new-late", days_ago=1)

    with patch(WRITE_PATH, writer(client)):
        client.portal.call(rd.execute, client.app.state, decision_id)  # type: ignore[union-attr, attr-defined]

    assert grid(client).acked("old-1")
    assert grid(client).acked("old-late")
    assert not grid(client).acked("new-late")
    row = decision_row(client, decision_id)
    assert row.alerts == 2
    # The result keeps the window in its detail.
    assert rd_store.decision_window(row).until == cut


def test_standing_and_leave_open_refuse_a_window(client: TestClient) -> None:
    seed(client, "old-1", days_ago=40)
    for decision, reason in (
        ("standing", "rule_standing_needs_all"),
        ("leave_open", "rule_leave_open_needs_all"),
    ):
        for extra in ({"until": cut_iso()}, {"since": cut_iso()}, {"reasons": ["high_stakes"]}):
            res = decide(client, decision=decision, **extra)
            assert res.status_code == 409, (decision, extra, res.text)
            assert res.json()["detail"]["reason"] == reason

    async def count(maker: Any) -> int:
        async with maker() as db:
            return len(await rd_store.history(db, RULE))

    # No refusal wrote a record, and no write went to Security Onion.
    assert run(client, count) == 0
    assert not grid(client).acked("old-1")


def test_standing_with_no_window_is_accepted(client: TestClient) -> None:
    """POSITIVE CONTROL: the standing decision on the whole rule."""
    seed(client, "old-1", days_ago=40)
    res = decide(client, decision="standing")
    assert res.status_code == 202, res.text


def test_a_window_that_ends_before_it_starts_answers_422(client: TestClient) -> None:
    seed(client, "old-1", days_ago=40)
    res = decide(client, since=cut_iso(), until="2020-01-01T00:00:00Z")
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_window"


def test_the_list_of_decisions_reads_the_window_by_decided_at(client: TestClient) -> None:
    seed(client, "old-1", days_ago=40)
    assert decide(client, decision="standing").status_code == 202

    async def backdate(maker: Any) -> None:
        async with maker() as db:
            row = (await rd_store.history(db, RULE))[0]
            row.decided_at = utcnow() - timedelta(days=10)
            await db.commit()

    run(client, backdate)
    recent = client.get(
        "/api/v1/rule-decisions",
        params={"since": (datetime.now(UTC) - timedelta(days=2)).isoformat()},
    ).json()
    older = client.get(
        "/api/v1/rule-decisions",
        params={"since": (datetime.now(UTC) - timedelta(days=20)).isoformat()},
    ).json()
    assert recent["standing"] == []
    assert [r["ruleName"] for r in older["standing"]] == [RULE]
    bad = client.get(
        "/api/v1/rule-decisions",
        params={"since": "2026-12-10T00:00:00Z", "until": "2026-12-01T00:00:00Z"},
    )
    assert bad.status_code == 422


def test_an_archived_false_positive_is_out_of_the_selection(client: TestClient) -> None:
    from soc_ai.store import archive as archive_store
    from soc_ai.store.models import Investigation

    old = seed(client, "old-1", days_ago=40)
    seed(client, "new-1", days_ago=2)

    async def archive(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(db, Investigation, [old], by="t", reason="t", press_id=9)

    run(client, archive)
    res = decide(client)
    assert res.status_code == 202, res.text
    assert not grid(client).acked("old-1")
    assert grid(client).acked("new-1")
    assert isinstance(decision_row(client, res.json()["id"]), RuleDecision)
