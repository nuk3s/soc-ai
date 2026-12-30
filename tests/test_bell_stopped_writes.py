"""The bell names each write to Security Onion whose result is not known.

Status named such a write, and the bell did not, so a person who did not open
Status never read it. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.audit_outbox import StoppedWrite
from soc_ai.tools.write_exec import grid_write_record, stopped_text

from tests.chat_action_helpers import ORIGIN, app_client
from tests.test_needs_you_count import _seed_run


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _write(n: int, **facts: Any) -> StoppedWrite:
    at = datetime.now(UTC) - timedelta(minutes=10 + n)
    return StoppedWrite(f"w{n}", "ack_alert", {"alert_id": f"alert-{n}"}, at, **facts)


def _hold(client: TestClient, *writes: StoppedWrite) -> None:
    held = grid_write_record(client.app.state).stopped.writes  # type: ignore[attr-defined]
    held.clear()
    held.update({w.write_id: w for w in writes})


def _rows(client: TestClient, **params: Any) -> tuple[list[dict[str, Any]], str | None]:
    res = client.get("/api/v1/notifications", params=params)
    assert res.status_code == 200, res.text
    rows = [r for r in res.json() if r["id"].startswith("stopped-write:")]
    return rows, res.headers.get("X-Notifications-More")


def test_a_write_with_no_known_result_is_one_row_that_opens_status(client: TestClient) -> None:
    assert _rows(client) == ([], None)
    write = _write(1)
    _hold(client, write)
    ((row,), _more) = _rows(client)
    assert row["id"] == "stopped-write:w1"
    assert row["title"] == stopped_text(write)
    assert "Check that the alert alert-1 is acknowledged." in row["title"]
    assert row["href"] == "/operate"
    assert row["tone"] == "warn"
    assert datetime.fromisoformat(row["at"]) == write.at


def test_the_bell_and_status_name_the_same_writes(client: TestClient) -> None:
    """A write that landed, that soc-ai can send again, or that is old gives no row."""
    old = datetime.now(UTC) - timedelta(hours=25)
    _hold(
        client,
        _write(1),
        _write(2, landed=True),
        _write(3, retry=True),
        _write(4, closed_at=old),
    )
    rows, _more = _rows(client)
    assert [r["id"] for r in rows] == ["stopped-write:w1"]
    grid_write_record(client.app.state).settle("ack_alert", "alert-1")  # type: ignore[attr-defined]
    assert _rows(client)[0] == []


def test_many_such_writes_do_not_fill_the_list(client: TestClient) -> None:
    _hold(client, *(_write(n) for n in range(9)))
    rows, more = _rows(client)
    assert [r["id"] for r in rows] == [f"stopped-write:w{n}" for n in range(3)]
    assert more == "1"
    assert len(_rows(client, limit=100)[0]) == 9


def test_a_dismissal_holds_for_that_write_only(client: TestClient) -> None:
    _hold(client, _write(1))
    asked = {"scope": "notifications", "ids": [{"type": "notification", "id": "stopped-write:w1"}]}
    answer = client.post("/api/v1/bulk/preview", json=asked, headers=ORIGIN).json()
    press = {"token": answer["token"], "verb": "dismiss", "expected": 1}
    res = client.post("/api/v1/bulk/execute", json=press, headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    assert _rows(client)[0] == []
    _hold(client, _write(1), _write(2))
    assert [r["id"] for r in _rows(client)[0]] == ["stopped-write:w2"]


def _seed_verdicts(client: TestClient, verdict: str) -> None:
    for n in range(20):
        _seed_run(client, f"INV-{n:02d}", alert_id=f"es-{n}", verdict=verdict, hours_ago=n / 100)


def _default_list(client: TestClient) -> list[str]:
    res = client.get("/api/v1/notifications")
    assert res.status_code == 200, res.text
    return [row["id"] for row in res.json()]


def test_open_decisions_do_not_push_the_write_out_of_the_list(client: TestClient) -> None:
    """20 newer verdicts that wait filled the 12 rows, and the write was row 21."""
    _seed_verdicts(client, "needs_more_info")
    _hold(client, _write(1))
    ids = _default_list(client)
    assert len(ids) == 12
    assert ids[0] == "stopped-write:w1"
    assert all(i.startswith("inv-done:") for i in ids[1:])


def test_confirmed_threats_lead_and_the_write_keeps_its_place(client: TestClient) -> None:
    """A true positive stays above the write, and 20 of them do not push it out."""
    _seed_verdicts(client, "true_positive")
    _hold(client, *(_write(n) for n in range(5)))
    ids = _default_list(client)
    assert ids[:9] == [f"inv-done:INV-{n:02d}" for n in range(9)]
    assert ids[9:] == [f"stopped-write:w{n}" for n in range(3)]
    # NEGATIVE CONTROL: with no such write, the threats fill the list.
    _hold(client)
    assert _default_list(client) == [f"inv-done:INV-{n:02d}" for n in range(12)]
