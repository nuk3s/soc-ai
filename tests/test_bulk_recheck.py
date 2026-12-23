"""The fixes of the recheck of the dogfood fixes (2026-12-16), for the bulk presses.

Each test names the finding of the recheck that it holds.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.webui import bulk_verbs, bulk_writes
from soc_ai.webui.bulk_handlers._archive import ArchiveMixin

from tests.test_bulk_press import (  # noqa: F401 - fixtures
    ORIGIN,
    archived_ids,
    client,
    execute,
    handlers,
    preview,
    seed,
)
from tests.test_notification_state import (  # noqa: F401 - fixtures
    ADMIN_PW,
    BEA_PW,
    Sessions,
    dismiss,
    dismissed,
    ids,
    seed_running,
    sessions,
)
from tests.test_notification_state import preview as notification_preview

# ── finding 13: a read at the end of the work keeps the end state ────────────


def test_a_read_at_the_end_of_the_work_keeps_the_real_end_state(
    client: TestClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bulk_writes, "SYNC_CAP", 1)
    gate = asyncio.Event()
    real_rows = ArchiveMixin.rows_of

    async def slow_rows(self: Any, state: Any, ids: Any) -> Any:
        await gate.wait()
        return await real_rows(self, state, ids)

    ids = seed(client, 3)
    answer = preview(client, ids)
    monkeypatch.setattr(ArchiveMixin, "rows_of", slow_rows)
    res = execute(client, answer, "archive")
    assert res.status_code == 202, res.text
    press_id = res.json()["press_id"]
    state = client.app.state  # type: ignore[attr-defined]
    real_row = bulk_verbs._press_row
    armed = {"on": True}

    async def slow_return(st: Any, pid: int) -> Any:
        row = await real_row(st, pid)
        if armed["on"] and pid == press_id:
            armed["on"] = False
            assert row.state == "running"
            # The work ends while this reader still holds the row that it read.
            gate.set()
            while pid in bulk_verbs._running(state):  # noqa: ASYNC110 - the registry has no event
                await asyncio.sleep(0.005)
        return row

    monkeypatch.setattr(bulk_verbs, "_press_row", slow_return)
    read = client.get(f"/api/v1/bulk/presses/{press_id}").json()
    assert archived_ids(client) == set(ids)
    later = client.get(f"/api/v1/bulk/presses/{press_id}").json()
    for seen in (read, later):
        assert seen["state"] == "done", seen
        assert seen["done"] == 3
        assert seen["cause"] is None
        assert seen["can_undo"] is True


# ── finding 14: the undo of a Dismiss of notifications is personal ───────────


def test_a_second_operator_gets_no_undo_of_a_dismissal_of_notifications(
    sessions: Sessions,  # noqa: F811
) -> None:
    first, second = seed_running(sessions, 2)
    admin = sessions.login("admin", ADMIN_PW)
    out = dismiss(admin, notification_preview(admin, ids(first, second)))
    assert out["done"] == 2
    press_id = out["press_id"]

    bea = sessions.login("bea", BEA_PW)
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat().replace("+00:00", "Z")
    rows = bea.get("/api/v1/bulk/presses", params={"since": since, "limit": 50}).json()["rows"]
    mine = [r for r in rows if r["press_id"] == press_id]
    assert mine and mine[0]["can_undo"] is False, mine
    assert bea.get(f"/api/v1/bulk/presses/{press_id}").json()["can_undo"] is False
    res = bea.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code == 403, res.text
    assert res.json()["detail"]["reason"] == "not_yours"
    assert dismissed(sessions, "admin") == {first, second}

    # The operator of the press still gets the undo.
    assert admin.get(f"/api/v1/bulk/presses/{press_id}").json()["can_undo"] is True
    res = admin.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    assert dismissed(sessions, "admin") == set()


# ── finding 21: the hint of a group with writes that Security Onion did not answer ──


def test_the_hint_of_a_group_names_each_part_of_the_trouble() -> None:
    from soc_ai.webui.bulk_handlers.alert_group import _trouble_sentence
    from soc_ai.webui.bulk_writes import AckReport

    report = AckReport(unconfirmed=["a", "b", "c", "d", "e", "f"])
    assert _trouble_sentence(0, report) == (
        "soc-ai acknowledged 0 alerts of the group. Security Onion did not answer 6 writes. "
        "They can have taken effect."
    )
    report = AckReport(done=["a"], failed=["b"], held_back=["c", "d"], unconfirmed=["e"])
    assert _trouble_sentence(1, report) == (
        "soc-ai acknowledged 1 alert of the group. Security Onion did not answer 1 write. "
        "It can have taken effect. 1 write failed. 2 alerts got no write."
    )
