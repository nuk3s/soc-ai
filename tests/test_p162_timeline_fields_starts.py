"""Two overlapping starts of one alert make one investigation (dogfood of the 1.6.2 panel, L-08).

``POST /hunt`` holds one lock for each alert from its read of a running
investigation until the row of the new one exists. "Investigate again" on the
list and "request more info" took no lock, so two presses started two
investigations of one alert.

The data is synthetic: placeholder ids and rule names.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from sqlalchemy import select

from tests.test_dogfood_20261006_investigation import client
from tests.test_start_hunt_overlap import _slow_start

__all__ = ["client"]


def _ended(client: TestClient, alert_id: str, started_by: str = "t") -> str:
    """An investigation of the alert that ended with the verdict needs more info."""

    async def work() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await inv_svc.create(
                db, alert_es_id=alert_id, started_by=started_by, rule_name="R"
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.3,
                report={"open_questions": ["Which process opened the connection?"]},
            )
            await db.commit()
            return str(inv.id)

    return asyncio.run(work())


def _running(client: TestClient) -> list[str]:
    async def read() -> list[str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            rows = await db.scalars(
                select(Investigation.alert_es_id).where(Investigation.status == "running")
            )
            return sorted(str(a) for a in rows.all())

    return asyncio.run(read())


def _press(client: TestClient, kind: str, inv_id: str) -> Any:
    if kind == "rehunt":
        return client.post("/api/v1/investigations/rehunt", json={"inv_ids": [inv_id]})
    return client.post(f"/api/v1/investigations/{inv_id}/request-more-info")


def _together(client: TestClient, presses: list[tuple[str, str]]) -> list[Any]:
    with (
        patch("soc_ai.webui.hunt_manager.HuntManager.start", _slow_start),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        calls = [pool.submit(_press, client, kind, inv_id) for kind, inv_id in presses]
        return [c.result() for c in calls]


def _started(answer: Any) -> str | None:
    """The id of the investigation that a press started, or None for a refusal."""
    body = answer.json()
    if "started" in body:
        return body["started"][0]["newInvId"] if body["started"] else None
    return body.get("investigation_id")


@pytest.mark.parametrize(
    "kinds",
    [("rehunt", "rehunt"), ("rehunt", "more-info"), ("more-info", "more-info")],
    ids=["rehunt-twice", "rehunt-and-more-info", "more-info-twice"],
)
def test_two_overlapping_starts_of_one_alert_make_one(
    client: TestClient, kinds: tuple[str, str]
) -> None:
    inv_id = _ended(client, "alert-1")
    answers = _together(client, [(kind, inv_id) for kind in kinds])
    assert _running(client) == ["alert-1"]
    assert len([a for a in answers if _started(a)]) == 1


def test_a_rehunt_of_an_alert_in_progress_names_the_reason(client: TestClient) -> None:
    first = _ended(client, "alert-1")
    second = _ended(client, "alert-1")
    with patch("soc_ai.webui.hunt_manager.HuntManager.start", _slow_start):
        res = client.post("/api/v1/investigations/rehunt", json={"inv_ids": [first, second]})
    body = res.json()
    assert [s["invId"] for s in body["started"]] == [first]
    assert body["skipped"] == [{"invId": second, "reason": "hunt_in_progress"}]


def test_more_info_on_an_alert_in_progress_names_the_investigation(client: TestClient) -> None:
    inv_id = _ended(client, "alert-1")
    with patch("soc_ai.webui.hunt_manager.HuntManager.start", _slow_start):
        started = _started(_press(client, "rehunt", inv_id))
        refused = _press(client, "more-info", inv_id)
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert detail["reason"] in ("already_answered", "hunt_in_progress")
    assert started in (detail.get("invId"), detail.get("running_inv_id"))
    assert detail["hint"]


@pytest.mark.parametrize("kind", ["rehunt", "more-info"])
def test_control_two_alerts_both_start(client: TestClient, kind: str) -> None:
    ids = [_ended(client, "alert-1"), _ended(client, "alert-2")]
    answers = _together(client, [(kind, inv_id) for inv_id in ids])
    assert all(_started(a) for a in answers)
    assert _running(client) == ["alert-1", "alert-2"]


@pytest.mark.parametrize("kind", ["rehunt", "more-info"])
def test_control_a_start_that_failed_frees_the_alert(client: TestClient, kind: str) -> None:
    async def fails(_self: Any, _state: Any, **_kw: Any) -> None:
        return None

    inv_id = _ended(client, "alert-1")
    with patch("soc_ai.webui.hunt_manager.HuntManager.start", fails):
        assert _started(_press(client, kind, inv_id)) is None
    (answer,) = _together(client, [(kind, inv_id)])
    assert _started(answer)


def test_more_info_on_a_replay_waits_for_the_live_investigation(client: TestClient) -> None:
    """A replay stands alone, so only the read of the alert shows the investigation in progress."""
    replay = _ended(client, "alert-1", started_by="backtest")
    live = _ended(client, "alert-1")
    with patch("soc_ai.webui.hunt_manager.HuntManager.start", _slow_start):
        started = _started(_press(client, "rehunt", live))
        refused = _press(client, "more-info", replay)
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert (detail["reason"], detail["running_inv_id"]) == ("hunt_in_progress", started)
    assert detail["hint"].startswith("An investigation is already running for this alert.")
