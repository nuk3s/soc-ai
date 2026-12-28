"""The dismissal of a notification is server state for each operator (decision 19).

The bell and the Notifications page hid a dismissed row in the local storage
of one browser. A bulk press with the verb ``dismiss`` now writes the
dismissal to ``notification_states`` for the operator who pressed. So the
dismissal follows the operator to a second session, and it hides the row
from no other operator. The undo of a press restores only its own
dismissals, for the operator who dismissed them.

"Dismiss all in this window" sends the filter of the page. The count of the
preview equals the dismissible rows of ``GET /notifications`` whose moment is
in the window.

The module is in ``POSTGRES_MODULES``: the store-postgres job runs it on
PostgreSQL too.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import auth as auth_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store import notification_states
from soc_ai.store.models import EntityObservation, Investigation, Lead
from soc_ai.webui import bulk_verbs
from sqlalchemy import update

from tests.test_bulk_press import ORIGIN, Audit

ADMIN_PW = "notification-state-admin-pw-1"
BEA_PW = "notification-state-bea-pw-12"


class Sessions:
    """One app and one client, with one cookie jar for each session.

    A session is the jar of one login: a second login of the same operator
    is a second browser. The client switches the jar before each request of
    a session. All requests go through the event loop of the one client, so
    the pool of the PostgreSQL store stays on one loop.
    """

    def __init__(self, app: Any, client: TestClient) -> None:
        self.app = app
        self.client = client

    def login(self, username: str, password: str) -> Session:
        self.client.cookies.clear()
        res = self.client.post(
            "/api/v1/login", json={"username": username, "password": password}, headers=ORIGIN
        )
        assert res.status_code == 200, res.text
        jar = dict(self.client.cookies.items())
        assert jar, "the login set no cookie"
        return Session(self, jar)

    def run(self, work: Any) -> Any:
        async def go() -> Any:
            async with self.app.state.db_sessionmaker() as db:
                return await work(db)

        return self.client.portal.call(go)  # type: ignore[union-attr]


class Session:
    """The requests of one login."""

    def __init__(self, owner: Sessions, jar: dict[str, str]) -> None:
        self.owner = owner
        self.jar = jar

    def _use(self) -> TestClient:
        client = self.owner.client
        client.cookies.clear()
        for name, value in self.jar.items():
            client.cookies.set(name, value)
        return client

    def get(self, path: str, **kw: Any) -> Any:
        return self._use().get(path, **kw)

    def post(self, path: str, **kw: Any) -> Any:
        return self._use().post(path, **kw)


@pytest.fixture
def sessions(settings_kratos: Settings) -> Iterator[Sessions]:
    settings = settings_kratos.model_copy(
        update={
            "api_auth_required": True,
            "bootstrap_admin_password": SecretStr(ADMIN_PW),
            "api_rate_limit_per_min": 0,
        }
    )
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as first:
            app.state.audit = Audit()

            found = Sessions(app, first)

            async def seed_user(db: Any) -> None:
                await auth_svc.create_user(db, "bea", BEA_PW, role="analyst")

            found.run(seed_user)
            yield found


def seed_running(sessions: Sessions, n: int, *, hours_ago: float = 1.0) -> list[str]:
    """Investigations in flight: each is a row ``inv:<id>`` of the bell, at its start."""

    async def work(db: Any) -> list[str]:
        ids = []
        for i in range(n):
            inv = await inv_svc.create(
                db, alert_es_id=f"alert-n{i}-{hours_ago}", started_by="seed", rule_name=f"ET N {i}"
            )
            ids.append(inv.id)
        at = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=hours_ago)
        await db.execute(
            update(Investigation)
            .where(Investigation.id.in_(ids))
            .values(status="running", created_at=at)
        )
        await db.commit()
        return [f"inv:{i}" for i in ids]

    found: list[str] = sessions.run(work)
    return found


def seed_open_leads(sessions: Sessions, n: int) -> None:
    """Open leads, each with one observation: each raises a row ``lead:<id>`` of the full list."""

    async def work(db: Any) -> None:
        at = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1)
        for i in range(n):
            host = f"192.0.2.{20 + i}"
            lead = Lead(
                status="open",
                formed_at=at,
                updated_at=at,
                entities_json=[["host", host]],
                kinds_json=["novel_destination"],
                shadow=False,
            )
            db.add(lead)
            await db.flush()
            db.add(
                EntityObservation(
                    entity_kind="host",
                    entity_key=host,
                    kind="novel_destination",
                    spec_id="s",
                    fingerprint=f"fp-n-{lead.id}",
                    summary="new outbound peer",
                    born_at=at,
                    first_seen_at=at,
                    observed_at=at,
                    lead_id=lead.id,
                )
            )
        await db.commit()

    sessions.run(work)


def preview(client: Session, body: dict[str, Any]) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/preview", json={"scope": "notifications", **body}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def ids(*notification_ids: str) -> dict[str, Any]:
    return {"ids": [{"type": "notification", "id": n} for n in notification_ids]}


def dismiss(client: Session, answer: dict[str, Any]) -> dict[str, Any]:
    plan = next(p for p in answer["plans"] if p["verb"] == "dismiss")
    res = client.post(
        "/api/v1/bulk/execute",
        json={"token": answer["token"], "verb": "dismiss", "expected": plan["applies"]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def dismissed(sessions: Sessions, username: str) -> set[str]:
    async def work(db: Any) -> set[str]:
        return await notification_states.dismissed_ids(db, username)

    found: set[str] = sessions.run(work)
    return found


def test_a_dismissal_follows_the_operator_and_hides_from_no_other(sessions: Sessions) -> None:
    first, second = seed_running(sessions, 2)
    casey = sessions.login("admin", ADMIN_PW)
    answer = preview(casey, ids(first))
    plan = next(p for p in answer["plans"] if p["verb"] == "dismiss")
    assert plan == {
        "verb": "dismiss",
        "applies": 1,
        "alerts": None,
        "alerts_total": None,
        "high_alerts": None,
        "high_alerts_known": True,
        "on_true_positive": None,
        "held_feed": None,
        "alerts_known": True,
        "writes_so": False,
        "can_undo": True,
        "skips": [],
        "options": {},
        "by_type": {"notification": 1},
    }
    # Dismiss is the only verb of a notification.
    assert [p["verb"] for p in answer["plans"]] == ["dismiss"]
    out = dismiss(casey, answer)
    assert out["done"] == 1
    assert dismissed(sessions, "admin") == {first}

    # A second session of the same operator: the dismissal is there.
    casey_again = sessions.login("admin", ADMIN_PW)
    again = dismiss(casey_again, preview(casey_again, ids(first, second)))
    assert again["done"] == 1
    assert [(s["id"], s["reason"]) for s in again["skipped"]] == [(first, "dismissed")]
    assert dismissed(sessions, "admin") == {first, second}

    # Another operator: no dismissal of the first operator hides a row from her.
    bea = sessions.login("bea", BEA_PW)
    assert dismissed(sessions, "bea") == set()
    mine = dismiss(bea, preview(bea, ids(first)))
    assert mine["done"] == 1
    assert dismissed(sessions, "bea") == {first}

    # The undo of the first press restores the first dismissal of casey only.
    undo = casey.post(f"/api/v1/bulk/presses/{out['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert undo.json()["done"] == 1
    assert dismissed(sessions, "admin") == {second}
    assert dismissed(sessions, "bea") == {first}


def test_a_row_that_no_press_dismisses_is_left_out(sessions: Sessions) -> None:
    (row,) = seed_running(sessions, 1)
    casey = sessions.login("admin", ADMIN_PW)
    answer = preview(casey, ids(row, "shadow-hit:7", "lead-more", "x" * 129))
    assert answer["count"] == 1
    assert [s["id"] for s in answer["sample"]] == [row]


def test_dismiss_all_in_the_window_counts_the_rows_of_the_bell_in_the_window(
    sessions: Sessions,
) -> None:
    recent = seed_running(sessions, 3, hours_ago=2)
    older = seed_running(sessions, 2, hours_ago=30)
    # Open leads raise rows of their own in the full list. The bell and the
    # page read the events only (``events_only``) and state the leads as a
    # count. A press of the window took the lead rows too (review of lane D,
    # finding 2).
    seed_open_leads(sessions, 3)
    casey = sessions.login("admin", ADMIN_PW)
    assert any(
        r["id"].startswith("lead:")
        for r in casey.get("/api/v1/notifications", params={"limit": 200}).json()
    )
    since = datetime.now(UTC) - timedelta(hours=24)
    rows = casey.get("/api/v1/notifications", params={"limit": 200, "events_only": "true"}).json()

    def moment(row: dict[str, Any]) -> datetime | None:
        at = row.get("at")
        return datetime.fromisoformat(at.replace("Z", "+00:00")) if at else None

    # A row with no moment states a condition now: it is in a window that ends now.
    in_window = {
        r["id"]
        for r in rows
        if r.get("dismissible", True) and ((m := moment(r)) is None or m >= since)
    }
    assert set(recent) <= in_window
    assert not set(older) & in_window

    answer = preview(casey, {"filter": {"newer_than_minutes": 24 * 60}})
    assert answer["count"] == len(in_window)
    assert not [s["id"] for s in answer["sample"] if s["id"].startswith("lead")]
    out = dismiss(casey, answer)
    assert out["done"] == len(in_window)
    assert dismissed(sessions, "admin") == in_window
    # The rows older than the window stay.
    assert not set(older) & dismissed(sessions, "admin")
    # A second preview of the window holds no row: the list leaves out the rows that
    # the operator dismissed before (visual dogfood, SS-04). It named them all again.
    again = preview(casey, {"filter": {"newer_than_minutes": 24 * 60}})
    assert again["count"] == 0
    assert not [p for p in again["plans"] if p["applies"]]


def test_a_plan_counts_no_earlier_dismissal_when_the_engine_names_the_operator(
    sessions: Sessions,
) -> None:
    """The count of the button leaves out the rows that the operator dismissed before.

    The engine names the operator of a preview in ``bulk_verbs.PREVIEW_BY``
    while it resolves and plans. A second press of one window then counts no
    row that the operator dismissed before.
    """
    first, second = seed_running(sessions, 2)
    assert isinstance(bulk_verbs.PREVIEW_BY, ContextVar)
    casey = sessions.login("admin", ADMIN_PW)
    assert dismiss(casey, preview(casey, ids(first)))["done"] == 1

    answer = preview(casey, ids(first, second))
    plan = next(p for p in answer["plans"] if p["verb"] == "dismiss")
    assert plan["applies"] == 1
    assert plan["skips"] == [{"reason": "dismissed", "count": 1}]
    out = dismiss(casey, answer)
    assert (out["done"], [s["id"] for s in out["skipped"]]) == (1, [first])

    # The engine resets the variable after the preview.
    assert bulk_verbs.PREVIEW_BY.get() is None

    # A window that holds only dismissed rows plans no dismissal.
    again = preview(casey, ids(first, second))
    assert next(p for p in again["plans"] if p["verb"] == "dismiss")["applies"] == 0

    # NEGATIVE CONTROL: the dismissals of casey are no part of the count of bea.
    bea = sessions.login("bea", BEA_PW)
    theirs = preview(bea, ids(first, second))
    assert next(p for p in theirs["plans"] if p["verb"] == "dismiss")["applies"] == 2
