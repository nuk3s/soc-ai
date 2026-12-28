"""C6 of the bulk plan: two ``/resolve`` calls of one proposal give one winner.

``POST /investigations/{id}/resolve`` applies the verdict of a chat proposal.
The route read ``applied`` from the message with no lock, so two calls on
PostgreSQL READ COMMITTED could both pass the check and both resolve (plan
decision 40). The route now reads the message under a row lock, and under a
lock of the process for SQLite, which renders no ``FOR UPDATE``.

The module is in ``POSTGRES_MODULES``. The job ``store-postgres`` runs it on
PostgreSQL, where a second test races two apps: two workers that share the
store and no lock of the process. The negative control takes both locks
away, and the same race then gives two winners.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_actions
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import ChatMessage, Investigation
from sqlalchemy import select

ORIGIN = {"Origin": "http://testserver"}
TOKEN = "proposal-token-c6"
# The pause inside the resolve, after the check: long enough that the second
# call reaches its check before the first call commits.
PAUSE_S = 0.4
# A test that waits for both calls fails after this time. No result depends on it.
GUARD_S = 60.0


@contextmanager
def _app(settings: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield client


def _run(client: TestClient, work: Callable[[Any], Any]) -> Any:
    """Run ``work`` on the loop of the app: the pool of asyncpg belongs to that loop."""
    portal = client.portal
    assert portal is not None
    return portal.call(work, client.app.state.db_sessionmaker)  # type: ignore[attr-defined]


def _seed(client: TestClient) -> tuple[str, int]:
    async def work(maker: Any) -> tuple[str, int]:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="alert-c6", started_by="seed", rule_name="ET RULE C6"
            )
            msg = ChatMessage(
                investigation_id=inv.id,
                role="assistant",
                content="The alert is a false positive.",
                status="done",
                meta={
                    "kind": "verdict_proposal",
                    "validation": "pass",
                    "token": TOKEN,
                    "proposal": {
                        "verdict": "false_positive",
                        "confidence": 0.9,
                        "rationale": "The scan is the backup job.",
                    },
                },
            )
            db.add(msg)
            await db.commit()
            return inv.id, int(msg.id)

    found: tuple[str, int] = _run(client, work)
    return found


def _resolutions(client: TestClient, inv_id: str) -> int:
    """How many resolutions the investigation holds: the current one and its history."""

    async def work(maker: Any) -> int:
        async with maker() as db:
            row = await db.scalar(select(Investigation).where(Investigation.id == inv_id))
            report = row.report if row is not None and isinstance(row.report, dict) else {}
            if "resolution" not in report:
                return 0
            return 1 + len(report.get("resolution_history") or [])

    found: int = _run(client, work)
    return found


@contextmanager
def _slow_resolve() -> Iterator[None]:
    """Hold each resolve after its check, so two calls overlap."""
    real = inv_svc.resolve

    async def slow(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(PAUSE_S)
        return await real(*args, **kwargs)

    with patch.object(inv_svc, "resolve", slow):
        yield


@contextmanager
def _no_locks() -> Iterator[None]:
    """The negative control: the read with no row lock and no lock of the process.

    Each resolve waits until both calls passed the check. With a fixed pause,
    a busy machine could send the second call after the commit of the first,
    and the 409 of that call is correct.
    """
    both = threading.Barrier(2)
    real = inv_svc.resolve

    async def together(*args: Any, **kwargs: Any) -> Any:
        await asyncio.to_thread(both.wait, GUARD_S)
        return await real(*args, **kwargs)

    async def unlocked(db: Any, message_id: int) -> ChatMessage | None:
        row: ChatMessage | None = await db.get(ChatMessage, message_id)
        return row

    with (
        patch.object(routes_actions, "_locked_proposal", unlocked),
        patch.object(routes_actions, "_resolve_lock", lambda _state, _mid: asyncio.Lock()),
        patch.object(inv_svc, "resolve", together),
    ):
        yield


def _race(clients: list[TestClient], inv_id: str, message_id: int) -> list[int]:
    """Two calls at once, one from each client, and their status codes in order."""
    body = {"message_id": message_id, "token": TOKEN}
    with ThreadPoolExecutor(max_workers=2) as pool:
        calls = [
            pool.submit(
                client.post, f"/api/v1/investigations/{inv_id}/resolve", json=body, headers=ORIGIN
            )
            for client in clients
        ]
        return sorted(call.result().status_code for call in calls)


def test_two_calls_of_one_proposal_give_one_winner(settings_kratos: Settings) -> None:
    with _app(settings_kratos) as client:
        inv_id, message_id = _seed(client)
        with _slow_resolve():
            statuses = _race([client, client], inv_id, message_id)
        assert statuses == [200, 409]
        assert _resolutions(client, inv_id) == 1


def test_without_the_locks_the_race_gives_two_winners(settings_kratos: Settings) -> None:
    """The negative control: the race of the test above is real."""
    with _app(settings_kratos) as client:
        inv_id, message_id = _seed(client)
        with _no_locks():
            statuses = _race([client, client], inv_id, message_id)
        # Both calls resolved. The second read the report before the first
        # commit, so it also wrote over the history of the first.
        assert statuses == [200, 200]


def test_a_second_call_after_the_first_answers_409(settings_kratos: Settings) -> None:
    """The control with no race: the check of ``applied`` stands."""
    with _app(settings_kratos) as client:
        inv_id, message_id = _seed(client)
        body = {"message_id": message_id, "token": TOKEN}
        path = f"/api/v1/investigations/{inv_id}/resolve"
        assert client.post(path, json=body, headers=ORIGIN).status_code == 200
        second = client.post(path, json=body, headers=ORIGIN)
        assert second.status_code == 409
        assert second.json()["detail"]["reason"] == "already_applied"
        bad = client.post(path, json={**body, "token": "other"}, headers=ORIGIN)
        assert bad.status_code == 403


def test_two_workers_on_postgresql_give_one_winner(
    settings_kratos: Settings, postgres_store: str | None
) -> None:
    """Two apps share the store and no lock of the process: only the row lock holds."""
    if postgres_store is None:
        pytest.skip("SQLite serves one process. The store-postgres job runs this test.")
    with ExitStack() as stack:
        first = stack.enter_context(_app(settings_kratos))
        second = stack.enter_context(_app(settings_kratos))
        inv_id, message_id = _seed(first)
        with _slow_resolve():
            statuses = _race([first, second], inv_id, message_id)
        assert statuses == [200, 409]
        assert _resolutions(first, inv_id) == 1
        # The negative control: no row lock, and the two workers both win.
        inv_id, message_id = _seed(first)
        with _no_locks():
            statuses = _race([first, second], inv_id, message_id)
        assert statuses == [200, 200]
