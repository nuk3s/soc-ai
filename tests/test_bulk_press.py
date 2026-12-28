"""The bulk press: one server path for every bulk verb (plan section 4, item 4).

``POST /bulk/preview`` freezes a selection, and ``POST /bulk/execute`` presses
one verb with its one-time token. The tests register a handler of the
investigations built on :class:`ArchiveMixin`, the part of the engine that
lane A owns, and a scripted handler for the paths that need a write to fail.

The negative controls sit on the failure paths: the cap plus one, a wrong
``expected``, a record that changed after the preview, a second press of one
token, an intent record that the audit trail refuses, a grid that refuses the
first acknowledge, a write with no answer and a press that reaches the cap of
inner calls. Each has a positive control in the same module.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.audit.logger import AuditWriteError
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import archive as archive_store
from soc_ai.store import auth as auth_svc
from soc_ai.store import ids as store_ids
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import ActionProposal, BulkPress, Investigation
from soc_ai.tools import write_exec
from soc_ai.webui import bulk_verbs, bulk_writes
from soc_ai.webui.bulk_handlers._archive import ArchiveMixin
from soc_ai.webui.bulk_verbs import (
    BulkFilter,
    ItemResult,
    Plan,
    PressCtx,
    Target,
    Verb,
)
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

ADMIN_PW = "bulk-press-admin-pw-1"
ORIGIN = {"Origin": "http://testserver"}


class Audit:
    """An audit logger that keeps each record, in order, with its mutating flag."""

    def __init__(self) -> None:
        self.records: list[tuple[str, dict[str, Any], bool]] = []
        self.refuse_mutating = False

    async def log_kind(
        self, session_id: str, kind: str, payload: dict[str, Any], **kw: Any
    ) -> None:
        if kw.get("mutating") and self.refuse_mutating:
            raise AuditWriteError("the audit index did not answer")
        self.records.append((kind, payload, bool(kw.get("mutating"))))

    def kinds(self) -> list[str]:
        return [k for k, _p, _m in self.records]


class InvHandler(ArchiveMixin):
    """The handler of the investigations for these tests: archive and restore only."""

    item_type = "investigation"

    def __init__(self) -> None:
        super().__init__(Investigation)

    def seen_of(self, row: Any) -> str | None:
        return str(row.status)

    def skip_reason(self, row: Any) -> str | None:
        return "running" if row.status == "running" else None

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        stmt = select(Investigation).order_by(Investigation.id)
        if ids is not None:
            stmt = stmt.where(Investigation.id.in_(ids))
        else:
            cond = archive_store.archived_cond(Investigation, "only" if flt.archived else "exclude")
            if cond is not None:
                stmt = stmt.where(cond)
            since, until = flt.window()
            if since is not None:
                stmt = stmt.where(Investigation.created_at >= since)
            if until is not None:
                stmt = stmt.where(Investigation.created_at <= until)
        async with state.db_sessionmaker() as db:
            rows = (await db.scalars(stmt)).all()
        return [
            Target("investigation", r.id, str(r.status), r.rule_name or "", r.event_at)
            for r in rows
        ]


class RuleScript:
    """A scripted handler of the rule items: each target makes ``calls`` inner calls.

    It replays ``GET /api/v1/me``, a route that changes nothing, so the press
    counts its inner calls against the cap and the rate limit.
    """

    item_type = "rule"

    def __init__(self, calls: int = 1, fail: frozenset[str] = frozenset()) -> None:
        self.calls = calls
        self.fail = fail
        self.statuses: list[int] = []

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        names = ids if ids is not None else [f"rule-{n:03d}" for n in range(150)]
        return [Target("rule", n, None, n, None) for n in names]

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        if verb != "dismiss":
            return None
        return Plan(verb=verb, applies=len(targets), can_undo=False)

    async def apply(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        for target in targets:
            for _ in range(self.calls):
                status, _body = await ctx.call("GET", "/api/v1/me")
                self.statuses.append(status)
            if target.id in self.fail:
                yield ItemResult("rule", target.id, "failed", "refused", "The route refused it.")
            else:
                yield ItemResult("rule", target.id, "done")

    async def undo(
        self, ctx: PressCtx, verb: Verb, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        for item in done:
            yield ItemResult("rule", item.id, "skipped", "no_undo")


@pytest.fixture
def handlers() -> Iterator[dict[str, Any]]:
    """Register the test handlers and put back the handlers that were there before."""
    before = bulk_verbs.registered()
    made = {"investigation": InvHandler(), "rule": RuleScript()}
    for handler in made.values():
        bulk_verbs.register(handler)  # type: ignore[arg-type]
    yield made
    for item_type in made:
        bulk_verbs.unregister(item_type)
        if item_type in before:
            bulk_verbs.register(before[item_type])


def _app_client(settings: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            app.state.audit = Audit()
            yield client


@pytest.fixture
def client(settings_kratos: Settings, handlers: dict[str, Any]) -> Iterator[TestClient]:
    """The open posture: every caller is ``anonymous``."""
    yield from _app_client(settings_kratos)


@pytest.fixture
def auth_client(settings_kratos: Settings, handlers: dict[str, Any]) -> Iterator[TestClient]:
    """Auth on, logged in as the bootstrap admin."""
    settings = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr(ADMIN_PW)}
    )
    for client in _app_client(settings):
        res = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW})
        assert res.status_code == 200, res.text
        yield client


def audit(client: TestClient) -> Audit:
    found: Audit = client.app.state.audit  # type: ignore[attr-defined]
    return found


def run(client: TestClient, work: Any) -> Any:
    return asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def seed(client: TestClient, n: int, *, status: str = "complete") -> list[str]:
    async def work(maker: Any) -> list[str]:
        ids = []
        async with maker() as db:
            for i in range(n):
                inv = await inv_svc.create(
                    db, alert_es_id=f"alert-{i}", started_by="seed", rule_name=f"ET RULE {i}"
                )
                ids.append(inv.id)
            await db.execute(
                update(Investigation).where(Investigation.id.in_(ids)).values(status=status)
            )
            await db.commit()
        return ids

    found: list[str] = run(client, work)
    return found


def archived_ids(client: TestClient) -> set[str]:
    async def work(maker: Any) -> set[str]:
        async with maker() as db:
            rows = await db.scalars(
                select(Investigation.id).where(Investigation.archived_at.is_not(None))
            )
            return set(rows.all())

    found: set[str] = run(client, work)
    return found


def preview(client: TestClient, inv_ids: list[str], **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "scope": "investigations",
        "ids": [{"type": "investigation", "id": i} for i in inv_ids],
    }
    body.update(extra)
    res = client.post("/api/v1/bulk/preview", json=body, headers=ORIGIN)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def plan_of(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == verb)


def execute(client: TestClient, answer: dict[str, Any], verb: str, **extra: Any) -> Any:
    body = {
        "token": answer["token"],
        "verb": verb,
        "expected": plan_of(answer, verb)["applies"],
        "reason": "old_no_action",
    }
    body.update(extra)
    return client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)


# ── Preview ──────────────────────────────────────────────────────────────────


def test_preview_freezes_the_selection_and_plans_each_verb(client: TestClient) -> None:
    ids = seed(client, 3)
    answer = preview(client, ids)
    assert answer["count"] == 3
    assert answer["total"] == 3
    assert answer["cap"] == bulk_writes.STORE_CAP
    assert answer["by_type"] == {"investigation": 3}
    assert len(answer["sample"]) == 3
    assert plan_of(answer, "archive")["applies"] == 3
    assert plan_of(answer, "archive")["writes_so"] is False
    assert plan_of(answer, "restore")["applies"] == 0
    # The verbs that no handler offers are not in the answer.
    assert {p["verb"] for p in answer["plans"]} == {"archive", "restore"}
    # The token is one-time and the row holds its hash only.

    async def stored(maker: Any) -> ActionProposal:
        async with maker() as db:
            row = await db.get(ActionProposal, answer["proposal_id"])
            assert row is not None
            return row

    row = run(client, stored)
    assert row.token_hash != answer["token"]
    assert row.state == "open"
    assert row.target_count == 3


def test_preview_takes_one_of_ids_and_filter(client: TestClient) -> None:
    for body in (
        {"scope": "investigations"},
        {"scope": "investigations", "ids": [], "filter": {}},
    ):
        res = client.post("/api/v1/bulk/preview", json=body, headers=ORIGIN)
        assert res.status_code == 422
        assert res.json()["detail"]["reason"] == "bad_selection"


def test_preview_of_the_cap_plus_one_answers_over_cap(client: TestClient) -> None:
    cap = bulk_writes.STORE_CAP
    ids = [{"type": "investigation", "id": f"inv-{n}"} for n in range(cap + 1)]
    res = client.post(
        "/api/v1/bulk/preview", json={"scope": "investigations", "ids": ids}, headers=ORIGIN
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "over_cap"
    # The control: the cap itself passes.
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "ids": ids[:cap]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text


def test_a_filter_over_the_cap_takes_the_cap_and_states_the_total(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bulk_writes, "STORE_CAP", 4)
    seed(client, 6)
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "filter": {}},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    answer = res.json()
    assert answer["count"] == 4
    assert answer["total"] == 6
    assert plan_of(answer, "archive")["applies"] == 4


def test_a_relative_window_freezes_on_the_server_clock_at_the_preview(
    client: TestClient,
) -> None:
    """A page with "last 24 hours" sends the span. The preview freezes it as an absolute bound.

    A tab that stays open for days sends the same span, so the press obeys
    the label of the page. The control: the run of three hours ago is out of
    a window of one hour and in a window of one day.
    """
    ids = seed(client, 2)

    async def age(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation)
                .where(Investigation.id == ids[0])
                .values(created_at=auth_svc.utcnow() - timedelta(hours=3))
            )
            await db.commit()

    run(client, age)

    def answer_of(minutes: int) -> dict[str, Any]:
        res = client.post(
            "/api/v1/bulk/preview",
            json={
                "scope": "investigations",
                "filter": {"types": ["investigation"], "newer_than_minutes": minutes},
            },
            headers=ORIGIN,
        )
        assert res.status_code == 200, res.text
        found: dict[str, Any] = res.json()
        return found

    assert answer_of(60)["count"] == 1
    day = answer_of(24 * 60)
    assert day["count"] == 2

    async def frozen(maker: Any) -> dict[str, Any]:
        async with maker() as db:
            row = await db.get(ActionProposal, day["proposal_id"])
            assert row is not None
            found: dict[str, Any] = row.params["filter"]
            return found

    flt = run(client, frozen)
    assert flt["newer_than_minutes"] is None
    since = datetime.fromisoformat(flt["since"])
    assert abs((auth_svc.utcnow().replace(tzinfo=UTC) - timedelta(days=1)) - since) < timedelta(
        minutes=1
    )
    bad = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "filter": {"newer_than_minutes": 0}},
        headers=ORIGIN,
    )
    assert bad.status_code == 422


def test_a_type_outside_the_scope_is_refused(client: TestClient) -> None:
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "ids": [{"type": "rule", "id": "x"}]},
        headers=ORIGIN,
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_type"


# ── Execute ──────────────────────────────────────────────────────────────────


def test_archive_press_writes_the_intent_record_before_the_first_write(
    client: TestClient,
) -> None:
    ids = seed(client, 3)
    answer = preview(client, ids)
    res = execute(client, answer, "archive")
    assert res.status_code == 200, res.text
    press = res.json()
    assert press["state"] == "done"
    assert press["done"] == 3
    assert press["can_undo"] is True
    assert archived_ids(client) == set(ids)
    kinds = audit(client).kinds()
    assert kinds[0] == "bulk_press_made"
    assert kinds[-1] == "bulk_press_result"
    made = audit(client).records[0]
    assert made[2] is True  # the intent record is mutating, so it fails closed
    assert sorted(made[1]["ids"]) == sorted(f"investigation|{i}" for i in ids)
    # The proposal ends done and names the press.

    async def stored(maker: Any) -> ActionProposal:
        async with maker() as db:
            row = await db.get(ActionProposal, answer["proposal_id"])
            assert row is not None
            return row

    row = run(client, stored)
    assert row.state == "done"
    assert row.press_id == press["press_id"]


def test_the_intent_record_holds_500_ids_for_each_record(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bulk_verbs, "INTENT_CHUNK", 2)
    ids = seed(client, 5)
    answer = preview(client, ids)
    assert execute(client, answer, "archive").status_code == 200
    made = [p for k, p, _m in audit(client).records if k == "bulk_press_made"]
    assert [len(p["ids"]) for p in made] == [2, 2, 1]
    assert [p["chunk"] for p in made] == [1, 2, 3]
    assert {p["chunks"] for p in made} == {3}


def test_a_wrong_expected_answers_409_and_writes_nothing(client: TestClient) -> None:
    ids = seed(client, 3)
    answer = preview(client, ids)
    res = execute(client, answer, "archive", expected=2)
    assert res.status_code == 409
    assert res.json()["detail"]["reason"] == "count_changed"
    assert archived_ids(client) == set()
    assert audit(client).kinds() == []
    # The control: the token still works with the right count.
    assert execute(client, answer, "archive").status_code == 200


def test_a_record_that_changed_after_the_preview_is_skipped(client: TestClient) -> None:
    ids = seed(client, 3)
    answer = preview(
        client, [], ids=[{"type": "investigation", "id": i, "seen": "complete"} for i in ids]
    )

    async def change(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == ids[0]).values(status="error")
            )
            await db.commit()

    run(client, change)
    press = execute(client, answer, "archive").json()
    assert press["done"] == 2
    assert press["skipped"] == [
        {
            "type": "investigation",
            "id": ids[0],
            "reason": "changed",
            "hint": "The record changed after the page loaded. soc-ai left it.",
        }
    ]
    assert archived_ids(client) == set(ids[1:])


def test_a_second_press_of_one_token_answers_already_used(client: TestClient) -> None:
    ids = seed(client, 2)
    answer = preview(client, ids)
    assert execute(client, answer, "archive").status_code == 200
    res = execute(client, answer, "archive")
    assert res.status_code == 409
    assert res.json()["detail"]["reason"] == "already_used"


def test_a_replay_of_the_selection_skips_every_record(client: TestClient) -> None:
    ids = seed(client, 3)
    assert execute(client, preview(client, ids), "archive").status_code == 200
    again = preview(client, ids)
    assert plan_of(again, "archive")["applies"] == 0
    assert plan_of(again, "archive")["skips"] == [{"reason": "archived", "count": 3}]
    press = execute(client, again, "archive").json()
    assert press["done"] == 0
    assert {s["reason"] for s in press["skipped"]} == {"archived"}


def test_a_running_investigation_is_skipped(client: TestClient) -> None:
    done = seed(client, 2)
    running = seed(client, 1, status="running")
    answer = preview(client, done + running)
    assert plan_of(answer, "archive")["applies"] == 2
    assert {"reason": "running", "count": 1} in plan_of(answer, "archive")["skips"]
    press = execute(client, answer, "archive").json()
    assert press["done"] == 2
    assert archived_ids(client) == set(done)


def test_bad_token_and_expired_token(client: TestClient) -> None:
    ids = seed(client, 1)
    answer = preview(client, ids)
    res = execute(client, {**answer, "token": "no-such-token"}, "archive")
    assert res.status_code == 403
    assert res.json()["detail"]["reason"] == "bad_token"

    async def age(maker: Any) -> None:
        async with maker() as db:
            row = await db.get(ActionProposal, answer["proposal_id"])
            assert row is not None
            row.expires_at = row.created_at - timedelta(minutes=1)
            await db.commit()

    run(client, age)
    res = execute(client, answer, "archive")
    assert res.status_code == 410
    assert res.json()["detail"]["reason"] == "expired"
    assert archived_ids(client) == set()


def test_another_operator_cannot_press_the_selection(auth_client: TestClient) -> None:
    ids = seed(auth_client, 1)
    answer = preview(auth_client, ids)

    async def analyst(maker: Any) -> str:
        async with maker() as db:
            user = await auth_svc.create_user(db, "analyst-b", "longpassword1", role="analyst")
            return await auth_svc.create_session(db, user, ttl_hours=1)

    admin_cookie = auth_client.cookies.get(auth_svc.SESSION_COOKIE)
    auth_client.cookies.set(auth_svc.SESSION_COOKIE, run(auth_client, analyst))
    res = execute(auth_client, answer, "archive")
    assert res.status_code == 403
    assert res.json()["detail"]["reason"] == "not_yours"
    assert archived_ids(auth_client) == set()
    # The control: the operator who made the selection presses it.
    auth_client.cookies.set(auth_svc.SESSION_COOKIE, admin_cookie or "")
    assert execute(auth_client, answer, "archive").status_code == 200


def test_a_token_with_a_name_of_64_characters_presses_its_own_selection(
    auth_client: TestClient,
) -> None:
    """The caller ``token:<name>`` has 70 characters. The row keeps 64 of them.

    The owner check of the press compares the same form, so the automation
    client presses the selection it made.
    """
    ids = seed(auth_client, 2)

    async def mint(maker: Any) -> str:
        async with maker() as db:
            return await auth_svc.create_api_token(db, "n" * 64, 1)

    bearer = {"Authorization": f"Bearer {run(auth_client, mint)}"}
    auth_client.cookies.clear()
    res = auth_client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "ids": [{"type": "investigation", "id": i} for i in ids]},
        headers=bearer,
    )
    assert res.status_code == 200, res.text
    answer = res.json()
    res = auth_client.post(
        "/api/v1/bulk/execute",
        json={"token": answer["token"], "verb": "archive", "expected": 2},
        headers=bearer,
    )
    assert res.status_code == 200, res.text
    assert res.json()["done"] == 2
    assert archived_ids(auth_client) == set(ids)


def test_a_refused_intent_record_answers_503_with_zero_writes(client: TestClient) -> None:
    ids = seed(client, 3)
    answer = preview(client, ids)
    audit(client).refuse_mutating = True
    res = execute(client, answer, "archive")
    assert res.status_code == 503
    assert res.json()["detail"]["reason"] == "audit_stopped"
    assert archived_ids(client) == set()

    async def presses(maker: Any) -> int:
        async with maker() as db:
            return len((await db.scalars(select(BulkPress))).all())

    assert run(client, presses) == 0
    # The proposal is open again, so the operator presses again.
    audit(client).refuse_mutating = False
    assert execute(client, answer, "archive").status_code == 200
    assert archived_ids(client) == set(ids)


def test_one_failing_id_leaves_the_others_done(
    client: TestClient, handlers: dict[str, Any]
) -> None:
    handlers["rule"].fail = frozenset({"rule-001"})
    res = client.post(
        "/api/v1/bulk/preview",
        json={
            "scope": "needs_you",
            "ids": [{"type": "rule", "id": f"rule-00{n}"} for n in range(3)],
        },
        headers=ORIGIN,
    )
    answer = res.json()
    press = execute(client, answer, "dismiss").json()
    assert press["state"] == "partial"
    assert press["done"] == 2
    assert [f["id"] for f in press["failed"]] == ["rule-001"]


def test_a_press_of_150_rules_makes_at_most_200_inner_calls(
    client: TestClient, handlers: dict[str, Any]
) -> None:
    """Two inner calls for each rule reach the cap at the hundredth rule.

    The press stops with ``inner_call_cap``. Each rule that the press did
    not reach is held back with no call. No inner call got 429.
    """
    handlers["rule"].calls = 2
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "needs_you", "filter": {"types": ["rule"]}},
        headers=ORIGIN,
    )
    answer = res.json()
    assert answer["count"] == 150
    press = execute(client, answer, "dismiss").json()
    statuses = handlers["rule"].statuses
    assert len(statuses) == bulk_writes.INNER_CALL_CAP
    assert 429 not in statuses
    assert press["done"] == 100
    assert press["held_back"] == 50
    assert press["cause"] == "inner_call_cap"


def test_a_press_over_the_sync_cap_answers_202_and_finishes(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bulk_writes, "SYNC_CAP", 2)
    ids = seed(client, 4)
    answer = preview(client, ids)
    res = execute(client, answer, "archive")
    assert res.status_code == 202, res.text
    press_id = res.json()["press_id"]
    state = _wait(client, press_id)
    assert state["state"] == "done"
    assert state["done"] == 4
    assert archived_ids(client) == set(ids)


def test_stop_ends_a_background_press(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """The work checks Stop before each chunk, so a press stopped at once writes nothing."""
    monkeypatch.setattr(bulk_writes, "SYNC_CAP", 1)
    gate = asyncio.Event()
    real = ArchiveMixin.rows_of

    async def slow_rows(self: Any, state: Any, ids: Any) -> Any:
        await gate.wait()
        return await real(self, state, ids)

    monkeypatch.setattr(ArchiveMixin, "rows_of", slow_rows)
    ids = seed(client, 3)
    monkeypatch.setattr(ArchiveMixin, "rows_of", real)
    answer = preview(client, ids)
    monkeypatch.setattr(ArchiveMixin, "rows_of", slow_rows)
    res = execute(client, answer, "archive")
    assert res.status_code == 202
    press_id = res.json()["press_id"]
    stopped = client.post(f"/api/v1/bulk/presses/{press_id}/stop", headers=ORIGIN)
    assert stopped.status_code == 200, stopped.text
    client.portal.call(gate.set)  # type: ignore[union-attr]
    state = _wait(client, press_id)
    assert state["state"] == "stopped"
    assert state["held_back"] == 3
    assert archived_ids(client) == set()
    # A press that does not run answers 409.
    again = client.post(f"/api/v1/bulk/presses/{press_id}/stop", headers=ORIGIN)
    assert again.status_code == 409
    assert again.json()["detail"]["reason"] == "press_not_running"


# ── Undo ─────────────────────────────────────────────────────────────────────


def test_undo_restores_only_its_own_press(client: TestClient) -> None:
    """A row that a later press archived again stays archived after the undo."""
    ids = seed(client, 3)
    first = execute(client, preview(client, ids), "archive").json()
    # A restore press and a second archive press take ids[0] from the first press.

    async def take(maker: Any) -> None:
        async with maker() as db:
            await archive_store.restore(db, Investigation, ids=[ids[0]], by="seed")
        async with maker() as db:
            await archive_store.archive(
                db, Investigation, [ids[0]], by="seed", reason="dup", press_id=9999
            )

    run(client, take)
    res = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    undo = res.json()
    assert undo["undo_of"] == first["press_id"]
    assert undo["verb"] == "restore"
    assert undo["done"] == 2
    assert [s["id"] for s in undo["skipped"]] == [ids[0]]
    assert archived_ids(client) == {ids[0]}
    # The undo is one-time.
    again = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert again.status_code == 409
    assert again.json()["detail"]["reason"] == "already_undone"
    # The undo press has no undo.
    nested = client.post(f"/api/v1/bulk/presses/{undo['press_id']}/undo", headers=ORIGIN)
    assert nested.status_code == 409
    assert nested.json()["detail"]["reason"] == "press_not_reversible"


def test_the_result_record_of_an_undo_names_restore_and_the_undone_verb(
    client: TestClient,
) -> None:
    """The result record of an Undo named the verb that it undid (dogfood 2026-12-15).

    A reader of the audit read "archive, done 2" for a press that restored 2
    records. The result record now states the verb of the intent record.
    """
    ids = seed(client, 2)
    first = execute(client, preview(client, ids), "archive").json()
    res = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    made = [p for k, p, _m in audit(client).records if k == "bulk_press_made"][-1]
    result = [p for k, p, _m in audit(client).records if k == "bulk_press_result"][-1]
    assert made["verb"] == result["verb"] == "restore"
    assert result["undo_of"] == first["press_id"]
    assert result["undone_verb"] == "archive"


def _wait(client: TestClient, press_id: int) -> dict[str, Any]:
    """The press once it ends. The bound is time, so a loaded runner gets its 20 seconds.

    A count of 100 reads with no pause ended before the press on a runner
    with four workers, and the stop test read "running" (integration
    2026-12-16).
    """
    deadline = time.monotonic() + 20
    while True:
        found: dict[str, Any] = client.get(f"/api/v1/bulk/presses/{press_id}").json()
        if found["state"] != "running":
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"press {press_id} still runs")
        client.portal.call(asyncio.sleep, 0.01)  # type: ignore[union-attr]


def test_a_stopped_undo_gives_the_undo_back_for_the_records_it_left(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An undo that ends with records left does not mark the press undone.

    The operator stops a background undo after its first chunk. Four records
    stay archived. The press offers Undo again, and the second undo takes
    the four records that the first undo left. The control: after a whole
    undo the press reads undone, and a third undo answers 409.
    """
    ids = seed(client, 6)
    first = execute(client, preview(client, ids), "archive").json()
    assert first["done"] == 6
    monkeypatch.setattr(bulk_writes, "SYNC_CAP", 2)
    monkeypatch.setattr(archive_store, "WRITE_CHUNK", 2)
    state = client.app.state  # type: ignore[attr-defined]
    real_restore = archive_store.restore

    async def restore_then_stop(db: Any, model: Any, **kw: Any) -> Any:
        out = await real_restore(db, model, **kw)
        for _task, stop in bulk_verbs._running(state).values():
            stop.set()  # what POST /bulk/presses/{id}/stop does
        return out

    monkeypatch.setattr(archive_store, "restore", restore_then_stop)
    res = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert res.status_code == 202, res.text
    undo = _wait(client, res.json()["press_id"])
    monkeypatch.setattr(archive_store, "restore", real_restore)
    assert (undo["state"], undo["done"], undo["held_back"]) == ("stopped", 2, 4)
    assert len(archived_ids(client)) == 4
    again = client.get(f"/api/v1/bulk/presses/{first['press_id']}").json()
    assert again["undone_at"] is None
    assert again["can_undo"] is True
    # The second undo takes the four records that the first undo left.
    res = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert res.status_code == 202, res.text
    second = _wait(client, res.json()["press_id"])
    assert (second["state"], second["done"], second["count"]) == ("done", 4, 4)
    assert second["skipped"] == []
    assert archived_ids(client) == set()
    done = client.get(f"/api/v1/bulk/presses/{first['press_id']}").json()
    assert done["undone_at"] is not None
    assert done["can_undo"] is False
    third = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert third.status_code == 409
    assert third.json()["detail"]["reason"] == "already_undone"


def test_a_stopped_undo_gives_the_undo_back_before_it_reads_ended(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The press offers Undo again before its undo press reads ``stopped``.

    The console reads the press when its undo press ends. The undo press
    saved its end state first and gave the undo back after it, so a read
    in between found no Undo (integrated review 2026-12-15). The test reads
    the press at the save of the end state of the undo press.
    """
    ids = seed(client, 6)
    first = execute(client, preview(client, ids), "archive").json()
    monkeypatch.setattr(bulk_writes, "SYNC_CAP", 2)
    monkeypatch.setattr(archive_store, "WRITE_CHUNK", 2)
    state = client.app.state  # type: ignore[attr-defined]
    real_restore = archive_store.restore
    real_save = bulk_verbs._save
    seen: list[Any] = []

    async def restore_then_stop(db: Any, model: Any, **kw: Any) -> Any:
        out = await real_restore(db, model, **kw)
        for _task, stop in bulk_verbs._running(state).values():
            stop.set()
        return out

    async def save_and_read(st: Any, press_id: int, **kw: Any) -> None:
        if kw.get("final") is not None and press_id != first["press_id"]:
            row = await bulk_verbs._press_row(st, first["press_id"])
            seen.append(row.undone_at)
        await real_save(st, press_id, **kw)

    monkeypatch.setattr(archive_store, "restore", restore_then_stop)
    monkeypatch.setattr(bulk_verbs, "_save", save_and_read)
    res = client.post(f"/api/v1/bulk/presses/{first['press_id']}/undo", headers=ORIGIN)
    assert res.status_code == 202, res.text
    undo = _wait(client, res.json()["press_id"])
    assert undo["state"] == "stopped"
    # POSITIVE CONTROL: the save of the end state ran once, and the press
    # offered its undo again at that moment.
    assert seen == [None]


def test_an_undo_that_a_restart_cut_short_gives_the_undo_back(client: TestClient) -> None:
    """An undo press that reads ``running`` with no work in this process ends ``stopped``.

    Its press is no longer undone, so the operator can undo the records that
    the undo did not reach.
    """
    ids = seed(client, 3)
    first = execute(client, preview(client, ids), "archive").json()
    press_id = first["press_id"]

    async def cut(maker: Any) -> int:
        # The undo restored ids[0] and the process stopped before the end.
        async with maker() as db:
            await archive_store.restore(db, Investigation, ids=[ids[0]], press_id=press_id, by="x")
        async with maker() as db:
            await db.execute(
                update(BulkPress)
                .where(BulkPress.id == press_id)
                .values(undone_at=auth_svc.utcnow(), undone_by="anonymous")
            )
            row = BulkPress(
                verb="restore",
                by="anonymous",
                at=auth_svc.utcnow(),
                options={},
                state="running",
                undo_of=press_id,
                results={
                    "items": [{"type": "investigation", "id": ids[0], "status": "done"}],
                    "count": 3,
                    "total": 3,
                    "can_undo": False,
                    "cause": None,
                    "undo_of": press_id,
                },
            )
            db.add(row)
            await db.commit()
            return int(row.id)

    undo_id = run(client, cut)
    undo = client.get(f"/api/v1/bulk/presses/{undo_id}").json()
    assert (undo["state"], undo["cause"]) == ("stopped", "restart")
    again = client.get(f"/api/v1/bulk/presses/{press_id}").json()
    assert again["undone_at"] is None
    assert again["can_undo"] is True
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    second = res.json()
    assert (second["state"], second["done"], second["count"]) == ("done", 2, 2)
    assert archived_ids(client) == set()


class PeekInv(InvHandler):
    """A press in the request: between two chunks another reader acts on the press."""

    def __init__(self, act: str) -> None:
        super().__init__()
        self.act = act
        self.mid: list[tuple[int, Any]] = []

    async def apply(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        async for result in self.apply_archive(ctx, verb, targets[:2]):
            yield result
        path = f"/api/v1/bulk/presses/{ctx.press_id}"
        self.mid.append(await ctx.call("GET", path))
        if self.act:
            self.mid.append(await ctx.call("POST", f"{path}/{self.act}"))
        async for result in self.apply_archive(ctx, verb, targets[2:]):
            yield result


def test_a_press_in_the_request_reads_running_and_has_no_undo_yet(client: TestClient) -> None:
    """A second reader sees the press of 200 as running, and its undo answers 409."""
    peek = PeekInv("undo")
    bulk_verbs.register(peek)  # type: ignore[arg-type]
    ids = seed(client, 4)
    res = execute(client, preview(client, ids), "archive")
    assert res.status_code == 200, res.text
    (read_status, mid), (undo_status, undo_body) = peek.mid
    assert read_status == 200
    assert (mid["state"], mid["cause"]) == ("running", None)
    assert undo_status == 409
    assert undo_body["detail"]["reason"] == "press_running"
    press = res.json()
    assert (press["state"], press["done"], press["can_undo"]) == ("done", 4, True)
    assert archived_ids(client) == set(ids)


def test_stop_ends_a_press_in_the_request(client: TestClient) -> None:
    peek = PeekInv("stop")
    bulk_verbs.register(peek)  # type: ignore[arg-type]
    ids = seed(client, 4)
    res = execute(client, preview(client, ids), "archive")
    assert res.status_code == 200, res.text
    stop_status, _body = peek.mid[1]
    assert stop_status == 200
    press = res.json()
    assert (press["state"], press["done"], press["held_back"]) == ("stopped", 2, 2)
    assert archived_ids(client) == set(ids[:2])


def test_a_failed_progress_save_keeps_the_press_going(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The store wrote the records, so the press records each one and the undo restores each."""
    ids = seed(client, 150)
    answer = preview(client, ids)
    real = bulk_verbs._save
    failed: list[int] = []

    async def flaky(state: Any, press_id: int, *, results: Any, final: Any) -> None:
        if final is None and not failed:
            failed.append(press_id)
            raise RuntimeError("database is locked")
        await real(state, press_id, results=results, final=final)

    monkeypatch.setattr(bulk_verbs, "_save", flaky)
    res = execute(client, answer, "archive")
    monkeypatch.setattr(bulk_verbs, "_save", real)
    assert res.status_code == 200, res.text
    assert failed
    press = res.json()
    assert (press["state"], press["done"], press["held_back"], press["cause"]) == (
        "done",
        150,
        0,
        None,
    )
    undo = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert undo.json()["done"] == 150
    assert archived_ids(client) == set()


def test_the_undo_restores_the_records_that_the_press_did_not_record(
    client: TestClient,
) -> None:
    """Decision 27: the undo of an archive restores each row of its press.

    A restart between the commit of a chunk and the save of the results
    leaves rows with the press id that the results do not name. The undo
    restores them too, after an intent record that names them.
    """
    ids = seed(client, 5)
    first = execute(client, preview(client, ids[:3]), "archive").json()
    press_id = first["press_id"]

    async def unrecorded(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(
                db, Investigation, ids[3:], by="anonymous", reason="r", press_id=press_id
            )

    run(client, unrecorded)
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    undo = res.json()
    assert (undo["state"], undo["done"], undo["count"]) == ("done", 5, 5)
    assert archived_ids(client) == set()
    intents = [p for k, p, _m in audit(client).records if k == "bulk_press_made"]
    swept = [p for p in intents if p.get("unrecorded")]
    assert len(swept) == 1
    assert sorted(swept[0]["ids"]) == sorted(f"investigation|{i}" for i in ids[3:])
    # The control: a row that a later press archived stays archived.
    again = execute(client, preview(client, ids[:1]), "archive").json()

    async def take(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(
                db, Investigation, ids[1:2], by="seed", reason="r", press_id=9999
            )

    run(client, take)
    res = client.post(f"/api/v1/bulk/presses/{again['press_id']}/undo", headers=ORIGIN)
    assert res.json()["done"] == 1
    assert archived_ids(client) == {ids[1]}


def test_an_acknowledge_press_has_no_undo(client: TestClient) -> None:
    async def make(maker: Any) -> int:
        async with maker() as db:
            row = BulkPress(
                verb="acknowledge",
                by="anonymous",
                at=auth_svc.utcnow(),
                options={},
                state="done",
                results={"items": [{"type": "rule", "id": "r", "status": "done"}]},
            )
            db.add(row)
            await db.commit()
            return int(row.id)

    press_id = run(client, make)
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code == 409
    assert res.json()["detail"]["reason"] == "press_not_reversible"


def _ack_row(items: list[ItemResult], **results: Any) -> SimpleNamespace:
    return SimpleNamespace(
        id=1,
        state="done",
        verb="acknowledge",
        by="admin",
        at=datetime.now(UTC).replace(tzinfo=None),
        reason="",
        note="",
        undo_of=None,
        undone_at=None,
        undone_by=None,
        results={
            bulk_verbs.PARTS_KEY: True,
            "count": len(items),
            "items": [i.to_json() for i in items],
            **results,
        },
    )


def test_an_acknowledge_of_rules_states_the_alerts_of_each_rule() -> None:
    """8 rules wrote 62 alerts, and no surface said which rule wrote them (pilot, L17)."""
    items = [
        ItemResult("rule", "ET A", "done", alerts=50),
        # A part of the writes failed: the rule still wrote 3.
        ItemResult("rule", "ET B", "failed", "grid", alerts=3, alerts_failed=2),
        # The press closed a rule whose alerts Security Onion held closed.
        ItemResult("rule", "ET C", "done"),
        ItemResult("rule", "ET D", "skipped", "weak_only"),
    ]
    out = bulk_verbs.press_out(_ack_row(items))
    assert out["rule_alerts"] == [
        {"id": "ET A", "alerts": 50},
        {"id": "ET B", "alerts": 3},
        {"id": "ET C", "alerts": 0},
    ]
    assert sum(r["alerts"] for r in out["rule_alerts"]) == out["alerts"] == 53


def test_a_press_with_no_count_for_each_rule_sends_none() -> None:
    """NEGATIVE CONTROLS: one rule, another verb, and a press stored before the alert parts."""
    two = [ItemResult("rule", r, "done", alerts=2) for r in ("ET A", "ET B")]
    assert bulk_verbs.press_out(_ack_row(two))["rule_alerts"]
    assert bulk_verbs.press_out(_ack_row(two[:1]))["rule_alerts"] == []
    old = _ack_row(two, **{bulk_verbs.PARTS_KEY: False})
    assert bulk_verbs.press_out(old)["rule_alerts"] == []
    dismissed = _ack_row(two)
    dismissed.verb = "dismiss"
    assert bulk_verbs.press_out(dismissed)["rule_alerts"] == []
    groups = [ItemResult("alert_group", g, "done", alerts=2) for g in ("suricata|A", "suricata|B")]
    assert bulk_verbs.press_out(_ack_row(groups))["rule_alerts"] == []


def test_the_list_of_presses_and_a_missing_press(client: TestClient) -> None:
    ids = seed(client, 1)
    execute(client, preview(client, ids), "archive")
    rows = client.get("/api/v1/bulk/presses").json()["rows"]
    assert [r["verb"] for r in rows] == ["archive"]
    assert client.get("/api/v1/bulk/presses/424242").status_code == 404
    res = client.get(
        "/api/v1/bulk/presses",
        params={"since": "2026-12-02T00:00:00Z", "until": "2026-12-01T00:00:00Z"},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_window"


def test_an_inner_audit_record_names_the_press(
    client: TestClient, handlers: dict[str, Any]
) -> None:
    """Each record that a press writes carries ``via_bulk_press``, through the real logger."""
    from soc_ai.audit.logger import AuditLogger

    seen: list[dict[str, Any]] = []

    async def fake_write(self: Any, event: Any, attempt: Any) -> None:
        seen.append(dict(event.payload))

    class Stamp(RuleScript):
        async def apply(
            self, ctx: PressCtx, verb: Verb, targets: list[Target]
        ) -> AsyncIterator[ItemResult]:
            logger = AuditLogger(ctx.state.settings, AsyncMock())
            await logger.log_kind("inner", "tool_call", {"tool": "x"})
            for target in targets:
                yield ItemResult("rule", target.id, "done")

    bulk_verbs.register(Stamp())  # type: ignore[arg-type]
    with patch.object(AuditLogger, "_write", fake_write):
        answer = client.post(
            "/api/v1/bulk/preview",
            json={"scope": "needs_you", "ids": [{"type": "rule", "id": "r1"}]},
            headers=ORIGIN,
        ).json()
        press = execute(client, answer, "dismiss").json()
    assert seen == [{"tool": "x", "via_bulk_press": press["press_id"]}]


# ── The ids of a press and of a proposal ─────────────────────────────────────


def _press_ids(client: TestClient, count: int) -> list[tuple[int, int]]:
    """Make ``count`` presses. Returns the press id and the proposal id of each one."""
    out: list[tuple[int, int]] = []
    for _ in range(count):
        answer = preview(client, seed(client, 1))
        press_id = int(execute(client, answer, "archive").json()["press_id"])

        async def proposal(maker: Any, wanted: int = press_id) -> int:
            async with maker() as db:
                row = await db.get(BulkPress, wanted)
                return int(row.proposal_id)

        out.append((press_id, run(client, proposal)))
    return out


def test_no_id_repeats_after_a_restore_of_an_older_archive(client: TestClient) -> None:
    """Panel of 1.6.2, I04: the audit index outlives the store.

    A restore put back a store with no press, and the next three presses took
    the ids 1, 2 and 3 again. The audit records on the grid then named two
    presses with one ``via_bulk_press``.
    """
    before = _press_ids(client, 3)

    async def restore(maker: Any) -> None:
        async with maker() as db:
            await db.execute(delete(BulkPress))
            await db.execute(delete(ActionProposal))
            await db.commit()

    run(client, restore)
    later = store_ids.time.time() + 60
    with patch.object(store_ids.time, "time", return_value=later):
        after = _press_ids(client, 3)
    presses = [press for press, _p in [*before, *after]]
    proposals = [proposal for _p, proposal in [*before, *after]]
    assert len(set(presses)) == 6, presses
    assert len(set(proposals)) == 6, proposals


def test_two_presses_in_one_second_get_two_ids_in_order(client: TestClient) -> None:
    with patch.object(store_ids.time, "time", return_value=store_ids.ID_EPOCH + 1000.5):
        ids = _press_ids(client, 2)
    assert ids == [(1000, 1000), (1001, 1001)]


def test_a_higher_stored_id_gives_that_id_plus_one(client: TestClient) -> None:
    """NEGATIVE CONTROL: a clock that is behind the store gives no id of an earlier press."""
    ((first, _),) = _press_ids(client, 1)
    with patch.object(store_ids.time, "time", return_value=store_ids.ID_EPOCH + 5.0):
        ((second, _),) = _press_ids(client, 1)
    assert second == first + 1


async def test_a_duplicate_key_is_tried_again_three_times(settings_kratos: Settings) -> None:
    """Two INSERT statements of PostgreSQL can read one highest id."""

    class Db:
        def __init__(self, failures: int) -> None:
            self.failures = failures
            self.added: list[Any] = []
            self.rollbacks = 0

        def get_bind(self) -> Any:
            return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

        def add(self, row: Any) -> None:
            self.added.append(row)

        async def flush(self) -> None:
            if self.failures:
                self.failures -= 1
                raise IntegrityError("INSERT", {}, Exception("duplicate key"))

        async def rollback(self) -> None:
            self.rollbacks += 1

    db = Db(2)
    row = await store_ids.add_with_next_id(db, BulkPress, verb="archive")  # type: ignore[arg-type]
    assert (row is db.added[2], db.rollbacks) == (True, 2)
    # The control: a key that fails each time raises.
    with pytest.raises(IntegrityError):
        await store_ids.add_with_next_id(Db(3), BulkPress, verb="archive")  # type: ignore[arg-type]


# ── The acknowledge fan-out ──────────────────────────────────────────────────


class _State:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.auth = AsyncMock()
        self.audit = None


def _so_error(status: int) -> Exception:
    from soc_ai.errors import SoApiError

    return SoApiError(f"SOC answered {status}", status_code=status)


def _tool(error: Exception | None, calls: list[str], *, fail_first_only: bool = False) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        calls.append(alert_id)
        if error is not None and (not fail_first_only or len(calls) == 1):
            raise error
        await asyncio.sleep(0)
        return {"ok": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _ack(settings: Settings, ids: list[str], tool: Any) -> bulk_writes.AckReport:
    state = _State(settings)
    with patch("soc_ai.tools.write_exec.get_tool", return_value=tool):
        report: bulk_writes.AckReport = asyncio.run(
            bulk_writes.ack_bounded(state, ids, session_id="t", user="tester")
        )
    return report


def test_a_502_on_the_first_write_holds_back_the_rest(settings_kratos: Settings) -> None:
    calls: list[str] = []
    ids = [f"a{n}" for n in range(40)]
    report = _ack(settings_kratos, ids, _tool(_so_error(502), calls))
    assert len(calls) <= bulk_writes.ACK_CONCURRENCY
    assert report.cause == "grid"
    assert len(report.held_back) == 40 - len(calls)
    assert report.done == []
    # The control: a grid that answers acknowledges each alert.
    calls_ok: list[str] = []
    report = _ack(settings_kratos, ids, _tool(None, calls_ok))
    assert sorted(report.done) == sorted(ids)
    assert report.cause is None


def test_a_write_with_no_answer_is_unconfirmed(settings_kratos: Settings) -> None:
    calls: list[str] = []
    report = _ack(settings_kratos, ["a1"], _tool(httpx.ReadTimeout("no answer"), calls))
    assert report.unconfirmed == ["a1"]
    assert report.failed == []


def test_an_open_record_sends_one_probe_first(settings_kratos: Settings) -> None:
    state = _State(settings_kratos)
    record = write_exec.grid_write_record(state)
    record.note("ack_alert", write_exec.WriteError("x", write_exec.SYSTEMIC_GRID, refused=True))
    assert record.open
    calls: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_tool(_so_error(503), calls)):
        report = asyncio.run(
            bulk_writes.ack_bounded(state, ["a1", "a2", "a3"], session_id="t", user="tester")
        )
    assert calls == ["a1"]
    assert report.held_back == ["a2", "a3"]
    assert report.cause == "grid"


def test_known_acknowledged_alerts_get_no_write(settings_kratos: Settings) -> None:
    calls: list[str] = []
    state = _State(settings_kratos)
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_tool(None, calls)):
        report = asyncio.run(
            bulk_writes.ack_bounded(
                state, ["a1", "a2"], session_id="t", user="tester", known_acked={"a2"}
            )
        )
    assert calls == ["a1"]
    assert report.already_acknowledged == ["a2"]
    assert report.landed() == {"a1": True, "a2": True}


def test_an_option_of_the_plan_adds_to_the_expected_count() -> None:
    plan = {
        "verb": "acknowledge",
        "applies": 5,
        "options": {"include_weak": {"adds_items": 2, "adds_alerts": 9}, "standing": {}},
    }
    assert bulk_verbs.expected_applies(plan, {}) == 5
    assert bulk_verbs.expected_applies(plan, {"include_weak": True}) == 7
    assert bulk_verbs.expected_applies(plan, {"include_weak": False, "standing": True}) == 5
    assert bulk_verbs.expected_applies(plan, {"unknown": True}) == 5
