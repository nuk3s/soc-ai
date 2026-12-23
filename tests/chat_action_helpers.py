"""Shared parts of the chat action tests: the app, the probe routes and the probe actions.

The tests of lane F drive the proposal functions inside a request of the
real app, so the caller, the session cookie and the replay of a route are
real. A probe route ``POST /api/v1/probe/turn`` builds a
:class:`~soc_ai.webui.chat_actions.propose.TurnCtx` from its request and
runs a list of proposal calls with one sink, as one chat turn does.

The probe actions are test-only registrations. Their inner routes record
each call in the timeline of the fake audit, and write one audit record, so
a test reads the order of the intent record and the first write, and the
stamp ``via_chat_proposal`` of each inner record.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from soc_ai.api.webui._shared import require_admin_api
from soc_ai.audit.logger import AuditWriteError, _stamp_origin
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import archive as archive_store
from soc_ai.store import auth as auth_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import ActionProposal, Investigation
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers._archive import ArchiveMixin
from soc_ai.webui.bulk_verbs import BulkFilter, Target
from soc_ai.webui.chat_actions import propose as propose_mod
from soc_ai.webui.chat_actions import registry, views
from soc_ai.webui.chat_actions.registry import (
    ChatAction,
    FrozenAction,
    InnerCall,
    Resolved,
    TargetSpec,
)
from soc_ai.webui.chat_actions.views import View
from soc_ai.webui.inproc import caller_of
from sqlalchemy import select, update

ADMIN_PW = "chat-action-admin-pw-1"
ORIGIN = {"Origin": "http://testserver"}
ALL_SCOPES = frozenset(registry.SCOPE_KINDS)


class Audit:
    """An audit logger that keeps each record in order, with the stamp of the real logger.

    ``timeline`` holds ``audit:<kind>`` for each record and ``call:<name>``
    for each probe route, in the order of the events.
    """

    def __init__(self) -> None:
        self.records: list[tuple[str, dict[str, Any], bool]] = []
        self.timeline: list[str] = []
        self.refuse_mutating = False

    async def log_kind(
        self, session_id: str, kind: str, payload: dict[str, Any], **kw: Any
    ) -> None:
        if kw.get("mutating") and self.refuse_mutating:
            raise AuditWriteError("the audit index did not answer")
        event = SimpleNamespace(payload=dict(payload))
        _stamp_origin(event)  # type: ignore[arg-type]
        self.records.append((kind, event.payload, bool(kw.get("mutating"))))
        self.timeline.append(f"audit:{kind}")

    def kinds(self) -> list[str]:
        return [k for k, _p, _m in self.records]

    def of(self, kind: str) -> list[dict[str, Any]]:
        return [p for k, p, _m in self.records if k == kind]


class InvHandler(ArchiveMixin):
    """The handler of the investigations for these tests: archive and restore, by created_at."""

    item_type = "investigation"

    def __init__(self) -> None:
        super().__init__(Investigation)

    def seen_of(self, row: Any) -> str | None:
        return str(row.status)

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
            Target("investigation", r.id, str(r.status), r.rule_name or "", r.created_at)
            for r in rows
        ]


# ── the probe routes ──────────────────────────────────────────────────────────


class ProbeCall(BaseModel):
    kind: str = "action"  # action | bulk
    action: str = ""
    params: Any = None
    args: dict[str, Any] = Field(default_factory=dict)


class ProbeTurn(BaseModel):
    question: str
    own_turns: list[str] = Field(default_factory=list)
    scope_kind: str = "general"
    scope_key: str | None = None
    surface: str = "general"
    thread_ref: str = "general:thread"
    calls: list[ProbeCall] = Field(default_factory=list)


def _mark(request: Request, name: str) -> None:
    request.app.state.audit.timeline.append(f"call:{name}")


def probe_router() -> APIRouter:
    r = APIRouter(prefix="/api/v1/probe")

    @r.post("/turn")
    async def turn(request: Request, body: ProbeTurn) -> dict[str, Any]:
        caller = await caller_of(request)
        ctx = propose_mod.TurnCtx(
            state=request.app.state,
            caller=caller,
            scope_kind=body.scope_kind,
            scope_key=body.scope_key,
            question=body.question,
            own_turns=tuple(body.own_turns),
            surface=body.surface,
            thread_ref=body.thread_ref,
            app=request.app,
        )
        sink: propose_mod.ActionSink = []
        answers = []
        for call in body.calls:
            if call.kind == "bulk":
                answers.append(await propose_mod.propose_bulk(ctx, sink, **call.args))
            else:
                answers.append(await propose_mod.propose(ctx, sink, call.action, call.params))
        meta: dict[str, Any] = {}
        propose_mod.apply_action_proposal_meta(meta, sink)
        return {
            "answers": answers,
            "meta": meta,
            "refs": [
                {"id": r.id, "token": r.token, "action": r.action, "withdrawn": r.withdrawn}
                for r in sink
            ],
        }

    @r.post("/view")
    async def view(request: Request, body: dict[str, Any]) -> dict[str, Any]:
        ctx = propose_mod.TurnCtx(
            state=request.app.state,
            caller=await caller_of(request),
            scope_kind="general",
            scope_key=None,
            question="",
            own_turns=(),
            surface="general",
            thread_ref="general:thread",
            app=None if body.get("no_app") else request.app,
        )
        if body.get("id") is not None:
            return await views.get_record(ctx, body["record_type"], body["id"])
        return await views.list_records(ctx, body["record_type"], **(body.get("typed") or {}))

    @r.get("/items")
    async def items(
        request: Request, since: str | None = None, until: str | None = None, limit: int = 25
    ) -> dict[str, Any]:
        stmt = select(Investigation).order_by(Investigation.id)
        if since:
            stmt = stmt.where(Investigation.created_at >= _naive(since))
        if until:
            stmt = stmt.where(Investigation.created_at <= _naive(until))
        stmt = stmt.where(archive_store.not_archived(Investigation))
        async with request.app.state.db_sessionmaker() as db:
            rows = list((await db.scalars(stmt)).all())
        return {
            "rows": [
                {"id": r.id, "title": r.rule_name, "createdAt": r.created_at.isoformat()}
                for r in rows[:limit]
            ],
            "total": len(rows),
        }

    @r.get("/items/{inv_id}")
    async def item(request: Request, inv_id: str) -> dict[str, Any]:
        async with request.app.state.db_sessionmaker() as db:
            row = await db.get(Investigation, inv_id)
        if row is None:
            raise HTTPException(404, detail={"reason": "not_found", "hint": "No such record."})
        return {"id": row.id, "title": row.rule_name, "createdAt": row.created_at.isoformat()}

    @r.post("/touch/{inv_id}")
    async def touch(request: Request, inv_id: str) -> dict[str, Any]:
        _mark(request, f"touch:{inv_id}")
        status = getattr(request.app.state, "probe_status", {}).get(inv_id)
        if status:
            raise HTTPException(status, detail={"reason": "probe_refused", "hint": "Refused."})
        await request.app.state.audit.log_kind("probe", "probe_touch", {"id": inv_id})
        return {"ok": True}

    @r.post("/untouch/{inv_id}")
    async def untouch(request: Request, inv_id: str) -> dict[str, Any]:
        _mark(request, f"untouch:{inv_id}")
        await request.app.state.audit.log_kind("probe", "probe_untouch", {"id": inv_id})
        return {"ok": True}

    @r.post("/slow")
    async def slow(request: Request, background: BackgroundTasks) -> dict[str, Any]:
        _mark(request, "slow")
        state = request.app.state

        async def work() -> None:
            await asyncio.sleep(0.6)
            state.probe_bg_done = time.monotonic()

        background.add_task(work)
        return {"ok": True}

    return r


def admin_router() -> APIRouter:
    r = APIRouter(prefix="/api/v1/probe-admin", dependencies=[Depends(require_admin_api)])

    @r.post("/setting")
    async def setting(request: Request) -> dict[str, Any]:
        _mark(request, "setting")
        return {"ok": True}

    return r


def _naive(text: str) -> datetime:
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return parsed.astimezone(UTC).replace(tzinfo=None) if parsed.tzinfo else parsed


# ── the probe actions ─────────────────────────────────────────────────────────


class IdsParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ids: list[str] = Field(default_factory=list, max_length=10)


class SettingParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(max_length=64)
    value: str = Field(max_length=64)


class EmptyParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PlanParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    since: datetime | None = None
    until: datetime | None = None


def _touch(frozen: FrozenAction) -> list[InnerCall]:
    return [InnerCall("POST", f"/api/v1/probe/touch/{i}", target=i) for i in frozen.ids]


def _untouch(frozen: FrozenAction) -> list[InnerCall]:
    return [InnerCall("POST", f"/api/v1/probe/untouch/{i}", target=i) for i in frozen.ids]


async def _plan_resolve(ctx: Any, params: Any, window: Any) -> Resolved:
    count = int(getattr(ctx.state, "probe_plan_count", 3))
    since, until = window
    return Resolved(count=count, since=since, until=until)


PROBE_VIEW = View(
    "investigation",
    "/api/v1/probe/items",
    "/api/v1/probe/items/{id}",
    "/investigations",
    params={"since": "since", "until": "until", "limit": "limit"},
)


def probe_actions() -> list[ChatAction]:
    ids_target = TargetSpec("investigation", "probe", "ids", 10)
    return [
        ChatAction(
            id="probe.touch",
            method="POST",
            path="/api/v1/probe/touch/{inv_id}",
            label="Touch {items}",
            note="Touches the records. Writes nothing to Security Onion.",
            params=IdsParams,
            target=ids_target,
            build=_touch,
            stakes="store",
            undo="probe.untouch",
            role="analyst",
            scopes=ALL_SCOPES,
            verbs=("touch",),
        ),
        ChatAction(
            id="probe.untouch",
            method="POST",
            path="/api/v1/probe/untouch/{inv_id}",
            label="Untouch {items}",
            note="Puts the records back.",
            params=IdsParams,
            target=ids_target,
            build=_untouch,
            stakes="store",
            undo=None,
            role="analyst",
            scopes=ALL_SCOPES,
            verbs=("untouch",),
        ),
        ChatAction(
            id="probe.grid",
            method="POST",
            path="/api/v1/probe/touch/{inv_id}",
            label="Poke {items}",
            note="This writes to Security Onion. No undo exists.",
            params=IdsParams,
            target=ids_target,
            build=_touch,
            stakes="grid_write",
            undo=None,
            role="analyst",
            scopes=ALL_SCOPES,
            verbs=("poke",),
        ),
        ChatAction(
            id="probe.setting",
            method="POST",
            path="/api/v1/probe-admin/setting",
            label="Change the setting",
            note="Changes one setting.",
            params=SettingParams,
            target=None,
            build=lambda f: [
                InnerCall("POST", "/api/v1/probe-admin/setting", json=f.params.model_dump())
            ],
            stakes="store",
            undo=None,
            role="admin",
            scopes=ALL_SCOPES,
            verbs=("set", "change"),
        ),
        ChatAction(
            id="probe.slow",
            method="POST",
            path="/api/v1/probe/slow",
            label="Start the slow work",
            note="Starts work that ends later.",
            params=EmptyParams,
            target=None,
            build=lambda f: [InnerCall("POST", "/api/v1/probe/slow")],
            stakes="store",
            undo=None,
            role="analyst",
            scopes=ALL_SCOPES,
            verbs=("slow",),
        ),
        ChatAction(
            id="probe.plan",
            method="POST",
            path="/api/v1/probe/touch/{inv_id}",
            label="Tally {items}",
            note="Tallies the records of the window.",
            params=PlanParams,
            target=TargetSpec("investigation", "probe", "plan", 100, resolve=_plan_resolve),
            build=lambda f: [InnerCall("POST", "/api/v1/probe/touch/plan", target="plan")],
            stakes="store",
            undo=None,
            role="analyst",
            scopes=ALL_SCOPES,
            verbs=("tally",),
        ),
    ]


@contextmanager
def registered() -> Iterator[None]:
    """Register the probe actions, the probe view and the investigation handler."""
    actions = probe_actions()
    for action in actions:
        registry.register(action)
    views.VIEWS["probe"] = PROBE_VIEW
    before = bulk_verbs.registered()
    bulk_verbs.register(InvHandler())  # type: ignore[arg-type]
    try:
        yield
    finally:
        for action in actions:
            registry.unregister(action.id)
        views.VIEWS.pop("probe", None)
        bulk_verbs.unregister("investigation")
        if "investigation" in before:
            bulk_verbs.register(before["investigation"])


# ── the app ───────────────────────────────────────────────────────────────────


@contextmanager
def app_client(settings: Settings, *, login: bool = True) -> Iterator[TestClient]:
    """The app with auth on, the probe routes, the fake audit, and the admin logged in."""
    settings = settings.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr(ADMIN_PW)}
    )
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
        registered(),
    ):
        app = create_app()
        with TestClient(app) as client:
            app.include_router(probe_router())
            app.include_router(admin_router())
            app.state.audit = Audit()
            if login:
                res = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW})
                assert res.status_code == 200, res.text
            yield client


def run(client: TestClient, work: Any) -> Any:
    return asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def audit(client: TestClient) -> Audit:
    found: Audit = client.app.state.audit  # type: ignore[attr-defined]
    return found


def session_for(client: TestClient, username: str, role: str = "analyst") -> str:
    """A session cookie of a new user with ``role``."""

    async def work(maker: Any) -> str:
        async with maker() as db:
            user = await auth_svc.create_user(db, username, "longpassword1", role=role)
            return await auth_svc.create_session(db, user, ttl_hours=1)

    found: str = run(client, work)
    return found


def set_role(client: TestClient, username: str, role: str) -> None:
    async def work(maker: Any) -> None:
        async with maker() as db:
            for user in await auth_svc.list_users(db):
                if user.username == username:
                    await auth_svc.set_user_role(db, user.id, role)

    run(client, work)


def as_user(client: TestClient, cookie: str) -> None:
    client.cookies.set(auth_svc.SESSION_COOKIE, cookie)


def seed(client: TestClient, ages_days: list[float], *, rule: str = "ET RULE") -> list[str]:
    """Investigations created ``ages_days`` ago, relative to now."""

    async def work(maker: Any) -> list[str]:
        ids: list[str] = []
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            for n, age in enumerate(ages_days):
                inv = await inv_svc.create(
                    db, alert_es_id=f"alert-{n}-{age}", started_by="seed", rule_name=f"{rule} {n}"
                )
                ids.append(inv.id)
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == inv.id)
                    .values(status="complete", created_at=now - timedelta(days=age))
                )
            await db.commit()
        return ids

    found: list[str] = run(client, work)
    return found


def rows(client: TestClient) -> list[ActionProposal]:
    async def work(maker: Any) -> list[ActionProposal]:
        async with maker() as db:
            return list((await db.scalars(select(ActionProposal))).all())

    found: list[ActionProposal] = run(client, work)
    return found


def proposal(client: TestClient, proposal_id: int) -> ActionProposal:
    async def work(maker: Any) -> ActionProposal:
        async with maker() as db:
            row = await db.get(ActionProposal, proposal_id)
            assert row is not None
            return row

    found: ActionProposal = run(client, work)
    return found


def turn(
    client: TestClient,
    question: str,
    calls: list[dict[str, Any]],
    *,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    res = client.post(
        "/api/v1/probe/turn",
        json={"question": question, "calls": calls, **extra},
        headers=headers or ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def action_call(action: str, params: Any = None) -> dict[str, Any]:
    return {"kind": "action", "action": action, "params": params or {}}


def bulk_call(**args: Any) -> dict[str, Any]:
    return {"kind": "bulk", "args": args}


def card(client: TestClient, question: str, call: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """One recorded proposal: ``{id, token, action}``. Fails when no card is made."""
    answer = turn(client, question, [call], **extra)
    assert answer["answers"][0]["recorded"] is True, answer
    ref: dict[str, Any] = answer["refs"][0]
    return ref


def confirm(
    client: TestClient,
    ref: dict[str, Any],
    expected: int,
    *,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> Any:
    body = {"token": ref["token"], "expected": expected, **extra}
    return client.post(
        f"/api/v1/chat/actions/{ref['id']}/confirm", json=body, headers=headers or ORIGIN
    )
