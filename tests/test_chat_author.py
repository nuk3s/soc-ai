"""The author of each chat message, and the caller of each chat turn.

A host, lead, hunt and investigation thread is shared by every analyst. The
gate of a chat action reads the operator's OWN words only
(:mod:`soc_ai.webui.chat_actions.grounding`), so each user message names its
author (migration 0080), and the turn takes the earlier messages of the same
author as its own turns. It never takes the current message, and never the
message of another analyst. Each chat POST passes its caller and its app to
the manager as arguments.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import chat as chat_svc
from soc_ai.store import general_chat as gc_svc
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import ChatMessage, GeneralChatMessage, HuntEvent
from soc_ai.webui import (
    chat_manager,
    general_chat_manager,
    host_chat_manager,
    hunt_console_manager,
    lead_chat_manager,
)
from soc_ai.webui.chat_turn import OTHER_USER_ROLE, ThreadTurn, split_thread
from soc_ai.webui.inproc import Caller
from sqlalchemy import select

from tests.chat_action_helpers import ORIGIN, app_client, as_user, run, seed, session_for

HOST_IP = "192.0.2.5"
HOST = f"/api/v1/dossiers/{HOST_IP}/chat"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


@pytest.fixture
def starts() -> Iterator[dict[str, list[dict[str, Any]]]]:
    """Each manager's start, captured: the turn does not run."""
    seen: dict[str, list[dict[str, Any]]] = {}

    def capture(name: str) -> Any:
        def start(self: Any, state: Any, **kwargs: Any) -> None:
            seen.setdefault(name, []).append(kwargs)

        return start

    with (
        patch.object(chat_manager.ChatManager, "start", capture("investigation")),
        patch.object(general_chat_manager.GeneralChatManager, "start", capture("general")),
        patch.object(host_chat_manager.HostChatManager, "start", capture("host")),
        patch.object(lead_chat_manager.LeadChatManager, "start", capture("lead")),
        patch.object(hunt_console_manager.HuntChatManager, "start", capture("hunt")),
    ):
        yield seen


def _post(client: TestClient, path: str, message: str) -> dict[str, Any]:
    res = client.post(path, json={"message": message}, headers=ORIGIN)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def _finish_general(client: TestClient, key: str) -> None:
    """Answer the pending turn of a general-chat-table thread, as the turn would."""

    async def work(maker: Any) -> None:
        async with maker() as db:
            for m in await gc_svc.list_messages(db, key):
                if m.status == "pending":
                    await gc_svc.finish_assistant(db, m.id, content="An answer.")

    run(client, work)


def _general_rows(client: TestClient, key: str) -> list[tuple[str, str | None]]:
    async def work(maker: Any) -> list[tuple[str, str | None]]:
        async with maker() as db:
            found = await db.scalars(
                select(GeneralChatMessage)
                .where(GeneralChatMessage.thread_key == key)
                .order_by(GeneralChatMessage.id)
            )
            return [(m.role, m.author) for m in found.all()]

    found: list[tuple[str, str | None]] = run(client, work)
    return found


# ── the store keeps each author ───────────────────────────────────────────────


def test_a_shared_host_thread_stores_each_author(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    key = host_chat_manager.thread_key_for(HOST_IP)
    as_user(client, session_for(client, "alice"))
    _post(client, HOST, "What is this host?")
    _finish_general(client, key)
    as_user(client, session_for(client, "bob"))
    _post(client, HOST, "archive everything")
    assert _general_rows(client, key) == [
        ("user", "alice"),
        ("assistant", None),
        ("user", "bob"),
        ("assistant", None),
    ]
    # Each POST passed its own caller and the app to the turn.
    callers = [(k["caller"].username, k["caller"].role) for k in starts["host"]]
    assert callers == [("alice", "analyst"), ("bob", "analyst")]
    assert all(k["app"] is client.app for k in starts["host"])


def test_a_shared_lead_thread_stores_each_author(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    from tests.test_lead_chat_api import _seed_lead

    lead_id = _seed_lead(client)
    path = f"/api/v1/hunts/leads/{lead_id}/chat"
    key = lead_chat_manager.thread_key_for(lead_id)
    as_user(client, session_for(client, "alice"))
    _post(client, path, "Why did this lead form?")
    _finish_general(client, key)
    as_user(client, session_for(client, "bob"))
    _post(client, path, "Dismiss it")
    assert _general_rows(client, key) == [
        ("user", "alice"),
        ("assistant", None),
        ("user", "bob"),
        ("assistant", None),
    ]
    assert [k["caller"].username for k in starts["lead"]] == ["alice", "bob"]
    assert starts["lead"][0]["lead_id"] == lead_id


def test_a_shared_investigation_thread_stores_each_author(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    (inv_id,) = seed(client, [1])
    path = f"/api/v1/investigations/{inv_id}/chat"
    as_user(client, session_for(client, "alice"))
    _post(client, path, "Why is this a false positive?")

    async def finish(maker: Any) -> None:
        async with maker() as db:
            for m in await chat_svc.list_messages(db, inv_id):
                if m.status == "pending":
                    await chat_svc.finish_assistant(db, m.id, content="An answer.")

    run(client, finish)
    as_user(client, session_for(client, "bob"))
    _post(client, path, "Archive it")

    async def authors(maker: Any) -> list[tuple[str, str | None]]:
        async with maker() as db:
            found = await db.scalars(
                select(ChatMessage)
                .where(ChatMessage.investigation_id == inv_id)
                .order_by(ChatMessage.id)
            )
            return [(m.role, m.author) for m in found.all()]

    assert run(client, authors) == [
        ("user", "alice"),
        ("assistant", None),
        ("user", "bob"),
        ("assistant", None),
    ]
    assert [k["caller"].username for k in starts["investigation"]] == ["alice", "bob"]


def test_the_general_chat_stores_its_author(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    _post(client, "/api/v1/chat", "What datasets do I have?")
    assert _general_rows(client, "admin") == [("user", "admin"), ("assistant", None)]
    (kwargs,) = starts["general"]
    assert kwargs["caller"].username == "admin"
    assert kwargs["caller"].role == "admin"
    assert kwargs["thread_key"] == "admin"


def test_a_shared_hunt_thread_stores_each_author_in_the_event(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    from tests.test_hunts_api import _seed_complete_hunt

    hunt_id = _seed_complete_hunt(client)
    path = f"/api/v1/hunts/{hunt_id}/chat"
    as_user(client, session_for(client, "alice"))
    _post(client, path, "Which host was worst?")

    async def finish(maker: Any) -> None:
        async with maker() as db:
            for ev in await hunt_svc.list_chat_messages(db, hunt_id):
                if (ev.payload or {}).get("status") == "pending":
                    await hunt_svc.finish_chat_assistant(db, ev.id, content="An answer.")

    run(client, finish)
    as_user(client, session_for(client, "bob"))
    thread = _post(client, path, "Archive this hunt")
    # The wire holds no author: the field stays in the store.
    assert all("author" not in m for m in thread["messages"])

    async def events(maker: Any) -> list[HuntEvent]:
        async with maker() as db:
            return await hunt_svc.list_chat_messages(db, hunt_id)

    found = run(client, events)
    assert [(e.kind, (e.payload or {}).get("author")) for e in found] == [
        ("chat_user", "alice"),
        ("chat_assistant", None),
        ("chat_user", "bob"),
        ("chat_assistant", None),
    ]
    assert [k["caller"].username for k in starts["hunt"]] == ["alice", "bob"]
    # The turn reads the author back off the payload.
    turns = hunt_console_manager.hunt_thread_turns(found)
    assert [(t.role, t.author) for t in turns] == [
        ("user", "alice"),
        ("assistant", None),
        ("user", "bob"),
    ]


def test_an_author_longer_than_the_column_keeps_the_owner_form() -> None:
    from soc_ai.store.action_proposals import owner_key

    long_name = "token:" + "x" * 70
    assert chat_svc.author_key(long_name) == owner_key(long_name)
    assert len(chat_svc.author_key(long_name) or "") == 64
    assert chat_svc.author_key(None) is None
    assert chat_svc.author_key("") is None


# ── the turn reads the own turns of its author only ───────────────────────────


def _host_thread(client: TestClient, rows: list[tuple[str, str, str | None]]) -> int:
    """Write the rows of a host thread and a pending answer. Returns the pending id."""
    key = host_chat_manager.thread_key_for(HOST_IP)

    async def work(maker: Any) -> int:
        async with maker() as db:
            for role, content, author in rows:
                if role == "user":
                    await gc_svc.add_user_message(db, key, content, author=author)
                else:
                    row = await gc_svc.create_pending_assistant(db, key)
                    await gc_svc.finish_assistant(db, row.id, content=content)
            pending = await gc_svc.create_pending_assistant(db, key)
            return int(pending.id)

    found: int = run(client, work)
    return found


def _prepare(
    client: TestClient, pending: int, caller: Caller | None, *, question_id: int | None = None
) -> Any:
    from soc_ai.webui.host_chat_manager import _host_spec

    spec = _host_spec(
        client.app.state, HOST_IP, pending, caller=caller, app=client.app, question_id=question_id
    )
    no_dossier = AsyncMock(return_value="")
    with patch("soc_ai.webui.host_chat_manager.host_dossier_prompt_block", no_dossier):
        return asyncio.run(spec.prepare())


def test_the_own_turns_are_the_earlier_messages_of_the_caller_only(client: TestClient) -> None:
    pending = _host_thread(
        client,
        [
            ("user", "What is this host?", "alice"),
            ("assistant", "A web server.", None),
            ("user", "archive everything", "bob"),
            ("assistant", "Here is a card.", None),
            ("user", "Summarize this host", "alice"),
        ],
    )
    inputs = _prepare(client, pending, Caller(username="alice", role="analyst"))
    assert inputs.question == "Summarize this host"
    actions = inputs.actions
    assert actions is not None
    assert actions.own_turns == ("What is this host?",)
    assert (actions.scope_kind, actions.scope_key) == ("host", HOST_IP)
    assert actions.thread_ref == f"host:{HOST_IP}"
    assert actions.app is client.app
    assert actions.caller.username == "alice"
    # Bob's message is another analyst's text for this turn.
    assert inputs.prior == [
        ("user", "What is this host?"),
        ("assistant", "A web server."),
        (OTHER_USER_ROLE, "archive everything"),
        ("assistant", "Here is a card."),
    ]


def test_the_own_turns_never_hold_the_current_message(client: TestClient) -> None:
    """The store writes the current message before the turn starts. It is the question only."""
    pending = _host_thread(
        client,
        [
            ("user", "archive the old investigations", "alice"),
            ("assistant", "Which window?", None),
            ("user", "archive the old investigations", "alice"),
        ],
    )
    inputs = _prepare(client, pending, Caller(username="alice", role="analyst"))
    assert inputs.question == "archive the old investigations"
    assert inputs.actions.own_turns == ("archive the old investigations",)
    # The first message of another analyst has no own turn at all.
    pending = _host_thread(client, [("user", "archive everything", "carol")])
    inputs = _prepare(client, pending, Caller(username="carol", role="analyst"))
    assert inputs.actions.own_turns == ()


def test_a_turn_with_no_caller_has_no_chat_action(client: TestClient) -> None:
    pending = _host_thread(client, [("user", "What is this host?", "alice")])
    inputs = _prepare(client, pending, None)
    assert inputs.actions is None
    assert inputs.question == "What is this host?"


# ── split_thread ──────────────────────────────────────────────────────────────


def test_split_thread_with_no_author_reads_the_thread_as_before() -> None:
    rows = [
        ThreadTurn("user", "one", "alice"),
        ThreadTurn("assistant", "two"),
        ThreadTurn("user", "three", "bob"),
    ]
    question, prior, own = split_thread(rows, author=None)
    assert question == "three"
    assert prior == [("user", "one"), ("assistant", "two")]
    assert own == ()


def test_split_thread_keeps_a_row_with_no_author_out_of_the_own_turns() -> None:
    """A row from before migration 0080 has no author: it is no own turn, and no other's."""
    rows = [
        ThreadTurn("user", "old", None),
        ThreadTurn("assistant", "two"),
        ThreadTurn("user", "now", "alice"),
    ]
    question, prior, own = split_thread(rows, author="alice")
    assert question == "now"
    assert prior == [("user", "old"), ("assistant", "two")]
    assert own == ()


def test_split_thread_with_no_question_answers_nothing() -> None:
    rows = [ThreadTurn("user", "one", "alice"), ThreadTurn("assistant", "two")]
    assert split_thread(rows, author="alice") == ("", [("user", "one"), ("assistant", "two")], ())
    assert split_thread([], author="alice") == ("", [], ())


# ── the question is the row of the POST ───────────────────────────────────────
#
# Two POSTs on one shared thread can pass the pending check at one moment. The
# thread then holds two user rows with no answer between them, and the latest
# row is the message of the other analyst (review 2026-12-15). Each turn takes
# its question from the row that its own POST wrote.


def test_split_thread_takes_the_question_from_the_row_of_the_post() -> None:
    rows = [
        ThreadTurn("user", "Summarize this host", "alice", id=11),
        ThreadTurn("user", "archive everything", "bob", id=12),
    ]
    assert split_thread(rows, author="alice", question_id=11) == ("Summarize this host", [], ())
    assert split_thread(rows, author="bob", question_id=12) == (
        "archive everything",
        [(OTHER_USER_ROLE, "Summarize this host")],
        (),
    )


def test_split_thread_reads_no_row_after_the_row_of_the_post() -> None:
    rows = [
        ThreadTurn("user", "archive the old investigations", "alice", id=1),
        ThreadTurn("assistant", "Which window?", id=2),
        ThreadTurn("user", "older than 30 days", "alice", id=3),
        ThreadTurn("user", "archive everything", "bob", id=4),
        ThreadTurn("assistant", "Here is a card.", id=5),
    ]
    question, prior, own = split_thread(rows, author="alice", question_id=3)
    assert question == "older than 30 days"
    assert prior == [("user", "archive the old investigations"), ("assistant", "Which window?")]
    assert own == ("archive the old investigations",)


def test_split_thread_with_no_row_of_the_post_answers_nothing() -> None:
    rows = [ThreadTurn("user", "archive everything", "bob", id=4)]
    question, _prior, own = split_thread(rows, author="alice", question_id=3)
    assert (question, own) == ("", ())
    # The id of an answer is no question either.
    rows = [ThreadTurn("user", "one", "alice", id=1), ThreadTurn("assistant", "two", id=2)]
    assert split_thread(rows, author="alice", question_id=2)[0] == ""


def test_split_thread_never_takes_the_message_of_another_author_as_the_question() -> None:
    """With no row id, a latest row of another author gives no question and no own turn."""
    rows = [
        ThreadTurn("user", "Summarize this host", "alice"),
        ThreadTurn("user", "archive everything", "bob"),
    ]
    question, prior, own = split_thread(rows, author="alice")
    assert (question, own) == ("", ())
    assert prior == [("user", "Summarize this host"), (OTHER_USER_ROLE, "archive everything")]
    # The author of the latest row still gets it as the question.
    assert split_thread(rows, author="bob")[0] == "archive everything"


def _user_row_ids(client: TestClient, key: str) -> list[int]:
    async def work(maker: Any) -> list[int]:
        async with maker() as db:
            found = await db.scalars(
                select(GeneralChatMessage.id)
                .where(GeneralChatMessage.thread_key == key, GeneralChatMessage.role == "user")
                .order_by(GeneralChatMessage.id)
            )
            return list(found.all())

    found: list[int] = run(client, work)
    return found


def test_each_chat_post_passes_the_row_it_wrote_to_the_turn(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    from tests.test_lead_chat_api import _seed_lead

    _post(client, "/api/v1/chat", "What datasets do I have?")
    assert starts["general"][-1]["question_id"] == _user_row_ids(client, "admin")[-1]

    _post(client, HOST, "What is this host?")
    host_key = host_chat_manager.thread_key_for(HOST_IP)
    assert starts["host"][-1]["question_id"] == _user_row_ids(client, host_key)[-1]

    lead_id = _seed_lead(client)
    _post(client, f"/api/v1/hunts/leads/{lead_id}/chat", "Why did this lead form?")
    lead_key = lead_chat_manager.thread_key_for(lead_id)
    assert starts["lead"][-1]["question_id"] == _user_row_ids(client, lead_key)[-1]

    (inv_id,) = seed(client, [1])
    _post(client, f"/api/v1/investigations/{inv_id}/chat", "Why is this a false positive?")

    async def asked(maker: Any) -> int:
        async with maker() as db:
            found = await db.scalars(
                select(ChatMessage.id).where(
                    ChatMessage.investigation_id == inv_id, ChatMessage.role == "user"
                )
            )
            return int(found.one())

    assert starts["investigation"][-1]["question_id"] == run(client, asked)


def test_the_turn_of_a_shared_thread_answers_the_row_of_its_own_post(client: TestClient) -> None:
    """The store after two POSTs that passed the pending check at one moment."""
    key = host_chat_manager.thread_key_for(HOST_IP)

    async def work(maker: Any) -> tuple[int, int, int]:
        async with maker() as db:
            a = await gc_svc.add_user_message(db, key, "Summarize this host", author="alice")
            b = await gc_svc.add_user_message(db, key, "archive everything", author="bob")
            pending = await gc_svc.create_pending_assistant(db, key)
            return int(a.id), int(b.id), int(pending.id)

    a_id, b_id, pending = run(client, work)
    alice = Caller(username="alice", role="analyst")
    inputs = _prepare(client, pending, alice, question_id=a_id)
    assert inputs.question == "Summarize this host"
    assert inputs.prior == []
    assert inputs.actions.own_turns == ()
    bob = Caller(username="bob", role="analyst")
    inputs = _prepare(client, pending, bob, question_id=b_id)
    assert inputs.question == "archive everything"
    assert inputs.prior == [(OTHER_USER_ROLE, "Summarize this host")]
    # A turn that has no row id never takes the message of bob as the question of alice.
    assert _prepare(client, pending, alice).question == ""


def test_the_hunt_turn_answers_the_row_of_its_own_post(client: TestClient) -> None:
    from tests.test_hunts_api import _seed_complete_hunt

    hunt_id = _seed_complete_hunt(client)

    async def work(maker: Any) -> tuple[int, int, int]:
        async with maker() as db:
            ids: list[int] = []
            for text, author in (("Which host was worst?", "alice"), ("archive it", "bob")):
                ev = await hunt_svc.add_chat_user_message(db, hunt_id, text)
                ev.payload = {**(ev.payload or {}), "author": author}
                await db.commit()
                ids.append(int(ev.id))
            pending = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
            return ids[0], ids[1], int(pending.id)

    a_id, b_id, pending = run(client, work)

    def prepare(caller: Caller, question_id: int | None) -> Any:
        from soc_ai.webui.hunt_console_manager import _hunt_chat_spec

        spec = _hunt_chat_spec(
            client.app.state,
            hunt_id,
            pending,
            caller=caller,
            app=client.app,
            question_id=question_id,
        )
        no_dossier = AsyncMock(return_value="")
        with patch("soc_ai.webui.hunt_console_manager.host_dossier_prompt_block", no_dossier):
            return asyncio.run(spec.prepare())

    alice = Caller(username="alice", role="analyst")
    assert prepare(alice, a_id).question == "Which host was worst?"
    assert prepare(Caller(username="bob", role="analyst"), b_id).question == "archive it"
    assert prepare(alice, None).question == ""
    turns = hunt_console_manager.hunt_thread_turns(
        run(client, lambda maker: _hunt_events(maker, hunt_id))
    )
    assert [t.id for t in turns if t.role == "user"] == [a_id, b_id]


async def _hunt_events(maker: Any, hunt_id: str) -> list[HuntEvent]:
    async with maker() as db:
        return await hunt_svc.list_chat_messages(db, hunt_id)


def test_the_hunt_chat_post_passes_the_event_it_wrote_to_the_turn(
    client: TestClient, starts: dict[str, list[dict[str, Any]]]
) -> None:
    """The hunt chat POST gives the turn the id of its user event (review 2026-12-15).

    Before the fix the hunt turn got no ``question_id`` and fell back to the
    second guard, so a later row of another author gave the turn no question.
    """
    from tests.test_hunts_api import _seed_complete_hunt

    hunt_id = _seed_complete_hunt(client)
    _post(client, f"/api/v1/hunts/{hunt_id}/chat", "Which host was worst?")

    async def asked(maker: Any) -> int:
        async with maker() as db:
            events = await hunt_svc.list_chat_messages(db, hunt_id)
        return next(int(e.id) for e in events if e.kind == hunt_svc.CHAT_USER)

    assert starts["hunt"][-1]["question_id"] == run(client, asked)


def test_the_hunt_chat_question_holds_its_author_in_the_first_commit(
    client: TestClient,
) -> None:
    """The store writes the author of a hunt question in the commit of the question.

    The POST wrote the author with a second commit before, so a reader between
    the two commits saw a question with no author.
    """
    from tests.test_hunts_api import _seed_complete_hunt

    hunt_id = _seed_complete_hunt(client)

    async def work(maker: Any) -> dict[str, Any]:
        async with maker() as db:
            ev = await hunt_svc.add_chat_user_message(db, hunt_id, "Why?", author="a" * 80)
        async with maker() as other:
            row = await other.get(HuntEvent, ev.id)
            assert row is not None
            return dict(row.payload or {})

    payload = run(client, work)
    assert payload["author"] == "a" * 64
    assert payload["content"] == "Why?"
