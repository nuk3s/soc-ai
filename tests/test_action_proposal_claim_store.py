"""The proposal store: one table for the bulk scopes of the console and the proposals of the chat.

The claim is one compare-and-set UPDATE from ``open`` to ``claimed`` with the
token hash, the owner and the expiry in the WHERE clause. C1 runs twenty
claims of one proposal at once on separate sessions and asks for one winner,
on SQLite and on PostgreSQL (the module is in ``POSTGRES_MODULES``).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import action_proposals as proposals
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import ActionProposal
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

Maker = async_sessionmaker[AsyncSession]


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _make(maker: Maker, *, by: str = "casey", **kw: Any) -> tuple[int, str]:
    targets = [{"type": "investigation", "id": f"inv-{n}"} for n in range(3)]
    async with maker() as db:
        row, token = await proposals.create(
            db,
            source=kw.pop("source", "console"),
            created_by=by,
            action=kw.pop("action", None),
            params={"scope": "investigations"},
            targets=targets,
            sample=targets[:1],
            plans=[{"verb": "archive", "applies": 3}],
            **kw,
        )
        return int(row.id), token


async def _row(maker: Maker, proposal_id: int) -> ActionProposal:
    async with maker() as db:
        row = await proposals.get(db, proposal_id)
        assert row is not None
        return row


async def test_create_keeps_the_hash_of_the_token_and_the_ttl(maker: Maker) -> None:
    pid, token = await _make(maker)
    row = await _row(maker, pid)
    assert row.token_hash == proposals.token_hash(token)
    assert token not in (row.token_hash, str(row.params), str(row.targets))
    assert len(token) >= 40
    assert row.state == "open"
    assert row.target_count == 3
    assert row.digest == proposals.targets_digest(
        ["investigation|inv-0", "investigation|inv-1", "investigation|inv-2"]
    )
    assert row.expires_at - row.created_at == proposals.PROPOSAL_TTL
    assert timedelta(minutes=15) == proposals.PROPOSAL_TTL
    async with maker() as db:
        found = await proposals.by_token(db, token)
        assert found is not None and found.id == pid
        assert await proposals.by_token(db, "no-such-token") is None
        assert await proposals.by_token(db, "") is None


async def test_a_chat_proposal_names_its_thread(maker: Maker) -> None:
    pid, _token = await _make(
        maker,
        source="chat",
        action="bulk.archive",
        chat=proposals.ChatRef(surface="general", thread_ref="casey", message_id=12),
        request_text="Archive the investigations older than 30 days",
        target_count=40,
        digest="d" * 64,
    )
    row = await _row(maker, pid)
    assert (row.surface, row.thread_ref, row.message_id) == ("general", "casey", 12)
    assert row.target_count == 40
    assert row.digest == "d" * 64
    assert row.request_text == "Archive the investigations older than 30 days"


async def test_the_claim_names_each_refusal(maker: Maker) -> None:
    pid, token = await _make(maker)
    async with maker() as db:
        assert await proposals.claim(db, pid, "wrong-token", by="casey") == "bad_token"
        assert await proposals.claim(db, 424242, token, by="casey") == "bad_token"
        assert await proposals.claim(db, pid, token, by="someone-else") == "not_yours"
        assert await proposals.claim(db, pid, token, by="casey") == "ok"
        assert await proposals.claim(db, pid, token, by="casey") == "already_used"
    row = await _row(maker, pid)
    assert (row.state, row.claimed_by) == ("claimed", "casey")
    assert row.claimed_at is not None


async def test_an_expired_proposal_is_refused_and_marked(maker: Maker) -> None:
    pid, token = await _make(maker)
    created = (await _row(maker, pid)).created_at
    async with maker() as db:
        await db.execute(
            update(ActionProposal)
            .where(ActionProposal.id == pid)
            .values(expires_at=created - timedelta(seconds=1))
        )
        await db.commit()
    async with maker() as db:
        assert await proposals.claim(db, pid, token, by="casey") == "expired"
        assert await proposals.claim(db, pid, token, by="casey") == "expired"
    assert (await _row(maker, pid)).state == "expired"


async def test_reopen_after_a_failed_intent_record(maker: Maker) -> None:
    pid, token = await _make(maker)
    async with maker() as db:
        assert await proposals.claim(db, pid, token, by="casey") == "ok"
        await proposals.reopen(db, pid)
    row = await _row(maker, pid)
    assert (row.state, row.claimed_by, row.claimed_at) == ("open", None, None)
    async with maker() as db:
        assert await proposals.claim(db, pid, token, by="casey") == "ok"
        await proposals.finish(db, pid, state="done", result={"done": 3}, press_id=5)
        # A finished row does not open again.
        await proposals.reopen(db, pid)
    row = await _row(maker, pid)
    assert (row.state, row.result, row.press_id) == ("done", {"done": 3}, 5)
    with pytest.raises(ValueError):
        async with maker() as db:
            await proposals.finish(db, pid, state="open", result={}, press_id=None)


async def test_supersede_closes_the_open_cards_of_one_author_in_one_thread(maker: Maker) -> None:
    thread = proposals.ChatRef(surface="host", thread_ref="host:10.0.0.5")
    mine, _t1 = await _make(maker, source="chat", chat=thread)
    used, t2 = await _make(maker, source="chat", chat=thread)
    other_thread, _t3 = await _make(
        maker, source="chat", chat=proposals.ChatRef(surface="general", thread_ref="casey")
    )
    other_author, _t4 = await _make(maker, by="analyst-b", source="chat", chat=thread)
    async with maker() as db:
        assert await proposals.claim(db, used, t2, by="casey") == "ok"
        count = await proposals.supersede(
            db, created_by="casey", surface="host", thread_ref="host:10.0.0.5"
        )
    assert count == 1
    assert (await _row(maker, mine)).state == "superseded"
    assert (await _row(maker, used)).state == "claimed"
    assert (await _row(maker, other_thread)).state == "open"
    assert (await _row(maker, other_author)).state == "open"


async def test_twenty_claims_of_one_proposal_give_one_winner(maker: Maker) -> None:
    """C1: twenty presses at the same time, each on its own session."""
    pid, token = await _make(maker)

    async def press() -> str:
        async with maker() as db:
            return await proposals.claim(db, pid, token, by="casey")

    results = await asyncio.gather(*(press() for _ in range(20)))
    assert results.count("ok") == 1, results
    assert set(results) == {"ok", "already_used"}
    assert (await _row(maker, pid)).state == "claimed"


async def test_an_owner_name_over_64_characters_claims_its_own_row(maker: Maker) -> None:
    """A token named with 64 characters is the caller ``token:<name>``, 70 characters.

    The row holds the owner cut to 64 characters, and the claim compares
    the same form. The control: another owner is still refused.
    """
    long_by = "token:" + "n" * 64
    pid, token = await _make(maker, by=long_by)
    row = await _row(maker, pid)
    assert row.created_by == proposals.owner_key(long_by)
    async with maker() as db:
        assert await proposals.claim(db, pid, token, by="token:" + "m" * 64) == "not_yours"
        assert await proposals.claim(db, pid, token, by=long_by) == "ok"
    assert (await _row(maker, pid)).claimed_by == proposals.owner_key(long_by)
    thread = proposals.ChatRef(surface="general", thread_ref="t")
    card, _t = await _make(maker, by=long_by, source="chat", chat=thread)
    async with maker() as db:
        count = await proposals.supersede(db, created_by=long_by, surface="general", thread_ref="t")
    assert count == 1
    assert (await _row(maker, card)).state == "superseded"


async def test_a_claim_that_loses_to_a_press_that_reopens_does_not_expire_the_row(
    maker: Maker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Press A claims the row, its intent record fails, and A reopens the row.

    Press B lost the compare-and-set while A held the claim, and reads the
    row after the reopen. The row is open and not past its expiry, so B
    tries the claim again and wins. The row never reads ``expired``.
    """
    pid, token = await _make(maker)
    async with maker() as db:
        assert await proposals.claim(db, pid, token, by="casey") == "ok"  # press A
    real_get = proposals.get

    async def get_after_reopen(db: AsyncSession, proposal_id: int) -> ActionProposal | None:
        async with maker() as other:
            await proposals.reopen(other, proposal_id)  # press A gives the row back
        return await real_get(db, proposal_id)

    monkeypatch.setattr(proposals, "get", get_after_reopen)
    async with maker() as db:
        second = await proposals.claim(db, pid, token, by="casey")  # press B
    monkeypatch.setattr(proposals, "get", real_get)
    row = await _row(maker, pid)
    assert second == "ok"
    assert row.state == "claimed"
    assert row.expires_at > row.created_at


async def test_prune_drops_the_old_previews_and_empties_the_old_targets(maker: Maker) -> None:
    """Each preview of the console writes a row, so the table must not grow with no end.

    After :data:`proposals.PRUNE_AFTER` a console row that no press took is
    gone. Each other old row keeps its count, its sample and its result, and
    its frozen targets go. A row inside the horizon stays whole. The second
    prune changes nothing.
    """
    thread = proposals.ChatRef(surface="general", thread_ref="casey")
    old_open, _t1 = await _make(maker)
    old_expired, _t2 = await _make(maker)
    old_pressed, t3 = await _make(maker)
    old_chat, _t4 = await _make(maker, source="chat", chat=thread, action="bulk.archive")
    new_open, _t5 = await _make(maker)
    async with maker() as db:
        assert await proposals.claim(db, old_pressed, t3, by="casey") == "ok"
        await proposals.finish(db, old_pressed, state="done", result={"done": 3}, press_id=7)
        await db.execute(
            update(ActionProposal).where(ActionProposal.id == old_expired).values(state="expired")
        )
        old = proposals.utcnow() - proposals.PRUNE_AFTER - timedelta(minutes=1)
        await db.execute(
            update(ActionProposal)
            .where(ActionProposal.id.in_([old_open, old_expired, old_pressed, old_chat]))
            .values(created_at=old, expires_at=old + proposals.PROPOSAL_TTL)
        )
        await db.commit()
    async with maker() as db:
        assert await proposals.prune(db) == {"deleted": 2, "emptied": 2}
    async with maker() as db:
        assert await proposals.get(db, old_open) is None
        assert await proposals.get(db, old_expired) is None
    pressed = await _row(maker, old_pressed)
    assert (pressed.state, pressed.targets, pressed.target_count) == ("done", [], 3)
    assert pressed.result == {"done": 3}
    chat = await _row(maker, old_chat)
    assert (chat.state, chat.targets, chat.target_count) == ("open", [], 3)
    assert chat.sample == [{"type": "investigation", "id": "inv-0"}]
    fresh = await _row(maker, new_open)
    assert len(fresh.targets) == 3
    async with maker() as db:
        assert await proposals.prune(db) == {"deleted": 0, "emptied": 0}
