"""A progress write that races the answer of its turn keeps the answer whole.

``set_progress`` reads the pending row and then writes its meta. When the
answer of the turn commits between that read and that write, a plain write of
the row replaced the meta of the answer: the tools and the cards of the
proposals were gone, and the row stayed ``done`` (review 2026-12-15). The write
is now one UPDATE on the condition that the row is still ``pending``.

The tests force the order: the read of ``set_progress``, then the answer in its
own session, then the write. They run on SQLite and on PostgreSQL.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import chat as chat_svc
from soc_ai.store import general_chat as gc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

pytestmark = pytest.mark.postgres

ANSWER_META: dict[str, Any] = {
    "tools": ["t_soc_list", "propose_bulk"],
    "action_proposals": [{"id": 1, "token": "T", "by": "alice"}],
}


async def _maker(settings: Settings) -> Any:
    engine = make_engine(settings)
    await run_migrations(engine)
    return engine, make_sessionmaker(engine)


def _answer_after_read(db: Any, answer: Any) -> None:
    """Make the next ``db.get`` commit the answer in another session after its read."""
    real_get = db.get

    async def get_then_answer(*args: Any, **kwargs: Any) -> Any:
        row = await real_get(*args, **kwargs)
        await answer()
        return row

    db.get = get_then_answer


async def test_a_general_chat_progress_write_after_the_answer_keeps_its_meta(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _maker(settings_kratos)
    async with maker() as db:
        await gc_svc.add_user_message(db, "alice", "Archive it", author="alice")
        pending = await gc_svc.create_pending_assistant(db, "alice")

    async def answer() -> None:
        async with maker() as other:
            await gc_svc.finish_assistant(other, pending.id, content="Done.", meta=ANSWER_META)

    async with maker() as db:
        _answer_after_read(db, answer)
        await gc_svc.set_progress(db, pending.id, ["t_soc_list", "propose_bulk"])
    async with maker() as db:
        row = await gc_svc.get_message(db, pending.id)
    assert row is not None
    assert (row.status, row.content) == ("done", "Done.")
    assert row.meta == ANSWER_META
    await engine.dispose()


async def test_an_investigation_chat_progress_write_after_the_answer_keeps_its_meta(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _maker(settings_kratos)
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id="a-1", started_by="seed")
        await chat_svc.add_user_message(db, inv.id, "Archive it", author="alice")
        pending = await chat_svc.create_pending_assistant(db, inv.id)

    async def answer() -> None:
        async with maker() as other:
            await chat_svc.finish_assistant(other, pending.id, content="Done.", meta=ANSWER_META)

    async with maker() as db:
        _answer_after_read(db, answer)
        await chat_svc.set_progress(db, pending.id, ["t_soc_list", "propose_bulk"])
    async with maker() as db:
        row = await chat_svc.get_message(db, pending.id)
    assert row is not None
    assert (row.status, row.content) == ("done", "Done.")
    assert row.meta == ANSWER_META
    await engine.dispose()


async def test_a_progress_write_on_a_pending_row_still_lands(settings_kratos: Settings) -> None:
    """The control: with no answer between the read and the write, the progress lands."""
    engine, maker = await _maker(settings_kratos)
    async with maker() as db:
        pending = await gc_svc.create_pending_assistant(db, "alice")
        await gc_svc.set_progress(db, pending.id, ["t_soc_list"])
    async with maker() as db:
        row = await gc_svc.get_message(db, pending.id)
    assert row is not None
    assert row.status == "pending"
    assert row.meta == {"progress_tools": ["t_soc_list"]}
    await engine.dispose()
