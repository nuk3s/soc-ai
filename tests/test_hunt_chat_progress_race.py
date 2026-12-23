"""A hunt chat progress write that races the answer keeps the answer whole.

``set_progress`` reads the pending event and then writes its payload. When
the answer of the turn committed between the read and the write, the stale
payload put the answered event back to pending with no content (review
2026-12-15). The write is one UPDATE on the condition that the event is
still pending. The test runs on SQLite and on PostgreSQL.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

pytestmark = pytest.mark.postgres

META: dict[str, Any] = {
    "tools": ["propose_bulk"],
    "action_proposals": [{"id": 1, "token": "T", "by": "alice"}],
}


async def test_a_hunt_progress_write_after_the_answer_keeps_the_answer(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    async with maker() as db:
        hunt = await hunt_svc.create(db, objective="x", started_by="admin")
        await db.commit()
        await hunt_svc.add_chat_user_message(db, hunt.id, "Archive it")
        pending = await hunt_svc.create_pending_chat_assistant(db, hunt.id)

    async with maker() as db:
        real_get = db.get

        async def get_then_answer(*args: Any, **kwargs: Any) -> Any:
            # The read of the progress write, then the answer in its own session.
            row = await real_get(*args, **kwargs)
            async with maker() as other:
                await hunt_svc.finish_chat_assistant(other, pending.id, content="Done.", meta=META)
            return row

        db.get = get_then_answer  # type: ignore[method-assign]
        await hunt_svc.set_progress(db, pending.id, ["propose_bulk"])
    async with maker() as db:
        events = await hunt_svc.list_chat_messages(db, hunt.id)
    payload = next(e.payload for e in events if e.id == pending.id)
    assert (payload["status"], payload["content"]) == ("done", "Done.")
    assert payload["meta"] == META
    # The control: a pending event takes the progress.
    async with maker() as db:
        second = await hunt_svc.create_pending_chat_assistant(db, hunt.id)
        await hunt_svc.set_progress(db, second.id, ["t_soc_list"])
    async with maker() as db:
        events = await hunt_svc.list_chat_messages(db, hunt.id)
    assert next(e.payload for e in events if e.id == second.id)["meta"] == {
        "progress_tools": ["t_soc_list"]
    }
    await engine.dispose()
