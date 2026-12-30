"""The texts for the model take the verdict of a person on a failed investigation (X-03).

Each text named the older verdict, or no verdict, where the analyst had set one
on an investigation that failed. Each test states the same facts on a complete
investigation as its control. A verdict that the model left on a failed
investigation still counts nowhere.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest
import pytest_asyncio
from soc_ai.config import Settings
from soc_ai.hunting import earlier
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from soc_ai.webui import runbook_promotion as promo

from tests.test_hunt_earlier import _OBJECTIVE, _f, _lead, _now, _promote, _run, _store

# Each reader selects a JSON condition as a column, so the second dialect runs it too.
pytestmark = pytest.mark.postgres

_RULE = "ET TEST rule"
_TITLE = "Webshell upload to the web app"
_BOTH = pytest.mark.parametrize("status", ["complete", "error"])


@pytest_asyncio.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Any]:
    engine, made = await _store(settings_kratos)
    yield made
    await engine.dispose()


async def _seed(
    maker: Any,
    status: str,
    *,
    person: str | None = "true_positive",
    hours: float = 1,
    verdict: str | None = None,
    **columns: Any,
) -> str:
    """One investigation with ``status``. ``person`` is the verdict that an analyst set."""
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id="ev-1", started_by="t", rule_name=_RULE)
        await inv_svc.finalize(db, inv.id, status=status, verdict=verdict)
        if person is not None:
            await inv_svc.resolve(
                db,
                inv.id,
                verdict=person,
                confidence=1.0,
                rationale="The analyst read the payload.",
                recommended_actions=None,
                resolved_by="analyst1",
                resolved_via="manual",
            )
        row = await db.get(Investigation, inv.id)
        row.created_at = _now() - timedelta(hours=hours)
        for name, value in columns.items():
            setattr(row, name, value)
        await db.commit()
        return str(inv.id)


def _of_finding(hunt_id: str = "H1") -> dict[str, Any]:
    subject = {"type": "hunt", "hunt_id": hunt_id}
    return {"kind": "hunt", "hunt_id": hunt_id, "finding_ordinal": 0, "subject_json": subject}


async def _counts(maker: Any) -> dict[str, int]:
    async with maker() as db:
        return await inv_svc.verdict_counts_since(db, _now() - timedelta(days=1))


# ── The verdict counts of the general chat ──────────────────────────────────


@_BOTH
async def test_the_verdict_counts_of_the_chat_hold_the_verdict_of_the_analyst(
    maker: Any, status: str
) -> None:
    await _seed(maker, "complete", person=None, verdict="false_positive", hours=3)
    await _seed(maker, status)
    assert await _counts(maker) == {"false_positive": 1, "true_positive": 1}


async def test_the_verdict_that_the_model_left_on_a_failed_one_counts_nowhere(maker: Any) -> None:
    """NEGATIVE CONTROL. No person set this verdict, in any of the readers."""
    run = await _seed(maker, "error", person=None, verdict="true_positive", **_of_finding())
    old, new = await _lead(maker, "srv-a"), await _lead(maker, "srv-a")
    await _promote(maker, old, [run], at=_now() - timedelta(hours=1))

    assert await _counts(maker) == {}
    block = await earlier.earlier_for_lead(maker, new)
    assert block is not None
    assert f'Investigation "{_RULE}": no verdict.' in block.text
    async with maker() as db:
        assert await inv_svc.confirmed_finding_runs(db) == []
        (live,) = (await inv_svc.latest_finding_runs(db, [("H1", 0)])).values()
        assert not live.answers
        assert await promo.promotable_rules(db, min_investigations=1) == []


# ── The earlier conclusions of a hunt ───────────────────────────────────────


@_BOTH
async def test_the_hunt_of_a_new_lead_reads_the_verdict_of_the_analyst(
    maker: Any, status: str
) -> None:
    run = await _seed(maker, status)
    old, new = await _lead(maker, "srv-a"), await _lead(maker, "srv-a")
    await _promote(maker, old, [run], at=_now() - timedelta(hours=1))
    block = await earlier.earlier_for_lead(maker, new)
    assert block is not None
    assert f'Investigation "{_RULE}": true positive at 1.00.' in block.text


def _links(run: str) -> dict[str, dict[str, Any]]:
    entry = hunt_svc.plan_entry(hunt_svc.LINK_ENDED, investigation_id=run, origin="opened")
    return {"0": entry}


@_BOTH
async def test_a_scheduled_hunt_reads_the_verdict_of_the_analyst_on_its_earlier_finding(
    maker: Any, status: str
) -> None:
    run = await _seed(maker, status, person="false_positive")
    at = _now() - timedelta(days=1)
    await _run(maker, at=at, findings=[_f(_TITLE)], links=_links(run))
    block = await earlier.earlier_for_objective(maker, _OBJECTIVE, now=_now())
    assert block is not None
    assert "Investigation: false positive at 1.00." in block.text


@pytest.mark.parametrize("left", [None, "needs_more_info"], ids=["no verdict", "of the model"])
@_BOTH
async def test_a_later_failed_investigation_hides_no_verdict_of_the_analyst(
    maker: Any, status: str, left: str | None
) -> None:
    """The hunt page names the verdict of the analyst, so the next hunt reads the same one."""
    older = await _seed(maker, status, hours=3, **_of_finding())
    newer = await _seed(maker, "error", person=None, verdict=left, **_of_finding())
    at = _now() - timedelta(days=1)
    await _run(maker, at=at, findings=[_f(_TITLE)], links=_links(newer))
    block = await earlier.earlier_for_objective(maker, _OBJECTIVE, now=_now())
    assert block is not None
    assert "Investigation: true positive at 1.00." in block.text
    assert block.refs["investigations"] == [older]
    async with maker() as db:
        (live,) = (await inv_svc.latest_finding_runs(db, [("H1", 0)])).values()
        assert (live.id, live.answers) == (older, True)
        assert [r.id for r in await inv_svc.confirmed_finding_runs(db)] == [older]


@pytest.mark.parametrize("own", [True, False], ids=["own investigation", "reused investigation"])
@_BOTH
async def test_the_window_of_a_scheduled_hunt_holds_the_finding_that_the_analyst_confirmed(
    maker: Any, status: str, own: bool
) -> None:
    run = await _seed(maker, status)
    at = _now() - timedelta(hours=2)
    hunt = await _run(
        maker, at=at, objective="Another objective", findings=[_f(_TITLE)], links=_links(run)
    )
    if own:
        async with maker() as db:
            row = await db.get(Investigation, run)
            for name, value in _of_finding(hunt).items():
                setattr(row, name, value)
            await db.commit()
    block = await earlier.earlier_for_objective(
        maker, "Hunt the web tier over the last 72 hours", now=_now()
    )
    assert block is not None
    assert f'Finding "{_TITLE}".' in block.text
    assert "Investigation: true positive at 1.00." in block.text
    assert [c.phrase for c in block.confirmed if _TITLE in c.phrase]


# ── The findings that restate or reuse ──────────────────────────────────────


@_BOTH
async def test_a_finding_can_restate_the_one_that_the_analyst_confirmed(
    maker: Any, status: str
) -> None:
    run = await _seed(maker, status, **_of_finding())
    async with maker() as db:
        assert [r.id for r in await inv_svc.confirmed_finding_runs(db)] == [run]
        assert (await inv_svc.latest_finding_runs(db, [("H1", 0)]))[("H1", 0)].answers


async def test_a_new_investigation_replaces_the_verdict_of_the_analyst(maker: Any) -> None:
    """NEGATIVE CONTROL. One in progress, and one that is complete, replace it as before."""
    await _seed(maker, "error", hours=3, **_of_finding())
    newer = await _seed(maker, "complete", person=None, verdict="false_positive", **_of_finding())
    async with maker() as db:
        for status in ("complete", "running"):
            (await db.get(Investigation, newer)).status = status
            await db.commit()
            (live,) = (await inv_svc.latest_finding_runs(db, [("H1", 0)])).values()
            assert (live.id, live.answers) == (newer, False)
            assert await inv_svc.confirmed_finding_runs(db) == []


@pytest.mark.parametrize(
    ("status", "person", "found"),
    [
        ("complete", "false_positive", True),
        ("error", "false_positive", True),
        ("error", None, False),
    ],
)
async def test_a_hunt_reuses_the_investigation_that_the_analyst_settled(
    maker: Any, status: str, person: str | None, found: bool
) -> None:
    subject = {inv_svc.SUBJECT_FINGERPRINT_KEY: "f" * 32}
    run = await _seed(maker, status, person=person, verdict="false_positive", subject_json=subject)
    async with maker() as db:
        same = await inv_svc.reusable_for_subject(db, alert_id=None, fingerprint="f" * 32)
        assert (same.id if same is not None else None) == (run if found else None)


# ── The draft of a runbook ──────────────────────────────────────────────────


@_BOTH
async def test_the_draft_of_a_runbook_reads_the_verdict_of_the_analyst(
    maker: Any, status: str
) -> None:
    ends = {"src_ip": "10.20.50.41", "dest_ip": "10.20.50.42"}
    await _seed(maker, "complete", person=None, verdict="false_positive", hours=3, **ends)
    newer = await _seed(maker, status, **ends)
    async with maker() as db:
        (rule,) = await promo.promotable_rules(db, min_investigations=2)
        assert (rule["true_positive"], rule["false_positive"]) == (1, 1)
        assert rule["newest_id"] == newer
        history = await promo._completed_non_fallback(db, _RULE, cap=10)
        prompt = promo._compose_prompt(_RULE, history, [], {})
    assert "1 false_positive, 1 true_positive" in prompt
    assert "The analyst read the payload." in prompt
