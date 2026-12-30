"""The two rules of the primary investigation agree for each state (X-03, decision E-26).

``superseded_sql`` decides each queue and each count. ``_primary_run_ids``
decides the investigation page and the Investigations list. The tests put each
group of one, two and three investigations in the store, over every state, and
compare the two rules with each other and with a plain statement of the rule.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from itertools import product
from typing import Any

import pytest
from soc_ai.api.webui.routes_investigations import _primary_run_ids, superseding_run_ids
from soc_ai.config import Settings
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation
from sqlalchemy import insert, select

# The JSON path renders in another way on PostgreSQL (tests/conftest.py).
pytestmark = pytest.mark.postgres

_BASE = datetime(2026, 12, 1, 8, 0, 0)
_HUNT = "01HUNTPARITY00000000000000"


def _by(via: str) -> dict[str, Any]:
    return {"resolution": {"resolved_via": via, "resolved_by": "analyst1"}}


_FALLBACK = {"resolution": {"provenance": "pipeline_fallback"}}

# Each state: the columns of the row, and whether an investigation in it stands.
_STATES: dict[str, tuple[dict[str, Any], bool]] = {
    "complete": ({"status": "complete", "verdict": "needs_more_info", "report": {}}, True),
    "complete, person": (
        {"status": "complete", "verdict": "false_positive", "report": _by("manual")},
        True,
    ),
    "in progress": ({"status": "running"}, True),
    "failed": ({"status": "error"}, False),
    "failed, model": (
        {"status": "error", "verdict": "false_positive", "report": {"verdict": "false_positive"}},
        False,
    ),
    "failed, pipeline error": (
        {"status": "error", "verdict": "needs_more_info", "report": _FALLBACK, "is_fallback": True},
        False,
    ),
    "failed, manual": (
        {"status": "error", "verdict": "false_positive", "report": _by("manual")},
        True,
    ),
    "failed, chat": (
        {"status": "interrupted", "verdict": "needs_more_info", "report": _by("chat")},
        True,
    ),
    "cancelled": ({"status": "cancelled", "report": {"resolution": None}}, False),
    "cancelled, manual": (
        {"status": "cancelled", "verdict": "true_positive", "report": _by("manual")},
        True,
    ),
}

_GROUPS = [g for n in (1, 2, 3) for g in product(_STATES, repeat=n)]


def _expected(group: tuple[str, ...]) -> int:
    """The position of the primary investigation of the group, the oldest at 0."""
    standing = [i for i, state in enumerate(group) if _STATES[state][1]]
    return max(standing) if standing else len(group) - 1


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Any]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


def _rows(*, finding: bool) -> list[dict[str, Any]]:
    """Each group of :data:`_GROUPS`, on one alert each, or on one hunt finding each."""
    rows: list[dict[str, Any]] = []
    for number, group in enumerate(_GROUPS):
        for place, state in enumerate(group):
            row: dict[str, Any] = {
                "id": f"{number:05d}-{place}",
                "alert_es_id": "doc-anchor" if finding else f"alert-{number:05d}",
                "kind": "hunt" if finding else "suricata",
                "started_by": "analyst1",
                "verdict": None,
                "report": None,
                "is_fallback": None,
                "hunt_id": _HUNT if finding else None,
                "finding_ordinal": number if finding else None,
                "subject_json": {"type": "hunt", "hunt_id": _HUNT} if finding else None,
                "created_at": _BASE + timedelta(minutes=place),
            }
            rows.append(row | _STATES[state][0])
    return rows


@pytest.mark.parametrize("finding", [False, True], ids=["alert", "hunt finding"])
async def test_the_sql_rule_and_its_python_twin_agree_for_each_state(
    maker: Any, finding: bool
) -> None:
    async with maker() as db:
        await db.execute(insert(Investigation), _rows(finding=finding))
        await db.commit()
        replaced = set(await db.scalars(select(Investigation.id).where(inv_svc.superseded_sql())))
        every = list((await db.scalars(select(Investigation))).all())
        if finding:
            groups = [(_HUNT, number) for number in range(len(_GROUPS))]
            by_group = await inv_svc.runs_for_findings(db, groups)
            refs = [ref for runs in by_group.values() for ref in runs]
        else:
            alerts = [f"alert-{number:05d}" for number in range(len(_GROUPS))]
            refs = await inv_svc.runs_for_alerts(db, alerts)
        newer = await superseding_run_ids(db, every)
    primary = _primary_run_ids(refs)

    wrong: list[tuple[tuple[str, ...], str, set[str], set[str]]] = []
    for number, group in enumerate(_GROUPS):
        ids = {f"{number:05d}-{place}" for place in range(len(group))}
        stands = f"{number:05d}-{_expected(group)}"
        by_sql, by_python = ids - replaced, ids & primary
        if by_sql != {stands} or by_python != {stands}:
            wrong.append((group, stands, by_sql, by_python))
        # The page names the primary investigation on each older one, and on no newer one.
        assert {i: newer[i] for i in ids if i in newer} == {
            i: max(by_python) for i in ids if i < max(by_python)
        }, group
    assert len(refs) == len(every) == 10 + 2 * 100 + 3 * 1000
    assert not wrong, f"{len(wrong)} of {len(_GROUPS)} groups, first: {wrong[:4]}"


def _expected_on_the_hunt_page(group: tuple[str, ...]) -> int | None:
    """The position that the finding card reads, or None when no investigation can stand.

    The primary investigation, with one exception (HHC-20): a newer failed one
    that holds a verdict of the model answers, unless a person set the
    verdict of the primary one.
    """
    judged = [i for i, state in enumerate(group) if state == "failed, model"]
    standing = [i for i, state in enumerate(group) if _STATES[state][1]]
    if not standing:
        return max(judged) if judged else None
    primary = max(standing)
    by_person = "resolution" in (_STATES[group[primary]][0].get("report") or {})
    return primary if by_person else max([primary, *judged])


async def test_the_hunt_page_never_drops_the_verdict_of_a_person_that_the_rule_keeps(
    maker: Any,
) -> None:
    async with maker() as db:
        await db.execute(insert(Investigation), _rows(finding=True))
        await db.commit()
        found = await hunt_svc.standing_runs(db, {(_HUNT, n) for n in range(len(_GROUPS))})
        replaced = set(await db.scalars(select(Investigation.id).where(inv_svc.superseded_sql())))
    wrong: list[tuple[tuple[str, ...], int | None, str | None]] = []
    for number, group in enumerate(_GROUPS):
        expected = _expected_on_the_hunt_page(group)
        run = found.get((_HUNT, number))
        if (int(run.id[-1]) if run is not None else None) != expected:
            wrong.append((group, expected, run.id if run is not None else None))
        # The verdict of a person that the shared rule keeps stands on both.
        kept = f"{number:05d}-{_expected(group)}"
        if "manual" in group[_expected(group)] or "chat" in group[_expected(group)]:
            assert kept not in replaced
            assert run is not None and run.id == kept, group
    assert not wrong, f"{len(wrong)} of {len(_GROUPS)} groups, first: {wrong[:4]}"


async def test_the_ref_of_a_row_in_hand_reads_the_same_fact_as_the_store(maker: Any) -> None:
    """The list merges a row that it holds with the refs of the store."""
    rows = [r for r in _rows(finding=False) if r["id"].endswith("-0")][: len(_STATES)]
    async with maker() as db:
        await db.execute(insert(Investigation), rows)
        await db.commit()
        refs = {
            r.id: r.analyst_set
            for r in await inv_svc.runs_for_alerts(db, [r["alert_es_id"] for r in rows])
        }
        held = {
            inv.id: inv_svc.failed_with_analyst_verdict(inv)
            for inv in (await db.scalars(select(Investigation))).all()
        }
    assert refs == held
    assert sum(refs.values()) == 3
