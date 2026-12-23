"""The plan of a sweep counts the alerts and the pairs that it left out (review 3, Q11).

Review 3, Q11: one rule fired on 60 machines. The plan read the newest 20
events of the rule and planned 20 targets, with no count of the other 40
machines. The cap ``auto_triage_max_targets`` also cut targets with no
count. The status now states both counts, and the status route sends them.

This is the small part of Q11. The plan still reads the newest 20 events of
each rule. The data is synthetic: placeholder ids and machine names.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from soc_ai.webui import alerts_query as aq
from soc_ai.webui import autotriage as at

_RULE = "Sigma test rule"


def _events(n: int) -> list[aq.AlertEvent]:
    return [
        aq.AlertEvent(
            es_id=f"ev{i:03d}",
            timestamp="2026-12-21T10:00:00Z",
            src="",
            dst="",
            severity="medium",
            host=f"wks-{i:03d}",
            kind="sigma",
        )
        for i in range(n)
    ]


def _state(max_targets: int = 0) -> Any:
    settings = SimpleNamespace(
        auto_triage_max_targets=max_targets,
        auto_triage_retry_limit=2,
        auto_triage_inheritance_enabled=True,
        webui_inherit_window_days=7,
        auto_ack_fp_enabled=False,
    )
    return SimpleNamespace(settings=settings, elastic=None, db_sessionmaker=None)


async def _plan(state: Any, count: int) -> list[at.Target]:
    events = _events(count)

    async def groups(*_a: Any, severity: str | None = None, **_k: Any) -> Any:
        found = (
            [
                aq.AlertGroup(
                    rule_name=_RULE,
                    count=count,
                    severity="medium",
                    latest_ts="t",
                    latest_id="ev000",
                    kind="sigma",
                )
            ]
            if severity == "medium"
            else []
        )
        return SimpleNamespace(groups=found)

    async def group_events(*_a: Any, size: int = 20, **_k: Any) -> list[aq.AlertEvent]:
        return events[:size]

    async def no_coverage(_state: Any, _clusters: Any) -> Any:
        return {}, set(), {}, {}

    with (
        patch.object(at.aq, "fetch_groups", groups),
        patch.object(at.aq, "fetch_group_events", group_events),
        patch.object(at, "_coverage_maps", no_coverage),
    ):
        targets, _skipped, _acks = await at.plan_targets(
            state, time_range="24h", oql=None, severities=("high", "medium", "low")
        )
    return targets


async def test_the_plan_counts_the_alerts_past_the_newest_twenty() -> None:
    state = _state()
    targets = await _plan(state, 60)
    assert len(targets) == 20
    status = at.get_status(state)
    assert status.events_not_read == 40
    assert status.pairs_over_cap == 0


async def test_the_plan_counts_the_pairs_that_the_cap_cut() -> None:
    state = _state(max_targets=5)
    targets = await _plan(state, 12)
    assert len(targets) == 5
    status = at.get_status(state)
    assert status.events_not_read == 0
    assert status.pairs_over_cap == 7


async def test_control_a_rule_read_whole_leaves_nothing_out() -> None:
    state = _state()
    await _plan(state, 12)
    status = at.get_status(state)
    assert (status.events_not_read, status.pairs_over_cap) == (0, 0)


def test_the_status_route_sends_the_counts() -> None:
    from soc_ai.api.webui.routes_autotriage import _at_status

    status = at.AutoTriageStatus()
    status.events_not_read = 40
    status.pairs_over_cap = 3
    out = _at_status(status)
    assert (out.events_not_read, out.pairs_over_cap) == (40, 3)
