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
from unittest.mock import AsyncMock, patch

from soc_ai.config import Settings
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import autotriage as at

from tests.test_rule_decision_api import _client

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


def test_the_status_names_the_cap_of_one_sweep(settings_kratos: Settings) -> None:
    """The confirm named no cap, so 25 of 60 alerts read as a fault (panel 1.6.2, M3)."""
    for client in _client(settings_kratos.model_copy(update={"auto_triage_max_targets": 7})):
        assert client.get("/api/v1/auto-triage").json()["max_targets"] == 7


async def test_a_batch_that_plans_holds_the_finish_of_the_last_batch() -> None:
    """The console reads an active batch with a finish as a batch in planning.

    A plan that crashes leaves the same finish, so the console gives no result
    (panel 1.6.2, M3). A start of the batch clears the finish.
    """
    from soc_ai.api.webui.routes_autotriage import _at_status

    finish = "2026-12-25T09:00:00+00:00"
    state = _state()
    status = at.get_status(state)
    status.total = status.hunted = 25
    status.finished_at = finish
    seen: list[Any] = []

    async def crash(*_a: Any, **_k: Any) -> Any:
        seen.append(_at_status(status))
        raise RuntimeError("the plan crashed")

    with (
        patch.object(at, "plan_targets", crash),
        patch.object(at, "config_severity_band", lambda _settings: ("high",)),
    ):
        assert await at.start_config_sweep(state, started_by="test") == 0
    seen.append(_at_status(status))
    assert [(s.active, s.finished_at, s.last_finished_at) for s in seen] == [
        (True, finish, finish),
        (False, finish, finish),
    ]
    status.reset(active=True, total=4, skipped=0)
    started = _at_status(status)
    assert (started.finished_at, started.last_finished_at) == (None, finish)


async def test_the_status_names_the_batch_that_its_counts_belong_to() -> None:
    """A later batch with an empty plan replaces the counts and the finish.

    The console then gave the counts of the later batch as the result of the
    sweep of the analyst (panel 1.6.2, M3). The id tells the batches apart.
    """
    from soc_ai.api.webui.routes_autotriage import _at_status

    state = _state()
    status = at.get_status(state)
    assert _at_status(status).batch_id is None

    status.reset(active=True, total=25, skipped=0)
    own = _at_status(status).batch_id
    assert own
    status.hunted = 25
    status.active = False
    status.finished_at = "2026-12-25T09:00:00+00:00"
    assert _at_status(status).batch_id == own

    seen: list[str | None] = []

    async def empty(*_a: Any, **_k: Any) -> Any:
        # The plan reads the alerts, and the counts are still those of the last batch.
        seen.append(_at_status(status).batch_id)
        return [], 25, []

    with (
        patch.object(at, "plan_targets", empty),
        patch.object(at, "plan_oracle_retries", AsyncMock(return_value=[])),
        patch.object(at, "config_severity_band", lambda _settings: ("high",)),
    ):
        assert await at.start_config_sweep(state, started_by="test") == 0
    later = _at_status(status)
    assert seen == [own]
    assert (later.active, later.total, later.hunted, later.skipped) == (False, 0, 0, 25)
    assert later.finished_at
    assert later.batch_id
    assert later.batch_id != own

    # A start of soc-ai cannot give the id of an earlier batch again.
    restarted = at.AutoTriageStatus()
    restarted.reset(active=True, total=25, skipped=0)
    assert restarted.batch_id not in (own, later.batch_id)
