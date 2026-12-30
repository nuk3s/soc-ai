"""The persons and the machine keys of a Needs you row (decision P-09, item 8).

A colleague owned an alert group or changed a verdict, and the row named no
person. Each machine chip opened the investigation, because the row held no key
of the machine page. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui import routes_meta
from soc_ai.config import Settings
from soc_ai.store import assignments as assign_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import AlertAssignment
from sqlalchemy import update

from tests.test_campaign_facts import LEASED, OUTSIDE, seed_hosts, seed_run
from tests.test_needs_you_items_facts import _by_id, _do, _escalate, _items
from tests.test_rule_decision_api import _client

_RULE = "ET TEST Internal Host Sweep"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with patch(
        "soc_ai.webui.alerts_query.fetch_groups", AsyncMock(side_effect=RuntimeError("no grid"))
    ):
        yield from _client(settings_kratos)


def _near_now(value: str | None) -> bool:
    assert value is not None
    return abs(datetime.now(UTC) - datetime.fromisoformat(value)) < timedelta(minutes=5)


def _seed(client: TestClient, *verdicts: str) -> str:
    """One waiting investigation, with one override to each of ``verdicts``."""

    async def work(db: Any) -> str:
        await seed_hosts(db)
        # An action waits, so the row stays after the verdict of the person.
        run = await seed_run(
            db,
            "alert-p1",
            src=LEASED,
            dst=OUTSIDE,
            rule=_RULE,
            verdict="needs_more_info",
            report={"recommended_actions": _escalate("alert-p1")},
        )
        for n, to in enumerate(verdicts):
            await inv_svc.resolve(
                db,
                run,
                verdict=to,
                confidence=1.0,
                rationale=f"Verdict set by analyst{n + 1}: ws-13 is not a scanner.",
                recommended_actions=None,
                resolved_by=f"analyst{n + 1}",
                resolved_via="manual",
            )
        return run

    run: str = _do(client, work)
    return run


def test_a_row_names_the_owner_of_its_alert_group(client: TestClient) -> None:
    run = _seed(client)
    row = _by_id(_items(client))[run]
    # NEGATIVE CONTROL: no mark, no owner.
    assert (row["owner"], row["ownerSince"], row["verdictChange"]) == (None, None, None)
    _do(client, lambda db: assign_svc.set_assignment(db, _RULE, "analyst2"))
    row = _by_id(_items(client))[run]
    assert row["owner"] == "analyst2"
    assert _near_now(row["ownerSince"])


@pytest.mark.parametrize("state", ["in_review", "done"])
def test_a_change_of_the_triage_state_keeps_the_time_of_the_owner(
    client: TestClient, state: str
) -> None:
    """The time is the time of the take, also when a colleague sets the state."""
    run = _seed(client)
    taken = datetime.now(UTC).replace(tzinfo=None, microsecond=0) - timedelta(hours=5)

    async def work(db: Any) -> None:
        await assign_svc.set_assignment(db, _RULE, "analyst2")
        await db.execute(update(AlertAssignment).values(assigned_at=taken))
        await db.commit()
        assert await assign_svc.set_state(db, _RULE, state, "analyst1")

    _do(client, work)
    row = _by_id(_items(client))[run]
    assert row["owner"] == "analyst2"
    since = datetime.fromisoformat(row["ownerSince"])
    assert since.replace(tzinfo=None) == taken


def test_a_row_names_the_person_who_changed_the_verdict(client: TestClient) -> None:
    run = _seed(client, "true_positive")
    change = _by_id(_items(client))[run]["verdictChange"]
    assert _near_now(change.pop("at"))
    assert change == {
        "by": "analyst1",
        "fromVerdict": "needs_more_info",
        "toVerdict": "true_positive",
        "reason": "ws-13 is not a scanner.",
    }


def test_a_later_entry_with_the_same_verdict_is_no_change(client: TestClient) -> None:
    """The store keeps the reason of the newest entry only, so the reason is unknown."""
    run = _seed(client, "true_positive", "true_positive")
    change = _by_id(_items(client))[run]["verdictChange"]
    assert (change["by"], change["reason"]) == ("analyst1", None)


def _run(**over: Any) -> SimpleNamespace:
    resolution = {
        "original_verdict": "false_positive",
        "resolved_via": "manual",
        "resolved_by": "analyst1",
        "resolved_at": datetime.now(UTC).replace(tzinfo=None).isoformat(),
    }
    base = {
        "verdict": "true_positive",
        "rationale": "Verdict set by analyst1.",
        "report": {"resolution": resolution | over},
    }
    return SimpleNamespace(**base)


def test_a_change_with_no_reason_states_none() -> None:
    change = ny_facts.verdict_change(_run())
    assert change is not None
    assert (change.by, change.reason) == ("analyst1", None)


def test_a_pipeline_error_is_no_change_by_a_person() -> None:
    """NEGATIVE CONTROL."""
    assert ny_facts.verdict_change(_run(resolved_via=None, provenance="pipeline_fallback")) is None
    assert ny_facts.verdict_change(SimpleNamespace(report=None, verdict="true_positive")) is None


def test_a_machine_chip_holds_the_key_of_its_machine(client: TestClient) -> None:
    run = _seed(client)
    inside, outside = _by_id(_items(client))[run]["machines"]
    assert inside["address"] == LEASED
    assert inside["machineKey"]
    assert client.get(f"/api/v1/hosts/{inside['machineKey']}").status_code == 200
    # NEGATIVE CONTROL: the Hosts data holds no machine for the outside address.
    assert (outside["address"], outside["machineKey"]) == (OUTSIDE, None)


def test_the_machines_of_a_campaign_hold_their_keys() -> None:
    def party(name: str) -> SimpleNamespace:
        return SimpleNamespace(name=name, address=None, machine_key=f"name:{name}")

    row = SimpleNamespace(actors=(party("ws-1"),), targets=(party("srv-1"),), targets_more=0)
    new = SimpleNamespace(
        actors=(SimpleNamespace(name="srv-1", address=None, key="name:srv-1"),), targets=()
    )
    machines, _more, _directed = routes_meta._campaign_machines(row, new)
    # The machine of the new investigation and the target are one machine.
    assert [m.machineKey for m in machines or []] == ["name:srv-1", "name:ws-1"]


def test_every_row_states_a_short_reason(client: TestClient) -> None:
    from tests.test_needs_you_count import _seed_lead

    _seed(client)
    _seed_lead(client)
    items = _items(client, groups=ny_facts.UntriagedGroups(2))["items"]
    assert {i["type"] for i in items} == {"investigation", "lead", "alerts"}
    for item in items:
        assert item["reasonShort"][-1:] in (".", "?", "!"), item
        assert " cites " not in item["reasonShort"]
        assert item["reasonShortLabel"] in ("why", "open")


def test_an_override_with_no_reason_keeps_the_sentence_of_soc_ai_whole(client: TestClient) -> None:
    """The row states who set the verdict and repeats the sentence at each length (P-08)."""
    summary = f"The host {LEASED} opened a session {'and sent data ' * 20}today."

    async def work(db: Any) -> str:
        await seed_hosts(db)
        run = await seed_run(
            db,
            "alert-p2",
            src=LEASED,
            dst=OUTSIDE,
            rule=_RULE,
            verdict="needs_more_info",
            report={"summary": summary, "recommended_actions": _escalate("alert-p2")},
        )
        return str(run)

    run: str = _do(client, work)
    res = client.post(f"/api/v1/investigations/{run}/override", json={"verdict": "true_positive"})
    assert res.status_code == 200, res.text
    row = _by_id(_items(client))[run]
    name = row["verdictChange"]["by"]
    assert row["reasonShort"] == f"Before {name} set the verdict, soc-ai wrote: {summary}"
    assert len(row["reasonShort"]) > 160
