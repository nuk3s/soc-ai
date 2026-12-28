"""The escalate card puts the other alerts of its rule and machines on its case.

The case of the card held one alert, and the other alerts of the group stayed
in the list (panel 1.6.2, M8). The scope states the count, and a press attaches
the other alerts only when it says that the confirm stated them. The data is
synthetic.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import AlertEscalation

from tests.test_escalate_no_answer import client
from tests.test_escalate_pair_case import _A, _B, _age, _ledger, _lost, _PairGrid, grid
from tests.test_escalate_reservation import _RULE, _db, _press

__all__ = ["client", "grid"]


def _investigation(client: TestClient, alert_id: str = "alert-0001") -> str:
    async def seed(db: Any) -> str:
        inv = await inv_svc.create(db, alert_es_id=alert_id, started_by="t", rule_name=_RULE)
        inv.src_ip, inv.dest_ip = _A
        args = {"case_title": _RULE, "case_description": "d"}
        inv.report = {"recommended_actions": [{"tool_name": "escalate_to_case", "tool_args": args}]}
        await db.commit()
        return str(inv.id)

    return str(_db(client, seed))


def _execute(client: TestClient, inv_id: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute", json=body)
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_the_card_puts_the_other_alerts_of_the_pair_on_its_case(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1", "2", "3")
    grid.add(_B, "4")
    inv_id = _investigation(client)
    scope = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert scope["pairAlerts"] == 2
    assert scope["sentence"].startswith("Open one Security Onion case and attach 3 alerts of this")
    assert grid.attaches == []

    out = _execute(client, inv_id, {"pairAlerts": 2})
    assert out["status"] == "executed"
    assert "2 other alerts of this rule are attached to it too." in out["detail"]
    assert grid.creates == 1
    assert _ledger(client) == {f"alert-000{i}": "case-1" for i in (1, 2, 3)}


def test_a_card_that_stated_one_alert_writes_one_alert(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2")
    out = _execute(client, _investigation(client))
    assert "other alert" not in out["detail"]
    assert grid.attaches == [("case-1", "alert-0001")]


def test_the_card_states_an_attach_that_failed(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2")
    grid.attach["alert-0002"] = httpx.Response(403, text="forbidden")
    out = _execute(client, _investigation(client), {"pairAlerts": 1})
    assert out["status"] == "executed", "the alert of the investigation is on the case"
    assert "soc-ai could not confirm the attach of 1 other alert." in out["detail"]
    assert "alert-0002" not in _ledger(client)


def test_a_changed_count_attaches_no_other_alert(client: TestClient, grid: _PairGrid) -> None:
    """The write has no undo, so the press writes what the confirm stated."""
    grid.add(_A, "1", "2")
    inv_id = _investigation(client)
    assert client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()["pairAlerts"] == 1
    grid.add(_A, *(str(n) for n in range(3, 33)))
    out = _execute(client, inv_id, {"pairAlerts": 1})
    assert out["status"] == "executed"
    assert grid.attaches == [("case-1", "alert-0001")]
    assert (
        "The confirm stated 1 other alert, and soc-ai now finds 24 or more. "
        "soc-ai attached none of them. Escalate the rule on Alerts." in out["detail"]
    )


def test_the_card_states_that_the_other_alerts_are_gone(
    client: TestClient, grid: _PairGrid
) -> None:
    grid.add(_A, "1")
    out = _execute(client, _investigation(client), {"pairAlerts": 2})
    assert "The confirm stated 2 other alerts, and soc-ai now finds none." in out["detail"]
    assert "Escalate the rule" not in out["detail"]


def test_the_card_states_an_alert_that_is_on_another_case(
    client: TestClient, grid: _PairGrid
) -> None:
    """Security Onion marks no alert that a person attached, so the read cannot leave it out."""
    grid.add(_A, "1", "2", "3")
    grid.unmarked["alert-0002"] = "case-of-a-person"
    out = _execute(client, _investigation(client), {"pairAlerts": 2})
    assert grid.attaches == [("case-1", "alert-0001"), ("case-1", "alert-0003")]
    assert "1 other alert of this rule is attached to it too." in out["detail"]
    assert "1 other alert is on another case or in another escalate." in out["detail"]


def _pair_note(client: TestClient, inv_id: str) -> str | None:
    scope = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert scope["count"] == 1, "the note is information and no block"
    return scope["pairNote"]


def test_the_card_states_a_lost_create_of_its_pair(client: TestClient, grid: _PairGrid) -> None:
    """The group escalate holds the alert, and the card named no earlier escalate."""
    grid.add(_A, "1", "2")
    grid.faults = ["504"]
    title = _press(client)["case_title"]
    grid.add(_A, "3")
    note = _pair_note(client, _investigation(client, "alert-0003"))
    assert note == (
        "Security Onion did not confirm the case of an earlier escalate on the same machines. "
        f'A case can exist. Look in the Cases page of Security Onion for the title "{title}". '
        "This press opens a case of its own."
    )


@pytest.mark.parametrize("match", ["alerts", "title"])
def test_the_card_names_the_case_that_the_look_found(
    client: TestClient, grid: _PairGrid, match: str
) -> None:
    grid.add(_A, "1", "2")
    grid.faults = ["504"]
    _press(client)
    _age(client, 16)
    grid.add(_A, "3")
    grid.cases = [_lost("lost-1", grid.descriptions[0] if match == "alerts" else "Other text")]
    note = _pair_note(client, _investigation(client, "alert-0003")) or ""
    assert "lost-1" in note
    assert note.endswith("This press opens a case of its own.")
    assert ("by its title only" in note) == (match == "title")


def test_the_card_names_the_case_of_a_lost_attach(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1")
    grid.attach["alert-0001"] = httpx.ReadTimeout("timed out")
    _press(client)
    grid.add(_A, "2")
    note = _pair_note(client, _investigation(client, "alert-0002")) or ""
    assert note.startswith("An earlier escalate on the same machines opened the case case-1, and")


@pytest.mark.parametrize("control", ["other-pair", "no-case-after-the-hold", "read-failed"])
def test_the_card_states_no_lost_create(client: TestClient, grid: _PairGrid, control: str) -> None:
    """NEGATIVE CONTROL."""
    grid.add(_B if control == "other-pair" else _A, "1")
    grid.faults = ["504"]
    _press(client)
    grid.add(_A, "3")
    if control == "no-case-after-the-hold":
        _age(client, 16)
        grid.cases = []
    grid.newest_fails = control == "read-failed"
    assert _pair_note(client, _investigation(client, "alert-0003")) is None


def test_the_card_states_a_create_at_work_for_its_pair(client: TestClient, grid: _PairGrid) -> None:
    grid.add(_A, "1", "2")

    async def working(db: Any) -> None:
        db.add(AlertEscalation(alert_id="alert-0001", escalated_by="b", no_answer_title="T"))
        await db.commit()

    _db(client, working)
    note = _pair_note(client, _investigation(client, "alert-0002")) or ""
    assert note.startswith("An earlier escalate on the same machines has no result yet.")
