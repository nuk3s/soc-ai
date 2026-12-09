"""The step of a true positive whose page offers no "No automatic action" card.

Browser walk 2026-11-23, Q2. A row of Needs you for a promoted lead read
"Acknowledge or escalate. The analyst decides on the investigation page." The
page offered neither: it showed a disabled Escalate to case with "A promoted
lead has no Security Onion alert to act on.", an enabled Dismiss and no
Acknowledge. The card "No automatic action" shows only for a run with no
recommended action and no write block (``writeBlockedReason``). The row now
names a step that the page offers: Mark as handled when each write is closed
for good, as on a promoted lead (owner decision 2026-11-23, range walk F1),
else Dismiss on each blocked write, which decides the run.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation

from tests.test_one_wait_rule import _TEXT_ONLY, _items
from tests.test_threats_api import (  # noqa: F401
    _ESCALATE,
    STORY,
    _do,
    _seed_hosts,
    _seed_run,
    client,
)


def _seed_lead_run(
    client: TestClient,  # noqa: F811
    lead_id: int,
    *,
    actions: list[dict[str, Any]],
) -> str:
    """The true positive of a lead promotion, as the promotion stores it."""

    async def work(db: Any) -> str:
        inv = await inv_svc.create(
            db,
            alert_es_id=f"es-lead-{lead_id}",
            started_by="analyst",
            rule_name=f"Lead {lead_id} on 10.20.30.5",
            src_ip="10.20.30.5",
            dest_ip="10.40.50.7",
            kind="lead",
        )
        await inv_svc.finalize(
            db,
            inv.id,
            status="complete",
            verdict="true_positive",
            confidence=0.75,
            summary=STORY,
            report={
                "verdict": "true_positive",
                "confidence": 0.75,
                "summary": STORY,
                "recommended_actions": actions,
            },
        )
        row = await db.get(Investigation, inv.id)
        assert row is not None
        await db.commit()
        return str(inv.id)

    run_id: str = _do(client, work)
    return run_id


def _page(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_a_promoted_lead_with_a_blocked_escalate_names_mark_as_handled(
    client: TestClient,  # noqa: F811
) -> None:
    """The promotion blocks the escalate for good (range walk 2026-11-23, F1)."""
    _seed_hosts(client)
    run = _seed_lead_run(client, 10, actions=[_ESCALATE])
    item = _items(client)[run]
    # The why stays: soc-ai recommends an action that the console cannot execute.
    assert item["why"] == ny_facts.NO_EXECUTABLE_ACTION_WHY
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    # The page hides the card of the acknowledge and the escalate, and keeps
    # Dismiss on the blocked escalate.
    page = _page(client, run)
    assert page["writeBlockedReason"] == "A promoted lead has no Security Onion alert to act on."
    (action,) = page["actions"]
    assert action["blockedReason"] and not action["dismissed"]
    # The card reads this code, and it then states no scope "for this alert".
    assert action["blockedCode"] == "hunt_kind_no_so_target"
    # The Dismiss of the card still decides the run: it leaves Needs you.
    res = client.post(f"/api/v1/investigations/{run}/actions/0/dismiss", json={})
    assert res.status_code == 200, res.text
    assert run not in _items(client)


_COMMENT = {
    "tool_name": "add_case_comment",
    "tool_args": {"comment": "The host sent exploit requests."},
    "rationale": "Note the exploit requests on the case.",
}


def test_a_blocked_write_that_can_open_names_the_dismiss(client: TestClient) -> None:  # noqa: F811
    """A comment with no case waits on an escalate: the block can change."""
    _seed_hosts(client)
    run = _seed_run(client, "r-comment", actions=[_COMMENT])
    assert _items(client)[run]["action"] == {
        "label": "Dismiss the recommended action",
        "writes": "Dismiss closes the action in soc-ai. Nothing goes to Security Onion.",
    }


def test_two_blocked_writes_that_can_open_name_a_dismiss_of_each(
    client: TestClient,  # noqa: F811
) -> None:
    _seed_hosts(client)
    second = {**_COMMENT, "rationale": "Note the second request on the case."}
    run = _seed_run(client, "r-comments", actions=[_COMMENT, second])
    assert _items(client)[run]["action"] == {
        "label": "Dismiss each recommended action",
        "writes": "Dismiss closes each action in soc-ai. Nothing goes to Security Onion.",
    }


def test_a_promoted_lead_with_no_action_names_mark_as_handled(
    client: TestClient,  # noqa: F811
) -> None:
    _seed_hosts(client)
    run = _seed_lead_run(client, 12, actions=[])
    item = _items(client)[run]
    assert item["why"] == ny_facts.NO_ACTION_WHY
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert _page(client, run)["writeBlockedReason"] is not None


def test_text_only_actions_name_mark_as_handled(client: TestClient) -> None:  # noqa: F811
    """The page lists the text-only action, so it shows no "No automatic action" card."""
    _seed_hosts(client)
    run = _seed_run(client, "r-text", actions=[_TEXT_ONLY])
    item = _items(client)[run]
    assert item["why"] == ny_facts.NO_EXECUTABLE_ACTION_WHY
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    page = _page(client, run)
    assert len(page["actions"]) == 1
    assert page["writeBlockedReason"] is None


def test_an_alert_with_no_action_keeps_the_acknowledge_or_escalate(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the page shows the card, and the row names its two writes."""
    _seed_hosts(client)
    run = _seed_run(client, "r-none", actions=[])
    item = _items(client)[run]
    assert item["why"] == ny_facts.NO_ACTION_WHY
    assert item["action"] == {
        "label": "Acknowledge or escalate",
        "writes": "The analyst decides on the investigation page.",
    }
    page = _page(client, run)
    assert page["actions"] == []
    assert page["writeBlockedReason"] is None
