"""A chat card of a group escalate states what the answer of the route holds.

Audit of the held stack, 2026-12-22, sem-writes-1. The route answers 200 for
each press, and the body names the alerts on no confirmed case. The card read
the status only and stated "The change is done." The audit record said the
same.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alert_actions as raa
from soc_ai.config import Settings
from soc_ai.run_meter import note_partial_read
from soc_ai.webui.chat_actions.escalate_result import escalate_result

from tests.chat_action_helpers import action_call, app_client, audit, card, confirm
from tests.test_chat_action_catalog_review import grid_groups  # noqa: F401 - autouse
from tests.test_escalate_reservation import _FakeGrid

_RULE = "ET SCAN Test"
_CREATE, _ATTACH = "/api/case/", "/api/case/events"


@contextmanager
def _app(settings: Settings, faults: dict[str, int]) -> Iterator[tuple[TestClient, _FakeGrid]]:
    grid = _FakeGrid()

    async def request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if url in faults:
            return httpx.Response(faults[url], text="x")
        return await _FakeGrid.request(grid, method, url, **kwargs)

    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", grid.fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", grid.count),
        patch.object(raa, "case_ids_for_alerts", grid.case_links),
        app_client(settings) as client,
    ):
        client.app.state.auth.request = request  # type: ignore[attr-defined]
        yield client, grid


def _press(client: TestClient) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """The answer of the press, the line of the card, and the audit record of the result."""
    ref = card(
        client,
        f"Escalate the alerts of rule {_RULE}",
        action_call("alerts.escalate_group", {"rule": _RULE}),
    )
    pressed = confirm(client, ref, 1).json()
    after = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return pressed, after["resultLine"], audit(client).of("chat_action_result")[-1]


@pytest.mark.parametrize(
    ("faults", "start", "says"),
    [
        ({_CREATE: 403}, "The change failed.", "Security Onion did not accept the escalation."),
        (
            {_CREATE: 504},
            "soc-ai cannot confirm the change.",
            f'Look in the Cases page of Security Onion for the title "{_RULE}".',
        ),
        (
            {_ATTACH: 504},
            "soc-ai cannot confirm the change.",
            "Open case case-1 in Security Onion to check for the alert.",
        ),
        (
            {_ATTACH: 400},
            "The change failed.",
            "Security Onion opened the case case-1 with no alert.",
        ),
    ],
    ids=["create-refused", "create-no-answer", "attach-no-answer", "attach-refused"],
)
def test_a_card_whose_alert_is_on_no_confirmed_case_is_not_done(
    settings_kratos: Settings, faults: dict[str, int], start: str, says: str
) -> None:
    with _app(settings_kratos, faults) as (client, _grid):
        pressed, line, record = _press(client)
    assert (pressed["state"], pressed["done"], len(pressed["failed"])) == ("failed", 0, 1)
    assert line.startswith(start), line
    assert says in line
    assert "is done" not in line
    assert (record["state"], record["done"], record["failed"]) == ("failed", 0, 1)


def test_control_a_card_whose_alert_is_on_a_case_is_done(settings_kratos: Settings) -> None:
    with _app(settings_kratos, {}) as (client, grid):
        pressed, line, record = _press(client)
        assert (pressed["state"], line) == ("done", "The change is done.")
        assert (record["state"], record["done"], record["failed"]) == ("done", 1, 0)
        # A second card finds the alert on its case and opens none.
        again, line, _record = _press(client)
        assert again["state"] == "failed"
        assert again["results"][0]["reason"] == "no_change"
        assert "1 alert is already on a case. soc-ai found case case-1." in line
        assert grid.creates == 1


def test_a_card_whose_read_left_out_a_part_of_the_grid_is_partial(
    settings_kratos: Settings,
) -> None:
    """The alert is on its case, and the card does not claim that the group is done."""
    with _app(settings_kratos, {}) as (client, grid):
        fetch = grid.fetch

        async def cut(*args: Any, **kwargs: Any) -> Any:
            note_partial_read("1 of 2 clusters did not answer")
            return await fetch(*args, **kwargs)

        with patch("soc_ai.api.webui_api.aq.fetch_group_events", cut):
            pressed, line, record = _press(client)
    assert (pressed["state"], pressed["done"]) == ("partial", 1)
    assert pressed["results"][0]["reason"] == "partly_escalated"
    assert raa._READ_INCOMPLETE in line
    assert record["state"] == "partial"


def _body(**fields: Any) -> dict[str, Any]:
    return {"escalated": 0, "failed": 0, "already_escalated": 0, **fields}


@pytest.mark.parametrize(
    ("answer", "outcome", "says"),
    [
        (_body(escalated=2, cases=[{"id": "a"}, {"id": "b"}]), "done", "opened 2 cases: a, b."),
        (_body(escalated=1, already_escalated=3), "done", "3 alerts are already on a case."),
        (_body(escalated=1, failed=1), "part", "The escalation of 1 alert failed."),
        (_body(escalated=1, unresolved=1), "part", "an unknown outcome"),
        (_body(escalated=25, remaining=4), "part", "4 alerts are left. Ask again for the rest."),
        (_body(retry_now=1), "failed", "ended with no case id. Ask again for it."),
        (
            _body(case_unread=2, unread_cases=["c-3"]),
            "failed",
            "soc-ai could not read case c-3. It opened no new case for 2 alerts. "
            "Ask again, or attach them to case c-3 in Security Onion.",
        ),
        (_body(case_unread=1), "failed", "Ask again for it."),
        (
            _body(case_waits=1, case_wait_titles=["T"], case_wait_until="2026-12-01T15:42:00Z"),
            "failed",
            "Security Onion did not confirm the case of an earlier escalate on the same machines. "
            "soc-ai opened no new case for 1 alert. "
            'Look in the Cases page of Security Onion for the title "T". '
            "Attach the alert to that case, or ask again after 15:42 UTC. soc-ai opened no case.",
        ),
        (
            _body(escalated=1, case_waits=2),
            "part",
            "An earlier escalate on the same machines has no result yet. "
            "soc-ai opened no new case for 2 alerts. Ask again for them.",
        ),
        (
            _body(failed=2, unconfirmed_cases=["c-1"], unconfirmed_attaches=2),
            "unconfirmed",
            "Security Onion opened the case c-1, and the attach of 2 alerts got no answer. "
            "Open case c-1 in Security Onion to check for the alerts.",
        ),
        (
            _body(failed=3, unconfirmed_cases=["c-1", "c-2"], unconfirmed_attaches=3),
            "unconfirmed",
            "Security Onion opened 2 cases, and the attach of each alert got no answer: c-1, c-2.",
        ),
        (
            _body(unresolved=2, held=2, found_cases=["c-2"]),
            "failed",
            "Attach its alerts to case c-2 in Security Onion",
        ),
        (_body(unresolved=1, held=1, held_cases=["c-1"]), "failed", "Open case c-1 in Security"),
        (
            _body(unresolved=1, held=1, found_cases=["c-2"]),
            "failed",
            "Attach the alert to case c-2 in Security Onion, or close that case. "
            "Then escalate again.",
        ),
        (
            _body(case_unsure=2, unsure_cases=["c-4"]),
            "failed",
            "soc-ai opened no new case for 2 alerts. "
            "soc-ai matched case c-4 to an earlier escalate by its title only. "
            "If the case is for the same machines, attach the alerts to it in Security Onion. "
            "If it is not, open a case for them in Security Onion. "
            "soc-ai opens none while case c-4 is open. soc-ai opened no case.",
        ),
        (
            _body(unresolved=1, held=1, found_cases=["c-4"], unsure_cases=["c-4"]),
            "failed",
            "If the case is for the same machines, attach the alert to it in Security Onion.",
        ),
        (_body(failed=1, failed_cause="audit"), "failed", "cannot write the audit trail"),
        (_body(already_acked=2), "unchanged", "2 alerts are already acknowledged."),
        (
            _body(campaign_held=2, campaigns=[{"id": 4, "title": "C", "note": "Part of C."}]),
            "unchanged",
            "2 alerts are in a campaign. Part of C. soc-ai opened no case.",
        ),
        (_body(), "unchanged", "soc-ai opened no case."),
        (
            _body(escalated=1, cases=[{"id": "a"}], read_incomplete=True),
            "part",
            f"soc-ai opened 1 case: a. {raa._READ_INCOMPLETE}",
        ),
        (
            _body(already_escalated=1, read_incomplete=True),
            "unchanged",
            f"soc-ai opened no case. {raa._READ_INCOMPLETE}",
        ),
        (_body(escalated=1, read_incomplete=False), "done", "opened 1 case."),
    ],
)
def test_each_answer_has_its_outcome(answer: dict[str, Any], outcome: str, says: str) -> None:
    found, sentence = escalate_result(answer)
    assert found == outcome
    assert says in sentence


def test_a_press_that_left_an_empty_case_does_not_say_that_it_opened_none() -> None:
    """S-escalate-8. The card named case c-1 and then said "soc-ai opened no case."."""
    found, sentence = escalate_result(_body(failed=1, empty_cases=["c-1"]))
    assert found == "failed"
    assert "Security Onion opened the case c-1 with no alert." in sentence
    assert "opened no case" not in sentence


def test_the_card_counts_the_cases_and_the_alerts_on_them() -> None:
    """One case holds the alerts of one rule and machine pair (panel 1.6.2, M8)."""
    answer = {
        "escalated": 5,
        "failed": 0,
        "already_escalated": 0,
        "joined": 2,
        "joined_cases": [{"id": "case-7", "url": None}],
        "cases": [{"id": "case-8", "url": None}],
    }
    assert escalate_result(answer) == (
        "done",
        "soc-ai opened 1 case: case-8. The case holds 3 alerts. "
        "soc-ai added 2 alerts to open case case-7.",
    )


def test_a_case_matched_by_title_gets_no_plain_order_to_attach() -> None:
    answer = _body(unresolved=1, held=1, found_cases=["c-4", "c-5"], unsure_cases=["c-4"])
    _outcome, sentence = escalate_result(answer)
    assert "to case c-4 in Security Onion, or close" not in sentence
    assert "to case c-5 in Security Onion, or close" in sentence
