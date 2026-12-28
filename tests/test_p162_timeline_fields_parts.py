"""The fields that this lane sends for the console parts of other lanes.

CI-31: the text of a case comment, with the action and with the scope answer.
CI-37: the total beside each list of the Host context.
HHC-27: the failed tools of a chat answer.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline

from tests.test_campaign_case import _do, _press, _so, client  # noqa: F401
from tests.test_campaign_facts import seed_hosts, seed_run
from tests.test_comment_case import _comment_card, _execute, _scope, _seed

_PLANTED = "Zq8vTr2LmXw9"


def _comment_report(comment: Any) -> dict[str, Any]:
    return {
        "recommended_actions": [
            {"tool_name": "ack_alert", "tool_args": {}, "rationale": "r"},
            {
                "tool_name": "add_case_comment",
                "tool_args": {"case_id": "CASE-EVIL", "comment": comment},
                "rationale": "Record the port on the case.",
            },
        ]
    }


# ── CI-31 ──────────────────────────────────────────────────────────────────


def test_the_action_and_the_scope_hold_the_text_that_the_write_sends(client: TestClient) -> None:  # noqa: F811
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    card = _comment_card(client, runs["a"])
    scope = _scope(client, runs["a"])
    assert card["commentText"] == "The upload used port 8080."
    assert scope["commentText"] == card["commentText"]
    res = _execute(client, runs["a"], {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    (sent,) = _so(client).comments
    assert sent["description"] == card["commentText"]
    # The receipt keeps the text, and the card of the done action offers none to send.
    receipt = "Comment added to case case-77. Text of the comment: The upload used port 8080."
    assert res.json()["detail"] == receipt
    done = _comment_card(client, runs["a"])
    assert (done["appliedDetail"], done["commentText"]) == (receipt, None)


def test_a_credential_leaves_the_text_and_the_write(client: TestClient) -> None:  # noqa: F811
    async def work(db: Any) -> tuple[str, str]:
        await seed_hosts(db)
        report = _comment_report(f"  The script used password={_PLANTED} on the host. ")
        run = await seed_run(db, "alert-0001", report=report)
        return run, await seed_run(db, "alert-0002", event_hours_ago=1)

    run, _other = _do(client, work)
    client.app.state.elastic.alerts = {  # type: ignore[attr-defined]
        a: {"rule": {"name": "x"}} for a in ("alert-0001", "alert-0002")
    }
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    assert _press(client, row["id"]).status_code == 200
    shown = _comment_card(client, run)["commentText"]
    assert _PLANTED not in shown and shown.startswith("The script used password=")
    assert _scope(client, run)["commentText"] == shown
    assert _execute(client, run, {"caseId": "case-77"}).status_code == 200
    (sent,) = _so(client).comments
    assert sent["description"] == shown


@pytest.mark.parametrize("comment", [None, "", "   ", 7, ["x"]])
def test_control_an_action_with_no_text_states_none(comment: Any) -> None:
    (ack, card) = _timeline._build_actions([], _comment_report(comment))
    assert (ack.commentText, card.commentText) == (None, None)


# ── CI-37 ──────────────────────────────────────────────────────────────────


def test_the_host_context_states_the_total_of_the_alert_types(client: TestClient) -> None:  # noqa: F811
    many = {f"Test rule {n:02d}": n for n in range(1, 13)}
    few = {"Test rule 01": 3}

    async def work(db: Any) -> str:
        await seed_hosts(db)
        context = {
            "alert": {"rule_name": "Test rule 01"},
            "host_alert_profile": many,
            "host_alert_profiles": [
                {"ip": "192.0.2.10", "end": "source", "as_source": many, "as_destination": few}
            ],
        }
        return await seed_run(db, "alert-0001", context=context)

    page = client.get(f"/api/v1/investigations/{_do(client, work)}").json()
    assert (len(page["hostContext"]), page["hostSignalsTotal"]) == (6, 12)
    (end,) = page["hostContexts"]
    assert (len(end["asSource"]), len(end["asDestination"])) == (6, 1)
    assert end["hostSignalsTotal"] == {"asSource": 12, "asDestination": 1}


def test_control_an_empty_host_context_has_the_total_0(client: TestClient) -> None:  # noqa: F811
    async def work(db: Any) -> str:
        await seed_hosts(db)
        return await seed_run(db, "alert-0001")

    page = client.get(f"/api/v1/investigations/{_do(client, work)}").json()
    assert (page["hostContext"], page["hostSignalsTotal"]) == ([], 0)


# ── HHC-27 ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("meta", "failed"),
    [
        ({"tools": ["t_x"], "failed_tools": ["t_x", "t_x"]}, ["t_x", "t_x"]),
        ({"tools": ["t_x"], "failed_tools": []}, None),
        ({"tools": ["t_x"]}, None),
        ({"failed_tools": "t_x"}, None),
        (None, None),
    ],
)
def test_a_chat_answer_names_its_failed_tools(meta: Any, failed: list[str] | None) -> None:
    row = SimpleNamespace(id=1, role="assistant", content="An answer.", meta=meta)
    assert _timeline._chat_msg_out(row).failedTools == failed
