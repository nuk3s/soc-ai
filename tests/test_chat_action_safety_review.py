"""The chat actions after the integrated review of 2026-12-15: one test for each safety hole.

Each test plants the case that the review found and asserts the refusal or
the true card. Each has a positive control beside it, so a gate or a route
that refuses everything fails here too.

* The id of a chat grounds only an id of the record type of that chat.
* An auto-triage keeps each filter that the request names.
* The card of a private chat is for its owner only.
* The card of an undo names the press that it reverses.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui.chat_actions import registry
from soc_ai.webui.chat_actions.registry import ChatAction, InnerCall, TargetSpec

from tests.chat_action_helpers import (
    ALL_SCOPES,
    IdsParams,
    action_call,
    app_client,
    as_user,
    audit,
    bulk_call,
    card,
    confirm,
    seed,
    session_for,
    turn,
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _refusals(client: TestClient) -> list[str]:
    return [r["reason"] for r in audit(client).of("chat_action_refused")]


def _archive_press(client: TestClient, ages: list[float]) -> int:
    """One Archive press of the investigations of ``ages``, made from a chat card. Its press id."""
    seed(client, ages)
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    res = confirm(client, ref, len(ages), reason="old_no_action")
    assert res.status_code == 200, res.text
    press_id: int = client.get(f"/api/v1/chat/actions/{ref['id']}").json()["result"]["press"][
        "press_id"
    ]
    return press_id


# ── the id of a chat and the record type of a target ──────────────────────────


def _lead_chat(lead_id: int) -> dict[str, Any]:
    return {
        "scope_kind": "lead",
        "scope_key": str(lead_id),
        "surface": "lead",
        "thread_ref": f"lead:{lead_id}",
    }


def test_the_id_of_a_lead_chat_does_not_ground_a_press_id(client: TestClient) -> None:
    press_id = _archive_press(client, [40, 50])
    answer = turn(
        client,
        "Undo that",
        [action_call("bulk.undo", {"press_id": press_id})],
        **_lead_chat(press_id),
    )
    assert answer["answers"][0]["recorded"] is False, answer
    assert answer["answers"][0]["reason"] == "id_not_in_request"


def test_control_a_press_id_of_the_message_grounds_in_a_lead_chat(client: TestClient) -> None:
    press_id = _archive_press(client, [40, 50])
    card(
        client,
        f"Undo press {press_id}",
        action_call("bulk.undo", {"press_id": press_id}),
        **_lead_chat(press_id),
    )


@pytest.mark.parametrize(
    ("verb", "item_type", "question"),
    [
        ("archive", "campaign", "Archive the campaign"),
        ("dismiss", "notification", "Dismiss the notification"),
        ("archive", "investigation", "Archive the investigation"),
    ],
)
def test_the_id_of_a_lead_chat_does_not_ground_an_id_of_another_type(
    client: TestClient, verb: str, item_type: str, question: str
) -> None:
    answer = turn(
        client,
        question,
        [bulk_call(verb=verb, item_types=[item_type], ids=["7"])],
        **_lead_chat(7),
    )
    assert answer["answers"][0]["recorded"] is False, answer
    assert _refusals(client) == ["id_not_in_request"]


def test_control_the_id_of_an_investigation_chat_grounds_its_investigation(
    client: TestClient,
) -> None:
    [inv] = seed(client, [40])
    card(
        client,
        "Archive this investigation",
        bulk_call(verb="archive", item_types=["investigation"], ids=[inv]),
        scope_kind="investigation",
        scope_key=inv,
        surface="investigation",
        thread_ref=f"investigation:{inv}",
    )


# ── the filters of an auto-triage ─────────────────────────────────────────────

_TRIAGE_REQUESTS = [
    ("Triage the critical alerts", {"severities": ["critical"]}),
    ("Triage alert 9f8e7d6c5b4a", {"alert_ids": ["9f8e7d6c5b4a"]}),
    ("Triage the alerts that match 192.0.2.7", {"q": "192.0.2.7"}),
    ('Triage the alerts that match "cobalt strike"', {"q": "cobalt strike"}),
]


@pytest.mark.parametrize(("question", "kept"), _TRIAGE_REQUESTS)
def test_an_auto_triage_that_drops_a_filter_of_the_request_is_refused(
    client: TestClient, question: str, kept: dict[str, Any]
) -> None:
    answer = turn(client, question, [action_call("alerts.auto_triage", {})])
    assert answer["answers"][0]["recorded"] is False, answer
    assert _refusals(client) == ["filter_dropped"]


@pytest.mark.parametrize(("question", "kept"), _TRIAGE_REQUESTS)
def test_control_an_auto_triage_that_keeps_the_filter_gives_a_card(
    client: TestClient, question: str, kept: dict[str, Any]
) -> None:
    card(client, question, action_call("alerts.auto_triage", kept))


def test_control_an_auto_triage_with_no_filter_in_the_request_gives_a_card(
    client: TestClient,
) -> None:
    card(client, "Triage the alerts of the last 4 hours", action_call("alerts.auto_triage", {}))


# ── who reads a card ──────────────────────────────────────────────────────────


def _inv_chat(inv: str) -> dict[str, Any]:
    return {
        "scope_kind": "investigation",
        "scope_key": inv,
        "surface": "investigation",
        "thread_ref": inv,
    }


def test_the_card_of_a_general_chat_is_for_its_owner_only(client: TestClient) -> None:
    [inv] = seed(client, [40])
    ref = card(client, f"Touch {inv}", action_call("probe.touch", {"ids": [inv]}))
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").status_code == 200
    as_user(client, session_for(client, "bob"))
    res = client.get(f"/api/v1/chat/actions/{ref['id']}")
    assert res.status_code == 404, res.text
    assert res.json()["detail"]["reason"] == "proposal_not_found"
    as_user(client, session_for(client, "carol", role="admin"))
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").status_code == 404


def test_control_the_card_of_a_shared_chat_is_for_each_reader(client: TestClient) -> None:
    [inv] = seed(client, [40])
    ref = card(client, f"Touch {inv}", action_call("probe.touch", {"ids": [inv]}), **_inv_chat(inv))
    as_user(client, session_for(client, "bob"))
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["mine"] is False
    assert [s["id"] for s in body["sample"]] == [inv]


@pytest.fixture
def admin_touch() -> Iterator[None]:
    """An admin action with a target: the sample names the records that it changes."""
    action = ChatAction(
        id="probe.admin_touch",
        method="POST",
        path="/api/v1/probe/touch/{inv_id}",
        label="Touch {items} as an admin",
        note="Touches the records. Writes nothing to Security Onion.",
        params=IdsParams,
        target=TargetSpec("investigation", "probe", "ids", 10),
        build=lambda f: [InnerCall("POST", f"/api/v1/probe/touch/{i}", target=i) for i in f.ids],
        stakes="store",
        undo=None,
        role="admin",
        scopes=ALL_SCOPES,
        verbs=("touch",),
    )
    registry.register(action)
    try:
        yield
    finally:
        registry.unregister(action.id)


@pytest.mark.usefixtures("admin_touch")
def test_an_analyst_reads_no_sample_of_an_admin_card_in_a_shared_chat(
    client: TestClient,
) -> None:
    [inv] = seed(client, [40])
    ref = card(
        client,
        f"Touch {inv}",
        action_call("probe.admin_touch", {"ids": [inv]}),
        **_inv_chat(inv),
    )
    assert confirm(client, ref, 1).status_code == 200
    as_user(client, session_for(client, "bob"))
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["state"] == "done"
    assert body["sample"] == []
    assert body["result"] is None
    assert body["resultLine"] is None
    as_user(client, session_for(client, "carol", role="admin"))
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert [s["id"] for s in body["sample"]] == [inv]
    assert body["result"] is not None


# ── the card of an undo ───────────────────────────────────────────────────────


def test_the_card_of_an_undo_names_the_press_that_it_reverses(client: TestClient) -> None:
    press_id = _archive_press(client, [40, 50])
    ref = card(client, f"Undo press {press_id}", action_call("bulk.undo", {"press_id": press_id}))
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["label"] == "Undo the press"
    assert [s["title"] for s in body["sample"]] == [
        f"Archive press {press_id} by admin: 2 records changed"
    ]
    # The filter sentences of a bulk card state the filter of a selection.
    # An undo has no filter.
    assert body["lines"] == []
    assert body["verb"] is None
    res = confirm(client, ref, 1)
    assert res.status_code == 200, res.text
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").json()["state"] == "done"
