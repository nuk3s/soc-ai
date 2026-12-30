"""The chat cards that take a rule or clear its owner name the colleague who owns it (P-09).

The press sent no owner, so the route refused it for the rule of a colleague,
and the card gave no way to confirm. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import assignments as assign_svc
from soc_ai.store.models import ActionProposal
from sqlalchemy import update

from tests.chat_action_helpers import ORIGIN, action_call, app_client, card, confirm, run

RULE = "ET SCAN Test"
TAKE = ("Assign the rule ET SCAN Test to me", "alerts.assign")
CLEAR = ("Clear the owner of the rule ET SCAN Test", "alerts.unassign")
CARDS = pytest.mark.parametrize(("question", "action"), [TAKE, CLEAR], ids=["take", "clear"])


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _own(client: TestClient, owner: str | None) -> None:
    """Another session makes ``owner`` the owner of the rule. None clears it."""

    async def work(maker: Any) -> None:
        async with maker() as db:
            if owner is None:
                await assign_svc.clear_assignment(db, RULE)
            else:
                await assign_svc.set_assignment(db, RULE, owner)

    run(client, work)


def _owner(client: TestClient) -> str | None:
    async def work(maker: Any) -> dict[str, str]:
        async with maker() as db:
            return await assign_svc.owners_for_rules(db, [RULE])

    found: dict[str, str] = run(client, work)
    return found.get(RULE)


def _read(client: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    res = client.get(f"/api/v1/chat/actions/{ref['id']}", headers=ORIGIN)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


@CARDS
def test_the_card_names_the_colleague_and_its_press_changes_the_owner(
    client: TestClient, question: str, action: str
) -> None:
    _own(client, "analyst-2")
    ref = card(client, question, action_call(action, {"rule": RULE}))
    (sample,) = _read(client, ref)["sample"]
    assert sample["title"].startswith(f"{RULE}: the owner is analyst-2 since ")
    res = confirm(client, ref, 1)
    assert res.json()["state"] == "done", res.text
    assert _owner(client) == ("admin" if action == "alerts.assign" else None)


@CARDS
@pytest.mark.parametrize("before", ["analyst-2", None], ids=["a colleague", "nobody"])
def test_an_owner_who_changed_after_the_card_keeps_the_rule(
    client: TestClient, question: str, action: str, before: str | None
) -> None:
    if before is not None:
        _own(client, before)
    ref = card(client, question, action_call(action, {"rule": RULE}))
    _own(client, "analyst-3")
    res = confirm(client, ref, 1)
    assert res.json()["state"] == "failed", res.text
    line = _read(client, ref)["resultLine"]
    assert line.startswith("The change failed. analyst-3 owns this alert group since ")
    assert line.endswith("soc-ai changed nothing.")
    assert _owner(client) == "analyst-3"


@CARDS
def test_a_rule_that_its_owner_released_after_the_card_stays_free(
    client: TestClient, question: str, action: str
) -> None:
    _own(client, "analyst-2")
    ref = card(client, question, action_call(action, {"rule": RULE}))
    _own(client, None)
    assert confirm(client, ref, 1).json()["state"] == "failed"
    assert _read(client, ref)["resultLine"] == (
        "The change failed. Nobody owns this alert group now. soc-ai changed nothing."
    )
    assert _owner(client) is None


@CARDS
@pytest.mark.parametrize("owner", ["admin", None], ids=["own", "nobody"])
def test_control_a_card_with_no_colleague_names_the_rule_only(
    client: TestClient, question: str, action: str, owner: str | None
) -> None:
    if owner is not None:
        _own(client, owner)
    ref = card(client, question, action_call(action, {"rule": RULE}))
    (sample,) = _read(client, ref)["sample"]
    assert sample["title"] == RULE
    assert confirm(client, ref, 1).json()["state"] == "done"


def _undo(client: TestClient, ref: dict[str, Any], status: int = 200) -> dict[str, Any]:
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert res.status_code == status, res.text
    body: dict[str, Any] = res.json()
    return body


def _mark(client: TestClient) -> Any:
    async def work(maker: Any) -> Any:
        async with maker() as db:
            return (await assign_svc.assignments_for_rules(db, [RULE])).get(RULE)

    return run(client, work)


def _state(client: TestClient, state: str, by: str) -> None:
    async def work(maker: Any) -> None:
        async with maker() as db:
            assert await assign_svc.set_state(db, RULE, state, by)

    run(client, work)


@pytest.mark.parametrize("owner", ["analyst-2", "admin", None], ids=["colleague", "own", "nobody"])
def test_the_undo_of_a_take_gives_the_earlier_mark_back(
    client: TestClient, owner: str | None
) -> None:
    """The owner, the state, the person of the state and the time all come back."""
    if owner is not None:
        _own(client, owner)
        _state(client, "in_review", "analyst-4")
    before = _mark(client)
    ref = card(client, *_take())
    assert "An undo gives the rule back to its earlier owner" in _read(client, ref)["note"]
    confirm(client, ref, 1)
    assert _mark(client)["state"] == "owned"
    assert _undo(client, ref)["state"] == "done"
    assert _mark(client) == before
    shown = _read(client, ref)
    assert shown["resultLine"] == "The change is done. The undo is done."
    assert shown["canUndo"] is False


def _take() -> tuple[str, Any]:
    question, action = TAKE
    return question, action_call(action, {"rule": RULE})


@pytest.mark.parametrize("change", ["another owner", "a new state", "a release"])
def test_the_undo_of_a_take_keeps_a_later_change_and_states_it(
    client: TestClient, change: str
) -> None:
    _own(client, "analyst-2")
    ref = card(client, *_take())
    confirm(client, ref, 1)
    if change == "a new state":
        _state(client, "done", "analyst-3")
        words = "The mark of this alert group changed after the take."
    else:
        _own(client, "analyst-3" if change == "another owner" else None)
        words = (
            "analyst-3 owns this alert group since "
            if change == "another owner"
            else "Nobody owns this alert group now."
        )
    kept = _mark(client)
    assert _undo(client, ref)["state"] == "failed"
    assert _mark(client) == kept
    shown = _read(client, ref)
    assert shown["resultLine"].startswith(
        f"The change is done. The undo changed nothing. {words}"
    ), shown["resultLine"]
    assert shown["canUndo"] is False


def test_an_undo_that_names_the_card_of_another_person_changes_nothing(
    client: TestClient,
) -> None:
    """The route reads the earlier owner from the card of the caller only."""
    _own(client, "analyst-2")
    ref = card(client, *_take())
    confirm(client, ref, 1)
    kept = _mark(client)

    async def give_away(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(ActionProposal)
                .where(ActionProposal.id == ref["id"])
                .values(created_by="analyst-3")
            )
            await db.commit()

    run(client, give_away)
    body = {"rule_name": RULE, "unassign": True, "undo_of_card": ref["id"]}
    res = client.post("/api/v1/alerts/assign", json=body, headers=ORIGIN)
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "nothing_to_undo"
    assert _mark(client) == kept
