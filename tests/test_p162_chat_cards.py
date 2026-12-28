"""The count of the true positives on a bulk card (visual dogfood, HHC-24, decision D-16).

The console starts the reason of an Archive empty when the set holds a true
positive. The card therefore sends the option ``true_positives`` of its plan.

A card of leads with the reason "other" asks for words and sends them (L-07).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_bulk import BulkPressOut
from soc_ai.config import Settings
from soc_ai.store.models import ActionProposal
from soc_ai.webui import bulk_verbs
from sqlalchemy import update

from tests.chat_action_helpers import (
    action_call,
    app_client,
    bulk_call,
    card,
    confirm,
    proposal,
    run,
    seed,
)
from tests.test_chat_action_catalog_review import Inner, _lead, inner

__all__ = ["inner"]


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _archive_card(client: TestClient, options: dict[str, Any]) -> dict[str, Any]:
    """An Archive card whose stored plan holds ``options``, as the console reads it."""
    seed(client, [40, 45, 50])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    plans = [{**plan, "options": options} for plan in proposal(client, ref["id"]).plans or []]
    assert plans

    async def work(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(ActionProposal).where(ActionProposal.id == ref["id"]).values(plans=plans)
            )
            await db.commit()

    run(client, work)
    view: dict[str, Any] = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return view


def test_a_bulk_card_sends_the_true_positives_of_its_plan(client: TestClient) -> None:
    assert _archive_card(client, {"true_positives": 2})["truePositives"] == 2


@pytest.mark.parametrize("options", [{}, {"true_positives": 0}, {"true_positives": "2"}])
def test_a_plan_with_no_count_sends_none(client: TestClient, options: dict[str, Any]) -> None:
    assert _archive_card(client, options)["truePositives"] is None


# ── the words of the reason "other" on a card of leads (L-07) ─────────────────

_LEAD_CARDS = [
    ("Dismiss lead {id} with the reason {words}", "lead.dismiss", "lead_ids"),
    ("Dismiss leads {id} with the reason {words}", "lead.bulk_dismiss", "lead_ids"),
    (
        "Mark observation {id} as benign with the reason {words}",
        "lead.mark_observation_benign",
        "observation_id",
    ),
]


def _lead_card(
    client: TestClient, shape: tuple[str, str, str], reason: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The reference and the view of one card with ``reason``."""
    asks, action, name = shape
    lead = _lead(client)
    params = {name: [lead] if name == "lead_ids" else lead, "reason": reason}
    question = asks.format(id=lead, words=reason.replace("_", " "))
    ref = card(client, question, action_call(action, params))
    return ref, client.get(f"/api/v1/chat/actions/{ref['id']}").json()


@pytest.mark.parametrize("shape", _LEAD_CARDS, ids=lambda s: s[1])
def test_a_lead_card_with_the_reason_other_asks_for_words_and_sends_them(
    client: TestClient, inner: Inner, shape: tuple[str, str, str]
) -> None:
    ref, view = _lead_card(client, shape, "other")
    assert view["needsNote"] is True
    pressed = confirm(client, ref, 1, note="  Checked with the owner of the host.  ")
    assert pressed.status_code == 200, pressed.text
    (call,) = inner.calls
    assert call[2]["reason"] == "other"
    assert call[2]["note"] == "Checked with the owner of the host."


@pytest.mark.parametrize("shape", _LEAD_CARDS, ids=lambda s: s[1])
def test_control_a_lead_card_with_another_reason_asks_for_no_words(
    client: TestClient, inner: Inner, shape: tuple[str, str, str]
) -> None:
    ref, view = _lead_card(client, shape, "duplicate")
    assert view["needsNote"] is False
    confirm(client, ref, 1)
    (call,) = inner.calls
    assert call[2]["reason"] == "duplicate"
    assert "note" not in call[2]


def test_the_store_keeps_the_words_of_a_lead_dismissal(client: TestClient, inner: Inner) -> None:
    """The real route takes the note, so the lead page states it."""
    inner.fake = False
    ref, view = _lead_card(client, _LEAD_CARDS[0], "other")
    assert confirm(client, ref, 1, note="Checked with the owner.").status_code == 200
    lead = client.get(f"/api/v1/hunts/leads/{view['sample'][0]['id']}")
    assert "Checked with the owner." in lead.text


def test_control_a_bulk_card_does_not_send_the_field_true(client: TestClient) -> None:
    assert _archive_card(client, {})["needsNote"] is False


# ── the reason of the leads on a finished Dismiss (HHC-25) ────────────────────


def _dismiss_press(options: Any) -> dict[str, Any]:
    row = SimpleNamespace(
        id=1,
        state="done",
        verb="dismiss",
        by="admin",
        at=datetime(2026, 12, 18, tzinfo=UTC).replace(tzinfo=None),
        reason="handled_outside",
        note="",
        options=options,
        results={"items": [], "count": 0},
        undo_of=None,
        undone_at=None,
        undone_by=None,
    )
    return BulkPressOut(**bulk_verbs.press_out(row)).model_dump()


def test_a_press_states_the_reason_of_its_leads() -> None:
    assert _dismiss_press({"lead_reason": "duplicate"})["lead_reason"] == "duplicate"


@pytest.mark.parametrize("options", [None, {}, {"lead_reason": ""}, {"lead_reason": 3}])
def test_control_a_press_with_one_reason_states_no_reason_of_leads(options: Any) -> None:
    assert _dismiss_press(options)["lead_reason"] is None
