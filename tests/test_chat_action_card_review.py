"""The card routes after the review of lane F.

* An undo that changed nothing, or changed some records, is no final undo.
  The card offers Undo again for the records that are left.
* A card whose press lost its work on a restart ends, for a bulk press and
  for the inner calls of another action. It never reads claimed for good.
* The card names the undo press of a bulk press, with its progress, so a
  202 undo and a new read of the card state the undo.
* A card with the warning of a write to Security Onion keeps the rest of its
  note.
* The bulk card states its frozen filter, and its list link carries the
  filter or is absent.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_chat_actions as routes_mod
from soc_ai.config import Settings
from soc_ai.store import action_proposals
from soc_ai.store.models import ActionProposal
from soc_ai.webui import bulk_verbs, bulk_writes
from soc_ai.webui.bulk_verbs import ItemResult, Plan, Target
from sqlalchemy import update

from tests.chat_action_helpers import (
    ORIGIN,
    action_call,
    app_client,
    audit,
    bulk_call,
    card,
    confirm,
    proposal,
    run,
    seed,
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _view(client: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    res = client.get(f"/api/v1/chat/actions/{ref['id']}")
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def _undo(client: TestClient, ref: dict[str, Any]) -> Any:
    return client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)


def _untouched(client: TestClient) -> list[str]:
    return [t.split(":", 2)[2] for t in audit(client).timeline if t.startswith("call:untouch:")]


def _refusing(statuses: dict[str, int]) -> Any:
    """A replay that answers ``statuses[id]`` for the untouch of that id."""
    real = routes_mod.call_route

    async def replay(app: Any, caller: Any, method: str, path: str, **kw: Any) -> Any:
        for item_id, status in statuses.items():
            if path.endswith(f"/untouch/{item_id}"):
                return status, {"detail": {"reason": "refused", "hint": "The grid did not answer."}}
        return await real(app, caller, method, path, **kw)

    return patch.object(routes_mod, "call_route", replay)


# ── an undo that did not end is no final undo ─────────────────────────────────


def test_an_undo_that_changed_nothing_offers_the_undo_again(client: TestClient) -> None:
    ids = seed(client, [1, 1])
    ref = card(client, "touch " + " ".join(ids), action_call("probe.touch", {"ids": ids}))
    assert confirm(client, ref, 2).json()["state"] == "done"
    with _refusing({ids[0]: 503}):
        res = _undo(client, ref)
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "failed"
    view = _view(client, ref)
    assert view["canUndo"] is True
    assert view["resultLine"] == (
        "The change is done. The last undo did not end. "
        "Undo again to put back the records that are left."
    )
    # The control: the next undo puts back both records and is final.
    again = _undo(client, ref)
    assert again.status_code == 200, again.text
    assert again.json()["done"] == 2
    view = _view(client, ref)
    assert view["canUndo"] is False
    assert view["resultLine"] == "The change is done. The undo is done."
    third = _undo(client, ref)
    assert third.status_code == 409
    assert third.json()["detail"]["reason"] == "already_undone"


def test_a_partial_undo_leaves_only_the_records_that_are_left(client: TestClient) -> None:
    ids = seed(client, [1, 1, 1])
    ref = card(client, "touch " + " ".join(ids), action_call("probe.touch", {"ids": ids}))
    assert confirm(client, ref, 3).json()["state"] == "done"
    with _refusing({ids[0]: 409}):
        res = _undo(client, ref)
    assert res.json()["state"] == "partial"
    assert res.json()["done"] == 2
    assert proposal(client, ref["id"]).result["landed"] == [ids[0]]
    assert _view(client, ref)["canUndo"] is True
    before = len(_untouched(client))
    again = _undo(client, ref)
    assert again.json()["state"] == "done"
    assert _untouched(client)[before:] == [ids[0]]


# ── a card whose work is gone ─────────────────────────────────────────────────


def test_a_bulk_card_whose_press_lost_its_work_ends(client: TestClient) -> None:
    seed(client, [40, 45])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )

    async def never(*_a: Any, **_k: Any) -> None:
        return None

    # The press row is written, and no work runs: the state after a restart.
    with patch.object(bulk_verbs, "_start", never):
        confirm(client, ref, 2, reason="old_no_action")
    bulk_verbs._running(client.app.state).clear()  # type: ignore[attr-defined]
    view = _view(client, ref)
    assert view["result"]["press"]["state"] == "stopped"
    assert view["state"] == "failed"
    assert proposal(client, ref["id"]).state == "failed"


def test_a_bulk_card_claimed_with_no_press_row_ends_after_the_grace(client: TestClient) -> None:
    seed(client, [40, 45])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )

    async def claim(maker: Any) -> None:
        async with maker() as db:
            assert await action_proposals.claim(db, ref["id"], ref["token"], by="admin") == "ok"
            await db.execute(
                update(ActionProposal)
                .where(ActionProposal.id == ref["id"])
                .values(claimed_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=10))
            )
            await db.commit()

    # The claim of /bulk/execute, and a restart before the press row.
    run(client, claim)
    view = _view(client, ref)
    assert view["state"] == "failed"
    assert view["resultLine"] == (
        "soc-ai stopped before the end of the press. Read the records to see what changed."
    )


def test_control_a_fresh_bulk_claim_with_no_press_row_reads_claimed(client: TestClient) -> None:
    seed(client, [40, 45])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )

    async def claim(maker: Any) -> str:
        async with maker() as db:
            return await action_proposals.claim(db, ref["id"], ref["token"], by="admin")

    assert run(client, claim) == "ok"
    assert _view(client, ref)["state"] == "claimed"


def test_a_card_that_is_not_bulk_and_lost_its_press_ends_as_failed(client: TestClient) -> None:
    ids = seed(client, [1])
    ref = card(client, f"touch {ids[0]}", action_call("probe.touch", {"ids": ids}))

    async def claim(maker: Any) -> str:
        async with maker() as db:
            return await action_proposals.claim(db, ref["id"], ref["token"], by="admin")

    # The claim of a press, and then a restart: no work in this process.
    assert run(client, claim) == "ok"
    view = _view(client, ref)
    assert view["state"] == "failed"
    assert view["resultLine"] == (
        "soc-ai stopped before the end of the press. Read the records to see what changed."
    )


def test_control_a_card_that_works_in_this_process_reads_claimed(client: TestClient) -> None:
    ids = seed(client, [1])
    ref = card(client, f"touch {ids[0]}", action_call("probe.touch", {"ids": ids}))

    async def claim(maker: Any) -> str:
        async with maker() as db:
            return await action_proposals.claim(db, ref["id"], ref["token"], by="admin")

    assert run(client, claim) == "ok"
    key = (str(client.app.state.db_engine.url), ref["id"])  # type: ignore[attr-defined]
    routes_mod._hold(key)
    try:
        assert _view(client, ref)["state"] == "claimed"
    finally:
        routes_mod._release(key)


# ── the undo press of a bulk card ─────────────────────────────────────────────


def _wait(client: TestClient, ref: dict[str, Any], done: Any) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    view = _view(client, ref)
    while not done(view) and time.monotonic() < deadline:
        time.sleep(0.05)
        view = _view(client, ref)
    return view


def test_a_background_undo_shows_its_press_on_the_card(client: TestClient) -> None:
    seed(client, [40, 45, 50])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    with patch.object(bulk_writes, "SYNC_CAP", 1):
        assert confirm(client, ref, 3, reason="old_no_action").status_code == 202
        view = _wait(client, ref, lambda v: v["result"]["press"]["state"] != "running")
        assert view["canUndo"] is True
        undo = _undo(client, ref)
        assert undo.status_code == 202, undo.text
        undo_id = undo.json()["pressId"]
        view = _view(client, ref)
        assert view["result"]["undo"]["press_id"] == undo_id
        view = _wait(client, ref, lambda v: v["result"]["undo"]["state"] != "running")
    assert view["result"]["undo"]["state"] == "done"
    assert view["result"]["undo"]["done"] == 3
    assert view["result"]["press"]["undone_at"] is not None
    assert view["canUndo"] is False


# ── the note beside the warning ───────────────────────────────────────────────


class _GroupHandler:
    """Two alert groups whose alert count the grid did not give."""

    item_type = "alert_group"

    async def resolve(self, state: Any, flt: Any, ids: Any) -> list[Target]:
        return [Target("alert_group", f"g{n}", None, f"ET GROUP {n}", None) for n in range(2)]

    async def plan(self, state: Any, verb: str, targets: list[Target], flt: Any) -> Plan | None:
        if verb != "acknowledge":
            return None
        return Plan(
            verb="acknowledge",
            applies=len(targets),
            alerts=120,
            alerts_known=False,
            writes_so=True,
            can_undo=False,
        )

    async def apply(self, ctx: Any, verb: Any, targets: Any) -> AsyncIterator[ItemResult]:
        for target in targets:
            yield ItemResult(target.type, target.id, "done")

    async def undo(self, ctx: Any, verb: Any, done: Any) -> AsyncIterator[ItemResult]:
        for item in done:
            yield item


def test_a_grid_write_card_keeps_the_rest_of_its_note(client: TestClient) -> None:
    # The real handler goes back after the test. Without it a later test of
    # the same worker found no handler of the alert groups.
    real = bulk_verbs.registered().get("alert_group")
    bulk_verbs.register(_GroupHandler())  # type: ignore[arg-type]
    try:
        ref = card(
            client,
            "Acknowledge all alert groups older than 30 days",
            bulk_call(verb="acknowledge", item_types=["alert_group"]),
        )
        view = _view(client, ref)
    finally:
        bulk_verbs.unregister("alert_group")
        if real is not None:
            bulk_verbs.register(real)
    assert view["warning"] == "This writes to Security Onion. No undo exists."
    assert view["note"] == "The grid did not answer. The alert count is not known."


def test_a_grid_write_card_with_no_more_than_the_warning_has_no_note(client: TestClient) -> None:
    (inv_id,) = seed(client, [1])
    ref = card(client, f"poke {inv_id}", action_call("probe.grid", {"ids": [inv_id]}))
    view = _view(client, ref)
    assert view["warning"] == "This writes to Security Onion. No undo exists."
    assert view["note"] == ""


# ── the filter of a bulk card ─────────────────────────────────────────────────


def test_a_bulk_card_states_its_filter_and_drops_a_link_that_cannot_carry_it(
    client: TestClient,
) -> None:
    seed(client, [40, 50, 2, 3])
    ref = card(
        client,
        "Archive the false positive investigations of rule ET RULE 0 older than 30 days",
        bulk_call(
            verb="archive",
            item_types=["investigation"],
            verdicts=["false_positive"],
            rules=["ET RULE 0"],
        ),
    )
    stored = proposal(client, ref["id"]).params
    # The investigations list carries no verdict and no rule in its link.
    assert stored["console_href"] is None
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["consoleHref"] is None
    assert body["lines"][:3] == [
        "The filter names 1 type: investigation.",
        "The filter names 1 verdict: false positive.",
        "The filter names 1 rule.",
    ]


def test_a_bulk_card_with_no_filter_says_so_and_links_its_list(client: TestClient) -> None:
    seed(client, [40, 50, 2, 3])
    ref = card(
        client,
        "Archive all investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["lines"][0] == "The filter names 1 type: investigation."
    # The Investigations page offers no preset "older than 30 days", so the
    # link holds the custom window to the cut (recheck 2026-12-16, finding 20).
    assert body["consoleHref"].startswith("/investigations?range=custom&from=1970-01-01")
    # The list of investigations reads no type in its link.
    assert "type=" not in body["consoleHref"]


def test_a_bulk_card_by_ids_has_no_list_link(client: TestClient) -> None:
    ids = seed(client, [40, 50])
    ref = card(
        client,
        f"Archive investigation {ids[0]}",
        bulk_call(verb="archive", item_types=["investigation"], ids=[ids[0]]),
    )
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["consoleHref"] is None
    assert body["lines"][0] == "The card names 1 record by id."


def _bulk_params(**kw: Any) -> Any:
    from soc_ai.webui.chat_actions.catalog_bulk import BulkParams

    return BulkParams(**kw)


@pytest.mark.parametrize("severity", ["high", "medium", "low", "unknown"])
def test_a_card_of_a_lower_severity_has_no_list_link(severity: str) -> None:
    """The card holds each group with one alert of the severity. The page filters
    by the worst severity of the group, so it leaves out a group of 4 Low
    alerts and 1 High alert under "Low"."""
    from soc_ai.webui.chat_actions.catalog_bulk import list_href

    since = datetime(2026, 12, 1, tzinfo=UTC)
    until = datetime(2026, 12, 8, tzinfo=UTC)
    assert list_href("alerts", _bulk_params(severity=[severity]), since, until) is None
    # NEGATIVE CONTROL: no severity is worse than critical, so both lists agree.
    critical = list_href("alerts", _bulk_params(severity=["critical"]), since, until)
    assert critical is not None and "sev=critical" in critical
    plain = list_href("alerts", _bulk_params(q="ET"), since, until)
    assert plain is not None and "sev=" not in plain


def test_the_list_link_of_a_bulk_card_names_the_view_of_its_page() -> None:
    """Each list link opens the view of the card (integration, 2026-12-15).

    Needs you reads one reason, so two reasons have no link. Needs you has no
    Archived view, so a Restore there has no link. The leads keep their
    Archived view in ``leads_archived``, and the hunts need ``tab=hunts``.
    """
    from soc_ai.webui.chat_actions.catalog_bulk import list_href

    since = datetime(2026, 12, 1, tzinfo=UTC)
    until = datetime(2026, 12, 8, tzinfo=UTC)
    one = list_href("needs_you", _bulk_params(reasons=["high_stakes"]), since, until)
    assert one is not None and "reason=high_stakes" in one
    two = _bulk_params(reasons=["high_stakes", "weak_evidence"])
    assert list_href("needs_you", two, since, until) is None
    assert list_href("needs_you", _bulk_params(), since, until, restore=True) is None
    leads = list_href("leads", _bulk_params(), since, until, restore=True)
    assert leads is not None
    assert "tab=leads" in leads and "leads_archived=only" in leads
    assert "&archived=" not in leads
    hunts = list_href("hunts", _bulk_params(), since, until, restore=True)
    assert hunts is not None
    assert "tab=hunts" in hunts and "archived=only" in hunts
    camps = list_href("campaigns", _bulk_params(), since, until, restore=True)
    assert camps is not None and "archived=only" in camps and "tab=" not in camps
