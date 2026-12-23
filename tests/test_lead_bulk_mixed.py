"""A Dismiss press of Needs you that holds leads and campaigns (review of lane D, finding 6).

The two types have reasons that share no value: the lead reasons of the lead
form, and the close reasons of a campaign. The engine merges the options of
the plans in type order, so the plan named the campaign reasons only, and
the lead handler failed each lead with ``no_reason`` for any pick.

The lead plan now names its reasons under a key of its own,
``lead_reasons``, which the merge keeps beside ``reasons``. A press sends the
reason of the leads in ``options["lead_reason"]``, and the reason of the
press goes to the other type. The campaign handler below is a stand-in with
the plan shape of the campaign handler.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import leads as leads_store
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_verbs import ItemResult, Plan, Target

from tests.test_bulk_press import ORIGIN, Audit
from tests.test_lead_archive import seed_lead

# The close reasons of a campaign, as the campaign handler names them.
CLOSE_REASONS = (
    ("handled_outside", "Handled outside soc-ai"),
    ("accepted_risk", "Accepted risk"),
    ("test_over", "Test that is over"),
    ("false_positive", "False positive"),
)


class StandInCampaign:
    """The plan shape of the campaign handler: Dismiss names its own reasons."""

    item_type = "campaign"

    async def resolve(self, state: Any, flt: Any, ids: list[str] | None) -> list[Target]:
        return [Target("campaign", i, None, f"Campaign {i}", None) for i in (ids or [])]

    async def plan(self, state: Any, verb: str, targets: list[Target], flt: Any) -> Plan | None:
        if verb != "dismiss":
            return None
        return Plan(
            verb="dismiss",
            applies=len(targets),
            options={"reasons": [{"value": v, "label": label} for v, label in CLOSE_REASONS]},
        )

    async def apply(self, ctx: Any, verb: str, targets: list[Target]) -> AsyncIterator[ItemResult]:
        ok = ctx.reason in {v for v, _ in CLOSE_REASONS}
        for t in targets:
            yield ItemResult(
                "campaign", t.id, "done" if ok else "skipped", None if ok else "no_reason"
            )

    async def undo(self, ctx: Any, verb: str, done: list[ItemResult]) -> AsyncIterator[ItemResult]:
        for d in done:
            yield ItemResult("campaign", d.id, "done")


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch(
            "soc_ai.main.get_settings",
            return_value=settings_kratos.model_copy(update={"lead_auto_hunt": False}),
        ),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = Audit()
            before = bulk_verbs.handler_for("campaign")
            bulk_verbs.register(StandInCampaign())  # type: ignore[arg-type]
            try:
                yield test_client
            finally:
                bulk_verbs.unregister("campaign")
                if before is not None:
                    bulk_verbs.register(before)


def _preview(client: TestClient, lead: int) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/preview",
        json={
            "scope": "needs_you",
            "ids": [{"type": "lead", "id": str(lead)}, {"type": "campaign", "id": "9"}],
        },
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def _dismiss_plan(answer: dict[str, Any]) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == "dismiss")


def _press(client: TestClient, answer: dict[str, Any], **body: Any) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/execute",
        json={
            "token": answer["token"],
            "verb": "dismiss",
            "expected": _dismiss_plan(answer)["applies"],
            **body,
        },
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def test_the_plan_of_a_mixed_dismiss_names_the_reasons_of_the_leads(client: TestClient) -> None:
    lead = seed_lead(client)
    plan = _dismiss_plan(_preview(client, lead))
    assert plan["applies"] == 2
    # The merge kept the campaign reasons in ``reasons``.
    assert [r["value"] for r in plan["options"]["reasons"]] == [v for v, _ in CLOSE_REASONS]
    # The reasons of the leads stay beside them.
    assert [r["value"] for r in plan["options"]["lead_reasons"]] == list(
        leads_store.DISMISS_REASONS
    )


def test_a_mixed_dismiss_with_a_reason_for_each_type_dismisses_both(client: TestClient) -> None:
    lead = seed_lead(client)
    out = _press(
        client,
        _preview(client, lead),
        reason="handled_outside",
        options={"lead_reason": "duplicate"},
    )
    assert (out["done"], out["failed"], out["skipped"]) == (2, [], [])
    assert client.get(f"/api/v1/hunts/leads/{lead}").json()["status"] == "dismissed"


def test_a_mixed_dismiss_with_no_reason_of_the_leads_fails_only_the_leads(
    client: TestClient,
) -> None:
    # NEGATIVE CONTROL: the reason of the press is no lead reason, and no
    # reason of the leads came with it.
    lead = seed_lead(client)
    out = _press(client, _preview(client, lead), reason="handled_outside")
    assert out["done"] == 1
    assert [(f["type"], f["reason"]) for f in out["failed"]] == [("lead", "no_reason")]
    assert client.get(f"/api/v1/hunts/leads/{lead}").json()["status"] == "open"


def test_a_lead_reason_that_the_form_does_not_hold_is_no_reason(client: TestClient) -> None:
    lead = seed_lead(client)
    out = _press(
        client,
        _preview(client, lead),
        reason="handled_outside",
        options={"lead_reason": "handled_outside"},
    )
    assert [(f["type"], f["reason"]) for f in out["failed"]] == [("lead", "no_reason")]
