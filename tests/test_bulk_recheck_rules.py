"""The fixes of the recheck of the dogfood fixes (2026-12-16), for the Dismiss plans.

Each test names the finding of the recheck that it holds. The plan of a
Dismiss must count what the press then does.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers import rule as rule_handler

from tests.test_lead_archive import seed_lead
from tests.test_rule_bulk_handler import RULES, execute, plan_of, preview, seed
from tests.test_rule_decision_api import _client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(
        settings_kratos.model_copy(update={"auto_ack_fp_enabled": True, "lead_auto_hunt": False})
    )


def _ids(*pairs: tuple[str, str]) -> list[dict[str, str]]:
    return [{"type": t, "id": i} for t, i in pairs]


# ── finding 17: a rule that is left open already is a skip of the plan ───────


def test_the_dismiss_plan_counts_a_rule_that_is_left_open_already_as_a_skip(
    client: TestClient,
) -> None:
    seed(client, "ev-a", RULES[0])
    seed(client, "ev-b", RULES[1])
    first = preview(client, ids=_ids(("rule", RULES[0])))
    assert execute(client, first, "dismiss").json()["done"] == 1
    answer = preview(client, ids=_ids(("rule", RULES[0]), ("rule", RULES[1])))
    plan = plan_of(answer, "dismiss")
    assert plan["applies"] == 1, plan
    assert {"reason": "rule_left_open", "count": 1} in plan["skips"]
    press = execute(client, answer, "dismiss").json()
    assert press["done"] == plan["applies"]
    assert [s["reason"] for s in press["skipped"]] == ["rule_left_open"]


# ── finding 18: the Dismiss plans of the types share the cap of replays ──────


def test_the_dismiss_plans_of_rules_and_a_lead_share_the_cap_of_replays(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(client, "ev-a", RULES[0])
    seed(client, "ev-b", RULES[1])
    lead = seed_lead(client)
    monkeypatch.setattr(rule_handler, "INNER_CALL_CAP", 2)
    monkeypatch.setattr(bulk_verbs, "INNER_CALL_CAP", 2)
    answer = preview(client, ids=_ids(("rule", RULES[0]), ("rule", RULES[1]), ("lead", str(lead))))
    plan = plan_of(answer, "dismiss")
    assert plan["applies"] == 2, plan
    assert {"reason": "over_cap", "count": 1} in plan["skips"]
    press = execute(client, answer, "dismiss", reason="duplicate").json()
    assert press["done"] == plan["applies"], (plan, press)
