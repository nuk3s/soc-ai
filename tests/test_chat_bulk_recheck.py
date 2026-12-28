"""The fixes of the recheck of the dogfood fixes (2026-12-16), for the bulk chat proposals.

Each test names the finding of the recheck that it holds.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui.chat_actions import propose as propose_mod
from soc_ai.webui.inproc import Caller

from tests.test_rule_bulk_handler import RULES, seed
from tests.test_rule_decision_api import _client

WEAK = RULES[1]


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def _ask(client: TestClient, question: str, **args: Any) -> tuple[dict[str, Any], int]:
    app = client.app

    async def work() -> tuple[dict[str, Any], int]:
        ctx = propose_mod.TurnCtx(
            state=app.state,  # type: ignore[attr-defined]
            caller=Caller("admin", "admin"),
            scope_kind="general",
            scope_key=None,
            question=question,
            own_turns=(),
            surface="general",
            thread_ref="general:recheck",
            app=app,
        )
        sink: propose_mod.ActionSink = []
        out = await propose_mod.propose_bulk(ctx, sink, **args)
        return out, len(sink)

    found: tuple[dict[str, Any], int] = client.portal.call(work)  # type: ignore[attr-defined]
    return found


# ── finding 22: a rule with weak evidence only is no absent rule ─────────────


def test_a_rule_with_weak_evidence_only_is_named_with_its_skip_and_the_option(
    client: TestClient,
) -> None:
    seed(client, "weak-1", WEAK, reason="below_threshold", confidence=0.5)
    weak, cards = _ask(
        client,
        f"Acknowledge the alerts of the rule {WEAK}",
        verb="acknowledge",
        item_types=["rule"],
        rules=[WEAK],
    )
    assert cards == 0
    assert weak["reason"] == "none_applies", weak
    assert weak["hint"] == (
        "1 rule matches the request. Acknowledge applies to none of them: 1 has weak evidence "
        "for each open false positive that the press can take. The operator can ask "
        "to include the false positives with weak evidence."
    )
    absent, _ = _ask(
        client,
        "Acknowledge the alerts of the rule ET NOPE absent",
        verb="acknowledge",
        item_types=["rule"],
        rules=["ET NOPE absent"],
    )
    assert absent["reason"] == "no_targets", absent
    included, cards = _ask(
        client,
        f"Acknowledge the alerts of the rule {WEAK} and include the false positives "
        "with weak evidence",
        verb="acknowledge",
        item_types=["rule"],
        rules=[WEAK],
        include_weak=True,
    )
    assert included["recorded"] is True, included
    assert cards == 1
