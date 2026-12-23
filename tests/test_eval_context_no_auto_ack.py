"""The eval contexts never acknowledge an alert in Security Onion.

The quality eval investigates real alerts with the real Security Onion auth,
and its context has no audit logger. The automatic acknowledge of a false
positive reads ``ctx.settings.auto_ack_fp_enabled``, and with no audit logger
``execute_write_tool`` writes no intent record. So an eval context that kept
the operator's setting could acknowledge a real alert with no audit record.
The backtest already turns the setting off in its copy of the context
(``soc_ai.webui.backtest``); the two eval builders do the same.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.eval import harness, journey_runner


@pytest.mark.parametrize("operator_choice", [True, False])
async def test_the_harness_context_turns_off_the_automatic_acknowledge(
    settings_kratos: Settings, operator_choice: bool
) -> None:
    live = settings_kratos.model_copy(update={"auto_ack_fp_enabled": operator_choice})
    ctx = harness._build_context(live)
    try:
        assert ctx.audit is None
        assert ctx.settings.auto_ack_fp_enabled is False
        # The copy leaves the live settings alone.
        assert live.auto_ack_fp_enabled is operator_choice
    finally:
        await ctx.elastic.aclose()
        await ctx.auth.aclose()


@pytest.mark.parametrize("operator_choice", [True, False])
def test_the_journey_context_turns_off_the_automatic_acknowledge(
    settings_kratos: Settings, operator_choice: bool
) -> None:
    live = settings_kratos.model_copy(update={"auto_ack_fp_enabled": operator_choice})
    stub: Any = object()
    ctx = journey_runner._eval_context(live, auth=stub, elastic=stub, db_sessionmaker=None)
    assert ctx.audit is None
    assert ctx.settings.auto_ack_fp_enabled is False
    assert live.auto_ack_fp_enabled is operator_choice
