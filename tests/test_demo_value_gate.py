"""The value gate reads the documentation addresses of the sample data in the interactive demo.

The gate takes an address that a true positive names, and it asks for a record that holds
the address. A deployment reads global addresses only. The sample data has a documentation
address for each external host, so without the switch the gate would check none of them.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from soc_ai.agent import orchestrator
from soc_ai.agent.gates import _enforce_decisive_value_support
from soc_ai.config import Settings

from tests.test_agent import _make_ctx, _make_vpn_icmp_enriched, _run_synth_first_icmp_investigation
from tests.test_verdict_change import _report


@pytest.mark.parametrize("address", ["192.0.2.182", "198.51.100.42", "203.0.113.21"])
def test_the_gate_reads_a_documentation_address_in_the_demo_only(address: str) -> None:
    report = _report(summary=f"The workstation sent data to {address}.")

    def verdict(**switch: bool) -> str:
        checked: Any = _enforce_decisive_value_support(
            report,
            _make_vpn_icmp_enriched(),
            {},
            targeted_messages=None,
            targeted_tool_results=None,
            **switch,
        )
        return str(checked.verdict)

    assert verdict() == "true_positive"
    assert verdict(sample_data=False) == "true_positive"
    # No record of the investigation holds the address.
    assert verdict(sample_data=True) == "needs_more_info"


@pytest.mark.parametrize(
    ("demo", "copies", "expected"),
    [(False, 0, False), (False, 5, False), (True, 0, False), (True, 5, True)],
)
async def test_an_investigation_sets_the_switch_from_the_demo(
    settings_kratos: Settings, demo: bool, copies: int, expected: bool
) -> None:
    ctx = _make_ctx(settings_kratos)
    ctx.settings = ctx.settings.model_copy(
        update={"soc_ai_demo": demo, "soc_ai_demo_copies": copies}
    )
    with patch.object(
        orchestrator,
        "_synth_first_post_validate",
        wraps=orchestrator._synth_first_post_validate,
    ) as gates:
        await _run_synth_first_icmp_investigation(ctx)
    assert gates.call_args_list
    assert {call.kwargs["sample_data"] for call in gates.call_args_list} == {expected}
