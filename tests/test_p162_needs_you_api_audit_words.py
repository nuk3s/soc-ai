"""The refusal of a bulk press with no audit record states the one shared sentence (HHC-51)."""

from __future__ import annotations

from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.webui import bulk_verbs


def test_the_refusal_of_a_press_states_the_shared_sentence() -> None:
    shown = bulk_verbs._HINT_AUDIT
    assert shown == (
        f"{AUDIT_FAILING} The press changed nothing. Press again when the audit trail works."
    )
    assert "intent record" not in shown
