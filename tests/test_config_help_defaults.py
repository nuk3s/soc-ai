"""A default that the help text of a setting states is the default of the setting.

The help of ``auto_ack_fp_enabled`` said "The default is on" while the
default is off, so an operator could take unattended writes to Security Onion
for the shipped state.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store.config_overrides import WHITELIST_BY_KEY

_SWITCH = re.compile(r"\bdefault is (on|off)\b|\b(On|Off) is the default\b")
_NUMBER = re.compile(r"\bdefault is (\d+(?:\.\d+)?)")


def _stated(text: str) -> bool | float | None:
    """The default that a help text states, or None when it states no switch and no number."""
    if switch := _SWITCH.search(text):
        return (switch[1] or switch[2]).lower() == "on"
    if number := _NUMBER.search(text):
        return float(number[1])
    return None


STATED = {
    key: (spec.attr, stated)
    for key, spec in WHITELIST_BY_KEY.items()
    if (stated := _stated(spec.help or "")) is not None
}


@pytest.mark.parametrize("key", sorted(STATED))
def test_the_help_states_the_default_of_the_setting(key: str) -> None:
    attr, stated = STATED[key]
    default: Any = Settings.model_fields[attr].get_default(call_default_factory=True)
    assert isinstance(default, bool) == isinstance(stated, bool)
    assert default == stated


def test_the_check_reads_each_form_of_a_stated_default() -> None:
    """Negative control: the check must find the texts that it holds."""
    assert _stated("The default is on. A text.") is True
    assert _stated("Off is the default and calls no webhook.") is False
    assert _stated("The tuned default is 0.2.") == 0.2
    assert _stated("A text with no default.") is None
    assert {"auto_ack_fp_enabled", "notify_enabled", "rule_decision_days"} <= set(STATED)
