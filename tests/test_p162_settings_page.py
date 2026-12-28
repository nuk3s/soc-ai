"""The name of the alerts query in Settings and in the doctor (SS-10)."""

from __future__ import annotations

from soc_ai import doctor
from soc_ai.store import config_overrides


def test_the_alerts_query_is_named_after_the_console() -> None:
    spec = config_overrides.WHITELIST_BY_KEY["webui_alerts_query"]
    assert spec.label == "Alerts query of the console (OQL)"
    hint = doctor._alert_filter_hint("tags:alert")
    assert "In Settings it is Queries, then Alerts query of the console." in hint
    assert "Web-UI" not in hint


def test_the_doctor_hint_names_the_press_that_saves_the_query() -> None:
    hint = doctor._alert_filter_hint("tags:alert")
    assert (
        "Select Apply changes to save it. The saved value applies at once and overrides "
        "the value in the environment file." in hint
    )
    assert "saves at once" not in hint
