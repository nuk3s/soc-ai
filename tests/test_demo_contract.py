"""The settings, the predicates, the words and the names of the interactive demo."""

from __future__ import annotations

import re
import secrets
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError
from soc_ai.config import Settings
from soc_ai.demo import guard, limits
from soc_ai.demo.guard import (
    DEMO_REFUSALS,
    DemoCopyStatusOut,
    actions_closed,
    demo_copies,
    demo_public_origin,
    interactive,
    is_demo,
)
from soc_ai.store import config_overrides

from tests.conftest import _base_settings_kwargs
from tests.test_demo_mode import _app_client

NAMES = ("soc_ai_demo_copies", "soc_ai_demo_public_origin")


def _settings(**over: object) -> Settings:
    return Settings(**{**_base_settings_kwargs(), **over})


def test_the_defaults_are_0_and_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in NAMES:
        monkeypatch.delenv(name.upper(), raising=False)
    settings = _settings()
    assert settings.soc_ai_demo_copies == 0
    assert settings.soc_ai_demo_public_origin == ""


def test_the_environment_sets_both(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOC_AI_DEMO", "true")
    monkeypatch.setenv("SOC_AI_DEMO_COPIES", "30")
    monkeypatch.setenv("SOC_AI_DEMO_PUBLIC_ORIGIN", "https://demo.example.com/")
    settings = _settings()
    assert demo_copies(settings) == 30
    assert demo_public_origin(settings) == "https://demo.example.com"


@pytest.mark.parametrize("copies", [-1, limits.MAX_COPIES + 1, "many"])
def test_a_number_outside_the_cap_is_refused(copies: object) -> None:
    with pytest.raises(ValidationError):
        _settings(soc_ai_demo_copies=copies)
    assert _settings(soc_ai_demo_copies=limits.MAX_COPIES).soc_ai_demo_copies == 100


@pytest.mark.parametrize("empty", ["", "  "])
def test_an_empty_number_of_copies_is_0(monkeypatch: pytest.MonkeyPatch, empty: str) -> None:
    """As docker/demo-entrypoint.sh reads it. A host can set a variable with no value."""
    monkeypatch.setenv("SOC_AI_DEMO_COPIES", empty)
    for demo in (False, True):
        settings = _settings(soc_ai_demo=demo)
        assert settings.soc_ai_demo_copies == 0
        assert not interactive(settings)


@pytest.mark.parametrize("bad", ["many", "-1", "5.5", "none", "101"])
def test_each_other_bad_value_of_the_environment_is_refused(
    monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    monkeypatch.setenv("SOC_AI_DEMO_COPIES", bad)
    with pytest.raises(ValidationError, match="soc_ai_demo_copies"):
        _settings()


@pytest.mark.parametrize(
    ("given", "held"),
    [
        ("", ""),
        ("  ", ""),
        ("https://Demo.Example.com", "https://demo.example.com"),
        ("https://demo.example.com:443/", "https://demo.example.com"),
        ("http://192.0.2.10:8080", "http://192.0.2.10:8080"),
        ("http://[2001:db8::1]:80", "http://[2001:db8::1]"),
    ],
)
def test_the_origin_takes_the_form_of_the_browser(given: str, held: str) -> None:
    assert _settings(soc_ai_demo_public_origin=given).soc_ai_demo_public_origin == held


@pytest.mark.parametrize(
    "bad",
    [
        "*",
        "null",
        "demo.example.com",
        "ftp://demo.example.com",
        "https://",
        "https://*.example.com",
        "https://demo.example.com/app",
        "https://demo.example.com?",
        "https://demo.example.com#a",
        "https://name@demo.example.com",
        "https://a.example.com,https://b.example.com",
        "https://demo.example.com:99999",
    ],
)
def test_an_origin_of_another_form_is_refused(bad: str) -> None:
    with pytest.raises(ValidationError, match="SOC_AI_DEMO_PUBLIC_ORIGIN must be one"):
        _settings(soc_ai_demo_public_origin=bad)


@pytest.mark.parametrize(
    ("demo", "copies", "is_interactive", "closed"),
    [
        (False, 0, False, False),
        (False, 5, False, False),
        (True, 0, False, True),
        (True, 5, True, False),
    ],
)
def test_each_flag_alone(demo: bool, copies: int, is_interactive: bool, closed: bool) -> None:
    settings = _settings(
        soc_ai_demo=demo,
        soc_ai_demo_copies=copies,
        soc_ai_demo_public_origin="https://demo.example.com",
    )
    assert is_demo(settings) is demo
    assert interactive(settings) is is_interactive
    assert demo_copies(settings) == (copies if demo else 0)
    assert actions_closed(settings) is closed
    assert bool(demo_public_origin(settings)) is is_interactive


def test_a_mock_or_a_wrong_type_opens_nothing() -> None:
    assert not interactive(MagicMock())
    assert not actions_closed(MagicMock())
    for copies in (True, "5", None, MagicMock(), -1):
        settings = SimpleNamespace(soc_ai_demo=True, soc_ai_demo_copies=copies)
        assert not interactive(settings)
        assert actions_closed(settings)
    assert actions_closed(SimpleNamespace(soc_ai_demo=True))


@pytest.mark.parametrize("name", NAMES)
def test_the_console_and_the_api_cannot_set_it(name: str) -> None:
    assert not config_overrides.is_editable(name)
    # A row of the store cannot set it at the start.
    settings = _settings()
    config_overrides.apply_to_settings(settings, {name: "7"})
    assert getattr(settings, name) == Settings.model_fields[name].default

    with _app_client(settings) as client:
        for path in ("config/setting", "config/danger/setting", "config/api-keys"):
            body = {"key": name, "value": "7", "confirm": name}
            answer = client.post(f"/api/v1/{path}", json=body)
            assert answer.status_code in {400, 404}, answer.text
            assert answer.json()["detail"]["reason"].startswith("unknown_")
        assert name not in client.get("/api/v1/config").text
    assert getattr(settings, name) == Settings.model_fields[name].default


def test_each_refusal_reads_as_a_sentence_of_the_demo() -> None:
    """The console finds a demo refusal by its first words (``isDemoSentence``)."""
    for refusal in DEMO_REFUSALS:
        assert re.match(r"The (read-only |public )?demo ", refusal.hint), refusal
        assert refusal.content() == {"detail": {"reason": refusal.reason, "hint": refusal.hint}}
        assert refusal.headers().get("Retry-After") == (
            str(refusal.retry_after) if refusal.retry_after else None
        )
    assert {r.reason for r in DEMO_REFUSALS} == {
        "demo_mode",
        "demo_cookie",
        "demo_origin",
        "demo_ended",
        "demo_too_large",
        "demo_limit",
        "demo_rate",
        "demo_busy",
        "demo_full",
        "demo_overload",
    }
    texts = (guard.DEMO_ADMIN_OFF_HINT, guard.DEMO_NO_ALERT_HINT, guard.DEMO_NO_CARD_HINT)
    for text in (*texts, guard.DEMO_NO_ANSWER_TEXT):
        assert text.startswith("The demo ")


def test_the_hint_of_a_visitor_at_a_limit_names_the_time_of_its_counts() -> None:
    """The registry keeps a count for ``COPY_LIFE_SECONDS`` after the first copy."""
    assert limits.COPY_LIFE_SECONDS == 2 * 3600
    assert "in two hours" in guard.REFUSE_VISITOR_LIMIT.hint
    # These counts go on after a reset, so the hint must not name one.
    assert "eset" not in guard.REFUSE_VISITOR_LIMIT.hint


def test_no_new_text_calls_the_demo_read_only() -> None:
    """A demo with copies is not read-only, so none of its texts may say so."""
    for text in (*(r.hint for r in DEMO_REFUSALS), guard.DEMO_COPY_ENDED_NOTE):
        assert "read-only" not in text


def test_the_status_has_the_three_fields_of_the_contract() -> None:
    status = DemoCopyStatusOut(copy_state="active", ends_at="2026-12-23T12:00:00Z")
    assert status.model_dump(by_alias=True) == {
        "demo": True,
        "interactive": True,
        "copy": "active",
        "endsAt": "2026-12-23T12:00:00Z",
    }
    assert DemoCopyStatusOut(copy_state="none").model_dump(by_alias=True)["endsAt"] is None


def test_a_token_of_the_view_has_the_form_of_the_contract() -> None:
    token = secrets.token_urlsafe(limits.GRID_VIEW_TOKEN_BYTES)
    assert re.fullmatch(limits.GRID_VIEW_TOKEN_PATTERN, token)
    assert limits.GRID_VIEW_PATH.format(token=token) == f"/demo-view/{token}"
