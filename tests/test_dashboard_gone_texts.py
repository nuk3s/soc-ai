"""The texts that sent the operator to the Dashboard.

The design refresh of 2026-11-22 removed the Dashboard. A stored /dashboard
link opens the queue, Needs you. The Verdict quality panel and its Run now
button are on Status, and the general scope of Ask soc-ai has no card. Two
Settings help texts, the demo reply of the general chat and the volume notes
of docs/DOCKER.md still named the Dashboard as the place of those surfaces.
An operator who follows them lands on a page that has none of them. The same
check reads the help of the CLI, the operator guides and docker-compose.yml.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import pytest
from soc_ai import cli
from soc_ai.demo.chat import SUGGESTED_NOTE, canned_reply
from soc_ai.store import config_overrides as cfg
from soc_ai.webui import general_chat_manager, host_chat_manager, lead_chat_manager

_ROOT = Path(__file__).resolve().parents[1]
_DASHBOARD = re.compile(r"\bdashboard\b", re.IGNORECASE)


def _help(key: str) -> str:
    return cfg.WHITELIST_BY_KEY[key].help


def test_no_settings_help_names_the_dashboard() -> None:
    hits = [s.key for s in cfg.WHITELIST if _DASHBOARD.search(f"{s.label} {s.help}")]
    assert hits == [], f"the help of {hits} still names the Dashboard"


def test_the_nightly_eval_help_names_the_panel_on_status() -> None:
    text = _help("eval_nightly_enabled")
    assert "the Verdict quality trend on Status" in text
    assert "the Run now button on Status" in text


def test_the_general_chat_help_keeps_its_facts() -> None:
    """Negative control: only the clause about the card goes. The switch still
    takes the general scope away, and the other scopes stay on."""
    text = _help("general_chat_enabled")
    assert "The general scope then leaves the console." in text
    assert "The investigation, host, lead and hunt scopes stay on." in text


@pytest.mark.parametrize(
    "reply",
    [general_chat_manager.DEMO_REPLY, host_chat_manager.DEMO_REPLY, lead_chat_manager.DEMO_REPLY],
    ids=["general", "host", "lead"],
)
def test_no_demo_chat_reply_names_the_dashboard(reply: str) -> None:
    assert not _DASHBOARD.search(reply), reply


@pytest.mark.parametrize(
    "reply",
    [general_chat_manager.DEMO_REPLY, host_chat_manager.DEMO_REPLY, lead_chat_manager.DEMO_REPLY],
    ids=["general", "host", "lead"],
)
def test_no_demo_chat_reply_uses_the_first_person(reply: str) -> None:
    """Final review F15. The recorded answers name soc-ai. The fixed reply said
    "I answer" and "I propose"."""
    assert not re.search(r"\bI\b", reply), reply
    assert "soc-ai answers" in reply
    assert "soc-ai proposes a hunt" in reply


def test_the_fallback_reply_of_an_investigation_and_a_hunt_names_soc_ai() -> None:
    """Final review F15. The chat of an investigation and the chat of a hunt answer
    an off-script question with this reply. It said "I can't" and "I'd"."""
    reply = canned_reply(None, "investigation", "x", "Which process opened the socket?")
    assert not re.search(r"\bI\b", reply), reply
    assert reply.startswith("This is a recorded demo, so soc-ai runs no live analysis here.")
    assert reply.endswith(SUGGESTED_NOTE)


def test_the_general_demo_reply_still_states_the_demo() -> None:
    """Negative control: the reply still tells the visitor why no answer comes."""
    reply = general_chat_manager.DEMO_REPLY
    assert reply.startswith("This is a recorded demo.")
    assert "queries a real Security Onion grid and calls a model" in reply


def test_the_docker_guide_names_the_verdict_quality_panel_on_status() -> None:
    text = (_ROOT / "docs" / "DOCKER.md").read_text(encoding="utf-8")
    assert not _DASHBOARD.search(text), _DASHBOARD.search(text)
    flat = " ".join(text.split())
    assert "the Verdict quality panel on Status" in flat
    assert "The Verdict quality panel on Status also has a Run now button." in flat


class _Parsed(Exception):
    def __init__(self, parser: argparse.ArgumentParser) -> None:
        self.parser = parser


def _cli_help_texts(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Every help text of the soc-ai CLI, by the command and the option."""

    def _stop(self: argparse.ArgumentParser, *_a: Any, **_k: Any) -> Any:
        raise _Parsed(self)

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _stop)
    with pytest.raises(_Parsed) as caught:
        cli.main()
    texts: dict[str, str] = {}

    def _walk(parser: argparse.ArgumentParser, where: str) -> None:
        texts[where] = parser.description or ""
        for action in parser._actions:
            texts[f"{where} {'/'.join(action.option_strings) or action.dest}"] = action.help or ""
            if isinstance(action, argparse._SubParsersAction):
                for name, child in action.choices.items():
                    _walk(child, f"{where} {name}")

    _walk(caught.value.parser, "soc-ai")
    return texts


def test_no_cli_help_names_the_dashboard(monkeypatch: pytest.MonkeyPatch) -> None:
    texts = _cli_help_texts(monkeypatch)
    hits = [where for where, text in texts.items() if _DASHBOARD.search(text)]
    assert hits == [], hits


def test_the_cli_help_walk_reads_the_eval_nightly_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative control: the walk reaches the option that named the Dashboard."""
    texts = _cli_help_texts(monkeypatch)
    assert "The Alerts page shows the same alerts" in texts["soc-ai eval-nightly --oql"]


# The guides an operator follows. The history pages, the release notes and the
# plans under docs/ keep their words. A guide names the Dashboard only to say
# that it is gone.
_GUIDES = [*sorted((_ROOT / "docs").glob("*.md")), _ROOT / "README.md", _ROOT / "CONTRIBUTING.md"]
_GONE = re.compile(
    r"Dashboard is gone|before the design refresh of 2026-11-22|monitor-dashboard"
    r"|A stored link to `/app/dashboard` opens the same page"
)


@pytest.mark.parametrize("guide", _GUIDES, ids=lambda p: p.name)
def test_a_guide_names_the_dashboard_only_to_say_that_it_is_gone(guide: Path) -> None:
    flat = " ".join(guide.read_text(encoding="utf-8").split())
    sentences = re.split(r"(?<=[.!?])\s+", flat)
    hits = [s for s in sentences if _DASHBOARD.search(s) and not _GONE.search(s)]
    assert hits == [], hits


def test_the_compose_file_names_the_verdict_quality_panel() -> None:
    text = (_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert not _DASHBOARD.search(text)
    assert "Verdict quality panel on Status" in " ".join(text.split())
