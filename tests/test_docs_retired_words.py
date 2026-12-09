"""The retired words in the published guides.

The owner rule of 2026-09-19 makes "type" the word for a kind of thing in every
text that a person reads. Identifiers keep `kind`. CLAUDE.md retires "run" as a
noun for an investigation, and a hunt is an investigation. The design refresh
of 2026-11-22 wrote "Two kinds of older links" in docs/WEBUI_GUIDE.md and kept
"the list of agent runs" in docs/HUNTING.md. Neither test of the prose
standard reads those words in the docs.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_DOCS = Path(__file__).resolve().parents[1] / "docs"
_GUIDES = sorted(_DOCS.glob("*.md"))

_KIND = re.compile(r"\bkinds?\b", re.IGNORECASE)
# "agent run" as a noun: after "an", a determiner or a word that holds a list.
# "the agent runs" is left out: it is the verb ("before the agent runs").
_AGENT_RUN_NOUN = re.compile(
    r"\b(an|of|holds?|lists?|these|each|every)\s+agent\s+runs?\b", re.IGNORECASE
)


def _strip(text: str) -> str:
    """The text without its code blocks and code spans, on one line."""
    text = re.sub(r"```.*?```", " ", text, flags=re.DOTALL)
    return " ".join(re.sub(r"`[^`\n]*`", " ", text).split())


def _prose(path: Path) -> str:
    return _strip(path.read_text(encoding="utf-8"))


def test_the_guides_are_found() -> None:
    names = {p.name for p in _GUIDES}
    assert {"WEBUI_GUIDE.md", "HUNTING.md", "AGENT_TOOLS.md"} <= names


@pytest.mark.parametrize("guide", _GUIDES, ids=lambda p: p.name)
def test_no_guide_uses_kind_for_a_type(guide: Path) -> None:
    hits = [m.group(0) for m in _KIND.finditer(_prose(guide))]
    assert hits == [], f"{guide.name} uses {hits}. Write 'type'."


@pytest.mark.parametrize("guide", _GUIDES, ids=lambda p: p.name)
def test_no_guide_uses_agent_run_as_a_noun(guide: Path) -> None:
    hits = [m.group(0) for m in _AGENT_RUN_NOUN.finditer(_prose(guide))]
    assert hits == [], f"{guide.name} uses {hits}. Write 'hunt' or 'investigation'."


def test_the_checks_keep_the_verb_and_the_identifier() -> None:
    """Negative control: the verb "the agent runs" and the identifier `kind`
    pass. AGENT_TOOLS.md uses the verb, and the API tables use the field."""
    sample = _strip("The function runs before the agent runs. The field `kind` names the hunt.")
    assert "before the agent runs" in _prose(_DOCS / "AGENT_TOOLS.md")
    assert not _AGENT_RUN_NOUN.search(sample)
    assert not _KIND.search(sample)
    assert _AGENT_RUN_NOUN.search("this list holds agent runs only")
    assert _AGENT_RUN_NOUN.search("the list of agent runs")
