"""The name and the claims in the text that people read.

An outside review of release 1.6.1 found the name spelled "soc·ai" in the
browser tab and in the console. The name is "soc-ai" in each text that a
person reads. The Python package keeps the identifier ``soc_ai``.

The texts are the README, the published guides, the docs site settings, the
page of the console and the source of the console. ``docs/dev/`` and
``docs/superpowers/`` are internal and never ship, so they are out of scope.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[1]
_DOCS = _ROOT / "docs"
_FRONTEND = _ROOT / "frontend"

# The published Markdown: the guides at the top of docs/ and the folders that
# ship (releases, the project pages and the blog).
_PUBLIC_DOCS = sorted(
    p for folder in ("", "releases", "project", "blog") for p in (_DOCS / folder).glob("*.md")
)
_TEXTS = [_ROOT / "README.md", _ROOT / "mkdocs.yml", _FRONTEND / "index.html", *_PUBLIC_DOCS]
_CONSOLE = sorted(
    p
    for p in (_FRONTEND / "src").rglob("*")
    if p.suffix in {".ts", ".tsx"} and p.is_file() and "node_modules" not in p.parts
)

# The forms of the name that are not "soc-ai". "soc_ai" is the identifier of the
# package, the store and the role, so the check leaves it out.
_WRONG_NAME = re.compile(
    r"(?i:soc\s*[·•⋅]\s*ai)"
    r"|\b(?:SOC|Soc)[- ](?:AI|Ai|ai)\b"
    r"|\bsoc[ ](?:AI|Ai)\b"
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _title() -> str:
    found = re.search(r"<title>(.*?)</title>", _read(_FRONTEND / "index.html"), re.DOTALL)
    assert found, "frontend/index.html has no <title>"
    return found.group(1).strip()


def test_the_texts_are_found() -> None:
    names = {p.name for p in _TEXTS}
    assert {"README.md", "index.html", "quickstart.md", "SAFETY_MODEL.md"} <= names
    assert any(p.name == "useTabTitle.ts" for p in _CONSOLE)


# The brand page lists the wrong forms in the one sentence that forbids them.
_NAME_RULE = "Do not write SOC-AI, SOC AI, soc_ai or soc·ai."


@pytest.mark.parametrize("path", _TEXTS + _CONSOLE, ids=lambda p: str(p.relative_to(_ROOT)))
def test_the_name_reads_soc_ai(path: Path) -> None:
    text = _read(path)
    if path == _DOCS / "project" / "brand.md":
        assert text.count(_NAME_RULE) == 1
        text = text.replace(_NAME_RULE, "")
    hits = sorted({m.group(0) for m in _WRONG_NAME.finditer(text)})
    assert hits == [], f"{path.relative_to(_ROOT)} writes the name as {hits}. Write 'soc-ai'."


def test_the_browser_title_names_soc_ai() -> None:
    assert _title().startswith("soc-ai")


def test_the_tab_title_ends_with_soc_ai() -> None:
    source = _read(_FRONTEND / "src" / "lib" / "useTabTitle.ts")
    assert "export const TAB_TITLE_SUFFIX = 'soc-ai';" in source


def test_the_name_check_finds_the_old_forms() -> None:
    """Negative control: the check finds each old form and passes the identifier."""
    for wrong in ("soc·ai", "SOC·AI verdict", "SOC-AI", "Soc AI", "Soc-ai", "soc · ai"):
        assert _WRONG_NAME.search(wrong), wrong
    for right in ("soc-ai", "soc_ai", "python -m soc_ai", "SOC_AI_DATA_DIR", "the SOC alert"):
        assert not _WRONG_NAME.search(right), right


# The owner's descriptor of 2026-12-21, from the brand kit. The README and the
# docs home page state it. The browser title holds the name alone, because a
# tab has no room for more. Each page puts its own name in front of it.
DESCRIPTOR = "AI triage and threat hunting for Security Onion"


def test_the_default_browser_title_is_the_name() -> None:
    assert _title() == "soc-ai"


@pytest.mark.parametrize("path", [_ROOT / "README.md", _DOCS / "index.md"], ids=lambda p: p.name)
def test_the_front_page_states_the_descriptor(path: Path) -> None:
    head = _read(path)[:1500]
    assert DESCRIPTOR in head, (
        f"{path.relative_to(_ROOT)} does not state the descriptor near the top"
    )


# mkdocs reads the front matter of a page only when it parses as a YAML
# mapping. Otherwise the page shows it as text, and the docs home page loses
# its hero template. A plain YAML value cannot hold ": ", so such a
# description needs quotes.
def _front_matter(path: Path) -> str | None:
    text = _read(path)
    if not text.startswith("---\n"):
        return None
    return text[4 : text.index("\n---\n", 4)]


@pytest.mark.parametrize(
    "path",
    [p for p in _PUBLIC_DOCS if _front_matter(p) is not None],
    ids=lambda p: str(p.relative_to(_DOCS)),
)
def test_each_front_matter_parses_as_a_mapping(path: Path) -> None:
    data = yaml.safe_load(_front_matter(path) or "")
    assert isinstance(data, dict), path.relative_to(_ROOT)


def test_the_docs_home_page_uses_the_hero_template() -> None:
    data = yaml.safe_load(_front_matter(_DOCS / "index.md") or "")
    assert data["template"] == "home.html"
    assert data["description"].startswith("AI triage and threat hunting for Security Onion.")


def test_a_plain_value_with_a_colon_does_not_parse() -> None:
    """Negative control: the form that hid the hero of the home page."""
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load("template: home.html\ndescription: A model runs where you choose: here.\n")


# A verdict can hold no citation: TriageReport.citations defaults to an empty
# list, and the automatic acknowledge holds a false positive with no citation
# that resolves as "uncited". So no front
# text promises a citation on each verdict. The blog posts are dated records
# and keep their words.
_FRONT_TEXTS = [_ROOT / "README.md", _DOCS / "index.md", _DOCS / "quickstart.md"]
_CITATION_PROMISE = re.compile(
    r"verdict (?:with|and) citations|verdict that cites the evidence|(?:every|each) verdict cites",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", _FRONT_TEXTS, ids=lambda p: p.name)
def test_no_front_text_promises_a_citation_on_each_verdict(path: Path) -> None:
    text = " ".join(_read(path).split())
    hits = [m.group(0) for m in _CITATION_PROMISE.finditer(text)]
    assert hits == [], f"{path.relative_to(_ROOT)} states {hits}. State what the agent looked at."


def test_the_readme_states_what_an_investigation_gives() -> None:
    text = " ".join(_read(_ROOT / "README.md").split())
    assert "You get a verdict, a confidence number and the reasoning." in text


# "You own every write" and its paraphrases promised that no write happens
# without the analyst. Two writes have no press: the automatic acknowledge
# (orchestrator.maybe_auto_ack_fp, off by default) and the comment on the case
# of a campaign (campaigns.case_comments.after_rebuild). The accurate claim is
# that the model has read-only tools: register_read_tools holds no write tool.
_WRITE_TEXTS = [*_FRONT_TEXTS, _DOCS / "ROADMAP.md", _DOCS / "AGENT_TOOLS.md"]
_EVERY_WRITE_PROMISE = re.compile(
    r"own every write|approves every change|in control of every action"
    r"|each write waits for a click|each write-back waits for a click"
    r"|analyst executes each write-back|is the one unattended write"
    r"|the actions API is the single write path|writes wait for a human",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", _WRITE_TEXTS, ids=lambda p: p.name)
def test_no_text_promises_that_the_analyst_makes_every_write(path: Path) -> None:
    text = " ".join(_read(path).split())
    hits = [m.group(0) for m in _EVERY_WRITE_PROMISE.finditer(text)]
    assert hits == [], (
        f"{path.relative_to(_ROOT)} states {hits}. State that the model has read-only tools."
    )


# Review of 2026-12-21, R-15: one term for one thing. The act of the analyst
# is a press, and the primary route is a local model.
_TERM_TEXTS = [*_WRITE_TEXTS, _DOCS / "SAFETY_MODEL.md", _ROOT / ".github" / "SECURITY.md"]
_SECOND_TERMS = re.compile(
    r"with no click|waits for a click|with one click|a model that the operator hosts"
    r"|with a hosted model",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", _TERM_TEXTS, ids=lambda p: p.name)
def test_the_texts_use_one_term_for_the_press_and_the_model(path: Path) -> None:
    text = " ".join(_read(path).split())
    hits = [m.group(0) for m in _SECOND_TERMS.finditer(text)]
    assert hits == [], f"{path.relative_to(_ROOT)} writes {hits}. Write press and local model."


@pytest.mark.parametrize("path", [_ROOT / "README.md", _DOCS / "index.md"], ids=lambda p: p.name)
def test_the_front_page_names_the_writes_with_no_press(path: Path) -> None:
    text = " ".join(_read(path).split())
    assert "None of them writes to Security Onion." in text
    assert re.search(r"Three writes (?:to an alert or a case )?can happen without a click", text)
    assert "Two writes can happen" not in text
    assert "If you turn on automatic acknowledge, " in text
    assert "a campaign case that you opened" in text
    assert "the similar alerts that share its verdict" in text


# The opening of the README, from the brand kit of 2026-12-21: what soc-ai
# does, where the model runs, what its tools can do and where the demo data
# comes from. The phrase "open alternative to Onion AI" goes.
def _readme_opening() -> str:
    text = _read(_ROOT / "README.md")
    start = text.index("</div>") + len("</div>")
    return " ".join(text[start : text.index("## What it does")].split())


def test_the_readme_opening_holds_each_part() -> None:
    opening = _readme_opening()
    for part in (
        "soc-ai is a self-hosted analyst for your [Security Onion]",
        # R38 of the final review: the clause on a gateway of the operator is not
        # always true, because an operator can set a provider address by hand.
        "The model runs where you choose. Its tools can only read.",
        '<a href="https://soc-ai-demo.onrender.com/">live demo</a>',
        "The demo data comes from a test grid and a script.",
    ):
        assert part in opening, part
    readme = " ".join(_read(_ROOT / "README.md").split())
    assert "Security Onion Solutions, LLC has no affiliation with soc-ai" in readme
    # Review of Part 2, R-09, and the brand kit check: the opening stated a
    # hosted model as a fact, the demo as synthetic only, and one click for
    # each write.
    for wrong in (
        "With a hosted model",
        "runs where you host it",
        "You host the model",
        "on synthetic alerts",
        "with one click",
        "the later alerts that inherit",
        "or at a provider with an API key",
    ):
        assert wrong not in readme, wrong


# Item 5 of the outside tester brief: the README states what soc-ai needs and
# which teams have another choice. Kit V2 says it in the quick start and under
# the question on Security Onion Pro. The write tools are ack_alert,
# escalate_to_case and add_case_comment (soc_ai.triage_models.WriteToolName).
def test_the_readme_states_what_soc_ai_needs_and_the_pro_choice() -> None:
    readme = " ".join(_read(_ROOT / "README.md").split())
    for part in (
        "You need a Linux host, network reach to Security Onion, and a model.",
        "## Do you have Security Onion Pro? Try its built-in Onion AI first.",
        "soc-ai needs no Pro license",
    ):
        assert part in readme, part


def test_the_write_tools_cannot_block_or_isolate() -> None:
    from typing import get_args

    from soc_ai.triage_models import WriteToolName

    assert set(get_args(WriteToolName)) == {"ack_alert", "escalate_to_case", "add_case_comment"}
    # Kit V2 leaves this fact out of the README, so the agent tools guide holds it.
    guide = " ".join(_read(_DOCS / "AGENT_TOOLS.md").split())
    assert "cannot isolate a host, block traffic or change a firewall" in guide


@pytest.mark.parametrize("path", _TEXTS + _CONSOLE, ids=lambda p: str(p.relative_to(_ROOT)))
def test_no_text_calls_soc_ai_an_alternative_to_onion_ai(path: Path) -> None:
    text = " ".join(_read(path).split())
    assert not re.search(r"alternative to Onion AI", text, re.IGNORECASE), path.relative_to(_ROOT)
