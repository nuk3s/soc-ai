"""No raw HTML tag in the published Markdown, outside a code span.

Python-Markdown passes an unknown tag such as ``<title>`` or ``<name>`` to the
page as HTML. A browser then hides the text, and a ``<title>`` tag in
docs/HUNTING.md cut the hunting guide on the docs site in half: the page
stopped at "A finding that restates a campaign", and the search and the theme
switch were missing. A placeholder goes into a code span or is written as
``&lt;name&gt;``.

The scope is each Markdown file under docs/ that mkdocs publishes, so the
``exclude_docs`` entries of mkdocs.yml are out of scope.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_DOCS = _ROOT / "docs"

# The tags that the docs use on purpose.
_ALLOWED = frozenset(
    {
        "a",
        "img",
        "picture",
        "source",
        "br",
        "details",
        "summary",
        "div",
        "span",
        "p",
        "figure",
        "figcaption",
        "kbd",
        "sup",
        "sub",
    }
)

_FENCE_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_CODE_SPAN = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)", re.DOTALL)
_AUTOLINK = re.compile(r"<(?:[A-Za-z][A-Za-z0-9+.-]*:[^\s<>]*|[^\s<>@]+@[^\s<>@]+)>")
_TAG = re.compile(r"</?([A-Za-z][A-Za-z0-9-]*)(?=[\s/>])[^<>]*>")


def _excluded_patterns() -> list[str]:
    """The ``exclude_docs`` block of mkdocs.yml.

    The file holds ``!!python/name`` tags that ``yaml.safe_load`` refuses, so a
    regex reads the block."""
    text = (_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    block = re.search(r"^exclude_docs: \|\n((?:[ \t]+\S.*\n)+)", text, re.MULTILINE)
    assert block is not None, "mkdocs.yml has no exclude_docs block"
    return [line.strip() for line in block.group(1).splitlines() if line.strip()]


def _published_pages() -> list[Path]:
    patterns = _excluded_patterns()
    pages = []
    for path in sorted(_DOCS.rglob("*.md")):
        rel = path.relative_to(_DOCS).as_posix()
        if any(rel.startswith(p) if p.endswith("/") else Path(rel).match(p) for p in patterns):
            continue
        pages.append(path)
    return pages


def _blank(match: re.Match[str]) -> str:
    """The match with each character but a newline made a space, so the line
    numbers stay."""
    return re.sub(r"[^\n]", " ", match.group(0))


def _blank_fences(text: str) -> str:
    lines = text.split("\n")
    fence: str | None = None
    for i, line in enumerate(lines):
        opened = _FENCE_OPEN.match(line)
        if fence is None:
            if opened:
                fence = opened.group(1)
                lines[i] = ""
        else:
            closing = re.match(r"^[ \t]*(`{3,}|~{3,})[ \t]*$", line)
            if closing and closing.group(1)[0] == fence[0] and len(closing.group(1)) >= len(fence):
                fence = None
            lines[i] = ""
    return "\n".join(lines)


def raw_tags(text: str) -> list[tuple[int, str]]:
    """Each tag outside a fence, a comment, a code span and an autolink that is
    not on the allowlist, with its line number."""
    text = _blank_fences(text)
    text = _COMMENT.sub(_blank, text)
    text = _CODE_SPAN.sub(_blank, text)
    text = _AUTOLINK.sub(_blank, text)
    hits = []
    for match in _TAG.finditer(text):
        if match.group(1).lower() not in _ALLOWED:
            hits.append((text.count("\n", 0, match.start()) + 1, match.group(0)))
    return hits


def test_the_published_pages_are_found() -> None:
    names = {p.relative_to(_DOCS).as_posix() for p in _published_pages()}
    assert {"index.md", "HUNTING.md", "WEBUI_GUIDE.md", "project/brand.md"} <= names
    assert not any(name.startswith(("dev/", "superpowers/")) for name in names)


@pytest.mark.parametrize("path", _published_pages(), ids=lambda p: p.relative_to(_DOCS).as_posix())
def test_no_page_holds_a_raw_tag(path: Path) -> None:
    hits = raw_tags(path.read_text(encoding="utf-8"))
    where = [f"{path.relative_to(_ROOT)}:{line} {tag}" for line, tag in hits]
    assert where == [], f"Put each placeholder in a code span or write &lt;...&gt;: {where}"


@pytest.mark.parametrize(
    "text",
    [
        "Held by the campaign <title>.",
        "Asked by <name>.",
        "Quiet since <time>.",
        "The reason reads <reason> here.",
    ],
)
def test_the_check_finds_a_raw_tag(text: str) -> None:
    """Negative control: each form that cut or hid text on the docs site."""
    assert raw_tags(text), text


@pytest.mark.parametrize(
    "text",
    [
        "Held by the campaign `<title>`.",
        "Held by the campaign ``<title>``.",
        "```\nHeld by the campaign <title>.\n```",
        "~~~text\nQuiet since <time>.\n~~~",
        "Held by the campaign &lt;title&gt;.",
        "<!-- triage-examples:start -->",
        "Open <https://example.com/> now.",
        "Write to <user@example.com>.",
        '<div class="grid cards" markdown>',
        '<img src="img/a.png" alt="A picture" width="900">',
        "<details><summary>More</summary></details>",
    ],
)
def test_the_check_passes_a_code_span_a_fence_and_an_allowed_tag(text: str) -> None:
    assert raw_tags(text) == [], text


def test_the_line_number_counts_the_blanked_lines() -> None:
    text = "```\n<title>\n```\n`<x>`\nAsked by <name>."
    assert raw_tags(text) == [(5, "<name>")]
