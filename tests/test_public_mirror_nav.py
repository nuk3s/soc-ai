"""Each page of the docs site nav is on the allowlist of the public mirror.

scripts/build-public-mirror.sh stops when a top-level page of docs/ is not in
PUBLIC_DOCS, or a page of docs/releases/ is not in PUBLIC_RELEASE_DOCS. The
docs lane of wave 2b added docs/SIZING.md and docs/UNINSTALL.md to the nav,
and the mirror build then stopped on both pages. No test caught it. This test
reads the nav of mkdocs.yml and the two lists of the script.

The mirror build script does not ship, so the test skips on the public mirror.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[1]
_MIRROR = _ROOT / "scripts" / "build-public-mirror.sh"
_MKDOCS = _ROOT / "mkdocs.yml"

pytestmark = pytest.mark.skipif(
    not _MIRROR.is_file(), reason="the public mirror leaves out the mirror build script"
)


class _AnyTagLoader(yaml.SafeLoader):
    """A safe loader that reads a ``!!python/name`` tag of mkdocs.yml as text."""


def _any_tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    del suffix
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    return None


_AnyTagLoader.add_multi_constructor("tag:yaml.org,2002:python/", _any_tag)


def _nav_pages(node: Any) -> list[str]:
    """Each Markdown path of a nav tree, in order."""
    out: list[str] = []
    if isinstance(node, str):
        if node.endswith(".md"):
            out.append(node)
    elif isinstance(node, list):
        for item in node:
            out.extend(_nav_pages(item))
    elif isinstance(node, dict):
        for value in node.values():
            out.extend(_nav_pages(value))
    return out


def _script_list(name: str) -> set[str]:
    match = re.search(rf'^{name}="([^"]*)"', _MIRROR.read_text(encoding="utf-8"), re.M)
    assert match is not None, f"{name} is not in {_MIRROR.name}"
    return set(match.group(1).split())


def _off_the_list(pages: list[str], public_docs: set[str], release_docs: set[str]) -> list[str]:
    """The nav pages that the guards of the mirror build refuse."""
    refused: list[str] = []
    for page in pages:
        parts = page.split("/")
        stem = parts[-1].removesuffix(".md")
        top = len(parts) == 1 and stem not in public_docs
        release = parts[:-1] == ["releases"] and stem not in release_docs
        if top or release:
            refused.append(page)
    return refused


def _pages() -> list[str]:
    config = yaml.load(_MKDOCS.read_text(encoding="utf-8"), Loader=_AnyTagLoader)
    return _nav_pages(config["nav"])


def test_the_nav_holds_the_sizing_and_the_uninstall_pages() -> None:
    pages = _pages()
    assert "SIZING.md" in pages
    assert "UNINSTALL.md" in pages


def test_each_nav_page_is_on_the_allowlist_of_the_mirror() -> None:
    refused = _off_the_list(
        _pages(), _script_list("PUBLIC_DOCS"), _script_list("PUBLIC_RELEASE_DOCS")
    )
    assert refused == [], (
        f"The mirror build stops on {refused}. Add each page to PUBLIC_DOCS or "
        "PUBLIC_RELEASE_DOCS in scripts/build-public-mirror.sh."
    )


def test_each_nav_page_exists() -> None:
    missing = [page for page in _pages() if not (_ROOT / "docs" / page).is_file()]
    assert missing == []


def test_negative_control_a_page_off_the_list_is_refused() -> None:
    public_docs = _script_list("PUBLIC_DOCS")
    release_docs = _script_list("PUBLIC_RELEASE_DOCS")
    pages = ["NOT_LISTED.md", "releases/0.0.1.md", "project/brand.md", "index.md"]
    assert _off_the_list(pages, public_docs, release_docs) == [
        "NOT_LISTED.md",
        "releases/0.0.1.md",
    ]
