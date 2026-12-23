"""The public mirror ships the brand kit and the docs site templates.

scripts/build-public-mirror.sh copies each tracked file and then deletes the
paths of scripts/public-mirror-exclude.txt. The docs site of GitHub Pages
needs the fonts and the CSS of docs/assets, the templates of docs/overrides
(``custom_dir`` in mkdocs.yml), the pictures of docs/img/brand and the brand
page. A later exclude line must not drop one of them.

The exclude list does not ship, so the test skips on the public mirror.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_EXCLUDE = _ROOT / "scripts" / "public-mirror-exclude.txt"
_BRAND_PATHS = ("docs/assets", "docs/overrides", "docs/img/brand", "docs/project/brand.md")

pytestmark = pytest.mark.skipif(
    not _EXCLUDE.is_file(), reason="the public mirror leaves out the exclude list"
)


def _excluded() -> list[str]:
    lines = _EXCLUDE.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def _drops(exclude: str, path: str) -> bool:
    """True when the exclude line removes *path* or a part of it."""
    line = PurePosixPath(exclude.rstrip("/"))
    target = PurePosixPath(path)
    return line == target or line in target.parents or target in line.parents


@pytest.mark.parametrize("path", _BRAND_PATHS)
def test_the_mirror_keeps_each_brand_path(path: str) -> None:
    assert (_ROOT / path).exists(), path
    hits = [line for line in _excluded() if _drops(line, path)]
    assert hits == [], f"scripts/public-mirror-exclude.txt drops {path} with {hits}"


def test_the_site_templates_come_from_docs_overrides() -> None:
    assert "custom_dir: docs/overrides" in (_ROOT / "mkdocs.yml").read_text(encoding="utf-8")


def test_the_check_finds_an_exclude_line_that_drops_a_brand_path() -> None:
    """Negative control: a line on the path, on a parent and on a child."""
    assert _drops("docs/assets/", "docs/assets")
    assert _drops("docs/", "docs/img/brand")
    assert _drops("docs/img/brand/product.png", "docs/img/brand")
    assert not _drops("docs/dev/", "docs/assets")
    assert not _drops("docs/img/brand-old/", "docs/img/brand")
