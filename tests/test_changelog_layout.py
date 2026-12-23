"""CHANGELOG.md keeps the Unreleased work and the last 3 releases (review 1, C5).

The file had grown to 750 KB, because each fix round adds one entry for each
change. The sections of the older releases are in
``docs/project/changelog-archive.md``. ``scripts/release-notes.sh`` and gate 7
of ``tests/test_docs_accuracy.py`` read both files.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = REPO_ROOT / "CHANGELOG.md"
ARCHIVE = REPO_ROOT / "docs" / "project" / "changelog-archive.md"
KEPT_RELEASES = 3

_SECTION = re.compile(r"^## \[(?P<name>[^\]]+)\]", re.M)


def _sections(path: Path) -> list[str]:
    return _SECTION.findall(path.read_text(encoding="utf-8"))


def test_the_changelog_keeps_unreleased_and_the_last_releases() -> None:
    names = _sections(CHANGELOG)
    assert names[0] == "Unreleased"
    assert 1 <= len(names) - 1 <= KEPT_RELEASES, names


def test_the_changelog_opens_with_a_pointer_to_the_release_pages() -> None:
    text = CHANGELOG.read_text(encoding="utf-8")
    opening = text.split("## [Unreleased]", 1)[0]
    assert "](docs/releases/)" in opening


def test_the_changelog_points_at_the_archive() -> None:
    assert "](docs/project/changelog-archive.md)" in CHANGELOG.read_text(encoding="utf-8")


def test_each_release_has_one_section_in_one_file() -> None:
    kept = _sections(CHANGELOG)[1:]
    archived = _sections(ARCHIVE)
    assert archived, "the archive holds no release section"
    assert not set(kept) & set(archived)
    every = kept + archived
    assert len(every) == len(set(every))
    assert "Unreleased" not in archived


def test_release_1_6_2_holds_no_internal_note_and_no_false_statement() -> None:
    """R23 of the final review: three passages contradicted the code or the entry
    beside them, or held a work note of the project."""
    text = CHANGELOG.read_text(encoding="utf-8")
    release = " ".join(text.split("## [1.6.2]", 1)[1].split("\n## [", 1)[0].split())
    for passage in (
        "open owner question",
        "Another build changes",
        "still marks the field optional",
        "Each case is a warning",
    ):
        assert passage not in release, passage
