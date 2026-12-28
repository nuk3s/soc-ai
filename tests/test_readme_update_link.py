"""The README links the update steps (panel of 1.6.2, I02).

A reader of the README found no word about an update. One cell of the
Documentation table links the quickstart section, which names the steps for
each type of install.
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_readme_links_the_update_steps() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    table = readme.split("## Documentation", 1)[1].split("\n## ", 1)[0]
    assert "[update](docs/quickstart.md#7-update)" in table
    quickstart = (REPO_ROOT / "docs" / "quickstart.md").read_text(encoding="utf-8")
    assert "\n## 7. Update\n" in quickstart, "the anchor #7-update has no heading"
