"""Where ``soc_ai.__version__`` comes from.

Range finding 8 (2026-12-12): /healthz on the range reported 1.6.0 while the
range ran 1.6.1 code at commit de2b4ab9. The range runs an editable install,
so the code is the synced tree, but the version came from the installed
metadata, and site-packages held four soc-ai metadata directories. The first
one that ``importlib.metadata`` found was 1.6.0.

The rule now: the pyproject.toml beside the package names the version when it
is the soc-ai project file. That file sits beside the package in a source tree,
in an editable install and in the container image. A wheel install has no such
file, so the metadata names the version there.
"""

from __future__ import annotations

import tomllib
from importlib.metadata import PackageNotFoundError
from pathlib import Path

import pytest
import soc_ai

REPO = Path(__file__).resolve().parent.parent


def _metadata(value: str | None) -> object:
    def fake(_name: str) -> str:
        if value is None:
            raise PackageNotFoundError(_name)
        return value

    return fake


def _pyproject(root: Path, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(text)
    return root


def test_the_tree_version_wins_over_stale_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """The range case: an editable install beside metadata of an older version."""
    monkeypatch.setattr(soc_ai, "version", _metadata("1.6.0"))
    tree = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["version"]
    assert tree != "1.6.0"
    assert soc_ai._resolve_version() == tree


def test_the_container_image_reads_the_copied_pyproject(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The image runs from source with no project metadata installed."""
    monkeypatch.setattr(soc_ai, "version", _metadata(None))
    root = _pyproject(tmp_path, '[project]\nname = "soc-ai"\nversion = "2.0.0"\n')
    assert soc_ai._resolve_version(root) == "2.0.0"


def test_a_wheel_install_reads_the_metadata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A wheel puts the package in site-packages, with no pyproject.toml beside it."""
    monkeypatch.setattr(soc_ai, "version", _metadata("2.1.0"))
    assert soc_ai._resolve_version(tmp_path) == "2.1.0"


@pytest.mark.parametrize(
    "text",
    [
        # Another project left its file in site-packages.
        '[project]\nname = "other-project"\nversion = "9.9.9"\n',
        # A file with no project table, or a broken file.
        "[tool.black]\nline-length = 100\n",
        "this is not toml = = =",
        '[project]\nname = "soc-ai"\n',
    ],
    ids=["other-project", "no-project-table", "broken", "no-version"],
)
def test_a_pyproject_that_is_not_ours_does_not_name_the_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str
) -> None:
    monkeypatch.setattr(soc_ai, "version", _metadata("2.1.0"))
    root = _pyproject(tmp_path, text)
    assert soc_ai._resolve_version(root) == "2.1.0"


def test_no_pyproject_and_no_metadata_gives_the_sentinel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(soc_ai, "version", _metadata(None))
    assert soc_ai._resolve_version(tmp_path) == "0.0.0+unknown"
