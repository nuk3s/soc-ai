"""The files of the private copies of the interactive demo."""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest
from soc_ai.demo import sandbox


def test_the_deletion_of_a_store_stays_in_its_directory(tmp_path: Any) -> None:
    folder = tmp_path / "copies"
    folder.mkdir()
    outside = tmp_path / "soc-ai.db"
    template = folder / "template.db"
    for path in (outside, template):
        path.write_text("x")
        with pytest.raises(ValueError, match="no file of a copy"):
            sandbox._delete_store(path, folder)
        assert path.exists()
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    with pytest.raises(RuntimeError, match="is a link"):
        sandbox._lock_dir(link)
    assert outside.exists()
    assert sqlite3.sqlite_version_info >= (3, 27)  # VACUUM INTO
