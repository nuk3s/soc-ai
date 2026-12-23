"""A CI job with no PostgreSQL driver fails, and a local install with none skips."""

from __future__ import annotations

import sys

import pytest

from tests.pg_driver import require_asyncpg


def test_a_missing_driver_fails_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "asyncpg", None)
    monkeypatch.setenv("CI", "true")
    with pytest.raises(ImportError):
        require_asyncpg()


def test_a_missing_driver_skips_on_a_local_install(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "asyncpg", None)
    monkeypatch.delenv("CI", raising=False)
    with pytest.raises(pytest.skip.Exception):
        require_asyncpg()
