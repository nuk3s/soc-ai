"""The PostgreSQL driver of the tests that build a PostgreSQL engine.

The driver is in the ``postgres`` extra. A local install can leave it out, and
the test then skips. A CI job installs each extra, so a missing driver there is
a fault of the job. With ``CI`` set the import fails, and the test with it. A
skip kept such a job green.
"""

from __future__ import annotations

import importlib
import os

import pytest


def require_asyncpg() -> None:
    """Import ``asyncpg``. With no driver: fail when ``CI`` is set, else skip the test."""
    if os.environ.get("CI"):
        importlib.import_module("asyncpg")
        return
    pytest.importorskip("asyncpg")
