"""The time limit of a test (tests/hang_limit.py and ``addopts``).

A test that waits with no end must fail with its name, and the session must
reach its summary. A worker that dies does not give that: pytest-xdist with
``--dist loadfile`` then waits with no end.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

STUCK_FILES = {
    "test_event.py": """
import asyncio

async def test_event_waits():
    await asyncio.Event().wait()

def test_after_event():
    pass
""",
    # The alarm ends the request. The exit of the `with` block then waits for it.
    "test_client.py": """
import asyncio
from fastapi import FastAPI
from fastapi.testclient import TestClient

def test_client_waits():
    app = FastAPI()

    @app.get("/")
    async def answer():
        await asyncio.Event().wait()

    with TestClient(app) as client:
        client.get("/")

def test_after_client():
    pass
""",
    # A failure ends the timer of pytest-timeout, so the teardown had no limit.
    "test_teardown.py": """
import asyncio
import pytest

@pytest.fixture
async def stuck():
    yield
    await asyncio.Event().wait()

async def test_teardown_waits(stuck):
    raise AssertionError("first failure")

def test_after_teardown():
    pass
""",
}


def test_a_stuck_test_fails_by_name_and_the_session_ends(tmp_path: Path) -> None:
    for name, text in STUCK_FILES.items():
        (tmp_path / name).write_text(text)
    (tmp_path / "pytest.ini").write_text("[pytest]\nasyncio_mode = auto\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "COV_"))}
    done = subprocess.run(
        [
            *(sys.executable, "-m", "pytest", "-p", "tests.hang_limit", "-p", "no:cacheprovider"),
            *("--timeout=5", "--timeout-method=signal", "-n", "2", "--dist", "loadfile", "-v"),
            *(f"--basetemp={tmp_path / 'inner'}", "--rootdir", str(tmp_path), str(tmp_path)),
        ],
        cwd=tmp_path,
        env={**env, "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    out = done.stdout
    assert done.returncode == 1, out + done.stderr
    assert "FAILED test_event.py::test_event_waits" in out
    assert "FAILED test_client.py::test_client_waits" in out
    assert "FAILED test_teardown.py::test_teardown_waits" in out
    assert "ERROR test_teardown.py::test_teardown_waits" in out
    assert "3 failed, 3 passed, 1 error" in out
    assert "crashed" not in out


def test_the_default_options_set_the_limit() -> None:
    options = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["pytest"]
    addopts = options["ini_options"]["addopts"].split()
    assert "--timeout=600" in addopts
    assert "--timeout-method=signal" in addopts
    assert "tests.hang_limit" in addopts
