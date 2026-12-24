"""Hard requirement 5 of the interactive demo: no control of the test harness answers.

The public port belongs to the app, and port 9200 of the container to the grid. The
test asks both of a running demo, with a private copy present. ``test_demo_grid.py``
holds that the same probe finds the controls on a testbed. ``test_image_layout.py``
holds that the image has no file of the harness.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from soc_ai.demo import egress, limits
from soc_ai.demo.guard import REFUSE_CLOSED

from tests.demo_abuse import base_print, roomy_demo
from tests.demo_app import ORIGIN, Demo, refused
from tests.test_demo_model import write_history

REPO = Path(__file__).resolve().parents[1]
CONTROLS = [
    *("/__writes", "/__writes/reset", "/__next", "/__mode", "/__mode/slow", "/__stats"),
    *("/__degrade", "/__degrade/down", "/%5F%5Fwrites", "//__writes", "/x/../__writes"),
]
# The answer key of the blind scenarios. scripts/testbed/seed_blind.py seals it.
KEYS = ["/sealed", "/sealed.json", "/key.json", "/answers.json", "/scenarios.json"]


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    folder = tmp_path_factory.mktemp("controls")
    async with roomy_demo(folder, write_history(folder)) as running:
        yield running


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize("path", [*CONTROLS, *KEYS])
async def test_no_control_answers_on_the_public_port_or_on_the_grid(demo: Demo, path: str) -> None:
    frozen = await base_print(demo)
    url = str(demo.settings.es_hosts[0]).rstrip("/")
    async with demo.with_copy() as (client, held), httpx.AsyncClient() as grid:
        for prefix in ("", "/api/v1", "/app"):
            answer = await client.get(f"{ORIGIN}{prefix}{path}")
            page = "text/html" in answer.headers.get("content-type", "")
            # The console answers an unknown page with its own start page.
            assert answer.status_code == 404 or (prefix == "/app" and page), prefix
            for method in ("POST", "PUT", "DELETE"):
                assert refused(
                    await client.request(method, f"{ORIGIN}{prefix}{path}"), REFUSE_CLOSED
                )
        for method in ("GET", "POST", "PUT", "DELETE") if path in CONTROLS else ():
            for headers in ({}, {limits.GRID_VIEW_HEADER: held.token}):
                answer = await grid.request(method, f"{url}{path}", headers=headers)
                assert answer.status_code == 404, method
        assert (await client.get("/api/v1/alerts?range=30d")).status_code == 200
    await demo.fresh()
    assert await base_print(demo) == frozen


@pytest.mark.parametrize("program", ["mock_es.py", "demo_grid.py"])
@pytest.mark.parametrize("option", ["--testbed", "--degraded-control"])
def test_a_grid_with_a_test_option_does_not_start_in_the_demo(
    program: str, option: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The hook of a running demo refuses each new process, also the one of this test.
    monkeypatch.setattr(egress, "_allowed", None)
    fixtures = str(REPO / "soc_ai/demo/fixtures.json")
    done = subprocess.run(
        [
            *(sys.executable, str(REPO / "scripts/demo" / program)),
            *("--port", "0", "--fixtures", fixtures, option),
        ],
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO), "SOC_AI_DEMO": "true"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode != 0
    assert option in done.stderr


def test_the_app_imports_nothing_from_the_harness() -> None:
    for file in (REPO / "soc_ai").rglob("*.py"):
        text = file.read_text(encoding="utf-8")
        for word in ("scripts.testbed", "scripts/testbed", "mock_llm", "seed_blind"):
            assert word not in text, (file.name, word)
