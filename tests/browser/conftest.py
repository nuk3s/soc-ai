"""Session fixture that stands up the seeded demo stack for the browser smoke.

Mirrors ``scripts/demo/run_demo_capture.sh`` exactly, in-process for pytest:

  1. ``seed_demo.py`` — fresh SQLite store with TEST-NET-only demo data; writes
     ``<data-dir>/../manifest.json`` with the seeded investigation/hunt ids +
     the demo admin credentials.
  2. ``mock_es.py`` — local mock of Elasticsearch + the LLM gateway on one port
     (serves ``/`` ES-info, ``/v1/models`` so the LLM health dot goes green, and
     the canned ``*_search`` alert data). No real model is ever called.
  3. ``uvicorn`` — the REAL soc-ai app, launched with ``env -i`` (a scrubbed
     environment) and cwd'd OUTSIDE the repo so it can never read a developer
     ``.env``; every setting points only at the 127.0.0.1 mocks.

The app serves the built SPA at ``/app`` from ``frontend/dist`` — the CI job
runs ``npm run build`` first so that directory exists.

Ports default to values distinct from the dev harness (ES 19200 / app 8901) and
the run_demo_capture defaults, so a smoke run never collides with a demo capture
running on the same box. Override with ``SMOKE_ES_PORT`` / ``SMOKE_APP_PORT``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from tests.browser.shard import read_shard, split
from tests.browser.stack_servers import (
    PY,
    RATE_LIMIT,
    REPO,
    hold_ports,
    running,
    stack_port,
    start,
    start_app,
    start_grid,
    wait_until_ready,
)

ES_PORT = stack_port("SMOKE_ES_PORT", 19402)
APP_PORT = stack_port("SMOKE_APP_PORT", 8913)

# Distinct ports for the read-only demo-mode stack (test_demo_walkthrough), so a
# demo walkthrough and the capture smoke never collide when run in one session.
DEMO_ES_PORT = stack_port("SMOKE_DEMO_ES_PORT", 19404)
DEMO_APP_PORT = stack_port("SMOKE_DEMO_APP_PORT", 8915)

# The demo with a private copy for each visitor (test_demo_first_visit).
COPIES_GRID_PORT = stack_port("SMOKE_COPIES_GRID_PORT", 19418)
COPIES_APP_PORT = stack_port("SMOKE_COPIES_APP_PORT", 8929)

# The committed, owner-reviewed demo fixture set — the same file the app seeds at
# startup (soc_ai/main.py demo hook) and the mock ES serves alerts[] from.
DEMO_FIXTURES = REPO / "soc_ai" / "demo" / "fixtures.json"

_HEALTH_TIMEOUT_S = 45.0  # bounded startup wait (seed migrations + uvicorn boot)


# The writable stack of the bulk bar and of the two Acknowledge buttons
# (bulk-chat round 2, lane 4): test_selection_bar and test_ack_buttons.
BAR_ES_PORT = stack_port("SMOKE_BAR_ES_PORT", 19416)
BAR_APP_PORT = stack_port("SMOKE_BAR_APP_PORT", 8927)


_SHARD_LINE = pytest.StashKey[str]()
_SUITE = Path(__file__).resolve().parent


# trylast: `-m` and `-k` select first, so a shard counts only the tests that can run.
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Keep the tests of this shard (``tests/browser/shard.py``).

    The hook gets each test of the session. Only the browser tests take part in the split.
    """
    shard = read_shard(os.environ)
    of_item = {item: item.nodeid.split("::")[0] for item in items if _SUITE in item.path.parents}
    files = Counter(of_item.values())
    # pytest puts the first case of each parametrized test of every file before the second
    # cases, so it left and entered a file up to 9 times. A stack of module scope stopped
    # and started each time. The tests of one file stay together here. The sort is stable.
    place = {file: number for number, file in enumerate(files)}
    items.sort(key=lambda item: place.get(of_item.get(item, ""), -1))
    if shard is None:
        line = f"Browser tests with no shard. Files: {len(files)}, tests: {len(of_item)}."
        config.stash[_SHARD_LINE] = line
        return
    mine = set(split(files, shard.total)[shard.index - 1])
    left = [item for item, file in of_item.items() if file not in mine]
    kept = len(of_item) - len(left)
    name = f"Browser shard {shard.index} of {shard.total}"
    if not kept:
        raise pytest.UsageError(f"{name} has no test. Files in the collection: {len(files)}.")
    config.stash[_SHARD_LINE] = (
        f"{name}. Files: {len(mine)}, tests: {kept}. "
        f"Left to the other shards: files: {len(files) - len(mine)}, tests: {len(left)}."
    )
    config.hook.pytest_deselected(items=left)
    items[:] = [item for item in items if of_item.get(item) in {None, *mine}]


def pytest_report_collectionfinish(config: pytest.Config) -> str:
    """The trace of each job states its part, so the traces together prove the coverage."""
    return config.stash.get(_SHARD_LINE, "")


@pytest.fixture(scope="session", autouse=True)
def _held_ports() -> Iterator[None]:
    """No connection of this machine gets the port of a stack that starts later."""
    with hold_ports():
        yield


@pytest.fixture(scope="session")
def bar_stack() -> Iterator[dict[str, object]]:
    """The seeded stack of the bulk tests, with more records.

    The records add campaigns, leads, a list that scrolls and a waiting ack
    (``tests/browser/bar_seed.py``). The admin may write.
    """
    from tests.browser.bar_seed import ACK, LISTS
    from tests.browser.test_bulk_needs_you import _SEED, seeded_stack

    with seeded_stack([_SEED, LISTS, ACK], es_port=BAR_ES_PORT, app_port=BAR_APP_PORT) as stack:
        yield stack


@pytest.fixture(scope="session")
def demo_stack() -> Iterator[dict]:
    """Launch seed + mock_es + uvicorn; yield ``{base_url, manifest}``.

    Tears both long-lived processes down on exit, even if a test failed.
    """
    with TemporaryDirectory(prefix="soc-ai-smoke-") as workdir:
        work = Path(workdir)
        data = work / "data"

        # --- 1. seed the throwaway store (blocking; writes work/manifest.json) --
        subprocess.run(
            [PY, str(REPO / "scripts" / "demo" / "seed_demo.py"), "--data-dir", str(data)],
            check=True,
            cwd=str(REPO),
            capture_output=True,
        )
        manifest_path = data.parent / "manifest.json"  # seed writes <data>/../manifest.json
        manifest = json.loads(manifest_path.read_text())

        app_log = work / "app.log"
        with app_log.open("wb") as log, running(app_log) as servers:
            # --- 2. mock ES + LLM gateway on one port (background) --------------
            servers.append(start_grid(ES_PORT, log))

            # --- 3. the real app, env-isolated (mirrors run_demo_capture.sh) ---
            # A scrubbed environment: only the demo settings + a minimal PATH so
            # a developer .env can NEVER leak in. Every host is a 127.0.0.1 mock
            # or a reserved example.com placeholder.
            mock_base = f"http://127.0.0.1:{ES_PORT}"
            env = {
                "PATH": "/usr/bin:/bin",
                # This checkout's soc_ai and frontend/dist, also from a git
                # worktree whose venv's editable install names another tree.
                "PYTHONPATH": str(REPO),
                "HOME": str(work),
                "SOC_AI_DATA_DIR": str(data),
                "SO_HOST": "https://securityonion.demo.example.com",
                "SO_USERNAME": "soc-ai@demo.example.com",
                "SO_PASSWORD": "demo-password-unused",
                "ES_HOSTS": mock_base,
                "LITELLM_BASE_URL": mock_base,
                "API_RATE_LIMIT_PER_MIN": RATE_LIMIT,
            }
            # cwd OUTSIDE the repo: no .env is reachable.
            servers.append(start_app(APP_PORT, log, cwd=work, env=env))
            base_url = f"http://127.0.0.1:{APP_PORT}"
            wait_until_ready(f"{base_url}/healthz", servers, log=app_log, seconds=_HEALTH_TIMEOUT_S)
            yield {"base_url": base_url, "manifest": manifest}


@pytest.fixture(scope="session")
def demo_mode_stack() -> Iterator[dict]:
    """The REAL public-demo stack (``SOC_AI_DEMO=true``), in-process for pytest.

    Distinct from :func:`demo_stack` (the docs-screenshot capture path, which
    pre-seeds a store with ``seed_demo.py``): this fixture exercises the demo
    *product* path — the app's own startup hook seeds the committed
    ``soc_ai/demo/fixtures.json``, the read-only middleware blocks mutations,
    the ``/demo-status`` flag lights the honesty banner, and the mock ES serves
    that same file's ``alerts[]`` grid. It mirrors ``docker-compose.demo.yml`` /
    ``docker/demo-entrypoint.sh`` exactly (same env; the app connects to the
    bundled mock over loopback — the one path the egress guard sanctions):

      * ``mock_es.py --fixtures soc_ai/demo/fixtures.json`` on loopback, and
      * the real app with ``SOC_AI_DEMO=true`` + ``API_AUTH_REQUIRED=false``, so
        visitors land straight in the read-only UI (login is demo-blocked).

    No seed step and no manifest: the app seeds itself at startup. Yields
    ``{base_url, fixtures}`` where ``fixtures`` is the loaded fixture document
    (investigation/replay/backtest ids for the walkthrough to drive).
    """
    fixtures = json.loads(DEMO_FIXTURES.read_text())

    with TemporaryDirectory(prefix="soc-ai-demo-") as workdir:
        work = Path(workdir)
        data = work / "data"

        app_log = work / "app.log"
        with app_log.open("wb") as log, running(app_log) as servers:
            # --- bundled mock ES + LLM gateway, serving the demo fixtures ------
            servers.append(start_grid(DEMO_ES_PORT, log, "--fixtures", str(DEMO_FIXTURES)))

            # --- the real app in read-only demo mode (docker-compose.demo.yml) -
            # Scrubbed env cwd'd OUTSIDE the repo so no developer .env leaks in;
            # every host is the 127.0.0.1 mock (the demo egress guard refuses any
            # non-loopback client) or an inert placeholder Settings requires.
            mock_base = f"http://127.0.0.1:{DEMO_ES_PORT}"
            env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": str(REPO),  # this checkout's code, as above
                "HOME": str(work),
                "SOC_AI_DATA_DIR": str(data),
                "SOC_AI_DEMO": "true",
                "API_AUTH_REQUIRED": "false",
                "ES_HOSTS": mock_base,
                "SO_HOST": mock_base,
                "SO_USERNAME": "demo",
                "SO_PASSWORD": "demo-placeholder-unused",
                "LITELLM_BASE_URL": mock_base,
                "API_RATE_LIMIT_PER_MIN": RATE_LIMIT,
            }
            servers.append(start_app(DEMO_APP_PORT, log, cwd=work, env=env))
            base_url = f"http://127.0.0.1:{DEMO_APP_PORT}"
            wait_until_ready(f"{base_url}/healthz", servers, log=app_log, seconds=_HEALTH_TIMEOUT_S)
            yield {"base_url": base_url, "fixtures": fixtures}


def _copies_options() -> list[str]:
    """The server options that docker/demo-entrypoint.sh sets for the demo with copies.

    They select the connection class of the demo, so the browser loads the console through
    it. The script is the only place of the options.
    """
    script = (REPO / "docker" / "demo-entrypoint.sh").read_text(encoding="utf-8")
    [options] = re.findall(r'^ +set -- (--(?:.|\\\n)*?) "\$@"$', script, re.MULTILINE)
    flags = options.replace("\\\n", " ").split()
    assert flags[flags.index("--http") + 1] == "soc_ai.demo.edge:DemoProtocol"
    return flags


@pytest.fixture(scope="session")
def demo_history(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The history file of the demo grid. Its records are always equal, so one build is
    enough for the session. Each stack takes a copy."""
    scripts = REPO / "scripts" / "demo"
    history = tmp_path_factory.mktemp("history") / "history.db"
    for step in (
        ["build_history.py", "--out", str(history)],
        ["demo_grid.py", "--index-history", str(history)],
    ):
        command = [PY, str(scripts / step[0]), *step[1:]]
        subprocess.run(command, check=True, cwd=str(REPO), capture_output=True)
    return history


@pytest.fixture(scope="session")
def demo_copies_stack(demo_history: Path) -> Iterator[str]:
    """The demo with a private copy for each visitor, as docker/demo-entrypoint.sh starts it.

    The grid is ``demo_grid.py`` with a new history file. Yields the address of the app.
    """
    scripts = REPO / "scripts" / "demo"
    with TemporaryDirectory(prefix="soc-ai-copies-") as workdir:
        work = Path(workdir)
        history = Path(shutil.copy(demo_history, work / "history.db"))
        grid = f"http://127.0.0.1:{COPIES_GRID_PORT}"
        env = {
            "PATH": "/usr/bin:/bin",
            "PYTHONPATH": str(REPO),
            "HOME": str(work),
            "MALLOC_ARENA_MAX": "2",
            "SOC_AI_DATA_DIR": str(work / "data"),
            "SOC_AI_DEMO": "true",
            "SOC_AI_DEMO_COPIES": "5",
            "SO_TIMEZONE": "UTC",
            "API_AUTH_REQUIRED": "false",
            "ES_HOSTS": grid,
            "SO_HOST": grid,
            "SO_USERNAME": "demo",
            "SO_PASSWORD": "changeme",
            "LITELLM_BASE_URL": grid,
        }
        app_log = work / "app.log"
        with app_log.open("wb") as log, running(app_log) as servers:
            grid_command = [
                *(PY, str(scripts / "demo_grid.py"), "--port", str(COPIES_GRID_PORT)),
                *("--fixtures", str(DEMO_FIXTURES), "--history", str(history)),
            ]
            servers.append(start(grid_command, port=COPIES_GRID_PORT, log=log, cwd=work, env=env))
            flags = ("--no-proxy-headers", *_copies_options(), "--no-access-log")
            servers.append(start_app(COPIES_APP_PORT, log, *flags, cwd=work, env=env))
            base_url = f"http://127.0.0.1:{COPIES_APP_PORT}"
            wait_until_ready(
                f"{base_url}/api/v1/demo-status",
                servers,
                log=app_log,
                seconds=2 * _HEALTH_TIMEOUT_S,
            )
            yield base_url
