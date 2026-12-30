"""The start of the interactive demo, and what the setting changes when it is 0."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from soc_ai.demo import egress, sandbox
from soc_ai.demo.guard import REFUSE_ORIGIN
from soc_ai.main import create_app

from tests.conftest import _scrub_soc_ai_env
from tests.demo_app import ORIGIN, STATUS, demo_settings, refused, running_demo, touch
from tests.test_demo_mode import _app_client, _demo_app_settings

GRID = "http://127.0.0.1:9200"
HOSTED = "https://demo.example.com"


def _app(tmp_path: Path, **update: Any) -> FastAPI:
    with patch("soc_ai.main.get_settings", return_value=demo_settings(GRID, tmp_path, **update)):
        return create_app()


def _layers(app: FastAPI) -> list[str]:
    """The middleware, from the outermost to the innermost."""
    return [
        getattr(layer.kwargs.get("dispatch"), "__name__", layer.cls.__name__)  # type: ignore[attr-defined]
        for layer in app.user_middleware
    ]


# The layers of release 1.6.2 (18c9988c9) with a rate limit of 120.
PRODUCT_LAYERS = [
    "_BodySizeCap",
    "_rate_limit",
    "_login_body_size_guard",
    "_security_headers",
    "CORSMiddleware",
]
DEMO_LAYERS = [
    "_BodySizeCap",
    "_demo_peer_log",
    "_rate_limit",
    "_login_body_size_guard",
    "_security_headers",
    "CORSMiddleware",
    "_demo_readonly",
]


@pytest.mark.parametrize("copies", [0, 5])
def test_without_the_demo_the_app_is_the_app_of_the_release(tmp_path: Path, copies: int) -> None:
    app = _app(tmp_path, soc_ai_demo=False, soc_ai_demo_copies=copies)
    assert _layers(app) == PRODUCT_LAYERS
    assert not hasattr(app.state, "demo_registry")


def test_the_demo_with_no_copies_is_the_demo_of_the_release(tmp_path: Path) -> None:
    app = _app(tmp_path, soc_ai_demo_copies=0)
    assert _layers(app) == DEMO_LAYERS
    assert not hasattr(app.state, "demo_registry")


def test_the_door_is_the_outermost_layer_and_the_edge_the_innermost(tmp_path: Path) -> None:
    layers = _layers(_app(tmp_path))
    gone = {"_BodySizeCap", "_demo_readonly", "_rate_limit"}
    assert layers == [
        "DemoDoor",
        *(name for name in DEMO_LAYERS if name not in gone),
        "DemoEdge",
    ]


def test_the_interactive_demo_adds_three_routes_and_no_other(tmp_path: Path) -> None:
    def table(app: FastAPI) -> list[tuple[str, str]]:
        return [
            (method, route.path)  # type: ignore[attr-defined]
            for route in app.routes
            for method in sorted(getattr(route, "methods", None) or ())
        ]

    with_copies, plain = table(_app(tmp_path)), table(_app(tmp_path, soc_ai_demo_copies=0))
    assert plain == table(_app(tmp_path, soc_ai_demo=False))
    added = [
        ("GET", STATUS),
        ("POST", "/api/v1/demo/reset"),
        ("GET", "/api/v1/demo/cases/{case_id}"),
    ]
    assert [entry for entry in with_copies if entry not in plain] == added[1:]
    for entry in added:
        with_copies.remove(entry)
    assert with_copies == plain


@pytest.mark.parametrize("demo", [False, True])
def test_the_schema_does_not_name_the_new_routes_when_the_setting_is_0(
    tmp_path: Path, demo: bool
) -> None:
    schema = json.dumps(_app(tmp_path, soc_ai_demo=demo, soc_ai_demo_copies=0).openapi())
    assert "demo/reset" not in schema
    assert "demo/cases" not in schema
    assert "DemoCopyStatusOut" not in schema


@pytest.mark.parametrize("demo", [False, True])
def test_a_start_with_no_copies_says_nothing_about_connections(
    demo: bool, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A real deployment and the replay demo keep the connection class of uvicorn."""
    settings = _demo_app_settings().model_copy(
        update={"soc_ai_demo": demo, "soc_ai_demo_copies": 0 if demo else 5}
    )
    settings.soc_ai_data_dir = tmp_path
    with _app_client(settings) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/api/v1/about").status_code == 200
    assert "limits on its connections" not in caplog.text


@pytest.mark.parametrize("demo", [False, True])
def test_a_start_with_no_copies_does_not_load_the_new_modules(demo: bool, tmp_path: Path) -> None:
    code = (
        "import sys; import soc_ai.main; "
        "print([m for m in ('sandbox', 'edge', 'egress') if f'soc_ai.demo.{m}' in sys.modules])"
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(Path(__file__).resolve().parent.parent),
        "SO_HOST": GRID,
        "ES_HOSTS": GRID,
        "SO_USERNAME": "demo",
        "SO_PASSWORD": "changeme",
        "LITELLM_BASE_URL": GRID,
        "SOC_AI_DEMO": str(demo).lower(),
        "SOC_AI_DEMO_COPIES": "0" if demo else "5",
    }
    out = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.splitlines()[-1] == "[]"


def test_a_running_demo_with_no_copies_keeps_its_clients(tmp_path: Path) -> None:
    settings = _demo_app_settings().model_copy(update={"soc_ai_data_dir": tmp_path})
    with _app_client(settings) as client:
        app: Any = client.app
        for name in sandbox.GUARDED_NAMES:
            assert not isinstance(getattr(app.state, name), sandbox.Tripwire)
        assert not egress.is_armed()
        assert not (tmp_path / sandbox.COPIES_DIR).exists()
        answer = client.get(STATUS)
        assert answer.json() == {"demo": True}
        assert "set-cookie" not in answer.headers
        assert "form-action" not in answer.headers["content-security-policy"]


async def test_the_stop_gives_the_app_its_clients_back(tmp_path: Path) -> None:
    async with running_demo(tmp_path) as demo:
        async with demo.arrived() as client:
            assert (await touch(client)).status_code == 200
        assert egress.is_armed()
        folder, app = demo.folder, demo.app
        assert demo.files()
        assert folder.stat().st_mode & 0o777 == 0o700
        assert all(path.stat().st_mode & 0o077 == 0 for path in folder.iterdir())
    assert not egress.is_armed()
    assert list(folder.iterdir()) == []
    assert not isinstance(app.state.auth, sandbox.Tripwire)


@pytest.fixture(scope="module")
def ended_demo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The data directory that one start and one stop of the demo leave."""
    data = tmp_path_factory.mktemp("ended-demo") / "data"

    async def start_and_stop() -> None:
        async with running_demo(data):
            pass

    # A fixture of module scope starts before the one that keeps the shell and a .env out.
    with pytest.MonkeyPatch.context() as clean:
        _scrub_soc_ai_env(clean)
        clean.chdir(data.parent)
        asyncio.run(start_and_stop())
    return data


@pytest.fixture
def left_data(ended_demo: Path, tmp_path: Path) -> Path:
    """A copy of that directory, so each test changes its own files only."""
    return shutil.copytree(ended_demo, tmp_path / "data")


async def test_a_new_start_empties_the_directory_and_keeps_the_sample_data(
    left_data: Path,
) -> None:
    left = left_data / sandbox.COPIES_DIR / "copy-0-left.db"
    left.write_text("x")
    async with running_demo(left_data) as demo, demo.arrived() as client:
        assert not left.exists()
        assert (await touch(client)).status_code == 200


@pytest.mark.parametrize(
    ("update", "words"),
    [
        ({"api_auth_required": True}, "API_AUTH_REQUIRED=false"),
        ({"so_host": "http://127.0.0.1:9999"}, "SO_HOST"),
    ],
)
async def test_the_start_refuses_settings_that_do_not_fit(
    tmp_path: Path, update: dict[str, Any], words: str
) -> None:
    with pytest.raises(RuntimeError, match=words):
        async with running_demo(tmp_path, **update):
            pass
    assert not egress.is_armed()


async def test_the_start_refuses_more_than_one_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    with pytest.raises(RuntimeError, match="WEB_CONCURRENCY=1"):
        async with running_demo(tmp_path):
            pass


async def test_a_second_process_on_the_same_directory_does_not_start(tmp_path: Path) -> None:
    """``uvicorn --workers 2`` sets no variable, and the second start emptied the directory."""
    code = (
        "import sys; from pathlib import Path; from soc_ai.demo import sandbox; "
        "sandbox._lock_dir(Path(sys.argv[1]))"
    )
    async with running_demo(tmp_path) as demo:
        # A test cannot start a process while the hook is armed, so this one opens
        # the directory a second time. The lock holds for each open file.
        with pytest.raises(RuntimeError, match="without --workers"):
            sandbox._lock_dir(demo.folder)
        with pytest.raises(RuntimeError, match="without --workers"):
            async with demo.app.router.lifespan_context(demo.app):
                pass
        folder = demo.folder
    held = sandbox._lock_dir(folder)
    try:
        out = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-c", code, str(folder)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert "Another process uses" in out.stderr
    finally:
        os.close(held)


@pytest.mark.parametrize(
    "hosts",
    [["http://localhost:9200"], ["https://127.0.0.1:9200"], [GRID, GRID], ["http://127.0.0.1"]],
)
async def test_the_grid_address_must_be_the_address_of_the_demo_grid(
    tmp_path: Path, hosts: list[str]
) -> None:
    settings = demo_settings(GRID, tmp_path, es_hosts=hosts, so_host=hosts[0])
    registry = sandbox.DemoRegistry(FastAPI(), settings)
    with pytest.raises(RuntimeError, match="ES_HOSTS"):
        await registry._check_start()


async def test_the_start_refuses_a_postgresql_store(tmp_path: Path) -> None:
    from pydantic import SecretStr

    url = SecretStr("postgresql://127.0.0.1/soc")
    settings = demo_settings(GRID, tmp_path, soc_ai_database_url=url)
    with pytest.raises(RuntimeError, match="SOC_AI_DATABASE_URL"):
        await sandbox.DemoRegistry(FastAPI(), settings)._check_start()


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE hunts SET id = 'A-REAL-HUNT' WHERE id = (SELECT min(id) FROM hunts)",
        "INSERT INTO users (username, password_hash, role, disabled, created_at)"
        " VALUES ('someone', 'x', 'analyst', 0, '2026-01-01')",
    ],
)
async def test_the_start_refuses_a_store_with_other_records(
    left_data: Path, statement: str
) -> None:
    with contextlib.closing(sqlite3.connect(left_data / "soc-ai.db")) as store, store:
        store.execute(statement)
    with pytest.raises(RuntimeError, match="empty data directory"):
        async with running_demo(left_data):
            pass


async def test_the_hosted_form_works_behind_a_proxy_that_ends_tls(
    tmp_path: Path,
) -> None:
    """The server sees plain HTTP. The rule of the product answered 403 to each write there."""
    async with (
        running_demo(tmp_path, soc_ai_demo_public_origin=HOSTED) as hosted,
        hosted.visitor(
            Origin=HOSTED, Host="demo.example.com", **{"X-Forwarded-Proto": "https"}
        ) as client,
    ):
        line = (await client.get(STATUS)).headers["set-cookie"]
        assert line.startswith("__Host-soc_ai_demo=")
        assert line.endswith("; Secure")
        # The jar sends a Secure cookie over https only, and this side is http.
        cookie = line.partition(";")[0]
        answer = await client.post(
            "/api/v1/alerts/assign",
            json={"rule_name": "x", "unassign": True},
            headers={"Cookie": cookie},
        )
        assert answer.status_code == 200
        assert hosted.registry.copies == 1
        answer = await client.post(
            "/api/v1/alerts/assign", headers={"Cookie": cookie, "Origin": ORIGIN}
        )
        assert refused(answer, REFUSE_ORIGIN)


@pytest.mark.parametrize(("copies", "mark"), [(0, "true"), (5, "copies")])
def test_the_page_names_the_form_of_the_demo(tmp_path: Path, copies: int, mark: str) -> None:
    """The console reads this mark at its first render, before the first answer of the server."""
    (tmp_path / "index.html").write_text("<html><head></head></html>")
    with patch("soc_ai.main.FRONTEND_DIST", tmp_path):
        app = _app(tmp_path, soc_ai_demo_copies=copies)
    spa = next(route.app for route in app.routes if getattr(route, "name", "") == "app")
    file = tmp_path / "index.html"
    page = spa.file_response(file, file.stat(), {"method": "GET", "headers": []})
    assert f'<meta name="soc-ai-demo" content="{mark}" />'.encode() in page.body
