"""The table of open and closed write routes of the interactive demo.

The table (``soc_ai/demo/open_routes.py``) must name each write route of the app.
The demo with no copies must refuse the same routes with the same words as before.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from soc_ai.api.webui._shared import require_admin_api
from soc_ai.demo import open_routes
from soc_ai.demo.open_routes import DEMO_ROUTES, SAFE_METHODS, DemoRoute, find_route, open_route
from soc_ai.main import SpaStaticFiles, create_app
from starlette.routing import Mount

from tests.test_demo_mode import _app_client, _demo_app_settings, _long_app_client, _one_test

# The route of the demo itself. The app has it only when interactive() is true.
RESET = ("POST", "/api/v1/demo/reset")

# The write routes that the demo with no copies lets through (release 1.6.2).
REPLAY_DEMO_OPEN = {
    ("POST", "/investigate"),
    ("POST", "/api/v1/hunt"),
    ("POST", "/api/v1/chat"),
    ("DELETE", "/api/v1/chat"),
    ("POST", "/api/v1/hunts/chat"),
    ("POST", "/api/v1/hunts/{hunt_id}/chat"),
    ("POST", "/api/v1/investigations/{inv_id}/chat"),
    ("POST", "/api/v1/dossiers/{ip}/chat"),
    ("DELETE", "/api/v1/dossiers/{ip}/chat"),
    ("POST", "/api/v1/hunts/leads/{lead_id}/chat"),
    ("DELETE", "/api/v1/hunts/leads/{lead_id}/chat"),
}
REPLAY_DEMO_REFUSAL = {
    "detail": {
        "reason": "demo_mode",
        "hint": "The demo is read-only. It replays stored investigations. This action is off.",
    }
}


@pytest.fixture(scope="module")
def long_demo(tmp_path_factory: pytest.TempPathFactory) -> Iterator[TestClient]:
    with _long_app_client(tmp_path_factory.mktemp("replay-demo")) as client:
        yield client


def _write_routes(app: FastAPI) -> set[tuple[str, str]]:
    """Each method and path of the app that can change state. A route object with
    no method list, such as a mounted app, is a hole in the table, so it fails.

    The built console is the one exception. The app mounts it only when
    ``frontend/dist`` exists, and its files answer GET and HEAD only.
    """
    found: set[tuple[str, str]] = set()
    for route in app.routes:
        if (
            isinstance(route, Mount)
            and route.path == "/app"
            and isinstance(route.app, SpaStaticFiles)
        ):
            continue
        methods = getattr(route, "methods", None)
        assert methods is not None, f"{route!r} has no method list"
        found |= {(method, route.path) for method in methods - SAFE_METHODS}  # type: ignore[attr-defined]
    return found


def _depends_on(dependant: Any, call: Any) -> bool:
    return any(d.call is call or _depends_on(d, call) for d in dependant.dependencies)


def _entry(route: DemoRoute) -> str:
    return f"{route.method} {route.path}"


def _filled(path: str) -> str:
    return re.sub(r"\{[^{}]+\}", "1", path)


def test_the_table_names_each_write_route_of_the_app() -> None:
    routes = _write_routes(create_app())
    table = {(route.method, route.path) for route in DEMO_ROUTES}
    assert len(table) == len(DEMO_ROUTES), "one route has two entries"
    assert routes - table == set(), "place the new route in soc_ai/demo/open_routes.py"
    assert table - routes == {RESET}, "the app does not have this route"


def test_the_table_check_finds_a_route_with_no_entry() -> None:
    app = create_app()

    @app.post("/api/v1/planted")
    async def planted() -> None: ...

    table = {(route.method, route.path) for route in DEMO_ROUTES}
    assert _write_routes(app) - table == {("POST", "/api/v1/planted")}


def test_the_table_check_skips_the_files_of_the_console_only(tmp_path: Path) -> None:
    app = FastAPI()
    app.mount("/app", SpaStaticFiles(directory=tmp_path, html=True), name="app")
    assert _write_routes(app) == set()
    with TestClient(app) as client:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            assert client.request(method, "/app/index.html").status_code == 405
    app.mount("/planted", FastAPI())
    with pytest.raises(AssertionError, match="has no method list"):
        _write_routes(app)


def test_release_1_opens_56_routes_and_the_reset() -> None:
    count = Counter(route.open for route in DEMO_ROUTES if (route.method, route.path) != RESET)
    assert count == {True: 56, False: 84}
    later = [r for r in DEMO_ROUTES if r.reason == open_routes._RELEASE_2]
    assert len(later) == 11


def test_each_closed_route_has_a_reason_and_an_open_one_has_none() -> None:
    for route in DEMO_ROUTES:
        assert route.open is (route.reason == ""), _entry(route)
        if not route.open:
            assert not (route.needs_copy or route.starts_investigation), _entry(route)
        if route.starts_investigation:
            assert route.needs_copy, _entry(route)


def test_no_admin_route_is_open() -> None:
    admin = {
        (method, route.path)
        for route in create_app().routes
        # A mounted app has no dependency. _write_routes checks each mount.
        if not isinstance(route, Mount)
        and _depends_on(getattr(route, "dependant", None), require_admin_api)
        for method in route.methods - SAFE_METHODS  # type: ignore[attr-defined]
    }
    assert len(admin) == 54
    assert admin & {(route.method, route.path) for route in DEMO_ROUTES if route.open} == set()


def test_a_request_finds_the_entry_of_its_own_route() -> None:
    """Two templates can match one path. No open entry may answer for a closed one."""
    for route in DEMO_ROUTES:
        assert find_route(route.method, _filled(route.path)) is route, _entry(route)
        assert open_route(route.method, _filled(route.path)) is (route if route.open else None)
    for closed in (r for r in DEMO_ROUTES if not r.open):
        for other in (r for r in DEMO_ROUTES if r.open and r.method == closed.method):
            a, b = closed.path.split("/"), other.path.split("/")
            overlap = len(a) == len(b) and all(
                x == y or "{" in x or "{" in y for x, y in zip(a, b, strict=True)
            )
            assert not overlap, f"{_entry(closed)} and {_entry(other)}"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/v1/new-route"),
        ("PUT", "/api/v1/bulk/execute"),
        ("post", "/api/v1/bulk/execute"),
        ("POST", "/api/v1/bulk/execute/"),
        ("POST", "/api/v1/bulk/execute\n"),
        ("POST", "/api/v1//bulk/execute"),
        ("POST", "/prefix/api/v1/bulk/execute"),
        ("POST", "/api/v1/investigations//override"),
        ("POST", "/api/v1/investigations/1/2/override"),
        ("POST", "/api/v1/hunts/chat?/cancel"),
        ("POST", "/api/v1/hunts/leads/1/hunt"),
    ],
)
def test_a_path_that_is_not_an_open_route_stays_closed(method: str, path: str) -> None:
    assert open_route(method, path) is None


def test_the_demo_with_no_copies_refuses_the_same_routes_with_the_same_words() -> None:
    """Real requests to the app. The set and the words are those of release 1.6.2."""
    settings = _demo_app_settings()
    assert settings.soc_ai_demo_copies == 0
    passed = set()
    with _app_client(settings) as client:
        for method, path in sorted(_write_routes(client.app)):  # type: ignore[arg-type]
            answer = client.request(method, _filled(path), json={})
            if answer.status_code == 403 and answer.json() == REPLAY_DEMO_REFUSAL:
                continue
            passed.add((method, path))
    assert passed == REPLAY_DEMO_OPEN


@pytest.mark.parametrize(
    "path",
    [
        "hunts/chat%3F/cancel",
        "hunts/chat%3F/findings/0/investigate",
        "hunts/chat%3F/findings/0/draft-analytic",
        "chat%3F/x",
        "hunts/x/cancel",
    ],
)
def test_an_encoded_question_mark_opens_no_closed_route_with_no_copies(
    path: str, long_demo: TestClient
) -> None:
    """The URL ends at the decoded mark and reads as an open chat route."""
    with _one_test(long_demo) as client:
        answer = client.post(f"/api/v1/{path}", json={})
    assert (answer.status_code, answer.json()) == (403, REPLAY_DEMO_REFUSAL)


@pytest.mark.parametrize("demo", [False, True])
def test_the_copies_setting_adds_no_route_without_the_demo(demo: bool) -> None:
    """The setting alone changes no route, and with 0 the demo has none of its own."""
    update = {"soc_ai_demo": demo, "soc_ai_demo_copies": 0 if demo else 5}
    with _app_client(_demo_app_settings().model_copy(update=update)) as client:
        table = {(route.method, route.path) for route in DEMO_ROUTES}
        assert _write_routes(client.app) == table - {RESET}  # type: ignore[arg-type]
        assert client.get("/api/v1/demo-status").json() == {"demo": demo}
