"""The harness keeps the cost of a boot low, and each test still owns its state.

tests/boot_costs.py keeps the built routes and the parsed hunt catalog for the
life of a worker process. tests/conftest.py starts a new store as a copy of one
migrated template. These tests hold both to the promise that nothing which one
test writes reaches the next test.
"""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import re
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi._compat import ModelField
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from soc_ai.api.webui import routes_hunts
from soc_ai.config import Settings
from soc_ai.hunting import spec as hunt_spec
from soc_ai.main import create_app
from soc_ai.store import db as store_db
from sqlalchemy import text

from tests import boot_costs

# The attributes of a dependant that hold lists.
_LISTS = boot_costs._DEPENDANT_LISTS


def _api_routes(app: FastAPI) -> list[APIRoute]:
    return [r for r in app.routes if isinstance(r, APIRoute)]


def _tree(dependant: Dependant) -> list[Dependant]:
    return [dependant, *(d for child in dependant.dependencies for d in _tree(child))]


def _shape(value: Any) -> Any:
    """A comparable form of a route attribute, down to each parameter."""
    if isinstance(value, Dependant):
        return {f.name: _shape(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, ModelField):
        info = value.field_info
        return (value.name, value.mode, type(info), repr(info))
    if isinstance(value, dict):
        return {k: _shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(v) for v in value]
    if inspect.isfunction(value):
        # create_app() makes a new function for each route that it declares itself.
        return (value.__module__, value.__qualname__)
    if type(value).__name__ == "DefaultPlaceholder":
        return ("default", value.value)
    return value


# ── The routes ────────────────────────────────────────────────────────────────


def test_a_kept_route_equals_a_route_that_fastapi_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every attribute of every route is the one that the real constructor sets.

    A new FastAPI release that adds an attribute with the state of one app
    fails here.
    """
    create_app()
    kept = _api_routes(create_app())
    monkeypatch.setattr(APIRoute, "__init__", boot_costs.real_route_init)
    built = _api_routes(create_app())

    assert len(kept) == len(built) > 200
    for a, b in zip(kept, built, strict=True):
        assert vars(a).keys() == vars(b).keys(), a.path
        for name in vars(b).keys() - {"app", "dependency_overrides_provider"}:
            assert _shape(getattr(a, name)) == _shape(getattr(b, name)), (a.path, name)


def test_two_apps_share_no_route_state() -> None:
    first, second = create_app(), create_app()
    for a, b in zip(_api_routes(first), _api_routes(second), strict=True):
        assert a is not b
        assert a.app is not b.app
        assert a.dependency_overrides_provider is first
        assert b.dependency_overrides_provider is second
        for name, value in vars(a).items():
            if isinstance(value, (list, dict, set)):
                assert value is not getattr(b, name), (a.path, name)
        for tree in ("dependant", "_flat_dependant"):
            pairs = zip(_tree(getattr(a, tree)), _tree(getattr(b, tree)), strict=True)
            for mine, other in pairs:
                assert mine is not other
                for name in _LISTS:
                    assert getattr(mine, name) is not getattr(other, name), (a.path, name)


def test_a_write_to_a_route_is_absent_in_the_next_app() -> None:
    route = _api_routes(create_app())[0]
    path, methods = route.path, set(route.methods)
    route.methods.add("BREW")
    route.tags.append("left behind")
    route.dependant.query_params.append("left behind")  # type: ignore[arg-type]
    route.dependant.dependencies.clear()

    again = _api_routes(create_app())[0]
    assert (again.path, again.methods) == (path, methods)
    assert again.tags == []
    assert "left behind" not in again.dependant.query_params
    assert again.dependant.dependencies


def _bulk_delete_body(app: FastAPI) -> Any:
    route = next(r for r in _api_routes(app) if r.path == "/api/v1/hunts/bulk-delete")
    return route.dependant.body_params[0].field_info.annotation


def test_a_patched_model_reaches_the_app_and_not_the_next_one() -> None:
    """An annotation reads the module when the app is built, with the patch or without it."""
    real = routes_hunts.HuntBulkDeleteIn
    assert _bulk_delete_body(create_app()) is real

    class Patched(real):  # type: ignore[misc, valid-type]
        pass

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(routes_hunts, "HuntBulkDeleteIn", Patched)
        assert _bulk_delete_body(create_app()) is Patched
    assert _bulk_delete_body(create_app()) is real


# ── The hunt catalog ──────────────────────────────────────────────────────────


def test_a_write_to_a_spec_is_absent_in_the_next_load() -> None:
    first = hunt_spec.load_catalog(hunt_spec.CATALOG_DIR)
    spec_id, spec = next(iter(first.items()))
    title = spec.title
    spec.title = "left behind"
    second = hunt_spec.load_catalog(hunt_spec.CATALOG_DIR)
    assert second[spec_id].title == title


def test_a_kept_catalog_equals_a_parsed_one() -> None:
    hunt_spec.load_catalog(hunt_spec.CATALOG_DIR)
    kept = hunt_spec.load_catalog(hunt_spec.CATALOG_DIR)
    paths = sorted(hunt_spec.CATALOG_DIR.glob("*.yaml"))
    assert kept == {p.stem: boot_costs.real_load_spec(p) for p in paths}


# ── The store ─────────────────────────────────────────────────────────────────


async def _tables_then_write(settings: Settings) -> set[str]:
    """The tables of a new store. Then a write that the next test must not see."""
    engine = store_db.make_engine(settings)
    try:
        await store_db.run_migrations(engine)
        async with engine.begin() as conn:
            rows = await conn.execute(text("SELECT name FROM sqlite_schema WHERE type = 'table'"))
            names = {str(r[0]) for r in rows}
            await conn.execute(text("CREATE TABLE left_behind (id INTEGER)"))
        return names
    finally:
        await engine.dispose()


@pytest.mark.parametrize("turn", [1, 2])
def test_a_write_of_one_test_is_absent_in_the_next_one(
    turn: int, settings_kratos: Settings, migrated_store_template: Path
) -> None:
    """The two turns take the same steps, so the second fails if the first one leaks."""
    before = migrated_store_template.read_bytes()
    names = asyncio.run(_tables_then_write(settings_kratos))
    assert "investigations" in names
    assert "left_behind" not in names
    assert migrated_store_template.read_bytes() == before


async def test_a_direct_migration_copies_the_template(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def chain_ran(_connection: Any) -> None:
        raise AssertionError("the migration chain ran")

    monkeypatch.setattr(store_db, "_upgrade" + "_to_head", chain_ran)
    engine = store_db.make_engine(settings_kratos)
    try:
        await store_db.run_migrations(engine)
    finally:
        await engine.dispose()
    store = settings_kratos.soc_ai_data_dir / "soc-ai.db"
    assert stat.S_IMODE(store.stat().st_mode) == 0o600


async def test_a_direct_migration_keeps_an_existing_store(settings_kratos: Settings) -> None:
    """A store that holds a table goes through the real chain, in place."""
    store = settings_kratos.soc_ai_data_dir / "soc-ai.db"
    store.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(store)
    conn.execute("CREATE TABLE operator_note (body TEXT)")
    conn.commit()
    conn.close()
    names = await _tables_then_write(settings_kratos)
    assert {"operator_note", "investigations"} <= names


def test_the_modules_that_test_the_chain_run_the_real_chain() -> None:
    """The rule of the conftest finds each module that names the internals of the chain."""
    from tests.conftest import _tests_the_chain

    tests = Path(__file__).parent
    internals = re.compile("command\\.(up|down)grade|_upgrade" + "_to_head|Migration" + "Context")
    named = [p for p in tests.glob("test_*.py") if internals.search(p.read_text("utf-8"))]
    assert len(named) > 15
    assert [p.name for p in named if not _tests_the_chain(p)] == []
    assert _tests_the_chain(tests / "test_store_migration_atomicity.py")
    assert not _tests_the_chain(tests / "test_hunts_api.py")
    assert not _tests_the_chain(Path(__file__))
