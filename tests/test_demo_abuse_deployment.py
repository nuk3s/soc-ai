"""Hard requirement 6 of the interactive demo: a real deployment does not change.

Each new path needs the demo flag and ``SOC_AI_DEMO_COPIES``. Both are off by default.
``test_demo_start.py`` holds the middleware list, the route table, and the modules that
a start loads.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from soc_ai.agent import models
from soc_ai.demo import guard
from soc_ai.demo.guard import DemoEgressBlocked
from soc_ai.demo.model import ScriptedModel
from soc_ai.main import create_app
from soc_ai.store import investigations
from soc_ai.store.models import Investigation
from sqlalchemy import event
from sqlalchemy import update as update_rows

from tests.demo_app import demo_settings

GRID = "http://127.0.0.1:9200"
ORIGIN = "https://demo.example.com"

# Each setting of the demo with the flag off.
OFF: list[dict[str, Any]] = [
    {"soc_ai_demo": False, "soc_ai_demo_copies": 0},
    {"soc_ai_demo": False, "soc_ai_demo_copies": 30},
    {"soc_ai_demo": False, "soc_ai_demo_copies": 30, "soc_ai_demo_public_origin": ORIGIN},
]


@pytest.mark.parametrize("update", OFF[1:])
def test_a_demo_setting_changes_nothing_with_the_flag_off(
    tmp_path: Path, update: dict[str, Any]
) -> None:
    def app(**changes: Any) -> Any:
        settings = demo_settings(GRID, tmp_path, **changes)
        with patch("soc_ai.main.get_settings", return_value=settings):
            return create_app()

    plain, changed = app(**OFF[0]), app(**update)
    assert changed.openapi() == plain.openapi()
    for one in (plain, changed):
        assert not hasattr(one.state, "demo_registry")
    assert [layer.cls for layer in changed.user_middleware] == [
        layer.cls for layer in plain.user_middleware
    ]


@pytest.mark.parametrize("build", [models.build_investigator_model, models.build_synthesizer_model])
def test_the_model_builders_give_the_real_client(tmp_path: Path, build: Any) -> None:
    for update in OFF:
        built = build(demo_settings(GRID, tmp_path, **update))
        assert not isinstance(built, ScriptedModel)
        assert str(built.client.base_url).startswith(GRID)
    with pytest.raises(DemoEgressBlocked):  # the replay demo
        build(demo_settings(GRID, tmp_path, soc_ai_demo_copies=0))
    assert isinstance(build(demo_settings(GRID, tmp_path)), ScriptedModel)  # the control


def test_the_predicates_of_the_demo_are_false_with_the_flag_off(tmp_path: Path) -> None:
    for update in OFF:
        settings = demo_settings(GRID, tmp_path, **update)
        assert not guard.is_demo(settings)
        assert not guard.interactive(settings)
        assert not guard.actions_closed(settings)
        assert guard.demo_copies(settings) == 0
        guard.assert_egress_allowed(settings, "a client of the product")


@pytest.mark.parametrize("code", ["SQLITE_FULL", "SQLITE_INTERRUPT"])
async def test_a_store_error_of_a_real_deployment_is_no_refusal_of_the_demo(
    tmp_path: Path, code: str
) -> None:
    """The words of the demo about a copy at its limit are false for a real store."""
    settings = demo_settings(GRID, tmp_path, **OFF[1])
    with patch("soc_ai.main.get_settings", return_value=settings):
        app = create_app()
        async with app.router.lifespan_context(app):
            async with app.state.db_sessionmaker() as db:
                investigation = await investigations.create(
                    db, alert_es_id="a1", started_by="seed", rule_name="ET TEST rule"
                )
                await db.execute(
                    update_rows(Investigation)
                    .where(Investigation.id == investigation.id)
                    .values(status="complete", verdict="false_positive", report={})
                )
                await db.commit()

            def refuse(_connection: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
                if statement.startswith(("INSERT", "UPDATE")):
                    error = sqlite3.OperationalError("the store refused the write")
                    error.sqlite_errorcode = getattr(sqlite3, code)
                    raise error

            event.listen(app.state.db_engine.sync_engine, "before_cursor_execute", refuse)
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url=GRID) as client:
                answer = await client.post(
                    f"/api/v1/investigations/{investigation.id}/override",
                    json={"verdict": "needs_more_info", "rationale": "The scan is known."},
                )
            assert (answer.status_code, answer.text) == (500, "Internal Server Error")
