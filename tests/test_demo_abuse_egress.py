"""Hard requirement 3 of the interactive demo: no visitor causes a request to another machine.

The audit hook of :mod:`soc_ai.demo.egress` records each connection, each name lookup,
and each new process of the app. Each open route and each tool of the agent runs under
it. The settings switch each online tool on, as an operator who made a mistake could.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio
from pydantic import SecretStr
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.agent.toolset import HUNT_ONLY
from soc_ai.demo import egress
from soc_ai.demo.sandbox import CURRENT
from soc_ai.store.models import InvestigationEvent
from sqlalchemy import select

from tests.demo_abuse import (
    RECIPES,
    TOMCAT_ALERT,
    Writer,
    page_list,
    read_pages,
    roomy_demo,
    use,
)
from tests.demo_app import Demo
from tests.test_demo_model import write_history

pytestmark = pytest.mark.asyncio(loop_scope="module")

# Each switch and address of a tool that reaches another machine. No address answers.
ONLINE: dict[str, Any] = {
    "agent_tool_calls_limit": 90,
    "web_search_enabled": True,
    "searxng_url": "http://203.0.113.5",
    "crawl4ai_enabled": True,
    "crawl4ai_url": "http://203.0.113.6",
    "allow_online_enrichment": True,
    "greynoise_api_key": SecretStr("changeme"),
    "shodan_api_key": SecretStr("changeme"),
    "so_ssh_host": "203.0.113.7",
    "so_ssh_user": "changeme",
    "pcap_enabled": True,
    "notify_webhook_url": SecretStr("http://203.0.113.8/hook"),
    "notify_enabled": True,
}


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    folder = tmp_path_factory.mktemp("egress")
    async with roomy_demo(folder, write_history(folder)) as demo:
        yield demo


@pytest.fixture
def online(app_demo: Demo, monkeypatch: pytest.MonkeyPatch) -> Iterator[Demo]:
    for name, value in ONLINE.items():
        monkeypatch.setattr(app_demo.settings, name, value)
    egress.seen.clear()
    egress.refused.clear()
    return app_demo


def _grid(demo: Demo) -> set[str]:
    return {str(demo.settings.es_hosts[0]).removeprefix("http://").rstrip("/")}


async def test_each_open_route_and_each_page_reaches_the_grid_only(online: Demo) -> None:
    assert egress.is_armed()
    pages = page_list(online.app)
    for method, path in RECIPES:
        async with online.with_copy() as (client, held):
            w = Writer(online, client, held, "text")
            await use(w, method, path)
            await online.registry.end(w.held, "test")
    async with online.with_copy() as (client, _), online.visitor() as reader:
        await read_pages(client, pages)
        await read_pages(reader, pages)
    assert set(egress.seen) == _grid(online)
    assert egress.refused == {}


_ARGUMENTS = {"ip": "203.0.113.9", "url": "http://example.com/", "domain": "example.com"}


def _arguments(schema: dict[str, Any]) -> dict[str, Any]:
    filled: dict[str, Any] = {}
    for name in schema.get("required", ()):
        kind = schema["properties"][name]
        if "enum" in kind:
            filled[name] = kind["enum"][0]
        elif kind.get("type") in ("integer", "number"):
            filled[name] = 1
        elif kind.get("type") == "array":
            filled[name] = ["example.com"]
        elif kind.get("type") == "object":
            filled[name] = {}
        else:
            filled[name] = _ARGUMENTS.get(name, "example.com")
    return filled


async def test_each_tool_of_the_agent_reaches_the_grid_only(
    online: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The model of this test calls each tool one time. The script of the demo calls few."""
    called: set[str] = set()

    async def call_each(_messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        parts = []
        for tool in info.function_tools:
            if tool.name not in called:
                called.add(tool.name)
                given = _arguments(tool.parameters_json_schema)
                parts.append(ToolCallPart(tool.name, given))
        if parts:
            return ModelResponse(parts=parts)
        [report] = info.output_tools
        wanted = _arguments(report.parameters_json_schema)
        return ModelResponse(parts=[ToolCallPart(report.name, wanted)])

    for name in ("investigator", "synthesizer"):
        monkeypatch.setattr(
            f"soc_ai.agent.orchestrator.build_{name}_model",
            lambda *_a, **_k: FunctionModel(call_each),
        )
    async with online.with_copy() as (client, held):
        w = Writer(online, client, held, "text")
        started = await w.post("hunt", {"alert_id": TOMCAT_ALERT})
        await w.investigation(started["investigation_id"])
        async with held.state.db_sessionmaker() as db:
            events = (
                await db.scalars(
                    select(InvestigationEvent).where(
                        InvestigationEvent.investigation_id == started["investigation_id"]
                    )
                )
            ).all()
    answered = {e.payload["tool_name"] for e in events if e.kind == "tool_result"}
    assert called <= answered
    # Each other tool of the module: release 1 starts no hunt, and the grid holds no playbook.
    assert _defined() - answered == {*HUNT_ONLY, "t_get_playbooks"}
    assert {"t_get_pcap", "t_web_search", "t_crawl_page", "t_shodan_host"} <= answered
    assert set(egress.seen) == _grid(online)
    assert egress.refused == {}


def _defined() -> set[str]:
    source = Path(__file__).resolve().parents[1] / "soc_ai/agent/toolset.py"
    return set(re.findall(r"async def (t_\w+)", source.read_text(encoding="utf-8")))


async def test_a_connection_of_a_visitor_to_another_address_is_refused(online: Demo) -> None:
    """The control. A route that somebody adds with no guard still reaches nothing."""

    async def planted(where: str) -> dict[str, str]:
        assert CURRENT.get() is not None
        async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
            try:
                await client.get(where)
            except httpx.ConnectError:
                return {"answer": "refused"}
        return {"answer": "came"}

    online.app.add_api_route("/api/v1/planted", planted)
    online.app.router.routes.insert(0, online.app.router.routes.pop())
    try:
        async with online.with_copy() as (client, _):
            for where in ("http://203.0.113.9/", "http://example.com/", "http://127.0.0.1:22/"):
                answer = await client.get("/api/v1/planted", params={"where": where})
                assert answer.json() == {"answer": "refused"}, where
            grid = str(online.settings.es_hosts[0])
            answer = await client.get("/api/v1/planted", params={"where": grid})
            assert answer.json() == {"answer": "came"}
    finally:
        online.app.router.routes.pop(0)
    assert len(egress.refused) == 3
