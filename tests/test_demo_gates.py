"""The gates of the interactive demo: an open action is executable in the copy of a visitor.

A case link opens the case page of the demo, an admin read stays refused, and
each sentence about the demo is true. With ``SOC_AI_DEMO_COPIES=0`` each answer
is the one of the replay demo.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import pytest_asyncio
from soc_ai.api.webui import routes_demo
from soc_ai.api.webui.action_rules import CODE_DEMO, DEMO_NOTE
from soc_ai.config import Settings
from soc_ai.demo.guard import DEMO_ADMIN_OFF_HINT, DEMO_NO_CARD_HINT
from soc_ai.webui import probes
from soc_ai.webui.case_links import case_url
from soc_ai.webui.chat_actions import propose
from soc_ai.webui.inproc import Caller

from tests.demo_app import Demo, demo_settings, running_demo
from tests.test_demo_mode import _app_client, _demo_app_settings, _is_demo_refusal

pytestmark = pytest.mark.asyncio(loop_scope="module")

MARK = "zebra <b>marker</b> 7"
LIST = "/api/v1/investigations?range=30d&limit=200"
WAITING = f"{LIST}&needs_you=true"
CASE_LINK = re.compile(r"/api/v1/demo/cases/[A-Za-z0-9_-]+")
NO_CASE_ALERT = "soc-ai attached no alert to this case."
REPLAY_ADMIN_HINT = "The demo is read-only. The admin config is off."


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()


async def _open_action(client: httpx.AsyncClient, tag: str) -> tuple[str, dict[str, Any]]:
    """The first investigation with an open action of this type, and its action card."""
    for row in (await client.get(LIST)).json()["rows"]:
        page = (await client.get(f"/api/v1/investigations/{row['id']}")).json()
        for index, action in enumerate(page.get("actions", [])):
            if action["tag"] == tag and not action["applied"]:
                return row["id"], {**action, "index": index}
    raise AssertionError(f"the sample data has no open {tag}")


def _named(node: Any, name: str) -> list[Any]:
    """Each value of this field in a JSON answer."""
    inner = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    own = [node[name]] if isinstance(node, dict) and name in node else []
    return own + [value for part in inner for value in _named(part, name)]


async def test_an_open_action_is_executable_and_runs_in_the_copy(demo: Demo) -> None:
    async with demo.with_copy() as (client, _), demo.with_copy() as (other, _):
        rows = (await client.get(WAITING)).json()["rows"]
        offered = [action for row in rows for action in row["waitingActions"] or []]
        assert offered
        assert [a for a in offered if a["reason"] == DEMO_NOTE] == []
        assert any(a["executable"] for a in offered)
        needs_you = (await client.get("/api/v1/needs-you/items")).json()
        assert DEMO_NOTE not in str(needs_you)
        assert True in _named(needs_you, "executable")

        inv_id, action = await _open_action(client, "ack")
        assert (action["blockedReason"], action["blockedCode"]) == (None, None)
        path = f"/api/v1/investigations/{inv_id}"
        done = await client.post(f"{path}/actions/{action['index']}/execute", json={})
        assert done.status_code == 200, done.text

        def applied(page: httpx.Response) -> bool:
            return bool(page.json()["actions"][action["index"]]["applied"])

        assert applied(await client.get(path)) is True
        assert applied(await other.get(path)) is False


async def test_a_case_link_opens_the_case_page_of_its_visitor_only(demo: Demo) -> None:
    async with (
        demo.with_copy() as (client, _),
        demo.with_copy() as (other, _),
        demo.visitor() as reader,
    ):
        inv_id, action = await _open_action(client, "escalate")
        path = f"/api/v1/investigations/{inv_id}"
        done = await client.post(f"{path}/actions/{action['index']}/execute", json={})
        assert done.status_code == 200, done.text
        page = await client.get(path)
        assert demo.settings.so_host.host not in str(_named(page.json(), "url"))
        links = [u for u in _named(page.json(), "url") if u]
        assert links and all(CASE_LINK.fullmatch(link) for link in links), links
        link = links[0]

        case = await client.get(link)
        assert case.status_code == 200, case.text
        assert case.headers["content-type"] == "text/html; charset=utf-8"
        assert case.headers["cache-control"] == "no-store"
        assert "Sample case. The demo has no Security Onion." in case.text
        assert NO_CASE_ALERT not in case.text
        assert "This case has no comment." in case.text
        assert "<script" not in case.text

        for stranger in (other, reader):
            refused = await stranger.get(link)
            assert refused.status_code == 404
            assert "The demo does not have this case." in refused.text
            assert link.rpartition("/")[2] not in refused.text


async def test_each_case_link_of_the_sample_data_opens_a_page(demo: Demo) -> None:
    """A stored investigation names a case, and the fake grid holds no such case."""
    async with demo.visitor() as reader:
        links: set[str] = set()
        for row in (await reader.get(LIST)).json()["rows"]:
            page = await reader.get(f"/api/v1/investigations/{row['id']}")
            links |= set(CASE_LINK.findall(page.text))
        assert len(links) == 2
        for link in links:
            case = await reader.get(link)
            assert case.status_code == 200, link
            assert "Sample case. The demo has no Security Onion." in case.text
            description = case.text.partition("<h2>Description</h2><pre>")[2]
            assert not description.startswith("</pre>")
            assert "Opened: 20" in case.text
            assert "<h2>Alerts</h2><ul><li>20" in case.text
            assert ", Alert " not in case.text  # each alert has the name of its rule
    assert demo.registry.copies == 0


async def test_the_case_page_escapes_the_text_of_the_visitor(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy), demo.with_copy() as (other, _):
        view = demo.grid.views[copy.token]
        case = view.create_case("test", {"title": MARK, "description": MARK})
        view.comment("test", {"caseId": case["id"], "description": MARK})
        link = case_url(demo.settings, case["id"])
        assert link is not None
        page = (await client.get(link)).text
        assert "<b>" not in page
        assert page.count("zebra &lt;b&gt;marker&lt;/b&gt; 7") == 4  # title 2, text, comment
        assert NO_CASE_ALERT in page
        assert "zebra" not in (await other.get(link)).text


async def test_a_campaign_case_with_no_alert_gives_the_reason(demo: Demo) -> None:
    """The description counts an alert that the sample data has in another case."""
    async with demo.with_copy() as (client, _):
        scope = (await client.get("/api/v1/campaigns/1/case-scope")).json()
        assert (scope["alerts"], scope["skipped"]["escalated"]) == (0, 1)
        opened = await client.post("/api/v1/campaigns/1/case", json={})
        assert opened.status_code == 200, opened.text
        page = (await client.get(CASE_LINK.findall(opened.text)[0])).text
        assert "The campaign holds 1 alert" in page
        assert NO_CASE_ALERT in page
        assert "skips an alert that is acknowledged or already in a case." in page


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("2026-12-23T10:00:00+02:00", "2026-12-23 08:00 UTC"),
        ("2026-12-23T10:00:00Z", "2026-12-23 10:00 UTC"),
        ("2026-12-23T10:00:00", "2026-12-23 10:00 UTC"),
        ("0001-01-01T00:00:00+02:00", ""),
        ("no time", ""),
        (None, ""),
    ],
)
async def test_the_case_page_shows_each_time_in_utc(value: str | None, shown: str) -> None:
    assert routes_demo._when(value) == shown


async def test_the_case_page_counts_the_alerts_that_it_does_not_list() -> None:
    links = [{"fields": {"soc_id": str(n)}} for n in range(52)]
    assert routes_demo._alert_rows(links, [])[-1] == "The case has 2 more alerts."
    assert routes_demo._alert_rows(links[:51], [])[-1] == "The case has 1 more alert."
    assert routes_demo._alert_rows(links[:50], [])[-1] == "Alert 49"


async def test_a_case_page_with_no_grid_says_so(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.with_copy() as (client, copy):
        monkeypatch.setitem(demo.grid.views, copy.token, None)
        answer = await client.get("/api/v1/demo/cases/abc")
        assert answer.status_code == 503
        assert "The demo cannot read this case now." in answer.text


async def test_a_case_link_outside_the_interactive_demo_names_security_onion(
    settings_kratos: Settings,
) -> None:
    for update in ({}, {"soc_ai_demo": True}, {"soc_ai_demo_copies": 5}):
        settings = settings_kratos.model_copy(update=update)
        host = str(settings.so_host).rstrip("/")
        assert case_url(settings, "a/b") == f"{host}/#/case/a%2Fb"
    settings = settings_kratos.model_copy(update={"soc_ai_demo": True, "soc_ai_demo_copies": 5})
    assert case_url(settings, "a/b") == "/api/v1/demo/cases/a%2Fb"
    assert case_url(settings, "") is None


async def test_an_admin_read_stays_refused_with_the_words_of_its_demo(demo: Demo) -> None:
    async with demo.with_copy() as (client, _):
        for path in ("config", "config/users", "config/danger", "config/data-sources"):
            answer = await client.get(f"/api/v1/{path}")
            assert answer.status_code == 403, path
            assert answer.json() == {"detail": {"reason": "demo_mode", "hint": DEMO_ADMIN_OFF_HINT}}
    with _app_client(_demo_app_settings()) as replay:
        refused = replay.get("/api/v1/config")
        assert _is_demo_refusal(refused)
        assert refused.json()["detail"]["hint"] == REPLAY_ADMIN_HINT


async def test_the_health_words_name_what_stands_in(demo: Demo) -> None:
    async with demo.visitor() as reader:
        health = str((await reader.get("/api/v1/health")).json())
    assert "A script answers in place of a model. There is no live gateway." in health
    assert "Sample data stands in for the grid. There is no live Security Onion." in health
    assert "The audit records of your actions stay in your copy." in health
    assert "soc-ai replays the responses" not in health
    fitness = await probes.probe_model_fitness(demo.settings)
    assert (fitness["grade"], fitness["legs"]) == ("pass", [])
    assert "A script answers in place of a model." in fitness["detail"]


async def test_the_chat_gives_no_card_and_names_the_buttons(tmp_path: Any) -> None:
    caller = Caller(username="anonymous", role="anonymous")
    for copies, say in ((5, DEMO_NO_CARD_HINT), (0, "The demo changes no record.")):
        settings = demo_settings("http://127.0.0.1:1", tmp_path, soc_ai_demo_copies=copies)
        state = SimpleNamespace(settings=settings)
        assert propose.blocked_reason(state, caller) == "demo_mode"
        ctx: Any = SimpleNamespace(state=state, caller=caller, tally={})
        answer: Any = propose.catalog_answer(ctx, "acknowledge")
        assert (answer["reason"], answer["say"]) == ("demo_mode", say)
        assert ("changes no record" in answer["hint"]) is (copies == 0)


@pytest.mark.parametrize("copies", [5, 0])
async def test_a_refused_proposal_gives_the_operator_and_the_model_the_same_words(
    copies: int, tmp_path: Any
) -> None:
    settings = demo_settings("http://127.0.0.1:1", tmp_path, soc_ai_demo_copies=copies)
    ctx = propose.TurnCtx(
        state=SimpleNamespace(settings=settings),
        caller=Caller(username="anonymous", role="anonymous"),
        scope_kind="alerts",
        scope_key=None,
        question="Acknowledge the group.",
        own_turns=(),
        surface="page_chat",
        thread_ref="1",
    )
    answer = await propose._refuse(ctx, "alert_group.acknowledge", "demo_mode")
    if copies:
        assert answer["say"] == DEMO_NO_CARD_HINT
        assert answer["hint"] == f"Tell the operator: {DEMO_NO_CARD_HINT}"
    else:
        assert answer["say"] == "The demo changes no record."
        assert answer["hint"] == propose.HINTS["demo_mode"]
    other = await propose._refuse(ctx, "alert_group.acknowledge", "no_targets")
    assert other["hint"] == propose.HINTS["no_targets"]


async def test_the_replay_demo_still_blocks_each_action(tmp_path: Any) -> None:
    """SOC_AI_DEMO_COPIES=0: the note of the replay demo stands on each action."""
    replay = _demo_app_settings().model_copy(update={"soc_ai_data_dir": tmp_path})
    with _app_client(replay) as client:
        rows = client.get(WAITING).json()["rows"]
        offered = [action for row in rows for action in row["waitingActions"] or []]
        assert offered
        assert {(a["executable"], a["reason"]) for a in offered} == {(False, DEMO_NOTE)}
        row = next(row for row in rows if row["waitingActions"])
        page = client.get(f"/api/v1/investigations/{row['id']}").json()
        assert CODE_DEMO in [a["blockedCode"] for a in page["actions"]]
        assert client.get("/api/v1/demo/cases/abc").status_code == 404
