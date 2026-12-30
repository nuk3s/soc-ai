"""Each lookup by id of the console, the sweep and the model carries a time window.

FINDING 4 of the 2026-12-12 review. A lookup by id named no time, so the grid
opened every shard of the events index pattern for it. On the range one id
took 37.8 s, past the 12 s bound of a console read, and the anchor check
answered "unknown" on each call. Each site now searches the window of the
known time of the document (:mod:`soc_ai.so_client.id_lookup`):

* the near window first, two days around the time;
* the far window, 30 days on each side, for an id that the near window does
  not hold;
* no window only for an id with no known time.

The grid double evaluates each query against documents, so a test sees the
request that the code under test built, and a window that leaves a document
out loses it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.elastic import EsSearchResult

from tests.doc_grid import DocGrid
from tests.test_id_lookup import far, near, ranges, stamp
from tests.test_rule_decision_selection import maker_for, seed_fp

T = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ISO_T = "2026-12-01T12:00:00Z"
# A grid document id: the citation readers take only an id of this shape.
DOC = "AbCdEfGhIjKl0123"


class Grid(DocGrid):
    """The document double. A clause it does not model answers no hit.

    A lookup is a search with an ``ids`` clause outside ``must_not``. The
    pivots of a prefetch exclude the alert by id and are no lookup.
    """

    # The toolset keys a cache on the grid client, as on the real client.
    __hash__ = object.__hash__

    async def search(self, index: str, query: Any, **kwargs: Any) -> EsSearchResult:
        try:
            return await super().search(index, query, **kwargs)
        except NotImplementedError:
            return EsSearchResult(total=0, took_ms=1, hits=[])

    def lookups(self) -> list[dict[str, Any]]:
        return [s for s in self.searches if _asks_ids(s["query"])]


def _asks_ids(node: Any) -> bool:
    if isinstance(node, dict):
        if "ids" in node:
            return True
        return any(_asks_ids(v) for k, v in node.items() if k != "must_not")
    if isinstance(node, list):
        return any(_asks_ids(v) for v in node)
    return False


def doc(doc_id: str, at: datetime, **fields: Any) -> dict[str, Any]:
    return {"_id": doc_id, "@timestamp": at.isoformat(), **fields}


def alert_doc(doc_id: str, at: datetime, **fields: Any) -> dict[str, Any]:
    return doc(
        doc_id,
        at,
        tags=["alert"],
        **{"event.dataset": "suricata.alert", "rule.name": "ET TEST", **fields},
    )


# -- sites that take the known time from their caller --------------------------

Site = Callable[[Grid, Settings, datetime | None], Coroutine[Any, Any, Any]]


def _ack_state(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.api.webui import _timeline

    return _timeline._alert_ack_state(grid, settings, DOC, at=at)  # type: ignore[arg-type]


def _hunt_alert(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.api.webui.routes_hunts import resolve_alert_for_hunt

    return resolve_alert_for_hunt(grid, settings, DOC, at=at)  # type: ignore[arg-type]


def _marked_escalated(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.webui import escalation_check

    return escalation_check._alert_marked_escalated(grid, settings, DOC, at=at)  # type: ignore[arg-type]


def _event_raw(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.tools.get_event_raw import get_event_raw

    return get_event_raw(DOC, elastic=grid, settings=settings, at=at)  # type: ignore[arg-type]


def _playbooks(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.tools.get_playbooks import get_playbooks

    return get_playbooks(elastic=grid, settings=settings, alert_id=DOC, at=at)  # type: ignore[arg-type]


def _alert_context(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.tools.get_alert_context import get_alert_context

    return get_alert_context(DOC, elastic=grid, settings=settings, at=at)  # type: ignore[arg-type]


def _cited_docs(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.api.webui import routes_detection

    return routes_detection._resolve_cited_docs(grid, settings, [DOC], at=at)  # type: ignore[arg-type]


def _finding_anchor(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.webui import finding_promotion

    return finding_promotion.resolve_finding_anchor(grid, settings, [DOC], at=at)  # type: ignore[arg-type]


def _subject_documents(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.agent import context

    return context._fetch_subject_documents(
        [DOC],
        [DOC],
        elastic=grid,  # type: ignore[arg-type]
        settings=settings,
        cap=5,
        at=at,
    )


def _finding_attach(grid: Grid, settings: Settings, at: datetime | None) -> Any:
    from soc_ai.api.webui import routes_actions

    async def run() -> Any:
        maker = await maker_for(settings)
        state = SimpleNamespace(settings=settings, elastic=grid, db_sessionmaker=maker)
        case = routes_actions._FindingCase(
            title="t",
            description="d",
            document_ids=[DOC],
            hosts=frozenset({"192.0.2.10"}),
            identity="hunt:h:0",
            hunt_id="h",
            ordinal=0,
            at=at,
        )
        return await routes_actions._finding_attach_plan(
            SimpleNamespace(app=SimpleNamespace(state=state)),  # type: ignore[arg-type]
            case,
        )

    return run()


SITES: dict[str, Site] = {
    "_timeline._alert_ack_state": _ack_state,
    "routes_hunts.resolve_alert_for_hunt": _hunt_alert,
    "escalation_check._alert_marked_escalated": _marked_escalated,
    "get_event_raw": _event_raw,
    "get_playbooks": _playbooks,
    "get_alert_context": _alert_context,
    "routes_detection._resolve_cited_docs": _cited_docs,
    "finding_promotion.resolve_finding_anchor": _finding_anchor,
    "context._fetch_subject_documents": _subject_documents,
    "routes_actions._finding_attach_plan": _finding_attach,
}


# The sites whose lookup carries the filter of the alert feed.
SETTLE = {"routes_actions._finding_attach_plan"}


def _run(site: Site, grid: Grid, settings: Settings, at: datetime | None) -> Any:
    return asyncio.run(site(grid, settings, at))  # type: ignore[arg-type]


@pytest.mark.parametrize("name", sorted(SITES))
def test_a_site_with_a_known_time_searches_the_near_window(
    name: str, settings_kratos: Settings
) -> None:
    grid = Grid([alert_doc(DOC, T - timedelta(hours=3), **{"source.ip": "192.0.2.10"})])
    _run(SITES[name], grid, settings_kratos, T)
    first, *_rest = grid.lookups()
    assert ranges(first["query"]) == [near(T)]
    # The near window holds the document, so no wider search follows.
    assert len(grid.lookups()) == 1


@pytest.mark.parametrize("name", sorted(SITES))
def test_a_site_widens_to_thirty_days_once_when_the_near_window_misses(
    name: str, settings_kratos: Settings
) -> None:
    grid = Grid([alert_doc(DOC, T - timedelta(days=12), **{"source.ip": "192.0.2.10"})])
    _run(SITES[name], grid, settings_kratos, T)
    # A site with a filter first asks which ids the near window holds at all.
    settle = [[near(T)]] if name in SETTLE else []
    assert [ranges(s["query"]) for s in grid.lookups()] == [[near(T)], *settle, [far(T)]]


@pytest.mark.parametrize("name", sorted(SITES))
def test_a_site_with_no_known_time_searches_with_no_window(
    name: str, settings_kratos: Settings
) -> None:
    grid = Grid([alert_doc(DOC, T - timedelta(days=200), **{"source.ip": "192.0.2.10"})])
    _run(SITES[name], grid, settings_kratos, None)
    (lookup,) = grid.lookups()
    assert ranges(lookup["query"]) == []


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("_timeline._alert_ack_state", lambda got: got is False),
        ("routes_hunts.resolve_alert_for_hunt", lambda got: got == (True, "ET TEST")),
        ("get_event_raw", lambda got: got.get("_id") == DOC),
        ("routes_detection._resolve_cited_docs", lambda got: len(got) == 1),
        ("finding_promotion.resolve_finding_anchor", lambda got: got == DOC),
        ("context._fetch_subject_documents", lambda got: len(got[0]) == 1),
        ("routes_actions._finding_attach_plan", lambda got: got.attach == [DOC]),
    ],
)
def test_a_site_reads_the_document_that_the_far_window_finds(
    name: str, found: Callable[[Any], bool], settings_kratos: Settings
) -> None:
    grid = Grid([alert_doc(DOC, T - timedelta(days=12), **{"source.ip": "192.0.2.10"})])
    assert found(_run(SITES[name], grid, settings_kratos, T))


# -- sites whose time is only near the document (review 2026-12-12) -----------
#
# The start of a hunt or the time of the alert of an investigation stands in
# for the time of a document. A lead hunt can cite a document of its lead that
# is older than the hunt by more than 30 days. Both windows missed it, and the
# site answered "not found" for a document that the grid holds. These sites
# take the time as a hint: an id that both windows miss takes the search with
# no window.


def _tool(name: str) -> Site:
    """A read tool of the model, with ``at`` as the time anchor of the investigation."""

    def call(grid: Grid, settings: Settings, at: datetime | None) -> Any:
        from unittest.mock import AsyncMock

        from pydantic_ai import Agent
        from pydantic_ai.models.test import TestModel
        from soc_ai.agent.context import InvestigationContext
        from soc_ai.agent.toolset import register_read_tools

        agent: Agent[Any, str] = Agent(TestModel(call_tools=[]), output_type=str, system_prompt="x")
        ctx = InvestigationContext(
            settings=settings,
            auth=AsyncMock(),
            elastic=grid,  # type: ignore[arg-type]
            default_time_anchor=at,
        )
        register_read_tools(agent, ctx, role="investigator")
        fn = agent._function_toolset.tools[name].function  # type: ignore[attr-defined]
        return fn(DOC) if name == "t_get_event_raw" else fn(alert_id=DOC)

    return call


HINT_SITES: dict[str, Site] = {
    "routes_detection._resolve_cited_docs": _cited_docs,
    "finding_promotion.resolve_finding_anchor": _finding_anchor,
    "context._fetch_subject_documents": _subject_documents,
    "routes_actions._finding_attach_plan": _finding_attach,
    "toolset.t_get_event_raw": _tool("t_get_event_raw"),
    "toolset.t_get_playbooks": _tool("t_get_playbooks"),
}

_HINT_FOUND: dict[str, Callable[[Any, Grid], bool]] = {
    "routes_detection._resolve_cited_docs": lambda got, _g: len(got) == 1,
    "finding_promotion.resolve_finding_anchor": lambda got, _g: got == DOC,
    # The hunt subject holds the cited document (review 2026-12-12).
    "context._fetch_subject_documents": lambda got, _g: len(got[0]) == 1,
    "routes_actions._finding_attach_plan": lambda got, _g: got.attach == [DOC],
    "toolset.t_get_event_raw": lambda got, _g: got.get("_id") == DOC,
    # The alert is found, so its rule scopes the playbook search.
    "toolset.t_get_playbooks": lambda _got, grid: any(
        "linkedRules" in str(s["query"]) for s in grid.searches
    ),
}


@pytest.mark.parametrize("name", sorted(HINT_SITES))
def test_a_site_with_a_hunt_or_alert_time_finds_a_document_older_than_both_windows(
    name: str, settings_kratos: Settings
) -> None:
    grid = Grid(
        [alert_doc(DOC, T - timedelta(days=45), **{"source.ip": "192.0.2.10", "rule.uuid": "r-1"})]
    )
    got = _run(HINT_SITES[name], grid, settings_kratos, T)
    assert _HINT_FOUND[name](got, grid)
    settle = name in SETTLE
    windows = [[near(T)], *([[near(T)]] if settle else []), [far(T)]]
    windows += [*([[far(T)]] if settle else []), []]
    assert [ranges(s["query"]) for s in grid.lookups()] == windows


@pytest.mark.parametrize("name", sorted(HINT_SITES))
def test_a_site_with_a_hunt_or_alert_time_stops_at_the_near_window_on_a_hit(
    name: str, settings_kratos: Settings
) -> None:
    """NEGATIVE CONTROL: a hint costs no search with no window when a window holds the id."""
    grid = Grid(
        [alert_doc(DOC, T - timedelta(hours=3), **{"source.ip": "192.0.2.10", "rule.uuid": "r-1"})]
    )
    got = _run(HINT_SITES[name], grid, settings_kratos, T)
    assert _HINT_FOUND[name](got, grid)
    assert [ranges(s["query"]) for s in grid.lookups()] == [[near(T)]]


def test_the_prefetch_of_an_old_alert_still_finds_it_with_no_known_time(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: with no known time the prefetch keeps the search of every shard."""
    grid = Grid([alert_doc(DOC, T - timedelta(days=200))])
    got = _run(_alert_context, grid, settings_kratos, None)
    assert got.alert.id == DOC


# -- sites that take the known time from the store ------------------------------


async def _seeded(settings: Settings) -> Any:
    """A store with a settled event time for ev-near and ev-far, and none for ev-untimed."""
    maker = await maker_for(settings)
    await seed_fp(maker, "ev-near", report_extra={"event_time": ISO_T})
    await seed_fp(maker, "ev-far", report_extra={"event_time": ISO_T})
    await seed_fp(maker, "ev-untimed")
    return maker


def _store_docs(**fields: Any) -> list[dict[str, Any]]:
    return [
        alert_doc("ev-near", T - timedelta(hours=2), **fields),
        alert_doc("ev-far", T - timedelta(days=12), **fields),
        alert_doc("ev-untimed", T - timedelta(days=200), **fields),
    ]


def _assert_store_windows(grid: Grid) -> None:
    """The near window, the far window for the miss, and no window for the id with no time."""
    near_search, far_search, plain = grid.lookups()
    assert ranges(near_search["query"]) == [near(T)]
    assert ranges(far_search["query"]) == [far(T)]
    assert ranges(plain["query"]) == []


@pytest.mark.asyncio
async def test_the_rule_decision_state_read_searches_around_the_settled_time(
    settings_kratos: Settings,
) -> None:
    from soc_ai.webui import rule_decisions as rd

    maker = await _seeded(settings_kratos)
    grid = Grid(_store_docs(**{"event.acknowledged": True}))
    state = SimpleNamespace(settings=settings_kratos, db_sessionmaker=maker, elastic=grid)
    got = await rd.read_grid_states(state, ["ev-near", "ev-far", "ev-untimed", "ev-gone"])
    assert got == {
        "ev-near": "acknowledged",
        "ev-far": "acknowledged",
        "ev-untimed": "acknowledged",
        "ev-gone": "gone",
    }
    _assert_store_windows(grid)


@pytest.mark.asyncio
async def test_the_selection_rule_names_search_around_the_settled_time(
    settings_kratos: Settings,
) -> None:
    from soc_ai.webui import autotriage

    maker = await _seeded(settings_kratos)
    grid = Grid(_store_docs())
    state = SimpleNamespace(settings=settings_kratos, db_sessionmaker=maker, elastic=grid)
    names, answered = await autotriage._resolve_rule_names(
        state, ["ev-near", "ev-far", "ev-untimed"]
    )
    assert answered is True
    assert names == dict.fromkeys(["ev-near", "ev-far", "ev-untimed"], "ET TEST")
    _assert_store_windows(grid)


@pytest.mark.asyncio
async def test_the_oracle_retry_alert_states_search_around_the_settled_time(
    settings_kratos: Settings,
) -> None:
    from soc_ai.webui import autotriage

    maker = await _seeded(settings_kratos)
    grid = Grid(_store_docs())
    state = SimpleNamespace(settings=settings_kratos, db_sessionmaker=maker, elastic=grid)
    got = await autotriage._alert_states(state, ["ev-near", "ev-far", "ev-untimed", "ev-gone"])
    assert got == {
        "ev-near": "open",
        "ev-far": "open",
        "ev-untimed": "open",
        "ev-gone": "missing",
    }
    _assert_store_windows(grid)


@pytest.mark.asyncio
async def test_the_listed_backtest_samples_search_around_the_settled_time(
    settings_kratos: Settings,
) -> None:
    from soc_ai.webui import backtest

    maker = await _seeded(settings_kratos)
    grid = Grid(_store_docs(**{"event.acknowledged": True}))
    state = SimpleNamespace(settings=settings_kratos, db_sessionmaker=maker, elastic=grid)
    stats: dict[str, Any] = {}
    samples = await backtest.plan_listed_samples(
        state, ["ev-near", "ev-far", "ev-untimed"], stats=stats
    )
    assert sorted(s.alert_es_id for s in samples) == ["ev-far", "ev-near", "ev-untimed"]
    _assert_store_windows(grid)
    # Room for two copies of each document, as before.
    assert [s["query"] for s in grid.lookups()]


def test_the_inherited_acknowledges_search_around_the_time_of_each_alert(
    settings_kratos: Settings,
) -> None:
    from soc_ai.webui import autotriage

    grid = Grid(_store_docs())
    acks = [
        autotriage.InheritedAck(
            alert_es_id=doc_id,
            rule_name="ET TEST",
            inherited_from="run-1",
            confidence=0.9,
            event_time=at,
        )
        for doc_id, at in (("ev-near", ISO_T), ("ev-far", ISO_T), ("ev-untimed", None))
    ]
    state = SimpleNamespace(settings=settings_kratos, elastic=grid)
    hits = asyncio.run(autotriage._inherited_ack_hits(state, acks))
    assert set(hits) == {"ev-near", "ev-far", "ev-untimed"}
    _assert_store_windows(grid)


def test_a_promotion_with_no_subject_anchor_searches_around_the_hunt_time(
    settings_kratos: Settings,
) -> None:
    """Review 2026-12-12: the product caller of the citation lookup passed no time.

    The subject gives no anchor: its finding names no host and cites no
    document that the subject holds. So the anchor comes from the citations,
    and that lookup searches around the start of the hunt.
    """
    from soc_ai.agent.context import HuntSubject, SubjectFinding
    from soc_ai.webui import finding_promotion

    subject = HuntSubject(
        hunt_id="01HUNT0000000000000000000",
        objective="Find the beacon.",
        findings=[SubjectFinding(ordinal=0, title="t", citations=[DOC], promoted=True)],
        started_at=T.replace(tzinfo=None),
    )
    grid = Grid([alert_doc(DOC, T - timedelta(hours=3))])
    got = asyncio.run(
        finding_promotion.promotion_anchor(
            settings=settings_kratos,
            elastic=grid,  # type: ignore[arg-type]
            citations=[DOC],
            subject=subject,
        )
    )
    assert got == DOC
    (lookup,) = grid.lookups()
    assert ranges(lookup["query"]) == [near(T)]


def test_an_inherited_ack_carries_the_time_of_its_alert_event() -> None:
    from soc_ai.webui import alerts_query as aq
    from soc_ai.webui import autotriage

    inherited = SimpleNamespace(
        id="run-1",
        rule_name="ET TEST",
        status="complete",
        confidence=0.95,
        verdict="false_positive",
    )
    event = aq.AlertEvent(es_id="ev-1", timestamp=ISO_T, src="a", dst="b", severity="high", host="")
    settings = SimpleNamespace(auto_ack_fp_enabled=True, auto_ack_fp_threshold=0.7)
    key = autotriage._event_key("ET TEST", event)
    (ack,) = autotriage._inherited_ack_candidates(settings, inherited, [event], key)
    assert ack.event_time == ISO_T


@pytest.mark.asyncio
async def test_a_lead_observation_document_is_searched_around_its_own_time(
    settings_kratos: Settings,
) -> None:
    """Review 2026-12-12: the subject read each document around the hunt time.

    A lead can hold an observation of five weeks ago. Its document lies more
    than 30 days before the hunt, so both windows around the hunt time missed
    it, and the investigator read a gap. The observation names the time of
    its newest document, and the lookup searches around that time.
    """
    from soc_ai.agent.context import build_hunt_subject
    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import Kind
    from soc_ai.store import hunts as hunt_svc

    maker = await maker_for(settings_kratos)
    now = datetime.now(UTC)
    old = now - timedelta(days=40)
    old_doc = "OldObsDoc0000001"
    async with maker() as db:
        # A lead forms on two fresh observations, and an old one joins it.
        for spec, kind in (("s", Kind.NOVEL_DESTINATION), ("p", Kind.OFF_HOURS)):
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.1.2.3",
                kind=kind,
                spec_id=spec,
                fingerprint=content_fingerprint(spec, "x"),
                summary="fresh",
                now=now,
            )
        outcome = await form_leads(db, entity_keys=[("host", "10.1.2.3")], now=now, threshold=0.7)
        lead_id = outcome.formed[0]
        row = await record_observation(
            db,
            entity_kind="host",
            entity_key="10.1.2.3",
            kind=Kind.NOVEL_DESTINATION,
            spec_id="o",
            fingerprint=content_fingerprint("peers_out", "203.0.113.9"),
            summary="new outbound peer 203.0.113.9",
            evidence={"sample_ids": [old_doc]},
            observed_at=old.replace(tzinfo=None),
            now=now,
        )
        row.lead_id = lead_id
        await db.commit()
        hunt = await hunt_svc.create(db, objective="hunt the lead", started_by="admin")
        await hunt_svc.finalize(
            db, hunt.id, status="complete", narrative="n", report={"findings": []}
        )
    grid = Grid([doc(old_doc, old - timedelta(hours=1))])
    async with maker() as db:
        subject = await build_hunt_subject(
            db,
            elastic=grid,  # type: ignore[arg-type]
            settings=settings_kratos,
            hunt_id=hunt.id,
            lead_id=lead_id,
        )
    assert subject.document_ids == [old_doc]
    (lookup,) = grid.lookups()
    # The span of one sighting with no event window: one sweep window before
    # its newest document (round 3 of the review), with the near margin.
    assert ranges(lookup["query"]) == [
        (stamp(old - timedelta(days=2)), stamp(old + timedelta(days=1)))
    ]


# -- the routes pass the time that the store holds (review 2026-12-12) ----------
#
# The site tests above call each leaf function with a time. A caller that drops
# the time stays green there, so these tests drive the route and read the
# request body that reaches the grid client.


@pytest.fixture
def app_grid(settings_kratos: Settings) -> Any:
    from unittest.mock import AsyncMock, patch

    from fastapi.testclient import TestClient
    from soc_ai.main import create_app

    fake_es = AsyncMock()
    fake_es.search.return_value = {
        "took": 1,
        "hits": {
            "total": {"value": 1, "relation": "eq"},
            "hits": [{"_id": "ev-near", "_source": {"@timestamp": ISO_T, "rule": {"name": "R"}}}],
        },
    }
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield client, fake_es


def _seed_in_app(client: Any) -> str:
    import functools

    maker = client.app.state.db_sessionmaker
    return str(
        client.portal.call(
            functools.partial(seed_fp, maker, "ev-near", report_extra={"event_time": ISO_T})
        )
    )


def _id_lookup_windows(fake_es: Any) -> list[list[tuple[str, str]]]:
    out = []
    for call in fake_es.search.await_args_list:
        query = call.kwargs["body"]["query"]
        if _asks_ids(query):
            out.append(ranges(query))
    return out


def test_the_investigation_detail_reads_the_ack_state_around_the_stored_time(
    app_grid: Any,
) -> None:
    client, fake_es = app_grid
    inv_id = _seed_in_app(client)
    res = client.get(f"/api/v1/investigations/{inv_id}")
    assert res.status_code == 200, res.text
    assert [near(T)] in _id_lookup_windows(fake_es)
    assert [] not in _id_lookup_windows(fake_es)


def test_a_new_investigation_of_a_judged_alert_resolves_it_around_the_stored_time(
    app_grid: Any,
) -> None:
    import contextlib
    from unittest.mock import patch

    client, fake_es = app_grid
    _seed_in_app(client)
    # The run does not start: only the lookup before it is under test.
    with (
        patch("soc_ai.api.webui.routes_hunts.hunt_manager"),
        contextlib.suppress(Exception),
    ):
        client.post("/api/v1/hunt", json={"alert_id": "ev-near"})
    assert _id_lookup_windows(fake_es)[0] == [near(T)]


# -- the store time of a cited id comes first (round 3 of review 2026-12-12) ----
#
# Hunt 01M83R0A started 2026-11-23 and cites treNCaEBEsMU7Xw70LSY, which the
# store times at 2026-10-05. The promotion and the draft read the citation
# around the start of the hunt only. Both windows missed, the search with no
# window passed 12 s, and each answered 503. GET /api/v1/events/{id} read the
# store time first and answered 200 in 3.99 s.

CITED = "treNCaEBEsMU7Xw70LSY"
STORED = datetime(2026, 10, 5, 0, 53, 55, tzinfo=UTC)
HUNT_START = datetime(2026, 11, 23, 8, 22, 50, tzinfo=UTC)


async def _hunt_citing(settings: Settings) -> tuple[Any, str]:
    from soc_ai.store.models import Hunt

    maker = await maker_for(settings)
    await seed_fp(maker, CITED, report_extra={"event_time": STORED.isoformat()})
    async with maker() as db:
        db.add(
            Hunt(
                id="01M83R0AYD7HKYZBXVM0DKGV6X",
                objective="Hunt the lead.",
                kind="lead",
                status="complete",
                created_at=HUNT_START.replace(tzinfo=None),
                finished_at=(HUNT_START + timedelta(minutes=20)).replace(tzinfo=None),
                report={
                    "findings": [
                        {"title": "Brute force", "category": "threat", "citations": [CITED]}
                    ]
                },
            )
        )
        await db.commit()
    return maker, "01M83R0AYD7HKYZBXVM0DKGV6X"


@pytest.mark.asyncio
async def test_the_hunt_subject_reads_a_cited_id_around_its_store_time(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.context import build_hunt_subject

    maker, hunt_id = await _hunt_citing(settings_kratos)
    grid = Grid([doc(CITED, STORED)])
    async with maker() as db:
        subject = await build_hunt_subject(
            db,
            elastic=grid,  # type: ignore[arg-type]
            settings=settings_kratos,
            hunt_id=hunt_id,
            finding_ordinal=0,
        )
    assert subject.document_ids == [CITED]
    assert [ranges(s["query"]) for s in grid.lookups()] == [[near(STORED)]]


@pytest.mark.asyncio
async def test_a_promotion_reads_a_cited_id_around_its_store_time(
    settings_kratos: Settings,
) -> None:
    """The subject gives no anchor, so the anchor rule reads the citations again."""
    from soc_ai.agent.context import build_hunt_subject
    from soc_ai.webui import finding_promotion

    maker, hunt_id = await _hunt_citing(settings_kratos)
    async with maker() as db:
        subject = await build_hunt_subject(
            db,
            elastic=Grid([]),  # type: ignore[arg-type]
            settings=settings_kratos,
            hunt_id=hunt_id,
            finding_ordinal=0,
        )
    grid = Grid([doc(CITED, STORED)])
    got = await finding_promotion.promotion_anchor(
        settings=settings_kratos,
        elastic=grid,  # type: ignore[arg-type]
        citations=[CITED],
        subject=subject,
    )
    assert got == CITED
    assert [ranges(s["query"]) for s in grid.lookups()] == [[near(STORED)]]


@pytest.mark.asyncio
async def test_an_id_with_a_store_time_that_no_window_holds_takes_no_search_with_no_window(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: the store time is the time of the document, so it is no hint."""
    from soc_ai.agent.context import build_hunt_subject

    maker, hunt_id = await _hunt_citing(settings_kratos)
    grid = Grid([doc(CITED, STORED - timedelta(days=90))])
    async with maker() as db:
        subject = await build_hunt_subject(
            db,
            elastic=grid,  # type: ignore[arg-type]
            settings=settings_kratos,
            hunt_id=hunt_id,
            finding_ordinal=0,
        )
    assert subject.document_ids == []
    assert [ranges(s["query"]) for s in grid.lookups()] == [[near(STORED)], [far(STORED)]]


# -- one slow phase does not void a batch (round 3 of review 2026-12-12) -------
#
# A direct _read_batch over 8 alerts with stored times answered None after
# 12.016 s on the range: the near search of the batch took 8.3 s cold and the
# far search for one alert that aged out took 4.2 s more. The near answers now
# stand, and only the alert of the slow search has no answer.


class _SlowFar(Grid):
    async def search(self, index: str, query: Any, **kwargs: Any) -> EsSearchResult:
        if ranges(query) == [far(T)]:
            self.searches.append({"index": index, "query": query})
            await asyncio.sleep(30)
        return await super().search(index, query, **kwargs)


@pytest.mark.asyncio
async def test_a_slow_far_search_leaves_the_near_states_of_the_batch(
    settings_kratos: Settings,
) -> None:
    from soc_ai.store import rule_decisions as rd_store
    from soc_ai.webui import rule_decisions as rd

    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    maker = await _seeded(settings)
    await seed_fp(maker, "ev-aged", report_extra={"event_time": ISO_T})
    grid = _SlowFar(_store_docs(**{"event.acknowledged": True}))
    state = SimpleNamespace(settings=settings, db_sessionmaker=maker, elastic=grid)

    answered = await rd.refresh_states(state, ["ev-near", "ev-untimed", "ev-aged"])

    assert answered is False
    async with maker() as db:
        stored = await rd_store.states_for(db, ["ev-near", "ev-untimed", "ev-aged"])
    assert {k: v[0] for k, v in stored.items()} == {
        "ev-near": "acknowledged",
        "ev-untimed": "acknowledged",
    }
    # NEGATIVE CONTROL: a write path needs an answer for every alert.
    assert await rd.read_grid_states(state, ["ev-near", "ev-aged"]) is None
