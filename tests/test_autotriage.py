"""Tests for the auto-triage feature: plan, run, status, guard rails.

Architecture notes
------------------
``plan_targets`` calls ES through ``aq.fetch_groups`` (which passes
``aggs=...``) and ``aq.fetch_group_events`` (which passes ``size>0``
without aggs).  The fake ES ``search.side_effect`` inspects the ``aggs``
keyword to decide which payload to return.

``run_auto_triage`` drains ``soc_ai.api.runner.run_recorded``; we patch
``soc_ai.api.runner.investigate`` so no real LLM traffic happens.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.agent.orchestrator import StepEvent
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.triage_models import PIPELINE_FALLBACK_PROVENANCE

ADMIN_PW = "test-at-pw"

REPORT = {
    "verdict": "false_positive",
    "confidence": 0.9,
    "summary": "Benign scan.",
    "citations": ["ev1"],
    "recommended_actions": [
        {
            "tool_name": "ack_alert",
            "tool_args": {"alert_id": "ev1"},
            "rationale": "Internal scanner.",
        }
    ],
}

# ES response for fetch_groups (has 'aggs' key in the ES result, size=0)
GROUPS_ES_RESPONSE: dict[str, Any] = {
    "took": 2,
    "hits": {"total": {"value": 5, "relation": "eq"}, "hits": []},
    "aggregations": {
        "rules": {
            "buckets": [
                {
                    "key": "ET SCAN thing",
                    "doc_count": 5,
                    "latest_ts": {"value": 1781246460000},
                    "latest": {
                        "hits": {
                            "hits": [
                                {
                                    "_id": "ev1",
                                    "_source": {
                                        "@timestamp": "2026-06-12T06:41:00.000Z",
                                        "event": {"severity_label": "high"},
                                    },
                                }
                            ]
                        }
                    },
                }
            ]
        }
    },
}

# ES response for fetch_group_events (flat hits, no aggregations)
EVENTS_ES_RESPONSE: dict[str, Any] = {
    "took": 1,
    "hits": {
        "total": {"value": 1, "relation": "eq"},
        "hits": [
            {
                "_id": "ev1",
                "_source": {
                    "@timestamp": "2026-06-12T06:41:00.000Z",
                    "source": {"ip": "10.0.0.41", "port": 51515},
                    "destination": {"ip": "10.0.0.1", "port": 443},
                    "event": {"severity_label": "high"},
                    "host": {"name": "sensor1"},
                },
            }
        ],
    },
}


def _make_es_side_effect(
    groups_resp: dict[str, Any] = GROUPS_ES_RESPONSE,
    events_resp: dict[str, Any] = EVENTS_ES_RESPONSE,
) -> Any:
    """Return a side_effect callable that returns groups or events response.

    ``fake_es`` mocks the low-level ``AsyncElasticsearch`` client; calls arrive
    as ``search(index=..., body={...})``.  fetch_groups sets ``body["aggs"]``;
    fetch_group_events does not, so we inspect the body kwarg to distinguish.
    """

    async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
        body: dict[str, Any] = kwargs.get("body", {}) or (args[1] if len(args) > 1 else {})
        if body.get("aggs") is not None:
            return groups_resp
        return events_resp

    return _call


def _seed_investigation(
    settings: Settings,
    *,
    rule_name: str,
    alert_es_id: str,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    fallback: bool = False,
) -> str:
    """Seed a COMPLETE run on a pair. ``fallback=True`` writes the shape the
    orchestrator's synth-failure path writes: a placeholder needs_more_info at
    0.3 with the pipeline-fallback marker in the report."""

    async def _go() -> str:
        engine = make_engine(settings)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            inv = await inv_svc.create(
                db,
                alert_es_id=alert_es_id,
                started_by="admin",
                src_ip=src_ip,
                dest_ip=dest_ip,
            )
            await inv_svc.set_rule_name(db, inv.id, rule_name)
            if fallback:
                await inv_svc.finalize(
                    db,
                    inv.id,
                    status="complete",
                    verdict="needs_more_info",
                    confidence=0.3,
                    rationale="Synthesis failed.",
                    report={
                        "verdict": "needs_more_info",
                        "confidence": 0.3,
                        "resolution": {"provenance": PIPELINE_FALLBACK_PROVENANCE},
                    },
                )
            else:
                await inv_svc.finalize(
                    db,
                    inv.id,
                    status="complete",
                    verdict="false_positive",
                    confidence=0.9,
                    rationale="Internal scanner.",
                )
        await engine.dispose()
        return inv.id

    return asyncio.run(_go())


def _seed_run_events(settings: Settings, inv_id: str, events: list[dict[str, Any]]) -> None:
    """Append recorded events to an existing investigation.

    The inheritance evidence bar reads a FINISHED run off disk, so a test that
    wants a grounded (or barren) inheritance source has to leave the same trail
    a real run leaves.
    """

    async def _go() -> None:
        engine = make_engine(settings)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            await inv_svc.append_events(db, inv_id, events)
        await engine.dispose()

    asyncio.run(_go())


def _cite_source(settings: Settings, inv_id: str) -> None:
    """Give an inheritance source a report that cites what it retrieved.

    The fan-out asks the citation check of the direct path of the stored
    report (review 2026-12-21, Q4).
    """
    from tests.test_analyst_verdict_guard import cite_source

    async def _go() -> None:
        engine = make_engine(settings)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            await cite_source(db, inv_id)
        await engine.dispose()

    asyncio.run(_go())


def _inherited_ack_total(settings: Settings) -> int:
    async def _go() -> int:
        engine = make_engine(settings)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            total = await inv_svc.inherited_ack_total(db)
        await engine.dispose()
        return total

    return asyncio.run(_go())


def _count_investigations(settings: Settings) -> int:
    async def _go() -> int:
        from soc_ai.store.models import Investigation
        from sqlalchemy import func, select

        engine = make_engine(settings)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            result = await db.scalar(select(func.count()).select_from(Investigation))
        await engine.dispose()
        return result or 0

    return asyncio.run(_go())


@pytest.fixture
def at_settings(settings_kratos: Settings) -> Settings:
    # Single-source (Suricata) feed: these tests exercise auto-triage's severity
    # + planning logic against one fetch_groups aggregation. The multi-source
    # merge is covered in test_webui_alerts_query.
    # auto_ack_fp_enabled ships OFF (unattended SO writes are opt-in). These
    # auto-triage tests exercise the inherited-FP auto-ack path, so opt in
    # explicitly; the gate-off case is covered by
    # test_inherited_ack_gated_by_toggle_and_confidence, which overrides it back.
    return settings_kratos.model_copy(
        update={
            "bootstrap_admin_password": SecretStr(ADMIN_PW),
            "webui_extra_detections": False,
            "auto_ack_fp_enabled": True,
        }
    )


@pytest.fixture
def fake_es() -> AsyncMock:
    es = AsyncMock()
    es.search.side_effect = _make_es_side_effect()
    return es


async def _fake_investigate_success(
    alert_id: str,
    *,
    ctx: Any,
    focus_hint: str | None = None,
    deep: bool = False,
    allow_so_writes: bool = True,
    focus_origin: str = "rerun",
    subject: Any = None,
) -> AsyncIterator[StepEvent]:
    sid = "fake-at-sid"
    yield StepEvent(
        kind="session_start",
        session_id=sid,
        sequence=1,
        payload={"alert_id": alert_id},
    )
    yield StepEvent(
        kind="enriched_alert_context",
        session_id=sid,
        sequence=2,
        payload={
            "alert": {
                "rule_name": "ET SCAN thing",
                "id": alert_id,
                "timestamp": "2026-06-12T06:41:00Z",
                "source_ip": "10.0.0.41",
                "destination_ip": "10.0.0.1",
            },
            "community_id_events": [],
            "host_events": [],
            "user_events": [],
            "process_events": [],
            "file_events": [],
            "pivot_summary": {},
            "prefetch_gaps": {},
        },
    )
    yield StepEvent(
        kind="triage_report",
        session_id=sid,
        sequence=3,
        payload=REPORT,
    )
    yield StepEvent(
        kind="done",
        session_id=sid,
        sequence=4,
        payload={"recommended_count": 1},
    )


@pytest.fixture
def at_client(at_settings: Settings, fake_es: AsyncMock) -> Iterator[TestClient]:
    """A TestClient for the /api/v1/auto-triage surface.

    ``api_auth_required`` defaults to False (lab default), so the endpoint is
    open and no login/CSRF scaffolding is needed.
    """
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=at_settings),
        patch("soc_ai.api.runner.investigate", _fake_investigate_success),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield client


def _poll_done(client: TestClient, *, deadline_s: float = 30.0) -> dict[str, Any]:
    """Poll GET /api/v1/auto-triage until the batch finishes; return final JSON."""
    deadline = time.time() + deadline_s
    data: dict[str, Any] = {}
    while time.time() < deadline:
        resp = client.get("/api/v1/auto-triage")
        assert resp.status_code == 200
        data = resp.json()
        if not data["active"] and data.get("finished_at"):
            return data
        time.sleep(0.1)
    # Fail at the deadline. A stuck run must not fall through to asserts
    # that a run in flight also passes.
    raise AssertionError(f"the auto-triage batch did not finish before the deadline: {data}")


def _poll_until(
    client: TestClient,
    predicate: Callable[[dict[str, Any]], bool],
    *,
    deadline_s: float = 30.0,
) -> dict[str, Any]:
    """Poll GET /api/v1/auto-triage until *predicate* holds; return the JSON.

    Replaces a fixed sleep that raced the portal loop's cross-thread worker
    progress — under CI contention the sleep could elapse before the worker had
    advanced. Returns the last observed JSON on timeout so the caller's assertion
    reports the real final state.
    """
    deadline = time.time() + deadline_s
    data: dict[str, Any] = {}
    while time.time() < deadline:
        resp = client.get("/api/v1/auto-triage")
        assert resp.status_code == 200
        data = resp.json()
        if predicate(data):
            return data
        time.sleep(0.02)
    return data


class TestAutoTriageStartsAndCompletes:
    def test_autotriage_starts_and_completes(
        self, at_client: TestClient, at_settings: Settings
    ) -> None:
        resp = at_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert resp.status_code == 200

        data = _poll_done(at_client)
        assert data["active"] is False
        assert data["hunted"] >= 1

        # An investigation row must have been created
        count = _count_investigations(at_settings)
        assert count >= 1


class TestAutoTriageSkipsCoveredPairs:
    def test_autotriage_skips_covered_pairs(
        self, at_client: TestClient, at_settings: Settings
    ) -> None:
        # Seed a complete investigation matching (rule, src, dst) of ev1
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )

        resp = at_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert resp.status_code == 200

        data = _poll_done(at_client)
        # 0 hunted: the only candidate pair is already covered.
        assert data["hunted"] == 0
        # The pre-seeded investigation + no new ones
        count = _count_investigations(at_settings)
        assert count == 1  # only the seeded one


class TestInheritedFpAutoAck:
    """In-flight pair suppression + the inherited-verdict auto-ack path."""

    @staticmethod
    def _seed_running(settings: Settings) -> None:
        """A RUNNING (unfinalized) investigation on ev1's (rule, src, dst) pair,
        under a DIFFERENT alert id — the shape that used to produce duplicate
        investigations minutes apart."""

        async def _go() -> None:
            engine = make_engine(settings)
            await run_migrations(engine)
            maker = make_sessionmaker(engine)
            async with maker() as db:
                inv = await inv_svc.create(
                    db,
                    alert_es_id="ev-older",
                    started_by="t",
                    src_ip="10.0.0.41",
                    dest_ip="10.0.0.1",
                )
                await inv_svc.set_rule_name(db, inv.id, "ET SCAN thing")
            await engine.dispose()

        asyncio.run(_go())

    def test_running_pair_suppresses_duplicate_target(self, at_settings: Settings) -> None:
        """A pair whose first run is still RUNNING is not planned again for a
        newer event id (the 'same alert investigated minutes apart' bug: the
        direct id check misses the new id, and latest_for_pairs is
        complete-only so it couldn't see the in-flight run either)."""
        from soc_ai.webui import autotriage as at

        self._seed_running(at_settings)
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped, acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert targets == []
        assert skipped >= 1
        assert acks == []  # a running run hands out no verdict — no ack either

    def test_inherited_fp_emits_ack_candidates(self, at_settings: Settings) -> None:
        """A cluster skipped via a qualifying inherited FP queues its events for
        acknowledgement — the verdict alone never reached Security Onion."""
        from soc_ai.webui import autotriage as at

        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped, acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert targets == []
        assert skipped == 1
        assert [a.alert_es_id for a in acks] == ["ev1"]
        assert acks[0].rule_name == "ET SCAN thing"
        assert acks[0].confidence == 0.9

    def test_inherited_ack_gated_by_toggle_and_confidence(self, at_settings: Settings) -> None:
        """No candidates when auto-ack is off, or the inherited confidence is
        below the threshold — the skip itself is unaffected."""
        from soc_ai.webui import autotriage as at

        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        for override in (
            {"auto_ack_fp_enabled": False},
            {"auto_ack_fp_threshold": 0.95},  # seeded verdict is 0.9
        ):
            es = AsyncMock()
            es.search.side_effect = _make_es_side_effect()
            state = _FakeState(at_settings.model_copy(update=override), es)
            targets, skipped, acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
            assert targets == []
            assert skipped == 1
            assert acks == []

    @staticmethod
    def _grounded_source(settings: Settings, inv_id: str) -> None:
        """Give an inheritance source a retrieval and a cited report."""
        _cite_source(settings, inv_id)
        _seed_run_events(
            settings,
            inv_id,
            [
                {
                    "sequence": 1,
                    "kind": "tool_result",
                    "payload": {
                        "tool_name": "t_query_events",
                        "result": {"total": 3, "hits": [{"_id": "x"}]},
                    },
                }
            ],
        )

    def test_ack_inherited_fps_worker_gates(self, at_settings: Settings) -> None:
        """The worker pass skips already-acked and high-stakes candidates and
        acks the rest through the audited write path."""
        from types import SimpleNamespace

        from soc_ai.webui import autotriage as at

        def _hit(es_id: str, sev: str, acked: bool = False) -> dict[str, Any]:
            event: dict[str, Any] = {"severity_label": sev}
            if acked:
                event["acknowledged"] = True
            return {
                "_id": es_id,
                "_source": {
                    "@timestamp": "2026-06-12T06:41:00.000Z",
                    "source": {"ip": "10.0.0.41"},
                    "destination": {"ip": "10.0.0.1"},
                    "rule": {"name": "ET SCAN thing"},
                    "event": event,
                },
            }

        es = AsyncMock()
        es.search.return_value = {
            "took": 1,
            "hits": {
                "total": {"value": 3, "relation": "eq"},
                "hits": [
                    _hit("ev-acked", "low", acked=True),
                    _hit("ev-high", "high"),
                    _hit("ev-low", "low"),
                ],
            },
        }
        state = _FakeState(at_settings, es)
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded_source(at_settings, source)
        status = at.AutoTriageStatus()
        acks = [
            at.InheritedAck(
                alert_es_id=i, rule_name="ET SCAN thing", inherited_from=source, confidence=0.9
            )
            for i in ("ev-acked", "ev-high", "ev-low")
        ]
        ctx = SimpleNamespace(auth=AsyncMock(), settings=at_settings, audit=None)

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.tools.write_exec.execute_write_tool", mock_write):
            asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))

        mock_write.assert_awaited_once()
        # The write targets the alert. Round 2 adds the time of the alert.
        assert mock_write.await_args.args[1]["alert_id"] == "ev-low"
        assert set(mock_write.await_args.args[1]) <= {"alert_id", "alert_time"}
        assert status.inherited_acked == 1
        assert status.inherited_refused == {"high_stakes": 1}

    def test_a_honeypot_hit_is_never_acked_off_a_neighbours_verdict(
        self, at_settings: Settings
    ) -> None:
        """The write path that matters, on the document the guard could not see.

        A honeypot hit clustered with an ordinary alert inherits that alert's
        false_positive verdict. Its own verdict gate never runs — the verdict
        was produced for a different document — so the high-stakes guard is the
        only thing left, and an OpenCanary document carries neither
        ``severity_label`` nor ``severity`` nor ``classtype`` nor ``rule.name``.
        An acknowledged honeypot hit is a silenced intrusion: it leaves the
        analyst's queue looking clear on the one detection that has no false
        positives to clear.
        """
        from types import SimpleNamespace

        from soc_ai.webui import autotriage as at

        honeypot = {
            "_id": "ev-decoy",
            "_source": {
                "@timestamp": "2026-06-12T06:41:00.000Z",
                "source": {"ip": "10.0.0.254"},
                "destination": {"ip": "10.0.0.31"},
                # No rule.name, no event.severity_label, no event.severity, no
                # classtype. This is the shape measured on the deployed grid.
                "event": {"dataset": "opencanary.events", "module": "opencanary"},
            },
        }
        ordinary = {
            "_id": "ev-low",
            "_source": {
                "@timestamp": "2026-06-12T06:41:00.000Z",
                "source": {"ip": "10.0.0.41"},
                "destination": {"ip": "10.0.0.1"},
                "rule": {"name": "ET SCAN thing"},
                "event": {"severity_label": "low"},
            },
        }

        es = AsyncMock()
        es.search.return_value = {
            "took": 1,
            "hits": {"total": {"value": 2, "relation": "eq"}, "hits": [honeypot, ordinary]},
        }
        state = _FakeState(at_settings, es)
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded_source(at_settings, source)
        status = at.AutoTriageStatus()
        acks = [
            at.InheritedAck(
                alert_es_id=i, rule_name="ET SCAN thing", inherited_from=source, confidence=0.9
            )
            for i in ("ev-decoy", "ev-low")
        ]
        ctx = SimpleNamespace(auth=AsyncMock(), settings=at_settings, audit=None)

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.tools.write_exec.execute_write_tool", mock_write):
            asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))

        # The ordinary alert is still acked — otherwise this test would pass on
        # a guard that had simply stopped acknowledging anything.
        mock_write.assert_awaited_once()
        # The write targets the alert. Round 2 adds the time of the alert.
        assert mock_write.await_args.args[1]["alert_id"] == "ev-low"
        assert set(mock_write.await_args.args[1]) <= {"alert_id", "alert_time"}
        assert status.inherited_acked == 1
        assert status.inherited_refused == {"high_stakes": 1}


class TestFallbackIsNotAnInheritedVerdict:
    """A pipeline fallback is a failure wearing ``complete``. It must never be the
    source of an inherited verdict, and the scheduler must re-run it like any
    failed run. Production since 2026-08-20: the scheduler re-ran 0 of its own 11
    fallbacks, because ``latest_for_pairs`` handed each one back as the pair's
    verdict and the planner skipped the cluster as ``inherited``."""

    @staticmethod
    def _plan(settings: Settings) -> tuple[list[Any], int, list[Any]]:
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(settings, es)
        return asyncio.run(at.plan_targets(state, time_range="24h", oql=None))

    def test_a_fallback_on_the_pair_does_not_cover_a_new_alert(self, at_settings: Settings) -> None:
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
            fallback=True,
        )
        targets, skipped, acks = self._plan(at_settings)
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert skipped == 0
        assert acks == []

    def test_the_scheduler_reruns_its_own_fallback(self, at_settings: Settings) -> None:
        """The fallback sits on the SAME alert the sweep sees again. The direct
        check already lets it through (blocks_rehunt); the pair check must too.

        The fallback is 20 minutes old: the first retry of a failed alert waits
        15 minutes (TestRetryBudget)."""
        fallback = _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="ev1",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
            fallback=True,
        )
        _age_run(at_settings, fallback, minutes_ago=20)
        targets, skipped, acks = self._plan(at_settings)
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert skipped == 0
        assert acks == []

    def test_an_older_real_verdict_still_covers_the_pair(self, at_settings: Settings) -> None:
        """Negative control: the filter drops the fallback, not the pair. A real
        verdict in the window under a newer fallback still covers the cluster,
        the way it covers a pair whose later run errored."""
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="older-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
            fallback=True,
        )
        targets, skipped, _acks = self._plan(at_settings)
        assert targets == []
        assert skipped == 1


class TestInheritedAckEvidenceBar:
    """The inheritance path writes to Security Onion off a verdict it did not
    produce. The bar the direct auto-ack got on 2026-09-05 applies here too, and
    this is the path with the volume: 110,693 recorded grid writes against 2,768
    from the direct one."""

    @staticmethod
    def _grounded(settings: Settings, inv_id: str) -> None:
        """Give an inheritance source a retrieval and a cited report."""
        _cite_source(settings, inv_id)
        _seed_run_events(
            settings,
            inv_id,
            [
                {
                    "sequence": 1,
                    "kind": "tool_result",
                    "payload": {
                        "tool_name": "t_query_events",
                        "result": {"total": 1, "hits": [{"_id": "a"}]},
                    },
                }
            ],
        )

    @staticmethod
    def _one_hit(es_id: str = "ev-low") -> dict[str, Any]:
        return {
            "took": 1,
            "hits": {
                "total": {"value": 1, "relation": "eq"},
                "hits": [
                    {
                        "_id": es_id,
                        "_source": {
                            "@timestamp": "2026-06-12T06:41:00.000Z",
                            "source": {"ip": "10.0.0.41"},
                            "destination": {"ip": "10.0.0.1"},
                            "rule": {"name": "ET SCAN thing"},
                            "event": {"severity_label": "low"},
                        },
                    }
                ],
            },
        }

    def _run(self, settings: Settings, source_id: str, *, audit: Any = None) -> tuple[Any, Any]:
        from types import SimpleNamespace

        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.return_value = self._one_hit()
        state = _FakeState(settings, es)
        status = at.AutoTriageStatus()
        acks = [
            at.InheritedAck(
                alert_es_id="ev-low",
                rule_name="ET SCAN thing",
                inherited_from=source_id,
                confidence=0.9,
            )
        ]
        ctx = SimpleNamespace(auth=AsyncMock(), settings=settings, audit=audit)
        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.tools.write_exec.execute_write_tool", mock_write):
            asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))
        return mock_write, status

    def test_a_source_that_retrieved_nothing_acks_nothing(self, at_settings: Settings) -> None:
        """A false positive reached with no tool call, no targeted dispatch and
        no Oracle retrieval still reads as a confident false positive on the
        console. It just stops authorizing writes to the analyst's grid."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        write, status = self._run(at_settings, source)
        write.assert_not_awaited()
        assert status.inherited_acked == 0
        assert status.inherited_refused == {"no_investigation": 1}

    def test_a_source_whose_only_call_errored_acks_nothing(self, at_settings: Settings) -> None:
        """A call that was made and failed retrieved nothing. Counting the
        attempt would let one throwaway call unlock the whole fan-out."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        _seed_run_events(
            at_settings,
            source,
            [
                {
                    "sequence": 1,
                    "kind": "tool_result",
                    "payload": {"tool_name": "t_query_events", "result": {"error": "timeout"}},
                }
            ],
        )
        write, status = self._run(at_settings, source)
        write.assert_not_awaited()
        assert status.inherited_refused == {"no_investigation": 1}

    def test_a_zero_hit_query_is_not_retrieval(self, at_settings: Settings) -> None:
        """Same bar as the live path: an empty-but-non-error result made a call
        and discovered nothing."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        _seed_run_events(
            at_settings,
            source,
            [
                {
                    "sequence": 1,
                    "kind": "tool_result",
                    "payload": {"tool_name": "t_query_events", "result": {"total": 0, "hits": []}},
                }
            ],
        )
        write, _status = self._run(at_settings, source)
        write.assert_not_awaited()

    def test_the_refusal_logs_one_time_for_each_alert_group(
        self, at_settings: Settings, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Prod wrote 74,560 "not acking" lines for 1,238 alerts in 13 days,
        up to 474 for one alert: each sweep logged the same decision again
        (review 2026-11-12, ops finding 9). The line prints one time for each
        alert group in one process run. An alert group is one rule and the
        investigation its alerts inherit from."""
        from soc_ai.webui import autotriage as at

        at._NOT_ACKED_LOGGED.clear()
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        other = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev2")
        with caplog.at_level(logging.INFO, logger="soc_ai.webui.autotriage"):
            for _sweep in range(3):
                write, status = self._run(at_settings, source)
                # Negative control: the log is quiet, the decision is not. Each
                # sweep still refuses the acknowledgement and still counts it.
                write.assert_not_awaited()
                assert status.inherited_refused == {"no_investigation": 1}
            lines = [r.getMessage() for r in caplog.records if "not acking" in r.getMessage()]
            assert len(lines) == 1, lines
            assert source in lines[0]
            assert "ET SCAN thing" in lines[0]
            # A second group, the same rule from another investigation, gets
            # its own line.
            self._run(at_settings, other)
            lines = [r.getMessage() for r in caplog.records if "not acking" in r.getMessage()]
            assert len(lines) == 2, lines
            assert other in lines[1]

    def test_an_investigated_source_still_acks(self, at_settings: Settings) -> None:
        """The control that matters: an acknowledgement that genuinely should
        happen still happens. Without it the fix is an off switch."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded(at_settings, source)
        write, status = self._run(at_settings, source)
        write.assert_awaited_once()
        # The write targets the alert. Round 2 adds the time of the alert.
        assert write.await_args.args[1]["alert_id"] == "ev-low"
        assert set(write.await_args.args[1]) <= {"alert_id", "alert_time"}
        assert status.inherited_acked == 1
        assert status.inherited_refused == {}

    def test_a_targeted_dispatch_grounds_the_inheritance(self, at_settings: Settings) -> None:
        """Phase D leaves ``targeted_tool_result``, not ``tool_result``. The
        recorded reading has to count it or the bar is stricter than the live
        one it copies."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        _seed_run_events(
            at_settings,
            source,
            [
                {
                    "sequence": 1,
                    "kind": "targeted_tool_result",
                    "payload": {
                        "tool_name": "t_get_event_raw",
                        "result": {"total": 1, "hits": [1]},
                    },
                }
            ],
        )
        _cite_source(at_settings, source)
        write, _status = self._run(at_settings, source)
        write.assert_awaited_once()

    def test_an_oracle_tool_loop_grounds_the_inheritance(self, at_settings: Settings) -> None:
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        _seed_run_events(
            at_settings,
            source,
            [
                {
                    "sequence": 1,
                    "kind": "oracle_adjudication",
                    "payload": {"oracle_verdict": "false_positive", "oracle_tool_calls": 2},
                }
            ],
        )
        _cite_source(at_settings, source)
        write, _status = self._run(at_settings, source)
        write.assert_awaited_once()

    def test_a_store_that_cannot_answer_refuses_the_write(self, at_settings: Settings) -> None:
        """Fail closed. A database that did not answer is not permission to
        write to the analyst's grid."""
        from types import SimpleNamespace

        from soc_ai.webui import autotriage as at

        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded(at_settings, source)
        es = AsyncMock()
        es.search.return_value = self._one_hit()
        state = _FakeState(at_settings, es)
        status = at.AutoTriageStatus()
        acks = [
            at.InheritedAck(
                alert_es_id="ev-low",
                rule_name="ET SCAN thing",
                inherited_from=source,
                confidence=0.9,
            )
        ]
        ctx = SimpleNamespace(auth=AsyncMock(), settings=at_settings, audit=None)
        mock_write = AsyncMock(return_value=({"ok": True}, None))
        boom = AsyncMock(side_effect=RuntimeError("db down"))
        with (
            patch.object(inv_svc, "retrieval_events_for", boom),
            patch("soc_ai.tools.write_exec.execute_write_tool", mock_write),
        ):
            asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))
        mock_write.assert_not_awaited()

    def test_the_write_records_which_verdict_authorized_it(self, at_settings: Settings) -> None:
        """``execute_write_tool``'s own records name the alert and the user and
        nothing else, so 110,693 acks were attributable to a string. The
        provenance record names the investigation."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded(at_settings, source)
        audit = AsyncMock()
        write, _status = self._run(at_settings, source, audit=audit)
        write.assert_awaited_once()
        calls = [c for c in audit.log_kind.await_args_list if c.args[1] == "auto_ack_inherited"]
        assert len(calls) == 1
        payload = calls[0].args[2]
        assert payload["inherited_from"] == source
        assert payload["alert_id"] == "ev-low"
        assert payload["ok"] is True

    def test_the_running_total_outlives_the_sweep(self, at_settings: Settings) -> None:
        """A counter on the sweep's status object is how a six-figure write
        volume stayed invisible. The total is read back out of the store."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded(at_settings, source)
        _write, status = self._run(at_settings, source)
        assert status.inherited_acked == 1
        assert status.inherited_acked_total == 1
        assert _inherited_ack_total(at_settings) == 1

        # A second sweep adds to the durable total rather than replacing it.
        _write2, status2 = self._run(at_settings, source)
        assert status2.inherited_acked == 1  # fresh status object, one write
        assert status2.inherited_acked_total == 2
        assert _inherited_ack_total(at_settings) == 2

    def test_the_fanout_lands_on_the_source_investigation(self, at_settings: Settings) -> None:
        """Answerable in the direction an analyst asks it: what has this closed
        false positive been acknowledging on my grid since?"""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded(at_settings, source)
        self._run(at_settings, source)

        async def _read() -> list[Any]:
            engine = make_engine(at_settings)
            maker = make_sessionmaker(engine)
            async with maker() as db:
                _inv, events = await inv_svc.get_with_events(db, source)
            await engine.dispose()
            return list(events)

        fanout = [e for e in asyncio.run(_read()) if e.kind == "inherited_ack"]
        assert len(fanout) == 1
        assert fanout[0].payload["acked"] == 1
        assert fanout[0].payload["alert_ids"] == ["ev-low"]

    def test_the_fanout_stays_one_row_however_many_sweeps_run(self, at_settings: Settings) -> None:
        """The sweep runs every few minutes and the largest fan-out on record is
        945 acknowledgements. A row per sweep would bury the investigation's own
        timeline under its aftermath, so the row is updated in place."""
        source = _seed_investigation(at_settings, rule_name="ET SCAN thing", alert_es_id="src-ev")
        self._grounded(at_settings, source)
        for _ in range(3):
            self._run(at_settings, source)

        async def _read() -> list[Any]:
            engine = make_engine(at_settings)
            maker = make_sessionmaker(engine)
            async with maker() as db:
                _inv, events = await inv_svc.get_with_events(db, source)
            await engine.dispose()
            return list(events)

        fanout = [e for e in asyncio.run(_read()) if e.kind == "inherited_ack"]
        assert len(fanout) == 1
        assert fanout[0].payload["acked"] == 3
        assert fanout[0].payload["first_at"] <= fanout[0].payload["last_at"]
        assert _inherited_ack_total(at_settings) == 3


class TestAutoTriageSingleFlight:
    def test_autotriage_single_flight(self, at_settings: Settings, fake_es: AsyncMock) -> None:
        """Second POST while one run is active returns the status, not a new run."""
        gate = asyncio.Event()

        async def slow_investigate(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            sid = "slow-sid"
            yield StepEvent(
                kind="session_start", session_id=sid, sequence=1, payload={"alert_id": alert_id}
            )
            # Wait until the gate is released
            await gate.wait()
            yield StepEvent(kind="triage_report", session_id=sid, sequence=2, payload=REPORT)
            yield StepEvent(
                kind="done", session_id=sid, sequence=3, payload={"recommended_count": 1}
            )

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.runner.investigate", slow_investigate),
        ):
            app = create_app()
            with TestClient(app) as client:
                # First POST — starts the run
                resp1 = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp1.status_code == 200

                # Small sleep to let the background task start
                time.sleep(0.1)

                # Second POST while the run is active — must not start a new run
                resp2 = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp2.status_code == 200
                assert resp2.json()["note"] == "already running"

                # Release the gate so the task can finish
                gate.set()
                _poll_done(client)

                # Only one investigation should exist (single flight honoured)
                count = _count_investigations(at_settings)
                assert count <= 1

    def test_identify_caller_failure_releases_slot(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """A failure resolving the caller after planning must not wedge the slot.

        identify_caller does a DB read, so a transient error (SQLite
        "database is locked") or a request cancellation can raise there. If the
        slot has already been claimed by then and no worker task exists, every
        later POST answers "already running" and the scheduled sweep no-ops
        until restart.
        """
        from soc_ai.webui import autotriage as at
        from soc_ai.webui.autotriage import Target

        target = Target(
            alert_es_id="a1", rule_name="ET RULE A", src_ip="10.0.0.1", dst_ip="10.0.0.2"
        )

        async def _one_target(
            state: Any,
            *,
            time_range: str,
            oql: str | None,
            severities: tuple[str, ...],
        ) -> tuple[list[Any], int, list[Any]]:
            return [target], 0, []

        fake_auth = AsyncMock()
        identify = AsyncMock(side_effect=[RuntimeError("database is locked"), "analyst"])
        worker = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.webui.routes_autotriage.at.plan_targets", _one_target),
            patch("soc_ai.api.webui.routes_autotriage.at.run_auto_triage", worker),
            patch("soc_ai.api.webui.routes_autotriage.identify_caller", identify),
        ):
            app = create_app()
            with TestClient(app, raise_server_exceptions=False) as client:
                resp1 = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp1.status_code == 500
                assert at.get_status(app.state).active is False
                assert not worker.await_count

                # The slot is free again: the next POST launches a sweep instead
                # of reporting one that does not exist.
                resp2 = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp2.status_code == 200
                assert resp2.json()["note"] != "already running"
                assert worker.await_count == 1

    def test_caller_lookup_is_not_a_window_for_a_second_sweep(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """The caller lookup is an await; the scheduler may take the slot during it.

        The POST resolves the caller before its own single-flight check, so a
        sweep that starts while the request is parked on that lookup is seen and
        reported as "already running" instead of being launched over.
        """
        from soc_ai.webui import autotriage as at
        from soc_ai.webui.autotriage import Target

        target = Target(
            alert_es_id="a1", rule_name="ET RULE A", src_ip="10.0.0.1", dst_ip="10.0.0.2"
        )

        async def _one_target(
            state: Any,
            *,
            time_range: str,
            oql: str | None,
            severities: tuple[str, ...],
        ) -> tuple[list[Any], int, list[Any]]:
            return [target], 0, []

        holder: dict[str, Any] = {}

        async def _scheduler_wins(request: Any) -> str:
            # The scheduler's sweep lands while this request is parked here.
            await at.start_config_sweep(holder["state"], started_by="scheduler")
            return "analyst"

        fake_auth = AsyncMock()
        worker = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.webui.routes_autotriage.at.plan_targets", _one_target),
            patch("soc_ai.webui.autotriage.plan_targets", _one_target),
            patch("soc_ai.api.webui.routes_autotriage.at.run_auto_triage", worker),
            patch("soc_ai.webui.autotriage.run_auto_triage", worker),
            patch("soc_ai.api.webui.routes_autotriage.identify_caller", _scheduler_wins),
        ):
            app = create_app()
            holder["state"] = app.state
            with TestClient(app, raise_server_exceptions=False) as client:
                resp = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp.status_code == 200
                assert resp.json()["note"] == "already running"
                assert worker.await_count == 1


class TestAutoTriageFailedCountsStreamErrors:
    def test_autotriage_failed_counts_stream_errors(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """A stream that emits an 'error' event counts as failed, not hunted."""

        async def erroring_investigate(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            sid = "err-sid"
            yield StepEvent(
                kind="session_start", session_id=sid, sequence=1, payload={"alert_id": alert_id}
            )
            yield StepEvent(
                kind="error",
                session_id=sid,
                sequence=2,
                payload={"message": "simulated stream error"},
            )

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.runner.investigate", erroring_investigate),
        ):
            app = create_app()
            with TestClient(app) as client:
                resp = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp.status_code == 200

                data = _poll_done(client)
                # 1 failed, 0 hunted
                assert data["failed"] == 1
                assert data["hunted"] == 0

    def test_autotriage_bounds_a_hung_target_and_moves_on(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """A target whose stream hangs (no wall-clock bound on the LLM read) is
        bounded by ``auto_triage_per_target_timeout_s``, counted as failed, and
        the sweep proceeds — it does not stall the whole run."""

        async def _hanging_investigate(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            sid = "hang-sid"
            yield StepEvent(
                kind="session_start", session_id=sid, sequence=1, payload={"alert_id": alert_id}
            )
            await asyncio.sleep(3600)  # never completes within the test's timeout
            yield StepEvent(kind="done", session_id=sid, sequence=2, payload={})

        # Tiny per-target backstop (model_copy skips int-field revalidation).
        # BOTH bounds must come down together: the per-target cap is floored at
        # `_PER_TARGET_HEADROOM_RATIO x investigation_run_timeout_s` so it can
        # never be the tighter of the two (a tighter outer cap cancels the
        # generator and lands a silent, event-less error — the 2026-08-03 prod
        # failure this floor exists to prevent). Leaving the inner backstop at its
        # 900s default would floor the effective cap at 1125s and hang this test.
        tight = at_settings.model_copy(
            update={
                "auto_triage_per_target_timeout_s": 0.1,
                "investigation_run_timeout_s": 0.08,
            }
        )

        from soc_ai.webui import autotriage as at
        from soc_ai.webui.autotriage import Target

        targets = [
            Target(alert_es_id="a1", rule_name="ET RULE A", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        ]
        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=tight),
            patch("soc_ai.api.runner.investigate", _hanging_investigate),
        ):
            app = create_app()
            with TestClient(app):
                app.state.settings = tight
                status = at.get_status(app.state)
                status.reset(active=True, total=1, skipped=0)

                async def _drive() -> None:
                    await asyncio.wait_for(
                        at.run_auto_triage(app.state, targets=targets, started_by="test"),
                        timeout=10,  # the sweep itself must finish well under this
                    )

                asyncio.run(_drive())

                assert status.failed == 1
                assert status.hunted == 0
                assert status.active is False


class _FakeState:
    """Minimal stand-in for app.state used by plan_targets unit tests.

    ``state.elastic`` must be the real :class:`ElasticClient` wrapper (that is
    what the app stores); we inject *low_level_es* as its underlying client so
    ``ElasticClient.search`` returns a proper ``EsSearchResult``.
    """

    def __init__(self, settings: Settings, low_level_es: Any) -> None:
        from soc_ai.so_client.elastic import ElasticClient

        self.settings = settings
        with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=low_level_es):
            self.elastic = ElasticClient(settings)
        engine = make_engine(settings)
        asyncio.run(run_migrations(engine))
        self.db_sessionmaker = make_sessionmaker(engine)


def _severities_from_groups_calls(es: AsyncMock) -> list[str]:
    """Extract the severity term each fetch_groups call (body has 'aggs') filtered on."""
    seen: list[str] = []
    for call in es.search.call_args_list:
        body = call.kwargs.get("body", {})
        if body.get("aggs") is None:
            continue  # this was a fetch_group_events call
        for f in body.get("query", {}).get("bool", {}).get("filter", []):
            term = f.get("term", {})
            if "event.severity_label" in term:
                seen.append(term["event.severity_label"])
    return seen


def _unlabelled_groups_calls(es: AsyncMock) -> int:
    """How many fetch_groups calls asked for documents with NO severity label."""
    seen = 0
    for call in es.search.call_args_list:
        body = call.kwargs.get("body", {})
        if body.get("aggs") is None:
            continue  # this was a fetch_group_events call
        must_not = body.get("query", {}).get("bool", {}).get("must_not", [])
        if {"exists": {"field": "event.severity_label"}} in must_not:
            seen += 1
    return seen


class TestAutoTriageSeveritySelector:
    def test_a_sweep_reaches_alerts_that_carry_no_severity_label(
        self, at_settings: Settings
    ) -> None:
        """The band's unlabelled selector reaches the grid as an absence test.

        Defect 1: the console half of the alert-queue repair put 40 rows on
        screen and the sweep half could not act on one of them, because every
        severity the sweep asked for was a term query on a field these
        documents do not carry.
        """
        from soc_ai.webui import alerts_query as aq
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        asyncio.run(
            at.plan_targets(
                state, time_range="24h", oql=None, severities=("high", aq.UNKNOWN_SEVERITY)
            )
        )
        assert _severities_from_groups_calls(es) == ["high"]
        assert _unlabelled_groups_calls(es) == 1

    def test_plan_targets_filters_to_chosen_severity(self, at_settings: Settings) -> None:
        """plan_targets only queries the severities it is given."""
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        asyncio.run(at.plan_targets(state, time_range="24h", oql=None, severities=("medium",)))
        sevs = _severities_from_groups_calls(es)
        assert sevs == ["medium"]  # only medium queried, not critical/high

    def test_inheritance_toggle_gates_the_pair_query(self, at_settings: Settings) -> None:
        """#3: with inheritance ON the sweep consults latest_for_pairs (to skip
        already-covered clusters); with it OFF that query is never run, so every
        cluster is investigated independently."""
        from soc_ai.webui import autotriage as at

        def _await_count(flag: bool) -> int:
            es = AsyncMock()
            es.search.side_effect = _make_es_side_effect()
            settings = at_settings.model_copy(update={"auto_triage_inheritance_enabled": flag})
            state = _FakeState(settings, es)
            with patch(
                "soc_ai.webui.autotriage.inv_svc.latest_for_pairs",
                AsyncMock(return_value={}),
            ) as m:
                asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
            return int(m.await_count)

        assert _await_count(True) == 1  # inheritance on → pair query runs
        assert _await_count(False) == 0  # inheritance off → pair query skipped

    def test_plan_targets_defaults_to_critical_high(self, at_settings: Settings) -> None:
        """The default severities are critical + high (no caller choice)."""
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        sevs = _severities_from_groups_calls(es)
        assert set(sevs) == {"critical", "high"}

    def test_route_passes_chosen_severity_and_shows_it(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """A medium-only POST plans medium groups and the status shows the choice."""
        captured: dict[str, Any] = {}

        async def _capturing_plan_targets(
            state: Any,
            *,
            time_range: str,
            oql: str | None,
            severities: tuple[str, ...],
        ) -> tuple[list[Any], int, list[Any]]:
            captured["severities"] = severities
            return [], 0, []  # nothing to hunt → immediate "done" with chosen sevs

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.webui_api.at.plan_targets", _capturing_plan_targets),
        ):
            app = create_app()
            with TestClient(app) as client:
                resp = client.post(
                    "/api/v1/auto-triage",
                    json={"range": "24h", "severities": ["medium"]},
                )
                assert resp.status_code == 200
                assert captured["severities"] == ("medium",)
                # The chosen severity is surfaced in the status payload
                assert resp.json()["severities"] == ["medium"]

    def test_route_empty_severities_defaults_to_config_floor(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """Omitting severities falls back to the config-floor band (default high)."""
        captured: dict[str, Any] = {}

        async def _capturing_plan_targets(
            state: Any,
            *,
            time_range: str,
            oql: str | None,
            severities: tuple[str, ...],
        ) -> tuple[list[Any], int, list[Any]]:
            captured["severities"] = severities
            return [], 0, []

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.webui_api.at.plan_targets", _capturing_plan_targets),
        ):
            app = create_app()
            with TestClient(app) as client:
                resp = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp.status_code == 200
                # Default auto_triage_min_severity="high" → band is
                # (critical, high) plus the alerts that carry no severity label.
                assert captured["severities"] == ("critical", "high", "unknown")


class TestAutoTriageSingleFlightBlocksBeforePlanning:
    def test_single_flight_blocks_before_planning(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """When status.active is True a POST returns the 'already running' note."""
        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.runner.investigate", _fake_investigate_success),
        ):
            app = create_app()
            with TestClient(app) as client:
                # Directly set status.active = True to simulate an in-flight run
                from soc_ai.webui.autotriage import get_status

                get_status(app.state).active = True

                resp = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp.status_code == 200
                # The 'already running' note must appear in the response
                assert resp.json()["note"] == "already running"


def _events_response_with_n_clusters(n: int) -> dict[str, Any]:
    """A fetch_group_events response with n hits, each a distinct src IP."""
    return {
        "took": 1,
        "hits": {
            "total": {"value": n, "relation": "eq"},
            "hits": [
                {
                    "_id": f"ev{i}",
                    "_source": {
                        "@timestamp": "2026-06-12T06:41:00.000Z",
                        "source": {"ip": f"10.0.0.{i}", "port": 51515},
                        "destination": {"ip": "10.0.0.1", "port": 443},
                        "event": {"severity_label": "high"},
                        "host": {"name": "sensor1"},
                    },
                }
                for i in range(1, n + 1)
            ],
        },
    }


class TestAutoTriageMaxTargetsCap:
    def test_plan_targets_caps_to_max(self, at_settings: Settings) -> None:
        """A single run queues at most auto_triage_max_targets targets."""
        from soc_ai.webui import autotriage as at

        settings = at_settings.model_copy(update={"auto_triage_max_targets": 5})
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect(
            events_resp=_events_response_with_n_clusters(30)
        )
        state = _FakeState(settings, es)

        targets, _, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert len(targets) == 5

    def test_plan_targets_cap_zero_disables(self, at_settings: Settings) -> None:
        """auto_triage_max_targets=0 disables the cap (all clusters queued)."""
        from soc_ai.webui import autotriage as at

        settings = at_settings.model_copy(update={"auto_triage_max_targets": 0})
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect(
            events_resp=_events_response_with_n_clusters(30)
        )
        state = _FakeState(settings, es)

        targets, _, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert len(targets) == 30


class TestAutoTriagePlanTargetsForIds:
    """Explicit-selection planning: honour the operator's picks, skip verdicted."""

    def test_skips_verdicted_and_dedupes(self, at_settings: Settings) -> None:
        """An id that already carries a verdict is skipped; duplicates collapse."""
        from soc_ai.webui import autotriage as at

        # ev1 already has a completed verdict.
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="ev1",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped = asyncio.run(
            at.plan_targets_for_ids(state, alert_ids=["ev1", "ev2", "ev2", "ev3"])
        )
        ids = [t.alert_es_id for t in targets]
        assert ids == ["ev2", "ev3"]  # ev1 skipped (verdict), ev2 de-duped
        assert skipped == 1

    def test_ignores_max_targets_cap(self, at_settings: Settings) -> None:
        """A deliberate selection bypasses the auto_triage_max_targets cap."""
        from soc_ai.webui import autotriage as at

        settings = at_settings.model_copy(update={"auto_triage_max_targets": 5})
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(settings, es)

        ids = [f"sel{i}" for i in range(30)]
        targets, skipped = asyncio.run(at.plan_targets_for_ids(state, alert_ids=ids))
        assert len(targets) == 30  # no cap on explicit selections
        assert skipped == 0

    def test_empty_selection_returns_nothing(self, at_settings: Settings) -> None:
        """No ids → no targets, no DB hit required."""
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped = asyncio.run(at.plan_targets_for_ids(state, alert_ids=["", ""]))
        assert targets == []
        assert skipped == 0


class TestAutoTriageLiveProgress:
    """tool_calls counter and current-target label are updated during the run."""

    def test_tool_calls_and_current_tracked(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """A fake investigate that emits tool_call events causes tool_calls to increment;
        current is set while the target is being hunted and cleared when done."""

        async def _fake_with_tool_calls(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            sid = "tc-sid"
            yield StepEvent(
                kind="session_start",
                session_id=sid,
                sequence=1,
                payload={"alert_id": alert_id},
            )
            # Two tool_call events — each should bump status.tool_calls
            yield StepEvent(
                kind="tool_call",
                session_id=sid,
                sequence=2,
                payload={"tool": "query_events", "args": {}},
            )
            yield StepEvent(
                kind="tool_call",
                session_id=sid,
                sequence=3,
                payload={"tool": "whois_lookup", "args": {}},
            )
            yield StepEvent(
                kind="triage_report",
                session_id=sid,
                sequence=4,
                payload=REPORT,
            )
            yield StepEvent(
                kind="done",
                session_id=sid,
                sequence=5,
                payload={"recommended_count": 1},
            )

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.runner.investigate", _fake_with_tool_calls),
        ):
            app = create_app()
            with TestClient(app) as client:
                resp = client.post("/api/v1/auto-triage", json={"range": "24h"})
                assert resp.status_code == 200

                # Poll until the batch finishes, then check final counts.
                data = _poll_done(client)
                assert data["active"] is False, "batch never finished"

                # tool_calls must reflect the two tool_call events fired.
                assert data["tool_calls"] == 2, f"expected tool_calls=2, got {data['tool_calls']}"
                # current must be None after the run finishes.
                assert data["current"] is None, (
                    f"expected current=None after run, got {data['current']!r}"
                )
                # The target should have been hunted (not failed).
                assert data["hunted"] >= 1

    def test_current_set_to_rule_name_during_hunt(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """current is set to the rule_name of the target while being investigated."""
        # Use a gate so we can observe current mid-flight.
        gate = asyncio.Event()
        observed_current: list[str | None] = []

        async def _gated_investigate(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            sid = "gate-sid"
            yield StepEvent(
                kind="session_start",
                session_id=sid,
                sequence=1,
                payload={"alert_id": alert_id},
            )
            await gate.wait()
            yield StepEvent(kind="triage_report", session_id=sid, sequence=2, payload=REPORT)
            yield StepEvent(
                kind="done", session_id=sid, sequence=3, payload={"recommended_count": 1}
            )

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.runner.investigate", _gated_investigate),
        ):
            app = create_app()
            with TestClient(app) as client:
                client.post("/api/v1/auto-triage", json={"range": "24h"})

                # While gated, current should be the rule name for the target.
                # Poll until the worker has set `current` rather than racing a
                # fixed sleep against the portal loop's cross-thread progress.
                mid_data = _poll_until(client, lambda d: d.get("current") is not None)
                observed_current.append(mid_data["current"])

                # Release the gate so the task can finish.
                gate.set()
                _poll_done(client)

                # The rule name used in GROUPS_ES_RESPONSE is "ET SCAN thing".
                assert observed_current[0] == "ET SCAN thing", (
                    f"expected current='ET SCAN thing', got {observed_current[0]!r}"
                )


# ---------------------------------------------------------------------------
# maybe_auto_ack_fp unit tests
# ---------------------------------------------------------------------------


class TestMaybeAutoAckFp:
    """Unit tests for the maybe_auto_ack_fp orchestrator helper.

    Stubs out execute_write_tool and the _ev/_audit helpers so no real I/O
    occurs. Mirrors the orchestrator's own stubbing style.
    """

    @staticmethod
    def _make_report(
        verdict: str = "false_positive",
        confidence: float = 0.85,
    ) -> Any:
        from soc_ai.agent.triage import TriageReport

        return TriageReport(
            verdict=verdict,
            confidence=confidence,
            summary="test",
            citations=["ev1"],
            recommended_actions=[],
        )

    @staticmethod
    def _make_alert(
        *,
        classtype: str | None = "misc-activity",
        severity_label: str | None = "low",
        severity_score: int | None = 1,
        rule_name: str = "ET INFO benign chatter",
        signature_severity: str | None = "Informational",
    ) -> Any:
        """Build a SoAlert. Defaults to a benign, low-severity, info-class alert."""
        from soc_ai.so_client.models import RuleMetadata, SoAlert

        return SoAlert(
            id="ev-x",
            rule_name=rule_name,
            classtype=classtype,
            severity_label=severity_label,
            severity_score=severity_score,
            rule_metadata=RuleMetadata(signature_severity=signature_severity),
        )

    @staticmethod
    def _make_ctx(
        settings_override: dict[str, Any],
    ) -> Any:
        """Build a minimal InvestigationContext with stubbed auth."""
        from unittest.mock import AsyncMock

        from soc_ai.agent.orchestrator import InvestigationContext
        from soc_ai.config import Settings

        base = {
            "so_host": "https://so.example.com",
            "so_username": "analyst",
            "so_password": "pw",
            "es_hosts": ["https://so.example.com:9200"],
            "litellm_base_url": "http://localhost:4000",
        }
        base.update(settings_override)
        s = Settings(**base)
        auth = AsyncMock()
        elastic = AsyncMock()
        return InvestigationContext(settings=s, auth=auth, elastic=elastic)

    @staticmethod
    def _make_emit_audit() -> tuple[Any, Any, list[Any]]:
        """Return (_ev callable, _audit callable, captured events list)."""
        captured: list[Any] = []
        seq = [0]

        from soc_ai.agent.orchestrator import StepEvent

        def _ev(kind: str, payload: dict[str, Any]) -> StepEvent:
            seq[0] += 1
            ev = StepEvent(kind=kind, session_id="test-sid", sequence=seq[0], payload=payload)
            captured.append(ev)
            return ev

        async def _audit(ev: StepEvent) -> None:
            pass

        return _ev, _audit, captured

    def test_auto_ack_fires_on_fp_above_threshold(self) -> None:
        """With toggle on, FP verdict at high confidence triggers exactly one ack_alert call."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.85)
        _ev, _audit, _captured = self._make_emit_audit()

        alert = self._make_alert()
        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-abc",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        # One ack_alert call with the correct alert_id
        mock_write.assert_awaited_once()
        call_args = mock_write.call_args
        assert call_args.args[0] == "ack_alert"
        assert call_args.args[1] == {"alert_id": "ev-abc"}

        # Returns an auto_ack event
        assert result is not None
        assert result.kind == "auto_ack"
        assert result.payload["es_id"] == "ev-abc"
        assert result.payload["success"] is True

    def test_auto_ack_off_by_default_no_unattended_write(self) -> None:
        """SHIPPED DEFAULT must not write to SO unattended (regression for F17).

        With no ``auto_ack_fp_enabled`` override, the setting is False, so a
        confident false-positive verdict — even one grounded only in a
        prefetched pivot — never reaches ``execute_write_tool``. The unattended
        ack requires an explicit operator opt-in.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({})  # no override → shipped default
        assert ctx.settings.auto_ack_fp_enabled is False
        report = self._make_report(verdict="false_positive", confidence=0.99)
        _ev, _audit, _ = self._make_emit_audit()

        alert = self._make_alert()
        mock_write = AsyncMock(return_value=(None, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-default",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        assert result is None

    def test_auto_ack_disabled_when_opted_out(self) -> None:
        """No ack write when auto_ack_fp_enabled=False (operator opt-out)."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": False})
        report = self._make_report(verdict="false_positive", confidence=0.99)
        _ev, _audit, _ = self._make_emit_audit()

        alert = self._make_alert()
        mock_write = AsyncMock(return_value=(None, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-xyz",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        assert result is None

    def test_auto_ack_not_fired_for_non_fp_verdicts(self) -> None:
        """True positives and needs_more_info are never auto-acked."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        for verdict in ("true_positive", "needs_more_info"):
            ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.5})
            report = self._make_report(verdict=verdict, confidence=0.95)
            _ev, _audit, _ = self._make_emit_audit()

            alert = self._make_alert()
            mock_write = AsyncMock(return_value=(None, None))
            with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
                result = asyncio.run(
                    maybe_auto_ack_fp(
                        report,
                        "ev-tp",
                        alert=alert,
                        ctx=ctx,
                        emit_ev=_ev,
                        audit_ev=_audit,
                        investigated=True,
                        ioc_indicators=[],
                    )
                )

            mock_write.assert_not_awaited(), f"should not ack for verdict={verdict!r}"
            assert result is None, f"should return None for verdict={verdict!r}"

    def test_auto_ack_suppressed_for_critical_severity_fp(self) -> None:
        """A confident FP on a CRITICAL-severity alert is NOT auto-acked (blast-radius cap)."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.95)
        # Critical severity, but otherwise benign class — severity alone blocks it.
        alert = self._make_alert(
            classtype="misc-activity",
            severity_label="critical",
            severity_score=4,
            rule_name="ET INFO something",
            signature_severity="Informational",
        )
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-crit",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        # The skip is RECORDED with its reason so the drawer can explain why
        # the pending ack needs a human (dogfood 2026-07-15).
        assert result is not None
        assert result.kind == "auto_ack_skipped"
        assert result.payload["reason"] == "high_stakes"

    def test_auto_ack_suppressed_for_malware_class_fp(self) -> None:
        """A confident FP on a malware/exploit-class alert is NOT auto-acked."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.95)
        # trojan-activity classtype → POST_COMPROMISE; low severity_label must
        # NOT rescue it (rule class is high-stakes regardless of SO's bucket).
        alert = self._make_alert(
            classtype="trojan-activity",
            severity_label="low",
            severity_score=1,
            rule_name="ET MALWARE BPFDoor",
            signature_severity=None,
        )
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-mal",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        assert result is not None
        assert result.kind == "auto_ack_skipped"
        assert result.payload["reason"] == "high_stakes"

    def test_auto_ack_suppressed_for_attack_classtype_fp(self) -> None:
        """A confident FP on an attack-class alert (denial-of-service /
        exploit-kit) is NOT auto-acked, even when the rule name carries no
        malware token and SO's own severity is low.

        These classtypes are in decision_templates._ATTACK_CLASSTYPES (they
        escalate to the Oracle) but classify_alert()'s _CLASSTYPE_MAP has no
        entry for them and their rule names don't hit _alert_signals_malware —
        so the high-stakes guard must consult the same attack-classtype set the
        escalation guard does, or these would auto-ack unsupervised.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        cases = [
            ("denial-of-service", "ET DOS Excessive ICMP", "ev-dos"),
            ("exploit-kit", "ET CURRENT_EVENTS Possible RIG EK Landing", "ev-ek"),
        ]
        for classtype, rule_name, es_id in cases:
            ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
            report = self._make_report(verdict="false_positive", confidence=0.95)
            # Attack classtype, but a generically-named rule (no malware token)
            # and low SO severity — only the attack-classtype signal blocks it.
            alert = self._make_alert(
                classtype=classtype,
                severity_label="low",
                severity_score=1,
                rule_name=rule_name,
                signature_severity=None,
            )
            _ev, _audit, _ = self._make_emit_audit()

            mock_write = AsyncMock(return_value=({"ok": True}, None))
            with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
                result = asyncio.run(
                    maybe_auto_ack_fp(
                        report,
                        es_id,
                        alert=alert,
                        ctx=ctx,
                        emit_ev=_ev,
                        audit_ev=_audit,
                        investigated=True,
                        ioc_indicators=[],
                    )
                )

            mock_write.assert_not_awaited(), f"should not ack for classtype={classtype!r}"
            assert result is not None, f"classtype={classtype!r}"
            assert result.kind == "auto_ack_skipped", f"classtype={classtype!r}"
            assert result.payload["reason"] == "high_stakes", f"classtype={classtype!r}"

    def test_auto_ack_suppressed_for_the_classtype_security_onion_really_sends(self) -> None:
        """The high-stakes guard was reading a field that never held what it
        was matching on.

        SoAlert.classtype comes from Suricata EVE's ``alert.category``, and EVE
        writes the classification DESCRIPTION, not the shortname. Both the
        _CLASSTYPE_MAP in classify_alert and the _ATTACK_CLASSTYPES set are
        keyed on shortnames, so on live Security Onion data neither arm of this
        guard could ever fire and the only thing left holding it up was SO's own
        severity. Measured: a "GPL MISC Teardrop attack" alert, category
        "Attempted Denial of Service", severity low, was auto-acknowledged twice
        on the production instance.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        cases = [
            ("Attempted Denial of Service", "GPL MISC Teardrop attack", "ev-teardrop"),
            ("Attempted Administrator Privilege Gain", "GPL RPC portmap listing", "ev-admin"),
            ("Attempted Information Leak", "GPL SCAN Enumeration", "ev-recon"),
            (
                "Malware Command and Control Activity Detected",
                "ET INFO Generic Beacon Shape",
                "ev-c2",
            ),
        ]
        for classtype, rule_name, es_id in cases:
            ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
            report = self._make_report(verdict="false_positive", confidence=0.95)
            alert = self._make_alert(
                classtype=classtype,
                severity_label="low",
                severity_score=1,
                rule_name=rule_name,
                signature_severity=None,
            )
            _ev, _audit, _ = self._make_emit_audit()

            mock_write = AsyncMock(return_value=({"ok": True}, None))
            with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
                result = asyncio.run(
                    maybe_auto_ack_fp(
                        report,
                        es_id,
                        alert=alert,
                        ctx=ctx,
                        emit_ev=_ev,
                        audit_ev=_audit,
                        investigated=True,
                        ioc_indicators=[],
                    )
                )

            mock_write.assert_not_awaited(), f"should not ack for classtype={classtype!r}"
            assert result is not None, f"classtype={classtype!r}"
            assert result.kind == "auto_ack_skipped", f"classtype={classtype!r}"
            assert result.payload["reason"] == "high_stakes", f"classtype={classtype!r}"

    def test_auto_ack_suppressed_for_the_shellcode_rule_that_slipped_all_four_arms(
        self,
    ) -> None:
        """The measured production alert, field for field.

        Two shellcode rules were acknowledged unattended 156 times between them
        ("GPL SHELLCODE x86 setuid 0", 81, and "GPL SHELLCODE x86 setgid 0",
        75), three of them after the classtype description fix went live. All
        four arms of the guard missed them: the classification they carry, "A
        system call was detected", normalizes correctly to system-call-detect
        and neither the routing map nor ``_ATTACK_CLASSTYPES`` had an entry for
        it; "shellcode" is not a malware signal token; and medium/2 is under the
        severity arm. The signature declares itself "Minor", which is not one of
        the three severities the classifier falls back on either.

        The fix is on the classification, not on a token: the routing map now
        covers every classification the description table can produce.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        cases = [
            ("GPL SHELLCODE x86 setgid 0", "ev-setgid"),
            ("GPL SHELLCODE x86 setuid 0", "ev-setuid"),
        ]
        for rule_name, es_id in cases:
            ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
            report = self._make_report(verdict="false_positive", confidence=0.95)
            alert = self._make_alert(
                classtype="A system call was detected",
                severity_label="medium",
                severity_score=2,
                rule_name=rule_name,
                signature_severity="Minor",
            )
            _ev, _audit, _ = self._make_emit_audit()

            mock_write = AsyncMock(return_value=({"ok": True}, None))
            with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
                result = asyncio.run(
                    maybe_auto_ack_fp(
                        report,
                        es_id,
                        alert=alert,
                        ctx=ctx,
                        emit_ev=_ev,
                        audit_ev=_audit,
                        investigated=True,
                        ioc_indicators=[],
                    )
                )

            mock_write.assert_not_awaited(), f"should not ack for rule={rule_name!r}"
            assert result is not None, f"rule={rule_name!r}"
            assert result.kind == "auto_ack_skipped", f"rule={rule_name!r}"
            assert result.payload["reason"] == "high_stakes", f"rule={rule_name!r}"

    def test_auto_ack_still_fires_for_the_classtypes_production_actually_sends(self) -> None:
        """NEGATIVE CONTROL for widening the routing map.

        These are the classtype values measured on the production grid, in the
        EVE description form the sensor really writes, and between them they are
        most of the alert population. If the widening had turned the ordinary
        false-positive population into high-stakes alerts, auto-ack would be
        switched off rather than fixed, and this is where that shows up.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        benign = (
            "Misc activity",
            "Not Suspicious Traffic",
            "Potential Corporate Privacy Violation",
            "Device Retrieving External IP Address Detected",
            "Potentially Bad Traffic",
            "Generic Protocol Command Decode",
        )
        for classtype in benign:
            ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
            report = self._make_report(verdict="false_positive", confidence=0.9)
            alert = self._make_alert(classtype=classtype)
            _ev, _audit, _ = self._make_emit_audit()

            mock_write = AsyncMock(return_value=({"ok": True}, None))
            with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
                result = asyncio.run(
                    maybe_auto_ack_fp(
                        report,
                        "ev-benign",
                        alert=alert,
                        ctx=ctx,
                        emit_ev=_ev,
                        audit_ev=_audit,
                        investigated=True,
                        ioc_indicators=[],
                    )
                )

            mock_write.assert_awaited_once(), f"should still ack for classtype={classtype!r}"
            assert result is not None, f"classtype={classtype!r}"
            assert result.payload["success"] is True, f"classtype={classtype!r}"

    def test_auto_ack_refuses_a_verdict_nothing_was_retrieved_for(self) -> None:
        """The production defect, at the write itself.

        Confidence was the only quantitative condition, and a decision template
        supplies confidence without supplying evidence: 13 alerts were
        acknowledged in Security Onion at 0.85 to 0.90 having had nothing looked
        up about them. An unattended write is the last thing that should rest on
        a verdict the run did no work for, so it needs a retrieval behind it and
        not just a number.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.9)
        alert = self._make_alert()  # benign defaults; nothing else holds it back
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-zero-tool",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=False,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        assert result is not None
        assert result.kind == "auto_ack_skipped"
        assert result.payload["reason"] == "no_investigation"

    def test_auto_ack_fires_for_low_severity_benign_class_fp(self) -> None:
        """The benign low-severity info-class FP still auto-acks (cap doesn't over-block)."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.9)
        alert = self._make_alert()  # benign defaults
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-ok",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_awaited_once()
        assert result is not None
        assert result.payload["success"] is True

    def test_auto_ack_not_fired_below_threshold(self) -> None:
        """FP verdict below the threshold does not trigger auto-ack."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.9})
        report = self._make_report(verdict="false_positive", confidence=0.85)
        alert = self._make_alert()
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=(None, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-low",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        assert result is not None
        assert result.kind == "auto_ack_skipped"
        assert result.payload["reason"] == "below_threshold"
        assert result.payload["confidence"] == 0.85
        assert result.payload["threshold"] == 0.9

    def test_auto_ack_fires_at_exact_threshold(self) -> None:
        """A confidence exactly equal to the threshold is accepted."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.7)
        alert = self._make_alert()
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-exact",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_awaited_once()
        assert result is not None
        assert result.payload["success"] is True

    def test_auto_ack_best_effort_on_write_error(self) -> None:
        """A write failure is logged but does NOT propagate — investigation survives."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.9)
        alert = self._make_alert()
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=(None, "SO API error: connection refused"))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            # Must not raise
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-err",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        # Event still emitted, success=False
        assert result is not None
        assert result.kind == "auto_ack"
        assert result.payload["success"] is False

    def test_auto_ack_executes_directly(self) -> None:
        """Auto-ack WRITES via execute_write_tool — no human step in between.

        This is the "auto isn't automatic" regression guard: a confident,
        low-stakes FP with the toggle on must go straight to the SO write. If
        auto-ack ever parked the write behind a human step, the operator's
        opt-in would silently do nothing — exactly the reported dogfood bug.
        (The old approval gate this once guarded against was removed entirely;
        the direct-write guarantee is what remains load-bearing.)
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.9)
        alert = self._make_alert()  # benign low-severity info-class FP
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-direct",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        # The write happened directly.
        mock_write.assert_awaited_once()
        assert mock_write.call_args.args[0] == "ack_alert"
        assert result is not None
        assert result.payload["success"] is True

    def test_auto_ack_routes_audit_logger_for_unattended_write(self) -> None:
        """The unattended ack write carries ctx.audit so it lands in the audit trail.

        An analyst-review-free write must always be auditable — execute_write_tool
        writes a fail-closed *intent* record before touching SO when an audit
        logger is provided, so maybe_auto_ack_fp must forward ctx.audit.
        """
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        audit_logger = AsyncMock()
        ctx.audit = audit_logger  # type: ignore[assignment]
        report = self._make_report(verdict="false_positive", confidence=0.9)
        alert = self._make_alert()
        _ev, _audit, _ = self._make_emit_audit()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-audit",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_awaited_once()
        # The audit logger from ctx is forwarded to the write executor.
        assert mock_write.call_args.kwargs.get("audit") is audit_logger
        assert result is not None
        assert result.payload["success"] is True


class TestAutoAckNeedsTheReportToSupportItself:
    """A retrieval behind the verdict is not the same question as grounds under
    it, and only the first was ever asked on the way to an unattended write. On
    the deployed instance 1,315 of 3,696 completed runs shipped a report that
    cited nothing, 834 of them were acknowledged in Security Onion at a mean
    confidence of 0.77, and 714 of those 834 HAD retrieved something — so the
    retrieval bar alone lets almost all of them through."""

    _report = staticmethod(TestMaybeAutoAckFp._make_report)
    _alert = staticmethod(TestMaybeAutoAckFp._make_alert)
    _ctx = staticmethod(TestMaybeAutoAckFp._make_ctx)
    _emit = staticmethod(TestMaybeAutoAckFp._make_emit_audit)

    def _ack(
        self,
        *,
        citations: list[str],
        coverage: float | None,
        confidence: float = 0.85,
    ) -> tuple[Any, Any]:
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import maybe_auto_ack_fp

        ctx = self._ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._report(verdict="false_positive", confidence=confidence).model_copy(
            update={"citations": citations}
        )
        _ev, _audit, _captured = self._emit()
        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                maybe_auto_ack_fp(
                    report,
                    "ev-abc",
                    alert=self._alert(),
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    citation_coverage=coverage,
                    ioc_indicators=[],
                )
            )
        return mock_write, result

    def test_an_uncited_report_is_not_acknowledged(self) -> None:
        """The failing case. Confidence is untouched by the citation cap when
        there is nothing to measure, so nothing else in the chain stops this."""
        write, result = self._ack(citations=[], coverage=0.0)
        write.assert_not_awaited()
        assert result is not None
        assert result.kind == "auto_ack_skipped"
        assert result.payload["reason"] == "uncited"
        assert result.payload["citations"] == 0

    def test_an_uncited_report_that_did_retrieve_is_still_not_acknowledged(self) -> None:
        """714 of the 834 production cases have exactly this shape: tools ran,
        the report cited none of what they returned."""
        write, result = self._ack(citations=[], coverage=None)
        write.assert_not_awaited()
        assert result is not None and result.payload["reason"] == "uncited"

    def test_citations_that_all_fail_to_resolve_are_not_acknowledged(self) -> None:
        """A report that named its grounds and could not resolve one of them is
        worse than one that named none."""
        write, result = self._ack(citations=["id NOPE_NOT_A_REAL_DOC"], coverage=0.0)
        write.assert_not_awaited()
        assert result is not None and result.payload["reason"] == "uncited"

    def test_a_cited_report_is_still_acknowledged(self) -> None:
        """The control that matters: an acknowledgement that genuinely should
        happen still happens. 1,776 of the deployed instance's 2,768 auto-acks
        retrieved something AND cited something, and all of them still fire."""
        write, result = self._ack(citations=["ev1"], coverage=1.0)
        write.assert_awaited_once()
        assert write.call_args.args[1] == {"alert_id": "ev-abc"}
        assert result is not None and result.kind == "auto_ack"

    def test_partial_coverage_still_acknowledges(self) -> None:
        """The gate asks whether the verdict rests on anything, not whether it
        rests on everything. Half-resolved citations are half-resolved, not
        unsupported — the confidence cap already prices that in."""
        write, result = self._ack(citations=["ev1", "id NOPE"], coverage=0.5)
        write.assert_awaited_once()
        assert result is not None and result.kind == "auto_ack"

    def test_unknown_coverage_does_not_block_a_cited_report(self) -> None:
        """``None`` means the number does not describe this report (the Oracle
        rewrote the verdict after resolution ran). It must not read as zero."""
        write, _result = self._ack(citations=["ev1"], coverage=None)
        write.assert_awaited_once()


class TestMaybeAutoAckFpGated:
    """Task 6 (finding promotion): ``_maybe_auto_ack_fp_gated`` wraps
    ``maybe_auto_ack_fp`` at the pipeline call site so a promoted hunt
    finding's investigation — whose ``alert_es_id`` is cited telemetry, not an
    SO alert — can never fire an unattended ack, regardless of verdict,
    confidence, or the auto-ack toggle. Reuses ``TestMaybeAutoAckFp``'s
    report/alert/ctx/emit builders directly (they're @staticmethod) rather
    than subclassing, so this class doesn't re-collect and re-run every one
    of that class's tests under a second name.
    """

    _make_ctx = staticmethod(TestMaybeAutoAckFp._make_ctx)
    _make_report = staticmethod(TestMaybeAutoAckFp._make_report)
    _make_alert = staticmethod(TestMaybeAutoAckFp._make_alert)
    _make_emit_audit = staticmethod(TestMaybeAutoAckFp._make_emit_audit)

    def test_allow_so_writes_false_skips_before_any_write(self) -> None:
        """auto_ack_fp_enabled=True + a false_positive report ABOVE threshold
        is exactly the condition that fires a real ack (see
        TestMaybeAutoAckFp.test_auto_ack_fires_on_fp_above_threshold) — but
        allow_so_writes=False must still produce NO execute_write_tool call
        and an auto_ack_skipped event with reason 'promoted_finding'."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import _maybe_auto_ack_fp_gated

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.85)
        _ev, _audit, captured = self._make_emit_audit()
        alert = self._make_alert()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                _maybe_auto_ack_fp_gated(
                    report,
                    "ev-promoted",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    allow_so_writes=False,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_not_awaited()
        assert result is not None
        assert result.kind == "auto_ack_skipped"
        assert result.payload["reason"] == "promoted_finding"
        assert result.payload["es_id"] == "ev-promoted"
        assert captured == [result]

    def test_allow_so_writes_true_is_unchanged(self) -> None:
        """The default (allow_so_writes=True, every existing caller) delegates
        straight through to maybe_auto_ack_fp — identical behavior to calling
        it directly."""
        from unittest.mock import AsyncMock, patch

        from soc_ai.agent.orchestrator import _maybe_auto_ack_fp_gated

        ctx = self._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
        report = self._make_report(verdict="false_positive", confidence=0.85)
        _ev, _audit, _captured = self._make_emit_audit()
        alert = self._make_alert()

        mock_write = AsyncMock(return_value=({"ok": True}, None))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", mock_write):
            result = asyncio.run(
                _maybe_auto_ack_fp_gated(
                    report,
                    "ev-normal",
                    alert=alert,
                    ctx=ctx,
                    emit_ev=_ev,
                    audit_ev=_audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )

        mock_write.assert_awaited_once()
        assert result is not None
        assert result.kind == "auto_ack"
        assert result.payload["success"] is True


# ---------------------------------------------------------------------------
# Config floor: auto_triage_min_severity drives the sweep band
# ---------------------------------------------------------------------------


class TestAutoTriageProgress:
    """status.current tracks the single in-flight target (the sequential worker
    investigates one at a time); it clears when the run finishes."""

    def test_current_tracks_the_in_flight_target(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """While the first target is gated mid-investigation, status.current is that
        target; after the run finishes it is None. (The old pending_rules set that
        marked the whole queue as 'triaging' was removed — the live "Triaging…"
        badge now keys off the DB run status, not a scheduler set.)"""
        gate = asyncio.Event()
        # Snapshots of status.current taken while the first target is gated.
        observed_current: list[str | None] = []

        async def _gated_investigate(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            sid = "pend-sid"
            yield StepEvent(
                kind="session_start",
                session_id=sid,
                sequence=1,
                payload={"alert_id": alert_id},
            )
            await gate.wait()
            yield StepEvent(kind="triage_report", session_id=sid, sequence=2, payload=REPORT)
            yield StepEvent(
                kind="done", session_id=sid, sequence=3, payload={"recommended_count": 1}
            )

        from soc_ai.webui import autotriage as at
        from soc_ai.webui.autotriage import Target

        targets = [
            Target(alert_es_id="a1", rule_name="ET RULE A", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            Target(alert_es_id="b2", rule_name="ET RULE B", src_ip="10.0.0.3", dst_ip="10.0.0.4"),
        ]

        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=at_settings),
            patch("soc_ai.api.runner.investigate", _gated_investigate),
        ):
            app = create_app()
            # TestClient context triggers lifespan startup (db_sessionmaker etc.);
            # this test drives run_auto_triage directly, no HTTP calls needed.
            with TestClient(app):
                status = at.get_status(app.state)
                status.reset(active=True, total=2, skipped=0)

                async def _drive() -> None:
                    run_task = asyncio.create_task(
                        at.run_auto_triage(app.state, targets=targets, started_by="test")
                    )
                    # Let the first iteration start and hit the gate.
                    await asyncio.sleep(0.05)
                    observed_current.append(status.current)
                    # Release so the run can finish.
                    gate.set()
                    await run_task

                asyncio.run(_drive())

        # While the first target was running, current pointed at it (only it).
        assert observed_current[0] == "ET RULE A", (
            f"expected current=ET RULE A mid-run, got {observed_current[0]!r}"
        )
        # After the run finishes, current is cleared and active is False.
        assert status.current is None
        assert status.active is False


class TestAutoTriageConfigFloor:
    """Verify that settings.auto_triage_min_severity controls the severity band
    used when the caller does not supply explicit severities."""

    def _make_client_with_floor(
        self, at_settings: Settings, fake_es: AsyncMock, floor: str
    ) -> Iterator[TestClient]:
        settings = at_settings.model_copy(update={"auto_triage_min_severity": floor})
        fake_auth = AsyncMock()
        with (
            patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
            patch("soc_ai.main.make_auth", return_value=fake_auth),
            patch("soc_ai.main.get_settings", return_value=settings),
        ):
            app = create_app()
            with TestClient(app) as client:
                yield client

    def test_medium_floor_plans_critical_high_medium(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """auto_triage_min_severity=medium → sweep covers critical, high, medium."""
        captured: dict[str, Any] = {}

        async def capturing_plan(state: Any, *, time_range: str, oql, severities):
            captured["severities"] = severities
            return [], 0

        with patch("soc_ai.api.webui_api.at.plan_targets", capturing_plan):
            client = next(self._make_client_with_floor(at_settings, fake_es, "medium"))
            client.post("/api/v1/auto-triage", json={})

        assert set(captured["severities"]) == {"critical", "high", "medium", "unknown"}

    def test_critical_floor_plans_only_critical(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """auto_triage_min_severity=critical → sweep covers only critical."""
        captured: dict[str, Any] = {}

        async def capturing_plan(state: Any, *, time_range: str, oql, severities):
            captured["severities"] = severities
            return [], 0

        with patch("soc_ai.api.webui_api.at.plan_targets", capturing_plan):
            client = next(self._make_client_with_floor(at_settings, fake_es, "critical"))
            client.post("/api/v1/auto-triage", json={})

        assert captured["severities"] == ("critical", "unknown")

    def test_explicit_severities_override_config_floor(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        """Explicit body.severities overrides the config floor entirely."""
        captured: dict[str, Any] = {}

        async def capturing_plan(state: Any, *, time_range: str, oql, severities):
            captured["severities"] = severities
            return [], 0

        with patch("soc_ai.api.webui_api.at.plan_targets", capturing_plan):
            # Config floor is critical-only, but caller asks for critical+high+medium
            client = next(self._make_client_with_floor(at_settings, fake_es, "critical"))
            client.post(
                "/api/v1/auto-triage",
                json={"severities": ["critical", "high", "medium"]},
            )

        assert set(captured["severities"]) == {"critical", "high", "medium"}


def test_request_stop_signals_cancel_only_when_active() -> None:
    """F6: request_stop is a no-op when idle, and sets cancelled on an active run
    so the worker loop aborts before the next target."""
    import types

    from soc_ai.webui import autotriage as at

    state = types.SimpleNamespace()
    assert at.request_stop(state) is False  # idle → nothing to stop
    status = at.get_status(state)
    assert status.cancelled is False
    status.active = True
    assert at.request_stop(state) is True
    assert status.cancelled is True


class TestConfigSeverityBand:
    """``config_severity_band`` maps the configured floor to the sweep scope —
    everything at/above it, critical-first. This is what the continuous scheduler
    triages, so a 'low' floor must drain ALL four severities, not just crit/high."""

    @pytest.mark.parametrize(
        ("floor", "expected"),
        [
            ("low", ("critical", "high", "medium", "low", "unknown")),
            ("medium", ("critical", "high", "medium", "unknown")),
            ("high", ("critical", "high", "unknown")),
            ("critical", ("critical", "unknown")),
        ],
    )
    def test_floor_expands_to_band(self, floor: str, expected: tuple[str, ...]) -> None:
        import types

        from soc_ai.webui import autotriage as at

        s = types.SimpleNamespace(auto_triage_min_severity=floor)
        assert at.config_severity_band(s) == expected

    def test_every_floor_still_reaches_an_alert_with_no_severity_label(self) -> None:
        """A floor cannot exclude a document whose severity is absent.

        Measured in-process on the deployed host on 2026-09-06: over 24 hours
        the critical, high, medium and low queries each returned 0 groups and
        the no-severity query returned 3 groups over 40 events, which was the
        whole queue. The console showed those 40 rows and the sweep could not
        reach one of them, so an operator who turned the scheduler on got zero
        targets and no reason. A floor is a comparison and there is nothing to
        compare an absent label against; dropping it is the silent loss, so
        every band carries the unlabelled selector whatever the floor is.
        """
        import types

        from soc_ai.webui import alerts_query as aq
        from soc_ai.webui import autotriage as at

        for floor in ("critical", "high", "medium", "low"):
            s = types.SimpleNamespace(auto_triage_min_severity=floor)
            assert aq.UNKNOWN_SEVERITY in at.config_severity_band(s)

    def test_labelled_band_is_unchanged_below_the_unlabelled_selector(self) -> None:
        """Negative control: the ladder part of the band, and its order, are
        exactly what they were. The unlabelled selector is appended, so a
        labelled alert is planned by the same query in the same position."""
        import types

        from soc_ai.webui import autotriage as at

        s = types.SimpleNamespace(auto_triage_min_severity="high")
        assert at.config_severity_band(s)[:2] == ("critical", "high")

    def test_unset_floor_defaults_to_high(self) -> None:
        import types

        from soc_ai.webui import autotriage as at

        assert at.config_severity_band(types.SimpleNamespace()) == (
            "critical",
            "high",
            "unknown",
        )

    def test_bogus_floor_defaults_to_high(self) -> None:
        import types

        from soc_ai.webui import autotriage as at

        s = types.SimpleNamespace(auto_triage_min_severity="not-a-severity")
        assert at.config_severity_band(s) == ("critical", "high", "unknown")


class TestStartConfigSweep:
    """``start_config_sweep`` is the scheduler's entry point: plan the config band,
    claim the single-flight slot, launch ``run_auto_triage``. Never raises."""

    def _state(self, floor: str = "low") -> Any:
        import types

        return types.SimpleNamespace(settings=types.SimpleNamespace(auto_triage_min_severity=floor))

    @pytest.mark.asyncio
    async def test_returns_zero_when_a_sweep_is_already_running(self) -> None:
        from soc_ai.webui import autotriage as at

        state = self._state()
        at.get_status(state).active = True  # a manual ⚡ press already owns the slot

        async def _boom(*a: Any, **k: Any) -> Any:  # planning must never be reached
            raise AssertionError("plan_targets called while a sweep was active")

        with patch("soc_ai.webui.autotriage.plan_targets", _boom):
            assert await at.start_config_sweep(state, started_by="scheduler") == 0
        assert at.get_status(state).active is True  # slot untouched

    @pytest.mark.asyncio
    async def test_empty_plan_resets_to_idle(self) -> None:
        from soc_ai.webui import autotriage as at

        state = self._state(floor="high")

        async def _empty(_s: Any, *, time_range: str, oql: Any, severities: Any) -> Any:
            assert severities == ("critical", "high", "unknown")  # the config band
            return [], 4, []

        with patch("soc_ai.webui.autotriage.plan_targets", _empty):
            assert await at.start_config_sweep(state, started_by="scheduler") == 0
        st = at.get_status(state)
        assert st.active is False  # released the slot — backlog was already clear
        assert st.finished_at is not None
        assert st.skipped == 4

    @pytest.mark.asyncio
    async def test_launches_targets_and_claims_slot(self) -> None:
        from soc_ai.webui import autotriage as at

        state = self._state(floor="low")
        targets = [object(), object(), object()]
        ran: dict[str, Any] = {}

        async def _plan(_s: Any, *, time_range: str, oql: Any, severities: Any) -> Any:
            assert severities == ("critical", "high", "medium", "low", "unknown")
            return targets, 2, []

        async def _run(
            _s: Any,
            *,
            targets: Any,
            started_by: str,
            inherited_acks: Any = None,
            apply_rule_prior: bool = False,
            stop_on_pause: bool = False,
            ends_write_pause: bool = False,
        ) -> None:
            ran["targets"] = targets
            ran["started_by"] = started_by
            ran["apply_rule_prior"] = apply_rule_prior
            ran["stop_on_pause"] = stop_on_pause
            ran["ends_write_pause"] = ends_write_pause

        with (
            patch("soc_ai.webui.autotriage.plan_targets", _plan),
            patch("soc_ai.webui.autotriage.run_auto_triage", _run),
        ):
            n = await at.start_config_sweep(state, started_by="auto-triage:scheduler")
            st = at.get_status(state)
            assert n == 3
            assert st.active is True
            assert st.total == 3
            assert st.skipped == 2
            assert st._task is not None
            await st._task  # let the launched worker run to completion

        assert ran["targets"] == targets
        assert ran["started_by"] == "auto-triage:scheduler"
        # The scheduler's sweep is the one path the rule prior serves.
        assert ran["apply_rule_prior"] is True
        # The scheduler stops when the pause opens. A press does not.
        assert ran["stop_on_pause"] is True
        # Only the scheduler's pass sees the whole backlog, so only it may
        # end the write pause (review 2026-12-12).
        assert ran["ends_write_pause"] is True


class TestResolveRuleNames:
    """plan_targets_for_ids batch-resolves rule names so selected-id runs are named
    at creation even if they die before their first alert_context event."""

    def _state(self, es: Any) -> Any:
        import types

        return types.SimpleNamespace(
            elastic=es, settings=types.SimpleNamespace(events_index_pattern="logs-*")
        )

    def test_batch_resolves_rule_then_dataset(self) -> None:
        import types

        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search = AsyncMock(
            return_value=types.SimpleNamespace(
                hits=[
                    {"_id": "a1", "_source": {"rule": {"name": "ET SCAN x"}}},
                    {"_id": "a2", "_source": {"event": {"dataset": "zeek.notice"}}},
                    {"_id": "a3", "_source": {}},  # no name → omitted
                ]
            )
        )
        out, answered = asyncio.run(at._resolve_rule_names(self._state(es), ["a1", "a2", "a3"]))
        assert out == {"a1": "ET SCAN x", "a2": "zeek.notice"}
        assert answered is True
        # one batched ES call against the events index, sized to the whole selection
        _args, _kwargs = es.search.call_args
        assert _args[0] == "logs-*"
        assert _args[1] == {"ids": {"values": ["a1", "a2", "a3"]}}

    @pytest.mark.parametrize(
        ("note", "extra", "name"),
        [
            ("ATTACK::Discovery", True, "ATTACK::Discovery"),
            # With the extra detections off, the Alerts page has no notice row.
            ("ATTACK::Discovery", False, "zeek.notice"),
            # An operational notice is in the row of its dataset.
            ("CaptureLoss::Too_Much_Loss", True, "zeek.notice"),
        ],
    )
    def test_a_notice_has_the_name_of_its_row(self, note: str, extra: bool, name: str) -> None:
        import types

        from soc_ai.webui import autotriage as at

        source = {"event": {"dataset": "zeek.notice"}, "notice": {"note": note}}
        es = AsyncMock()
        es.search = AsyncMock(
            return_value=types.SimpleNamespace(hits=[{"_id": "n1", "_source": source}])
        )
        state = self._state(es)
        state.settings.webui_extra_detections = extra
        assert asyncio.run(at._resolve_rule_names(state, ["n1"])) == ({"n1": name}, True)

    def test_a_reply_with_no_matches_still_counts_as_an_answer(self) -> None:
        """The empty map is ambiguous and the flag is what disambiguates it: the
        grid replied, it just had no docs for these ids."""
        import types

        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search = AsyncMock(return_value=types.SimpleNamespace(hits=[]))
        assert asyncio.run(at._resolve_rule_names(self._state(es), ["a1"])) == ({}, True)

    def test_es_failure_returns_empty_map(self) -> None:
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search = AsyncMock(side_effect=RuntimeError("es down"))
        # Best-effort: a lookup failure must not raise — names just stay blank,
        # and the caller is told the grid did not answer.
        assert asyncio.run(at._resolve_rule_names(self._state(es), ["a1"])) == ({}, False)

    def test_empty_ids_makes_no_es_call(self) -> None:
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        assert asyncio.run(at._resolve_rule_names(self._state(es), [])) == ({}, False)
        es.search.assert_not_called()


class TestAutoTriageSkippedReasons:
    """E2.2: the planner stashes a per-reason skip breakdown on the run's status
    so the completion note can explain WHY work was skipped (not just a count)."""

    def test_plan_targets_reasons_sum_to_skipped(self, at_settings: Settings) -> None:
        """A direct verdict on the only candidate skips it under 'already_triaged',
        and the per-reason tally sums to the returned skipped count."""
        from soc_ai.webui import autotriage as at

        # ev1 (the sole clustered event) already carries a verdict → direct hit.
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="ev1",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        reasons = at.get_status(state).skipped_reasons
        assert targets == []
        assert skipped == 1
        assert reasons == {"already_triaged": 1}
        assert sum(reasons.values()) == skipped

    def test_plan_targets_inherited_reason(self, at_settings: Settings) -> None:
        """A pair-inherited skip is tallied under 'inherited'."""
        from soc_ai.webui import autotriage as at

        # A FP on the SAME (rule, src, dst) pair under a different id → ev1's
        # cluster is skipped by inheritance, not a direct hit.
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        _targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        reasons = at.get_status(state).skipped_reasons
        assert reasons == {"inherited": 1}
        assert sum(reasons.values()) == skipped

    def test_plan_targets_clean_run_has_empty_reasons(self, at_settings: Settings) -> None:
        """A run with nothing to skip lands an empty (not stale) breakdown."""
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert len(targets) == 1  # ev1 is fresh → one target
        assert skipped == 0
        assert at.get_status(state).skipped_reasons == {}

    def test_plan_targets_for_ids_reasons_sum(self, at_settings: Settings) -> None:
        """plan_targets_for_ids tallies already-verdicted skips under
        'already_triaged', summing to the skipped count."""
        from soc_ai.webui import autotriage as at

        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="ev1",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)

        targets, skipped = asyncio.run(at.plan_targets_for_ids(state, alert_ids=["ev1", "ev2"]))
        reasons = at.get_status(state).skipped_reasons
        assert [t.alert_es_id for t in targets] == ["ev2"]
        assert skipped == 1
        assert reasons == {"already_triaged": 1}
        assert sum(reasons.values()) == skipped


def _no_ip_hit(es_id: str, timestamp: str) -> dict[str, Any]:
    """A host/process-shaped detection hit: no ``source.*``/``destination.*``.

    Shaped after the prod Sigma detection "Potential Exploitation of
    CVE-2024-3094 - Suspicious SSH Child Process", which carries no network
    endpoints at all.
    """
    return {
        "_id": es_id,
        "_source": {
            "@timestamp": timestamp,
            "event": {"severity_label": "high"},
            "process": {"name": "sshd"},
        },
    }


def _events_response(hits: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "took": 1,
        "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits},
    }


def _groups_response_for_rules(rule_names: list[str]) -> dict[str, Any]:
    """A fetch_groups aggregation with one bucket per rule name."""
    return {
        "took": 2,
        "hits": {"total": {"value": len(rule_names), "relation": "eq"}, "hits": []},
        "aggregations": {
            "rules": {
                "buckets": [
                    {
                        "key": name,
                        "doc_count": 1,
                        "latest_ts": {"value": 1781246460000},
                        "latest": {
                            "hits": {
                                "hits": [
                                    {
                                        "_id": f"latest-{name}",
                                        "_source": {
                                            "@timestamp": "2026-06-12T06:41:00.000Z",
                                            "event": {"severity_label": "high"},
                                        },
                                    }
                                ]
                            }
                        },
                    }
                    for name in rule_names
                ]
            }
        },
    }


def _rule_aware_es_side_effect(
    groups_resp: dict[str, Any],
    events_by_rule: dict[str, dict[str, Any]],
) -> Any:
    """Like :func:`_make_es_side_effect`, but serves a different event page per
    rule — fetch_group_events filters on a ``rule.name`` term, so the fake reads
    that term back out of the query body to decide which page to return."""

    async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
        body: dict[str, Any] = kwargs.get("body", {}) or (args[1] if len(args) > 1 else {})
        if body.get("aggs") is not None:
            return groups_resp
        rule = ""
        for f in body.get("query", {}).get("bool", {}).get("filter", []):
            term = f.get("term", {})
            if "rule.name" in term:
                rule = term["rule.name"]
        return events_by_rule.get(rule, _events_response([]))

    return _call


def _half_keyed_events_response(n: int) -> dict[str, Any]:
    """n hits with a source IP but NO destination — the other previously-dropped
    shape (one endpoint missing is enough to lose the event)."""
    return _events_response(
        [
            {
                "_id": f"half{i}",
                "_source": {
                    "@timestamp": "2026-06-12T06:41:00.000Z",
                    "source": {"ip": f"10.0.0.{i}", "port": 51515},
                    "event": {"severity_label": "high"},
                },
            }
            for i in range(1, n + 1)
        ]
    )


class TestAutoTriageNoIpEvents:
    """Endpoint-shaped detections must be triageable by the SCHEDULED sweep.

    The planner used to key every candidate on (rule, src_ip, dst_ip) and drop
    anything missing either IP under the skip reason "no_ip". That made every
    host/process-shaped detection structurally un-triageable: seen and discarded
    on every sweep, forever. Prod proof: 11 no-IP investigations, every one
    started by a human, none by 'auto-triage:scheduler'.
    """

    def _ev(
        self,
        es_id: str,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        host: str = "—",
    ) -> Any:
        from soc_ai.webui.alerts_query import AlertEvent

        return AlertEvent(
            es_id=es_id,
            timestamp="2026-06-12T06:41:00.000Z",
            src="—",
            dst="—",
            severity="high",
            host=host,
            src_ip=src_ip,
            dst_ip=dst_ip,
        )

    def test_cluster_events_keeps_no_ip_event(self) -> None:
        """A no-IP event is clustered, not dropped."""
        from soc_ai.webui import autotriage as at

        clusters = at._cluster_events({"CVE-2024-3094 SSH child": [self._ev("ev-no-ip")]})
        assert [ev.es_id for ev in clusters.values()] == ["ev-no-ip"]

    def test_cluster_events_collapses_no_ip_events_of_one_rule(self) -> None:
        """Many no-IP events of ONE rule become ONE cluster (dedupe preserved),
        represented by the newest — the same choice the IP path makes."""
        from soc_ai.webui import autotriage as at

        # fetch_group_events returns newest-first.
        events = [self._ev(f"ev{i}") for i in range(5)]
        clusters = at._cluster_events({"CVE-2024-3094 SSH child": events})
        assert len(clusters) == 1
        assert next(iter(clusters.values())).es_id == "ev0"

    def test_cluster_events_keeps_rules_separate(self) -> None:
        """No-IP events of DIFFERENT rules stay separate clusters."""
        from soc_ai.webui import autotriage as at

        clusters = at._cluster_events(
            {
                "CVE-2024-3094 SSH child": [self._ev("ev-a1"), self._ev("ev-a2")],
                "Suspicious sudo child": [self._ev("ev-b1")],
            }
        )
        assert len(clusters) == 2
        assert sorted(ev.es_id for ev in clusters.values()) == ["ev-a1", "ev-b1"]

    def test_cluster_events_ip_keys_unchanged(self) -> None:
        """NEGATIVE CONTROL for the host dimension: a flow's key never carries
        one. A multi-sensor grid sees one flow twice under two ``host.name``
        values, and that must stay ONE cluster."""
        from soc_ai.store import investigations as inv_svc
        from soc_ai.webui import autotriage as at

        clusters = at._cluster_events(
            {
                "ET SCAN thing": [
                    self._ev("ev1", src_ip="10.0.0.41", dst_ip="10.0.0.1", host="sensor1"),
                    self._ev("ev2", src_ip="10.0.0.41", dst_ip="10.0.0.1", host="sensor2"),
                    self._ev("ev3", src_ip="10.0.0.42", dst_ip="10.0.0.1", host="sensor1"),
                ]
            }
        )
        assert set(clusters) == {
            inv_svc.pair_key("ET SCAN thing", "10.0.0.41", "10.0.0.1"),
            inv_svc.pair_key("ET SCAN thing", "10.0.0.42", "10.0.0.1"),
        }
        # newest-first wins within a cluster
        assert clusters[inv_svc.pair_key("ET SCAN thing", "10.0.0.41", "10.0.0.1")].es_id == "ev1"

    def test_cluster_events_splits_a_flowless_rule_by_machine(self) -> None:
        """Two machines tripping one Sigma rule are two clusters, so they get
        two investigations and two verdicts.

        While they were one, the first verdict covered both, and the alerts it
        covered were never investigated to disagree with it. Measured on a live
        grid: one Sigma rule held 27 distinct (host, source, user) combinations
        under a single key.
        """
        from soc_ai.store import investigations as inv_svc
        from soc_ai.webui import autotriage as at

        rule = "Active Directory Replication from Non Machine Account"
        clusters = at._cluster_events(
            {
                rule: [
                    self._ev("ev-dc", host="dc-01"),
                    self._ev("ev-ws", host="ws-01"),
                    self._ev("ev-dc-2", host="dc-01"),
                ]
            }
        )
        assert set(clusters) == {
            inv_svc.pair_key(rule, None, None, "dc-01"),
            inv_svc.pair_key(rule, None, None, "ws-01"),
        }
        assert clusters[inv_svc.pair_key(rule, None, None, "dc-01")].es_id == "ev-dc"

    def test_cluster_events_does_not_key_on_the_display_placeholder(self) -> None:
        """``AlertEvent.host`` holds an em-dash when the document named no
        machine. Keying on that string would read as a subject when there is
        none, and the store would hand a verdict along it."""
        from soc_ai.store import investigations as inv_svc
        from soc_ai.webui import autotriage as at

        clusters = at._cluster_events({"R": [self._ev("ev-anon")]})
        assert set(clusters) == {inv_svc.pair_key("R", None, None, None)}
        assert not inv_svc.names_a_subject(next(iter(clusters)))

    def test_plan_targets_queues_no_ip_event(self, at_settings: Settings) -> None:
        """End to end: a no-IP detection is queued and NOT tallied as skipped."""
        from soc_ai.webui import autotriage as at

        rule = "Potential Exploitation of CVE-2024-3094"
        es = AsyncMock()
        es.search.side_effect = _rule_aware_es_side_effect(
            _groups_response_for_rules([rule]),
            {rule: _events_response([_no_ip_hit("ev-no-ip", "2026-08-07T01:10:37.000Z")])},
        )
        state = _FakeState(at_settings, es)

        targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert [t.alert_es_id for t in targets] == ["ev-no-ip"]
        assert targets[0].rule_name == rule
        assert (targets[0].src_ip, targets[0].dst_ip) == ("", "")
        assert skipped == 0
        assert at.get_status(state).skipped_reasons == {}

    def test_plan_targets_no_ip_multiple_events_one_target(self, at_settings: Settings) -> None:
        """A chatty no-IP rule mints ONE target per sweep, not one per event."""
        from soc_ai.webui import autotriage as at

        rule = "Potential Exploitation of CVE-2024-3094"
        hits = [_no_ip_hit(f"ev-no-ip-{i}", f"2026-08-07T01:1{i}:00.000Z") for i in range(6)]
        es = AsyncMock()
        es.search.side_effect = _rule_aware_es_side_effect(
            _groups_response_for_rules([rule]), {rule: _events_response(hits)}
        )
        state = _FakeState(at_settings, es)

        targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert [t.alert_es_id for t in targets] == ["ev-no-ip-0"]
        assert skipped == 0

    def test_plan_targets_no_ip_rules_stay_separate(self, at_settings: Settings) -> None:
        """Two different no-IP rules each get their own target."""
        from soc_ai.webui import autotriage as at

        rule_a = "Potential Exploitation of CVE-2024-3094"
        rule_b = "Suspicious sudo child process"
        es = AsyncMock()
        es.search.side_effect = _rule_aware_es_side_effect(
            _groups_response_for_rules([rule_a, rule_b]),
            {
                rule_a: _events_response([_no_ip_hit("ev-a", "2026-08-07T01:10:00.000Z")]),
                rule_b: _events_response([_no_ip_hit("ev-b", "2026-08-07T01:11:00.000Z")]),
            },
        )
        state = _FakeState(at_settings, es)

        targets, _skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert sorted(t.alert_es_id for t in targets) == ["ev-a", "ev-b"]
        assert sorted(t.rule_name for t in targets) == sorted([rule_a, rule_b])

    def test_plan_targets_no_ip_respects_direct_verdict(self, at_settings: Settings) -> None:
        """The id-keyed coverage check still fires for a no-IP cluster: an event
        that already carries a verdict is skipped under 'already_triaged', not
        re-queued (its investigation row has NULL src/dest ips)."""
        from soc_ai.webui import autotriage as at

        rule = "Potential Exploitation of CVE-2024-3094"
        _seed_investigation(at_settings, rule_name=rule, alert_es_id="ev-no-ip")
        es = AsyncMock()
        es.search.side_effect = _rule_aware_es_side_effect(
            _groups_response_for_rules([rule]),
            {rule: _events_response([_no_ip_hit("ev-no-ip", "2026-08-07T01:10:37.000Z")])},
        )
        state = _FakeState(at_settings, es)

        targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert targets == []
        assert skipped == 1
        assert at.get_status(state).skipped_reasons == {"already_triaged": 1}

    def test_plan_targets_cap_applies_to_partially_keyed_events(
        self, at_settings: Settings
    ) -> None:
        """auto_triage_max_targets still bounds a sweep made of the newly-kept
        shapes (here: source IP present, destination missing)."""
        from soc_ai.webui import autotriage as at

        settings = at_settings.model_copy(update={"auto_triage_max_targets": 5})
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect(events_resp=_half_keyed_events_response(30))
        state = _FakeState(settings, es)

        targets, _skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert len(targets) == 5
        assert all(t.dst_ip == "" for t in targets)


# ---------------------------------------------------------------------------
# G3 (degraded-grid sweep, 2026-08-13) — a dead grid is not a drained queue.
#
# plan_targets used to swallow every fetch_groups / fetch_group_events failure
# and return ([], 0, []) through the identical path a genuinely empty backlog
# takes, so the route answered 200 "nothing to hunt" with failed=0 and the
# dashboard tile read "Last batch · 0 investigated" for the whole blind window.
# ---------------------------------------------------------------------------


def _es_severity_of(body: dict[str, Any]) -> str | None:
    """The severity a fetch_groups body filtered on (None for event fetches)."""
    for f in body.get("query", {}).get("bool", {}).get("filter", []):
        term = f.get("term", {})
        if "event.severity_label" in term:
            return str(term["event.severity_label"])
    return None


def _down_grid_es() -> AsyncMock:
    """A low-level ES mock that refuses every search, as an unreachable grid does."""
    from elastic_transport import ConnectionError as EsConnectionError

    es = AsyncMock()
    es.search.side_effect = EsConnectionError("connection refused")
    return es


def _half_blind_es(down_severity: str = "critical") -> AsyncMock:
    """A grid that fails the *down_severity* group query and answers the rest.

    The realistic shape of a sick (rather than dead) grid — and the case that
    must still run the sweep, so the fix cannot be "raise on any error".
    """
    from elastic_transport import ConnectionError as EsConnectionError

    async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
        body: dict[str, Any] = kwargs.get("body", {}) or (args[1] if len(args) > 1 else {})
        if body.get("aggs") is not None:
            if _es_severity_of(body) == down_severity:
                raise EsConnectionError("connection refused")
            return GROUPS_ES_RESPONSE
        return EVENTS_ES_RESPONSE

    es = AsyncMock()
    es.search.side_effect = _call
    return es


def _client_for(at_settings: Settings, es: AsyncMock) -> Iterator[TestClient]:
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=at_settings),
        patch("soc_ai.api.runner.investigate", _fake_investigate_success),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield client


def _saturated_grid_es() -> AsyncMock:
    """A grid that answers 429 to every search, as a saturated one does.

    The message is the one the console showed verbatim during the dogfood run:
    a parent circuit breaker tripping on an aggregation. ``ElasticClient`` sets
    ``retry_on_status=(429, ...)``, so by the time application code sees this the
    transport has already retried and lost — it is sustained saturation.
    """
    from elastic_transport import ApiResponseMeta, HttpHeaders
    from elasticsearch import ApiError

    meta = ApiResponseMeta(429, "HTTP/1.1", HttpHeaders(), 0.0, None)
    es = AsyncMock()
    es.search.side_effect = ApiError("circuit_breaking_exception", meta=meta, body={})
    return es


def _timed_out_grid_es() -> AsyncMock:
    """A grid whose searches are cut off with 408 by whatever sits in front of it.

    Same outage as :func:`_saturated_grid_es` wearing a different status code: a
    load balancer or proxy running out of patience while Elasticsearch is still
    working. Nothing about the query is wrong, and nothing an analyst can type
    makes the search finish sooner.
    """
    from elastic_transport import ApiResponseMeta, HttpHeaders
    from elasticsearch import ApiError

    meta = ApiResponseMeta(408, "HTTP/1.1", HttpHeaders(), 0.0, None)
    es = AsyncMock()
    es.search.side_effect = ApiError("request timeout", meta=meta, body={})
    return es


@pytest.fixture
def down_grid_client(at_settings: Settings) -> Iterator[TestClient]:
    yield from _client_for(at_settings, _down_grid_es())


@pytest.fixture
def half_blind_client(at_settings: Settings) -> Iterator[TestClient]:
    yield from _client_for(at_settings, _half_blind_es())


@pytest.fixture
def saturated_grid_client(at_settings: Settings) -> Iterator[TestClient]:
    yield from _client_for(at_settings, _saturated_grid_es())


class TestAutoTriageDoesNotReportADeadGridAsQuiet:
    def test_post_on_a_dead_grid_is_503_not_nothing_to_hunt(
        self, down_grid_client: TestClient
    ) -> None:
        """Every severity's fetch failed — nothing could be READ, so there is no
        claim to make about the backlog. Status code is the assertion: a changed
        note still passes if the route keeps answering 200."""
        resp = down_grid_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert resp.status_code == 503
        assert resp.json()["detail"]["reason"] == "grid_unavailable"

    def test_a_dead_grid_leaves_a_durable_degraded_mark(self, down_grid_client: TestClient) -> None:
        """The 503 is a toast the analyst can miss; the polled status is what the
        dashboard tile renders for the rest of the blind window."""
        down_grid_client.post("/api/v1/auto-triage", json={"range": "24h"})
        status = down_grid_client.get("/api/v1/auto-triage").json()
        assert status["degraded"] is True
        assert status["active"] is False
        # ...and it names the queries it could not read, which is what the tile
        # counts. (A `note != "nothing to hunt"` assertion here would pin
        # nothing: GET always serializes note=None — the note rides on POST.)
        assert status["grid_errors"] == [
            "severity critical",
            "severity high",
            "alerts with no severity",
        ]

    def test_es_client_error_is_a_400_not_a_500(self, at_settings: Settings) -> None:
        """An ES 4xx is a bad query, not an outage — the alerts-route split.

        And it must not plant the degraded mark: the tile would then claim a grid
        outage, for hours, over a query the grid answered (rejected) just fine.
        A degraded signal that cries wolf is the signal being trained away."""
        from elastic_transport import ApiResponseMeta, HttpHeaders
        from elasticsearch import BadRequestError

        meta = ApiResponseMeta(400, "HTTP/1.1", HttpHeaders(), 0.0, None)
        es = AsyncMock()
        es.search.side_effect = BadRequestError("bad", meta=meta, body={})
        for client in _client_for(at_settings, es):
            resp = client.post("/api/v1/auto-triage", json={"range": "24h"})
            assert resp.status_code == 400
            status = client.get("/api/v1/auto-triage").json()
            assert status["degraded"] is False
            assert status["grid_errors"] == []
            assert status["active"] is False

    def test_a_half_blind_grid_still_sweeps_but_reports_degraded(
        self, half_blind_client: TestClient
    ) -> None:
        """One severity readable, one not: the sweep MUST still run (a flaky grid
        can't stop triage) and the status must admit the partial blindness."""
        resp = half_blind_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert resp.status_code == 200
        assert resp.json()["degraded"] is True
        data = _poll_done(half_blind_client)
        assert data["hunted"] >= 1
        assert data["degraded"] is True

    def test_a_healthy_sweep_is_not_marked_degraded(self, at_client: TestClient) -> None:
        """The control: without it the fix could be 'always degraded'."""
        resp = at_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert resp.status_code == 200
        data = _poll_done(at_client)
        assert data["degraded"] is False
        assert data["grid_errors"] == []

    def test_plan_targets_propagates_a_total_grid_failure(self, at_settings: Settings) -> None:
        """Unit-level: the planner raises rather than returning a plausible zero."""
        from elastic_transport import TransportError
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _down_grid_es())
        with pytest.raises(TransportError):
            asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        assert at.get_status(state).degraded is True

    def test_plan_targets_propagates_when_every_group_event_fetch_fails(
        self, at_settings: Settings
    ) -> None:
        """The second blind spot: groups read fine, every per-rule event fetch
        fails, so clusters is empty and the old code returned a clean zero."""
        from elastic_transport import ConnectionError as EsConnectionError
        from elastic_transport import TransportError
        from soc_ai.webui import autotriage as at

        async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
            body: dict[str, Any] = kwargs.get("body", {}) or (args[1] if len(args) > 1 else {})
            if body.get("aggs") is not None:
                return GROUPS_ES_RESPONSE
            raise EsConnectionError("connection refused")

        es = AsyncMock()
        es.search.side_effect = _call
        state = _FakeState(at_settings, es)
        with pytest.raises(TransportError):
            asyncio.run(at.plan_targets(state, time_range="24h", oql=None))

    def test_scheduled_sweep_records_the_outage_instead_of_a_clean_zero(
        self, at_settings: Settings
    ) -> None:
        """The scheduler swallows planning failures by design (it must not die),
        so the persisted status is the ONLY place the blind window can show up."""
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _down_grid_es())
        launched = asyncio.run(at.start_config_sweep(state, started_by="scheduler"))
        status = at.get_status(state)
        assert launched == 0
        assert status.degraded is True
        assert status.active is False
        # ...and the slot is released, or the next cycle never runs.
        assert status.finished_at is not None


class TestDegradedMeansTheGridCouldNotBeRead:
    """The other half of the honesty contract: `degraded` must stay a signal
    about the GRID. A mark planted by a malformed query or an app-side crash on
    a healthy grid is a false alarm that trains the analyst to ignore the tile —
    the same failure as the false all-clear, pointed the other way."""

    def test_a_malformed_oql_sweep_is_a_400_and_leaves_the_grid_unaccused(
        self, at_client: TestClient
    ) -> None:
        """A typo'd filter is deterministic and query-class: it never reached
        the grid, so it says nothing about the grid's health."""
        resp = at_client.post("/api/v1/auto-triage", json={"range": "24h", "q": "this is (bad"})
        assert resp.status_code == 400
        assert resp.json()["detail"]["reason"] == "bad_oql"
        status = at_client.get("/api/v1/auto-triage").json()
        assert status["degraded"] is False
        assert status["grid_errors"] == []
        # the single-flight slot is released too, or the next sweep is refused
        assert status["active"] is False

    def test_a_non_grid_planning_crash_does_not_land_a_fresh_clean_batch(
        self, at_settings: Settings
    ) -> None:
        """Scheduled cycle, healthy grid, app-side failure after the backlog was
        read (a DB error in the coverage maps). Landing a finished-zero here
        would stamp a brand-new "Last batch · 0 investigated" over the previous
        cycle's real numbers — a fresh false all-clear for a cycle that crashed
        without looking at a single alert."""
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)
        status = at.get_status(state)
        # a real, completed previous cycle
        status.reset(active=False, total=5, skipped=1, severities=("critical", "high"))
        status.hunted = 4
        status.finished_at = "2026-08-13T01:00:00+00:00"

        async def _boom(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("database is locked")

        with patch.object(at, "_coverage_maps", _boom):
            launched = asyncio.run(at.start_config_sweep(state, started_by="scheduler"))

        assert launched == 0
        # The grid was fine — do not accuse it.
        assert status.degraded is False
        # The slot is released so the next cycle can run...
        assert status.active is False
        # ...but nothing was investigated and nothing may be claimed: the last
        # real batch stands, unreplaced by a fabricated fresh zero.
        assert (status.total, status.hunted, status.finished_at) == (
            5,
            4,
            "2026-08-13T01:00:00+00:00",
        )


# ---------------------------------------------------------------------------
# D4 (degraded-grid dogfood, 2026-08-14) — a refused sweep is not a completed one.
#
# The gap the sweep above left: ``_is_query_class`` bucketed every 4xx as the
# operator's fault, so a saturated grid's 429 was re-raised unlabelled, no
# grid_errors were stashed, and the tile printed "Last batch · 0 investigated"
# over a sweep that never read a single alert. Two classifiers for one question
# (this one and ``routes_alerts._es_api_error_http``) had drifted apart.
# ---------------------------------------------------------------------------


class TestASaturatedGridRefusesTheSweepRatherThanEmptyingIt:
    def test_a_refused_sweep_is_503_not_nothing_to_hunt(
        self, saturated_grid_client: TestClient
    ) -> None:
        """A 429 is the grid's story, not the query's: the same request works
        unchanged once the cluster is under its limits again."""
        resp = saturated_grid_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert resp.status_code == 503
        assert resp.json()["detail"]["reason"] == "grid_unavailable"

    def test_a_refused_sweep_is_not_recorded_as_a_finished_empty_batch(
        self, saturated_grid_client: TestClient
    ) -> None:
        """The durable half, and the one the analyst actually reads. The toast
        fades; the polled status is what the Auto-Investigate tile renders for
        the rest of the outage. It used to render "Last batch · 0 investigated"
        — a completed batch that found nothing, for a sweep that was refused."""
        saturated_grid_client.post("/api/v1/auto-triage", json={"range": "24h"})
        status = saturated_grid_client.get("/api/v1/auto-triage").json()
        assert status["degraded"] is True
        # ...naming the queries it could not read, never the exception text
        # (which carries the grid's host:port).
        assert status["grid_errors"] == [
            "severity critical",
            "severity high",
            "alerts with no severity",
        ]
        # the slot is released and the batch claims nothing
        assert status["active"] is False
        assert (status["total"], status["hunted"], status["failed"]) == (0, 0, 0)

    def test_plan_targets_marks_a_saturated_grid_degraded(self, at_settings: Settings) -> None:
        """Unit-level: fetch_groups raising 429 for every severity leaves the
        planner's mark behind before the exception propagates."""
        from elasticsearch import ApiError
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _saturated_grid_es())
        with pytest.raises(ApiError):
            asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        status = at.get_status(state)
        assert status.degraded is True
        assert status.grid_errors == [
            "severity critical",
            "severity high",
            "alerts with no severity",
        ]

    def test_scheduled_sweep_records_the_saturation_instead_of_a_clean_zero(
        self, at_settings: Settings
    ) -> None:
        """The scheduler swallows planning failures by design, so a 429 cycle
        that leaves no mark is invisible — and the tile keeps the last clean
        batch on screen while every cycle in the outage reads nothing."""
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _saturated_grid_es())
        launched = asyncio.run(at.start_config_sweep(state, started_by="scheduler"))
        status = at.get_status(state)
        assert launched == 0
        assert status.degraded is True
        assert status.active is False
        assert status.finished_at is not None

    @pytest.mark.parametrize("status_code", [400, 403, 404, 408, 422, 429, 500, 503])
    def test_the_query_class_split_matches_the_route_helper(self, status_code: int) -> None:
        """The drift guard, which is the actual defect here — 429 was only the
        symptom. Two independent classifiers answer one question ("is this the
        query's fault or the grid's?") on two paths through the same failure, and
        when the routes learned about 429 the planner did not. Pin them to each
        other so the next status code cannot be taught to one alone: whatever
        ``_es_api_error_http`` maps to 400 is exactly what the planner may
        re-raise unlabelled, and everything else must earn a degraded mark.

        The pin is symmetric on purpose, and it has already done its job once:
        408 was taught to the route first (batch G, task #97) and this test went
        red until the planner followed. That pairing is what keeps the outcome
        coherent — a route that files a timeout as the grid's while the planner
        files it as the analyst's produces a 503 with no degraded mark behind
        it."""
        from elastic_transport import ApiResponseMeta, HttpHeaders
        from elasticsearch import ApiError
        from soc_ai.api.webui.routes_alerts import _es_api_error_http
        from soc_ai.webui import autotriage as at

        meta = ApiResponseMeta(status_code, "HTTP/1.1", HttpHeaders(), 0.0, None)
        exc = ApiError("boom", meta=meta, body={})
        route_says_bad_query = _es_api_error_http(exc).status_code == 400
        assert at._is_query_class(exc) is route_says_bad_query

    @pytest.mark.parametrize("status_code", [400, 403, 404, 408, 409, 422, 429, 500, 502, 503, 504])
    def test_the_agent_toolset_tells_the_same_story(self, status_code: int) -> None:
        """There is a THIRD classifier, and it is the one the model reads.

        ``toolset._is_grid_unavailable`` decides whether a failed tool call comes
        back to the model as a query it can fix or as ``grid_unavailable`` — the
        stamp the hunt runner counts to stop a blind hunt landing as a clean
        sweep. Same question, third answer, and until now nothing held it to the
        other two, so the drift D4 is about could re-open here on any status code
        somebody teaches to one file.

        This guard lives in the planner's test file, next to the pin it extends,
        because the three only matter as a set: the harm is not any one of them
        being wrong, it is two of them disagreeing about the same outage.

        408 is IN the list. It was the one status the three split on when this
        guard was written — the toolset called it the grid, the other two called
        it the query — and it was excluded here with a red-on-arrival note
        recording the gap. Task #97 closed it in the toolset's favour, so the
        exclusion went with the note."""
        from elastic_transport import ApiResponseMeta, HttpHeaders
        from elasticsearch import ApiError
        from soc_ai.agent.toolset import _is_grid_unavailable
        from soc_ai.api.webui.routes_alerts import _es_api_error_http

        meta = ApiResponseMeta(status_code, "HTTP/1.1", HttpHeaders(), 0.0, None)
        exc = ApiError("boom", meta=meta, body={})
        route_says_bad_query = _es_api_error_http(exc).status_code == 400
        assert _is_grid_unavailable(exc) is not route_says_bad_query

    def test_a_timed_out_sweep_leaves_the_same_mark_a_saturated_one_does(
        self, at_settings: Settings
    ) -> None:
        """The durable half of task #97, and the reason the classifier split
        mattered rather than being a wording argument.

        A 408 in front of Elasticsearch is a proxy giving up under load — 429's
        outage with a different number on it. Filed as the analyst's bad query it
        was re-raised unlabelled, so the sweep that read nothing left no mark and
        the tile kept rendering the last clean batch through the whole blind
        window. The status is what the analyst reads; the toast is not.

        Twin of ``test_plan_targets_marks_a_saturated_grid_degraded`` above, and
        deliberately a behavioural assertion rather than a call to
        ``_is_query_class``: the classifier is the mechanism, the missing mark is
        the defect."""
        from elasticsearch import ApiError
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _timed_out_grid_es())
        with pytest.raises(ApiError):
            asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        status = at.get_status(state)
        assert status.degraded is True
        assert status.grid_errors == [
            "severity critical",
            "severity high",
            "alerts with no severity",
        ]


class TestASelectionDoesNotEraseWhatTheSweepLearned:
    """A selected-id run reads nothing off the grid, so it cannot report the
    grid healthy.

    ``plan_targets_for_ids`` used to clear ``grid_errors`` unconditionally, on
    the reasoning that a selection can never be blind the way a severity sweep
    can. True, and beside the point: an empty ``grid_errors`` is not "this run
    was not blind", it is the claim "the grid is readable", and this path never
    learns that. Mid-outage the sequence is one click apart — a refused sweep
    lands the degraded mark, the analyst ticks two rows on the (stale) alerts
    list and hits Bulk Investigate, and the tile goes back to "Last batch · 2
    investigated" while every search is still answering 429.

    The one thing this path DOES learn is :func:`_resolve_rule_names`: one real
    query, best-effort, whose answer says whether the grid is talking. Clearing
    on the strength of that is earned; clearing regardless is not.
    """

    def test_a_selection_during_the_outage_keeps_the_degraded_mark(
        self, saturated_grid_client: TestClient
    ) -> None:
        """The dogfood sequence, one click further on: refused sweep, then Bulk
        Investigate over a selection while the grid still refuses everything."""
        saturated_grid_client.post("/api/v1/auto-triage", json={"range": "24h"})
        assert saturated_grid_client.get("/api/v1/auto-triage").json()["degraded"] is True

        # The selection is still honoured: degrade the claim, not the screen.
        resp = saturated_grid_client.post("/api/v1/auto-triage", json={"alert_ids": ["e1", "e2"]})
        assert resp.status_code == 200

        status = saturated_grid_client.get("/api/v1/auto-triage").json()
        assert status["degraded"] is True
        assert status["grid_errors"] == [
            "severity critical",
            "severity high",
            "alerts with no severity",
        ]

    def test_plan_targets_for_ids_keeps_a_mark_it_could_not_disprove(
        self, at_settings: Settings
    ) -> None:
        """Unit-level: the rule-name lookup is refused, so this run learned
        nothing about the grid and the standing mark stands."""
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _saturated_grid_es())
        at.get_status(state).grid_errors = ["severity critical"]

        targets, _skipped = asyncio.run(at.plan_targets_for_ids(state, alert_ids=["e1", "e2"]))
        assert [t.alert_es_id for t in targets] == ["e1", "e2"]  # the batch still runs
        assert at.get_status(state).grid_errors == ["severity critical"]

    def test_a_selection_on_a_recovered_grid_clears_the_mark(self, at_settings: Settings) -> None:
        """The over-correction control, and the reason this is keyed off a real
        answer rather than off the path taken: once the grid replies, the mark
        goes. A degraded note nothing can clear is a note analysts learn to
        ignore, which is the same defect as the false all-clear aimed the other
        way."""
        from soc_ai.webui import autotriage as at

        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)
        at.get_status(state).grid_errors = ["severity critical"]

        asyncio.run(at.plan_targets_for_ids(state, alert_ids=["e1", "e2"]))
        assert at.get_status(state).grid_errors == []

    def test_an_empty_selection_asserts_nothing_either(self, at_settings: Settings) -> None:
        """No ids means no query was sent, so there is no news about the grid
        and nothing to overwrite the last run's finding with."""
        from soc_ai.webui import autotriage as at

        state = _FakeState(at_settings, _saturated_grid_es())
        at.get_status(state).grid_errors = ["severity critical"]

        targets, skipped = asyncio.run(at.plan_targets_for_ids(state, alert_ids=["", ""]))
        assert (targets, skipped) == ([], 0)
        assert at.get_status(state).grid_errors == ["severity critical"]


def _seed_failed_run(
    settings: Settings,
    alert_es_id: str,
    *,
    minutes_ago: float,
    kind: str = "error",
    rule_name: str = "ET SCAN thing",
) -> str:
    """Seed one finished run of ``alert_es_id``, backdated relative to now.

    ``kind`` is ``error``, ``fallback``, ``cancelled``, ``interrupted`` or
    ``verdict`` (a real false positive). The endpoints are TEST-NET, so the run
    never covers the 10.0.0.x pair of the fake events by inheritance.
    """

    async def _go() -> str:
        engine = make_engine(settings)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            inv = await inv_svc.create(
                db,
                alert_es_id=alert_es_id,
                started_by="auto-triage:scheduler",
                rule_name=rule_name,
                src_ip="192.0.2.41",
                dest_ip="192.0.2.1",
            )
            if kind == "fallback":
                await inv_svc.finalize(
                    db,
                    inv.id,
                    status="complete",
                    verdict="needs_more_info",
                    confidence=0.3,
                    rationale="Synthesis failed.",
                    report={
                        "verdict": "needs_more_info",
                        "confidence": 0.3,
                        "resolution": {"provenance": PIPELINE_FALLBACK_PROVENANCE},
                    },
                )
            elif kind == "verdict":
                await inv_svc.finalize(
                    db, inv.id, status="complete", verdict="false_positive", confidence=0.9
                )
            else:
                await inv_svc.finalize(db, inv.id, status=kind)
        await engine.dispose()
        return inv.id

    inv_id = asyncio.run(_go())
    _age_run(settings, inv_id, minutes_ago=minutes_ago)
    return inv_id


def _age_run(settings: Settings, inv_id: str, *, minutes_ago: float) -> None:
    """Move a run's created_at and finished_at to ``minutes_ago`` before now."""
    from datetime import timedelta

    from soc_ai.store.auth import utcnow
    from soc_ai.store.models import Investigation

    async def _go() -> None:
        engine = make_engine(settings)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            row = await db.get(Investigation, inv_id)
            assert row is not None
            at = utcnow() - timedelta(minutes=minutes_ago)
            row.created_at = at - timedelta(seconds=30)
            row.finished_at = at
            await db.commit()
        await engine.dispose()

    asyncio.run(_go())


def _test_net_hit(es_id: str, src: str) -> dict[str, Any]:
    """One ET SCAN thing event on a TEST-NET pair of its own."""
    return {
        "_id": es_id,
        "_source": {
            "@timestamp": "2026-06-12T06:41:00.000Z",
            "source": {"ip": src, "port": 51515},
            "destination": {"ip": "192.0.2.1", "port": 443},
            "event": {"severity_label": "high"},
            "host": {"name": "sensor1"},
        },
    }


class TestRetryBudget:
    """A failed alert waits before its next automatic run.

    A failed run stays re-huntable (blocks_rehunt). On 2026-10-27 that let the
    scheduler run two alerts 109 times each in 11 hours. The planner now reads
    the failed runs of each alert and holds a failed alert back: 15 minutes,
    then 30 minutes, then 6 hours past auto_triage_retry_limit.
    """

    @staticmethod
    def _plan(
        settings: Settings,
        events_resp: dict[str, Any] = EVENTS_ES_RESPONSE,
        state: Any = None,
    ) -> tuple[Any, list[Any], int]:
        from soc_ai.webui import autotriage as at

        if state is None:
            es = AsyncMock()
            es.search.side_effect = _make_es_side_effect(events_resp=events_resp)
            state = _FakeState(settings, es)
        targets, skipped, _acks = asyncio.run(at.plan_targets(state, time_range="24h", oql=None))
        return state, targets, skipped

    @staticmethod
    def _reasons(state: Any) -> dict[str, int]:
        from soc_ai.webui import autotriage as at

        return at.get_status(state).skipped_reasons

    def test_a_fresh_fallback_waits_before_its_retry(self, at_settings: Settings) -> None:
        _seed_failed_run(at_settings, "ev1", minutes_ago=0, kind="fallback")
        state, targets, skipped = self._plan(at_settings)
        assert targets == []
        assert skipped == 1
        assert self._reasons(state) == {"retry_wait": 1}

    def test_an_alert_out_of_retries_is_skipped(self, at_settings: Settings) -> None:
        for minutes in (240, 180, 120):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="fallback")
        state, targets, skipped = self._plan(at_settings)
        assert targets == []
        assert skipped == 1
        assert self._reasons(state) == {"retry_limit": 1}

    def test_an_alert_at_the_limit_runs_again_after_six_hours(self, at_settings: Settings) -> None:
        for minutes in (500, 420, 365):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="error")
        state, targets, skipped = self._plan(at_settings)
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert skipped == 0
        assert self._reasons(state) == {}

    def test_a_real_verdict_resets_the_retry_count(self, at_settings: Settings) -> None:
        for minutes in (190, 185, 180):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="fallback")
        _seed_failed_run(at_settings, "ev1", minutes_ago=120, kind="verdict")
        error = _seed_failed_run(at_settings, "ev1", minutes_ago=10, kind="error")
        state, targets, _skipped = self._plan(at_settings)
        assert targets == []
        assert self._reasons(state) == {"retry_wait": 1}

        _age_run(at_settings, error, minutes_ago=16)
        state, targets, _skipped = self._plan(at_settings, state=state)
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert self._reasons(state) == {}

    def test_cancelled_and_interrupted_runs_cost_no_retry(self, at_settings: Settings) -> None:
        for _ in range(4):
            _seed_failed_run(at_settings, "ev1", minutes_ago=60, kind="cancelled")
        _seed_failed_run(at_settings, "ev1", minutes_ago=60, kind="interrupted")
        state, targets, _skipped = self._plan(at_settings)
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert self._reasons(state) == {}

    def test_a_pair_verdict_still_covers_a_failed_alert(self, at_settings: Settings) -> None:
        _seed_investigation(
            at_settings,
            rule_name="ET SCAN thing",
            alert_es_id="other-ev",
            src_ip="10.0.0.41",
            dest_ip="10.0.0.1",
        )
        for minutes in (30, 20, 10):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="fallback")
        state, targets, skipped = self._plan(at_settings)
        assert targets == []
        assert skipped == 1
        assert self._reasons(state) == {"inherited": 1}

    def test_an_explicit_selection_runs_an_alert_out_of_retries(
        self, at_settings: Settings
    ) -> None:
        from soc_ai.webui import autotriage as at

        for minutes in (30, 20, 10):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="fallback")
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)
        targets, skipped = asyncio.run(at.plan_targets_for_ids(state, alert_ids=["ev1"]))
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert skipped == 0

    def test_a_heal_gives_the_retries_back(self, at_settings: Settings) -> None:
        from datetime import UTC, datetime, timedelta

        from soc_ai.webui import autotriage as at

        for minutes in (130, 125, 120):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="error")
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect()
        state = _FakeState(at_settings, es)
        _state, targets, _skipped = self._plan(at_settings, state=state)
        assert targets == []

        at.get_status(state).health.forgiven["ev1"] = datetime.now(UTC) - timedelta(minutes=1)
        _state, targets, _skipped = self._plan(at_settings, state=state)
        assert [t.alert_es_id for t in targets] == ["ev1"]
        assert self._reasons(state) == {}

    def test_the_probe_is_planned_first(self, at_settings: Settings) -> None:
        from datetime import UTC, datetime, timedelta

        from soc_ai.webui import autotriage as at

        for minutes in (150, 140, 120):
            _seed_failed_run(at_settings, "ev1", minutes_ago=minutes, kind="fallback")
        events = _events_response(
            [_test_net_hit("ev-new", "192.0.2.50"), EVENTS_ES_RESPONSE["hits"]["hits"][0]]
        )
        es = AsyncMock()
        es.search.side_effect = _make_es_side_effect(events_resp=events)
        state = _FakeState(at_settings, es)
        health = at.get_status(state).health
        t0 = datetime.now(UTC) - timedelta(minutes=120)
        for i, alert in enumerate(["ev1", "o1", "o2", "o3", "o4"]):
            health.record_failure(alert, "synth_first_round1", "ModelHTTPError", at=t0)
            health.record_verdict(f"between{i}", at=t0)
        assert health.newest_alarm() is not None

        _state, targets, _skipped = self._plan(at_settings, state=state)
        assert [t.alert_es_id for t in targets] == ["ev1", "ev-new"]
        assert "retry_limit" not in self._reasons(state)

        _state, targets, _skipped = self._plan(at_settings, state=state)
        assert [t.alert_es_id for t in targets] == ["ev-new"]
        assert self._reasons(state) == {"retry_limit": 1}

    def test_a_fresh_alert_runs_before_a_retry(self, at_settings: Settings) -> None:
        _seed_failed_run(at_settings, "ev-retry", minutes_ago=20, kind="error")
        events = _events_response(
            [_test_net_hit("ev-retry", "192.0.2.60"), _test_net_hit("ev-fresh", "192.0.2.61")]
        )
        _state, targets, skipped = self._plan(at_settings, events_resp=events)
        assert [t.alert_es_id for t in targets] == ["ev-fresh", "ev-retry"]
        assert skipped == 0


# The 2026-10-27 failure: the gateway refused the schema, and the orchestrator
# landed a pipeline fallback behind a typed error event.
SYNTH_ERROR: dict[str, Any] = {
    "phase": "synth_first_round1",
    "round": 1,
    "type": "ModelHTTPError",
    "message": "The gateway refused the response schema.",
}
SYNTH_ERROR_SHAPE = ("synth_first_round1", "ModelHTTPError")
FALLBACK_REPORT: dict[str, Any] = {
    "verdict": "needs_more_info",
    "confidence": 0.3,
    "summary": "Synthesis failed.",
    "resolution": {"provenance": PIPELINE_FALLBACK_PROVENANCE},
}


async def _fallback_investigate(
    alert_id: str,
    *,
    ctx: Any,
    focus_hint: str | None = None,
    deep: bool = False,
    allow_so_writes: bool = True,
    focus_origin: str = "rerun",
    subject: Any = None,
) -> AsyncIterator[StepEvent]:
    sid = "fallback-sid"
    yield StepEvent(
        kind="session_start", session_id=sid, sequence=1, payload={"alert_id": alert_id}
    )
    yield StepEvent(kind="error", session_id=sid, sequence=2, payload=dict(SYNTH_ERROR))
    yield StepEvent(kind="triage_report", session_id=sid, sequence=3, payload=dict(FALLBACK_REPORT))
    yield StepEvent(kind="done", session_id=sid, sequence=4, payload={})


def _health_targets(n: int, prefix: str = "fail") -> list[Any]:
    from soc_ai.webui.autotriage import Target

    return [
        Target(
            alert_es_id=f"{prefix}{i}",
            rule_name="ET HEALTH rule",
            src_ip=f"192.0.2.{10 + i}",
            dst_ip="192.0.2.1",
        )
        for i in range(n)
    ]


@contextlib.contextmanager
def _worker_app(settings: Settings, fake_es: AsyncMock, investigate: Any) -> Iterator[Any]:
    """A started app whose runs drain ``investigate``. Yields (app, client)."""
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.api.runner.investigate", investigate),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield app, client


def _runs_of(settings: Settings, alert_es_id: str) -> list[tuple[Any, list[Any]]]:
    """Every run of one alert with its events, oldest first."""
    from soc_ai.store.models import Investigation
    from sqlalchemy import select

    async def _go() -> list[tuple[Any, list[Any]]]:
        engine = make_engine(settings)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            ids = (
                await db.scalars(
                    select(Investigation.id)
                    .where(Investigation.alert_es_id == alert_es_id)
                    .order_by(Investigation.created_at, Investigation.id)
                )
            ).all()
            out = []
            for inv_id in ids:
                found = await inv_svc.get_with_events(db, inv_id)
                assert found is not None
                out.append(found)
        await engine.dispose()
        return out

    return asyncio.run(_go())


class TestAutoInvestigateHealth:
    """The worker, the scheduler, the status and the bell of the retry budget.

    On 2026-10-27 the gateway refused the triage schema for 11 hours. The
    scheduler ran two alerts 109 times each, and no surface named the fault.
    """

    def test_the_retry_limit_is_a_live_bounded_setting(self) -> None:
        from soc_ai.store import config_overrides as cfg

        spec = cfg.WHITELIST_BY_KEY["auto_triage_retry_limit"]
        assert spec.hot is True
        assert spec.type == "int"
        assert spec.min_value == 0
        assert spec.max_value == 10
        assert spec.section == "Triage automation"
        assert spec.day1 is False
        assert Settings.model_fields["auto_triage_retry_limit"].default == 2
        with pytest.raises(ValueError):
            cfg.coerce("auto_triage_retry_limit", "11")
        assert cfg.coerce("auto_triage_retry_limit", "0") == 0

    def test_the_scheduler_stops_when_the_pause_opens(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        from soc_ai.webui import autotriage as at

        with _worker_app(at_settings, fake_es, _fallback_investigate) as (app, _client):
            status = at.get_status(app.state)
            status.reset(active=True, total=8, skipped=0)
            asyncio.run(
                asyncio.wait_for(
                    at.run_auto_triage(
                        app.state,
                        targets=_health_targets(8),
                        started_by="auto-triage:scheduler",
                        stop_on_pause=True,
                    ),
                    timeout=30,
                )
            )
            assert status.failed == 5
            assert status.hunted == 0
            assert status.active is False
            assert status.health.is_paused()
            assert status.health.status_fields()["alarm_error"] == (
                "ModelHTTPError in synth_first_round1"
            )
        assert _count_investigations(at_settings) == 5

    def test_a_press_runs_every_alert_during_a_pause(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        from soc_ai.webui import autotriage as at

        with _worker_app(at_settings, fake_es, _fallback_investigate) as (app, _client):
            status = at.get_status(app.state)
            status.reset(active=True, total=8, skipped=0)
            asyncio.run(
                asyncio.wait_for(
                    at.run_auto_triage(
                        app.state,
                        targets=_health_targets(8),
                        started_by="auto-triage:admin",
                        requested_class="standard",
                    ),
                    timeout=30,
                )
            )
            assert status.failed == 8
            assert status.health.is_paused()
            assert status.health.streak == 8
        assert _count_investigations(at_settings) == 8

    async def test_a_paused_scheduler_plans_nothing(self) -> None:
        import types
        from datetime import UTC, datetime, timedelta

        from soc_ai.webui import autotriage as at

        state = types.SimpleNamespace(
            settings=types.SimpleNamespace(auto_triage_min_severity="high")
        )
        status = at.get_status(state)
        now = datetime.now(UTC)
        status.health.pause_since = now - timedelta(minutes=5)
        status.health.paused_until = now + timedelta(minutes=10)
        before = (now - timedelta(minutes=6)).isoformat()
        status.finished_at = before

        planned: list[bool] = []

        async def _boom(*a: Any, **k: Any) -> Any:
            # start_config_sweep swallows a planning error, so the flag is
            # what proves the planner never ran.
            planned.append(True)
            raise AssertionError("plan_targets ran during the pause")

        with patch("soc_ai.webui.autotriage.plan_targets", _boom):
            assert await at.start_config_sweep(state, started_by="auto-triage:scheduler") == 0
        assert planned == []
        assert status.active is False
        assert status.finished_at == before

    def test_a_stray_cancel_fails_one_target_and_the_run_goes_on(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        from soc_ai.webui import autotriage as at

        async def _cancel_then_succeed(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            if alert_id == "stray0":
                yield StepEvent(
                    kind="session_start", session_id="s", sequence=1, payload={"alert_id": alert_id}
                )
                raise asyncio.CancelledError
            async for ev in _fake_investigate_success(alert_id, ctx=ctx):
                yield ev

        with _worker_app(at_settings, fake_es, _cancel_then_succeed) as (app, _client):
            status = at.get_status(app.state)
            status.reset(active=True, total=2, skipped=0)
            asyncio.run(
                asyncio.wait_for(
                    at.run_auto_triage(
                        app.state,
                        targets=_health_targets(2, prefix="stray"),
                        started_by="auto-triage:scheduler",
                        stop_on_pause=True,
                    ),
                    timeout=30,
                )
            )
            assert status.failed == 1
            assert status.hunted == 1
            assert status.active is False
            assert status.health.failed_class["stray0"][0] == "timeout"
            assert "stray1" not in status.health.failed_class
            assert status.health.streak == 0
        [(row, events)] = _runs_of(at_settings, "stray0")
        assert row.status == "error"
        phases = [e.payload.get("phase") for e in events if e.kind == "error"]
        assert phases == ["run_cancelled"]

    def test_a_shutdown_cancel_still_stops_the_worker(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        from soc_ai.webui import autotriage as at

        started = asyncio.Event()
        ran: list[str] = []

        async def _hang(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            ran.append(alert_id)
            yield StepEvent(
                kind="session_start", session_id="s", sequence=1, payload={"alert_id": alert_id}
            )
            started.set()
            await asyncio.sleep(3600)
            yield StepEvent(kind="done", session_id="s", sequence=2, payload={})

        with _worker_app(at_settings, fake_es, _hang) as (app, _client):
            status = at.get_status(app.state)
            status.reset(active=True, total=2, skipped=0)

            async def _drive() -> asyncio.Task[None]:
                task = asyncio.create_task(
                    at.run_auto_triage(
                        app.state,
                        targets=_health_targets(2, prefix="shut"),
                        started_by="auto-triage:scheduler",
                        stop_on_pause=True,
                    )
                )
                await asyncio.wait_for(started.wait(), timeout=10)
                task.cancel()
                # Bounded: a worker that swallows the cancel goes on to shut1
                # and sleeps for an hour. The timeout cancels shut1, the last
                # target, so the worker returns and the raises check fails at
                # once. soc-ai has no pytest-timeout to stop a hang.
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=10)
                return task

            task = asyncio.run(_drive())
            assert task.cancelled()
            assert ran == ["shut0"]
            assert status.active is False
            assert status.health.streak == 0
            assert status.failed == 0
        assert len(_runs_of(at_settings, "shut1")) == 0

    def test_a_rerun_verdict_ends_the_pause(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        from datetime import UTC, datetime, timedelta

        from soc_ai.agent.context import HuntSubject
        from soc_ai.api.deps import ctx_from_state
        from soc_ai.api.runner import run_recorded
        from soc_ai.webui import autotriage as at

        def _open_pause(health: Any) -> None:
            now = datetime.now(UTC)
            health.pause_since = now - timedelta(minutes=5)
            health.paused_until = now + timedelta(minutes=10)
            health.streak = 5

        async def _drain(
            state: Any, alert_id: str, started_by: str, subject: HuntSubject | None = None
        ) -> None:
            ctx = ctx_from_state(state)
            async for _name, _data in run_recorded(
                state, ctx=ctx, alert_id=alert_id, started_by=started_by, subject=subject
            ):
                pass

        with _worker_app(at_settings, fake_es, _fallback_investigate) as (app, _client):
            health = at.get_status(app.state).health
            _open_pause(health)
            asyncio.run(_drain(app.state, "rr-fallback", "admin"))
            assert health.is_paused()

        with _worker_app(at_settings, fake_es, _fake_investigate_success) as (app, _client):
            health = at.get_status(app.state).health
            _open_pause(health)
            asyncio.run(_drain(app.state, "rr-backtest", inv_svc.BACKTEST_ACTOR))
            assert health.is_paused()
            # A hunt-subject run anchors on a document id of the hunt. Its
            # verdict is about the hunt, so it ends no pause and heals no
            # alert. The anchor id failed here, so a missing guard shows twice.
            health.record_failure("rr-subject", *SYNTH_ERROR_SHAPE)
            subject = HuntSubject(
                hunt_id="01HUNTSUBJECT0000000000000", objective="read the example hosts"
            )
            asyncio.run(_drain(app.state, "rr-subject", "admin", subject))
            assert health.is_paused()
            assert "rr-subject" in health.failed_class
            asyncio.run(_drain(app.state, "rr-verdict", "admin"))
            assert not health.is_paused()
            assert health.pause_since is None
            assert health.streak == 0

    def test_a_stream_crash_names_its_phase(
        self, at_settings: Settings, fake_es: AsyncMock
    ) -> None:
        from soc_ai.webui import autotriage as at

        async def _crash(
            alert_id: str,
            *,
            ctx: Any,
            focus_hint: str | None = None,
            deep: bool = False,
            allow_so_writes: bool = True,
            focus_origin: str = "rerun",
            subject: Any = None,
        ) -> AsyncIterator[StepEvent]:
            yield StepEvent(
                kind="session_start", session_id="s", sequence=1, payload={"alert_id": alert_id}
            )
            raise RuntimeError("the stream broke")

        with _worker_app(at_settings, fake_es, _crash) as (app, _client):
            status = at.get_status(app.state)
            status.reset(active=True, total=1, skipped=0)
            asyncio.run(
                at.run_auto_triage(
                    app.state, targets=_health_targets(1, prefix="crash"), started_by="t"
                )
            )
            assert status.failed == 1
            assert status.health.failed_class["crash0"][0] == "RuntimeError in stream_crashed"

    def test_the_status_names_the_pause_and_the_alarm(self, at_client: TestClient) -> None:
        from datetime import UTC, datetime, timedelta

        from soc_ai.webui import autotriage as at

        data = at_client.get("/api/v1/auto-triage").json()
        assert data["paused_until"] is None
        assert data["pause_ends"] is None
        assert data["failed_in_a_row"] == 0
        assert data["alarm_error"] is None
        assert data["alarm_failures"] == 0

        health = at.get_status(at_client.app.state).health  # type: ignore[attr-defined]
        at_time = datetime.now(UTC) - timedelta(minutes=1)
        for i in range(5):
            health.record_failure(f"st{i}", "synth_first_round1", "ModelHTTPError", at=at_time)
        data = at_client.get("/api/v1/auto-triage").json()
        assert data["paused_until"] == (at_time + timedelta(minutes=15)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        assert data["pause_ends"] == data["paused_until"]
        assert data["failed_in_a_row"] == 5
        assert data["alarm_error"] == "ModelHTTPError in synth_first_round1"
        assert data["alarm_failures"] == 5

    def test_a_band_press_names_the_alerts_that_wait(
        self, at_client: TestClient, at_settings: Settings
    ) -> None:
        _seed_failed_run(at_settings, "ev1", minutes_ago=0, kind="fallback")
        resp = at_client.post("/api/v1/auto-triage", json={})
        assert resp.status_code == 200
        data = resp.json()
        assert data["note"] == "1 failed alert waits to retry"
        assert data["skipped_reasons"] == {"retry_wait": 1}

    def test_the_bell_shows_one_row_for_the_alarm(self, at_client: TestClient) -> None:
        from datetime import UTC, datetime, timedelta

        from soc_ai.webui import autotriage as at
        from soc_ai.webui import autotriage_health as ah

        def _rows() -> list[dict[str, Any]]:
            resp = at_client.get("/api/v1/notifications", params={"limit": 50})
            assert resp.status_code == 200
            return [r for r in resp.json() if r["id"].startswith("auto-triage-failing")]

        error = "ModelHTTPError in synth_first_round1"
        assert _rows() == []
        health = at.get_status(at_client.app.state).health  # type: ignore[attr-defined]
        t0 = datetime.now(UTC) - timedelta(minutes=30)
        for i in range(5):
            at_time = t0 + timedelta(minutes=i)
            health.record_failure(f"b{i}", *SYNTH_ERROR_SHAPE, at=at_time)
            health.record_verdict(f"ok{i}", at=at_time + timedelta(seconds=30))
        [row] = _rows()
        assert row["tone"] == "danger"
        assert row["title"] == ah.alarm_text(5, error)
        assert row["href"] == "/investigations?verdict=pipeline_error&errors=live"
        first_id = row["id"]

        health.record_failure("b5", *SYNTH_ERROR_SHAPE, at=t0 + timedelta(minutes=10))
        [row] = _rows()
        assert row["id"] == first_id
        assert row["title"] == ah.alarm_text(6, error)

        for i in range(5):
            health.record_failure(f"b{i}", *SYNTH_ERROR_SHAPE, at=t0 + timedelta(minutes=11 + i))
        # b5 and these five failed with no verdict between them: six in a row.
        assert health.paused_until is not None
        assert health.streak == 6
        [row] = _rows()
        assert row["id"] == first_id
        assert row["title"] == ah.pause_text(health.paused_until, 6, error)

        health.record_verdict("b2")
        assert _rows() == []

    def test_the_bell_shows_a_fallback_as_a_failed_triage(
        self, at_client: TestClient, at_settings: Settings
    ) -> None:
        def _rows() -> dict[str, dict[str, Any]]:
            resp = at_client.get("/api/v1/notifications", params={"limit": 50})
            assert resp.status_code == 200
            return {r["id"]: r for r in resp.json()}

        fallback = _seed_failed_run(
            at_settings, "ev-fb", minutes_ago=5, kind="fallback", rule_name="ET FALLBACK rule"
        )
        verdict = _seed_failed_run(
            at_settings, "ev-fp", minutes_ago=4, kind="verdict", rule_name="ET VERDICT rule"
        )
        rows = _rows()
        row = rows[f"inv-failed:{fallback}"]
        assert row["tone"] == "danger"
        assert row["title"] == "Triage failed: ET FALLBACK rule"
        assert row["href"] == f"/investigation/{fallback}"
        assert f"inv-done:{fallback}" not in rows
        assert rows[f"inv-done:{verdict}"]["title"] == "Verdict false_positive: ET VERDICT rule"

        resp = at_client.post(f"/api/v1/investigations/{fallback}/dismiss-error")
        assert resp.status_code == 200
        rows = _rows()
        assert f"inv-failed:{fallback}" not in rows
        assert f"inv-done:{fallback}" not in rows
        assert f"inv-done:{verdict}" in rows

    def test_dismissed_fallbacks_leave_room_for_an_older_verdict(
        self, at_client: TestClient, at_settings: Settings
    ) -> None:
        # The completed-runs query has a cap of 20 at the default limit. The
        # dismissed fallbacks are newer than the verdict, so a Python filter
        # after the LIMIT gives back a page with no row at all.
        verdict = _seed_failed_run(
            at_settings, "ev-fp", minutes_ago=30, kind="verdict", rule_name="ET VERDICT rule"
        )
        fallbacks = [
            _seed_failed_run(
                at_settings,
                f"ev-fb{i}",
                minutes_ago=1 + i,
                kind="fallback",
                rule_name="ET FALLBACK rule",
            )
            for i in range(21)
        ]
        for fb in fallbacks:
            resp = at_client.post(f"/api/v1/investigations/{fb}/dismiss-error")
            assert resp.status_code == 200
        resp = at_client.get("/api/v1/notifications")
        assert resp.status_code == 200
        rows = {r["id"]: r for r in resp.json()}
        assert rows[f"inv-done:{verdict}"]["title"] == "Verdict false_positive: ET VERDICT rule"
        assert not [fb for fb in fallbacks if f"inv-failed:{fb}" in rows]
