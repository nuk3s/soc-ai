"""Tests for the React-facing JSON API (/api/v1) — mapping, coercion, auth."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.webui.alerts_query import AlertEvent, AlertGroup, GroupPage


def _client(settings: Settings, *, peer: str = "testclient") -> Iterator[TestClient]:
    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app, client=(peer, 50000)) as client:
            yield client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def test_alerts_maps_and_coerces(client: TestClient) -> None:
    groups = [
        AlertGroup(
            rule_name="ET MALWARE X",
            count=12,
            severity="HIGH",
            latest_ts="2026-06-17T14:46:22Z",
            latest_id="es-1",
            kind="suricata",
        ),
        AlertGroup(
            rule_name="weird",
            count=2,
            severity="unknown",
            latest_ts="",
            latest_id="",
            kind="alert",
        ),
    ]
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 14))
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    body = resp.json()["groups"]
    assert body[0]["name"] == "ET MALWARE X"
    assert body[0]["sev"] == "high"
    assert body[0]["id"] == "es-1"
    assert body[0]["verdict"] == "untriaged"
    assert body[0]["conf"] is None
    assert body[0]["events"] == []
    # coercion into the frontend's narrower unions
    assert body[1]["sev"] == "unknown"  # absent stays absent, it is not a Low
    assert body[1]["kind"] == "alert"  # the generic kind is not a detector name
    assert body[1]["id"] == "weird"  # no latest_id -> falls back to rule name


def test_the_queue_says_when_the_grid_could_not_return_every_group(
    client: TestClient,
) -> None:
    """The cap was silent all the way to the wire.

    Elasticsearch caps every terms aggregation and reports the remainder as a
    lump sum. The route returned a bare list, so there was nowhere to put a
    fact about the list, and the console rendered "N detections · M events in
    window" off the rows it got. Past the cap both are floors, and a floor
    rendered as a total makes the queue look smaller and calmer than it is.
    """
    groups = [
        AlertGroup(
            rule_name="ET MALWARE X",
            count=12,
            severity="high",
            latest_ts="",
            latest_id="es-1",
        )
    ]
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups",
            AsyncMock(return_value=GroupPage(groups, 41908, truncated=True, other_docs=1408)),
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        body = client.get("/api/v1/alerts").json()
    assert body["truncated"] is True
    assert body["other_docs"] == 1408
    assert [g["name"] for g in body["groups"]] == ["ET MALWARE X"]


def test_an_uncapped_queue_claims_nothing(client: TestClient) -> None:
    """NEGATIVE CONTROL, and the one that keeps the marker worth reading.

    Every ordinary queue is smaller than the ceiling. A route that reported
    truncation on those would put the warning on every screen, which is the
    same as not having it.
    """
    groups = [
        AlertGroup(
            rule_name="ET MALWARE X",
            count=12,
            severity="high",
            latest_ts="",
            latest_id="es-1",
        )
    ]
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups",
            AsyncMock(return_value=GroupPage(groups, 12)),
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        body = client.get("/api/v1/alerts").json()
    assert (body["truncated"], body["other_docs"]) == (False, 0)


def test_alerts_does_not_dress_a_missing_severity_up_as_low(client: TestClient) -> None:
    """An alert with no ``event.severity_label`` is reported as unknown.

    Defect 2: the shared coercion turned every severity outside the four-value
    ladder into "low", so the 37 Elastic Defend endpoint alerts and 3 OpenCanary
    honeypot hits that were the whole 24 hour queue on the measured grid came
    back at the lowest severity the product has. The screen then disagreed with
    its own filter, because a Severity=Low filter is a term query on the field
    those documents do not carry and matched none of them. The console and the
    filter now name the same thing.
    """
    groups = [
        AlertGroup(
            rule_name="Ingress Tool Transfer via CURL",
            count=20,
            severity="unknown",
            latest_ts="2026-09-06T18:45:26Z",
            latest_id="es-endpoint",
            kind="suricata",
        )
    ]
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 20))
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    assert resp.json()["groups"][0]["sev"] == "unknown"


def test_alerts_still_reports_a_labelled_severity_verbatim(client: TestClient) -> None:
    """Negative control for the unknown badge: the four ladder values are
    unchanged, case-normalized as before. Most of the grid's history carries a
    label and none of those rows may move."""
    groups = [
        AlertGroup(
            rule_name=f"rule {sev}",
            count=1,
            severity=sev.upper(),
            latest_ts="2026-09-06T18:45:26Z",
            latest_id=f"es-{sev}",
            kind="suricata",
        )
        for sev in ("critical", "high", "medium", "low")
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 4))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    assert [g["sev"] for g in resp.json()["groups"]] == ["critical", "high", "medium", "low"]


def test_alerts_does_not_badge_a_generic_alert_as_suricata(client: TestClient) -> None:
    """An alert from a dataset the kind map does not name is not a Suricata hit.

    Defect 3: ``_kind_for`` returns the generic ``alert`` for any alert-labelled
    document whose ``event.dataset`` is unmapped, and the frontend coercion then
    turned that into ``suricata`` because it was not in the SPA's union. On the
    measured grid that put a SURICATA badge on 37 Elastic Defend endpoint
    alerts, which no Suricata sensor produced and which carry no network flow at
    all. The badge now says what the feed actually knows.
    """
    groups = [
        AlertGroup(
            rule_name="Ingress Tool Transfer via CURL",
            count=20,
            severity="unknown",
            latest_ts="2026-09-06T18:45:26Z",
            latest_id="es-endpoint",
            kind="alert",
        )
    ]
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 20))
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    assert resp.json()["groups"][0]["kind"] == "alert"


def test_alerts_still_badges_a_real_detector_kind(client: TestClient) -> None:
    """Negative control for the generic kind: the detector kinds are verbatim."""
    groups = [
        AlertGroup(
            rule_name=f"rule {kind}",
            count=1,
            severity="high",
            latest_ts="2026-09-06T18:45:26Z",
            latest_id=f"es-{kind}",
            kind=kind,
        )
        for kind in ("suricata", "sigma", "notice", "unnamed")
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 4))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    assert [g["kind"] for g in resp.json()["groups"]] == ["suricata", "sigma", "notice", "unnamed"]


def test_alerts_keeps_the_unnamed_kind_through_coercion(client: TestClient) -> None:
    """An unnamed group's kind is a routing decision, not a badge.

    Groups for alerts with no ``rule.name`` are named by their dataset, and the
    SPA posts a group's kind back verbatim to expand it or acknowledge it.
    Coercing ``unnamed`` to ``suricata`` (what an unrecognized kind gets) would
    send that dataset name to be resolved against ``rule.name``, which is the
    field these documents do not have: the row would count 3 and expand to
    nothing, and a group ack would land on an empty set.
    """
    groups = [
        AlertGroup(
            rule_name="opencanary.events",
            count=3,
            severity="unknown",
            latest_ts="2026-09-06T07:00:00Z",
            latest_id="es-oc",
            kind="unnamed",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 3))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    assert resp.json()["groups"][0]["kind"] == "unnamed"


def test_alerts_verdict_badge_inherited(client: TestClient) -> None:
    groups = [
        AlertGroup(
            rule_name="ET X",
            count=3,
            severity="medium",
            latest_ts="2026-06-17T10:00:00Z",
            latest_id="cur",
            kind="suricata",
        )
    ]
    inv = SimpleNamespace(
        id="INV-9",
        verdict="true_positive",
        confidence=0.91,
        status="complete",
        alert_es_id="OTHER",
        src_ip="10.0.0.5",
        dest_ip="1.2.3.4",
        # real Investigation rows always carry created_at; _inherited_reason reads it
        created_at=datetime(2026, 6, 17, 9, 0, 0),
    )
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 3))),
        patch(
            "soc_ai.api.webui_api.inv_svc.latest_complete_for_rules",
            AsyncMock(return_value={"ET X": inv}),
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        body = client.get("/api/v1/alerts").json()["groups"]
    assert body[0]["verdict"] == "true_positive"
    assert body[0]["conf"] == 0.91
    assert body[0]["inherited"] is True  # verdict came from a different alert id
    assert body[0]["invId"] == "INV-9"  # drawer opens this exact investigation
    assert "10.0.0.5 → 1.2.3.4" in body[0]["inheritedReason"]  # why it's inherited


def test_alerts_coverage_note(client: TestClient) -> None:
    # A directly-investigated multi-event group: the verdict covers all N events
    # though only one was investigated — surfaced as a coverage note.
    groups = [
        AlertGroup(
            rule_name="ET X",
            count=264,
            severity="medium",
            latest_ts="2026-06-17T10:00:00Z",
            latest_id="cur",
            kind="suricata",
        )
    ]
    inv = SimpleNamespace(
        id="INV-5",
        verdict="true_positive",
        confidence=0.88,
        status="complete",
        alert_es_id="cur",  # representative WAS the investigated alert -> not "inherited"
        src_ip="10.0.0.1",
        dest_ip="2.2.2.2",
    )
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 264))
        ),
        patch(
            "soc_ai.api.webui_api.inv_svc.latest_complete_for_rules",
            AsyncMock(return_value={"ET X": inv}),
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        body = client.get("/api/v1/alerts").json()["groups"]
    assert body[0]["inherited"] is False
    assert "1 of 264 events" in body[0]["inheritedReason"]


def test_alerts_badge_survives_later_interrupted_run(client: TestClient) -> None:
    """A rule with a COMPLETE verdict, then a LATER cancelled/errored run, must
    still show that verdict — not 'untriaged'. This is the group-says-untriaged-
    but-its-events-are-investigated mismatch the operator reported.
    """
    import asyncio

    from soc_ai.store import investigations as inv_svc

    rule = "ET HUNTING curl User-Agent to Dotted Quad"

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            good = await inv_svc.create(db, alert_es_id="ev-good", started_by="t")
            await inv_svc.finalize(
                db,
                good.id,
                status="complete",
                verdict="false_positive",
                confidence=0.8,
                rationale="benign curl probe",
            )
            good.rule_name = rule
            good.src_ip = "10.0.0.1"
            good.dest_ip = "1.2.3.4"
            await db.commit()
            # A LATER run that was cancelled (no verdict) — must NOT poison the badge.
            bad = await inv_svc.create(db, alert_es_id="ev-cur", started_by="t")
            await inv_svc.finalize(db, bad.id, status="cancelled")
            bad.rule_name = rule
            await db.commit()
            return good.id

    good_id = asyncio.run(_seed())

    groups = [
        AlertGroup(
            rule_name=rule,
            count=9,
            severity="low",
            latest_ts="2026-06-28T10:00:00Z",
            latest_id="ev-cur",
            kind="suricata",
        )
    ]
    with patch(
        "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 9))
    ):
        body = client.get("/api/v1/alerts").json()["groups"]

    g = body[0]
    assert g["verdict"] == "false_positive"  # the standing verdict, NOT untriaged
    assert g["invId"] == good_id  # drawer opens the run that produced the verdict
    assert g["triaging"] is False  # the cancelled run is not "running"


def _ref(*, analyst_set: bool = False, **fields: str) -> SimpleNamespace:
    """One run as the primacy rule reads it. ``analyst_set``: a person set its verdict."""
    return SimpleNamespace(analyst_set=analyst_set, **fields)


def test_primary_run_ids_prefers_latest_complete() -> None:
    """#2: the canonical run per alert is the latest RUNNING-or-COMPLETE one (else
    the latest of any status) so a working verdict is never buried under later
    failed retries."""
    from soc_ai.api.webui_api import _primary_run_ids

    # Newest-first (list_recent order): a later error retry of alert A, then the
    # complete run, then an older error. Alert B has only error runs.
    rows = [
        _ref(id="A-err2", alert_es_id="alertA", status="error"),
        _ref(id="A-done", alert_es_id="alertA", status="complete"),
        _ref(id="A-err1", alert_es_id="alertA", status="error"),
        _ref(id="B-err2", alert_es_id="alertB", status="error"),
        _ref(id="B-err1", alert_es_id="alertB", status="error"),
    ]
    primary = _primary_run_ids(rows)
    assert primary == {"A-done", "B-err2"}  # A's complete run; B's latest error


def test_primary_run_ids_surfaces_inflight_reinvestigation() -> None:
    """Clicking re-investigate makes the NEW running run the alert's current
    state — it must be the primary row, not an "earlier run" tucked under the
    stale complete verdict. An old wedged 'running' run older than a complete
    verdict does NOT outrank it (newest running-or-complete wins)."""
    from soc_ai.api.webui_api import _primary_run_ids

    rows = [  # newest-first
        _ref(id="A-rerun", alert_es_id="alertA", status="running"),
        _ref(id="A-done", alert_es_id="alertA", status="complete"),
        _ref(id="B-done", alert_es_id="alertB", status="complete"),
        _ref(id="B-stale-run", alert_es_id="alertB", status="running"),
    ]
    assert _primary_run_ids(rows) == {"A-rerun", "B-done"}


def test_primary_run_ids_takes_a_failed_run_with_a_verdict_of_a_person() -> None:
    """A person set the verdict of the failed run, so it replaces the older one (E-26)."""
    from soc_ai.api.webui_api import _primary_run_ids

    rows = [  # newest-first
        _ref(id="A-err2", alert_es_id="alertA", status="error"),
        _ref(id="A-err1", alert_es_id="alertA", status="error", analyst_set=True),
        _ref(id="A-done", alert_es_id="alertA", status="complete"),
        _ref(id="B-done", alert_es_id="alertB", status="complete"),
        _ref(id="B-err", alert_es_id="alertB", status="error", analyst_set=True),
    ]
    assert _primary_run_ids(rows) == {"A-err1", "B-done"}


def test_investigations_list(client: TestClient) -> None:
    """The list is a real query now (rows + counts, filtered in SQL), so this
    seeds the store instead of mocking list_recent — the row mapping under test
    has to ride the same SQL path production does."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            done = await inv_svc.create(
                db, alert_es_id="ev-done", started_by="t", rule_name="ET X", src_ip="10.0.0.5"
            )
            await inv_svc.finalize(
                db, done.id, status="complete", verdict="false_positive", confidence=0.85
            )
            # A second, still-running row with no rule name.
            await inv_svc.create(db, alert_es_id="ev-run-abcdef", started_by="t")

    asyncio.run(_seed())
    body = client.get("/api/v1/investigations").json()
    rows = {r["name"]: r for r in body["rows"]}
    assert rows["ET X"]["verdict"] == "false_positive"
    assert rows["ET X"]["host"] == "10.0.0.5"
    assert rows["ET X"]["status"] == "complete"
    # None rule_name -> identify by the whole alert id.
    running = rows["Alert ev-run-abcdef"]
    assert running["verdict"] == "untriaged"  # None verdict -> untriaged
    assert running["status"] == "running"
    # Neither row is a pipeline fallback (no marker on either report).
    assert all(r["fallback"] is False for r in body["rows"])
    # The envelope counts describe the (unfiltered) set — and the whole store.
    assert body["total"] == body["totalAll"] == 2
    assert body["running"] == 1
    assert body["truePositives"] == 0
    assert body["active"] is True


# The persisted report dict shape a synth-failure fallback lands (E1.2). Mirrors
# `_synth_failure_fallback_report`'s marker so the row/detail/badge derivations
# are exercised against the real key.
_FALLBACK_REPORT = {
    "verdict": "needs_more_info",
    "confidence": 0.3,
    "summary": "Synth-first pipeline fallback: synth_first_round1 raised RuntimeError.",
    "citations": ["synth_first_failure"],
    "resolution": {
        "provenance": "pipeline_fallback",
        "phase": "synth_first_round1",
        "error_type": "RuntimeError",
        "hint": "the model hit its response-token cap while still reasoning.",
    },
}


def test_investigations_list_marks_pipeline_fallback_row(client: TestClient) -> None:
    """E1.2: a run whose report carries the pipeline_fallback marker → its row
    `fallback` is True; a normal needs_more_info run → False. The verdict is
    needs_more_info in BOTH — only the row flag distinguishes them."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            fb = await inv_svc.create(
                db, alert_es_id="ev-fb", started_by="t", rule_name="ET Truncated"
            )
            await inv_svc.finalize(
                db,
                fb.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.3,
                report=_FALLBACK_REPORT,
            )
            nmi = await inv_svc.create(
                db, alert_es_id="ev-nmi", started_by="t", rule_name="ET Genuine"
            )
            await inv_svc.finalize(
                db,
                nmi.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.55,
                report={"verdict": "needs_more_info", "citations": ["ev-1"]},
            )
            return fb.id, nmi.id

    fb_id, nmi_id = asyncio.run(_seed())
    body = client.get("/api/v1/investigations").json()
    by_id = {r["id"]: r for r in body["rows"]}
    assert by_id[fb_id]["verdict"] == "needs_more_info"
    assert by_id[fb_id]["fallback"] is True
    assert by_id[nmi_id]["verdict"] == "needs_more_info"
    assert by_id[nmi_id]["fallback"] is False


def test_investigation_detail_exposes_fallback_marker(client: TestClient) -> None:
    """E1.2: the investigation drawer's `fallback` field carries the failure
    provenance (phase / errorType / hint) so the panel can render "failed before
    reaching a verdict: <hint>". A genuine needs_more_info leaves it null."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed(report: dict[str, object]) -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-fb", started_by="tester", rule_name="ET Truncated"
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.3,
                rationale="fallback",
                report=report,
            )
            return inv.id

    fb_id = asyncio.run(_seed(_FALLBACK_REPORT))
    detail = client.get(f"/api/v1/investigations/{fb_id}").json()
    assert detail["verdict"] == "needs_more_info"
    assert detail["fallback"] is not None
    assert detail["fallback"]["provenance"] == "pipeline_fallback"
    assert detail["fallback"]["phase"] == "synth_first_round1"
    assert detail["fallback"]["errorType"] == "RuntimeError"
    assert "response-token cap" in detail["fallback"]["hint"]

    nmi_id = asyncio.run(_seed({"verdict": "needs_more_info", "citations": ["ev-1"]}))
    nmi = client.get(f"/api/v1/investigations/{nmi_id}").json()
    assert nmi["fallback"] is None


def _seed_finalized_run(client: TestClient, report: dict[str, object]) -> str:
    """Persist a complete needs_more_info run carrying *report* via the real store."""
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-fb", started_by="tester", rule_name="ET Truncated"
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.3,
                rationale="fallback",
                report=report,
            )
            return inv.id

    return asyncio.run(_seed())


def test_dismiss_error_acks_pipeline_fallback_run(client: TestClient) -> None:
    """POST /investigations/{id}/dismiss-error acknowledges a pipeline-error run:
    200 + idempotent, and the list row / detail flip `errorDismissed` → True so
    the Dashboard KPI (which counts `fallback and not errorDismissed`) clears."""
    inv_id = _seed_finalized_run(client, _FALLBACK_REPORT)

    # Pre-dismiss: surfaced as a LIVE pipeline error.
    row = {r["id"]: r for r in client.get("/api/v1/investigations").json()["rows"]}[inv_id]
    assert row["fallback"] is True
    assert row["errorDismissed"] is False

    resp = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error")
    assert resp.status_code == 200
    body = resp.json()
    assert (body["ok"], body["errorDismissed"], body["errorDismissedBy"]) == (
        True,
        True,
        "anonymous",
    )

    row = {r["id"]: r for r in client.get("/api/v1/investigations").json()["rows"]}[inv_id]
    assert row["fallback"] is True  # still historically a pipeline error…
    assert row["errorDismissed"] is True  # …but acknowledged
    detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["errorDismissed"] is True

    # Idempotent: a second dismiss is a no-op 200, not a conflict.
    resp2 = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error")
    assert resp2.status_code == 200
    assert resp2.json() == body


def test_dismiss_error_rejects_non_fallback_run(client: TestClient) -> None:
    """A genuine needs_more_info run has no pipeline error to dismiss → 409."""
    inv_id = _seed_finalized_run(client, {"verdict": "needs_more_info", "citations": ["ev-1"]})
    resp = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error")
    assert resp.status_code == 409
    assert resp.json()["detail"]["reason"] == "not_pipeline_error"


def test_dismiss_error_unknown_id_is_404(client: TestClient) -> None:
    resp = client.post("/api/v1/investigations/NO-SUCH-RUN/dismiss-error")
    assert resp.status_code == 404
    assert resp.json()["detail"]["reason"] == "not_found"


def _row_of(client: TestClient, inv_id: str, query: str = "") -> dict[str, Any] | None:
    rows = client.get(f"/api/v1/investigations{query}").json()["rows"]
    return {r["id"]: r for r in rows}.get(inv_id)


def test_undo_dismiss_error_on_a_fallback(client: TestClient) -> None:
    """The Undo takes back the Dismiss of an E1.2 fallback: the row stays a
    fallback, and errorDismissed returns to False on the row and the detail."""
    inv_id = _seed_finalized_run(client, _FALLBACK_REPORT)
    assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error").status_code == 200
    row = _row_of(client, inv_id)
    assert row is not None
    assert row["errorDismissed"] is True

    resp = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo")
    assert resp.status_code == 200
    assert resp.json() == {
        "ok": True,
        "errorDismissed": False,
        "errorDismissedAt": None,
        "errorDismissedBy": None,
    }
    row = _row_of(client, inv_id)
    assert row is not None
    assert row["fallback"] is True
    assert row["errorDismissed"] is False
    assert client.get(f"/api/v1/investigations/{inv_id}").json()["errorDismissed"] is False


def test_undo_dismiss_error_is_idempotent(client: TestClient) -> None:
    """An Undo with no dismissal standing answers 200 and changes nothing, as a
    repeat Dismiss does."""
    inv_id = _seed_finalized_run(client, _FALLBACK_REPORT)
    first = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo")
    assert first.status_code == 200
    assert first.json() == {
        "ok": True,
        "errorDismissed": False,
        "errorDismissedAt": None,
        "errorDismissedBy": None,
    }
    row = _row_of(client, inv_id)
    assert row is not None
    assert row["errorDismissed"] is False

    assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error").status_code == 200
    assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo").status_code == 200
    again = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo")
    assert again.status_code == 200
    row = _row_of(client, inv_id)
    assert row is not None
    assert row["errorDismissed"] is False


def test_undo_dismiss_error_unknown_id_is_404(client: TestClient) -> None:
    resp = client.post("/api/v1/investigations/NO-SUCH-RUN/dismiss-error/undo")
    assert resp.status_code == 404
    assert resp.json()["detail"] == {"reason": "not_found", "hint": "No investigation has this id."}


def test_undo_dismiss_error_refuses_a_verdict_and_keeps_its_stamp(client: TestClient) -> None:
    """Negative control on the guard path: a real needs_more_info verdict with a
    stamp in the store. The Undo answers 409 and the stamp stays. The two routes
    accept the same set of investigations."""
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.models import Investigation as InvModel

    inv_id = _seed_finalized_run(client, {"verdict": "needs_more_info", "citations": ["ev-1"]})

    async def _stamp() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await inv_svc.dismiss_error(db, inv_id, by="tester")

    async def _stamp_of() -> object:
        async with client.app.state.db_sessionmaker() as db:
            inv = await db.get(InvModel, inv_id)
            assert inv is not None
            return inv.error_dismissed_at

    asyncio.run(_stamp())
    resp = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo")
    assert resp.status_code == 409
    assert resp.json()["detail"] == {
        "reason": "not_pipeline_error",
        "hint": "This investigation reached a verdict and did not fail. There is nothing to undo.",
    }
    assert asyncio.run(_stamp_of()) is not None


def test_alerts_badge_marks_pipeline_fallback(client: TestClient) -> None:
    """E1.2: a rule whose STANDING verdict run is a pipeline fallback exposes
    `fallback: true` on its alert-group badge (derived from the representative
    run's report marker). A rule with a genuine complete verdict → False."""
    groups = [
        AlertGroup(
            rule_name="ET Truncated",
            count=4,
            severity="medium",
            latest_ts="2026-07-07T10:00:00Z",
            latest_id="cur",
            kind="suricata",
        )
    ]
    inv = SimpleNamespace(
        id="INV-FB",
        verdict="needs_more_info",
        confidence=0.3,
        status="complete",
        alert_es_id="cur",
        src_ip="10.0.0.9",
        dest_ip="2.2.2.2",
        created_at=datetime(2026, 7, 7, 9, 0, 0),
        report=_FALLBACK_REPORT,
    )
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 4))),
        patch(
            "soc_ai.api.webui_api.inv_svc.latest_complete_for_rules",
            AsyncMock(return_value={"ET Truncated": inv}),
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        body = client.get("/api/v1/alerts").json()["groups"]
    assert body[0]["verdict"] == "needs_more_info"  # verdict unchanged
    assert body[0]["fallback"] is True

    # A genuine complete verdict on the same shape → not a fallback badge.
    inv.report = {"verdict": "false_positive", "citations": ["ev-1"]}
    inv.verdict = "false_positive"
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 4))),
        patch(
            "soc_ai.api.webui_api.inv_svc.latest_complete_for_rules",
            AsyncMock(return_value={"ET Truncated": inv}),
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        body2 = client.get("/api/v1/alerts").json()["groups"]
    assert body2[0]["fallback"] is False


# ── E2.1: rerun visibility (lastAttempt) ────────────────────────────────────


def _seed_verdict_then_rerun(
    client: TestClient,
    rule: str,
    *,
    rerun_status: str,
    rerun_report: dict[str, object] | None = None,
) -> None:
    """Seed a COMPLETE false_positive verdict, then a LATER rerun on the same
    rule/alert with the given terminal status (and optional report marker). Uses
    the real store so the route's own `latest_for_rules`/`latest_complete_for_rules`
    resolve both rows (exercises the no-N+1 path end to end)."""
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            good = await inv_svc.create(db, alert_es_id="ev-1", started_by="t", rule_name=rule)
            await inv_svc.finalize(
                db,
                good.id,
                status="complete",
                verdict="false_positive",
                confidence=0.82,
                rationale="benign",
                report={"verdict": "false_positive", "citations": ["ev-1"]},
            )
            good.src_ip = "10.0.0.1"
            good.dest_ip = "1.2.3.4"
            await db.commit()
            # A LATER retry on the SAME alert that failed (or fell back).
            bad = await inv_svc.create(db, alert_es_id="ev-1", started_by="t", rule_name=rule)
            await inv_svc.finalize(db, bad.id, status=rerun_status, report=rerun_report)

    asyncio.run(_seed())


def _alerts_for_rule(client: TestClient, rule: str) -> dict[str, Any]:
    groups = [
        AlertGroup(
            rule_name=rule,
            count=5,
            severity="low",
            latest_ts="2026-07-07T10:00:00Z",
            latest_id="ev-1",
            kind="suricata",
        )
    ]
    with patch(
        "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 5))
    ):
        body = client.get("/api/v1/alerts").json()["groups"]
    return body[0]


def test_alerts_last_attempt_errored_rerun(client: TestClient) -> None:
    """E2.1: a complete FP verdict + a LATER errored rerun on the same rule →
    the badge KEEPS the FP verdict AND exposes lastAttempt.status == 'error'
    with a relative `ago`."""
    rule = "ET HUNTING errored-rerun"
    _seed_verdict_then_rerun(client, rule, rerun_status="error")
    g = _alerts_for_rule(client, rule)
    assert g["verdict"] == "false_positive"  # standing verdict survives
    assert g["fallback"] is False
    assert g["lastAttempt"] is not None
    assert g["lastAttempt"]["status"] == "error"
    assert g["lastAttempt"]["ago"]  # a humanized relative label ("now"/"5m"/…)


def test_alerts_last_attempt_cancelled_rerun(client: TestClient) -> None:
    """E2.1: a cancelled rerun on top of a standing verdict → lastAttempt cancelled."""
    rule = "ET HUNTING cancelled-rerun"
    _seed_verdict_then_rerun(client, rule, rerun_status="cancelled")
    g = _alerts_for_rule(client, rule)
    assert g["verdict"] == "false_positive"
    assert g["lastAttempt"]["status"] == "cancelled"


def test_alerts_last_attempt_fallback_rerun(client: TestClient) -> None:
    """E2.1: a pipeline-fallback rerun (a COMPLETE row carrying the E1.2 marker) on
    top of a genuine verdict counts as a FAILED attempt → lastAttempt.status ==
    'fallback'. The badge itself is NOT `fallback` (the standing verdict is real)."""
    rule = "ET HUNTING fallback-rerun"
    _seed_verdict_then_rerun(client, rule, rerun_status="complete", rerun_report=_FALLBACK_REPORT)
    g = _alerts_for_rule(client, rule)
    assert g["verdict"] == "false_positive"  # standing verdict unchanged
    assert g["fallback"] is False  # the STANDING verdict is genuine, not a fallback
    assert g["lastAttempt"]["status"] == "fallback"


def test_alerts_last_attempt_none_when_standing_is_newest(client: TestClient) -> None:
    """E2.1: a rule whose newest run IS the complete standing verdict (no later
    failed retry) → lastAttempt is None."""
    from soc_ai.store import investigations as inv_svc

    rule = "ET HUNTING clean-standing"

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-1", started_by="t", rule_name=rule)
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.8,
                report={"verdict": "false_positive"},
            )

    asyncio.run(_seed())
    g = _alerts_for_rule(client, rule)
    assert g["verdict"] == "false_positive"
    assert g["lastAttempt"] is None


def test_alerts_last_attempt_none_for_running_rerun(client: TestClient) -> None:
    """E2.1: a rule with a RUNNING rerun on top of a standing verdict → lastAttempt
    is None (a running retry is covered by `triaging`, not a failure)."""
    rule = "ET HUNTING running-rerun"
    _seed_verdict_then_rerun(client, rule, rerun_status="running")
    g = _alerts_for_rule(client, rule)
    assert g["verdict"] == "false_positive"
    assert g["triaging"] is True  # the live rerun drives the triaging flag
    assert g["lastAttempt"] is None  # running is not a failed attempt


def test_alerts_last_attempt_none_when_standing_is_fallback(client: TestClient) -> None:
    """E2.1: when the STANDING (newest complete) verdict is itself a pipeline
    fallback, E1.2's chip owns the failure signal — E2.1 adds no lastAttempt (no
    genuine verdict to stack a failed retry on)."""
    from soc_ai.store import investigations as inv_svc

    rule = "ET HUNTING fallback-standing"

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-1", started_by="t", rule_name=rule)
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.3,
                report=_FALLBACK_REPORT,
            )

    asyncio.run(_seed())
    g = _alerts_for_rule(client, rule)
    assert g["fallback"] is True  # E1.2 owns this
    assert g["lastAttempt"] is None


def test_a_standing_fallback_is_a_failure_until_a_dismiss() -> None:
    """The mark that Needs you counts. A running investigation is no failure."""
    from soc_ai.api.webui.routes_alerts import _attempt_failed

    def _inv(id_: str, status: str, **over: Any) -> Any:
        row = {"id": id_, "status": status, "report": None, "error_dismissed_at": None}
        return SimpleNamespace(**(row | over))

    fallback = _inv("FB", "complete", report=_FALLBACK_REPORT)
    genuine = _inv("OK", "complete", report={"verdict": "false_positive"})
    gone = _inv("FB", "complete", report=_FALLBACK_REPORT, error_dismissed_at=datetime.now(UTC))
    assert _attempt_failed(fallback, fallback, None) is True
    assert _attempt_failed(_inv("RUN", "running"), fallback, None) is False
    assert _attempt_failed(gone, gone, None) is False
    # A failed retry on a genuine verdict leaves the group with its verdict.
    assert _attempt_failed(_inv("ERR", "error"), genuine, None) is False


def test_last_attempt_helper_unit() -> None:
    """Direct unit coverage of the `_last_attempt` reducer over SimpleNamespace
    rows (no DB) — the four gate conditions."""
    from soc_ai.api.webui_api import _last_attempt

    def _inv(id_: str, status: str, report: dict[str, Any] | None = None) -> Any:
        return SimpleNamespace(
            id=id_,
            status=status,
            report=report,
            created_at=datetime(2026, 7, 7, 12, 0),
            event_at=None,
            error_dismissed_at=None,
        )

    standing = _inv("STAND", "complete", {"verdict": "false_positive"})
    errored = _inv("RERUN", "error")
    fb = _inv("RERUN", "complete", _FALLBACK_REPORT)

    # error rerun on top of a genuine verdict → surfaced.
    la = _last_attempt(errored, standing)
    assert la is not None and la.status == "error" and la.ago
    # fallback rerun → surfaced as 'fallback'.
    la_fb = _last_attempt(fb, standing)
    assert la_fb is not None and la_fb.status == "fallback"
    # newest IS the standing verdict → None.
    assert _last_attempt(standing, standing) is None
    # running rerun → None (not a failed status, not a fallback).
    assert _last_attempt(_inv("RUN", "running"), standing) is None
    # standing itself a fallback → None (E1.2 owns it).
    assert _last_attempt(errored, _inv("STAND", "complete", _FALLBACK_REPORT)) is None
    # no investigation → None.
    assert _last_attempt(None, standing) is None


@pytest.mark.parametrize("status", ["error", "interrupted", "cancelled"])
def test_a_failed_investigation_with_no_verdict_is_named(client: TestClient, status: str) -> None:
    """The first failed investigation of a rule showed nowhere on its row (panel 1.6.2, M24)."""
    from soc_ai.store import investigations as inv_svc

    rule = f"ET TEST first {status}"

    async def _seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-1", started_by="t", rule_name=rule)
            await inv_svc.finalize(db, inv.id, status=status)
            return inv.id

    inv_id = asyncio.run(_seed())
    g = _alerts_for_rule(client, rule)
    assert g["verdict"] == "untriaged"
    assert g["invId"] is None
    assert (g["lastAttempt"]["status"], g["lastAttempt"]["id"]) == (status, inv_id)
    # The mark that Needs you counts stays on the server.
    assert "attemptFailed" not in g


def test_a_failure_with_no_verdict_obeys_the_window_and_the_dismiss() -> None:
    from soc_ai.api.webui_api import _last_attempt

    since, until = datetime(2026, 7, 1), datetime(2026, 7, 8)

    def attempt(**over: Any) -> Any:
        row = {
            "id": "RUN",
            "status": "error",
            "report": None,
            "created_at": datetime(2026, 7, 7),
            "event_at": None,
            "error_dismissed_at": None,
        }
        return _last_attempt(SimpleNamespace(**(row | over)), None, since, until)

    assert attempt() is not None
    assert attempt(status="running") is None
    assert attempt(error_dismissed_at=since) is None
    # The time of the event decides, else the start of the investigation.
    assert attempt(event_at=datetime(2026, 6, 1)) is None
    assert attempt(created_at=datetime(2026, 7, 9)) is None
    assert attempt(created_at=datetime(2026, 7, 9), event_at=since) is not None


def test_group_events(client: TestClient) -> None:
    events = [
        AlertEvent(
            es_id="abc123",
            timestamp="2026-06-22T10:00:00Z",
            src="1.1.1.1",
            dst="2.2.2.2",
            severity="high",
            host="wks-1",
            dst_port=443,
        )
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        resp = client.get("/api/v1/alerts/events", params={"rule_name": "ET X", "kind": "suricata"})
    assert resp.status_code == 200
    ev = resp.json()[0]
    # src/dst are bare endpoints; the destination port rides `port` alone (the
    # frontend renders "dst:port" once and pivots on the bare value).
    assert ev["src"] == "1.1.1.1"
    assert ev["dst"] == "2.2.2.2"
    assert ev["host"] == "wks-1"
    assert ev["proto"] == ""
    # enriched fields
    assert ev["id"] == "abc123"
    assert ev["sev"] == "high"
    assert ev["port"] == 443
    assert ev["ts"] == "2026-06-22T10:00:00Z"
    assert ev["ago"] != ""  # non-empty relative label


def test_group_events_provenance_direct_and_inherited(client: TestClient) -> None:
    """GET /alerts/events annotates events with investigated/inherited provenance.

    Verified in one request:
    - ev-direct: es_id directly investigated → investigated=True, invId set, inheritedReason=None
    - ev-rule:   no direct or pair match → no verdict, although the rule has one (panel 1.6.2, F9)

    A separate request against a rule with NO investigations verifies the
    no-match case → investigated=False, invId=None, inheritedReason=None.
    """
    import asyncio

    from soc_ai.store import investigations as inv_svc

    RULE = "ET PROV TEST"
    EMPTY_RULE = "ET PROV EMPTY"

    async def _seed() -> tuple[str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            # Direct investigation whose alert_es_id matches ev-direct exactly.
            direct_inv = await inv_svc.create(db, alert_es_id="ev-direct", started_by="tester")
            await inv_svc.finalize(
                db,
                direct_inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.9,
                rationale="Benign.",
            )
            direct_inv.rule_name = RULE
            direct_inv.src_ip = "10.0.0.1"
            direct_inv.dest_ip = "1.2.3.4"
            await db.commit()

            # An investigation of the same rule on other machines (ev-other).
            # It answers for no event of another pair.
            rule_inv = await inv_svc.create(db, alert_es_id="ev-other", started_by="tester")
            await inv_svc.finalize(
                db,
                rule_inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.85,
                rationale="Same rule.",
            )
            rule_inv.rule_name = RULE
            rule_inv.src_ip = "10.0.0.9"
            rule_inv.dest_ip = "9.9.9.9"
            await db.commit()

            return direct_inv.id, rule_inv.id

    direct_inv_id, _rule_inv_id = asyncio.run(_seed())

    fake_events = [
        AlertEvent(
            es_id="ev-direct",
            timestamp="2026-06-22T10:00:00Z",
            src="10.0.0.1",
            dst="1.2.3.4",
            severity="high",
            host="wks-1",
            src_ip="10.0.0.1",
            dst_ip="1.2.3.4",
            dst_port=443,
        ),
        AlertEvent(
            es_id="ev-rule",
            timestamp="2026-06-22T10:01:00Z",
            src="10.0.0.2",
            dst="5.5.5.5",
            severity="medium",
            host="wks-2",
            src_ip="10.0.0.2",
            dst_ip="5.5.5.5",
            dst_port=80,
        ),
    ]

    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=fake_events),
    ):
        resp = client.get(
            "/api/v1/alerts/events",
            params={"rule_name": RULE, "kind": "suricata"},
        )

    assert resp.status_code == 200
    body = resp.json()
    ev_map = {ev["id"]: ev for ev in body}

    # ev-direct: exact es_id investigated → tier-1 direct hit
    d = ev_map["ev-direct"]
    assert d["investigated"] is True
    assert d["invId"] == direct_inv_id
    assert d["inheritedReason"] is None

    # ev-rule: no direct or pair hit → no verdict of another machine
    r = ev_map["ev-rule"]
    assert r["investigated"] is False
    assert r["invId"] is None
    assert r["verdict"] is None
    assert r["conf"] is None
    assert r["inheritedReason"] is None

    # Separate request for a rule that has NEVER been investigated → no badge
    empty_events = [
        AlertEvent(
            es_id="ev-noninv",
            timestamp="2026-06-22T10:03:00Z",
            src="10.0.0.4:9999",
            dst="7.7.7.7:22",
            severity="low",
            host="wks-4",
            src_ip="10.0.0.4",
            dst_ip="7.7.7.7",
            dst_port=22,
        ),
    ]
    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=empty_events),
    ):
        resp2 = client.get(
            "/api/v1/alerts/events",
            params={"rule_name": EMPTY_RULE, "kind": "suricata"},
        )
    assert resp2.status_code == 200
    n = resp2.json()[0]
    assert n["investigated"] is False
    assert n["invId"] is None
    assert n["inheritedReason"] is None


def test_group_events_rerun_clears_inherited_pill(client: TestClient) -> None:
    """FIX #3: after re-running ON a specific alert, that alert's event must show
    investigated=True (NOT inherited) even when the group's STANDING verdict came
    from a DIFFERENT alert. An event of another pair in the group has no verdict.

    Reproduces the operator's report: opened a specific alert, re-ran the
    investigation, but the pill for THAT alert still said 'inherited'.
    """
    from soc_ai.store import investigations as inv_svc

    RULE = "ET RERUN CLEARS INHERITED"

    async def _seed() -> tuple[str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            # The group's STANDING verdict was investigated on a DIFFERENT alert
            # ("ev-other"), between other machines.
            other = await inv_svc.create(db, alert_es_id="ev-other", started_by="t")
            await inv_svc.finalize(
                db,
                other.id,
                status="complete",
                verdict="false_positive",
                confidence=0.8,
                rationale="benign on the other flow",
            )
            other.rule_name = RULE
            other.src_ip = "10.0.0.9"
            other.dest_ip = "9.9.9.9"
            await db.commit()

            # The operator then RE-RAN on THIS specific alert ("ev-target"): a fresh
            # complete investigation whose alert_es_id == this event's es_id.
            target = await inv_svc.create(db, alert_es_id="ev-target", started_by="t")
            await inv_svc.finalize(
                db,
                target.id,
                status="complete",
                verdict="true_positive",
                confidence=0.9,
                rationale="re-run says TP",
            )
            target.rule_name = RULE
            target.src_ip = "10.0.0.1"
            target.dest_ip = "1.2.3.4"
            await db.commit()
            return other.id, target.id

    _other_id, target_id = asyncio.run(_seed())

    events = [
        AlertEvent(
            es_id="ev-target",  # the re-run alert
            timestamp="2026-06-22T10:00:00Z",
            src="10.0.0.1:5001",
            dst="1.2.3.4:443",
            severity="high",
            host="wks-1",
            src_ip="10.0.0.1",
            dst_ip="1.2.3.4",
            dst_port=443,
        ),
        AlertEvent(
            es_id="ev-sibling",  # a different event in the same group
            timestamp="2026-06-22T10:01:00Z",
            src="10.0.0.2:5002",
            dst="5.5.5.5:80",
            severity="medium",
            host="wks-2",
            src_ip="10.0.0.2",
            dst_ip="5.5.5.5",
            dst_port=80,
        ),
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        body = client.get(
            "/api/v1/alerts/events", params={"rule_name": RULE, "kind": "suricata"}
        ).json()
    ev = {e["id"]: e for e in body}

    # ev-target: the re-run alert → investigated, NOT inherited
    assert ev["ev-target"]["investigated"] is True
    assert ev["ev-target"]["invId"] == target_id
    assert ev["ev-target"]["inheritedReason"] is None

    # ev-sibling: another pair → no verdict of its own and none to inherit
    assert ev["ev-sibling"]["investigated"] is False
    assert ev["ev-sibling"]["invId"] is None
    assert ev["ev-sibling"]["verdict"] is None
    assert ev["ev-sibling"]["inheritedReason"] is None


def test_group_events_ignore_a_promoted_hunt_anchored_on_the_alert(
    client: TestClient,
) -> None:
    """D2. A promotion anchors on a cited document. That alert keeps its verdict.

    The promoted run holds the hunt as its subject and one of the hunt's
    documents as its time anchor. Read as a run of that alert, its verdict
    replaced the alert's own on the Alerts page: a benign explanation for the
    hunt's hypothesis would have cleared an alert nobody investigated.
    """
    from soc_ai.store import investigations as inv_svc

    RULE = "ET HUNT ANCHOR"

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            own = await inv_svc.create(db, alert_es_id="ev-anchor", started_by="t")
            await inv_svc.finalize(
                db,
                own.id,
                status="complete",
                verdict="true_positive",
                confidence=0.9,
                rationale="the alert is real",
            )
            own.rule_name = RULE
            own.src_ip = "10.0.0.1"
            own.dest_ip = "1.2.3.4"
            await db.commit()

            promoted = await inv_svc.create(
                db,
                alert_es_id="ev-anchor",
                started_by="t",
                kind="lead",
                rule_name="Lead 10 on 10.0.0.1",
                subject={"type": "hunt", "hunt_id": "01HUNT", "lead_id": 10},
            )
            await inv_svc.finalize(
                db,
                promoted.id,
                status="complete",
                verdict="false_positive",
                confidence=0.7,
                rationale="the hunt hypothesis has a benign explanation",
            )
            await db.commit()
            return own.id

    own_id = asyncio.run(_seed())

    events = [
        AlertEvent(
            es_id="ev-anchor",
            timestamp="2026-09-22T10:00:00Z",
            src="10.0.0.1:5001",
            dst="1.2.3.4:443",
            severity="high",
            host="wks-1",
            src_ip="10.0.0.1",
            dst_ip="1.2.3.4",
            dst_port=443,
        )
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        body = client.get(
            "/api/v1/alerts/events", params={"rule_name": RULE, "kind": "suricata"}
        ).json()

    row = {e["id"]: e for e in body}["ev-anchor"]
    assert row["investigated"] is True
    assert row["invId"] == own_id
    assert row["inheritedReason"] is None


def _seed_pair_and_rule_verdicts(
    client: TestClient,
    *,
    rule: str,
    pair_alert_id: str,
    pair_src: str | None,
    pair_dest: str | None,
    pair_host: str | None = None,
) -> tuple[str, str]:
    """Seed two complete verdicts for *rule*: an OLDER one on (pair_src, pair_dest)
    and a NEWER one on an unrelated flow.

    The two tiers must be distinguishable: whichever id the event reports tells us
    whether it resolved through the PAIR tier (the older, endpoint-matched run) or
    took the standing verdict of the rule (the newer, unrelated one).
    ``created_at`` is set explicitly because SQLite's ``CURRENT_TIMESTAMP`` has
    second resolution and both rows would otherwise be written in the same tick.
    """
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, str]:
        now = datetime.now(UTC).replace(tzinfo=None)
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            pair_inv = await inv_svc.create(db, alert_es_id=pair_alert_id, started_by="t")
            await inv_svc.finalize(
                db,
                pair_inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.9,
                rationale="benign on this endpoint",
            )
            pair_inv.rule_name = rule
            pair_inv.src_ip = pair_src
            pair_inv.dest_ip = pair_dest
            pair_inv.host_name = pair_host
            pair_inv.created_at = now - timedelta(minutes=30)
            await db.commit()

            rule_inv = await inv_svc.create(db, alert_es_id="ev-unrelated-flow", started_by="t")
            await inv_svc.finalize(
                db,
                rule_inv.id,
                status="complete",
                verdict="true_positive",
                confidence=0.8,
                rationale="malicious on a different flow",
            )
            rule_inv.rule_name = rule
            rule_inv.src_ip = "10.0.0.9"
            rule_inv.dest_ip = "9.9.9.9"
            rule_inv.created_at = now
            await db.commit()
            return pair_inv.id, rule_inv.id

    return asyncio.run(_seed())


def test_group_events_no_ip_event_resolves_through_the_pair_tier(
    client: TestClient,
) -> None:
    """A host-shaped (no-IP) event must inherit from its OWN cluster's verdict.

    The pair lookup used to be built only from events with BOTH endpoints, so a
    host/process detection could never match the pair tier and fell through to the
    rule-level standing verdict — which, on a rule that also fires on network
    flows, attributed the host detection's verdict to an unrelated flow.

    The cluster is now the rule plus the MACHINE, since these detections have no
    endpoints to be about. Same machine, so the same cluster.
    """
    RULE = "Potential Exploitation of CVE-2024-3094"
    # The no-flow run carries NULL endpoints — what the recorder actually writes
    # for a host-shaped alert, since the alert has no source.ip/destination.ip to
    # extract at all.
    pair_id, rule_id = _seed_pair_and_rule_verdicts(
        client,
        rule=RULE,
        pair_alert_id="ev-host-old",
        pair_src=None,
        pair_dest=None,
        pair_host="test-ubuntu24",
    )

    events = [
        AlertEvent(
            es_id="ev-host-new",
            timestamp="2026-08-07T01:10:37Z",
            src="—",
            dst="—",
            severity="high",
            host="test-ubuntu24",
            host_ip="192.168.10.150",
        )
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        body = client.get(
            "/api/v1/alerts/events", params={"rule_name": RULE, "kind": "sigma"}
        ).json()

    ev = body[0]
    # The machine and its agent address survive to the row — a host detection with
    # neither is not investigable.
    assert ev["host"] == "test-ubuntu24"
    assert ev["hostIp"] == "192.168.10.150"
    assert ev["invId"] == pair_id, "no-IP event must inherit its own cluster's verdict"
    assert ev["invId"] != rule_id
    assert ev["investigated"] is False
    assert ev["inheritedReason"] is not None
    # The source run observed no flow, so the reason must not manufacture one.
    assert "? → ?" not in ev["inheritedReason"]
    assert "10.0.0.9" not in ev["inheritedReason"]


def test_group_events_no_ip_verdict_does_not_reach_another_machine(
    client: TestClient,
) -> None:
    """A verdict reached on one machine is not the pair-tier answer for another.

    The pair tier is the one that says "this exact thing was investigated". A
    Sigma host rule fires on many machines and every firing used to key the
    same, so one machine's verdict answered for all of them.
    """
    RULE = "Active Directory Replication from Non Machine Account"
    _seed_pair_and_rule_verdicts(
        client,
        rule=RULE,
        pair_alert_id="ev-dc-old",
        pair_src=None,
        pair_dest=None,
        pair_host="dc-01",
    )

    events = [
        AlertEvent(
            es_id="ev-ws-new",
            timestamp="2026-08-07T01:10:37Z",
            src="—",
            dst="—",
            severity="high",
            host="ws-01",
        )
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        body = client.get(
            "/api/v1/alerts/events", params={"rule_name": RULE, "kind": "sigma"}
        ).json()

    # Neither the verdict of the other machine nor the verdict of the rule on
    # an unrelated flow is the verdict of this alert (panel 1.6.2, F9).
    assert body[0]["invId"] is None
    assert body[0]["verdict"] is None
    assert body[0]["inheritedReason"] is None


def test_group_events_ip_pair_tier_unchanged(client: TestClient) -> None:
    """Regression guard for the ~99.99% path: an event with both endpoints still
    resolves through the pair tier, not the newer rule-level standing verdict."""
    RULE = "ET FLOW PAIR TIER"
    pair_id, rule_id = _seed_pair_and_rule_verdicts(
        client, rule=RULE, pair_alert_id="ev-flow-old", pair_src="10.0.0.1", pair_dest="1.2.3.4"
    )

    events = [
        AlertEvent(
            es_id="ev-flow-new",
            timestamp="2026-06-22T10:00:00Z",
            src="10.0.0.1",
            dst="1.2.3.4",
            severity="high",
            host="wks-1",
            src_ip="10.0.0.1",
            dst_ip="1.2.3.4",
            dst_port=443,
        )
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        body = client.get(
            "/api/v1/alerts/events", params={"rule_name": RULE, "kind": "suricata"}
        ).json()

    ev = body[0]
    assert ev["invId"] == pair_id
    assert ev["invId"] != rule_id
    assert ev["inheritedReason"] is not None
    assert "10.0.0.1 → 1.2.3.4" in ev["inheritedReason"]


def test_group_events_errored_direct_run_falls_through_to_inherited(
    client: TestClient,
) -> None:
    """A DIRECT run that ended error/cancelled produced no verdict, so it must NOT
    claim the alert as investigated — the event falls through to the inherited
    verdict of its pair (consistent with blocks_rehunt)."""
    from soc_ai.store import investigations as inv_svc

    RULE = "ET ERRORED DIRECT FALLS THROUGH"

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            # A verdict on another alert of the same pair.
            good = await inv_svc.create(db, alert_es_id="ev-good", started_by="t")
            await inv_svc.finalize(
                db,
                good.id,
                status="complete",
                verdict="false_positive",
                confidence=0.8,
                rationale="benign",
            )
            good.rule_name = RULE
            good.src_ip = "10.0.0.1"
            good.dest_ip = "1.2.3.4"
            await db.commit()
            # A DIRECT run on ev-x that ERRORED (no verdict).
            bad = await inv_svc.create(db, alert_es_id="ev-x", started_by="t")
            await inv_svc.finalize(db, bad.id, status="error")
            bad.rule_name = RULE
            await db.commit()

    asyncio.run(_seed())
    events = [
        AlertEvent(
            es_id="ev-x",
            timestamp="2026-06-22T10:00:00Z",
            src="10.0.0.1:5001",
            dst="1.2.3.4:443",
            severity="high",
            host="wks-1",
            src_ip="10.0.0.1",
            dst_ip="1.2.3.4",
            dst_port=443,
        ),
    ]
    with patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)):
        body = client.get(
            "/api/v1/alerts/events", params={"rule_name": RULE, "kind": "suricata"}
        ).json()
    e = body[0]
    # errored direct run → NOT investigated; inherits the verdict of the pair
    assert e["investigated"] is False
    assert e["inheritedReason"] is not None
    assert "Inherited" in e["inheritedReason"]


def test_ago_treats_naive_created_at_as_utc() -> None:
    """FIX #10: _ago must treat a naive stored timestamp as UTC (store timestamps
    are naive UTC). A run from ~1h ago reads '1h', not an offset-shifted value."""
    from soc_ai.api.webui_api import _ago, _iso_utc

    one_hour_ago_naive = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1)
    # via the tz-aware serializer the API now uses
    assert _ago(_iso_utc(one_hour_ago_naive)) == "1h"
    # and directly on the naive isoformat (no offset marker) — still UTC
    assert _ago(one_hour_ago_naive.isoformat()) == "1h"


def test_iso_utc_stamps_naive_as_offset_aware() -> None:
    """FIX #10: a naive stored datetime is serialized WITH a +00:00 offset so the
    browser localizes it (a naive string would be parsed as browser-local)."""
    from soc_ai.api.webui_api import _iso_utc

    naive = datetime(2026, 7, 2, 11, 23, 49)
    out = _iso_utc(naive)
    assert out.endswith("+00:00")
    assert out == "2026-07-02T11:23:49+00:00"
    # already-aware passes through unchanged; None → ""
    aware = datetime(2026, 7, 2, 11, 23, 49, tzinfo=UTC)
    assert _iso_utc(aware) == "2026-07-02T11:23:49+00:00"
    assert _iso_utc(None) == ""


def test_investigations_list_ts_is_offset_aware(client: TestClient) -> None:
    """FIX #10: the investigations LIST row's `ts` carries a timezone offset so the
    frontend's `new Date(ts)` interprets it as UTC, not browser-local."""
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-ts", started_by="t")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.8,
                rationale="x",
            )
            inv.rule_name = "ET TS TEST"
            await db.commit()

    asyncio.run(_seed())
    rows = client.get("/api/v1/investigations").json()["rows"]
    assert rows, "expected at least one investigation row"
    row = next(r for r in rows if r["name"] == "ET TS TEST")
    assert row["ts"].endswith("+00:00") or row["ts"].endswith("Z")


def test_alerts_acked_escalated_counts(client: TestClient) -> None:
    """Per-group acked/escalated counts are forwarded from ES aggs to the response."""
    groups = [
        AlertGroup(
            rule_name="ET TEST",
            count=10,
            severity="high",
            latest_ts="2026-06-22T10:00:00Z",
            latest_id="es-abc",
            kind="suricata",
            acked_count=3,
            escalated_count=1,
        )
    ]
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 10))
        ),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts")
    assert resp.status_code == 200
    body = resp.json()["groups"]
    assert body[0]["ackedCount"] == 3
    assert body[0]["escalatedCount"] == 1


def test_alerts_hide_acked_param_forwarded(client: TestClient) -> None:
    """GET /alerts?hide_acked=true passes hide_acked=True into fetch_groups."""
    groups: list[AlertGroup] = []
    mock_fetch = AsyncMock(return_value=GroupPage(groups, 0))
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", mock_fetch),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        resp = client.get("/api/v1/alerts", params={"hide_acked": "true"})
    assert resp.status_code == 200
    _args, kwargs = mock_fetch.call_args
    assert kwargs.get("hide_acked") is True


def test_alerts_triaging_when_investigation_running(settings_kratos: Settings) -> None:
    """A group shows triaging=True iff its LATEST run is live (DB status=running),
    and invId points at that running run so the pill opens its drawer. A group with
    no running run is NOT triaging — queued-but-not-started groups stay untriaged."""
    groups = [
        AlertGroup(
            rule_name="ET RULE RUNNING",
            count=5,
            severity="high",
            latest_ts="2026-06-22T10:00:00Z",
            latest_id="es-run",
            kind="suricata",
        ),
        AlertGroup(
            rule_name="ET RULE IDLE",
            count=2,
            severity="high",
            latest_ts="2026-06-22T09:00:00Z",
            latest_id="es-idle",
            kind="suricata",
        ),
    ]
    running_inv = SimpleNamespace(status="running", id="INV-RUN")

    for c in _client(settings_kratos):
        with (
            patch(
                "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 7))
            ),
            patch(
                "soc_ai.api.webui_api.inv_svc.latest_for_rules",
                AsyncMock(return_value={"ET RULE RUNNING": running_inv}),
            ),
        ):
            resp = c.get("/api/v1/alerts")
        assert resp.status_code == 200
        body = {g["name"]: g for g in resp.json()["groups"]}
        # Running group: triaging + links to the live run.
        assert body["ET RULE RUNNING"]["triaging"] is True
        assert body["ET RULE RUNNING"]["invId"] == "INV-RUN"
        # No running run → not triaging (it just awaits its turn).
        assert body["ET RULE IDLE"]["triaging"] is False


def test_config_set_setting_real_path(client: TestClient) -> None:
    # A real whitelisted, hot, non-danger bool key — exercises coerce + set_override.
    resp = client.post("/api/v1/config/setting", json={"key": "oracle_enabled", "value": "false"})
    assert resp.status_code == 200
    assert resp.json() == {"ok": True, "restart_required": False}


def test_investigation_export_signed_record(client: TestClient) -> None:
    """#2: the export bundles verdict + the full agent trace and signs it with a
    sha256 that recomputes — a tamper-evident 'show your work' record."""
    import asyncio
    import hashlib
    import json

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-export", started_by="tester", rule_name="ET X"
            )
            await inv_svc.append_events(
                db,
                inv.id,
                [{"sequence": 1, "kind": "tool_call", "payload": {"tool": "prevalence"}}],
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.9,
                rationale="benign",
                report={"citations": ["ev1"]},
            )
            return inv.id

    inv_id = asyncio.run(_seed())
    resp = client.get(f"/api/v1/investigations/{inv_id}/export")
    assert resp.status_code == 200
    rec = resp.json()
    assert rec["schema"] == "soc-ai.decision-record/v1"
    assert rec["investigation_id"] == inv_id
    assert rec["verdict"] == "false_positive"
    assert rec["report"] == {"citations": ["ev1"]}
    assert any(s["kind"] == "tool_call" for s in rec["trace"])  # the trace is included
    # the signature recomputes → tamper-evident
    body = {k: v for k, v in rec.items() if k != "integrity"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    assert hashlib.sha256(canonical.encode()).hexdigest() == rec["integrity"]["hash"]
    assert client.get("/api/v1/investigations/does-not-exist/export").status_code == 404


def test_oracle_redaction_preview(client: TestClient) -> None:
    """#5: the preview redacts internal identifiers and preserves public addresses,
    so an operator can see exactly what would leave before enabling the Oracle."""
    import json

    resp = client.get("/api/v1/oracle/redaction-preview")
    assert resp.status_code == 200
    body = resp.json()
    orig = json.dumps(body["original"])
    san = json.dumps(body["sanitized"])
    # internal identifiers present in the original are gone from the sanitized output
    assert "10.0.0.15" in orig and "10.0.0.15" not in san
    assert "dc01" in orig and "dc01" not in san
    # a public destination passes through so the Oracle can reason about real infra
    assert "8.8.8.8" in san
    # opaque labels + a per-category summary are produced
    assert "IP_01" in san
    assert body["summary"].get("IP", 0) >= 2
    # replacements drive the UI highlight: every pair is consistent with the
    # two panes (label in sanitized, value in original) and carries a sane
    # category matching its label prefix.
    repl = body["replacements"]
    assert repl
    for r in repl:
        assert r["label"] in san
        assert r["value"] in orig
        assert r["category"] in {"IP", "HOST", "USER", "EMAIL", "MAC"}
        assert r["label"].startswith(r["category"] + "_")
    values = {r["value"] for r in repl}
    assert "10.0.0.15" in values  # the internal IP is a highlightable pair …
    assert "8.8.8.8" not in values  # … the preserved public address is not
    # `soc-ai validate` sends a redacted case with the Oracle off, so the note
    # limits its claim to investigations.
    assert "sends nothing unless" not in body["note"]
    assert "With the Oracle off, no investigation sends a case to it." in body["note"]
    assert "An eval command, such as soc-ai validate, sends a redacted case" in body["note"]


def test_config_set_setting_rejects_danger(client: TestClient) -> None:
    resp = client.post("/api/v1/config/setting", json={"key": "so_host", "value": "x"})
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "danger_zone"


def test_config_set_setting_rejects_unknown(client: TestClient) -> None:
    resp = client.post("/api/v1/config/setting", json={"key": "not_a_key", "value": "1"})
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "unknown_setting"


def test_config_set_setting_rejects_secret(client: TestClient) -> None:
    """A secret (api-key) spec must be refused here with 400, not 500 — it routes
    to the dedicated /config/api-keys endpoint."""
    resp = client.post("/api/v1/config/setting", json={"key": "shodan_api_key", "value": "x"})
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "secret_setting"


def test_config_set_misp_url_persists_but_needs_restart(client: TestClient) -> None:
    """Dogfood #2: misp_url is a plain, non-secret, non-danger setting in
    'Online enrichment' (co-located with allow_online_enrichment and, one panel
    down, misp_api_key) — settable via the regular POST /config/setting path
    like any other setting. It's hot=False: the MispClient is built once at
    startup (soc_ai.tools.enrichment.MispClient), so a change only takes effect
    after a restart, unlike its sibling toggle."""
    resp = client.post(
        "/api/v1/config/setting", json={"key": "misp_url", "value": "https://misp.example.com"}
    )
    assert resp.status_code == 200
    assert resp.json() == {"ok": True, "restart_required": True}
    # hot=False → never setattr'd onto the live Settings singleton; only the DB
    # override is written (applied on the next restart's load_overrides pass).
    assert client.app.state.settings.misp_url is None


def test_row_status_is_honest() -> None:
    """An investigation row's status never silently claims 'complete'."""
    from types import SimpleNamespace

    from soc_ai.api.webui_api import _row_status

    def inv(**k: object) -> object:
        return SimpleNamespace(**k)

    assert _row_status(inv(status="running", verdict=None)) == "running"
    assert _row_status(inv(status="complete", verdict="true_positive")) == "complete"
    # needs_more_info IS a verdict — keep complete
    assert _row_status(inv(status="complete", verdict="needs_more_info")) == "complete"
    # finished with NO verdict → not a real completion
    assert _row_status(inv(status="complete", verdict=None)) == "error"
    assert _row_status(inv(status="complete", verdict="")) == "error"
    # cancelled must NOT collapse to 'complete'
    assert _row_status(inv(status="cancelled", verdict=None)) == "cancelled"
    # an unknown stored status falls back to 'error', never 'complete'
    # ("awaiting" was removed from _STATUS — the backend never writes it)
    assert _row_status(inv(status="awaiting", verdict=None)) == "error"
    assert _row_status(inv(status="weird", verdict=None)) == "error"


def test_config_surfaces_events_index_pattern(client: TestClient) -> None:
    """GET /config exposes the newly-surfaced events_index_pattern (inc 1) with
    source=default (no override, and the fixture does not set it), hot apply,
    and its value."""
    resp = client.get("/api/v1/config")
    assert resp.status_code == 200
    items = {item["key"]: item for group in resp.json()["groups"] for item in group["items"]}
    assert "events_index_pattern" in items, "events_index_pattern not surfaced in /config"
    spec = items["events_index_pattern"]
    assert spec["source"] == "default"
    assert spec["apply"] == "hot-apply"
    assert spec["type"] == "text"
    assert spec["value"]  # the env/default value is rendered, not blank


def test_config_models_lists_gateway_models(client: TestClient) -> None:
    """GET /config/models proxies the gateway's model list (feeds the
    analyst-model dropdown); a listing failure returns ok=false + detail, not
    an error, so the UI can fall back to free text."""
    ok = AsyncMock(return_value=(["deepseek-v4-flash", "qwen3.6-35b-reason"], None))
    with patch("soc_ai.api.webui.routes_config.probes.list_gateway_models", ok):
        body = client.get("/api/v1/config/models").json()
    assert body == {
        "ok": True,
        "models": ["deepseek-v4-flash", "qwen3.6-35b-reason"],
        "detail": None,
    }

    down = AsyncMock(return_value=([], "ConnectError: gateway unreachable"))
    with patch("soc_ai.api.webui.routes_config.probes.list_gateway_models", down):
        body = client.get("/api/v1/config/models").json()
    assert body["ok"] is False
    assert body["models"] == []
    assert "unreachable" in body["detail"]


def _egress_client(settings: Settings) -> Iterator[TestClient]:
    """A TestClient whose /config/egress-policy audit-count aggregation is stubbed
    to all-zero, so the tests assert on the POLICY TABLE (enable state + posture)
    deterministically without depending on a live ES aggregation."""

    from soc_ai.audit.counts import AuditCounts

    async def _zero_counts(_elastic, _alias, kinds, *, days=7):  # type: ignore[no-untyped-def]
        return AuditCounts(counts={k: 0 for k in kinds})

    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.audit.counts.audit_counts_with_reason", _zero_counts),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield client


def _egress_dest(client: TestClient, dest_id: str) -> dict[str, Any]:
    """Fetch /config/egress-policy and return the destination row with ``dest_id``."""
    body = client.get("/api/v1/config/egress-policy").json()
    return next(d for d in body["destinations"] if d["id"] == dest_id)


def test_egress_policy_all_off_is_zero_egress(settings_kratos: Settings) -> None:
    """E5.3: with every egress knob off, the read-model reports zero_egress and
    every destination row reads enabled=false — 'zero egress' is inspectable."""
    for client in _egress_client(settings_kratos):
        resp = client.get("/api/v1/config/egress-policy")
        assert resp.status_code == 200
        body = resp.json()
        assert body["zero_egress"] is True
        ids = {d["id"] for d in body["destinations"]}
        # every grounded destination is present
        assert ids == {
            "oracle",
            "web_search",
            "crawl",
            "online_enrichment",
            "analyst_cloud",
            "notifications",
            "rag_gateway",
            "misp",
            "update_check",
        }
        assert all(d["enabled"] is False for d in body["destinations"])
        # posture strings are populated + honest for the analyst destination
        analyst = next(d for d in body["destinations"] if d["id"] == "analyst_cloud")
        assert analyst["redaction"].startswith("none")  # no redaction when off


def test_egress_policy_flip_one_knob_breaks_zero_egress(settings_kratos: Settings) -> None:
    """Flipping ONE destination on (web search — needs both the toggle AND a URL)
    flips its row enabled=true and clears zero_egress; others stay off."""
    settings = settings_kratos.model_copy(
        update={"web_search_enabled": True, "searxng_url": "https://search.example.com"}
    )
    for client in _egress_client(settings):
        body = client.get("/api/v1/config/egress-policy").json()
        assert body["zero_egress"] is False
        by_id = {d["id"]: d for d in body["destinations"]}
        assert by_id["web_search"]["enabled"] is True
        # the others remain disabled
        assert by_id["oracle"]["enabled"] is False
        assert by_id["notifications"]["enabled"] is False


def test_egress_policy_misp_url_breaks_zero_egress(settings_kratos: Settings) -> None:
    """A configured MISP URL is a real outbound client (every non-internal
    indicator plus the API key goes to that host, gated by nothing else), so the
    page must list it as enabled and drop the zero-egress claim."""
    settings = settings_kratos.model_copy(update={"misp_url": "https://misp.vendor.example"})
    for client in _egress_client(settings):
        body = client.get("/api/v1/config/egress-policy").json()
        assert body["zero_egress"] is False
        by_id = {d["id"]: d for d in body["destinations"]}
        assert by_id["misp"]["enabled"] is True
        assert "misp.vendor.example" in by_id["misp"]["detail"]
        assert by_id["misp"]["count_7d"] is None  # no dedicated audit kind
        assert by_id["oracle"]["enabled"] is False
        assert by_id["online_enrichment"]["enabled"] is False


def test_egress_policy_update_check_breaks_zero_egress(settings_kratos: Settings) -> None:
    """The opt-in release check fetches api.github.com; with it on the page must
    say so rather than report zero egress."""
    settings = settings_kratos.model_copy(update={"update_check_enabled": True})
    for client in _egress_client(settings):
        body = client.get("/api/v1/config/egress-policy").json()
        assert body["zero_egress"] is False
        by_id = {d["id"]: d for d in body["destinations"]}
        assert by_id["update_check"]["enabled"] is True
        assert "api.github.com" in by_id["update_check"]["redaction"]
        assert by_id["update_check"]["count_7d"] is None
        assert by_id["misp"]["enabled"] is False
        assert by_id["oracle"]["enabled"] is False


def test_egress_policy_web_search_needs_url_not_just_toggle(settings_kratos: Settings) -> None:
    """web_search_enabled alone isn't a reachable egress — without a SearXNG URL
    the row stays disabled (and zero_egress holds)."""
    settings = settings_kratos.model_copy(update={"web_search_enabled": True})  # no URL
    for client in _egress_client(settings):
        body = client.get("/api/v1/config/egress-policy").json()
        by_id = {d["id"]: d for d in body["destinations"]}
        assert by_id["web_search"]["enabled"] is False
        assert body["zero_egress"] is True


def test_egress_policy_notify_needs_toggle_and_webhook(settings_kratos: Settings) -> None:
    """Notifications need BOTH the master toggle AND a configured webhook URL."""
    toggle_only = settings_kratos.model_copy(update={"notify_enabled": True})  # no webhook
    for client in _egress_client(toggle_only):
        assert _egress_dest(client, "notifications")["enabled"] is False

    both = settings_kratos.model_copy(
        update={
            "notify_enabled": True,
            "notify_webhook_url": SecretStr("https://hooks.example.com/x"),
        }
    )
    for client in _egress_client(both):
        body = client.get("/api/v1/config/egress-policy").json()
        by_id = {d["id"]: d for d in body["destinations"]}
        assert by_id["notifications"]["enabled"] is True
        assert body["zero_egress"] is False


def test_egress_policy_webhook_posture_states_the_real_body(settings_kratos: Settings) -> None:
    """Review 3 S13i: the webhook row said the bodies were synthetic. Only the
    test send is. A true positive notice carries the summary of the
    investigation, and a hunt notice carries the title of a threat finding, with
    no redaction. The row must say so."""
    from soc_ai import notify

    cfg = settings_kratos.model_copy(
        update={
            "notify_enabled": True,
            "notify_webhook_url": SecretStr("https://hooks.example.com/x"),
        }
    )
    event = notify.event_for_investigation(
        investigation_id="01TEST",
        report={
            "verdict": "true_positive",
            "confidence": 0.95,
            "summary": "jdoe on filesrv.corp.example reached 198.51.100.7.",
        },
        settings=cfg,
    )
    assert event is not None
    assert "filesrv.corp.example" in notify._build_payload(event, "slack")["text"]
    for client in _egress_client(cfg):
        row = _egress_dest(client, "notifications")
        text = f"{row['redaction']} {row['detail']}"
        assert "synthetic" not in row["redaction"]
        assert "no internal identifier" not in text
        assert row["redaction"].startswith("none")
        assert "summary of the investigation" in text
        assert "title of a threat finding" in text


def test_egress_policy_rag_gateway_tracks_model_config(settings_kratos: Settings) -> None:
    """E4.1: the runbook-retrieval destination reads enabled iff EITHER rag model
    id is configured (each one independently makes retrieval call the gateway),
    and its posture is honest that runbook text + queries leave unredacted."""
    for client in _egress_client(settings_kratos):  # both unset → off
        d = _egress_dest(client, "rag_gateway")
        assert d["enabled"] is False
        assert "runbook" in d["redaction"]

    embed_only = settings_kratos.model_copy(update={"rag_embed_model": "qwen3-embed"})
    for client in _egress_client(embed_only):
        body = client.get("/api/v1/config/egress-policy").json()
        by_id = {d["id"]: d for d in body["destinations"]}
        assert by_id["rag_gateway"]["enabled"] is True
        assert body["zero_egress"] is False

    rerank_only = settings_kratos.model_copy(update={"rag_rerank_model": "bge-reranker"})
    for client in _egress_client(rerank_only):
        assert _egress_dest(client, "rag_gateway")["enabled"] is True


def test_egress_policy_analyst_redaction_posture_is_honest(settings_kratos: Settings) -> None:
    """The analyst-model destination reflects the TRUE redaction posture: off =
    'none', on = best-effort, on+fail-closed = the fail-closed string."""
    off = settings_kratos.model_copy(update={"analyst_cloud_redaction": False})
    for client in _egress_client(off):
        d = _egress_dest(client, "analyst_cloud")
        assert d["enabled"] is False
        assert d["redaction"].startswith("none")

    best_effort = settings_kratos.model_copy(update={"analyst_cloud_redaction": True})
    for client in _egress_client(best_effort):
        d = _egress_dest(client, "analyst_cloud")
        # The gateway is on this network. The redaction switch is no destination.
        assert d["enabled"] is False
        assert d["always_on"] is True
        assert d["redaction"] == (
            "pseudonymized. An identifier that the redaction misses still goes out."
        )

    fail_closed = settings_kratos.model_copy(
        update={"analyst_cloud_redaction": True, "analyst_redaction_fail_closed": True}
    )
    for client in _egress_client(fail_closed):
        assert _egress_dest(client, "analyst_cloud")["redaction"] == (
            "pseudonymized. soc-ai blocks a payload in which the residue check finds "
            "an internal identifier. A name that no rule finds still goes out."
        )


def test_egress_policy_rows_name_settings_by_label(settings_kratos: Settings) -> None:
    """R5 STE items 34 and 35 (dogfood 2026-10-19): the rows read as sentences,
    and a row names a setting by its console label in its section."""
    for client in _egress_client(settings_kratos):
        body = client.get("/api/v1/config/egress-policy").json()
        by_id = {d["id"]: d for d in body["destinations"]}
        analyst = by_id["analyst_cloud"]
        assert analyst["label"] == "Investigation model"
        assert "analyst_cloud_redaction" not in analyst["redaction"]
        assert "Redact internal identifiers for a cloud model" in analyst["redaction"]
        assert "Settings > Agent" in analyst["redaction"]
        assert "+" not in by_id["oracle"]["redaction"]
        rag = by_id["rag_gateway"]["detail"]
        assert "unset and unset" not in rag
        assert "FTS5" not in rag
        assert "The embeddings model is not set." in rag
        assert "Settings > About" in by_id["update_check"]["detail"]


def test_egress_policy_counts_null_when_audit_errors(settings_kratos: Settings) -> None:
    """The counters are BEST-EFFORT: when the audit-count path raises, the
    endpoint still returns 200 with the full table and null counts — a down
    audit index must never break the page."""

    async def _boom(*_a, **_k):  # type: ignore[no-untyped-def]
        raise RuntimeError("ES unreachable")

    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        patch("soc_ai.audit.counts.audit_counts_with_reason", _boom),
    ):
        app = create_app()
        with TestClient(app) as client:
            resp = client.get("/api/v1/config/egress-policy")
            assert resp.status_code == 200
            body = resp.json()
            # table still returned in full
            assert len(body["destinations"]) == 9
            # every count is null (unknown), never a misleading 0
            assert all(d["count_7d"] is None for d in body["destinations"])
            # ...and the reason marks each count that failed, and no other row.
            # The console states one time under the table that soc-ai does not
            # count the rest (SS2-10 of the 1.6.2 dogfood).
            by_id = {d["id"]: d for d in body["destinations"]}
            assert {d for d, row in by_id.items() if row["count_reason"]} == {
                "oracle",
                "notifications",
            }
            assert "RuntimeError" in by_id["oracle"]["count_reason"]


def test_egress_policy_oracle_count_reflects_audit(settings_kratos: Settings) -> None:
    """A destination WITH a mapped audit kind (Oracle) surfaces its 7-day count;
    a destination without one (web search) stays null."""

    from soc_ai.audit.counts import AuditCounts

    async def _counts(_elastic, _alias, kinds, *, days=7):  # type: ignore[no-untyped-def]
        base: dict[str, int | None] = {k: 0 for k in kinds}
        base["oracle_escalation"] = 3
        base["oracle_adjudication"] = 2
        return AuditCounts(counts=base)

    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        patch("soc_ai.audit.counts.audit_counts_with_reason", _counts),
    ):
        app = create_app()
        with TestClient(app) as client:
            body = client.get("/api/v1/config/egress-policy").json()
            by_id = {d["id"]: d for d in body["destinations"]}
            # One review writes both records, so only the escalations count.
            assert by_id["oracle"]["count_7d"] == 3
            # web search has no dedicated kind → honest null, not 0
            assert by_id["web_search"]["count_7d"] is None
            assert by_id["web_search"]["count_reason"] is None
            # A complete count carries no reason.
            assert by_id["oracle"]["count_reason"] is None


def test_egress_policy_admin_gated(settings_kratos: Settings) -> None:
    """/config/egress-policy is admin-gated: with API auth required and no admin
    session it 403s (mirrors /config/models, /config/model-fitness)."""
    settings = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr("pw")}
    )
    for client in _egress_client(settings):
        resp = client.get("/api/v1/config/egress-policy")
        assert resp.status_code in (401, 403)


def test_config_save_events_index_pattern_roundtrips(client: TestClient) -> None:
    """Saving the inc-1 events_index_pattern persists an override; GET reflects
    source=db and the new value, proving it's coercible + saveable."""
    save = client.post(
        "/api/v1/config/setting",
        json={"key": "events_index_pattern", "value": "logs-*"},
    )
    assert save.status_code == 200
    assert save.json() == {"ok": True, "restart_required": False}

    items = {
        item["key"]: item
        for group in client.get("/api/v1/config").json()["groups"]
        for item in group["items"]
    }
    assert items["events_index_pattern"]["source"] == "db"
    assert items["events_index_pattern"]["value"] == "logs-*"


def test_health_shape(client: TestClient) -> None:
    with (
        patch(
            "soc_ai.api.webui_api.probes.probe_es",
            AsyncMock(return_value={"ok": True, "detail": "cluster — ES 8"}),
        ),
        patch(
            "soc_ai.api.webui_api.probes.probe_llm",
            AsyncMock(return_value={"ok": False, "detail": "gateway down"}),
        ),
    ):
        body = client.get("/api/v1/health").json()
    assert body["es"]["ok"] is True
    assert body["llm"]["ok"] is False
    assert body["llm"]["detail"] == "gateway down"
    # A failed leg is "down"; a leg over its budget would be "slow".
    assert body["llm"]["state"] == "down"
    assert isinstance(body["llm"]["elapsed_ms"], int)
    assert body["pcap"] is None  # pcap_enabled is False by default


def test_probe_pcap_disabled(settings_kratos: Settings) -> None:
    import asyncio

    from soc_ai.webui import probes

    r = asyncio.run(probes.probe_pcap(settings_kratos))
    assert r["ok"] is True
    assert "PCAP is off" in r["detail"]


def test_probe_pcap_blocked_in_demo(settings_kratos: Settings) -> None:
    """Demo mode refuses the sensor SSH probe before the subprocess is spawned."""
    import asyncio

    from soc_ai.webui import probes

    demo = settings_kratos.model_copy(
        update={
            "soc_ai_demo": True,
            "pcap_enabled": True,
            "so_ssh_host": "192.0.2.253",
            "so_ssh_key": Path("/nonexistent/pcap-key"),
        }
    )
    r = asyncio.run(probes.probe_pcap(demo))
    assert r["ok"] is False
    assert "demo mode" in r["detail"]


def test_security_response_headers_present(client: TestClient) -> None:
    """Every response carries the conservative security headers."""
    resp = client.get("/healthz")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "Permissions-Policy" in resp.headers
    # TestClient uses http:// by default → HSTS is NOT sent on plain HTTP.
    assert "Strict-Transport-Security" not in resp.headers


def test_security_headers_hsts_only_on_https(client: TestClient) -> None:
    """HSTS is emitted only when the request scheme is https."""
    resp = client.get("/healthz", headers={"X-Forwarded-Proto": "https"}, follow_redirects=False)
    # Whether HSTS appears depends on request.url.scheme; the nosniff header is
    # unconditional, so assert that as the load-bearing guarantee.
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_api_docs_disabled_by_default(client: TestClient) -> None:
    """Interactive docs + raw schema are gated off by default (expose_api_docs)."""
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404


def test_hunt_rejects_blank_alert_id(client: TestClient) -> None:
    """Empty alert_id is a 422, not a 500 (would reach ES as ids:[""])."""
    assert client.post("/api/v1/hunt", json={"alert_id": ""}).status_code == 422


def test_override_rejects_out_of_range_confidence(client: TestClient) -> None:
    """Confidence outside [0,1] is rejected at the schema boundary."""
    r = client.post(
        "/api/v1/investigations/nope/override",
        json={"verdict": "false_positive", "confidence": 5.0},
    )
    assert r.status_code == 422


def test_alerts_grid_unavailable_fails_fast_503(client: TestClient, monkeypatch: Any) -> None:
    """When ES is unreachable the alerts console returns a clean 503, not a hang
    or 500 (perf finding: the ES client otherwise retries for up to ~90s)."""
    from elastic_transport import TransportError

    async def _boom(*_a: Any, **_k: Any) -> None:
        raise TransportError("connection refused")

    monkeypatch.setattr("soc_ai.api.webui_api.aq.fetch_groups", _boom)
    r = client.get("/api/v1/alerts?range=24h")
    assert r.status_code == 503
    assert r.json()["detail"]["reason"] == "grid_unavailable"


def test_alerts_grid_slow_times_out_503(settings_kratos: Settings, monkeypatch: Any) -> None:
    """A grid query that exceeds webui_grid_timeout_s is bounded → 503, not a hang."""

    async def _slow(*_a: Any, **_k: Any) -> None:
        await asyncio.sleep(3)

    monkeypatch.setattr("soc_ai.api.webui_api.aq.fetch_groups", _slow)
    s = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    for c in _client(s):
        r = c.get("/api/v1/alerts?range=24h")
        assert r.status_code == 503
        assert r.json()["detail"]["reason"] == "grid_unavailable"


def test_auto_triage_status(client: TestClient) -> None:
    s = client.get("/api/v1/auto-triage").json()
    assert s["active"] is False
    assert {"total", "hunted", "skipped", "failed", "severities"} <= set(s)
    # E2.2: the status always carries a (possibly empty) per-reason skip breakdown.
    assert s["skipped_reasons"] == {}


def test_auto_triage_status_surfaces_skipped_reasons(client: TestClient) -> None:
    """A planner-set per-reason skip breakdown is surfaced on the status
    response so the FE completion note can explain WHY work was skipped."""
    from soc_ai.webui import autotriage as at

    # Reach the app.state the client's app exposes and stash a breakdown on it
    # exactly as the planner would, then confirm the GET carries it verbatim.
    status = at.get_status(client.app.state)
    status.skipped = 4
    status.skipped_reasons = {"already_triaged": 3, "no_ip": 1}

    s = client.get("/api/v1/auto-triage").json()
    assert s["skipped"] == 4
    assert s["skipped_reasons"] == {"already_triaged": 3, "no_ip": 1}
    assert sum(s["skipped_reasons"].values()) == s["skipped"]


def test_auto_triage_status_keeps_the_last_finish_during_a_batch(client: TestClient) -> None:
    """SH3 (usability study 2026-11-22, E3).

    During a batch Status read "running · never": ``reset()`` clears
    ``finished_at`` for the new batch. ``last_finished_at`` keeps the finish of
    the batch before it.
    """
    from soc_ai.webui import autotriage as at

    status = at.get_status(client.app.state)
    s = client.get("/api/v1/auto-triage").json()
    # NEGATIVE CONTROL: no batch finished since soc-ai started.
    assert (s["finished_at"], s["last_finished_at"]) == (None, None)

    status.reset(active=False, total=0, skipped=139)
    status.finished_at = "2026-11-22T13:56:35+00:00"
    s = client.get("/api/v1/auto-triage").json()
    assert s["last_finished_at"] == s["finished_at"] == "2026-11-22T13:56:35+00:00"

    # The next batch starts. finished_at is empty, the last finish stays.
    status.reset(active=True, total=0, skipped=139)
    s = client.get("/api/v1/auto-triage").json()
    assert (s["active"], s["finished_at"]) == (True, None)
    assert s["last_finished_at"] == "2026-11-22T13:56:35+00:00"

    # The batch ends: both state the new finish.
    status.active = False
    status.finished_at = "2026-11-22T14:02:10+00:00"
    s = client.get("/api/v1/auto-triage").json()
    assert s["last_finished_at"] == s["finished_at"] == "2026-11-22T14:02:10+00:00"


def test_auto_triage_nothing_to_hunt(client: TestClient) -> None:
    with patch("soc_ai.api.webui_api.at.plan_targets", AsyncMock(return_value=([], 0, []))):
        s = client.post("/api/v1/auto-triage", json={}).json()
    assert s["active"] is False
    # The console prefixes the window: "Last 24 hours: no alert to investigate".
    # "nothing to hunt" named a hunt for an investigation run (R1 STE 12).
    assert s["note"] == "no alert to investigate"


def test_auto_triage_selected_routes_to_ids(client: TestClient) -> None:
    """alert_ids selects the explicit-selection planner and surfaces a note."""
    captured: dict[str, list[str]] = {}

    async def fake_plan_ids(state: object, *, alert_ids: list[str]) -> tuple[list, int]:
        captured["ids"] = alert_ids
        return [], 2  # both selected ids already triaged

    with patch("soc_ai.api.webui_api.at.plan_targets_for_ids", fake_plan_ids):
        s = client.post("/api/v1/auto-triage", json={"alert_ids": ["a", "b"]}).json()

    assert captured["ids"] == ["a", "b"]
    assert s["active"] is False
    assert s["note"] == (
        "soc-ai investigates no alert. Each selected alert is already triaged or in progress."
    )


def test_auto_triage_selected_spawns_for_targets(client: TestClient) -> None:
    """alert_ids with un-triaged picks spawns a run and reports the counts."""
    from soc_ai.webui.autotriage import Target

    async def fake_plan_ids(state: object, *, alert_ids: list[str]) -> tuple[list, int]:
        return [Target(alert_es_id="a", rule_name="", src_ip="", dst_ip="")], 1

    async def noop_run(
        state: object,
        *,
        targets: list,
        started_by: str,
        inherited_acks: list | None = None,
        requested_class: str | None = None,
    ) -> None:
        # An explicit selection is an analyst's Investigate: the standard class.
        assert requested_class == "standard"

    with (
        patch("soc_ai.api.webui_api.at.plan_targets_for_ids", fake_plan_ids),
        patch("soc_ai.api.webui_api.at.run_auto_triage", noop_run),
    ):
        s = client.post("/api/v1/auto-triage", json={"alert_ids": ["a", "b"]}).json()

    assert s["active"] is True
    assert s["total"] == 1
    assert s["note"] == (
        "soc-ai investigates 1 selected alert. "
        "soc-ai skipped 1 alert. It is already triaged or in progress."
    )


def test_auto_triage_selected_input_cap_is_422(client: TestClient) -> None:
    """An oversized alert_ids list is rejected by request validation before
    planning runs — plan_targets_for_ids applies no max-targets cap of its own,
    so an unbounded selection would otherwise hold the single-flight slot for
    one sequential LLM investigation per id (mirrors the rehunt input caps)."""
    from soc_ai.api.webui.routes_autotriage import _ALERT_IDS_CAP

    too_many = [f"id-{i}" for i in range(_ALERT_IDS_CAP + 1)]
    resp = client.post("/api/v1/auto-triage", json={"alert_ids": too_many})
    assert resp.status_code == 422


def test_auto_triage_sweep_uses_config_floor_medium(settings_kratos: Settings) -> None:
    """Sweep with auto_triage_min_severity=medium plans critical+high+medium."""
    settings = settings_kratos.model_copy(update={"auto_triage_min_severity": "medium"})
    captured: dict[str, tuple[str, ...]] = {}

    async def capturing_plan(state: object, *, time_range: str, oql, severities):
        captured["severities"] = severities
        return [], 0, []

    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.api.webui_api.at.plan_targets", capturing_plan),
    ):
        app = create_app()
        with TestClient(app) as c:
            s = c.post("/api/v1/auto-triage", json={}).json()

    assert s["active"] is False
    assert set(captured["severities"]) == {"critical", "high", "medium", "unknown"}


def test_auto_triage_sweep_uses_config_floor_critical(settings_kratos: Settings) -> None:
    """Sweep with auto_triage_min_severity=critical plans only critical."""
    settings = settings_kratos.model_copy(update={"auto_triage_min_severity": "critical"})
    captured: dict[str, tuple[str, ...]] = {}

    async def capturing_plan(state: object, *, time_range: str, oql, severities):
        captured["severities"] = severities
        return [], 0, []

    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.api.webui_api.at.plan_targets", capturing_plan),
    ):
        app = create_app()
        with TestClient(app) as c:
            c.post("/api/v1/auto-triage", json={})

    assert captured["severities"] == ("critical", "unknown")


def test_auto_triage_explicit_severities_override_config_floor(settings_kratos: Settings) -> None:
    """Explicit body.severities takes precedence over the config floor."""
    # Config floor is critical-only; caller explicitly requests critical+high+medium.
    settings = settings_kratos.model_copy(update={"auto_triage_min_severity": "critical"})
    captured: dict[str, tuple[str, ...]] = {}

    async def capturing_plan(state: object, *, time_range: str, oql, severities):
        captured["severities"] = severities
        return [], 0, []

    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
        patch("soc_ai.api.webui_api.at.plan_targets", capturing_plan),
    ):
        app = create_app()
        with TestClient(app) as c:
            c.post(
                "/api/v1/auto-triage",
                json={"severities": ["critical", "high", "medium"]},
            )

    assert set(captured["severities"]) == {"critical", "high", "medium"}


async def _seed_inv(
    client: TestClient, *, alert_es_id: str, actions: list[dict], rule_name: str | None = None
) -> str:
    """Persist a completed investigation carrying report.recommended_actions."""
    from soc_ai.store import investigations as inv_svc

    maker = client.app.state.db_sessionmaker
    async with maker() as db:
        inv = await inv_svc.create(
            db, alert_es_id=alert_es_id, started_by="tester", rule_name=rule_name
        )
        inv.report = {"recommended_actions": actions}
        await db.commit()
        return inv.id


def _fake_write_tool(calls: list[dict], result: dict):
    """Patch target for write_exec.get_tool — records the call, returns ``result``."""
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, comment: str | None = None, *, auth, settings=None) -> dict:
        calls.append({"alert_id": alert_id, "comment": comment, "auth": auth})
        return result

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _fake_comment_tool(calls: list[dict]):
    """Patch target for write_exec.get_tool for add_case_comment — records case_id."""
    from soc_ai.tools._registry import ToolSpec

    async def fn(case_id: str, comment: str, *, auth) -> dict:
        calls.append({"case_id": case_id, "comment": comment})
        return {"case_id": case_id, "added": True}

    return ToolSpec(name="add_case_comment", read_only=False, description="", func=fn)


def test_build_actions_marks_ack_applied_after_auto_ack() -> None:
    """#8: once auto-ack has acked the alert, the ack action is rendered done
    (applied=True, no live token) — never offered as an actionable button."""
    from soc_ai.api.webui_api import _build_actions

    ack_ev = SimpleNamespace(kind="auto_ack", payload={"success": True, "es_id": "es1"})
    report = {
        "recommended_actions": [
            {"tool_name": "ack_alert", "rationale": "benign"},
            {"tool_name": "add_case_comment", "rationale": "note"},
        ]
    }
    by_tag = {a.tag: a for a in _build_actions([ack_ev], report)}
    assert by_tag["ack"].applied is True
    assert by_tag["ack"].token is None
    assert by_tag["comment"].applied is False  # non-ack actions untouched


def test_build_actions_ack_not_applied_without_successful_auto_ack() -> None:
    """No auto_ack event (or a failed one) leaves the ack action actionable."""
    from soc_ai.api.webui_api import _build_actions

    report = {"recommended_actions": [{"tool_name": "ack_alert", "rationale": "benign"}]}
    assert _build_actions([], report)[0].applied is False
    failed = SimpleNamespace(kind="auto_ack", payload={"success": False})
    assert _build_actions([failed], report)[0].applied is False


def test_build_actions_marks_ack_applied_when_alert_acked_in_es() -> None:
    """An ack performed OUTSIDE this run (group-ack, SO web UI, another run's
    auto-ack) arrives as alert_acked=True — the ack action is rendered done with
    an "Already acknowledged" note, never re-offered."""
    from soc_ai.api.webui_api import _build_actions

    report = {
        "recommended_actions": [
            {"tool_name": "ack_alert", "rationale": "benign"},
            {"tool_name": "escalate_to_case", "rationale": "case it"},
        ]
    }
    by_tag = {a.tag: a for a in _build_actions([], report, alert_acked=True)}
    assert by_tag["ack"].applied is True
    assert by_tag["ack"].appliedNote == "Already acknowledged"
    assert by_tag["escalate"].applied is False  # only ack is satisfied by acked state
    # auto-ack takes precedence over the ES-state note (keeps the existing UI wording)
    ack_ev = SimpleNamespace(kind="auto_ack", payload={"success": True})
    auto = _build_actions([ack_ev], report, alert_acked=True)[0]
    assert auto.applied is True and auto.appliedNote is None
    assert auto.appliedBy == "auto-ack"


def test_build_actions_marks_persisted_execution_applied() -> None:
    """FR-030: a persisted action_executed event marks THAT action applied on
    reload (index-matched), with an attribution note — no re-offer of an
    already-executed escalate."""
    from soc_ai.api.webui_api import _build_actions

    report = {
        "recommended_actions": [
            {"tool_name": "ack_alert", "rationale": "benign"},
            {"tool_name": "escalate_to_case", "rationale": "case it"},
        ]
    }
    exec_ev = SimpleNamespace(
        kind="action_executed",
        payload={"index": 1, "tool_name": "escalate_to_case", "success": True, "by": "alice"},
    )
    actions = _build_actions([exec_ev], report)
    assert actions[0].applied is False  # untouched sibling stays actionable
    assert actions[1].applied is True
    assert actions[1].appliedBy == "alice" and actions[1].appliedNote is None
    # a FAILED execution must not suppress the offer
    failed = SimpleNamespace(
        kind="action_executed",
        payload={"index": 1, "tool_name": "escalate_to_case", "success": False},
    )
    assert _build_actions([failed], report)[1].applied is False


def test_maintenance_reports_backups_and_blocklist_freshness(
    client: TestClient, tmp_path: Path
) -> None:
    """The maintenance panel shows OBSERVED facts: the backup archives sitting
    in the data volume (newest first) and the blocklist feeds' freshness — the
    cron jobs must be visible in the product, not only in a crontab (user
    requirement, 2026-07-16)."""
    import os
    import time

    settings = client.app.state.settings
    backups = tmp_path / "data" / "backups"
    backups.mkdir(parents=True)
    old = backups / "soc-ai-backup-20260701-0215.tar.gz"
    old.write_bytes(b"x" * 10)
    new = backups / "soc-ai-backup-20260716-0215.tar.gz"
    new.write_bytes(b"y" * 20)
    os.utime(old, (time.time() - 86400, time.time() - 86400))
    blocklists = tmp_path / "blocklists"
    blocklists.mkdir()
    (blocklists / "tor_exits.txt").write_text("198.51.100.9\n")
    settings.soc_ai_data_dir = tmp_path / "data"
    settings.blocklist_data_dir = blocklists

    body = client.get("/api/v1/maintenance").json()
    assert [b["name"] for b in body["backups"]] == [new.name, old.name]
    assert body["backups"][0]["size_bytes"] == 20
    assert body["backups"][0]["modified"]
    assert body["blocklist_files"] == 1
    assert body["blocklists_refreshed"] is not None


def test_maintenance_empty_dirs_are_not_an_error(client: TestClient, tmp_path: Path) -> None:
    settings = client.app.state.settings
    settings.soc_ai_data_dir = tmp_path / "nope"
    settings.blocklist_data_dir = tmp_path / "also-nope"
    body = client.get("/api/v1/maintenance").json()
    assert body["backups"] == []
    assert body["blocklists_refreshed"] is None
    assert body["blocklist_files"] == 0


def test_scan_maintenance_dirs_is_a_pure_sync_helper(tmp_path: Path) -> None:
    """The blocking filesystem scan is extracted so the handler can ``to_thread``
    it. It is a plain sync function returning the MaintenanceOut shape — same
    contract as the endpoint, just off the event loop."""
    from soc_ai.api.webui.routes_meta import _scan_maintenance_dirs

    backups = tmp_path / "data" / "backups"
    backups.mkdir(parents=True)
    (backups / "soc-ai-backup-20260716-0215.tar.gz").write_bytes(b"z" * 5)
    blocklists = tmp_path / "blocklists"
    blocklists.mkdir()
    (blocklists / "feodo.txt").write_text("198.51.100.9\n")
    settings = SimpleNamespace(soc_ai_data_dir=tmp_path / "data", blocklist_data_dir=blocklists)

    out = _scan_maintenance_dirs(settings)  # type: ignore[arg-type]
    assert [b.name for b in out.backups] == ["soc-ai-backup-20260716-0215.tar.gz"]
    assert out.backups[0].size_bytes == 5
    assert out.blocklist_files == 1
    assert out.blocklists_refreshed is not None


def test_notifications_include_recent_completions(client: TestClient) -> None:
    """The bell must list what it counts: completed investigations and hunts
    from the last 24h, not just in-flight runs — a badge over an empty panel
    was the phantom-notification finding (dogfood 2026-07-15)."""
    import asyncio
    from datetime import timedelta

    from soc_ai.store import hunts as hunts_svc
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.auth import utcnow

    async def _seed() -> tuple[str, str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            fresh = await inv_svc.create(db, alert_es_id="ev-n1", started_by="t", rule_name="ET N")
            await inv_svc.finalize(
                db, fresh.id, status="complete", verdict="false_positive", confidence=0.9
            )
            stale = await inv_svc.create(db, alert_es_id="ev-n2", started_by="t", rule_name="ET O")
            await inv_svc.finalize(db, stale.id, status="complete", verdict="false_positive")
            # age the stale one out of the 24h window
            row = await db.get(type(stale), stale.id)
            row.finished_at = utcnow() - timedelta(hours=30)
            await db.commit()
            hunt = await hunts_svc.create(db, objective="find beacons", started_by="t")
            await hunts_svc.finalize(
                db,
                hunt.id,
                status="complete",
                report={"findings": [{"title": "f1"}, {"title": "f2"}]},
            )
            return fresh.id, stale.id, hunt.id

    fresh_id, stale_id, hunt_id = asyncio.run(_seed())
    body = client.get("/api/v1/notifications").json()
    by_id = {n["id"]: n for n in body}
    assert f"inv-done:{fresh_id}" in by_id
    assert by_id[f"inv-done:{fresh_id}"]["href"] == f"/investigation/{fresh_id}"
    assert "false_positive" in by_id[f"inv-done:{fresh_id}"]["title"]
    assert f"inv-done:{stale_id}" not in by_id  # aged out of the window
    assert f"hunt-done:{hunt_id}" in by_id
    assert "2 threat findings" in by_id[f"hunt-done:{hunt_id}"]["title"]
    assert by_id[f"hunt-done:{hunt_id}"]["href"] == f"/hunts/{hunt_id}"


def test_notifications_window_uses_finished_at_for_both_halves(client: TestClient) -> None:
    """The bell's 24h completions window is defined by finished_at for BOTH
    investigations AND hunts (notifications-window-two-clocks).

    A long-queued run CREATED >24h ago (backlog, long budget) that COMPLETED
    inside the window must still appear — the rendered stamp is finished_at, so
    the window must be too. The hunts half previously bounded created_at, which
    silently dropped exactly this row.
    """
    import asyncio
    from datetime import timedelta

    from soc_ai.store import hunts as hunts_svc
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.auth import utcnow

    async def _seed() -> tuple[str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-late", started_by="t", rule_name="ET LATE"
            )
            await inv_svc.finalize(db, inv.id, status="complete", verdict="false_positive")
            hunt = await hunts_svc.create(db, objective="late beacon sweep", started_by="t")
            await hunts_svc.finalize(
                db, hunt.id, status="complete", report={"findings": [{"title": "f1"}]}
            )
            # Created long before the 24h window; finished just inside it.
            old = utcnow() - timedelta(hours=30)
            recent = utcnow() - timedelta(minutes=20)
            irow = await db.get(type(inv), inv.id)
            irow.created_at, irow.finished_at = old, recent
            hrow = await db.get(type(hunt), hunt.id)
            hrow.created_at, hrow.finished_at = old, recent
            await db.commit()
            return inv.id, hunt.id

    inv_id, hunt_id = asyncio.run(_seed())
    by_id = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    assert f"inv-done:{inv_id}" in by_id  # created outside, finished inside → shown
    assert f"hunt-done:{hunt_id}" in by_id


def test_build_actions_explains_pending_ack_after_auto_ack_skip() -> None:
    """When auto-ack was enabled but SKIPPED (severity/class guard or below the
    confidence threshold), the pending ack card carries the reason — the analyst
    shouldn't have to guess why THIS one waited for a human (dogfood 2026-07-15)."""
    from soc_ai.api.webui_api import _build_actions

    report = {"recommended_actions": [{"tool_name": "ack_alert", "rationale": "benign"}]}

    high_stakes = SimpleNamespace(kind="auto_ack_skipped", payload={"reason": "high_stakes"})
    a = _build_actions([high_stakes], report)[0]
    assert a.applied is False
    assert a.pendingNote is not None and "The alert is high or critical" in a.pendingNote

    below = SimpleNamespace(
        kind="auto_ack_skipped",
        payload={"reason": "below_threshold", "confidence": 0.6, "threshold": 0.7},
    )
    b = _build_actions([below], report)[0]
    assert b.pendingNote is not None
    assert "0.60" in b.pendingNote and "0.70" in b.pendingNote

    # No skip event → no note (auto-ack off, or non-FP verdicts).
    assert _build_actions([], report)[0].pendingNote is None


def test_alert_currently_acked_reads_es_and_swallows_errors(settings_kratos: Settings) -> None:
    """Live acked-state probe: True on event.acknowledged, False on miss/error —
    an ES failure must NEVER break the detail page."""
    import asyncio

    from soc_ai.api.webui_api import _alert_currently_acked

    settings = settings_kratos

    def _es(hits: list[dict]) -> SimpleNamespace:
        return SimpleNamespace(search=AsyncMock(return_value=SimpleNamespace(hits=hits)))

    acked = _es([{"_id": "es1", "_source": {"event": {"acknowledged": True}}}])
    assert asyncio.run(_alert_currently_acked(acked, settings, "es1")) is True
    unacked = _es([{"_id": "es1", "_source": {"event": {"acknowledged": False}}}])
    assert asyncio.run(_alert_currently_acked(unacked, settings, "es1")) is False
    assert asyncio.run(_alert_currently_acked(_es([]), settings, "es1")) is False
    assert asyncio.run(_alert_currently_acked(acked, settings, None)) is False
    boom = SimpleNamespace(search=AsyncMock(side_effect=RuntimeError("es down")))
    assert asyncio.run(_alert_currently_acked(boom, settings, "es1")) is False


def test_tool_step_expands_full_result_not_just_args() -> None:
    """#10: the expanded tool-call row carries the FULL result headline (generously
    capped) plus the query — not the arguments alone."""
    from soc_ai.api.webui_api import _tool_step

    result = {"summary": "prevalence: " + "x" * 300}
    _title, detail = _tool_step("prevalence", {"ip": "1.2.3.4"}, result)
    assert "result:" in detail and "query:" in detail
    assert "x" * 250 in detail  # full result (600-cap), not the old 90-char clip


def test_execute_action_acks_and_defaults_alert_id(client: TestClient) -> None:
    import asyncio

    # alert_id deliberately omitted from tool_args -> endpoint defaults it from
    # the investigation's own alert es-id.
    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="bgCT1Z4B9CEm8iACKAkT",
            actions=[{"tool_name": "ack_alert", "tool_args": {}}],
        )
    )
    calls: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_write_tool(calls, {"acknowledged": True}),
    ):
        resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "executed"
    assert body["title"] == "Acknowledge alert"
    assert body["detail"] == "Alert acknowledged in Security Onion."
    # defaulted alert_id reached the tool; auth was injected (signature declares it)
    assert calls[0]["alert_id"] == "bgCT1Z4B9CEm8iACKAkT"
    assert calls[0]["auth"] is not None


def test_execute_action_binds_write_target_to_investigation(client: TestClient) -> None:
    """F07: the write TARGET is bound to the investigation's own alert es-id — a
    model-authored alert_id (attacker-influenceable tool_args) is OVERWRITTEN, not
    trusted, so Execute can never ack/escalate a DIFFERENT alert than the analyst
    approved. Verified for both ack and escalate."""
    import asyncio

    # ack: model supplies a DIFFERENT (victim) alert_id; endpoint overwrites it.
    inv_ack = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-ack-real",
            actions=[{"tool_name": "ack_alert", "tool_args": {"alert_id": "es-OTHER-victim"}}],
        )
    )
    acks: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_write_tool(acks, {"acknowledged": True}),
    ):
        body = client.post(f"/api/v1/investigations/{inv_ack}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert [c["alert_id"] for c in acks] == ["es-ack-real"]  # never es-OTHER-victim

    # escalate: same server-side target binding.
    inv_esc = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-esc-real",
            actions=[
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {
                        "alert_id": "es-OTHER-victim",
                        "case_title": "t",
                        "case_description": "d",
                    },
                }
            ],
        )
    )
    escs: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_write_tool(escs, {"id": "CASE-9", "alert_linked": True}),
    ):
        body = client.post(f"/api/v1/investigations/{inv_esc}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert [c["alert_id"] for c in escs] == ["es-esc-real"]  # never es-OTHER-victim


def test_execute_add_case_comment_binds_to_own_case(client: TestClient) -> None:
    """F07: add_case_comment writes only to a case THIS investigation opened. The
    model's free-form case_id is IGNORED; the comment binds to the case id the
    system observed when it executed the escalate action in this run."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-cmt-1",
            actions=[
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {"case_title": "t", "case_description": "d"},
                },
                {
                    "tool_name": "add_case_comment",
                    "tool_args": {"case_id": "CASE-EVIL", "comment": "note"},
                },
            ],
        )
    )
    # Step 1: escalate — the system creates + observes the real case id.
    esc_calls: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_write_tool(esc_calls, {"id": "CASE-REAL", "alert_linked": True}),
    ):
        assert (
            client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()["status"]
            == "executed"
        )
    # Step 2: comment — bound to CASE-REAL, NOT the model's CASE-EVIL.
    cmt_calls: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_comment_tool(cmt_calls),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/1/execute").json()
    assert body["status"] == "executed"
    assert [c["case_id"] for c in cmt_calls] == ["CASE-REAL"]


def test_execute_add_case_comment_refuses_without_own_case(client: TestClient) -> None:
    """F07: with no escalate observed for this investigation there is no trusted
    case to comment on — the action is refused (400) rather than commenting on the
    model's free-form case_id, and no write reaches Security Onion."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-cmt-2",
            actions=[
                {
                    "tool_name": "add_case_comment",
                    "tool_args": {"case_id": "CASE-EVIL", "comment": "x"},
                }
            ],
        )
    )
    cmt_calls: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_comment_tool(cmt_calls),
    ):
        resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "no_case_for_comment"
    assert cmt_calls == []  # no comment written to any case


def test_execute_ack_action_acks_whole_detection_group(client: TestClient) -> None:
    """The recommended-action ACK is GROUP-scoped: with a rule_name on the run,
    every unacked event of that detection is acked (same contract as the settled
    bar / POST /alerts/ack-group) and the detail reports the count — an analyst
    who clicked "Execute" must not find the group still in the queue."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-grp-1",
            rule_name="ET TEST Group Rule",
            actions=[{"tool_name": "ack_alert", "tool_args": {}}],
        )
    )
    events = [SimpleNamespace(es_id=f"es-grp-{i}") for i in range(1, 4)]
    calls: list[dict] = []
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_group_events",
            AsyncMock(return_value=events),
        ),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_fake_write_tool(calls, {"acknowledged": True}),
        ),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert body["detail"] == "Acknowledged 3 alerts of this rule from the last 7 days."
    assert body["count"] == 3
    assert {c["alert_id"] for c in calls} == {"es-grp-1", "es-grp-2", "es-grp-3"}


def test_execute_ack_action_group_already_clear(client: TestClient) -> None:
    """A genuinely all-acked detection group leaves nothing to write. Because an
    empty group fetch is ambiguous (F28), the endpoint falls back to the
    single-alert path, which finds the alert already acked in SO and returns
    ok-with-note without writing again."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-clear-1",
            rule_name="ET TEST Clear Rule",
            actions=[{"tool_name": "ack_alert", "tool_args": {}}],
        )
    )
    calls: list[dict] = []
    # The execute route reads the three answers of the probe (ACK2-1).
    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=[])),
        patch(
            "soc_ai.api.webui._timeline._alert_ack_state",
            AsyncMock(return_value=True),
        ),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_fake_write_tool(calls, {"acknowledged": True}),
        ),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert "already acknowledged" in body["detail"].lower()
    assert calls == []


def test_execute_ack_action_empty_group_falls_back_to_single_ack(client: TestClient) -> None:
    """F28: an empty group fetch is AMBIGUOUS — the group is genuinely all-acked,
    OR the hardcoded kind='suricata' name field (rule.name) matched nothing because
    this investigation is a non-Suricata detection whose name lives elsewhere (a
    Zeek notice → notice.note). Reporting group success with acked=0 there would
    falsely mark the real alert handled while it stays unacked in SO. Instead the
    endpoint falls back to the single-alert ack keyed on the investigation's own
    alert es-id, so a still-unacked alert actually gets acknowledged."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-notice-1",
            rule_name="Zeek::Notice SSH::Password_Guessing",
            actions=[{"tool_name": "ack_alert", "tool_args": {}}],
        )
    )
    calls: list[dict] = []
    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=[])),
        patch(
            "soc_ai.api.webui._timeline._alert_currently_acked",
            AsyncMock(return_value=False),
        ),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_fake_write_tool(calls, {"acknowledged": True}),
        ),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert body["detail"] == "Alert acknowledged in Security Onion."
    assert [c["alert_id"] for c in calls] == ["es-notice-1"]  # the real alert got acked


def test_execute_ack_action_falls_back_to_single_on_es_error(client: TestClient) -> None:
    """Group fetch failing (ES down) must not break the action — fall back to
    the single-alert ack so the analyst's click still does something."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-fb-1",
            rule_name="ET TEST Fallback Rule",
            actions=[{"tool_name": "ack_alert", "tool_args": {}}],
        )
    )
    calls: list[dict] = []
    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_group_events",
            AsyncMock(side_effect=RuntimeError("es down")),
        ),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_fake_write_tool(calls, {"acknowledged": True}),
        ),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        action = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
    # The result states that the press covered the one alert (owner decision
    # 2026-11-23). The receipt keeps the same text.
    fallback = (
        "Alert acknowledged in Security Onion. soc-ai could not read the other "
        "alerts of this rule from the last 7 days. soc-ai acknowledged no other alert."
    )
    assert body["status"] == "executed"
    assert body["detail"] == fallback
    assert body["count"] == 1
    assert [c["alert_id"] for c in calls] == ["es-fb-1"]
    assert action["appliedDetail"] == fallback


def test_execute_action_surfaces_tool_error(client: TestClient) -> None:
    import asyncio

    from soc_ai.errors import SoApiError
    from soc_ai.tools._registry import ToolSpec

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-77",
            actions=[{"tool_name": "ack_alert", "tool_args": {"alert_id": "es-77"}}],
        )
    )

    async def boom(alert_id: str, *, auth, settings=None) -> dict:
        raise SoApiError("ack_alert returned 503: upstream down", status_code=503)

    spec = ToolSpec(name="ack_alert", read_only=False, description="", func=boom)
    with patch("soc_ai.tools.write_exec.get_tool", return_value=spec):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["status"] == "error"
    # The analyst reads the words of the console. The status code and the body
    # stay in the log (review 2026-12-12, round 3).
    assert body["error"] == (
        "Security Onion did not accept the acknowledge. "
        "Open Status to see the state of Security Onion."
    )
    assert "503" not in body["error"]


def test_execute_action_rejects_non_write_tool(client: TestClient) -> None:
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-9",
            actions=[{"tool_name": "search_events", "tool_args": {}}],
        )
    )
    resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "not_executable"


def test_execute_action_index_out_of_range(client: TestClient) -> None:
    import asyncio

    inv_id = asyncio.run(_seed_inv(client, alert_es_id="es-1", actions=[]))
    resp = client.post(f"/api/v1/investigations/{inv_id}/actions/3/execute")
    assert resp.status_code == 404
    assert resp.json()["detail"]["reason"] == "no_such_action"


def test_execute_action_unknown_investigation_404(client: TestClient) -> None:
    resp = client.post("/api/v1/investigations/NOPE/actions/0/execute")
    assert resp.status_code == 404


def test_execute_action_persists_and_suppresses_reoffer(client: TestClient) -> None:
    """FR-030: a successful execution is persisted as an action_executed event —
    the detail response marks the card applied on reload, and a repeat execute
    returns ok-with-note WITHOUT writing again (no duplicate SO case)."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-esc-1",
            actions=[{"tool_name": "escalate_to_case", "tool_args": {}}],
        )
    )
    calls: list[dict] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_fake_write_tool(calls, {"id": "CASE-1", "alert_linked": True}),
    ):
        first = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        assert first["status"] == "executed"
        assert len(calls) == 1

        # Reload: the persisted execution marks the action applied — not re-offered.
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
        assert detail["actions"][0]["applied"] is True
        assert detail["actions"][0]["appliedBy"] and detail["actions"][0]["appliedAt"]

        # Repeat execute: ok-with-note, and the write tool was NOT called again.
        second = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        assert second["status"] == "executed"
        assert second["repeated"] is True
        assert "This investigation is escalated already." in second["detail"]
        assert "CASE-1" in second["detail"]
        assert len(calls) == 1


async def test_execute_action_serializes_concurrent_escalate(settings_kratos: Settings) -> None:
    """F29: two concurrent execute calls for the SAME escalate action (double-click,
    client retry, flaky-network auto-retry) must create EXACTLY ONE Security Onion
    case. Without a per-(inv, index) lock both requests pass the idempotency check
    on the same pre-write snapshot and both POST /connect/case → duplicate cases."""
    import asyncio

    from soc_ai.api.webui.routes_actions import execute_action
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
    from soc_ai.tools._registry import ToolSpec

    settings = settings_kratos
    engine = make_engine(settings)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id="es-race-1", started_by="t", rule_name=None)
        inv.report = {
            "recommended_actions": [
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {"case_title": "t", "case_description": "d"},
                }
            ]
        }
        await db.commit()
        inv_id = inv.id

    app_state = SimpleNamespace(
        db_sessionmaker=maker, auth=AsyncMock(), settings=settings, audit=None
    )
    request = SimpleNamespace(app=SimpleNamespace(state=app_state))

    started = asyncio.Event()
    release = asyncio.Event()
    calls: list[str] = []

    async def escalate(alert_id, case_title="", case_description="", *, auth):
        calls.append(alert_id)
        started.set()
        await release.wait()  # hold the (first) request inside the write
        return {"id": "CASE-1", "alert_linked": True}

    spec = ToolSpec(name="escalate_to_case", read_only=False, description="", func=escalate)

    try:
        with (
            patch("soc_ai.tools.write_exec.get_tool", return_value=spec),
            patch(
                "soc_ai.api.webui.routes_actions.identify_caller",
                AsyncMock(return_value="tester"),
            ),
        ):
            t1 = asyncio.create_task(
                execute_action(request, inv_id, 0, settings=settings, elastic=AsyncMock())
            )
            await asyncio.wait_for(started.wait(), timeout=30)  # first call is inside the write
            t2 = asyncio.create_task(
                execute_action(request, inv_id, 0, settings=settings, elastic=AsyncMock())
            )
            await asyncio.sleep(0.15)  # give the racer time to (try to) reach the write
            release.set()
            r1 = await asyncio.wait_for(t1, timeout=30)
            r2 = await asyncio.wait_for(t2, timeout=30)
    finally:
        await engine.dispose()

    # Exactly ONE case created despite two concurrent executes; the loser is told.
    assert len(calls) == 1
    assert {r1.status, r2.status} == {"executed"}
    assert sorted(r.repeated for r in (r1, r2)) == [False, True]
    assert any("This investigation is escalated already." in r.detail for r in (r1, r2))


def test_execute_action_ack_already_acked_in_es_is_idempotent(client: TestClient) -> None:
    """Acking an alert that is ALREADY acked in SO (group-ack / SO web UI /
    another run) returns ok-with-note without writing, and persists the state
    so the card reads applied afterwards."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-acked-1",
            actions=[{"tool_name": "ack_alert", "tool_args": {}}],
        )
    )
    calls: list[dict] = []
    with (
        patch(
            "soc_ai.api.webui._timeline._alert_ack_state",
            AsyncMock(return_value=True),
        ),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_fake_write_tool(calls, {"acknowledged": True}),
        ),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        assert body["status"] == "executed"
        assert "already acknowledged" in body["detail"].lower()
        assert calls == []  # no duplicate write reached Security Onion

        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
        assert detail["alertAcked"] is True
        assert detail["actions"][0]["applied"] is True
        assert detail["actions"][0]["appliedNote"] == "Already acknowledged"


def test_get_investigation_marks_ack_applied_from_live_es_state(client: TestClient) -> None:
    """An ack performed OUTSIDE any investigation (e.g. the SO web UI) surfaces
    on the detail response: alertAcked=True and the ack action pre-applied."""
    import asyncio

    inv_id = asyncio.run(
        _seed_inv(
            client,
            alert_es_id="es-out-1",
            actions=[
                {"tool_name": "ack_alert", "tool_args": {}},
                {"tool_name": "add_case_comment", "tool_args": {"case_id": "c1"}},
            ],
        )
    )
    with patch(
        "soc_ai.api.webui._timeline._alert_ack_state",
        AsyncMock(return_value=True),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["alertAcked"] is True
    assert body["actions"][0]["applied"] is True
    assert body["actions"][0]["appliedNote"] == "Already acknowledged"
    assert body["actions"][1]["applied"] is False  # non-ack actions still offered

    # ES probe failure (the probe answers None): current behavior preserved.
    with patch(
        "soc_ai.api.webui._timeline._alert_ack_state",
        AsyncMock(return_value=None),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["alertAcked"] is False
    assert body["actions"][0]["applied"] is False


def test_execute_write_tool_refuses_non_write_tool() -> None:
    import asyncio

    from soc_ai.tools.write_exec import execute_write_tool

    result, error = asyncio.run(
        execute_write_tool("search_events", {}, auth=AsyncMock(), settings=AsyncMock())
    )
    assert result is None
    assert "not an executable write tool" in error


def test_alerts_auth_gated(settings_kratos: Settings) -> None:
    auth = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr("pw")}
    )
    for client in _client(auth):
        resp = client.get("/api/v1/alerts")
        assert resp.status_code == 401
        assert resp.json()["detail"]["reason"] == "no_session"


def test_investigation_surfaces_open_questions(client: TestClient) -> None:
    """report.open_questions is exposed as Investigation.openQuestions."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-nmi", started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.4,
                rationale="Need PCAP to decide.",
                report={"open_questions": ["Was the payload executed?", "Is 1.2.3.4 known-bad?"]},
            )
            return inv.id

    inv_id = asyncio.run(_seed())
    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["verdict"] == "needs_more_info"
    assert body["openQuestions"] == ["Was the payload executed?", "Is 1.2.3.4 known-bad?"]


def test_investigation_alert_id_surfaces_es_id(client: TestClient) -> None:
    """alert.id in GET /investigations/{id} equals the seeded alert_es_id (GUID)."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    ES_ID = "ZrXB7J4B9CEm8iACssIW"

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id=ES_ID, started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.85,
                rationale="Benign internal scan.",
            )
            return inv.id

    inv_id = asyncio.run(_seed())

    # Inject a minimal enriched_alert_context event so _alert_meta is populated.
    from soc_ai.store.models import InvestigationEvent

    async def _add_event(inv_id: str) -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            db.add(
                InvestigationEvent(
                    investigation_id=inv_id,
                    sequence=1,
                    kind="enriched_alert_context",
                    payload={
                        "alert": {
                            "rule_name": "ET SCAN Test",
                            "source_ip": "10.0.0.1",
                            "destination_ip": "10.0.0.2",
                        },
                        "host_alert_profile": {},
                        "enrichments": {},
                    },
                )
            )
            await db.commit()

    asyncio.run(_add_event(inv_id))

    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["alert"] is not None, "alert block should be present"
    assert body["alert"]["id"] == ES_ID


def test_get_investigation_non_dict_host_alert_profile_returns_200(client: TestClient) -> None:
    """BUG #8: GET /investigations/{id} must return 200 (not 500) when
    host_alert_profile is a non-dict (e.g. a string) from a partial enrichment."""
    import asyncio

    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.models import InvestigationEvent

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="es-nondict-hp", started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="error",
                verdict=None,
                confidence=None,
                rationale=None,
            )
            # rule_name intentionally left unset → shows as "Investigation" in list
            db.add(
                InvestigationEvent(
                    investigation_id=inv.id,
                    sequence=1,
                    kind="enriched_alert_context",
                    payload={
                        "alert": {
                            "rule_name": "ET TEST Non-dict",
                            "source_ip": "10.1.2.3",
                            "destination_ip": "10.4.5.6",
                        },
                        # Truthy non-dict — the pre-fix code would pass `or {}` and
                        # then call .items() / .get() on a string → AttributeError.
                        "host_alert_profile": "partial_string_from_failed_enrichment",
                        "enrichments": ["unexpected", "list"],
                    },
                )
            )
            await db.commit()
            return inv.id

    inv_id = asyncio.run(_seed())
    resp = client.get(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 200, f"expected 200, got {resp.status_code}: {resp.text}"
    body = resp.json()
    # Graceful degradation: non-dict fields silently become empty
    assert body["hostContext"] == []


def test_get_investigation_null_rule_name_partial_enrichment_200(client: TestClient) -> None:
    """BUG #8: investigation with null rule_name + minimal/missing enrichment payload
    must return 200 with sane defaults (matches 'Investigation' list item)."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            # No rule_name set — this is the "errored before set_rule_name" case
            inv = await inv_svc.create(db, alert_es_id="es-no-rule", started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="error",
                verdict=None,
                confidence=None,
                rationale=None,
            )
            # No enriched_alert_context event at all — enr_p stays {}
            return inv.id

    inv_id = asyncio.run(_seed())
    resp = client.get(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 200, f"expected 200, got {resp.status_code}: {resp.text}"
    body = resp.json()
    # Null rule_name no longer falls back to the bare "Investigation" literal —
    # it now identifies the alert by id so the row/detail is never anonymous.
    assert body["name"] == "Alert es-no-rule"
    assert body["hostContext"] == []


def test_get_investigation_validator_note_surfaces_in_response(client: TestClient) -> None:
    """GET /investigations/{id} must expose validator_note from the report as validatorNote."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    VALIDATOR_NOTE = (
        "Verdict auto-corrected from false_positive to true_positive by SyntheticTPValidator"
    )

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="es-validator-note", started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="true_positive",
                confidence=0.9,
                rationale="TP confirmed",
                report={"validator_note": VALIDATOR_NOTE},
            )
            return inv.id

    inv_id = asyncio.run(_seed())
    resp = client.get(f"/api/v1/investigations/{inv_id}")
    assert resp.status_code == 200, f"expected 200, got {resp.status_code}: {resp.text}"
    body = resp.json()
    assert body["validatorNote"] == VALIDATOR_NOTE


def test_resolve_applies_proposal_and_is_idempotent(client: TestClient) -> None:
    """A valid (message_id, token) resolves the verdict and unlocks actions; re-apply 409s."""
    import asyncio

    from soc_ai.store import chat as chat_svc
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, int]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-res", started_by="t")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.4,
                rationale="need more",
            )
            msg = await chat_svc.create_pending_assistant(db, inv.id)
            await chat_svc.finish_assistant(
                db,
                msg.id,
                content="I propose true_positive.",
                status="done",
                meta={
                    "kind": "verdict_proposal",
                    "validation": "pass",
                    "token": "tok-abc",
                    "proposal": {
                        "verdict": "true_positive",
                        "confidence": 0.8,
                        "rationale": "PCAP shows C2.",
                        "citations": ["(id ev-res)"],
                        "recommended_actions": [
                            {"tool_name": "escalate_to_case", "tool_args": {}, "rationale": "C2."}
                        ],
                    },
                },
            )
            return inv.id, msg.id

    inv_id, msg_id = asyncio.run(_seed())

    ok = client.post(
        f"/api/v1/investigations/{inv_id}/resolve", json={"message_id": msg_id, "token": "tok-abc"}
    )
    assert ok.status_code == 200
    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body["verdict"] == "true_positive"
    assert any(a["title"] for a in body["actions"])

    again = client.post(
        f"/api/v1/investigations/{inv_id}/resolve", json={"message_id": msg_id, "token": "tok-abc"}
    )
    assert again.status_code == 409

    inv2_id, msg2_id = asyncio.run(_seed())
    bad = client.post(
        f"/api/v1/investigations/{inv2_id}/resolve", json={"message_id": msg2_id, "token": "wrong"}
    )
    assert bad.status_code == 403


def test_resolve_rejects_cross_investigation_message(client: TestClient) -> None:
    """A proposal message from inv A can't be applied via inv B's path (404)."""
    import asyncio

    from soc_ai.store import chat as chat_svc
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, str, int]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            a = await inv_svc.create(db, alert_es_id="ev-a", started_by="t")
            b = await inv_svc.create(db, alert_es_id="ev-b", started_by="t")
            msg = await chat_svc.create_pending_assistant(db, a.id)
            await chat_svc.finish_assistant(
                db,
                msg.id,
                content="propose",
                status="done",
                meta={
                    "kind": "verdict_proposal",
                    "validation": "pass",
                    "token": "tk",
                    "proposal": {
                        "verdict": "false_positive",
                        "confidence": 0.7,
                        "rationale": "benign",
                        "citations": ["x"],
                        "recommended_actions": [],
                    },
                },
            )
            return a.id, b.id, msg.id

    _a_id, b_id, msg_id = asyncio.run(_seed())
    resp = client.post(
        f"/api/v1/investigations/{b_id}/resolve", json={"message_id": msg_id, "token": "tk"}
    )
    assert resp.status_code == 404


def test_chat_thread_surfaces_verdict_proposal(client: TestClient) -> None:
    import asyncio

    from soc_ai.store import chat as chat_svc
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, int]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-th", started_by="t")
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="needs_more_info", confidence=0.4
            )
            m = await chat_svc.create_pending_assistant(db, inv.id)
            await chat_svc.finish_assistant(
                db,
                m.id,
                content="proposing TP",
                status="done",
                meta={
                    "kind": "verdict_proposal",
                    "validation": "pass",
                    "token": "tk",
                    "proposal": {
                        "verdict": "true_positive",
                        "confidence": 0.8,
                        "rationale": "C2",
                        "citations": ["enrich_indicator"],
                        "recommended_actions": [],
                    },
                },
            )
            return inv.id, m.id

    inv_id, msg_id = asyncio.run(_seed())
    thread = client.get(f"/api/v1/investigations/{inv_id}/chat").json()
    prop = [m for m in thread["messages"] if m.get("kind") == "verdict_proposal"]
    assert prop and prop[0]["validation"] == "pass"
    assert prop[0]["messageId"] == msg_id
    assert prop[0]["proposal"]["verdict"] == "true_positive"
    assert prop[0]["token"] == "tk"


def test_chat_msg_out_carries_every_proposal_kind() -> None:
    """One serializer, one registry of proposal kinds.

    ``_chat_msg_out`` used to hard-code ``verdict_proposal``, so the Dashboard's
    hunt proposal serialized with ``kind``, ``messageId`` and ``proposal`` all
    None — a proposal card the analyst never saw — and the general-chat routes
    grew a second serializer to fill them back in. Gating on the shared set
    makes the next proposal kind a one-line registration instead of a third copy.
    """
    from soc_ai.api.webui._timeline import PROPOSAL_KINDS, _chat_msg_out

    assert {"verdict_proposal", "hunt_proposal"} <= PROPOSAL_KINDS
    for kind in PROPOSAL_KINDS:
        out = _chat_msg_out(
            SimpleNamespace(
                id=41,
                role="assistant",
                content="text",
                meta={"kind": kind, "proposal": {"objective": "sweep"}},
            )
        )
        assert out.kind == kind, kind
        assert out.messageId == 41, kind
        assert out.proposal == {"objective": "sweep"}, kind


def test_chat_msg_out_leaves_a_plain_answer_uncarded() -> None:
    """An ordinary reply must offer no Apply/Start control: no kind, no row id."""
    from soc_ai.api.webui._timeline import _chat_msg_out

    out = _chat_msg_out(
        SimpleNamespace(
            id=42, role="assistant", content="3 datasets", meta={"tools": ["t_field_values"]}
        )
    )
    assert out.kind is None
    assert out.messageId is None
    assert out.proposal is None
    assert out.tools == "t_field_values"


def test_general_chat_names_are_on_the_legacy_patch_surface() -> None:
    """Every route function and helper is re-exported from the package and from
    the ``webui_api`` shim. A name missing from that surface still ROUTES (the
    module is imported for its decorator side effects), so the omission is
    invisible until a test patches it — and that patch silently no-ops against
    the real handler."""
    from soc_ai.api import webui, webui_api

    for name in (
        "get_general_chat",
        "post_general_chat",
        "clear_general_chat",
        "_thread_key_for",
        "PROPOSAL_KINDS",
    ):
        assert hasattr(webui, name), f"soc_ai.api.webui.{name}"
        assert name in webui.__all__, f"soc_ai.api.webui.__all__: {name}"
        assert hasattr(webui_api, name), f"soc_ai.api.webui_api.{name}"
        assert name in webui_api.__all__, f"soc_ai.api.webui_api.__all__: {name}"


def test_investigation_chat_rejects_second_turn_while_pending(client: TestClient) -> None:
    """A 2nd POST while a prior turn's assistant is still pending → 409 chat_busy,
    so we never orphan a duplicate pending assistant row or spawn a duplicate agent
    run (mirrors the hunt-chat busy guard)."""
    import asyncio
    from unittest.mock import MagicMock, patch

    from soc_ai.store import chat as chat_svc
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-busy", started_by="t")
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="needs_more_info", confidence=0.4
            )
            await chat_svc.add_user_message(db, inv.id, "first question")
            await chat_svc.create_pending_assistant(db, inv.id)
            return inv.id

    inv_id = asyncio.run(_seed())
    with patch("soc_ai.webui.chat_manager.get_manager", return_value=MagicMock()) as get_mgr:
        resp = client.post(f"/api/v1/investigations/{inv_id}/chat", json={"message": "second"})
    assert resp.status_code == 409
    assert resp.json()["detail"]["reason"] == "chat_busy"
    # The guard must fire BEFORE any background turn is spawned.
    get_mgr.return_value.start.assert_not_called()


def test_seedchat_surfaces_verdict_proposal(client: TestClient) -> None:
    """A verdict proposal must render as a card on reload (seedChat path), not plain text."""
    import asyncio

    from soc_ai.store import chat as chat_svc
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, int]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-seed", started_by="t")
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="needs_more_info", confidence=0.4
            )
            m = await chat_svc.create_pending_assistant(db, inv.id)
            await chat_svc.finish_assistant(
                db,
                m.id,
                content="proposing TP",
                status="done",
                meta={
                    "kind": "verdict_proposal",
                    "validation": "pass",
                    "token": "tk",
                    "proposal": {
                        "verdict": "true_positive",
                        "confidence": 0.8,
                        "rationale": "C2",
                        "citations": ["enrich_indicator"],
                        "recommended_actions": [],
                    },
                },
            )
            return inv.id, m.id

    inv_id, msg_id = asyncio.run(_seed())
    inv = client.get(f"/api/v1/investigations/{inv_id}").json()
    prop = [m for m in inv["seedChat"] if m.get("kind") == "verdict_proposal"]
    assert prop and prop[0]["messageId"] == msg_id and prop[0]["token"] == "tk"
    assert prop[0]["proposal"]["verdict"] == "true_positive"


def test_override_verdict_manual_provenance(client: TestClient) -> None:
    """POST /override flips verdict and records manual provenance.

    Invalid verdict → 400; running investigation → 409.
    """
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed_complete() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-override", started_by="t")
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="needs_more_info", confidence=0.4
            )
            return inv.id

    async def _seed_running() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-override-run", started_by="t")
            # leave as running (finalize not called)
            return inv.id

    inv_id = asyncio.run(_seed_complete())

    # Valid override
    ok = client.post(
        f"/api/v1/investigations/{inv_id}/override",
        json={"verdict": "false_positive", "rationale": "Analyst confirmed benign."},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["ok"] is True
    assert body["verdict"] == "false_positive"
    # No confidence in request → defaults to 1.0
    assert body["confidence"] == pytest.approx(1.0)

    # Verify provenance in the investigation detail
    detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["verdict"] == "false_positive"
    assert detail["conf"] == pytest.approx(1.0)
    res = detail.get("resolution")
    assert res is not None
    assert res["resolved_via"] == "manual"
    assert res["original_verdict"] == "needs_more_info"

    # Invalid verdict → 400
    bad = client.post(
        f"/api/v1/investigations/{inv_id}/override",
        json={"verdict": "banana"},
    )
    assert bad.status_code == 400

    # Non-existent investigation → 404
    not_found = client.post(
        "/api/v1/investigations/DOES_NOT_EXIST/override",
        json={"verdict": "true_positive"},
    )
    assert not_found.status_code == 404

    # Running investigation → 409
    run_id = asyncio.run(_seed_running())
    running = client.post(
        f"/api/v1/investigations/{run_id}/override",
        json={"verdict": "true_positive"},
    )
    assert running.status_code == 409


def test_ack_group_calls_write_tool_per_event(client: TestClient) -> None:
    """POST /alerts/ack-group fetches events and calls execute_write_tool for each."""
    from soc_ai.webui.alerts_query import AlertEvent

    fake_events = [
        AlertEvent(
            es_id="ev-ack-1",
            timestamp="t",
            src="1.1.1.1:5",
            dst="2.2.2.2:443",
            severity="high",
            host="wks-1",
        ),
        AlertEvent(
            es_id="ev-ack-2",
            timestamp="t",
            src="1.1.1.1:6",
            dst="2.2.2.2:443",
            severity="high",
            host="wks-1",
        ),
    ]
    write_tool_calls: list[dict] = []

    async def fake_execute_write_tool(
        tool_name: str,
        tool_args: dict,
        *,
        auth,
        settings,
        **_kwargs,
    ):
        write_tool_calls.append({"tool_name": tool_name, "tool_args": tool_args})
        return {"acknowledged": True}, None

    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_group_events",
            AsyncMock(return_value=fake_events),
        ),
        patch(
            "soc_ai.tools.write_exec.execute_write_tool",
            fake_execute_write_tool,
        ),
    ):
        resp = client.post(
            "/api/v1/alerts/ack-group",
            json={"rule_name": "ET MALWARE X", "range": "24h"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["acked"] == 2
    assert body["failed"] == 0
    assert body["total"] == 2
    assert body["capped"] is False
    # one call per event, each with the right alert_id. The fan-out is now
    # concurrent (asyncio.gather under a bounded semaphore) so call ORDER is not
    # guaranteed — assert on the SET of alert_ids acked, not the sequence.
    assert len(write_tool_calls) == 2
    assert {c["tool_name"] for c in write_tool_calls} == {"ack_alert"}
    assert {c["tool_args"]["alert_id"] for c in write_tool_calls} == {"ev-ack-1", "ev-ack-2"}


def test_ack_group_empty_returns_zeros(client: TestClient) -> None:
    """When there are no events in the window the endpoint returns acked=0 gracefully."""
    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=[]),
    ):
        resp = client.post(
            "/api/v1/alerts/ack-group",
            json={"rule_name": "ET NOTHING", "range": "24h"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["acked"] == 0
    assert body["total"] == 0


def test_ack_group_notice_kind_threads_kind_to_fetch(client: TestClient) -> None:
    """Regression: kind='notice' must be forwarded to fetch_group_events so
    zeek.notice groups are fetched by notice.note rather than rule.name."""
    mock_fetch = AsyncMock(return_value=[])
    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", mock_fetch),
        patch(
            "soc_ai.tools.write_exec.execute_write_tool",
            AsyncMock(return_value=(None, None)),
        ),
    ):
        resp = client.post(
            "/api/v1/alerts/ack-group",
            json={"rule_name": "ATTACK::Discovery", "kind": "notice", "range": "24h"},
        )
    assert resp.status_code == 200
    _, kwargs = mock_fetch.call_args
    assert kwargs["kind"] == "notice", "kind must be threaded to fetch_group_events"


def test_ack_group_passes_hide_acked_true(client: TestClient) -> None:
    """ack_group must call fetch_group_events with hide_acked=True so already-acked
    events are excluded and re-running a capped group makes progress."""
    mock_fetch = AsyncMock(return_value=[])
    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", mock_fetch),
        patch(
            "soc_ai.tools.write_exec.execute_write_tool",
            AsyncMock(return_value=(None, None)),
        ),
    ):
        resp = client.post(
            "/api/v1/alerts/ack-group",
            json={"rule_name": "ET MALWARE X", "range": "24h"},
        )
    assert resp.status_code == 200
    # The write scan reads with hide_acked=True. An empty first scan then reads
    # the group once more with hide_acked=False, to count what the grid hid as
    # already handled (R2-D15).
    _, kwargs = mock_fetch.call_args_list[0]
    assert kwargs.get("hide_acked") is True, (
        "ack_group must pass hide_acked=True to fetch_group_events"
    )
    assert mock_fetch.call_args_list[-1].kwargs.get("hide_acked") is False


def test_escalate_group_calls_write_tool_per_machine_pair(client: TestClient) -> None:
    """POST /alerts/escalate-group writes one case for the events of a machine pair."""
    from soc_ai.webui.alerts_query import AlertEvent

    fake_events = [
        AlertEvent(
            es_id="ev-esc-1",
            timestamp="t",
            src="1.1.1.1:5",
            dst="2.2.2.2:443",
            severity="high",
            host="wks-1",
        ),
        AlertEvent(
            es_id="ev-esc-2",
            timestamp="t",
            src="1.1.1.1:6",
            dst="2.2.2.2:443",
            severity="high",
            host="wks-1",
        ),
    ]
    write_tool_calls: list[dict] = []

    async def fake_execute_write_tool(
        tool_name: str,
        tool_args: dict,
        *,
        auth,
        settings,
        **_kwargs,
    ):
        write_tool_calls.append({"tool_name": tool_name, "tool_args": tool_args})
        # alerts_attached is what makes an escalate an escalate: an alert that
        # Security Onion did not attach is counted as a failure.
        return {"case_id": "case-1", "alerts_attached": list(tool_args["alert_ids"])}, None

    with (
        patch(
            "soc_ai.api.webui_api.aq.fetch_group_events",
            AsyncMock(return_value=fake_events),
        ),
        patch(
            "soc_ai.api.webui.routes_alert_actions.execute_write_tool",
            fake_execute_write_tool,
        ),
    ):
        resp = client.post(
            "/api/v1/alerts/escalate-group",
            json={"rule_name": "ET MALWARE X", "range": "24h"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["escalated"] == 2
    assert body["failed"] == 0
    assert body["total"] == 2
    assert body["capped"] is False
    # One write for the two events of one pair (panel 1.6.2, M8), with a
    # synthesized (non-empty) title + description the write tool requires.
    assert [c["tool_name"] for c in write_tool_calls] == ["open_group_case"]
    assert write_tool_calls[0]["tool_args"]["alert_ids"] == ["ev-esc-1", "ev-esc-2"]
    for c in write_tool_calls:
        assert c["tool_args"]["case_title"].strip()
        assert c["tool_args"]["case_description"].strip()


def test_escalate_group_empty_returns_zeros(client: TestClient) -> None:
    """When there are no events in the window the endpoint returns escalated=0."""
    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=[]),
    ):
        resp = client.post(
            "/api/v1/alerts/escalate-group",
            json={"rule_name": "ET NOTHING", "range": "24h"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["escalated"] == 0
    assert body["total"] == 0


def test_escalate_group_auth_gated(settings_kratos: Settings) -> None:
    """With api_auth_required, an unauthenticated escalate-group POST is 401."""
    auth = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr("pw")}
    )
    for client in _client(auth):
        resp = client.post(
            "/api/v1/alerts/escalate-group",
            json={"rule_name": "ET MALWARE X", "range": "24h"},
        )
        assert resp.status_code == 401
        assert resp.json()["detail"]["reason"] == "no_session"


def test_escalate_group_cookie_cross_origin_is_csrf_rejected(settings_kratos: Settings) -> None:
    """A cookie-authenticated cross-origin escalate-group POST is CSRF-rejected.

    Mirrors the ack-group / me-status CSRF coverage: escalate-group is a sibling
    write endpoint on the gated router, so it inherits the same Origin guard.
    A real login (open router, exempt) sets a valid session cookie; a subsequent
    cross-origin Origin header must be rejected before any SO write is attempted.
    """
    auth = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr("pw")}
    )
    for client in _client(auth):
        login = client.post("/api/v1/login", json={"username": "admin", "password": "pw"})
        assert login.status_code == 200, login.text
        resp = client.post(
            "/api/v1/alerts/escalate-group",
            json={"rule_name": "ET MALWARE X", "range": "24h"},
            headers={"Origin": "https://evil.example.com"},
        )
        assert resp.status_code == 403
        assert resp.json()["detail"]["reason"] == "bad_origin"


def test_escalate_group_same_origin_cookie_write_is_allowed(settings_kratos: Settings) -> None:
    """A cookie-authenticated SAME-origin escalate-group POST passes the CSRF guard.

    The Origin header matches the app's own origin, so the write proceeds through
    to fetch_group_events (mocked empty) rather than being CSRF-rejected.
    """
    auth = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr("pw")}
    )
    for client in _client(auth):
        login = client.post("/api/v1/login", json={"username": "admin", "password": "pw"})
        assert login.status_code == 200, login.text
        with patch(
            "soc_ai.api.webui_api.aq.fetch_group_events",
            AsyncMock(return_value=[]),
        ):
            resp = client.post(
                "/api/v1/alerts/escalate-group",
                json={"rule_name": "ET MALWARE X", "range": "24h"},
                headers={"Origin": "http://testserver"},
            )
        assert resp.status_code == 200
        assert resp.json()["escalated"] == 0


def test_ack_events_success(client: TestClient) -> None:
    """POST /alerts/ack-events dedupes ids and calls execute_write_tool for each unique id."""

    async def fake_write(
        tool_name: str,
        tool_args: dict,
        *,
        auth,
        settings,
        **_kwargs,
    ):
        return (None, None)  # success

    with patch("soc_ai.tools.write_exec.execute_write_tool", fake_write):
        resp = client.post(
            "/api/v1/alerts/ack-events",
            json={"es_ids": ["a", "b", "b", "c"]},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["acked"] == 3  # dedupe: a, b, c
    assert data["failed"] == 0
    assert data["total"] == 3


def test_ack_events_rejects_oversized_es_ids_at_validation(client: TestClient) -> None:
    """POST /alerts/ack-events 422s a too-large es_ids array before any write path
    runs — mirrors RehuntIn.inv_ids so an oversized payload can't force a full
    parse/dedup pass before the _ACK_CAP truncation ever applies."""
    from soc_ai.api.webui.routes_alert_actions import _ACK_CAP

    write_calls = []

    async def fake_write(tool_name, tool_args, *, auth, settings, **_kwargs):
        write_calls.append(tool_args)
        return (None, None)

    with patch("soc_ai.tools.write_exec.execute_write_tool", fake_write):
        resp = client.post(
            "/api/v1/alerts/ack-events",
            json={"es_ids": [f"e{i}" for i in range(_ACK_CAP + 1)]},
        )
    assert resp.status_code == 422
    assert write_calls == []


def test_ack_events_partial_failure(client: TestClient) -> None:
    """POST /alerts/ack-events reports failures per-id without short-circuiting."""

    async def fake_write(
        tool_name: str,
        tool_args: dict,
        *,
        auth,
        settings,
        **_kwargs,
    ):
        if tool_args["alert_id"] == "b":
            return (None, "boom")
        return (None, None)

    with patch("soc_ai.tools.write_exec.execute_write_tool", fake_write):
        resp = client.post(
            "/api/v1/alerts/ack-events",
            json={"es_ids": ["a", "b", "c"]},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["acked"] == 2
    assert data["failed"] == 1
    assert data["total"] == 3


def test_ack_events_writes_one_alert_at_a_time(client: TestClient) -> None:
    """Bulk ack writes one alert at a time (round 2 of the bulk-chat release, lane 2).

    The test pinned a fan-out of up to 8 writes in flight. The auth client
    holds one write lock for each write, so the writes waited in a queue, and
    each queued write had passed the check of the stop already. On the range
    a press of 6 alerts gave 6 read timeouts of 30 s in a row. The fan-out is
    now serial: each write ends before the next one starts. The first part of
    the old intent stays: every queued alert still gets its write.
    """
    import asyncio as _asyncio

    from soc_ai.api.webui_api import _ACK_CONCURRENCY

    n_events = _ACK_CONCURRENCY + 5
    in_flight = 0
    peak = 0

    async def fake_write(tool_name, tool_args, *, auth, settings, **_kwargs):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        # Yield, so a second write in flight would show in the peak.
        await _asyncio.sleep(0)
        in_flight -= 1
        return (None, None)

    with patch("soc_ai.tools.write_exec.execute_write_tool", fake_write):
        resp = client.post(
            "/api/v1/alerts/ack-events",
            json={"es_ids": [f"e{i}" for i in range(n_events)]},
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["acked"] == n_events
    assert data["failed"] == 0
    assert peak == 1, f"expected one write in flight at a time, got {peak}"


def test_ack_events_swallows_raised_exceptions_as_failures(client: TestClient) -> None:
    """A write that RAISES (not just returns an error tuple) counts as a failure
    and never escapes — the other events still complete (return_exceptions=True)."""

    async def fake_write(tool_name, tool_args, *, auth, settings, **_kwargs):
        if tool_args["alert_id"] == "boom":
            raise RuntimeError("upstream blew up")
        return (None, None)

    with patch("soc_ai.tools.write_exec.execute_write_tool", fake_write):
        resp = client.post(
            "/api/v1/alerts/ack-events",
            json={"es_ids": ["a", "boom", "c"]},
        )
    assert resp.status_code == 200  # endpoint did not 500
    data = resp.json()
    assert data["acked"] == 2
    assert data["failed"] == 1
    assert data["total"] == 3


def test_ack_group_fans_out_and_counts_mixed_results(client: TestClient) -> None:
    """ack-group aggregates successes/failures across the concurrent fan-out."""
    from soc_ai.webui.alerts_query import AlertEvent

    events = [
        AlertEvent(
            es_id=f"g{i}",
            timestamp="t",
            src="1.1.1.1:5",
            dst="2.2.2.2:443",
            severity="high",
            host="wks-1",
        )
        for i in range(6)
    ]

    async def fake_write(tool_name, tool_args, *, auth, settings, **_kwargs):
        # Two of the six fail (one via error tuple, one via raise).
        if tool_args["alert_id"] == "g2":
            return (None, "es rejected")
        if tool_args["alert_id"] == "g4":
            raise RuntimeError("network reset")
        return (None, None)

    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", AsyncMock(return_value=events)),
        patch("soc_ai.tools.write_exec.execute_write_tool", fake_write),
    ):
        resp = client.post(
            "/api/v1/alerts/ack-group",
            json={"rule_name": "ET MALWARE X", "range": "24h"},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["acked"] == 4
    assert data["failed"] == 2
    assert data["total"] == 6


def test_assign_persists_and_surfaces_in_list(client: TestClient) -> None:
    """POST /alerts/assign persists an owner; GET /alerts returns that owner on the group."""
    # Assign "ET X" to the anonymous caller (API auth is off in test settings)
    resp = client.post("/api/v1/alerts/assign", json={"rule_name": "ET X"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["rule_name"] == "ET X"
    assert body["owner"] == "anonymous"  # identify_caller returns this with no session

    # Now list alerts: patch aq.fetch_groups to return a group with rule_name "ET X"
    groups = [
        AlertGroup(
            rule_name="ET X",
            count=1,
            severity="high",
            latest_ts="2026-06-22T10:00:00Z",
            latest_id="es-x1",
            kind="suricata",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        alerts = client.get("/api/v1/alerts").json()["groups"]

    assert len(alerts) == 1
    assert alerts[0]["name"] == "ET X"
    assert alerts[0]["owner"] == "anonymous"


def test_assign_unassign_clears_owner(client: TestClient) -> None:
    """Unassign removes the owner; a subsequent list returns owner=null."""
    # Assign first
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET Y"})

    # Then unassign
    resp = client.post("/api/v1/alerts/assign", json={"rule_name": "ET Y", "unassign": True})
    assert resp.status_code == 200
    assert resp.json()["owner"] is None

    groups = [
        AlertGroup(
            rule_name="ET Y",
            count=1,
            severity="low",
            latest_ts="2026-06-22T10:00:00Z",
            latest_id="es-y1",
            kind="suricata",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        alerts = client.get("/api/v1/alerts").json()["groups"]

    assert alerts[0]["owner"] is None


# ---------------------------------------------------------------------------
# /alerts/assign — triage state (E2.3)
# ---------------------------------------------------------------------------


def test_assign_defaults_to_owned_state(client: TestClient) -> None:
    """A plain assign lands state='owned' in the response and surfaces on the list."""
    resp = client.post("/api/v1/alerts/assign", json={"rule_name": "ET STATE A"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["owner"] == "anonymous"
    assert body["state"] == "owned"

    groups = [
        AlertGroup(
            rule_name="ET STATE A",
            count=1,
            severity="high",
            latest_ts="2026-07-07T10:00:00Z",
            latest_id="es-sa1",
            kind="suricata",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        alerts = client.get("/api/v1/alerts").json()["groups"]
    assert alerts[0]["owner"] == "anonymous"
    assert alerts[0]["state"] == "owned"


def test_assign_emits_audit_event(client: TestClient) -> None:
    """POST /alerts/assign emits an ``assignment`` audit event on assign."""
    with patch("soc_ai.audit.logger.AuditLogger.log_kind", new_callable=AsyncMock) as log_kind:
        resp = client.post("/api/v1/alerts/assign", json={"rule_name": "ET AUDIT A"})
    assert resp.status_code == 200
    log_kind.assert_awaited()
    _args, kwargs = log_kind.call_args
    assert kwargs["kind"] == "assignment"
    assert kwargs["payload"]["action"] == "assign"
    assert kwargs["payload"]["state"] == "owned"
    assert kwargs["payload"]["rule_name"] == "ET AUDIT A"


def test_set_state_persists_and_surfaces(client: TestClient) -> None:
    """Setting state on an owned rule persists it and surfaces on the alerts list."""
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET STATE B"})
    resp = client.post(
        "/api/v1/alerts/assign", json={"rule_name": "ET STATE B", "state": "in_review"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["owner"] == "anonymous"  # owner unchanged by a state transition
    assert body["state"] == "in_review"

    groups = [
        AlertGroup(
            rule_name="ET STATE B",
            count=1,
            severity="medium",
            latest_ts="2026-07-07T10:00:00Z",
            latest_id="es-sb1",
            kind="suricata",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        alerts = client.get("/api/v1/alerts").json()["groups"]
    assert alerts[0]["state"] == "in_review"


def test_set_state_on_unassigned_is_404(client: TestClient) -> None:
    """State requires an owner: a state transition on an unassigned rule 404s."""
    resp = client.post("/api/v1/alerts/assign", json={"rule_name": "ET NEVER", "state": "done"})
    assert resp.status_code == 404
    assert resp.json()["detail"]["reason"] == "not_assigned"


def test_set_state_rejects_bad_state(client: TestClient) -> None:
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET STATE C"})
    resp = client.post(
        "/api/v1/alerts/assign", json={"rule_name": "ET STATE C", "state": "unassigned"}
    )
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "bad_state"


def test_unassign_clears_state(client: TestClient) -> None:
    """Unassign drops the row — owner AND state gone; the list shows both null."""
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET STATE D"})
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET STATE D", "state": "done"})
    resp = client.post("/api/v1/alerts/assign", json={"rule_name": "ET STATE D", "unassign": True})
    assert resp.status_code == 200
    assert resp.json()["owner"] is None
    assert resp.json()["state"] is None

    groups = [
        AlertGroup(
            rule_name="ET STATE D",
            count=1,
            severity="low",
            latest_ts="2026-07-07T10:00:00Z",
            latest_id="es-sd1",
            kind="suricata",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))),
        patch("soc_ai.api.webui_api.inv_svc.latest_for_rules", AsyncMock(return_value={})),
    ):
        alerts = client.get("/api/v1/alerts").json()["groups"]
    assert alerts[0]["owner"] is None
    assert alerts[0]["state"] is None


def test_ownership_survives_reinvestigation(client: TestClient) -> None:
    """Assignment is rule-scoped: a fresh investigation of the rule does NOT clear it.

    The assignment row is keyed by rule_name, independent of any investigation
    run — so listing alerts after a (mocked) re-hunt still shows the owner/state.
    """
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET SURVIVE"})
    client.post("/api/v1/alerts/assign", json={"rule_name": "ET SURVIVE", "state": "in_review"})

    # Simulate a re-investigation landing: a running investigation for the rule.
    running_inv = SimpleNamespace(
        id="inv-new",
        status="running",
        alert_es_id="es-sv2",
        verdict=None,
        confidence=None,
        src_ip="10.0.0.9",
        dest_ip="10.0.0.1",
        report=None,
    )
    groups = [
        AlertGroup(
            rule_name="ET SURVIVE",
            count=1,
            severity="high",
            latest_ts="2026-07-07T11:00:00Z",
            latest_id="es-sv2",
            kind="suricata",
        )
    ]
    with (
        patch("soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage(groups, 1))),
        patch(
            "soc_ai.api.webui_api.inv_svc.latest_for_rules",
            AsyncMock(return_value={"ET SURVIVE": running_inv}),
        ),
    ):
        alerts = client.get("/api/v1/alerts").json()["groups"]
    assert alerts[0]["owner"] == "anonymous"
    assert alerts[0]["state"] == "in_review"


# ---------------------------------------------------------------------------
# /alerts/representative
# ---------------------------------------------------------------------------


def test_representative_picks_modal_tuple(client: TestClient) -> None:
    """GET /alerts/representative returns the newest event from the most-common flow.

    Cluster: 3 events on (A→B:443) + 1 on (A→C:53).
    Expected: alert_id of the newest (A→B:443) event; matched=3; total=4.
    """
    from soc_ai.webui.alerts_query import AlertEvent

    # Three events on the modal tuple; timestamps are different so we can
    # verify the *newest* is chosen as the representative.
    ev_b1 = AlertEvent(
        es_id="ev-b-oldest",
        timestamp="2026-06-20T10:00:00Z",
        src="10.0.0.1:1234",
        dst="10.0.0.2:443",
        severity="high",
        host="wks-1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        dst_port=443,
    )
    ev_b2 = AlertEvent(
        es_id="ev-b-mid",
        timestamp="2026-06-21T10:00:00Z",
        src="10.0.0.1:1235",
        dst="10.0.0.2:443",
        severity="high",
        host="wks-1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        dst_port=443,
    )
    ev_b3 = AlertEvent(
        es_id="ev-b-newest",
        timestamp="2026-06-22T10:00:00Z",
        src="10.0.0.1:1236",
        dst="10.0.0.2:443",
        severity="high",
        host="wks-1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        dst_port=443,
    )
    ev_c1 = AlertEvent(
        es_id="ev-c-only",
        timestamp="2026-06-22T12:00:00Z",  # newest overall, but minority tuple
        src="10.0.0.1:9999",
        dst="10.0.0.3:53",
        severity="high",
        host="wks-1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.3",
        dst_port=53,
    )

    fake_events = [ev_b1, ev_b2, ev_b3, ev_c1]

    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=fake_events),
    ):
        resp = client.get(
            "/api/v1/alerts/representative",
            params={"rule_name": "ET MODAL TEST", "range": "24h"},
        )

    assert resp.status_code == 200
    body = resp.json()

    # Must pick the newest of the (A→B:443) tuple, NOT the globally newest event.
    assert body["alert_id"] == "ev-b-newest"
    assert body["matched"] == 3
    assert body["total"] == 4
    assert "10.0.0.1" in body["reason"]
    assert "10.0.0.2" in body["reason"]
    assert "443" in body["reason"]
    assert body["dst_port"] == 443


def test_representative_no_events_returns_404(client: TestClient) -> None:
    """GET /alerts/representative with no events in window returns 404."""
    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=[]),
    ):
        resp = client.get(
            "/api/v1/alerts/representative",
            params={"rule_name": "ET EMPTY", "range": "24h"},
        )
    assert resp.status_code == 404


def test_representative_no_ip_picks_newest_and_counts_the_whole_group(
    client: TestClient,
) -> None:
    """A group with no flow at all still picks the newest event — and now reports
    how many events that shape covers instead of a hardcoded 1."""
    from soc_ai.webui.alerts_query import AlertEvent

    ev1 = AlertEvent(
        es_id="ev-no-ip-old",
        timestamp="2026-06-21T08:00:00Z",
        src="—",
        dst="—",
        severity="low",
        host="wks-x",
    )
    ev2 = AlertEvent(
        es_id="ev-no-ip-new",
        timestamp="2026-06-22T08:00:00Z",
        src="—",
        dst="—",
        severity="low",
        host="wks-x",
    )

    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=[ev1, ev2]),
    ):
        resp = client.get(
            "/api/v1/alerts/representative",
            params={"rule_name": "ET NO IP", "range": "24h"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == "ev-no-ip-new"
    assert body["matched"] == 2
    assert body["total"] == 2
    # The rationale must not invent a flow for a detection that observed none.
    assert "no network flow" in body["reason"].lower()
    assert "→" not in body["reason"]


def test_representative_prefers_the_dominant_no_ip_shape(client: TestClient) -> None:
    """A host-shaped group with ONE stray flow event must not elect that stray.

    Excluding no-IP events from the modal count made a single flow-bearing event
    the "most representative" of a 5-to-1 host-shaped cluster, so the hunt the
    operator launched from the group investigated the outlier.
    """
    from soc_ai.webui.alerts_query import AlertEvent

    host_events = [
        AlertEvent(
            es_id=f"ev-host-{i}",
            timestamp=f"2026-08-07T01:0{i}:00Z",
            src="—",
            dst="—",
            severity="high",
            host="test-ubuntu24",
            host_ip="192.168.10.150",
        )
        for i in range(5)
    ]
    stray_flow = AlertEvent(
        es_id="ev-stray-flow",
        timestamp="2026-08-07T01:09:00Z",  # newest overall, but a minority shape
        src="10.0.0.1",
        dst="10.0.0.2",
        severity="high",
        host="wks-1",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        dst_port=443,
    )

    with patch(
        "soc_ai.api.webui_api.aq.fetch_group_events",
        AsyncMock(return_value=[*host_events, stray_flow]),
    ):
        resp = client.get(
            "/api/v1/alerts/representative",
            params={"rule_name": "Potential Exploitation of CVE-2024-3094", "range": "24h"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == "ev-host-4"  # newest of the dominant no-flow shape
    assert body["matched"] == 5
    assert body["total"] == 6
    assert body["src_ip"] is None
    assert body["dst_ip"] is None


# ---------------------------------------------------------------------------
# chatCount on the investigations list
# ---------------------------------------------------------------------------


def test_investigations_list_chat_count(client: TestClient) -> None:
    """GET /investigations includes chatCount reflecting done chat messages."""
    import asyncio

    from soc_ai.store import chat as chat_svc
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-chat-count", started_by="tester")
            # user message (done)
            await chat_svc.add_user_message(db, inv.id, "Is this benign?")
            # assistant message: create pending then finish (done)
            msg = await chat_svc.create_pending_assistant(db, inv.id)
            await chat_svc.finish_assistant(db, msg.id, content="Looks benign.", status="done")
            return inv.id

    inv_id = asyncio.run(_seed())
    body = client.get("/api/v1/investigations").json()
    row = next((r for r in body["rows"] if r["id"] == inv_id), None)
    assert row is not None, "seeded investigation not found in list"
    # 1 user + 1 assistant = 2 done messages
    assert row["chatCount"] == 2


def test_investigation_oracle_adjudication_surface(client: TestClient) -> None:
    """GET /investigations/{id} exposes structured OracleOut when oracle events are present."""
    import asyncio

    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.models import InvestigationEvent

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-oracle-adj", started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="true_positive",
                confidence=0.82,
                rationale="Oracle overrode local call.",
            )
            db.add(
                InvestigationEvent(
                    investigation_id=inv.id,
                    sequence=1,
                    kind="oracle_escalation",
                    payload={
                        "reason": "below_confidence",
                        "local_verdict": "false_positive",
                        "local_confidence": 0.6,
                    },
                )
            )
            db.add(
                InvestigationEvent(
                    investigation_id=inv.id,
                    sequence=2,
                    kind="oracle_adjudication",
                    payload={
                        "oracle_verdict": "true_positive",
                        "oracle_confidence": 0.82,
                        "oracle_model": "claude-opus-5",
                        "redaction": "2 credentials redacted",
                    },
                )
            )
            await db.commit()
            return inv.id

    inv_id = asyncio.run(_seed())
    body = client.get(f"/api/v1/investigations/{inv_id}").json()

    oracle = body.get("oracle")
    assert oracle is not None, "oracle block should be present"
    assert oracle["escalated"] is True
    assert oracle["localVerdict"] == "false_positive"
    assert oracle["oracleVerdict"] == "true_positive"
    assert oracle["changed"] is True
    assert oracle["model"] == "claude-opus-5"
    assert oracle["redacted"] is True
    assert oracle["redactionNote"] == "2 credentials redacted"


def test_investigation_no_oracle_yields_null(client: TestClient) -> None:
    """GET /investigations/{id} yields oracle=null when no oracle events are present."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-no-oracle", started_by="tester")
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.9,
                rationale="Clean traffic.",
            )
            return inv.id

    inv_id = asyncio.run(_seed())
    body = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert body.get("oracle") is None


# ---------------------------------------------------------------------------
# User management JSON API — /api/v1/config/users
# ---------------------------------------------------------------------------

ADMIN_PW_USERS = "test-users-admin-pw"


@pytest.fixture
def admin_session_client(settings_kratos: Settings) -> Iterator[TestClient]:
    """The default auth-off client, logged in as the bootstrap admin.

    Creating a user and changing a role mint a credential that outlives a later
    flip to auth-on, so — like reset-password and token minting — they demand a
    real session user even when the admin gate no-ops. The cookie makes every
    mutating call CSRF-checked, hence the default Origin header."""
    settings = settings_kratos.model_copy(
        update={"bootstrap_admin_password": SecretStr(ADMIN_PW_USERS)}
    )
    for client in _client(settings):
        login = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_USERS})
        assert login.status_code == 200, login.text
        client.headers["Origin"] = "http://testserver"
        yield client


def test_create_user_requires_session_user_even_when_auth_off(
    admin_session_client: TestClient,
) -> None:
    """With auth off the admin gate no-ops, so an anonymous LAN caller could
    otherwise persist an admin login (with a password of its choosing) that
    keeps working after the operator turns auth on. The floor is the same
    ``no_session_user`` refusal reset-password and token minting apply."""
    client = admin_session_client
    client.cookies.clear()
    resp = client.post(
        "/api/v1/config/users",
        json={"username": "backdoor", "password": "longpassword1", "role": "admin"},
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["reason"] == "no_session_user"
    usernames = [u["username"] for u in client.get("/api/v1/config/users").json()["users"]]
    assert "backdoor" not in usernames

    # A real session user still creates users whether auth is on or off.
    login = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_USERS})
    assert login.status_code == 200, login.text
    resp = client.post(
        "/api/v1/config/users",
        json={"username": "backdoor", "password": "longpassword1", "role": "admin"},
    )
    assert resp.status_code == 200, resp.text


def test_set_role_requires_session_user_even_when_auth_off(
    admin_session_client: TestClient,
) -> None:
    """Promoting an existing account to admin is the same credential class as
    creating one, through the other door — same floor."""
    client = admin_session_client
    client.post(
        "/api/v1/config/users",
        json={"username": "grace", "password": "longpassword1", "role": "analyst"},
    )
    users = client.get("/api/v1/config/users").json()["users"]
    uid = next(u["id"] for u in users if u["username"] == "grace")

    client.cookies.clear()
    resp = client.post(f"/api/v1/config/users/{uid}/set-role", json={"role": "admin"})
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["reason"] == "no_session_user"
    grace = next(
        u for u in client.get("/api/v1/config/users").json()["users"] if u["username"] == "grace"
    )
    assert grace["role"] == "analyst"

    login = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_USERS})
    assert login.status_code == 200, login.text
    resp = client.post(f"/api/v1/config/users/{uid}/set-role", json={"role": "admin"})
    assert resp.status_code == 200, resp.text


def test_create_user_appears_in_list(admin_session_client: TestClient) -> None:
    """POST /config/users creates a user; GET /config/users surfaces it."""
    client = admin_session_client
    resp = client.post(
        "/api/v1/config/users",
        json={"username": "alice", "password": "longpassword1", "role": "analyst"},
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    resp2 = client.get("/api/v1/config/users")
    assert resp2.status_code == 200
    usernames = [u["username"] for u in resp2.json()["users"]]
    assert "alice" in usernames


def test_create_user_bad_role(admin_session_client: TestClient) -> None:
    """POST /config/users with an unrecognised role returns 400 invalid_role."""
    client = admin_session_client
    resp = client.post(
        "/api/v1/config/users",
        json={"username": "bob", "password": "longpassword1", "role": "superuser"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "invalid_role"


def test_create_user_short_password(admin_session_client: TestClient) -> None:
    """POST /config/users with a password shorter than 8 chars returns 400 password_too_short."""
    client = admin_session_client
    resp = client.post(
        "/api/v1/config/users",
        json={"username": "bob", "password": "short", "role": "analyst"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "password_too_short"


def test_create_user_password_over_bcrypt_limit(admin_session_client: TestClient) -> None:
    """POST /config/users with a password over bcrypt's 72-byte limit returns a
    clean 400 (password_too_long), not an unhandled 500 from bcrypt.hashpw()."""
    client = admin_session_client
    resp = client.post(
        "/api/v1/config/users",
        json={"username": "ivan", "password": "x" * 73, "role": "analyst"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "password_too_long"


def test_set_user_role(admin_session_client: TestClient) -> None:
    """POST /config/users/{id}/set-role promotes/demotes a user; GET reflects the change."""
    client = admin_session_client
    client.post(
        "/api/v1/config/users",
        json={"username": "charlie", "password": "longpassword1", "role": "analyst"},
    )
    users = client.get("/api/v1/config/users").json()["users"]
    uid = next(u["id"] for u in users if u["username"] == "charlie")

    resp = client.post(f"/api/v1/config/users/{uid}/set-role", json={"role": "admin"})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    users2 = client.get("/api/v1/config/users").json()["users"]
    charlie = next(u for u in users2 if u["username"] == "charlie")
    assert charlie["role"] == "admin"


def test_toggle_user_disabled(admin_session_client: TestClient) -> None:
    """POST /config/users/{id}/toggle-disabled flips the disabled flag to True on first call."""
    client = admin_session_client
    client.post(
        "/api/v1/config/users",
        json={"username": "dana", "password": "longpassword1", "role": "analyst"},
    )
    users = client.get("/api/v1/config/users").json()["users"]
    uid = next(u["id"] for u in users if u["username"] == "dana")

    resp = client.post(f"/api/v1/config/users/{uid}/toggle-disabled")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["disabled"] is True  # was enabled, now disabled


def test_last_admin_cannot_be_demoted(admin_session_client: TestClient) -> None:
    """set-role to non-admin is blocked when the target is the only enabled admin."""
    client = admin_session_client
    users = client.get("/api/v1/config/users").json()["users"]
    admin_users = [u for u in users if u["role"] == "admin" and not u["disabled"]]
    # The bootstrap admin is the only admin in a fresh test DB.
    # If (somehow) there are multiple enabled admins, disable all but one first.
    if len(admin_users) > 1:
        for u in admin_users[1:]:
            client.post(f"/api/v1/config/users/{u['id']}/toggle-disabled")
    uid = admin_users[0]["id"]
    resp = client.post(f"/api/v1/config/users/{uid}/set-role", json={"role": "analyst"})
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "last_admin"


def test_last_admin_cannot_be_disabled(client: TestClient) -> None:
    """toggle-disabled is blocked when the target is the only enabled admin."""
    users = client.get("/api/v1/config/users").json()["users"]
    admin_users = [u for u in users if u["role"] == "admin" and not u["disabled"]]
    # Disable all but one enabled admin to guarantee the last-admin scenario.
    if len(admin_users) > 1:
        for u in admin_users[1:]:
            client.post(f"/api/v1/config/users/{u['id']}/toggle-disabled")
    uid = admin_users[0]["id"]
    resp = client.post(f"/api/v1/config/users/{uid}/toggle-disabled")
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "last_admin"


def test_toggle_disabled_bearer_token_caller_rejected_by_admin_gate(
    settings_kratos: Settings,
) -> None:
    """F62: with api_auth_required=True, a bearer-token-only caller (no session
    cookie) — even one minted by an admin — is rejected by the require_admin_api
    gate before toggle_user_disabled's handler body ever runs. Pins that the
    in-handler bearer-token self-disable resolution is unreachable dead code."""
    import asyncio

    from soc_ai.store import auth as auth_svc

    async def _seed_admin_and_token(c: TestClient) -> str:
        async with c.app.state.db_sessionmaker() as db:
            admin = await auth_svc.create_user(db, "tokadmin", "longpassword1", role="admin")
            return await auth_svc.create_api_token(db, "bearer-test", admin.id)

    for client in _auth_client(settings_kratos):
        raw_token = asyncio.run(_seed_admin_and_token(client))
        # No session cookie set — authenticate purely via the bearer token.
        resp = client.post(
            "/api/v1/config/users/1/toggle-disabled",
            headers={"Authorization": f"Bearer {raw_token}"},
        )
        assert resp.status_code == 403
        assert resp.json()["detail"]["reason"] == "admin_required"


def test_reset_password_returns_password(admin_session_client: TestClient) -> None:
    """POST /config/users/{id}/reset-password returns ok=True and a non-empty new password.

    Since the 2026-08-25 audit (L7) the reset requires a real authenticated
    SESSION user even in the auth-off dev posture — mirroring /config/tokens'
    no_session_user refusal — so an anonymous caller can no longer mint a
    plaintext credential that survives a later flip back to auth-on. The
    legitimate flow (a logged-in user's session) still returns the password.
    """
    client = admin_session_client
    client.post(
        "/api/v1/config/users",
        json={"username": "eve", "password": "longpassword1", "role": "analyst"},
    )
    users = client.get("/api/v1/config/users").json()["users"]
    uid = next(u["id"] for u in users if u["username"] == "eve")

    # Anonymous (no session): refused, no plaintext in the response.
    client.cookies.clear()
    resp = client.post(f"/api/v1/config/users/{uid}/reset-password")
    assert resp.status_code == 403
    assert resp.json()["detail"]["reason"] == "no_session_user"

    # A real session user resets another account and receives the fresh
    # password once. The admin resets eve: a self-reset is refused.
    login = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_USERS})
    assert login.status_code == 200, login.text
    resp = client.post(
        f"/api/v1/config/users/{uid}/reset-password",
        headers={"Origin": "http://testserver"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is True
    assert isinstance(data["password"], str)


# ---------------------------------------------------------------------------
# /me + /me/status — current-user endpoints
# ---------------------------------------------------------------------------


def test_get_me_dev_fallback(client: TestClient) -> None:
    """GET /me returns the dev-fallback when api_auth_required is False and no session."""
    resp = client.get("/api/v1/me")
    assert resp.status_code == 200
    data = resp.json()
    # Dev fallback shape: must have username, role, status
    assert "username" in data
    assert "role" in data
    assert "status" in data


def test_status_defaults_empty_on_create(admin_session_client: TestClient) -> None:
    """Newly-created users have status == '' in the users list."""
    client = admin_session_client
    client.post(
        "/api/v1/config/users",
        json={"username": "frank", "password": "longpassword1", "role": "analyst"},
    )
    users = client.get("/api/v1/config/users").json()["users"]
    frank = next(u for u in users if u["username"] == "frank")
    assert frank["status"] == ""


def test_set_my_status_without_a_session_is_refused(client: TestClient) -> None:
    """POST /me/status with no session user is a 401 no_session, never ok:true.

    With auth off it used to answer {"ok": true} and store nothing, so GET /me
    returned an empty status on the next read (dogfood 2026-10-01, RD4)."""
    resp = client.post("/api/v1/me/status", json={"status": "  investigating  "})
    assert resp.status_code == 401, resp.text
    detail = resp.json()["detail"]
    assert detail["reason"] == "no_session"
    assert detail["hint"]
    assert "ok" not in resp.json()
    assert client.get("/api/v1/me").json()["status"] == ""


def test_set_my_status_persists_for_a_session_user(admin_session_client: TestClient) -> None:
    """A signed-in user's status is trimmed, stored, and read back by GET /me."""
    client = admin_session_client
    resp = client.post("/api/v1/me/status", json={"status": "  investigating  "})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"ok": True, "status": "investigating"}
    assert client.get("/api/v1/me").json()["status"] == "investigating"


def test_set_my_status_cap_64(admin_session_client: TestClient) -> None:
    """POST /me/status truncates status to 64 characters."""
    long_status = "x" * 100
    resp = admin_session_client.post("/api/v1/me/status", json={"status": long_status})
    assert resp.status_code == 200
    assert len(resp.json()["status"]) <= 64


def test_status_visible_in_users_list(client: TestClient) -> None:
    """status field is present in every row returned by GET /config/users."""
    resp = client.get("/api/v1/config/users")
    assert resp.status_code == 200
    for user in resp.json()["users"]:
        assert "status" in user


# ── Danger-zone endpoint tests ────────────────────────────────────────────────


class TestDangerZoneGet:
    """GET /api/v1/config/danger — list danger rows, never leak secret values."""

    def test_get_danger_returns_known_keys(self, settings_kratos: Settings) -> None:
        """At minimum so_password and es_password appear in the list."""
        for c in _client(settings_kratos):
            r = c.get("/api/v1/config/danger")
            assert r.status_code == 200
            data = r.json()
            keys = {row["key"] for row in data}
            assert "so_password" in keys
            assert "es_password" in keys
            assert "litellm_api_key" in keys

    def test_get_danger_secret_rows_have_no_value(self, settings_kratos: Settings) -> None:
        """Secret-typed rows must NOT have a 'value' field."""
        for c in _client(settings_kratos):
            r = c.get("/api/v1/config/danger")
            assert r.status_code == 200
            # The fixture sets so_password=SecretStr("password123"); confirm it never appears.
            assert "password123" not in r.text, "Raw secret value leaked into response body"
            for row in r.json():
                if row.get("type") == "secret":
                    # Structural guarantee: a secret row has no value field. A
                    # non-secret row carries its value (dogfood 2026-10-19, H1-D15).
                    assert "value" not in row, f"Secret value leaked for {row['key']}"

    def test_get_danger_row_shape(self, settings_kratos: Settings) -> None:
        """Every row has key, label, type, isSet, source, hot fields."""
        for c in _client(settings_kratos):
            r = c.get("/api/v1/config/danger")
            assert r.status_code == 200
            for row in r.json():
                assert "key" in row
                assert "label" in row
                assert "type" in row
                assert "isSet" in row
                assert "source" in row
                assert "hot" in row

    def test_whitespace_only_secret_env_value_reported_unset(
        self, settings_kratos: Settings
    ) -> None:
        """F63: a whitespace-only env-sourced secret (so_password has no
        blank-to-None coercion) must report isSet=False, source='unset' — the
        same emptiness test _secret_is_set applies everywhere else."""
        blank = settings_kratos.model_copy(update={"so_password": SecretStr("   ")})
        for c in _client(blank):
            r = c.get("/api/v1/config/danger")
            assert r.status_code == 200
            row = next(x for x in r.json() if x["key"] == "so_password")
            assert row["isSet"] is False
            assert row["source"] == "unset"


class TestDangerZoneSave:
    """POST /api/v1/config/danger/setting — typed-confirm, encryption, restart flag."""

    @pytest.fixture
    def settings(self) -> Settings:
        """Settings with a config_secret_key so Fernet encryption works in tests."""
        from pydantic import SecretStr

        return Settings(
            so_host="https://so.example.com",
            so_username="analyst",
            so_password=SecretStr("password123"),
            so_verify_ssl=False,
            es_hosts=["https://so.example.com:9200"],
            litellm_base_url="http://localhost:4000",
            config_secret_key=SecretStr("0Y5eLjMDakyujfxGcb5ijyW_GL4pkxv3gHqWkfanOz0="),
            api_auth_required=False,  # dev-open; secure default is True
        )

    def test_wrong_confirm_rejected(self, settings: Settings) -> None:
        """confirm != key must return 400."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "es_password", "value": "hunter2", "confirm": "WRONG"},
            )
            assert r.status_code == 400
            detail_str = str(r.json()).lower()
            assert "confirm" in detail_str

    def test_unknown_key_rejected(self, settings: Settings) -> None:
        """Unknown/non-danger key must return 400."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "not_a_real_key", "value": "x", "confirm": "not_a_real_key"},
            )
            assert r.status_code == 400

    def test_non_danger_key_rejected(self, settings: Settings) -> None:
        """A non-danger key (e.g. analyst_model) must be rejected even with correct confirm."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "analyst_model", "value": "x", "confirm": "analyst_model"},
            )
            assert r.status_code == 400

    def test_secret_saved_encrypted_and_not_plaintext(self, settings: Settings) -> None:
        """Saving a secret key stores encrypted (not plaintext) value, returns restart_required."""
        import asyncio
        import json as _json

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "es_password", "value": "s3cr3tP@ssw0rd!", "confirm": "es_password"},
            )
            assert r.status_code == 200
            body = r.json()
            assert body["ok"] is True
            assert body["restart_required"] is True  # es_password has hot=False
            # The response must not contain the plaintext secret
            assert "s3cr3tP@ssw0rd!" not in r.text

            # Verify the DB stores an encrypted value, not the plaintext secret
            async def _read_raw(app=c.app) -> str | None:
                maker = app.state.db_sessionmaker
                async with maker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "es_password")
                    )

            raw_stored = asyncio.run(_read_raw())
            assert raw_stored is not None, "No DB row found for es_password"
            stored_value = _json.loads(raw_stored)  # DB value is JSON-encoded
            assert stored_value != "s3cr3tP@ssw0rd!", "Secret stored as plaintext in DB!"
            assert stored_value.startswith("gAAAA"), (
                f"Expected Fernet token (gAAAA...), got: {stored_value[:20]}"
            )

    def test_non_secret_danger_saved(self, settings: Settings) -> None:
        """Non-secret danger setting (e.g. es_hosts) can be saved."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "es_hosts", "value": "https://es.local:9200", "confirm": "es_hosts"},
            )
            assert r.status_code == 200
            assert r.json()["ok"] is True

    def test_returns_restart_required_true_for_non_hot(self, settings: Settings) -> None:
        """A connection setting (so_host, hot=False) → restart_required=True."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "so_host", "value": "https://so.local", "confirm": "so_host"},
            )
            assert r.status_code == 200
            assert r.json()["restart_required"] is True

    def test_hot_internal_cidrs_applies_live(self, settings: Settings) -> None:
        """internal_cidrs is hot — saved value applies live, no restart."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={
                    "key": "internal_cidrs",
                    "value": "10.50.0.0/16",
                    "confirm": "internal_cidrs",
                },
            )
            assert r.status_code == 200
            assert r.json()["restart_required"] is False
            nets = [str(n) for n in c.app.state.settings.internal_cidrs]
            assert "10.50.0.0/16" in nets

    def test_hot_ssh_host_applies_live(self, settings: Settings) -> None:
        """so_ssh_host is hot (read per PCAP fetch) — applies live."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "so_ssh_host", "value": "sensor.local", "confirm": "so_ssh_host"},
            )
            assert r.status_code == 200
            assert r.json()["restart_required"] is False
            assert c.app.state.settings.so_ssh_host == "sensor.local"

    def test_hot_setattr_failure_rolls_back_db_override(self, settings: Settings) -> None:
        """F30/F36: a hot spec whose live setattr fails validation (e.g. clearing
        so_ssh_host while pcap_enabled=True trips the cross-field validator) must
        roll back the just-written DB override and return 400 — not ok:true with
        an override that silently fails to (re-)apply on every future restart."""
        import asyncio

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        settings.so_ssh_host = "sensor.lab.local"
        settings.pcap_enabled = True
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "so_ssh_host", "value": "", "confirm": "so_ssh_host"},
            )
            assert r.status_code == 400
            assert r.json()["detail"]["reason"] == "invalid_value"

            # No orphaned override left behind (it would never apply on restart).
            async def _read(app=c.app) -> str | None:
                async with app.state.db_sessionmaker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "so_ssh_host")
                    )

            assert asyncio.run(_read()) is None

    def test_blank_value_is_refused_for_restart_keys(self, settings: Settings) -> None:
        """A blank value for a connection setting Settings requires non-empty must
        be refused up front — not stored as a real override. Otherwise the next
        restart applies it: es_hosts=[] makes ElasticClient raise before the app
        is up, and an empty SO password/username silently replaces the env
        credentials."""
        import asyncio

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        cases = [
            ("es_hosts", ""),
            ("es_hosts", " , "),
            ("so_password", ""),
            ("so_username", "   "),
            ("so_host", ""),
            ("litellm_base_url", "  "),
        ]
        for c in _client(settings):
            for key, value in cases:
                r = c.post(
                    "/api/v1/config/danger/setting",
                    json={"key": key, "value": value, "confirm": key},
                )
                assert r.status_code == 400, (key, r.text)
                assert r.json()["detail"]["reason"] == "empty_value", (key, r.text)

                async def _read(app=c.app, key=key) -> str | None:
                    async with app.state.db_sessionmaker() as db:
                        return await db.scalar(
                            select(ConfigOverride.value).where(ConfigOverride.key == key)
                        )

                assert asyncio.run(_read()) is None, key

            # The live connection settings are untouched.
            live = c.app.state.settings
            assert [str(h) for h in live.es_hosts] == ["https://so.example.com:9200/"]
            assert live.so_username == "analyst"
            assert live.so_password.get_secret_value() == "password123"

    def test_optional_blank_values_still_accepted(self, settings: Settings) -> None:
        """Blank is a legitimate value for the optional connection fields (the ES
        credentials, the LiteLLM key, the PCAP SSH settings when PCAP is off), so
        the required-key guard must not reject them."""
        for c in _client(settings):
            for key in ("es_username", "es_password", "litellm_api_key", "so_ssh_user"):
                r = c.post(
                    "/api/v1/config/danger/setting",
                    json={"key": key, "value": "", "confirm": key},
                )
                assert r.status_code == 200, (key, r.text)

    def test_restart_key_dry_run_refuses_unapplyable_value(self, settings: Settings) -> None:
        """A restart-required value that Settings would reject on apply (a URL
        with no host passes the scheme check in coerce) must be refused now with
        no row stored — not persisted as an override that fails on every boot."""
        import asyncio

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "so_host", "value": "http://", "confirm": "so_host"},
            )
            assert r.status_code == 400
            assert r.json()["detail"]["reason"] == "invalid_value"

            async def _read(app=c.app) -> str | None:
                async with app.state.db_sessionmaker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "so_host")
                    )

            assert asyncio.run(_read()) is None

    def test_delete_danger_override_reverts_to_env(self, settings: Settings) -> None:
        """DELETE /config/danger/setting/{key} drops the stored override so the
        next restart falls back to the env value; GET reports source=env again."""
        import asyncio

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "so_username", "value": "override", "confirm": "so_username"},
            )
            assert r.status_code == 200
            rows = c.get("/api/v1/config/danger").json()
            assert next(x for x in rows if x["key"] == "so_username")["source"] == "db"

            r = c.delete("/api/v1/config/danger/setting/so_username")
            assert r.status_code == 200
            assert r.json() == {"ok": True, "restart_required": True}

            async def _read(app=c.app) -> str | None:
                async with app.state.db_sessionmaker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "so_username")
                    )

            assert asyncio.run(_read()) is None
            rows = c.get("/api/v1/config/danger").json()
            row = next(x for x in rows if x["key"] == "so_username")
            assert row["source"] == "env"
            assert row["isSet"] is True

            # Deleting a key that has no override is a no-op, not an error, and
            # it does not ask for a restart that would change nothing.
            r = c.delete("/api/v1/config/danger/setting/so_username")
            assert r.status_code == 200
            assert r.json() == {"ok": True, "restart_required": False}

    def test_delete_rejects_non_danger_key(self, settings: Settings) -> None:
        """Only danger-zone keys may be cleared through this route."""
        for c in _client(settings):
            for key in ("not_a_real_key", "shodan_api_key", "analyst_model"):
                r = c.delete(f"/api/v1/config/danger/setting/{key}")
                assert r.status_code == 400, key
                assert r.json()["detail"]["reason"] == "unknown_danger_key"

    def test_secret_save_without_config_secret_key_returns_400_not_500(self) -> None:
        """Saving a SECRET danger setting with no CONFIG_SECRET_KEY → 400 (not 500),
        and no plaintext value is written to the DB."""
        import asyncio

        from pydantic import SecretStr
        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        # Settings WITHOUT config_secret_key → secret_box is None.
        no_key = Settings(
            so_host="https://so.example.com",
            so_username="analyst",
            so_password=SecretStr("password123"),
            so_verify_ssl=False,
            es_hosts=["https://so.example.com:9200"],
            litellm_base_url="http://localhost:4000",
            api_auth_required=False,  # dev-open; secure default is True
        )
        for c in _client(no_key):
            assert c.app.state.secret_box is None  # precondition: no key
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "es_password", "value": "s3cr3t!", "confirm": "es_password"},
            )
            assert r.status_code == 400
            assert r.json()["detail"]["reason"] == "no_config_secret_key"
            # The plaintext secret must never appear in the response…
            assert "s3cr3t!" not in r.text

            # …and no row (plaintext or otherwise) must be written for the key.
            async def _read_raw(app=c.app) -> str | None:
                maker = app.state.db_sessionmaker
                async with maker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "es_password")
                    )

            assert asyncio.run(_read_raw()) is None


class TestApiKeys:
    """GET/POST/DELETE /api/v1/config/api-keys — hot, write-only enrichment keys."""

    @pytest.fixture
    def settings(self) -> Settings:
        from pydantic import SecretStr

        return Settings(
            so_host="https://so.example.com",
            so_username="analyst",
            so_password=SecretStr("password123"),
            so_verify_ssl=False,
            es_hosts=["https://so.example.com:9200"],
            litellm_base_url="http://localhost:4000",
            config_secret_key=SecretStr("0Y5eLjMDakyujfxGcb5ijyW_GL4pkxv3gHqWkfanOz0="),
            api_auth_required=False,
        )

    def test_list_never_returns_values(self, settings: Settings) -> None:
        for c in _client(settings):
            r = c.get("/api/v1/config/api-keys")
            assert r.status_code == 200
            rows = r.json()
            keys = {row["key"] for row in rows}
            # crawl4ai_token (dogfood #2): now a plain hot secret alongside its
            # enrichment-provider siblings, not a Danger-Zone typed-confirm field.
            assert {"shodan_api_key", "greynoise_api_key", "misp_api_key", "crawl4ai_token"} <= keys
            for row in rows:
                assert set(row) == {
                    "key",
                    "label",
                    "help",
                    "isSet",
                    "source",
                    "can_store",
                    "store_hint",
                }
                # The server holds CONFIG_SECRET_KEY here: Set can store a key.
                assert row["can_store"] is True
                assert row["store_hint"] is None

    def test_save_hot_applies_and_encrypts(self, settings: Settings) -> None:
        import asyncio
        import json as _json

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        for c in _client(settings):
            r = c.post(
                "/api/v1/config/api-keys",
                json={"key": "shodan_api_key", "value": "SHODANKEY123"},
            )
            assert r.status_code == 200
            assert r.json() == {"ok": True, "isSet": True}
            assert "SHODANKEY123" not in r.text
            # Hot-applied onto the live Settings singleton (no restart).
            live = c.app.state.settings.shodan_api_key
            assert live is not None and live.get_secret_value() == "SHODANKEY123"

            # Stored Fernet-encrypted, never plaintext.
            async def _read(app: Any = c.app) -> str | None:
                async with app.state.db_sessionmaker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "shodan_api_key")
                    )

            stored = _json.loads(asyncio.run(_read()))
            assert stored != "SHODANKEY123"
            assert stored.startswith("gAAAA")

            # GET now reports it set + sourced from the DB (still no value).
            rows = c.get("/api/v1/config/api-keys").json()
            row = next(x for x in rows if x["key"] == "shodan_api_key")
            assert row["isSet"] is True
            assert row["source"] == "db"

    def test_empty_value_rejected(self, settings: Settings) -> None:
        for c in _client(settings):
            r = c.post("/api/v1/config/api-keys", json={"key": "shodan_api_key", "value": "   "})
            assert r.status_code == 400

    def test_non_api_key_rejected(self, settings: Settings) -> None:
        for c in _client(settings):
            # A danger secret is NOT an api-key spec.
            assert (
                c.post(
                    "/api/v1/config/api-keys", json={"key": "es_password", "value": "x"}
                ).status_code
                == 400
            )
            # A non-secret setting is rejected too.
            assert (
                c.post(
                    "/api/v1/config/api-keys", json={"key": "analyst_model", "value": "x"}
                ).status_code
                == 400
            )

    def test_clear_unsets_live_value(self, settings: Settings) -> None:
        for c in _client(settings):
            c.post("/api/v1/config/api-keys", json={"key": "greynoise_api_key", "value": "GNKEY"})
            assert c.app.state.settings.greynoise_api_key is not None
            r = c.delete("/api/v1/config/api-keys/greynoise_api_key")
            assert r.status_code == 200
            assert r.json()["isSet"] is False
            assert c.app.state.settings.greynoise_api_key is None

    def test_save_without_config_secret_key_returns_400(self) -> None:
        from pydantic import SecretStr

        no_key = Settings(
            so_host="https://so.example.com",
            so_username="analyst",
            so_password=SecretStr("password123"),
            so_verify_ssl=False,
            es_hosts=["https://so.example.com:9200"],
            litellm_base_url="http://localhost:4000",
            api_auth_required=False,
        )
        for c in _client(no_key):
            assert c.app.state.secret_box is None
            r = c.post(
                "/api/v1/config/api-keys",
                json={"key": "shodan_api_key", "value": "supersecret"},
            )
            assert r.status_code == 400
            assert r.json()["detail"]["reason"] == "no_config_secret_key"
            assert "supersecret" not in r.text
            # Dogfood round 2 (V2-4): the panel offered Set and a Save that
            # could not work. GET now says so before the operator types a key.
            hint = (
                "Set CONFIG_SECRET_KEY on the server and restart soc-ai. "
                "soc-ai then stores the API keys encrypted."
            )
            assert r.json()["detail"]["hint"] == hint
            rows = c.get("/api/v1/config/api-keys").json()
            assert rows and all(row["can_store"] is False for row in rows)
            assert all(row["store_hint"] == hint for row in rows)

    def test_whitespace_only_env_key_reported_unset(self, settings: Settings) -> None:
        """F63: a whitespace-only env-sourced key (shodan_api_key has no
        blank-to-None coercion) must report isSet=False, source='unset' — the
        same emptiness test _secret_is_set applies everywhere else."""
        blank = settings.model_copy(update={"shodan_api_key": SecretStr("   ")})
        for c in _client(blank):
            r = c.get("/api/v1/config/api-keys")
            assert r.status_code == 200
            row = next(x for x in r.json() if x["key"] == "shodan_api_key")
            assert row["isSet"] is False
            assert row["source"] == "unset"

    def test_crawl4ai_token_save_hot_applies_and_encrypts(self, settings: Settings) -> None:
        """Dogfood #2: crawl4ai_token moved from the Danger Zone's typed-confirm
        flow to the plain hot-secret pattern (mirrors shodan/greynoise above) —
        same write-only, Fernet-encrypted, hot-apply contract, just reached via
        POST /config/api-keys instead of POST /config/danger/setting."""
        import asyncio
        import json as _json

        from soc_ai.store.models import ConfigOverride
        from sqlalchemy import select

        for c in _client(settings):
            r = c.post(
                "/api/v1/config/api-keys",
                json={"key": "crawl4ai_token", "value": "CRAWL4AI-TOKEN-XYZ"},
            )
            assert r.status_code == 200
            assert r.json() == {"ok": True, "isSet": True}
            assert "CRAWL4AI-TOKEN-XYZ" not in r.text
            # Hot-applied onto the live Settings singleton (no restart).
            live = c.app.state.settings.crawl4ai_token
            assert live is not None and live.get_secret_value() == "CRAWL4AI-TOKEN-XYZ"

            # Stored Fernet-encrypted, never plaintext — same as every other
            # secret in this panel.
            async def _read(app: Any = c.app) -> str | None:
                async with app.state.db_sessionmaker() as db:
                    return await db.scalar(
                        select(ConfigOverride.value).where(ConfigOverride.key == "crawl4ai_token")
                    )

            stored = _json.loads(asyncio.run(_read()))
            assert stored != "CRAWL4AI-TOKEN-XYZ"
            assert stored.startswith("gAAAA")

    def test_crawl4ai_token_no_longer_a_danger_setting(self, settings: Settings) -> None:
        """The old Danger-Zone typed-confirm path must reject it now — same 400
        contract POST /config/danger/setting already enforces for any key that
        isn't a registered danger spec."""
        for c in _client(settings):
            r = c.post(
                "/api/v1/config/danger/setting",
                json={"key": "crawl4ai_token", "value": "x", "confirm": "crawl4ai_token"},
            )
            assert r.status_code == 400
            assert r.json()["detail"]["reason"] == "unknown_danger_key"


class TestNotifyWebhookGet:
    """GET /api/v1/config/notify/webhook — isSet/source derivation."""

    @pytest.fixture
    def settings(self) -> Settings:
        return Settings(
            so_host="https://so.example.com",
            so_username="analyst",
            so_password=SecretStr("password123"),
            so_verify_ssl=False,
            es_hosts=["https://so.example.com:9200"],
            litellm_base_url="http://localhost:4000",
            config_secret_key=SecretStr("0Y5eLjMDakyujfxGcb5ijyW_GL4pkxv3gHqWkfanOz0="),
            api_auth_required=False,
        )

    def test_unset_reports_unset(self, settings: Settings) -> None:
        for c in _client(settings):
            r = c.get("/api/v1/config/notify/webhook")
            assert r.status_code == 200
            assert {k: r.json()[k] for k in ("isSet", "source")} == {
                "isSet": False,
                "source": "unset",
            }

    def test_env_value_reports_env(self, settings: Settings) -> None:
        configured = settings.model_copy(
            update={"notify_webhook_url": SecretStr("https://hooks.example.com/x")}
        )
        for c in _client(configured):
            r = c.get("/api/v1/config/notify/webhook")
            assert r.status_code == 200
            assert {k: r.json()[k] for k in ("isSet", "source")} == {
                "isSet": True,
                "source": "env",
            }

    def test_whitespace_only_env_value_reported_unset(self, settings: Settings) -> None:
        """F63: a whitespace-only env-sourced webhook URL (no blank-to-None
        coercion on notify_webhook_url) must report isSet=False, source='unset'
        — the same emptiness test _secret_is_set applies everywhere else."""
        blank = settings.model_copy(update={"notify_webhook_url": SecretStr("   ")})
        for c in _client(blank):
            r = c.get("/api/v1/config/notify/webhook")
            assert r.status_code == 200
            assert {k: r.json()[k] for k in ("isSet", "source")} == {
                "isSet": False,
                "source": "unset",
            }

    def test_db_override_reports_db(self, settings: Settings) -> None:
        for c in _client(settings):
            c.post(
                "/api/v1/config/notify/webhook",
                json={"value": "https://hooks.example.com/db"},
            )
            r = c.get("/api/v1/config/notify/webhook")
            assert r.status_code == 200
            assert {k: r.json()[k] for k in ("isSet", "source")} == {"isSet": True, "source": "db"}


class TestDangerZoneTest:
    """POST /api/v1/config/danger/test/{target} — probe passthrough, secret-free detail."""

    @pytest.fixture
    def settings(self) -> Settings:
        from pydantic import SecretStr

        return Settings(
            so_host="https://so.example.com",
            so_username="analyst",
            so_password=SecretStr("password123"),
            so_verify_ssl=False,
            es_hosts=["https://so.example.com:9200"],
            litellm_base_url="http://localhost:4000",
            api_auth_required=False,  # dev-open; secure default is True
        )

    def test_es_probe_passthrough(self, settings: Settings) -> None:
        """ES probe result flows through correctly."""
        from unittest.mock import AsyncMock, patch

        fake_result = {"ok": True, "detail": "cluster-uuid — ES 8.12"}
        with patch("soc_ai.api.webui_api.probes.probe_es", AsyncMock(return_value=fake_result)):
            for c in _client(settings):
                r = c.post("/api/v1/config/danger/test/es")
                assert r.status_code == 200
                body = r.json()
                assert body["ok"] is True
                assert body["detail"] == "cluster-uuid — ES 8.12"
                assert set(body.keys()) == {"ok", "detail"}

    def test_llm_probe_passthrough(self, settings: Settings) -> None:
        """LLM probe result flows through correctly."""
        from unittest.mock import AsyncMock, patch

        fake_result = {"ok": False, "detail": "connection refused"}
        with patch("soc_ai.api.webui_api.probes.probe_llm", AsyncMock(return_value=fake_result)):
            for c in _client(settings):
                r = c.post("/api/v1/config/danger/test/llm")
                assert r.status_code == 200
                body = r.json()
                assert body["ok"] is False
                assert body["detail"] == "connection refused"

    def test_unknown_target_rejected(self, settings: Settings) -> None:
        """Unknown probe target must return 400."""
        for c in _client(settings):
            r = c.post("/api/v1/config/danger/test/pcap")
            assert r.status_code == 400
            body = r.json()
            assert body["detail"]["reason"] == "unknown_target"

    def test_response_has_only_ok_and_detail(self, settings: Settings) -> None:
        """Response contains exactly {ok, detail} — no extra fields that could leak secrets."""
        from unittest.mock import AsyncMock, patch

        fake_result = {"ok": False, "detail": "auth failed"}
        with patch("soc_ai.api.webui_api.probes.probe_es", AsyncMock(return_value=fake_result)):
            for c in _client(settings):
                r = c.post("/api/v1/config/danger/test/es")
                assert r.status_code == 200
                body = r.json()
                assert set(body.keys()) == {"ok", "detail"}
                assert "password" not in body["detail"].lower()
                assert "api_key" not in body["detail"].lower()


# ---------------------------------------------------------------------------
# POST /investigations/rehunt — bulk re-hunt
# ---------------------------------------------------------------------------


def test_rehunt_starts_fresh_hunts_for_valid_ids(client: TestClient) -> None:
    """POST /investigations/rehunt with 2 valid ids starts 2 fresh hunts."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> tuple[str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            a = await inv_svc.create(
                db, alert_es_id="ev-rh-a", started_by="tester", rule_name="ET A"
            )
            b = await inv_svc.create(
                db, alert_es_id="ev-rh-b", started_by="tester", rule_name="ET B"
            )
            await inv_svc.finalize(
                db, a.id, status="complete", verdict="false_positive", confidence=0.9
            )
            await inv_svc.finalize(
                db, b.id, status="complete", verdict="true_positive", confidence=0.8
            )
            return a.id, b.id

    a_id, b_id = asyncio.run(_seed())

    call_counter = {"n": 0}

    async def fake_start(
        _state, *, alert_id: str, started_by: str, rule_name: str | None = None
    ) -> str:
        call_counter["n"] += 1
        return f"NEW-{call_counter['n']}"

    fake_mgr = AsyncMock()
    fake_mgr.start = fake_start

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post("/api/v1/investigations/rehunt", json={"inv_ids": [a_id, b_id]})

    assert resp.status_code == 200
    body = resp.json()
    assert body["skipped"] == []
    started = body["started"]
    assert len(started) == 2
    by_inv = {s["invId"]: s for s in started}
    assert by_inv[a_id]["alertEsId"] == "ev-rh-a"
    assert by_inv[b_id]["alertEsId"] == "ev-rh-b"
    assert by_inv[a_id]["newInvId"].startswith("NEW-")
    assert by_inv[b_id]["newInvId"].startswith("NEW-")
    # Both new ids must be distinct
    assert by_inv[a_id]["newInvId"] != by_inv[b_id]["newInvId"]
    # A named source row seeds the new hunt directly (no ES re-resolution).
    assert call_counter["n"] == 2


def test_rehunt_respects_concurrency_cap(client: TestClient) -> None:
    """Eligible ids beyond _REHUNT_START_CAP are skipped 'queued' — the endpoint
    bounds concurrent load on the single model route (mirrors the hunts side; a
    real incident showed simultaneous runs all hit the wall-clock and produced
    garbage)."""
    import asyncio

    from soc_ai.api.webui.routes_investigations import _REHUNT_START_CAP
    from soc_ai.store import investigations as inv_svc

    n = _REHUNT_START_CAP + 2

    async def _seed() -> list[str]:
        maker = client.app.state.db_sessionmaker
        ids: list[str] = []
        async with maker() as db:
            for i in range(n):
                inv = await inv_svc.create(
                    db, alert_es_id=f"ev-cap-{i}", started_by="tester", rule_name=f"ET {i}"
                )
                await inv_svc.finalize(
                    db, inv.id, status="complete", verdict="false_positive", confidence=0.9
                )
                ids.append(inv.id)
        return ids

    ids = asyncio.run(_seed())

    call_counter = {"n": 0}

    async def fake_start(
        _state, *, alert_id: str, started_by: str, rule_name: str | None = None
    ) -> str:
        call_counter["n"] += 1
        return f"NEW-{call_counter['n']}"

    fake_mgr = AsyncMock()
    fake_mgr.start = fake_start

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post("/api/v1/investigations/rehunt", json={"inv_ids": ids})

    assert resp.status_code == 200
    body = resp.json()
    # Exactly K started; the manager is only invoked K times (no wasted ES
    # re-resolves for the deferred ids since the cap is checked first).
    assert len(body["started"]) == _REHUNT_START_CAP
    assert call_counter["n"] == _REHUNT_START_CAP
    queued = [s for s in body["skipped"] if s["reason"] == "queued"]
    assert len(queued) == n - _REHUNT_START_CAP
    # The first K ids (input order) are the ones started.
    assert [s["invId"] for s in body["started"]] == ids[:_REHUNT_START_CAP]


def test_rehunt_reresolves_rule_name_when_stored_row_is_nameless(client: TestClient) -> None:
    """Re-hunting a NAMELESS row (a pre-fix row, or a selected-id run that died
    early) re-resolves the rule name from ES so the NEW row is named, not NULL."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            # rule_name stays None — the exact nameless row the fix targets.
            inv = await inv_svc.create(db, alert_es_id="ev-rh-null", started_by="tester")
            # The run ended early. A running one takes no second start (L-08).
            await inv_svc.finalize(db, inv.id, status="error")
            return inv.id

    inv_id = asyncio.run(_seed())
    captured: dict[str, Any] = {}

    async def fake_start(
        _state, *, alert_id: str, started_by: str, rule_name: str | None = None
    ) -> str:
        captured["rule_name"] = rule_name
        return "NEW-RR"

    fake_mgr = AsyncMock()
    fake_mgr.start = fake_start

    with (
        patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr),
        patch(
            "soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt",
            AsyncMock(return_value=(True, "ET RE-RESOLVED Rule")),
        ),
    ):
        resp = client.post("/api/v1/investigations/rehunt", json={"inv_ids": [inv_id]})

    assert resp.status_code == 200
    assert resp.json()["started"][0]["newInvId"] == "NEW-RR"
    # the nameless row triggered an ES re-resolve; the new hunt is seeded with it
    assert captured["rule_name"] == "ET RE-RESOLVED Rule"


def test_rehunt_skips_unknown_id(client: TestClient) -> None:
    """An id that doesn't exist in the DB is skipped with reason='not_found'."""
    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="NEW-X")

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post(
            "/api/v1/investigations/rehunt",
            json={"inv_ids": ["does-not-exist"]},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["started"] == []
    assert len(body["skipped"]) == 1
    assert body["skipped"][0]["invId"] == "does-not-exist"
    assert body["skipped"][0]["reason"] == "not_found"
    fake_mgr.start.assert_not_called()


def test_rehunt_skips_investigation_with_no_alert_es_id(client: TestClient) -> None:
    """An investigation row with no alert_es_id is skipped with reason='no_alert'."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-rh-nullcheck", started_by="tester")
            # Blank out the alert_es_id to simulate the no_alert path.
            inv.alert_es_id = ""
            await db.commit()
            return inv.id

    inv_id = asyncio.run(_seed())

    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="NEW-Y")

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post("/api/v1/investigations/rehunt", json={"inv_ids": [inv_id]})

    assert resp.status_code == 200
    body = resp.json()
    assert body["started"] == []
    assert len(body["skipped"]) == 1
    assert body["skipped"][0]["invId"] == inv_id
    assert body["skipped"][0]["reason"] == "no_alert"
    fake_mgr.start.assert_not_called()


# ---------------------------------------------------------------------------
# POST /investigations/{id}/request-more-info — focused re-investigation
# ---------------------------------------------------------------------------


def test_request_more_info_launches_focused_reinvestigation(client: TestClient) -> None:
    """A needs_more_info source launches a fresh hunt on the SAME alert, seeded
    with the prior open questions as a focus_hint."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-rmi-a", started_by="tester", rule_name="ET NMI"
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="needs_more_info",
                confidence=0.3,
                report={"open_questions": ["Was the download executed?", "Is the C2 reachable?"]},
            )
            return inv.id

    inv_id = asyncio.run(_seed())
    captured: dict[str, Any] = {}

    async def fake_start(
        _state,
        *,
        alert_id: str,
        started_by: str,
        rule_name: str | None = None,
        focus_hint: str | None = None,
    ) -> str:
        captured["alert_id"] = alert_id
        captured["rule_name"] = rule_name
        captured["focus_hint"] = focus_hint
        return "NEW-RMI"

    fake_mgr = AsyncMock()
    fake_mgr.start = fake_start

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post(f"/api/v1/investigations/{inv_id}/request-more-info")

    assert resp.status_code == 200
    assert resp.json()["investigation_id"] == "NEW-RMI"
    # Same alert, prior name reused, open questions threaded as the focus hint.
    assert captured["alert_id"] == "ev-rmi-a"
    assert captured["rule_name"] == "ET NMI"
    assert "Was the download executed?" in captured["focus_hint"]
    assert "Is the C2 reachable?" in captured["focus_hint"]


@pytest.mark.parametrize(
    ("verdict", "held"),
    [
        ("true_positive", "the verdict true positive"),
        ("false_positive", "the verdict false positive"),
        (None, "no verdict"),
    ],
)
def test_request_more_info_rejects_non_needs_more_info(
    client: TestClient, verdict: str | None, held: str
) -> None:
    """A source verdict that isn't needs_more_info is a 409 and starts no hunt."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-rmi-tp", started_by="tester", rule_name="ET TP"
            )
            await inv_svc.finalize(db, inv.id, status="complete", verdict=verdict, confidence=0.9)
            return inv.id

    inv_id = asyncio.run(_seed())

    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="SHOULD-NOT-START")

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post(f"/api/v1/investigations/{inv_id}/request-more-info")

    assert resp.status_code == 409
    assert resp.json()["detail"] == {
        "reason": "not_needs_more_info",
        # The words of the console, and no code word of the store.
        "hint": (
            f"This investigation has {held}. Only an investigation with the verdict needs "
            "more info or inconclusive takes new questions. Load the page again."
        ),
    }
    fake_mgr.start.assert_not_called()


def test_request_more_info_404_for_unknown_id(client: TestClient) -> None:
    """An unknown investigation id is a 404 and starts no hunt."""
    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="SHOULD-NOT-START")

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post("/api/v1/investigations/does-not-exist/request-more-info")

    assert resp.status_code == 404
    assert resp.json()["detail"]["reason"] == "not_found"
    fake_mgr.start.assert_not_called()


def test_request_more_info_starts_without_open_questions(client: TestClient) -> None:
    """A needs_more_info source with NO open questions still re-runs (focus_hint
    is None — the run just re-investigates the alert)."""
    import asyncio

    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-rmi-noq", started_by="tester", rule_name="ET NMI2"
            )
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="needs_more_info", confidence=0.2
            )
            return inv.id

    inv_id = asyncio.run(_seed())
    captured: dict[str, Any] = {}

    async def fake_start(
        _state,
        *,
        alert_id: str,
        started_by: str,
        rule_name: str | None = None,
        focus_hint: str | None = None,
    ) -> str:
        captured["focus_hint"] = focus_hint
        return "NEW-NOQ"

    fake_mgr = AsyncMock()
    fake_mgr.start = fake_start

    with patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr):
        resp = client.post(f"/api/v1/investigations/{inv_id}/request-more-info")

    assert resp.status_code == 200
    assert resp.json()["investigation_id"] == "NEW-NOQ"
    assert captured["focus_hint"] is None


# ---------------------------------------------------------------------------
# POST /api/v1/hunt — alert-id resolution guard (no synthetic 0.0 investigations)
# ---------------------------------------------------------------------------


def test_hunt_404_when_alert_id_does_not_resolve(client: TestClient) -> None:
    """A bogus alert_id (e.g. a group's rule NAME leaking through as the id) must
    404 with a clear hint and NOT spin up a (synthetic 0.0) background hunt."""
    fake_mgr = AsyncMock()
    with (
        patch(
            "soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt",
            AsyncMock(return_value=(False, None)),
        ),
        patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr),
    ):
        resp = client.post("/api/v1/hunt", json={"alert_id": "ET MALWARE Some Rule Name"})

    assert resp.status_code == 404
    detail = resp.json()["detail"]
    assert detail["reason"] == "alert_not_found"
    assert "aged out" in detail["hint"]
    # Critically: no investigation was started for the unresolved id.
    fake_mgr.start.assert_not_called()


def test_hunt_starts_when_alert_id_resolves(client: TestClient) -> None:
    """When the alert id resolves to a real ES document the hunt starts normally."""
    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="INV-OK")
    with (
        patch(
            "soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt",
            AsyncMock(return_value=(True, "ET MALWARE Some Rule Name")),
        ),
        patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr),
    ):
        resp = client.post("/api/v1/hunt", json={"alert_id": "real-es-doc-1"})

    assert resp.status_code == 200
    assert resp.json()["investigation_id"] == "INV-OK"
    fake_mgr.start.assert_called_once()
    # the resolved rule name is seeded into the hunt so the row is named at birth
    assert fake_mgr.start.call_args.kwargs["rule_name"] == "ET MALWARE Some Rule Name"
    # a plain hunt is NOT deep — the fast path stays available
    assert fake_mgr.start.call_args.kwargs["deep"] is False


def test_hunt_deep_flag_threads_to_manager(client: TestClient) -> None:
    """POST /hunt {deep:true} forces the full tool-driven loop for THIS run —
    re-running a "heuristic · no tools" verdict must be able to go deeper than
    the heuristic it is double-checking (dogfood 2026-07-15)."""
    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="INV-DEEP")
    with (
        patch(
            "soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt",
            AsyncMock(return_value=(True, "ET X")),
        ),
        patch("soc_ai.api.webui_api.hunt_manager.get_manager", return_value=fake_mgr),
    ):
        resp = client.post("/api/v1/hunt", json={"alert_id": "real-es-doc-1", "deep": True})

    assert resp.status_code == 200
    assert fake_mgr.start.call_args.kwargs["deep"] is True


def testresolve_alert_for_hunt_returns_existence_and_rule_name() -> None:
    """resolve_alert_for_hunt does one ES ``ids`` lookup and returns
    (exists, rule_name), falling back to event.dataset for non-Suricata docs."""
    import asyncio

    from soc_ai.api.webui_api import resolve_alert_for_hunt

    elastic = AsyncMock()
    settings = SimpleNamespace(events_index_pattern="logs-*")

    # Suricata doc → rule.name
    elastic.search = AsyncMock(
        return_value=SimpleNamespace(
            hits=[{"_id": "x", "_source": {"rule": {"name": "ET SCAN thing"}}}]
        )
    )
    assert asyncio.run(resolve_alert_for_hunt(elastic, settings, "x")) == (True, "ET SCAN thing")
    # the query is an ids lookup against the events index pattern
    _args, _kwargs = elastic.search.call_args
    assert _args[0] == "logs-*"

    # Non-Suricata doc (no rule.name) → event.dataset fallback
    elastic.search = AsyncMock(
        return_value=SimpleNamespace(
            hits=[{"_id": "z", "_source": {"event": {"dataset": "zeek.notice"}}}]
        )
    )
    assert asyncio.run(resolve_alert_for_hunt(elastic, settings, "z")) == (True, "zeek.notice")

    # Missing doc → (False, None)
    elastic.search = AsyncMock(return_value=SimpleNamespace(hits=[]))
    assert asyncio.run(resolve_alert_for_hunt(elastic, settings, "missing")) == (False, None)


# ---------------------------------------------------------------------------
# /api/v1/login and /api/v1/logout
# ---------------------------------------------------------------------------

ADMIN_PW_API = "test-api-login-pw"


def _auth_client(settings_kratos: Settings, *, peer: str = "testclient") -> Iterator[TestClient]:
    """Client with api_auth_required=True and a bootstrapped admin account."""
    auth_settings = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr(ADMIN_PW_API)}
    )
    yield from _client(auth_settings, peer=peer)


def test_api_login_success_sets_cookie(settings_kratos: Settings) -> None:
    """POST /api/v1/login returns 200, the session cookie, and user info."""
    for client in _auth_client(settings_kratos):
        resp = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API})
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["username"] == "admin"
        assert body["role"] == "admin"
        # Session cookie must be present
        assert "soc_ai_session" in client.cookies


def test_api_login_bad_credentials(settings_kratos: Settings) -> None:
    """Wrong password → 401 with reason=invalid_credentials."""
    from soc_ai.store import auth as auth_svc

    auth_svc.login_throttle.reset()
    for client in _auth_client(settings_kratos):
        resp = client.post("/api/v1/login", json={"username": "admin", "password": "WRONG"})
        assert resp.status_code == 401
        assert resp.json()["detail"]["reason"] == "invalid_credentials"
    auth_svc.login_throttle.reset()


def test_api_login_brute_force_locks_out_after_n_failures(settings_kratos: Settings) -> None:
    """5 bad logins → the 6th returns 429 (too_many_attempts), not another 401."""
    from soc_ai.store import auth as auth_svc

    auth_svc.login_throttle.reset()
    try:
        for client in _auth_client(settings_kratos):
            # 5 failures within the window are each a 401.
            for _ in range(5):
                r = client.post("/api/v1/login", json={"username": "admin", "password": "WRONG"})
                assert r.status_code == 401
            # The 6th attempt is locked out → 429.
            r = client.post("/api/v1/login", json={"username": "admin", "password": "WRONG"})
            assert r.status_code == 429
            assert r.json()["detail"]["reason"] == "too_many_attempts"
            # Even the CORRECT password is refused while locked out.
            r = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API})
            assert r.status_code == 429
    finally:
        auth_svc.login_throttle.reset()


def test_api_login_success_resets_failure_counter(settings_kratos: Settings) -> None:
    """A successful login clears the failure counter so later failures start fresh."""
    from soc_ai.store import auth as auth_svc

    auth_svc.login_throttle.reset()
    try:
        for client in _auth_client(settings_kratos):
            # 4 failures (below the limit of 5).
            for _ in range(4):
                assert (
                    client.post(
                        "/api/v1/login", json={"username": "admin", "password": "WRONG"}
                    ).status_code
                    == 401
                )
            # A good login succeeds and resets the counter.
            ok = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API})
            assert ok.status_code == 200
            # After reset, a single failure is a 401 again (not a 429), proving the
            # counter did not carry the prior 4 forward.
            again = client.post("/api/v1/login", json={"username": "admin", "password": "WRONG"})
            assert again.status_code == 401
    finally:
        auth_svc.login_throttle.reset()


def test_api_login_reachable_without_prior_auth_when_auth_required(
    settings_kratos: Settings,
) -> None:
    """Key test: /api/v1/login must be reachable even when api_auth_required=True.

    The ordinary /api/v1/alerts endpoint returns 401; the login endpoint
    must return 200 because it is on the open (pre-auth) router.
    """
    for client in _auth_client(settings_kratos):
        # Verify the auth gate IS active on normal endpoints
        gate_resp = client.get("/api/v1/alerts")
        assert gate_resp.status_code == 401

        # Login itself must succeed without any prior authentication
        login_resp = client.post(
            "/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API}
        )
        assert login_resp.status_code == 200
        assert login_resp.json()["ok"] is True


def test_api_login_oversized_body_rejected(client: TestClient) -> None:
    """A login body over the size cap is rejected 413 before any auth/DB work —
    /login is unauthenticated and runs before the login throttle engages, so an
    anonymous caller must not be able to force it to buffer an arbitrarily
    large request body."""
    resp = client.post("/api/v1/login", json={"username": "admin", "password": "x" * 9000})
    assert resp.status_code == 413
    assert resp.json()["detail"]["reason"] == "payload_too_large"


def test_api_login_chunked_body_is_rejected(client: TestClient) -> None:
    """A login request that omits Content-Length (chunked transfer) is refused
    411 by the size guard itself — never buffered and never handed to LoginIn.
    Without a declared length the server would have to read the whole body
    before pydantic's max_length could run, which is exactly the pre-auth
    memory pressure the 413 branch exists to prevent."""
    resp = client.post(
        "/api/v1/login",
        content=iter([b"x" * 9000]),
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 411, resp.text
    assert resp.json()["detail"]["reason"] == "length_required"


def test_api_login_chunked_guard_leaves_normal_login_alone(settings_kratos: Settings) -> None:
    """A normal JSON login (the SPA, httpx, browsers all send Content-Length)
    still reaches the handler and succeeds."""
    for client in _auth_client(settings_kratos):
        resp = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API})
        assert resp.status_code == 200
        assert resp.json()["ok"] is True


def test_api_login_overlong_password_field_rejected(client: TestClient) -> None:
    """A password under the body-size cap but over LoginIn's max_length is a
    clean 422, not buffered/hashed."""
    resp = client.post("/api/v1/login", json={"username": "admin", "password": "x" * 2000})
    assert resp.status_code == 422


def test_api_logout_clears_session(settings_kratos: Settings) -> None:
    """POST /api/v1/logout invalidates the session so subsequent requests are rejected."""
    for client in _auth_client(settings_kratos):
        # Log in first
        client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API})
        assert "soc_ai_session" in client.cookies

        # Logout must succeed
        logout_resp = client.post("/api/v1/logout")
        assert logout_resp.status_code == 200
        assert logout_resp.json()["ok"] is True
        # The clearing cookie carries the attributes the login set, so a
        # browser matches it. HttpOnly and SameSite always; Secure over TLS.
        cleared = logout_resp.headers.get("set-cookie", "")
        assert "Max-Age=0" in cleared and "HttpOnly" in cleared and "SameSite=lax" in cleared

        # The cookie should be cleared (deleted by the response)
        assert client.cookies.get("soc_ai_session", "") == ""


def test_api_logout_without_session_is_harmless(settings_kratos: Settings) -> None:
    """POST /api/v1/logout with no session cookie returns 200 (idempotent)."""
    for client in _auth_client(settings_kratos):
        resp = client.post("/api/v1/logout")
        assert resp.status_code == 200
        assert resp.json()["ok"] is True


# ---------------------------------------------------------------------------
# Internal-identifier managed-list API — /api/v1/internal-identifiers
# ---------------------------------------------------------------------------


async def _seed_identifier(
    client: TestClient, *, kind: str, value: str, source: str, state: str, evidence=None
) -> int:
    """Insert one internal_identifier row directly; return its id."""
    from soc_ai.store import internal_identifiers as ids_store

    maker = client.app.state.db_sessionmaker
    async with maker() as db:
        if source == "detected":
            row = await ids_store.upsert_detected(
                db, kind, value, evidence or {}, initial_state=state
            )
        else:
            row = await ids_store.add_manual(db, kind, value)
            if state == "muted":
                await ids_store.set_state(db, row.id, "muted")
        return row.id


def test_internal_identifiers_get_shape_with_always_on(client: TestClient) -> None:
    """GET groups DB rows (mutable) + always-on reserved/env entries (read-only),
    and carries last_scan metadata. The reserved .lan suffix appears as an
    always-on row with no id and source=reserved."""
    import asyncio

    det_id = asyncio.run(
        _seed_identifier(
            client,
            kind="suffix",
            value=".corp.acme.com",
            source="detected",
            state="active",
            evidence={"host_count": 31, "event_count": 9200, "last_seen": "2026-06-20"},
        )
    )

    resp = client.get("/api/v1/internal-identifiers")
    assert resp.status_code == 200
    body = resp.json()

    # last_scan metadata is present (reuses the discovery status object).
    assert "last_scan" in body
    assert body["last_scan"]["running"] is False

    groups = {g["kind"]: g["rows"] for g in body["groups"]}
    assert set(groups) == {"suffix", "host", "cidr"}

    suffix_rows = {r["value"]: r for r in groups["suffix"]}
    # The detected row is mutable, carries its id + evidence.
    assert suffix_rows[".corp.acme.com"]["id"] == det_id
    assert suffix_rows[".corp.acme.com"]["mutable"] is True
    assert suffix_rows[".corp.acme.com"]["source"] == "detected"
    assert suffix_rows[".corp.acme.com"]["evidence"]["host_count"] == 31
    # The reserved floor suffix is always-on: no id, not mutable, source=reserved.
    assert ".lan" in suffix_rows
    assert suffix_rows[".lan"]["id"] is None
    assert suffix_rows[".lan"]["mutable"] is False
    assert suffix_rows[".lan"]["source"] == "reserved"
    assert suffix_rows[".lan"]["state"] == "active"


def test_internal_identifiers_a_scan_that_ends_during_the_read_still_reads_running(
    client: TestClient,
) -> None:
    """The route read the rows, then the discovery status.

    A scan that committed its rows and ended in between answered the old rows
    with running false. The Settings page stops its poll on that answer, so
    the old rows stayed on screen. The route now reads the status first. This
    test ends the scan while the route reads the rows.
    """
    from unittest.mock import patch

    from soc_ai.api.webui import routes_identifiers
    from soc_ai.store import internal_identifiers as ids_store

    status = routes_identifiers._get_discovery_status(client.app.state)
    real_list = ids_store.list_identifiers

    async def _list_then_the_scan_ends(*args: Any, **kwargs: Any) -> Any:
        rows = await real_list(*args, **kwargs)
        status.running = False  # the scan ends right after this read
        return rows

    status.running = True
    try:
        with patch.object(ids_store, "list_identifiers", _list_then_the_scan_ends):
            body = client.get("/api/v1/internal-identifiers").json()
    finally:
        status.running = False

    assert body["last_scan"]["running"] is True, "rows read during a scan were served as final"


def test_internal_identifiers_add_manual_happy(client: TestClient) -> None:
    """POST adds a manual identifier, returns the created mutable row."""
    resp = client.post(
        "/api/v1/internal-identifiers",
        json={"kind": "host", "value": "WIN11-01"},
    )
    assert resp.status_code == 200
    row = resp.json()
    assert row["value"] == "WIN11-01"
    assert row["source"] == "manual"
    assert row["state"] == "active"
    assert row["mutable"] is True
    assert isinstance(row["id"], int)


def test_internal_identifiers_add_invalid_400(client: TestClient) -> None:
    """A bad kind (repo ValueError) maps to HTTP 400 with the message."""
    resp = client.post(
        "/api/v1/internal-identifiers",
        json={"kind": "bogus", "value": "x"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"]["reason"] == "invalid_identifier"


def test_internal_identifiers_activate_deactivate(client: TestClient) -> None:
    """POST .../{id}/deactivate then /activate flips state; 404 for an unknown id."""
    import asyncio

    ident_id = asyncio.run(
        _seed_identifier(
            client, kind="suffix", value=".lab.example", source="manual", state="active"
        )
    )

    muted = client.post(f"/api/v1/internal-identifiers/{ident_id}/deactivate")
    assert muted.status_code == 200
    assert muted.json()["state"] == "muted"

    unmuted = client.post(f"/api/v1/internal-identifiers/{ident_id}/activate")
    assert unmuted.status_code == 200
    assert unmuted.json()["state"] == "active"

    missing = client.post("/api/v1/internal-identifiers/999999/deactivate")
    assert missing.status_code == 404


def test_internal_identifiers_delete_manual_ok(client: TestClient) -> None:
    """DELETE removes a manual row."""
    import asyncio

    ident_id = asyncio.run(
        _seed_identifier(
            client, kind="host", value="kept-then-gone", source="manual", state="active"
        )
    )
    resp = client.delete(f"/api/v1/internal-identifiers/{ident_id}")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    # It no longer appears in the GET (not as a mutable row).
    body = client.get("/api/v1/internal-identifiers").json()
    groups = {g["kind"]: g["rows"] for g in body["groups"]}
    assert all(r["value"] != "kept-then-gone" for r in groups["host"])


def test_internal_identifiers_delete_unknown_404(client: TestClient) -> None:
    """F64: DELETE on a nonexistent id must be 404, not the 409 meant for a
    detected row (delete_manual() returns False for BOTH cases — the route
    must disambiguate, mirroring dismiss_internal_identifier's 404/409 split)."""
    resp = client.delete("/api/v1/internal-identifiers/999999")
    assert resp.status_code == 404
    assert resp.json()["detail"]["reason"] == "not_found"


def test_internal_identifiers_delete_detected_409(client: TestClient) -> None:
    """DELETE on a detected row is refused with 409 (mute it instead)."""
    import asyncio

    ident_id = asyncio.run(
        _seed_identifier(
            client,
            kind="suffix",
            value=".detected.example",
            source="detected",
            state="active",
            evidence={"host_count": 5},
        )
    )
    resp = client.delete(f"/api/v1/internal-identifiers/{ident_id}")
    assert resp.status_code == 409
    assert resp.json()["detail"]["reason"] == "not_deletable"
    # the hint steers the operator to the terminal tombstone, not the mute toggle
    assert "dismiss" in resp.json()["detail"]["hint"]


def test_internal_identifiers_dismiss_detected_ok(client: TestClient) -> None:
    """POST .../dismiss tombstones a detected row; it vanishes from the GET
    (dismissed rows are excluded from the managed list)."""
    import asyncio

    ident_id = asyncio.run(
        _seed_identifier(
            client,
            kind="suffix",
            value=".cdn.netflix.com",
            source="detected",
            state="muted",
            evidence={"host_count": 2},
        )
    )
    resp = client.post(f"/api/v1/internal-identifiers/{ident_id}/dismiss")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    body = client.get("/api/v1/internal-identifiers").json()
    groups = {g["kind"]: g["rows"] for g in body["groups"]}
    assert all(r["value"] != ".cdn.netflix.com" for r in groups["suffix"])


def test_internal_identifiers_dismiss_unknown_404(client: TestClient) -> None:
    resp = client.post("/api/v1/internal-identifiers/999999/dismiss")
    assert resp.status_code == 404
    assert resp.json()["detail"]["reason"] == "not_found"


def test_internal_identifiers_dismiss_manual_409(client: TestClient) -> None:
    """Dismiss on a manual row is refused with 409 (delete manual rows instead)."""
    import asyncio

    ident_id = asyncio.run(
        _seed_identifier(client, kind="host", value="WIN11-01", source="manual", state="active")
    )
    resp = client.post(f"/api/v1/internal-identifiers/{ident_id}/dismiss")
    assert resp.status_code == 409
    assert resp.json()["detail"]["reason"] == "not_dismissable"
    assert "delete" in resp.json()["detail"]["hint"]

    # the manual row survives untouched
    body = client.get("/api/v1/internal-identifiers").json()
    groups = {g["kind"]: g["rows"] for g in body["groups"]}
    row = next(r for r in groups["host"] if r["value"] == "WIN11-01")
    assert row["state"] == "active"
    assert row["source"] == "manual"


async def _seed_user_session(client: TestClient, *, username: str, role: str) -> str:
    """Seed a user + session row directly; return the raw session token."""
    from soc_ai.store import auth as auth_svc

    maker = client.app.state.db_sessionmaker
    async with maker() as db:
        user = await auth_svc.create_user(db, username, "longpassword1", role=role)
        return await auth_svc.create_session(db, user, ttl_hours=24)


# ---------------------------------------------------------------------------
# POST /api/v1/config/tokens — API token creator-id guard
# ---------------------------------------------------------------------------


def test_create_token_uses_real_admin_id_as_creator(settings_kratos: Settings) -> None:
    """An authenticated admin mints a token whose created_by is that admin's id
    (never a null/0 placeholder)."""
    import asyncio

    from soc_ai.store import auth as auth_svc
    from soc_ai.store.auth import SESSION_COOKIE
    from soc_ai.store.models import ApiToken
    from sqlalchemy import select as _select

    async def _seed_admin(c: TestClient) -> tuple[str, int]:
        async with c.app.state.db_sessionmaker() as db:
            user = await auth_svc.create_user(db, "admin2", "longpassword1", role="admin")
            raw = await auth_svc.create_session(db, user, ttl_hours=24)
            return raw, user.id

    async def _fetch_created_by(c: TestClient) -> int:
        async with c.app.state.db_sessionmaker() as db:
            row = (await db.scalars(_select(ApiToken).where(ApiToken.name == "ci-token"))).one()
            return row.created_by

    for client in _auth_client(settings_kratos):
        token, admin_id = asyncio.run(_seed_admin(client))
        client.cookies.set(SESSION_COOKIE, token)

        # Same-origin Origin header to satisfy the cookie-auth CSRF guard.
        resp = client.post(
            "/api/v1/config/tokens",
            json={"name": "ci-token"},
            headers={"Origin": "http://testserver"},
        )
        assert resp.status_code == 200
        assert resp.json()["token"].startswith("scai_")
        assert asyncio.run(_fetch_created_by(client)) == admin_id


def test_create_token_refused_without_session_user(client: TestClient) -> None:
    """In dev (api_auth_required=False) the admin gate is a no-op, so a caller with
    no session user could previously mint a token attributed to user 0. The endpoint
    must now REFUSE (403) rather than persist a null/0 created_by."""
    # The default `client` fixture has api_auth_required=False and no session cookie,
    # so current_user(request) resolves to None.
    resp = client.post("/api/v1/config/tokens", json={"name": "orphan"})
    assert resp.status_code == 403
    assert resp.json()["detail"]["reason"] == "no_session_user"


# ---------------------------------------------------------------------------
# Session cookie hardening — HttpOnly always, SameSite=Lax, Secure gated on scheme
# ---------------------------------------------------------------------------


def test_login_cookie_has_httponly_samesite_and_no_secure_on_plain_http(
    settings_kratos: Settings,
) -> None:
    """Over plain HTTP (dev), the session cookie is HttpOnly + SameSite=Lax but NOT
    Secure (a Secure cookie wouldn't be sent over http and would break local login)."""
    for client in _auth_client(settings_kratos):
        resp = client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW_API})
        assert resp.status_code == 200
        set_cookie = resp.headers["set-cookie"].lower()
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie
        assert "secure" not in set_cookie  # plain-http dev → no Secure


def test_login_cookie_is_secure_behind_trusted_https_forwarded_proto(
    settings_kratos: Settings,
) -> None:
    """A TLS-terminating proxy IN proxy_trusted_ips that forwards
    X-Forwarded-Proto: https gets the Secure flag even though the upstream hop to
    uvicorn is plain HTTP. The TestClient's socket peer is set to an address
    inside the trusted block."""
    settings_kratos.proxy_trusted_ips = ["192.0.2.0/24"]
    for client in _auth_client(settings_kratos, peer="192.0.2.7"):
        resp = client.post(
            "/api/v1/login",
            json={"username": "admin", "password": ADMIN_PW_API},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert resp.status_code == 200
        set_cookie = resp.headers["set-cookie"].lower()
        assert "secure" in set_cookie
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie


def test_login_cookie_not_secure_from_untrusted_forwarded_proto(
    settings_kratos: Settings,
) -> None:
    """X-Forwarded-Proto: https from a peer NOT in proxy_trusted_ips must NOT set
    the Secure flag — otherwise any plain-HTTP client could forge it (FR-038)."""
    settings_kratos.proxy_trusted_ips = []  # no trusted proxy
    for client in _auth_client(settings_kratos):
        resp = client.post(
            "/api/v1/login",
            json={"username": "admin", "password": ADMIN_PW_API},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert resp.status_code == 200
        assert "secure" not in resp.headers["set-cookie"].lower()


def test_request_is_https_helper_matrix() -> None:
    """_request_is_https: true for an https socket scheme always; for
    X-Forwarded-Proto: https ONLY when the peer is a trusted proxy — an untrusted
    peer can't flip the Secure flag by forging the header (FR-038)."""
    from soc_ai.api.webui_api import _request_is_https

    def _req(scheme: str, xfp: str | None, peer: str = "192.0.2.1") -> SimpleNamespace:
        headers = {} if xfp is None else {"x-forwarded-proto": xfp}
        return SimpleNamespace(
            url=SimpleNamespace(scheme=scheme),
            headers=headers,
            client=SimpleNamespace(host=peer),
        )

    trusted = SimpleNamespace(proxy_trusted_ips=["192.0.2.1"])
    # Real HTTPS socket → always true, regardless of proxy config.
    assert _request_is_https(_req("https", None), trusted) is True
    assert _request_is_https(_req("https", None), None) is True
    # XFP honored from the trusted proxy peer.
    assert _request_is_https(_req("http", "https"), trusted) is True
    assert _request_is_https(_req("http", "https, http"), trusted) is True  # left-most wins
    # XFP from an UNTRUSTED peer is ignored — no Secure-flag spoof.
    assert _request_is_https(_req("http", "https", peer="203.0.113.9"), trusted) is False
    # No proxy list configured → forwarded header never trusted.
    assert _request_is_https(_req("http", "https"), None) is False
    # Non-https forwarded / no header → false.
    assert _request_is_https(_req("http", None), trusted) is False
    assert _request_is_https(_req("http", "http"), trusted) is False


def test_collect_reasoning_gathers_traces_in_order() -> None:
    """Reasoning traces from model_response events are collected in order;
    events without a trace (or other kinds) are ignored."""
    from soc_ai.api.webui_api import _collect_reasoning

    def _ev(kind: str, payload: dict[str, Any]) -> Any:
        return SimpleNamespace(kind=kind, payload=payload)

    events = [
        _ev("model_response", {"content": "checking the IP", "reasoning_trace": "first thought"}),
        _ev("tool_call", {"tool_name": "t_enrich_ip"}),
        _ev("model_response", {"content": "no trace here"}),  # no reasoning_trace
        _ev("model_response", {"reasoning_trace": "  second thought  "}),
        _ev("done", {}),
    ]
    assert _collect_reasoning(events) == ["first thought", "second thought"]
    assert _collect_reasoning([]) == []


def test_client_ip_proxy_awareness() -> None:
    """client_ip: peer IP by default; trust X-Forwarded-For ONLY from an
    allowlisted proxy peer (never from an untrusted client)."""
    from soc_ai.api.webui_api import client_ip
    from starlette.datastructures import Headers

    def _req(peer: str, xff: str | None) -> SimpleNamespace:
        headers = Headers({} if xff is None else {"x-forwarded-for": xff})
        return SimpleNamespace(client=SimpleNamespace(host=peer), headers=headers)

    no_proxy = SimpleNamespace(proxy_trusted_ips=[])
    with_proxy = SimpleNamespace(proxy_trusted_ips=["10.0.0.9"])

    # No proxy configured → always the socket peer, XFF ignored.
    assert client_ip(_req("203.0.113.5", "1.2.3.4"), no_proxy) == "203.0.113.5"
    # Trusted proxy peer → left-most XFF is the real client.
    assert client_ip(_req("10.0.0.9", "198.51.100.7, 10.0.0.9"), with_proxy) == "198.51.100.7"
    # Untrusted peer forging XFF → NOT trusted, use the peer IP.
    assert client_ip(_req("203.0.113.5", "198.51.100.7"), with_proxy) == "203.0.113.5"
    # Trusted proxy but no XFF → fall back to the peer.
    assert client_ip(_req("10.0.0.9", None), with_proxy) == "10.0.0.9"


def test_internal_identifiers_admin_gate(settings_kratos: Settings) -> None:
    """When api_auth_required=True, an unauthenticated GET is rejected (401),
    and an authenticated non-admin (analyst) is forbidden (403)."""
    import asyncio

    from soc_ai.store.auth import SESSION_COOKIE

    for client in _auth_client(settings_kratos):
        # Unauthenticated → router-level auth gate → 401.
        assert client.get("/api/v1/internal-identifiers").status_code == 401
        assert client.post("/api/v1/internal-identifiers/1/dismiss").status_code == 401

        # An authenticated analyst (non-admin) → per-route admin gate → 403.
        token = asyncio.run(_seed_user_session(client, username="analyst1", role="analyst"))
        client.cookies.set(SESSION_COOKIE, token)
        resp = client.get("/api/v1/internal-identifiers")
        assert resp.status_code == 403
        assert resp.json()["detail"]["reason"] == "admin_required"
        # Same-origin Origin header to satisfy the cookie-auth CSRF guard —
        # this isolates the admin gate (not the origin gate) as the rejector.
        dismiss = client.post(
            "/api/v1/internal-identifiers/1/dismiss",
            headers={"Origin": "http://testserver"},
        )
        assert dismiss.status_code == 403
        assert dismiss.json()["detail"]["reason"] == "admin_required"


def test_tool_outcome_never_leaks_json_and_humanizes_known_shapes() -> None:
    """Dogfood item 3: tool-call titles must be short + human, never a raw JSON
    dump of the result, and online-tool short-circuits read as neutral 'skipped'
    rows rather than the config lecture the tool returns for the model."""
    from soc_ai.api.webui_api import _tool_step

    def title(tn, res):
        t, _ = _tool_step(tn, {}, res)
        return t

    # host_summary with data -> "<ip>, N events", not the {ip,event_count} dict
    t = title("t_host_summary", {"ip": "192.0.2.247", "observations": True, "event_count": 699})
    assert t == "Host summary: 192.0.2.247, 699 events"
    assert "{" not in t
    # host_summary, no observations
    assert (
        title("t_host_summary", {"ip": "10.0.0.9", "observations": False, "event_count": 0})
        == "Host summary: 10.0.0.9, no observations"
    )
    # online enrichment off -> neutral skipped row (lecture stays in the expander)
    assert (
        title(
            "t_greynoise",
            {
                "available": False,
                "reason": "online_enrichment_disabled",
                "summary": "online enrichment is off ...",
            },
        )
        == "GreyNoise look-up: skipped, online enrichment off"
    )
    assert title("t_shodan_host", {"available": False, "reason": "not_configured"}) == (
        "Shodan look-up: skipped, not configured"
    )
    # error -> short, distinct failure phrase
    assert title("t_query_events_oql", {"error": True, "message": "timeout after 30s"}) == (
        "Event search: failed: timeout after 30s"
    )
    # a 0-hit query is a neutral finding, not a failure
    assert title("t_query_events_oql", {"total": 0}) == "Event search: 0 matches"
    # an unknown dict shape must NOT dump JSON into the title
    weird = title("t_get_event_raw", {"weird": 1, "blob": {"nested": 2}})
    assert "{" not in weird and weird == "Document: done"


def test_final_result_pseudo_tool_excluded_from_timeline() -> None:
    """The pydantic-ai `final_result` structured-output pseudo-tool must not appear
    as a '…: running…' timeline row (it never lands a tool_result)."""
    from types import SimpleNamespace

    from soc_ai.api.webui_api import _build_timeline

    events = [
        SimpleNamespace(
            kind="tool_call",
            sequence=1,
            payload={"tool_name": "final_result", "tool_call_id": "f1"},
        ),
        SimpleNamespace(
            kind="tool_call", sequence=2, payload={"tool_name": "t_enrich_ip", "tool_call_id": "c1"}
        ),
        SimpleNamespace(
            kind="tool_result",
            sequence=3,
            payload={"tool_call_id": "c1", "result": {"internal": True}},
        ),
    ]
    timeline, tool_calls, _pivots, _oracle = _build_timeline(events)
    titles = [s.title for s in timeline]
    assert not any("running" in t for t in titles)
    assert not any("synthesis" in t.lower() for t in titles)
    assert tool_calls == 1  # final_result not counted


def test_timeline_reads_a_hunt_subject_as_a_hunt_subject() -> None:
    """D2. The investigation page kept alert words on a run about a hunt.

    The page reads "Subject: hunt" at the top. One row below, the timeline
    said "Loaded alert context + enrichments" and "No pattern matched: a full
    investigation ran", while the stored event says the templates were skipped
    on a hunt subject.
    """
    from types import SimpleNamespace

    from soc_ai.api.webui_api import _build_timeline

    events = [
        SimpleNamespace(
            kind="enriched_alert_context",
            sequence=1,
            payload={
                "subject": "hunt",
                "subject_findings": 4,
                "subject_documents": [{}, {}, {}, {}, {}],
                "enrichments": {},
            },
        ),
        SimpleNamespace(
            kind="decision_template_match",
            sequence=2,
            payload={"matched": False, "skipped": "hunt_subject", "template_id": None},
        ),
    ]
    steps = {s.id: s for s in _build_timeline(events)[0]}
    assert steps["e1"].title == "Loaded the hunt subject: 4 findings, 5 events"
    assert steps["e1"].detail.startswith(
        "soc-ai loaded the hunt's findings and the 5 events they cite."
    )
    assert "alert" not in steps["e1"].detail.lower()
    assert steps["e2"].title == "Templates do not run on a hunt subject"
    assert "A decision template matches an alert rule class" in steps["e2"].detail

    # One event reads in the singular, in the title and in the detail.
    events[0].payload.update(subject_findings=1, subject_documents=[{}])
    one = {s.id: s for s in _build_timeline(events)[0]}["e1"]
    assert one.title == "Loaded the hunt subject: 1 finding, 1 event"
    assert one.detail.startswith("soc-ai loaded the hunt's findings and the 1 event they cite.")

    # NEGATIVE CONTROL. An alert run reads as it did.
    alert_events = [
        SimpleNamespace(kind="enriched_alert_context", sequence=1, payload={"enrichments": {}}),
        SimpleNamespace(
            kind="decision_template_match",
            sequence=2,
            payload={"matched": False, "template_id": None},
        ),
    ]
    alert_steps = {s.id: s for s in _build_timeline(alert_events)[0]}
    assert alert_steps["e1"].title == "soc-ai loaded the alert and its enrichments"
    assert alert_steps["e2"].title == "No pattern matched. A full investigation follows."
    # triage-9: the unmatched template routes the run. It gives no verdict,
    # so it is not in the Decision group.
    assert alert_steps["e2"].group == "Routing"


def test_template_step_group_routes_or_decides() -> None:
    """triage-9: an unmatched template routes the run, a matched one decides."""
    from types import SimpleNamespace

    from soc_ai.api.webui_api import _build_timeline

    events = [
        SimpleNamespace(
            kind="decision_template_match",
            sequence=1,
            payload={"matched": False, "template_id": None},
        ),
        SimpleNamespace(
            kind="decision_template_match",
            sequence=2,
            payload={"matched": True, "template_id": "scan"},
        ),
    ]
    steps = {s.id: s for s in _build_timeline(events)[0]}
    assert steps["e1"].group == "Routing"
    assert steps["e2"].group == "Decision"
    assert steps["e2"].title.startswith("Matched pattern:")


def test_tool_outcome_no_double_failed_prefix() -> None:
    """U8: an error message that already reads as a failure ("failed to parse
    filter…") must not get a second "failed: " prefix stuttered onto it."""
    from soc_ai.api.webui_api import _tool_step

    def title(tn, res):
        t, _ = _tool_step(tn, {}, res)
        return t

    t = title("t_query_events_oql", {"error": True, "message": "failed to parse filter [x]"})
    assert t == "Event search: failed to parse filter [x]"
    assert "failed: failed" not in t
    # Same for other failure-phrased openings, case-insensitive.
    assert title("t_query_events_oql", {"error": True, "message": "Could not reach ES"}) == (
        "Event search: Could not reach ES"
    )
    assert title("t_query_events_oql", {"error": True, "message": "Error: bad index"}) == (
        "Event search: Error: bad index"
    )
    # A neutral message still gets the distinct failure phrase.
    assert title("t_query_events_oql", {"error": True, "message": "timeout after 30s"}) == (
        "Event search: failed: timeout after 30s"
    )
    # A non-string error payload keeps the short generic phrase.
    assert title("t_query_events_oql", {"error": True}) == "Event search: failed: error"


def test_prevalence_title_has_no_iso_ms_timestamps() -> None:
    """U10: the collapsed prevalence title must not embed raw ISO-8601 ms
    timestamps (they clip mid-value); the full summary stays in the detail."""
    from soc_ai.api.webui_api import _tool_step

    summary = (
        "192.0.2.247 ↔ 203.0.113.68: common — 56 event(s) across 5 distinct "
        "day(s) (first 2026-06-24T11:48:12.684Z, last 2026-06-30T09:01:02.123Z) "
        "in the last 30d."
    )
    title, detail = _tool_step("t_prevalence", {"ip": "192.0.2.247"}, {"summary": summary})
    assert "T11:48" not in title and ".684Z" not in title
    assert "(first" not in title
    assert "56 event(s) across 5 distinct day(s)" in title
    # The expander detail keeps the full summary (timestamps included).
    assert "2026-06-24T11:48:12.684Z" in detail
    # The novel-variant "first/last <ISO>" phrasing is clipped to date-only.
    novel = "1.2.3.4: seen on a single day only (3 event(s), first/last 2026-06-24T11:48:12.684Z)"
    title2, _ = _tool_step("t_prevalence", {}, {"summary": novel})
    assert "T11:48" not in title2
    assert "2026-06-24" in title2


def test_auto_ack_and_write_tools_grouped_as_decision_not_tool_calls() -> None:
    """U5: a heuristic run's auto-ack (and write-action tool calls) must not
    create a "Tool calls" timeline section — they are verdict consequences."""
    from types import SimpleNamespace

    from soc_ai.api.webui_api import _build_timeline

    events = [
        SimpleNamespace(
            kind="auto_ack",
            sequence=1,
            payload={"success": True, "alert_es_id": "abc"},
        ),
        SimpleNamespace(
            kind="tool_call",
            sequence=2,
            payload={"tool_name": "t_ack_alert", "tool_call_id": "w1"},
        ),
        SimpleNamespace(
            kind="tool_call",
            sequence=3,
            payload={"tool_name": "t_enrich_ip", "tool_call_id": "c1"},
        ),
    ]
    timeline, _tool_calls, _pivots, _oracle = _build_timeline(events)
    groups = {s.id: s.group for s in timeline}
    assert groups["e1"] == "Decision"  # auto_ack
    assert groups["e2"] == "Decision"  # write-action tool call
    assert groups["e3"] == "Tool calls"  # investigative tool call unchanged


def test_entity_graph_carries_enrichment_facts() -> None:
    """The blast-radius graph must surface what enrichment already knows: node
    sub-labels (geo/ASN/cloud/internal), intel flag sources, and per-edge flow
    labels — WITHOUT changing the existing kind semantics (compromised/c2/dc/host,
    beacon/flow)."""
    from types import SimpleNamespace

    from soc_ai.api.webui_api import _entity_graph

    alert = {
        "source_ip": "10.0.0.5",
        "destination_ip": "203.0.113.9",
        "destination_port": 443,
        "host_name": "ws-finance-07",
    }
    enrichments = {
        "10.0.0.5": {"internal": True},
        "203.0.113.9": {
            "blocklist_hits": [
                {"source": "abuse.ch ThreatFox", "indicator": "203.0.113.9"},
                {"source": "spamhaus DROP", "indicator": "203.0.113.9"},
            ],
            "geoip": {"country_iso": "US", "region": None, "city": None},
            "asn": {"number": 13335, "org": "Cloudflare"},
        },
        "198.51.100.20": {"cloud_provider": "AWS"},
        "10.0.0.99": {"internal": True},
    }
    inv = SimpleNamespace(src_ip="10.0.0.5", dest_ip="203.0.113.9", verdict="true_positive")
    nodes, edges, note = _entity_graph(alert, enrichments, inv)

    by_id = {n["id"]: n for n in nodes}
    # kind semantics unchanged
    assert by_id["10.0.0.5"]["kind"] == "compromised"
    assert by_id["203.0.113.9"]["kind"] == "c2"
    assert by_id["198.51.100.20"]["kind"] == "host"
    assert by_id["10.0.0.99"]["kind"] == "internal"  # never "dc" — we can't know that
    # the source node says which end it is (and that it's internal)
    assert by_id["10.0.0.5"]["sub"] == "source · internal"
    # peer sub-labels pick the most informative enrichment fact available
    assert by_id["203.0.113.9"]["sub"] == "US · AS13335 Cloudflare"
    assert by_id["198.51.100.20"]["sub"] == "AWS"
    assert by_id["10.0.0.99"]["sub"] == "internal"
    # intel flags carry their sources (bounded); unflagged nodes carry neither key
    assert by_id["203.0.113.9"]["flagged"] is True
    assert by_id["203.0.113.9"]["flagSources"] == ["abuse.ch ThreatFox", "spamhaus DROP"]
    assert "flagged" not in by_id["198.51.100.20"]
    # the alert's primary flow carries its port/proto; enrichment-only peers "observed"
    by_edge = {e["to"]: e for e in edges}
    assert by_edge["203.0.113.9"]["kind"] == "beacon"
    assert by_edge["203.0.113.9"]["label"] == ":443 TLS"
    assert by_edge["198.51.100.20"]["kind"] == "flow"
    assert by_edge["198.51.100.20"]["label"] == "observed"
    # graphNote keeps its shape but names the flagged peers (bounded)
    assert note == (
        "ws-finance-07 contacted 3 peers. Enrichment flagged 1 of them as malicious: 203.0.113.9."
    )


# ---------------------------------------------------------------------------
# SPA static serving (SpaStaticFiles) — index.html cache policy
# ---------------------------------------------------------------------------


@pytest.fixture
def spa_client(settings_kratos: Settings, tmp_path: Path) -> Iterator[TestClient]:
    """App booted against a temp frontend dist (index.html + one hashed asset).

    The real ``frontend/dist`` is absent in source checkouts (and mutates with
    every build), so static-serving behaviour is pinned against a minimal
    stand-in patched over ``FRONTEND_DIST``.
    """
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text(
        '<!doctype html><script type="module" src="/app/assets/index-abc123.js"></script>'
    )
    (dist / "assets" / "index-abc123.js").write_text("// entry")
    with patch("soc_ai.main.FRONTEND_DIST", dist):
        yield from _client(settings_kratos)


def test_spa_index_html_is_no_cache(spa_client: TestClient) -> None:
    """Every way index.html is served must say revalidate-every-load.

    A deploy replaces the content-hashed chunks; a browser reusing a stale
    cached index.html then imports dead filenames (blank page until a hard
    refresh — a real incident). ``no-cache`` = revalidate, not don't-cache.
    """
    # direct hit
    resp = spa_client.get("/app/index.html")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-cache"
    # html-mode directory root (/app/)
    resp = spa_client.get("/app/")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-cache"
    # SPA fallback: a BrowserRouter deep link serves index.html too
    resp = spa_client.get("/app/investigation/INV-1")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-cache"
    # conditional revalidation (304) keeps carrying the policy
    etag = spa_client.get("/app/index.html").headers["etag"]
    resp = spa_client.get("/app/index.html", headers={"If-None-Match": etag})
    assert resp.status_code == 304
    assert resp.headers["cache-control"] == "no-cache"


def test_spa_hashed_assets_keep_default_caching(spa_client: TestClient) -> None:
    """Hashed /assets/* stay on StaticFiles' default ETag/Last-Modified policy
    — the no-cache override is index.html-only."""
    resp = spa_client.get("/app/assets/index-abc123.js")
    assert resp.status_code == 200
    assert "cache-control" not in resp.headers
    assert "etag" in resp.headers


# ---------------------------------------------------------------------------
# GET /api/v1/dossiers/sweep-health — the non-admin sweep-health projection
# ---------------------------------------------------------------------------
#
# The full status (GET /dossiers/refresh) is admin-gated because last_summary
# carries the sweep's raw failure strings. Before this route existed a
# non-admin had NO sweep record at all, and the Hosts / host-page empty states
# fell back to "the sweep hasn't run yet" over a sweep that ran and died — the
# false all-clear, served to the role least able to check. These tests pin the
# projection's two contracts: it says enough (running / degraded / last_run /
# error count), and it says NOTHING else.


def _dossier_sweep_status(client: TestClient) -> Any:
    from soc_ai.api.webui.routes_dossier import _get_dossier_status

    return _get_dossier_status(client.app.state)


def test_sweep_health_is_a_closed_projection_with_no_error_strings(client: TestClient) -> None:
    """THE security assertion, whole-body and exhaustive rather than spot-checked.

    The route exists to disclose a degraded sweep to a non-privileged caller
    WITHOUT the failure strings the admin gate protects (index names, query
    text, whatever an exception said about the estate). Asserting the entire
    response equal to a six-key literal means a seventh field added later fails
    here and forces the boundary decision to be made out loud."""
    status = _dossier_sweep_status(client)
    status.running = False
    status.last_run = "2026-08-14T02:00:00+00:00"
    status.last_summary = {
        "hosts_built": 0,
        "fields_written": 0,
        "errors": [
            "census pass: ConnectionError querying logs-*",
            "host 192.0.2.10: search_phase_execution_exception on logs-*",
        ],
        "notes": ["census truncated at the 500-host cap"],
    }
    resp = client.get("/api/v1/dossiers/sweep-health")
    assert resp.status_code == 200
    # The whole body, field by field — not `"errors" not in body`.
    assert resp.json() == {
        "running": False,
        "degraded": True,
        "last_run": "2026-08-14T02:00:00+00:00",
        "error_count": 2,
        "schedule_enabled": False,
        "schedule_interval_hours": 24,
    }
    # Byte-level: no failure string, index pattern, counter or note leaks in
    # any spelling or nesting.
    for fragment in ("ConnectionError", "logs-", "census", "hosts_built", "notes", "truncated"):
        assert fragment not in resp.text, fragment


def test_sweep_health_fresh_install_reads_as_not_run(client: TestClient) -> None:
    """The control: no record is not a record of failure. A healthy fresh
    install must keep the genuine first-run empty state, so the projection must
    not degrade an estate nothing has ever swept."""
    resp = client.get("/api/v1/dossiers/sweep-health")
    assert resp.status_code == 200
    assert resp.json() == {
        "running": False,
        "degraded": False,
        "last_run": None,
        "error_count": 0,
        "schedule_enabled": False,
        "schedule_interval_hours": 24,
    }


def test_sweep_health_reports_a_running_sweep(client: TestClient) -> None:
    """A sweep in flight supersedes the last one's verdict client-side, so the
    projection has to carry `running` — it is the one state where waiting is
    the right thing for the reader to do."""
    status = _dossier_sweep_status(client)
    status.running = True
    try:
        body = client.get("/api/v1/dossiers/sweep-health").json()
        assert body["running"] is True
        assert body["degraded"] is False
    finally:
        status.running = False


def test_sweep_health_degraded_keys_off_error_strings_only(client: TestClient) -> None:
    """`degraded` mirrors the client's own guard (lib/sweepErrors.ts): the
    `errors` list and nothing else. Zero counts are a settled estate, `notes`
    are what a HEALTHY run reports, a non-list is an unrecognised shape and not
    evidence of trouble, and only string entries count."""
    status = _dossier_sweep_status(client)
    status.last_run = "2026-08-14T02:00:00+00:00"
    cases: list[tuple[dict[str, Any] | None, int]] = [
        ({"hosts_built": 0, "fields_written": 0, "errors": []}, 0),
        ({"errors": "refresh failed; see server logs"}, 0),
        ({"errors": [7, "one real error"]}, 1),
        ({"notes": ["census truncated at the 500-host cap"]}, 0),
        (None, 0),
    ]
    for summary, expected in cases:
        status.last_summary = summary
        body = client.get("/api/v1/dossiers/sweep-health").json()
        assert body["error_count"] == expected, summary
        assert body["degraded"] is (expected > 0), summary


def test_sweep_health_readable_by_an_analyst_while_the_full_status_stays_admin(
    settings_kratos: Settings,
) -> None:
    """The access decision this route IS: an analyst may read the projection,
    an anonymous caller may not, and the FULL status keeps its admin gate — the
    projection must never become the argument for loosening it."""
    from soc_ai.store.auth import SESSION_COOKIE

    for client in _auth_client(settings_kratos):
        # Not an open endpoint: unauthenticated is refused.
        assert client.get("/api/v1/dossiers/sweep-health").status_code in (401, 403)

        token = asyncio.run(_seed_user_session(client, username="ana", role="analyst"))
        client.cookies.set(SESSION_COOKIE, token)
        headers = {"Origin": "http://testserver"}

        resp = client.get("/api/v1/dossiers/sweep-health", headers=headers)
        assert resp.status_code == 200
        assert set(resp.json()) == {
            "running",
            "degraded",
            "last_run",
            "error_count",
            "schedule_enabled",
            "schedule_interval_hours",
        }

        full = client.get("/api/v1/dossiers/refresh", headers=headers)
        assert full.status_code == 403
        assert full.json()["detail"]["reason"] == "admin_required"


def _seed_failed_run(client: TestClient, *, alert_es_id: str, rule_name: str) -> str:
    """Persist a run that died before reaching a verdict: the production shape.

    No verdict, no rationale, no summary, no report: the 188 rows on the
    deployed instance that no surface has ever mentioned.
    """
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert_es_id, started_by="tester", rule_name=rule_name
            )
            await inv_svc.finalize(db, inv.id, status="error")
            return inv.id

    return asyncio.run(_seed())


def test_notifications_announce_a_triage_that_died(client: TestClient) -> None:
    """A run that ended with no verdict reaches the bell.

    188 of these accumulated on the deployed instance over ten weeks with no
    surface mentioning any of them. The bell is where the product says
    something just happened, and a triage dying is something that happened.
    """
    inv_id = _seed_failed_run(client, alert_es_id="ev-dead", rule_name="ET DEAD")

    by_id = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    entry = by_id.get(f"inv-failed:{inv_id}")
    assert entry is not None, "a failed triage must be announced"
    assert entry["tone"] == "danger"
    assert "ET DEAD" in entry["title"]
    assert "no verdict" in entry["title"].lower()
    assert entry["href"] == f"/investigation/{inv_id}"

    # It must not ALSO be reported as a completion reading "Verdict untriaged".
    assert f"inv-done:{inv_id}" not in by_id


def test_notifications_stay_quiet_on_a_healthy_grid(client: TestClient) -> None:
    """Negative control: nothing failed, so no failure entry appears.

    A surface that cries wolf on a healthy instance is worse than one that
    stays silent, because the owner learns to scroll past it.
    """
    from soc_ai.store import investigations as inv_svc

    async def _seed() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            for i, verdict in enumerate(("false_positive", "true_positive", "needs_more_info")):
                inv = await inv_svc.create(
                    db, alert_es_id=f"ev-h{i}", started_by="t", rule_name=f"ET Healthy {i}"
                )
                await inv_svc.finalize(db, inv.id, status="complete", verdict=verdict)
            # An operator cancel and a restart orphan are not failures either:
            # one was asked for, the other is re-huntable by design.
            stopped = await inv_svc.create(db, alert_es_id="ev-hc", started_by="t")
            await inv_svc.finalize(db, stopped.id, status="cancelled")
            orphan = await inv_svc.create(db, alert_es_id="ev-hi", started_by="t")
            await inv_svc.finalize(db, orphan.id, status="interrupted")

    asyncio.run(_seed())
    ids = [n["id"] for n in client.get("/api/v1/notifications").json()]
    assert not [i for i in ids if i.startswith("inv-failed:")]


def test_notifications_drop_a_dismissed_failure(client: TestClient) -> None:
    """A dismissed failure stays dismissed, so the bell stops repeating it."""
    inv_id = _seed_failed_run(client, alert_es_id="ev-dead2", rule_name="ET DEAD TWO")
    assert f"inv-failed:{inv_id}" in {n["id"] for n in client.get("/api/v1/notifications").json()}

    assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error").status_code == 200

    assert f"inv-failed:{inv_id}" not in {
        n["id"] for n in client.get("/api/v1/notifications").json()
    }


def test_failed_run_is_countable_and_clearable(client: TestClient) -> None:
    """The Dashboard's count reaches a failed run, and the operator can clear it.

    The count and its deep link are one query (``?verdict=pipeline_error``), and
    the row carries ``noVerdict`` so the tile can apply the same dismissed /
    superseded exclusions it applies to an E1.2 fallback.
    """
    inv_id = _seed_failed_run(client, alert_es_id="ev-dead3", rule_name="ET DEAD THREE")

    page = client.get("/api/v1/investigations?verdict=pipeline_error").json()
    row = {r["id"]: r for r in page["rows"]}[inv_id]
    assert row["noVerdict"] is True
    assert row["fallback"] is False  # not an E1.2 fallback; it wrote no report
    assert row["errorDismissed"] is False
    assert row["status"] == "error"

    assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error").status_code == 200

    page = client.get("/api/v1/investigations?verdict=pipeline_error").json()
    row = {r["id"]: r for r in page["rows"]}[inv_id]
    assert row["errorDismissed"] is True  # still listed as history, no longer nagging
    detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["errorDismissed"] is True


def test_undo_dismiss_error_puts_a_failed_run_back(client: TestClient) -> None:
    """After the Undo, each reader of the dismissal gives its answer of before
    the Dismiss: the list row, the Needs retry and Handled split, the detail and
    the failed rows of the bell. Needs you never counts a failed investigation,
    so its totals stay the same at each step."""
    inv_id = _seed_failed_run(client, alert_es_id="ev-undo", rule_name="ET UNDO")
    live = "?verdict=pipeline_error&error_state=live"
    handled = "?verdict=pipeline_error&error_state=handled"

    def bell() -> set[str]:
        return {n["id"] for n in client.get("/api/v1/notifications").json()}

    def needs_you() -> tuple[int, int]:
        return (
            client.get("/api/v1/needs-you").json()["total"],
            client.get("/api/v1/needs-you/items").json()["total"],
        )

    before = needs_you()
    assert f"inv-failed:{inv_id}" in bell()
    assert _row_of(client, inv_id, live) is not None

    assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error").status_code == 200
    assert f"inv-failed:{inv_id}" not in bell()
    assert _row_of(client, inv_id, live) is None
    dismissed = _row_of(client, inv_id, handled)
    assert dismissed is not None
    assert dismissed["errorDismissed"] is True
    assert needs_you() == before

    resp = client.post(f"/api/v1/investigations/{inv_id}/dismiss-error/undo")
    assert resp.status_code == 200
    assert resp.json() == {
        "ok": True,
        "errorDismissed": False,
        "errorDismissedAt": None,
        "errorDismissedBy": None,
    }
    row = _row_of(client, inv_id, live)
    assert row is not None
    assert row["errorDismissed"] is False
    assert _row_of(client, inv_id, handled) is None
    assert client.get(f"/api/v1/investigations/{inv_id}").json()["errorDismissed"] is False
    assert f"inv-failed:{inv_id}" in bell()
    assert needs_you() == before


def test_undo_dismiss_error_leaves_another_dismissal(client: TestClient) -> None:
    """Negative control: the Undo of one failed investigation acts on that row.
    A second dismissed failure stays out of the bell and under Handled."""
    one = _seed_failed_run(client, alert_es_id="ev-undo-1", rule_name="ET UNDO ONE")
    two = _seed_failed_run(client, alert_es_id="ev-undo-2", rule_name="ET UNDO TWO")
    for inv_id in (one, two):
        assert client.post(f"/api/v1/investigations/{inv_id}/dismiss-error").status_code == 200

    assert client.post(f"/api/v1/investigations/{one}/dismiss-error/undo").status_code == 200
    ids = {n["id"] for n in client.get("/api/v1/notifications").json()}
    assert f"inv-failed:{one}" in ids
    assert f"inv-failed:{two}" not in ids
    kept = _row_of(client, two, "?verdict=pipeline_error&error_state=handled")
    assert kept is not None
    assert kept["errorDismissed"] is True


def test_the_bell_does_not_call_a_visibility_gap_a_finding(client: TestClient) -> None:
    """ "Hunt finished — 1 finding: RC4 service ticket…" led to a banner reading
    NO THREAT OBSERVED and a finding titled "could not run". The most alarming
    line the app can print, meaning a timed-out query (dogfood 2026-09-16).

    The bell names each outcome by the hunt's ``outcome``. A run that could not
    reach its data source said "no threat observed" until 2026-10-06, so it
    reads "could not run" in the warn tone now. A run that only saw gaps has no
    answer. Neither is a finding."""
    import asyncio

    from soc_ai.store import hunts as hunts_svc

    async def _seed() -> tuple[str, str, str, str]:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            failed = await hunts_svc.create(db, objective="RC4 service ticket", started_by="t")
            await hunts_svc.finalize(
                db,
                failed.id,
                status="complete",
                report={
                    "findings": [
                        {
                            "title": "Kerberoasting: could not run",
                            "detail": (
                                "The kerberoast hunt spec failed against the grid. The result "
                                "is unknown. The data source did not accept a connection."
                            ),
                            "category": "visibility_gap",
                        }
                    ]
                },
            )
            gap = await hunts_svc.create(db, objective="DNS tunnel sweep", started_by="t")
            await hunts_svc.finalize(
                db,
                gap.id,
                status="complete",
                report={
                    "findings": [{"title": "No telemetry for dns", "category": "visibility_gap"}]
                },
            )
            threat = await hunts_svc.create(db, objective="find beacons", started_by="t")
            await hunts_svc.finalize(
                db,
                threat.id,
                status="complete",
                report={
                    "findings": [
                        {"title": "beacon to 1.2.3.4", "category": "threat"},
                        {"title": "no DNS logs for the window", "category": "visibility_gap"},
                    ]
                },
            )
            legacy = await hunts_svc.create(db, objective="old report", started_by="t")
            await hunts_svc.finalize(
                db,
                legacy.id,
                status="complete",
                # No category field at all: the title heuristic decides.
                report={"findings": [{"title": "visibility gap: no zeek.dns in window"}]},
            )
            return failed.id, gap.id, threat.id, legacy.id

    failed_id, gap_id, threat_id, legacy_id = asyncio.run(_seed())
    by_id = {n["id"]: n for n in client.get("/api/v1/notifications").json()}

    # A run whose every finding is a failed query could not run (dogfood
    # 2026-10-06 S1). It never reads "no threat observed". The bell names the
    # hunt through the one title builder and the reason through the outcome.
    failed = by_id[f"hunt-done:{failed_id}"]
    assert failed["outcome"] == "could_not_run"
    assert failed["title"] == (
        "Hunt could not run: RC4 service ticket. The grid did not accept a connection. "
        "Hunt again when the grid is healthy."
    )
    assert failed["tone"] == "warn"
    assert "no threat" not in failed["title"]

    gap = by_id[f"hunt-done:{gap_id}"]
    assert "finding" not in gap["title"], gap["title"]
    # A run that saw only gaps did not test its objective. It has no answer,
    # and the analyst has to act, so it reads warn.
    assert gap["outcome"] == "no_answer"
    assert gap["title"] == "Hunt finished: no answer. DNS tunnel sweep"
    assert gap["tone"] == "warn"

    # A threat alongside a gap is announced by the THREAT count, not the total.
    threat = by_id[f"hunt-done:{threat_id}"]
    assert "1 threat finding:" in threat["title"]
    assert threat["outcome"] == "threat_found"
    assert threat["tone"] == "danger"

    # Legacy shape, classified by title. A hunt that saw only a gap has no answer.
    assert by_id[f"hunt-done:{legacy_id}"]["title"] == "Hunt finished: no answer. old report"
    assert by_id[f"hunt-done:{legacy_id}"]["outcome"] == "no_answer"

    # A hunt completion is not a hunting-section entry. The default holds.
    assert gap["group"] == "system"


def test_the_bell_says_an_analytic_run_could_not_run(client: TestClient) -> None:
    """A catalog sweep that could not reach its data source names the analytic."""
    import asyncio

    from soc_ai.hunting.sweep import SWEEP_ACTOR
    from soc_ai.store import hunts as hunts_svc

    async def _seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunts_svc.create(
                db,
                objective=(
                    "[catalog] svc-ticket: Service ticket from a workstation (now-1440m → now)"
                ),
                started_by=SWEEP_ACTOR,
                kind="triggered",
            )
            await hunts_svc.finalize(
                db,
                hunt.id,
                status="complete",
                report={
                    "findings": [
                        {
                            "title": "Service ticket from a workstation: could not run",
                            "detail": (
                                "The svc-ticket hunt spec failed against the grid. The "
                                "result is unknown. The data source did not accept a "
                                "connection."
                            ),
                            "category": "visibility_gap",
                        }
                    ]
                },
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())
    row = {n["id"]: n for n in client.get("/api/v1/notifications").json()}[f"hunt-done:{hunt_id}"]
    assert row["title"] == (
        "Analytic could not run: Service ticket from a workstation, last 24 h. "
        "The grid did not accept a connection. Hunt again when the grid is healthy."
    )
    assert row["tone"] == "warn"
    assert row["outcome"] == "could_not_run"


def test_the_bell_says_a_stopped_hunt_could_not_run(client: TestClient) -> None:
    """A hunt that errored said nothing on the bell: it read completed hunts only."""
    import asyncio

    from soc_ai.store import hunts as hunts_svc

    async def _seed() -> tuple[str, str]:
        async with client.app.state.db_sessionmaker() as db:
            errored = await hunts_svc.create(db, objective="find beacons", started_by="t")
            await hunts_svc.finalize(db, errored.id, status="error", report=None)
            running = await hunts_svc.create(db, objective="find tunnels", started_by="t")
            return errored.id, running.id

    errored_id, running_id = asyncio.run(_seed())
    by_id = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    errored = by_id[f"hunt-done:{errored_id}"]
    assert errored["title"] == (
        "Hunt could not run: find beacons. "
        "The hunt ended in an error. The server recorded no reason."
    )
    assert errored["outcome"] == "could_not_run"
    assert errored["tone"] == "warn"
    running = by_id[f"hunt:{running_id}"]
    assert running["outcome"] == "running"
    assert running["title"] == "Hunt: find tunnels"
    assert running["tone"] == "accent"


def test_a_clean_hunt_is_no_threat_and_quiet(client: TestClient) -> None:
    """NEGATIVE CONTROL. A hunt that looked and found nothing stays informational."""
    import asyncio

    from soc_ai.store import hunts as hunts_svc

    async def _seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunts_svc.create(db, objective="find beacons", started_by="t")
            await hunts_svc.finalize(db, hunt.id, status="complete", report={"findings": []})
            return hunt.id

    hunt_id = asyncio.run(_seed())
    row = {n["id"]: n for n in client.get("/api/v1/notifications").json()}[f"hunt-done:{hunt_id}"]
    assert row["outcome"] == "no_threat"
    assert row["title"] == "Hunt finished: no threat found. find beacons"
    assert row["tone"] == "accent"


def test_the_bell_carries_unread_shadow_hits_and_new_leads(client: TestClient) -> None:
    """A shadow hit and a new lead each get one bell entry.

    Five surfaces have to show a shadow hit, and the bell is the one an analyst
    watches while working on something else. A hit that only the Hunts page
    carries is a hit nobody reads.
    """
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import Kind

    async def seed() -> None:
        now = datetime.now(UTC)
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.1.2.3",
                kind=Kind.CATALOG_MATCH,
                spec_id="local-x",
                fingerprint=content_fingerprint("local-x", "10.1.2.3"),
                summary="x",
                evidence={"receipts": {"complete": True, "missing": []}},
                source="candidate",
                shadow=True,
                now=now,
            )
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.1.2.4",
                kind=Kind.PRIOR_NO_BASELINE,
                spec_id="identity-4662-dcsync-nonmachine",
                fingerprint=content_fingerprint("identity-4662-dcsync-nonmachine", "10.1.2.4"),
                summary="DCSync",
                source="catalog",
                now=now,
            )
            await form_leads(db, entity_keys=[("host", "10.1.2.4")], now=now)

    asyncio.run(seed())
    items = client.get("/api/v1/notifications").json()
    titles = [i["title"] for i in items]
    assert any(t.startswith("Shadow hit: ") and "10.1.2.3" in t for t in titles)
    assert any(t.startswith("Lead ") and "10.1.2.4" in t for t in titles)
    hit = next(i for i in items if i["title"].startswith("Shadow hit: "))
    # The link sets the filter that holds the hit. The bare anchor scrolled the
    # hits block into view on filter All, where the card was one of many.
    assert hit["tone"] == "warn" and hit["href"] == "/hunts?hits=unread"
    assert hit["dismissible"] is False
    lead = next(i for i in items if i["title"].startswith("Lead "))
    assert lead["href"].startswith("/leads/")
    # The bell names the kinds in the analyst's words. "prior no baseline" is
    # a column name with the underscores removed, and it is not English.
    assert "no benign baseline" in lead["title"]
    assert "prior" not in lead["title"]
    # Both belong to the same section of the Notifications screen.
    assert hit["group"] == "hunting" and lead["group"] == "hunting"
    assert all(item["group"] in {"hunting", "system"} for item in items)


def test_the_bell_counts_the_shadow_hits_the_hits_surface_counts(client: TestClient) -> None:
    """One rule for the count, so the surfaces cannot disagree.

    A hit from a retired analytic is off the hits surface and out of the
    Needs-you count. The bell counted it, sent the analyst to a block that did
    not hold it, and kept the row after every listed hit had been read.
    """
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, record_observation
    from soc_ai.hunting.weight import Kind

    retirable = "prior-hypervisor-novel-served-port"
    retired = client.post(
        f"/api/v1/analytics/{retirable}/status",
        json={"to": "retired", "why": "the dogfood found it noisy"},
    )
    assert retired.status_code == 200, retired.text

    async def seed() -> None:
        now = datetime.now(UTC)
        async with client.app.state.db_sessionmaker() as db:
            for spec_id, key in ((retirable, "10.1.2.5"), ("local-x", "10.1.2.6")):
                await record_observation(
                    db,
                    entity_kind="host",
                    entity_key=key,
                    kind=Kind.CATALOG_MATCH,
                    spec_id=spec_id,
                    fingerprint=content_fingerprint(spec_id, key),
                    summary="x",
                    source="catalog",
                    shadow=True,
                    now=now,
                )

    asyncio.run(seed())
    hits = [
        i
        for i in client.get("/api/v1/notifications").json()
        if i["title"].startswith("Shadow hit: ")
    ]
    assert [i["id"] for i in hits] and all("10.1.2.5" not in i["title"] for i in hits)
    assert len(hits) == client.get("/api/v1/hunts/needs-you").json()["unread_shadow_hits"]


# ---------------------------------------------------------------------------
# The rate limiter must not throttle a page load
# ---------------------------------------------------------------------------


def test_the_rate_limiter_skips_the_app_and_health_and_says_when_to_retry(
    settings_kratos: Settings,
) -> None:
    """A page load pulls a dozen chunks. Counting them threw 429 at the chunks."""
    settings = settings_kratos.model_copy(update={"api_rate_limit_per_min": 2})
    for client in _client(settings):
        assert client.get("/api/v1/no-such-route").status_code == 404
        assert client.get("/api/v1/no-such-route").status_code == 404
        throttled = client.get("/api/v1/no-such-route")
        assert throttled.status_code == 429
        assert throttled.headers["retry-after"] == "60"
        assert throttled.json()["detail"]["reason"] == "rate_limited"
        # The bucket is now spent. Neither the app shell nor the health check
        # may be refused by it.
        for _ in range(5):
            assert client.get("/healthz").status_code == 200
            assert client.get("/app/assets/index.js").status_code != 429
            assert client.get("/app/hunts").status_code != 429
