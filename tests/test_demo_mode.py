"""Tests for the SOC_AI_DEMO flag (env-only, not UI-editable) + egress guard."""

import json
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.agent.models import build_synthesizer_model
from soc_ai.config import Settings
from soc_ai.demo.fixtures import DEFAULT_FIXTURES, load_fixtures
from soc_ai.demo.guard import DemoEgressBlocked, assert_egress_allowed
from soc_ai.main import create_app
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store.config_overrides import is_editable

from tests.conftest import _base_settings_kwargs, _scrub_soc_ai_env


def _demo_settings(**overrides):
    """Settings with the demo flag on; extra constructor kwargs via overrides."""
    return Settings(**{**_base_settings_kwargs(), **overrides}).model_copy(
        update={"soc_ai_demo": True}
    )


@contextmanager
def _no_grid(settings: Settings) -> Iterator[None]:
    """The patch set of tests/test_api_auth.py."""
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        yield


@contextmanager
def _app_client(settings: Settings) -> Iterator[TestClient]:
    """App-factory TestClient for one test."""
    with _no_grid(settings):
        app = create_app()
        with TestClient(app) as client:
            yield client


@contextmanager
def _long_app_client(folder: Path) -> Iterator[TestClient]:
    """The replay demo for the tests of one module that change nothing in it.

    A fixture of module scope starts before the fixtures of tests/conftest.py that isolate
    each test, so this start does their work: no variable of the shell, no ``.env``, no data
    of the host, and no background loop. The patches hold during the start and the stop only.
    """
    empty = str(folder / "no-host-data")
    with pytest.MonkeyPatch.context() as start:
        _scrub_soc_ai_env(start)
        start.chdir(folder)
        for loop in ("CAMPAIGN_REFRESH_LOOP", "CAMPAIGN_HUNT_LOOP", "AUDIT_OUTLOOK_AT_START"):
            start.setattr(f"soc_ai.main.{loop}", False)
        settings = _demo_settings(
            es_hosts=["http://127.0.0.1:9200"],
            soc_ai_data_dir=folder / "data",
            blocklist_data_dir=empty,
            maxmind_data_dir=empty,
            cloud_prefix_data_dir=empty,
        )
        with _no_grid(settings):
            client = TestClient(create_app())
            client.__enter__()
    try:
        yield client
    finally:
        with _no_grid(settings):
            client.__exit__(None, None, None)


@contextmanager
def _one_test(client: TestClient) -> Iterator[TestClient]:
    """The long client for one test, with an empty cookie jar."""
    client.cookies.clear()
    with _no_grid(client.app.state.settings):
        yield client


@pytest.fixture(scope="module")
def _long_demo(tmp_path_factory) -> Iterator[TestClient]:
    with _long_app_client(tmp_path_factory.mktemp("replay-demo")) as client:
        yield client


@pytest.fixture
def replay_demo(_long_demo: TestClient) -> Iterator[TestClient]:
    """The replay demo of this module. A test that uses it stores no record."""
    with _one_test(_long_demo) as client:
        yield client


def _demo_app_settings() -> Settings:
    """Demo settings safe for app startup: the lifespan constructs ElasticClient,
    which in demo mode refuses non-loopback es_hosts (the bundled mock ES is the
    intended demo deployment shape)."""
    return _demo_settings(es_hosts=["http://127.0.0.1:9200"])


def _is_demo_refusal(resp) -> bool:
    if resp.status_code != 403:
        return False
    detail = resp.json().get("detail")
    return isinstance(detail, dict) and detail.get("reason") == "demo_mode"


def test_demo_flag_defaults_off():
    s = Settings(**_base_settings_kwargs())
    assert s.soc_ai_demo is False


def test_demo_flag_from_env(monkeypatch):
    monkeypatch.setenv("SOC_AI_DEMO", "true")
    s = Settings(**_base_settings_kwargs())
    assert s.soc_ai_demo is True


def test_demo_flag_not_ui_editable():
    assert not is_editable("soc_ai_demo")


def test_guard_raises_in_demo():
    with pytest.raises(DemoEgressBlocked):
        assert_egress_allowed(_demo_settings(), "llm gateway")


def test_guard_passes_outside_demo():
    assert_egress_allowed(Settings(**_base_settings_kwargs()), "llm gateway")


def test_llm_provider_blocked_in_demo():
    with pytest.raises(DemoEgressBlocked):
        build_synthesizer_model(_demo_settings())


def test_elastic_loopback_only_in_demo():
    # ElasticClient reads es_hosts (not so_host) — a non-loopback host refuses.
    with pytest.raises(DemoEgressBlocked):
        ElasticClient(_demo_settings(es_hosts=["https://192.0.2.253:9200"]))
    # loopback allowed — the bundled mock ES
    ElasticClient(_demo_settings(es_hosts=["http://127.0.0.1:9200"]))


# ---------------------------------------------------------------------------
# Read-only middleware: mutating requests get a structured 403 in demo mode.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_demo_blocks_writes(method, replay_demo):
    r = replay_demo.request(method, "/api/v1/alerts/ack-group", json={})
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "demo_mode"
    assert "hint" in r.json()["detail"]
    # The refusal is the most-served mutating response on a public demo —
    # it must flow back out through the _security_headers middleware.
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("suffix", ["dismiss-error", "dismiss-error/undo"])
def test_demo_refuses_the_dismissal_of_a_failed_investigation(suffix, replay_demo):
    """The Dismiss and its Undo write the store. Neither is on the demo allow list."""
    r = replay_demo.post(f"/api/v1/investigations/INV-1/{suffix}", json={})
    assert _is_demo_refusal(r)


@pytest.mark.parametrize("suffix", ["handled", "handled/undo"])
def test_demo_refuses_the_mark_and_its_undo(suffix, replay_demo):
    """Mark as handled and its put back stay out of the demo write allow list."""
    r = replay_demo.post(f"/api/v1/investigations/01JNOSUCHRUN000000000000AA/{suffix}")
    assert _is_demo_refusal(r), r.text


def test_demo_allows_reads(replay_demo):
    assert replay_demo.get("/healthz").status_code == 200


def test_writes_open_outside_demo():
    with _app_client(Settings(**_base_settings_kwargs())) as client:
        r = client.post("/api/v1/alerts/ack-group", json={})
        assert not _is_demo_refusal(r)


# ---------------------------------------------------------------------------
# Admin-gated READS: the read-side mirror of the demo write lock. require_admin_api
# used to no-op whenever API auth was off — and a public demo always runs with
# API_AUTH_REQUIRED=false — so every admin-gated read answered anonymously. In
# demo mode those reads (the user table, config, the which-secrets-are-set map,
# the egress topology) must now return the demo 403. A plain auth-off DEV box (an
# operator who declined setup.sh's auth prompt) is the documented open posture and
# stays UNCHANGED; with auth ON the admin gate enforces exactly as before.
# ---------------------------------------------------------------------------

_ADMIN_READS = [
    "/api/v1/config/users",
    "/api/v1/config/danger",
    "/api/v1/config",
    "/api/v1/config/data-sources",
    "/api/v1/config/egress-policy",
]


@pytest.mark.parametrize("path", _ADMIN_READS)
def test_demo_refuses_admin_reads(path, replay_demo):
    """On a public demo an anonymous GET of an admin-gated read is refused with
    the demo 403 — not served, the way it is today (require_admin_api no-ops
    whenever API auth is off, which a demo always is)."""
    r = replay_demo.get(path)
    assert r.status_code == 403, r.text
    assert _is_demo_refusal(r)


@pytest.mark.parametrize("path", ["/api/v1/config/users", "/api/v1/config/danger"])
def test_plain_auth_off_dev_leaves_admin_reads_open(path):
    """NON-demo, API_AUTH_REQUIRED=false (an operator who declined setup.sh's auth
    prompt): the documented open-dev posture is unchanged — the admin read still
    answers 200, NOT the demo 403. The read-side lock is demo-scoped."""
    with _app_client(Settings(**_base_settings_kwargs())) as client:
        r = client.get(path)
        assert r.status_code == 200, r.text
        assert not _is_demo_refusal(r)


def test_auth_on_admin_read_still_needs_admin_session():
    """With API auth ON (non-demo) the admin gate is untouched by the demo lock:
    an anonymous caller is rejected and an authenticated admin session reads 200."""
    settings = Settings(**_base_settings_kwargs()).model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr("test-admin-pw")}
    )
    with _app_client(settings) as client:
        # Blanket require_api_auth rejects the anonymous caller first (no session).
        assert client.get("/api/v1/config/users").status_code == 401
        login = client.post(
            "/api/v1/login", json={"username": "admin", "password": "test-admin-pw"}
        )
        assert login.status_code == 200, login.text
        assert client.get("/api/v1/config/users").status_code == 200


# Replay-trigger allowlist: Task 6 turns these POSTs into fixture replays, so
# demo mode must NOT refuse them. They may still fail for other reasons (empty
# body -> 422) — assert only that the demo refusal is not what comes back.
# Verified mounted paths: /investigate (soc_ai/api/routes.py router, included
# with NO prefix at main.py) and /api/v1/hunt (webui hunts router).
@pytest.mark.parametrize("path", ["/investigate", "/api/v1/hunt"])
def test_demo_allowlists_replay_triggers(path, replay_demo):
    r = replay_demo.post(path, json={})
    assert not _is_demo_refusal(r)
    # Pin that the allowlisted route actually exists — a shared path typo
    # here and in _DEMO_WRITE_ALLOW would otherwise pass silently.
    assert r.status_code != 404


# Chat POSTs (investigation + hunt about) carry a variable id and are turned into
# canned zero-egress replies by the manager demo branches — demo mode must NOT
# refuse them. They may still 404/422 for other reasons; assert only that the
# demo refusal is not what comes back.
@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/investigations/demo-x/chat",
        "/api/v1/hunts/demo-x/chat",
        "/api/v1/hunts/chat",
    ],
)
def test_demo_allows_chat_posts(path, replay_demo):
    r = replay_demo.post(path, json={"message": "hi", "objective": "hi"})
    assert not _is_demo_refusal(r)


# The Dashboard general chat is the FIRST thing a demo visitor touches (it sits
# on the landing screen), so its verbs have to reach the route's demo branch
# rather than the read-only refusal. POST is the answer; DELETE backs the "Clear
# conversation" control the panel renders as soon as there is a reply — refused,
# it would put a red error under the landing screen's chat box.
@pytest.mark.parametrize("method", ["POST", "DELETE"])
def test_demo_allows_general_chat_verbs(method, replay_demo):
    r = replay_demo.request(method, "/api/v1/chat", json={"message": "hi"})
    assert not _is_demo_refusal(r)
    assert r.status_code == 200, r.text


def test_demo_general_chat_answers_in_the_post_itself(replay_demo):
    """The demo reply comes back on the POST itself, already done — no pending
    turn to poll, and no model built (the egress guard would raise if one were)."""
    r = replay_demo.post("/api/v1/chat", json={"message": "what datasets do I have?"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert [m["role"] for m in body["messages"]] == ["user", "assistant"]
    assert body["messages"][0]["text"] == "what datasets do I have?"
    assert body["pending"] is False
    assert "demo" in body["messages"][1]["text"].lower()


def test_demo_general_chat_is_private_to_each_visitor():
    """A public demo folds every visitor onto one caller identity, so the thread
    must not be a shared, persisted one: visitor two must neither read visitor
    one's question nor collide with their in-flight turn (409 chat_busy)."""
    with _app_client(_demo_app_settings()) as client:
        first = client.post("/api/v1/chat", json={"message": "visitor one's question"})
        assert first.status_code == 200, first.text
        second = client.post("/api/v1/chat", json={"message": "visitor two's question"})
        assert second.status_code == 200, second.text  # notably: not 409 chat_busy
        assert second.json()["messages"][0]["text"] == "visitor two's question"
        assert "visitor one's question" not in second.text
        # A third visitor (or a reload) opens on an empty box, not on a transcript.
        assert client.get("/api/v1/chat").json()["messages"] == []


# ---------------------------------------------------------------------------
# Canned chat lookup (soc_ai.demo.chat.canned_reply) — pure, never raises.
# ---------------------------------------------------------------------------


def test_canned_chat_lookup():
    from soc_ai.demo.chat import canned_reply

    fixtures = {
        "chats": [
            {
                "target": "investigation",
                "id": "i1",
                "messages": [
                    {"role": "user", "content": "q"},
                    {"role": "assistant", "content": "canned A"},
                ],
            },
        ]
    }
    assert canned_reply(fixtures, "investigation", "i1", "q") == "canned A"
    # The match ignores case, the spaces and the end mark of the question.
    assert canned_reply(fixtures, "investigation", "i1", "  Q? ") == "canned A"
    # Another question on the same id gets the fallback (cloud review 1, D3):
    # the answer to "q" is no answer to it.
    fb = canned_reply(fixtures, "investigation", "unknown")
    assert canned_reply(fixtures, "investigation", "i1", "another question") == fb
    assert fb and ("demo" in fb.lower() or "recorded" in fb.lower())
    # a hunt id when only an investigation chat is authored → fallback (target-scoped)
    assert canned_reply(fixtures, "hunt", "i1") == fb
    # no fixtures at all → still returns the fallback, never raises
    assert canned_reply(None, "hunt", "h1")
    # a null `chats` section must not TypeError — still the fallback
    assert canned_reply({"chats": None}, "investigation", "x") == fb


# ---------------------------------------------------------------------------
# GET /api/v1/demo-status: the open flag endpoint behind the SPA's honesty
# banner ("everything here is a recorded run").
# ---------------------------------------------------------------------------


def test_demo_status_true_in_demo(replay_demo):
    r = replay_demo.get("/api/v1/demo-status")
    assert r.status_code == 200
    assert r.json() == {"demo": True}


def test_demo_status_false_outside_demo():
    with _app_client(Settings(**_base_settings_kwargs())) as client:
        r = client.get("/api/v1/demo-status")
        assert r.status_code == 200
        assert r.json() == {"demo": False}


def test_demo_status_open_without_auth():
    """Anonymous GET succeeds with API auth ON — the endpoint lives on
    open_router so the banner renders on any auth config, including pre-login."""
    settings = _demo_app_settings().model_copy(update={"api_auth_required": True})
    with _app_client(settings) as client:
        r = client.get("/api/v1/demo-status")
        assert r.status_code == 200  # notably: not 401
        assert r.json() == {"demo": True}


# ---------------------------------------------------------------------------
# Replay runner (Task 6): the two allowlisted POSTs replay recorded fixtures
# through the LIVE recorder path — same store rows, same SSE/poll surfaces.
# ---------------------------------------------------------------------------

REPLAY_FIXTURE: dict[str, Any] = {
    "version": 2,
    "anchor": "2026-07-01T00:00:00Z",
    "investigations": [],
    "hunts": [],
    "backtests": [],
    "alerts": [],
    "replays": [
        {
            "alert_es_id": "demo-alert-1",
            "investigation": {
                "rule_name": "ET SCAN Demo Replay",
                "verdict": "false_positive",
                "confidence": 0.91,
                "status": "complete",
            },
            "events": [
                {
                    "kind": "session_start",
                    "sequence": 1,
                    "payload": {"alert_id": "demo-alert-1", "pipeline": "synth_first"},
                },
                {
                    "kind": "enriched_alert_context",
                    "sequence": 2,
                    "payload": {
                        "alert": {
                            "rule_name": "ET SCAN Demo Replay",
                            "source_ip": "203.0.113.7",
                            "destination_ip": "198.51.100.2",
                        }
                    },
                },
                {
                    "kind": "triage_report",
                    "sequence": 3,
                    "payload": {
                        "verdict": "false_positive",
                        "confidence": 0.91,
                        "summary": "Recorded demo replay verdict.",
                        "recommended_actions": [
                            {"action": "acknowledge", "rationale": "Benign scanner traffic."}
                        ],
                    },
                },
                {"kind": "done", "sequence": 4, "payload": {}},
            ],
        }
    ],
}


def _sse_event_kinds(body: str) -> list[str]:
    """Ordered `event:` names from a raw SSE body (same as the tee tests)."""
    return [
        line.split(":", 1)[1].strip() for line in body.splitlines() if line.startswith("event:")
    ]


def _sse_inv_id(body: str) -> str:
    """investigation_id from the leading investigation_created frame (the first
    `data:` line — the created event is always first), parsed as JSON rather
    than string-split so the assertion doesn't depend on dump separators."""
    first_data = next(line for line in body.splitlines() if line.startswith("data:"))
    inv_id: str = json.loads(first_data.split(":", 1)[1])["investigation_id"]
    return inv_id


@contextmanager
def _replay_app(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    max_step_s: float = 0.01,
) -> Iterator[TestClient]:
    """Demo app whose fixture file carries a replays[] entry; fast test pacing."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(REPLAY_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    monkeypatch.setattr("soc_ai.demo.replay.MAX_STEP_S", max_step_s)
    with _app_client(_demo_app_settings()) as client:
        yield client


def _poll_investigation(client: TestClient, inv_id: str, *, timeout_s: float = 15.0) -> dict:
    """Poll the normal list API (the UI's surface) until the run leaves 'running'."""
    deadline = time.monotonic() + timeout_s
    row: dict | None = None
    while time.monotonic() < deadline:
        rows = client.get("/api/v1/investigations").json()["rows"]
        row = next((r for r in rows if r["id"] == inv_id), None)
        if row is not None and row["status"] != "running":
            return row
        time.sleep(0.05)
    raise AssertionError(f"investigation {inv_id} never finished; last row: {row}")


def test_demo_investigate_replays_fixture(monkeypatch, tmp_path):
    """POST /investigate in demo streams the RECORDED events over SSE (live
    contract: leading investigation_created, then {session_id,sequence,payload}
    frames) and lands a complete row the normal GET endpoints serve."""
    with _replay_app(monkeypatch, tmp_path) as client:
        with client.stream("POST", "/investigate", json={"alert_id": "demo-alert-1"}) as resp:
            assert resp.status_code == 200
            body = "".join(resp.iter_text())

        kinds = _sse_event_kinds(body)
        assert kinds[0] == "investigation_created"
        assert kinds[1:] == [
            "session_start",
            "enriched_alert_context",
            "triage_report",
            "done",
        ]
        # Recorded payloads stream through the same encoder as live runs.
        assert "Recorded demo replay verdict." in body

        inv_id = _sse_inv_id(body)
        assert inv_id
        rows = client.get("/api/v1/investigations").json()["rows"]
        row = next(r for r in rows if r["id"] == inv_id)
        assert row["alertId"] == "demo-alert-1"
        assert row["status"] == "complete"
        assert row["verdict"] == "false_positive"
        assert row["name"] == "ET SCAN Demo Replay"
        assert row["host"] == "203.0.113.7"
        assert row["dst"] == "198.51.100.2"


def test_demo_investigate_unknown_alert_mirrors_live_error(monkeypatch, tmp_path):
    """No recording for the alert → the stream mirrors the live pipeline's
    unknown-alert reporting: 200 SSE, session_start, then a prefetch-phase
    error event (same payload keys as orchestrator._error_payload) — NOT a
    crash, NOT a new error shape. Unlike a live unknown-alert run, NO row is
    created (F37): an unrecorded alert_id has nothing to persist, and an
    unauthenticated demo visitor must not be able to flood the DB with one
    permanent row per bogus alert_id."""
    with _replay_app(monkeypatch, tmp_path) as client:
        before = client.get("/api/v1/investigations").json()["rows"]
        with client.stream("POST", "/investigate", json={"alert_id": "no-such-alert"}) as resp:
            assert resp.status_code == 200
            body = "".join(resp.iter_text())

        kinds = _sse_event_kinds(body)
        assert "investigation_created" not in kinds
        assert kinds[0] == "session_start"
        assert "error" in kinds
        assert '"phase": "prefetch"' in body

        after = client.get("/api/v1/investigations").json()["rows"]
        assert after == before


def test_demo_investigate_unknown_alert_flood_creates_no_rows(monkeypatch, tmp_path):
    """F37: looping POST /investigate with garbage alert_id values (the demo's
    own allow-listed, unauthenticated write path) must not grow the
    investigations table at all — each unrecorded alert_id streams its error
    and lands nothing."""
    with _replay_app(monkeypatch, tmp_path) as client:
        for i in range(10):
            with client.stream("POST", "/investigate", json={"alert_id": f"garbage-{i}"}) as resp:
                assert resp.status_code == 200
                "".join(resp.iter_text())

        assert client.get("/api/v1/investigations").json()["rows"] == []


def test_demo_investigate_flood_reuses_one_row(monkeypatch, tmp_path):
    """A loop of anonymous POST /investigate on the SAME recorded alert must not
    grow the table: the first replay persists one row, and every repeat re-streams
    the recorded events STORELESS against that row's id — so N posts leave exactly
    ONE investigation for the alert, not N. Mirrors the hunt-start ephemeral bound,
    one route over (finding demo-readonly-contract-violated-by-hunt-start)."""
    with _replay_app(monkeypatch, tmp_path) as client:
        ids = set()
        for _ in range(5):
            with client.stream("POST", "/investigate", json={"alert_id": "demo-alert-1"}) as resp:
                assert resp.status_code == 200
                body = "".join(resp.iter_text())
            ids.add(_sse_inv_id(body))
        # Every stream reports the SAME investigation id (the first, then reused)…
        assert len(ids) == 1
        # …and the table holds exactly one row for the alert, not five.
        rows = [
            r
            for r in client.get("/api/v1/investigations").json()["rows"]
            if r["alertId"] == "demo-alert-1"
        ]
        assert len(rows) == 1
        assert rows[0]["status"] == "complete"


_ABORT_COMPLETE_ID = "01DEMOABORTCOMPLETE00000001"


def test_demo_investigate_reuses_complete_row_past_a_newer_error_row(monkeypatch, tmp_path):
    """A mid-stream /investigate abort lands an 'error' row that becomes the alert's
    LATEST row. Reuse must still find the earlier COMPLETE row and re-stream against
    it (storeless) — not treat the alert as fresh and persist another row. So an
    abort-then-repost loop can't grow the table: the complete-row count stays 1.

    Seeded deterministically: one complete replay row plus a NEWER error row (the
    abort's residue) for the same recorded alert; a clean /investigate must reuse
    the complete row's id."""
    fixture: dict[str, Any] = {
        "version": 2,
        "anchor": "2026-07-01T00:00:00Z",
        "investigations": [
            {  # what a clean run left behind
                "id": _ABORT_COMPLETE_ID,
                "alert_es_id": "demo-alert-1",
                "rule_name": "ET SCAN Demo Replay",
                "verdict": "false_positive",
                "confidence": 0.91,
                "rationale": "recorded demo run",
                "summary": "demo",
                "report": {},
                "src_ip": "203.0.113.7",
                "dest_ip": "198.51.100.2",
                "status": "complete",
                "created_at": "2026-07-01T00:00:00Z",
                "finished_at": "2026-07-01T00:05:00Z",
                "events": [{"kind": "session_start", "sequence": 0, "payload": {}}],
            },
            {  # the residue of a mid-stream abort — NEWER, so it is the 'latest' row
                "id": "01DEMOABORTERROR0000000002",
                "alert_es_id": "demo-alert-1",
                "rule_name": "ET SCAN Demo Replay",
                "verdict": "false_positive",
                "confidence": 0.0,
                "rationale": "aborted",
                "summary": "aborted",
                "report": {},
                "src_ip": "203.0.113.7",
                "dest_ip": "198.51.100.2",
                "status": "error",
                "created_at": "2026-07-01T01:00:00Z",
                "finished_at": "2026-07-01T01:00:01Z",
                "events": [{"kind": "session_start", "sequence": 0, "payload": {}}],
            },
        ],
        "hunts": [],
        "backtests": [],
        "alerts": [],
        "replays": REPLAY_FIXTURE["replays"],
        "chats": [],
    }
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(fixture))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    monkeypatch.setattr("soc_ai.demo.replay.MAX_STEP_S", 0.01)
    with _app_client(_demo_app_settings()) as client:

        def _complete_count() -> int:
            return sum(
                r["status"] == "complete"
                for r in client.get("/api/v1/investigations").json()["rows"]
                if r["alertId"] == "demo-alert-1"
            )

        assert _complete_count() == 1  # only the seeded complete row to start
        with client.stream("POST", "/investigate", json={"alert_id": "demo-alert-1"}) as resp:
            assert resp.status_code == 200
            body = "".join(resp.iter_text())
        # Reused the COMPLETE row despite the newer error row being 'latest'…
        assert _sse_inv_id(body) == _ABORT_COMPLETE_ID
        # …and persisted nothing new: the complete-row count is unchanged.
        assert _complete_count() == 1


def test_demo_hunt_replays_fixture_in_background(monkeypatch, tmp_path):
    """POST /api/v1/hunt in demo keeps the live contract — returns the new
    investigation id immediately, replays in the background, and the polled
    row ends complete with the recorded verdict fields."""
    with _replay_app(monkeypatch, tmp_path) as client:
        r = client.post("/api/v1/hunt", json={"alert_id": "demo-alert-1"})
        assert r.status_code == 200
        inv_id = r.json()["investigation_id"]

        row = _poll_investigation(client, inv_id)
        assert row["status"] == "complete"
        assert row["verdict"] == "false_positive"
        assert row["name"] == "ET SCAN Demo Replay"
        assert row["host"] == "203.0.113.7"


def test_demo_hunt_with_no_recording_names_the_demo_as_the_reason(monkeypatch, tmp_path):
    """The Alerts page lists the alert, so "the alert is not on the grid" is false."""
    with _replay_app(monkeypatch, tmp_path) as client:
        r = client.post("/api/v1/hunt", json={"alert_id": "no-such-alert"})
        assert r.status_code == 403
        assert r.json()["detail"] == {
            "reason": "demo_mode",
            "hint": (
                "The demo cannot replay this investigation. "
                "A live deployment starts a new investigation."
            ),
        }


def test_demo_hunt_second_click_reuses_completed_row(monkeypatch, tmp_path):
    """Second-click behavior: while the replay runs, a duplicate POST gets the
    live 409 hunt_in_progress; after completion a re-click REUSES the completed
    row (same id, no new row) instead of replaying into a fresh one — so an
    anonymous visitor looping this can't grow the table. Bounds demo investigate
    rows to the recorded-alert set."""
    # 1 s per step × 3 between-step pauses = a running window of at least 3 s
    # for the 409 probe. Nothing holds the replay, so the second POST has to
    # land inside it. The old 1.2 s window left a loaded runner little room.
    with _replay_app(monkeypatch, tmp_path, max_step_s=1.0) as client:
        r1 = client.post("/api/v1/hunt", json={"alert_id": "demo-alert-1"})
        assert r1.status_code == 200
        inv1 = r1.json()["investigation_id"]

        r2 = client.post("/api/v1/hunt", json={"alert_id": "demo-alert-1"})
        assert r2.status_code == 409
        assert r2.json()["detail"]["reason"] == "hunt_in_progress"
        assert r2.json()["detail"]["running_inv_id"] == inv1

        assert _poll_investigation(client, inv1)["status"] == "complete"

        r3 = client.post("/api/v1/hunt", json={"alert_id": "demo-alert-1"})
        assert r3.status_code == 200
        assert r3.json()["investigation_id"] == inv1  # reused, not a fresh row
        rows = [
            r
            for r in client.get("/api/v1/investigations").json()["rows"]
            if r["alertId"] == "demo-alert-1"
        ]
        assert len(rows) == 1


def test_replay_pacing_math():
    """2 events and 200 events both land within the cap."""
    from soc_ai.demo.replay import MAX_STEP_S, TOTAL_REPLAY_S, step_delay

    assert step_delay(2) == MAX_STEP_S  # short recording: snappy steps
    assert step_delay(200) == pytest.approx(TOTAL_REPLAY_S / 200)
    assert step_delay(200) * 200 <= TOTAL_REPLAY_S  # long recording: capped total
    assert step_delay(0) == MAX_STEP_S  # degenerate: no div-by-zero


def test_find_replay_lookup():
    from soc_ai.demo.replay import find_replay

    data = {"replays": [{"alert_es_id": "a", "events": []}]}
    assert find_replay(data, "a") is data["replays"][0]
    assert find_replay(data, "b") is None
    assert find_replay(None, "a") is None
    assert find_replay({}, "a") is None


async def test_replay_frame_contract_matches_recorded_run(monkeypatch):
    """The SSE frame contract — a leading investigation_created, then
    (kind, {session_id, sequence, payload}) — must stay identical between the
    live runner and its demo twin (persistence can't drift: the recorder is
    shared; the FRAME shape is the drift risk). Runs storeless — the recorder
    is fail-soft, so frames flow without a DB."""
    from types import SimpleNamespace

    from soc_ai.agent.orchestrator import StepEvent
    from soc_ai.api.runner import recorded_run
    from soc_ai.demo.replay import replay_recorded_run

    monkeypatch.setattr("soc_ai.demo.replay.MAX_STEP_S", 0.01)

    def _no_store():
        raise RuntimeError("contract test runs storeless")

    state = SimpleNamespace(db_sessionmaker=_no_store)

    async def live_stream():
        yield StepEvent(kind="session_start", session_id="sid", sequence=1, payload={"a": 1})
        yield StepEvent(kind="done", session_id="sid", sequence=2, payload={})

    live = [
        (name, sorted(data))
        async for name, data in recorded_run(
            state, alert_id="a1", started_by="t", event_stream=live_stream()
        )
    ]
    replay = {
        "alert_es_id": "a1",
        "investigation": {},
        "events": [
            {"kind": "session_start", "sequence": 1, "payload": {"a": 1}},
            {"kind": "done", "sequence": 2, "payload": {}},
        ],
    }
    replayed = [
        (name, sorted(data))
        async for name, data in replay_recorded_run(
            state, alert_id="a1", started_by="t", replay=replay
        )
    ]

    assert live[0][0] == replayed[0][0] == "investigation_created"
    assert live[0][1] == replayed[0][1] == ["investigation_id"]
    assert [k for k, _ in live] == [k for k, _ in replayed]
    frame_keys = ["payload", "sequence", "session_id"]
    assert len(live) > 1
    assert all(keys == frame_keys for _, keys in live[1:])
    assert all(keys == frame_keys for _, keys in replayed[1:])


async def test_replay_client_disconnect_lands_terminal_state(monkeypatch, tmp_path):
    """A visitor navigating away mid-replay cancels the task consuming the
    /investigate SSE stream. The replay's Investigation row MUST land a terminal
    status straight away (status='error', NOT 'running') — not sit 'running'
    until the 30-min reaper. On a PUBLIC demo this disconnect is the common case.

    This drives the real recorder against a scratch DB and cancels the consumer
    partway through the stream, then reads the row back with NO reaper involved.

    Faithful to production: Starlette/FastAPI run request handlers inside an
    anyio cancel scope, which re-delivers the cancellation on every await until
    the scope exits — so a bare cleanup `await recorder.finish(...)` is itself
    cancelled mid-commit (the SQLAlchemy async pool tears the connection down)
    and orphans the row. The fix shields the terminal write so it commits before
    the unwind. (A bare asyncio ``task.cancel()`` does NOT reproduce this: the
    cancellation is consumed at the first suspension point and the cleanup await
    then completes — only the anyio scope keeps it pending.)
    """
    from types import SimpleNamespace

    import anyio
    from soc_ai.demo.replay import replay_recorded_run
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    monkeypatch.setattr("soc_ai.demo.replay.MAX_STEP_S", 0.02)  # snappy pacing for the test

    settings = Settings(**_base_settings_kwargs())  # DB lands under the clean_env tmp cwd
    engine = make_engine(settings)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    state = SimpleNamespace(db_sessionmaker=maker)

    replay = REPLAY_FIXTURE["replays"][0]
    holder: dict[str, str] = {}
    seen: list[str] = []

    async def consume(scope: anyio.CancelScope) -> None:
        async for name, data in replay_recorded_run(
            state, alert_id=replay["alert_es_id"], started_by="visitor", replay=replay
        ):
            if name == "investigation_created":
                holder["id"] = data["investigation_id"]
            seen.append(name)
            # Disconnect after a couple of real events have streamed (mid-replay,
            # well before the terminal 'done' event).
            if len(seen) >= 3:
                scope.cancel()

    async with anyio.create_task_group() as tg:
        tg.start_soon(consume, tg.cancel_scope)

    inv_id = holder["id"]
    # The shielded terminal write lands on a detached task under the anyio scope's
    # re-delivered cancellation (see docstring), so the row goes terminal a beat
    # AFTER the task group unwinds. Wait for it rather than racing it — fast enough
    # to win locally, not under CI load. A genuine orphan (the row never leaving
    # 'running') still fails, at the timeout.
    inv = None
    for _ in range(3000):  # up to ~30s on a loaded runner
        async with maker() as db:
            got = await inv_svc.get_with_events(db, inv_id)
        assert got is not None
        inv, _events = got
        if inv.status != "running":
            break
        await anyio.sleep(0.01)
    await engine.dispose()

    # We really did disconnect partway — the stream never reached its terminal event.
    assert "done" not in seen
    assert inv is not None
    # Terminal, no reaper: the disconnect must not orphan the row.
    assert inv.status == "error"


@pytest.mark.parametrize(
    ("stop_after", "status", "verdict"),
    [
        ("triage_report", "complete", "true_positive"),
        ("session_start", "cancelled", None),
    ],
)
async def test_a_cancel_of_a_replay_after_its_report_keeps_the_verdict(
    tmp_path, stop_after, status, verdict
):
    """Panel of 1.6.2, M19: the pause between two events gave a "cancelled" row with a verdict."""
    import asyncio
    import contextlib
    from types import SimpleNamespace

    from soc_ai.api.runner import CancelToken
    from soc_ai.demo.replay import replay_recorded_run
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    engine = make_engine(Settings(**_base_settings_kwargs()))
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    replay = {
        "alert_es_id": "a1",
        "investigation": {},
        "events": [
            {"kind": "session_start", "sequence": 1, "payload": {}},
            {
                "kind": "triage_report",
                "sequence": 2,
                "payload": {"verdict": "true_positive", "confidence": 0.9, "summary": "x"},
            },
            {"kind": "done", "sequence": 3, "payload": {}},
        ],
    }
    token = CancelToken()
    reached = asyncio.Event()
    held: dict[str, str] = {}

    async def consume() -> None:
        async for name, data in replay_recorded_run(
            SimpleNamespace(db_sessionmaker=maker),
            alert_id="a1",
            started_by="visitor",
            replay=replay,
            cancel_token=token,
        ):
            held.setdefault("id", data.get("investigation_id", ""))
            if name == stop_after:
                reached.set()

    task = asyncio.create_task(consume())
    await asyncio.wait_for(reached.wait(), 30)
    token.requested = True
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    async with maker() as db:
        got = await inv_svc.get_with_events(db, held["id"])
    await engine.dispose()
    assert got is not None
    assert (got[0].status, got[0].verdict) == (status, verdict)


# ---------------------------------------------------------------------------
# Canned chat replies (zero egress): the investigation chat POST resolves to the
# fixture's scripted assistant answer WITHOUT ever building the LLM gateway. A
# successful canned reply IS the no-egress proof — the egress guard raises the
# moment a model/gateway is constructed, so the completed reply could only have
# come from the short-circuit.
# ---------------------------------------------------------------------------

_CANNED_ANSWER = (
    "Recorded demo answer: the rule matched a substring in a benign software-update "
    "payload; the destination is a known vendor endpoint. Recorded verdict: false_positive."
)

_CHAT_INV_ID = "01DEMOCHAT0000000000000INV"

CHAT_FIXTURE: dict[str, Any] = {
    "version": 2,
    "anchor": "2026-07-01T00:00:00Z",
    "investigations": [
        {
            "id": _CHAT_INV_ID,
            "alert_es_id": "demo-chat-alert",
            "rule_name": "ET SCAN Demo Chat",
            "verdict": "false_positive",
            "confidence": 0.9,
            "rationale": "recorded demo run",
            "summary": "demo",
            "report": {},
            "src_ip": "203.0.113.7",
            "dest_ip": "198.51.100.2",
            "status": "complete",
            "created_at": "2026-07-01T00:00:00Z",
            "finished_at": "2026-07-01T00:05:00Z",
            "events": [{"kind": "session_start", "sequence": 0, "payload": {}}],
        }
    ],
    "hunts": [],
    "backtests": [],
    "alerts": [],
    "replays": [],
    "chats": [
        {
            "target": "investigation",
            "id": _CHAT_INV_ID,
            "messages": [
                {"role": "user", "content": "Why is this a false positive?"},
                {"role": "assistant", "content": _CANNED_ANSWER},
            ],
        }
    ],
}


def test_demo_investigation_chat_returns_canned_reply(monkeypatch, tmp_path):
    """POST a chat turn on a seeded investigation in demo mode → the POST itself
    carries the fixture's canned answer, already done, with ZERO egress (the
    short-circuit fires before any model/gateway is built; the egress guard would
    raise otherwise)."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(CHAT_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    with _app_client(_demo_app_settings()) as client:
        r = client.post(
            f"/api/v1/investigations/{_CHAT_INV_ID}/chat",
            json={"message": "Why is this a false positive?"},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert [m["role"] for m in body["messages"]] == ["user", "assistant"]
        assert body["messages"][0]["text"] == "Why is this a false positive?"
        assert body["messages"][1]["text"] == _CANNED_ANSWER
        # No pending turn to poll: the canned answer is the whole turn.
        assert body["pending"] is False


def test_demo_investigation_chat_is_private_to_each_visitor(monkeypatch, tmp_path):
    """The investigation chat thread is keyed on the INVESTIGATION, and a demo's
    investigations are shared by design — so a persisted turn is one visitor's
    question in another visitor's chat panel. Same three properties the dashboard
    chat has to hold: no read across visitors, no 409 across visitors, no write."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(CHAT_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    url = f"/api/v1/investigations/{_CHAT_INV_ID}/chat"
    with _app_client(_demo_app_settings()) as client:
        first = client.post(url, json={"message": "visitor one's question"})
        assert first.status_code == 200, first.text
        second = client.post(url, json={"message": "visitor two's question"})
        assert second.status_code == 200, second.text  # notably: not 409 chat_busy
        assert second.json()["messages"][0]["text"] == "visitor two's question"
        assert "visitor one's question" not in second.text
        # A third visitor (or a reload) opens the panel on the empty hint.
        assert client.get(url).json()["messages"] == []
        # …and the store itself is untouched, which is what also keeps an
        # unauthenticated visitor from growing chat_messages without bound on a
        # public host. seedChat is an INDEPENDENT read of the same rows, so it
        # catches a write the chat GET's own short-circuit would hide.
        detail = client.get(f"/api/v1/investigations/{_CHAT_INV_ID}")
        assert detail.status_code == 200, detail.text
        assert detail.json()["seedChat"] == []


def test_the_demo_page_reads_a_documentation_address_as_external(monkeypatch, tmp_path):
    """The page sets the rule of the sample data from the demo flag.

    tests/test_finding_pair.py holds the page of a deployment, which keeps "lateral".
    """
    fixture = json.loads(json.dumps(CHAT_FIXTURE))
    fixture["investigations"][0]["src_ip"] = "10.20.10.24"
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(fixture))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    with _app_client(_demo_app_settings()) as client:
        body = client.get(f"/api/v1/investigations/{_CHAT_INV_ID}").json()
    assert body["graphScope"] == "outbound"
    assert body["nodes"][0]["sub"] == "source · internal"


# The hunt-about chat path is STRUCTURALLY DIFFERENT from the investigation one:
# its turn is stored on a HuntEvent.payload dict (finish_chat_assistant mutates
# the payload) rather than a ChatMessage row, so the short-circuit's persistence
# needs its own end-to-end proof — same zero-egress guarantee.
_HUNT_CANNED_ANSWER = (
    "Recorded demo answer: the periodic DNS to the vendor endpoint matched a known "
    "software-update poller on a fixed cadence — not C2. Recorded disposition: benign."
)

_CHAT_HUNT_ID = "01DEMOCHAT000000000000HUNT"

HUNT_CHAT_FIXTURE: dict[str, Any] = {
    "version": 2,
    "anchor": "2026-07-01T00:00:00Z",
    "investigations": [],
    "hunts": [
        {
            "id": _CHAT_HUNT_ID,
            "objective": "Hunt for DNS beaconing in the last 24h",
            "kind": "chat",
            "status": "complete",
            "narrative": "Periodic DNS explained by a known updater; no beaconing.",
            "report": {"disposition": "benign", "confidence": 0.75},
            "created_at": "2026-07-01T00:00:00Z",
            "finished_at": "2026-07-01T00:07:00Z",
            "events": [{"kind": "hunt_started", "sequence": 0, "payload": {}}],
        }
    ],
    "backtests": [],
    "alerts": [],
    "replays": [],
    "chats": [
        {
            "target": "hunt",
            "id": _CHAT_HUNT_ID,
            "messages": [
                {"role": "user", "content": "Was any of that DNS traffic C2?"},
                {"role": "assistant", "content": _HUNT_CANNED_ANSWER},
            ],
        }
    ],
}


def test_demo_hunt_chat_returns_canned_reply(monkeypatch, tmp_path):
    """POST a follow-up on a seeded hunt in demo mode → the POST itself carries
    the fixture's canned answer, ZERO egress. Mirrors the investigation test but
    exercises the distinct HuntEvent-shaped path."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(HUNT_CHAT_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    with _app_client(_demo_app_settings()) as client:
        r = client.post(
            f"/api/v1/hunts/{_CHAT_HUNT_ID}/chat",
            json={"message": "Was any of that DNS traffic C2?"},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert [m["role"] for m in body["messages"]] == ["user", "assistant"]
        assert body["messages"][0]["text"] == "Was any of that DNS traffic C2?"
        assert body["messages"][1]["text"] == _HUNT_CANNED_ANSWER
        assert body["pending"] is False


def test_demo_hunt_chat_is_private_to_each_visitor(monkeypatch, tmp_path):
    """Same shared-thread defect as the investigation chat, one table down: the
    hunt thread is keyed on the HUNT and stored as hunt_events, so it needs its
    own proof that a demo turn is neither readable, blockable, nor stored."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(HUNT_CHAT_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    url = f"/api/v1/hunts/{_CHAT_HUNT_ID}/chat"
    with _app_client(_demo_app_settings()) as client:
        first = client.post(url, json={"message": "visitor one's question"})
        assert first.status_code == 200, first.text
        second = client.post(url, json={"message": "visitor two's question"})
        assert second.status_code == 200, second.text  # notably: not 409 chat_busy
        assert second.json()["messages"][0]["text"] == "visitor two's question"
        assert "visitor one's question" not in second.text
        assert client.get(url).json()["messages"] == []
        # The hunt row's chat badge counts the stored chat_user/chat_assistant
        # events — an independent read of the rows the POST must not have written.
        rows = client.get("/api/v1/hunts").json()
        row = next(h for h in rows if h["id"] == _CHAT_HUNT_ID)
        assert row["chatCount"] == 0


# ---------------------------------------------------------------------------
# Hunt-start (demo): POST /api/v1/hunts/chat in demo returns the id of a SEEDED
# canned hunt — a read, not a write. That hunt is already a complete store row
# (seed_fixtures at startup) WITH its narrative + report, so the SPA polls it and
# renders a finished hunt. No new Hunt row and no background task per POST: the
# hunt-side mirror of routes_chat._demo_thread — an anonymous visitor can't grow
# the Hunt table or the replay-task set (finding
# demo-readonly-contract-violated-by-hunt-start).
# ---------------------------------------------------------------------------

_HUNT_REPLAY_NARRATIVE = (
    "Reviewed 41 SSH sessions across HOST_02, HOST_05, HOST_11. All authenticated to "
    "known service accounts; no first-seen host pairs. No lateral movement."
)

# A faithful HuntReport payload (mirrors what run_hunt emits as the hunt_report
# event: report.model_dump — narrative + findings + confidence + the rest). It is
# the seeded canned hunt's report, which the demo hunt-start points visitors at.
_HUNT_REPLAY_REPORT: dict[str, Any] = {
    "narrative": _HUNT_REPLAY_NARRATIVE,
    "findings": [
        {
            "title": "No SSH lateral movement",
            "detail": "All 41 sessions authenticated to known service accounts.",
            "severity": "info",
            "category": "observation",
            "hosts": ["HOST_02", "HOST_05", "HOST_11"],
            "citations": [],
        }
    ],
    "affected_hosts": ["HOST_02", "HOST_05", "HOST_11"],
    "mitre_techniques": [],
    "recommended_actions": [],
    "confidence": 0.8,
    "charts": [],
}

HUNT_START_FIXTURE: dict[str, Any] = {
    "version": 2,
    "anchor": "2026-07-01T00:00:00Z",
    "investigations": [],
    "hunts": [
        {
            "id": "01DEMOHUNTSTART00000000001",
            "objective": "Sweep the last 24h for SSH lateral movement between internal hosts",
            "kind": "chat",
            "status": "complete",
            "narrative": _HUNT_REPLAY_NARRATIVE,
            "report": _HUNT_REPLAY_REPORT,
            "created_at": "2026-07-01T00:00:00Z",
            "finished_at": "2026-07-01T00:07:00Z",
            "events": [
                {
                    "kind": "hunt_started",
                    "sequence": 1,
                    "payload": {"objective": "SSH lateral movement sweep"},
                },
                {
                    "kind": "tool_call",
                    "sequence": 2,
                    "payload": {
                        "tool_name": "query_events",
                        "args": {"oql": "event.dataset:zeek.ssh"},
                    },
                },
                {"kind": "tool_result", "sequence": 3, "payload": {"result": {"count": 41}}},
                {"kind": "hunt_report", "sequence": 4, "payload": _HUNT_REPLAY_REPORT},
                {"kind": "done", "sequence": 5, "payload": {"finding_count": 1}},
            ],
        }
    ],
    "backtests": [],
    "alerts": [],
    "replays": [],
    "chats": [],
}


def _poll_hunt(client: TestClient, hunt_id: str, *, timeout_s: float = 15.0) -> dict:
    """Poll GET /hunts/{id} (the Hunt Console detail surface) until it leaves
    'running'."""
    deadline = time.monotonic() + timeout_s
    row: dict | None = None
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/hunts/{hunt_id}")
        if resp.status_code == 200:
            row = resp.json()
            if row["status"] != "running":
                return row
        time.sleep(0.05)
    raise AssertionError(f"hunt {hunt_id} never finished; last row: {row}")


def test_demo_hunt_start_returns_seeded_canned_hunt(monkeypatch, tmp_path):
    """POST /api/v1/hunts/chat in demo returns the first seeded canned hunt's own
    id (not None, not the demo 403). GET /hunts/{id} is an ordinary completed hunt
    WITH the canned narrative + report + timeline — the showcase is intact, and the
    id is the seeded row's, so the POST persisted nothing. Zero egress: no model is
    ever built (the egress guard would raise); the demo answers with a read."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(HUNT_START_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    with _app_client(_demo_app_settings()) as client:
        r = client.post("/api/v1/hunts/chat", json={"objective": "hunt for anything suspicious"})
        assert r.status_code == 200, r.text
        assert not _is_demo_refusal(r)
        hunt_id = r.json()["hunt_id"]
        assert hunt_id == HUNT_START_FIXTURE["hunts"][0]["id"]  # the seeded row, not a new one

        row = _poll_hunt(client, hunt_id)
        assert row["status"] == "complete"
        # The seeded hunt renders fully — narrative + timeline + report content.
        assert row["narrative"] == _HUNT_REPLAY_NARRATIVE
        assert row["timeline"]  # hunt_started / tool_call / hunt_report rendered
        assert row["confidence"] == 0.8
        assert any(f["title"] == "No SSH lateral movement" for f in row["findings"])


def test_demo_hunt_start_is_ephemeral_no_row_growth(monkeypatch, tmp_path):
    """The read-only demo must not let an anonymous visitor persist a Hunt row
    or park a background task per POST. In demo mode POST /api/v1/hunts/chat
    returns the SEEDED canned hunt's own id (a read) — the hunt-side mirror of
    routes_chat._demo_thread — so a loop of starts leaves the Hunt table and the
    replay-task set exactly where they began. Three anonymous posts used to take
    the demo from 3 hunt rows to 6."""
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(HUNT_START_FIXTURE))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", path)
    with _app_client(_demo_app_settings()) as client:
        seeded_id = HUNT_START_FIXTURE["hunts"][0]["id"]
        before = len(client.get("/api/v1/hunts").json())
        ids = set()
        for _ in range(6):
            r = client.post("/api/v1/hunts/chat", json={"objective": "hunt for anything"})
            assert r.status_code == 200, r.text
            ids.add(r.json()["hunt_id"])
        # Every start resolves to the one seeded canned hunt — nothing new persisted.
        assert ids == {seeded_id}
        assert len(client.get("/api/v1/hunts").json()) == before  # no rows created
        # …and no background replay task was ever parked (the set stays bounded).
        assert not getattr(client.app.state, "demo_replay_tasks", set())


def test_hunt_replay_pick_canned_hunt():
    """pick_canned_hunt returns the first hunt whose events include a hunt_report
    (skipping eventless AND report-less rows — a report-less row would render as
    an empty/errored hunt), and never raises on missing/None sections."""
    from soc_ai.demo.hunt_replay import pick_canned_hunt

    fixtures = {
        "hunts": [
            {"id": "a", "events": []},  # eventless → skip
            {"id": "b", "events": [{"kind": "hunt_started"}]},  # events, NO hunt_report → skip
            {"id": "c", "events": [{"kind": "hunt_started"}, {"kind": "hunt_report"}]},  # → pick
        ]
    }
    # "c" is chosen over "a" (eventless) and "b" (events but no hunt_report).
    assert pick_canned_hunt(fixtures)["id"] == "c"
    # A hunt with events but no hunt_report anywhere is never picked.
    assert pick_canned_hunt({"hunts": [{"id": "b", "events": [{"kind": "tool_call"}]}]}) is None
    assert pick_canned_hunt({"hunts": []}) is None
    assert pick_canned_hunt(None) is None
    assert pick_canned_hunt({"hunts": None}) is None  # null section: no TypeError


def test_the_demo_visitor_has_the_demo_role_and_admin_reads_stay_refused(replay_demo):
    """The demo /me said "admin", so the console sent each admin read (cloud review 1, D2).

    The demo refused each read with 403 ``demo_mode``: about 14 refused requests
    on a visit. The visitor now has the role ``demo``. The server still refuses
    an admin read in the demo.
    """
    me = replay_demo.get("/api/v1/me").json()
    assert (me["role"], me["signed_in"]) == ("demo", False)
    assert _is_demo_refusal(replay_demo.get("/api/v1/config"))


def test_an_open_deployment_outside_the_demo_keeps_the_admin_fallback():
    settings = _base_settings_kwargs()
    with _app_client(
        Settings(**settings).model_copy(update={"api_auth_required": False})
    ) as client:
        assert client.get("/api/v1/me").json()["role"] == "admin"


@pytest.mark.parametrize("demo", [True, False])
def test_the_demo_marks_the_page_of_the_console(tmp_path, demo):
    """The console knew the demo only after the /demo-status probe (outside review 2, A5).

    A list page opened at 24 hours and moved to 30 days a moment later. The
    demo now marks the page, so the console knows the demo at its first render.
    The page of each path keeps the header that makes a browser check it again.
    """
    from soc_ai.main import SpaStaticFiles
    from starlette.applications import Starlette

    (tmp_path / "index.html").write_text("<html><head><title>soc-ai</title></head></html>")
    spa = SpaStaticFiles(directory=tmp_path, html=True)
    spa.demo = demo
    site = Starlette()
    site.mount("/app", spa)
    with TestClient(site) as client:
        for path in ("/app/", "/app/alerts"):
            page = client.get(path)
            assert page.status_code == 200
            assert ('<meta name="soc-ai-demo" content="true" />' in page.text) is demo
            assert page.headers["cache-control"] == "no-cache"


def test_the_console_knows_the_demo_block_of_an_action_by_its_note():
    """The demo row offers its Escalate when the server blocks it with the demo note.

    Outside review 2, G2: the console matches the note of the server, so the
    two texts must stay the same. Any other block keeps the button off.
    """
    import re
    from pathlib import Path

    from soc_ai.api.webui.action_rules import DEMO_NOTE

    demo_tsx = Path(__file__).resolve().parents[1] / "frontend/src/lib/demo.tsx"
    found = re.search(r"DEMO_ACTION_NOTE =\s*'([^']+)'", demo_tsx.read_text())
    assert found and found.group(1) == DEMO_NOTE


def test_no_demo_investigation_shows_an_unknown_severity_while_its_alert_holds_one(replay_demo):
    """The read behind each Investigation page states the severity of the alert document.

    The page of the recorded service creation alert read "Alert severity Unknown" while
    its Alerts row read High. The label that the investigation stored was empty.
    An investigation that stored no alert context has no severity line on its page.
    """
    doc = load_fixtures()
    labels = {a["_id"]: a["_source"]["event"].get("severity_label") for a in doc["alerts"]}
    wrong: dict[str, tuple[str | None, str]] = {}
    no_context: list[str] = []
    checked = 0
    for record in doc["investigations"]:
        label = labels.get(record["alert_es_id"])
        if not label:
            continue
        resp = replay_demo.get(f"/api/v1/investigations/{record['id']}")
        assert resp.status_code == 200, record["id"]
        shown = resp.json()["sev"]
        if shown is None:
            no_context.append(record["id"])
            continue
        checked += 1
        if shown != label:
            wrong[record["id"]] = (shown, label)
    assert wrong == {}
    assert checked >= 20
    # Each record holds the context of its alert, the one that failed in the synthesizer too.
    assert no_context == []


def _alert_context(record: dict[str, Any]) -> dict[str, Any] | None:
    """The alert that a recorded investigation or replay stored, or None."""
    for event in record["events"]:
        if event["kind"] == "enriched_alert_context":
            return event["payload"]["alert"]
    return None


def test_each_demo_alert_context_holds_a_severity_label():
    """Each investigation and each replay stored a label that the page can show.

    The test above reads only the investigations with a document on the mock grid.
    The backtest investigations and the hunt investigations have no alert document,
    and the replays are not in the investigation list. The three replays had the same
    empty label.
    """
    doc = load_fixtures()
    named = {"critical", "high", "medium", "low"}
    no_context: list[str] = []
    unnamed: dict[str, Any] = {}
    for record in [*doc["investigations"], *doc["replays"]]:
        key = record.get("id") or record["alert_es_id"]
        alert = _alert_context(record)
        if alert is None:
            no_context.append(key)
        elif alert["severity_label"] not in named:
            unnamed[key] = alert["severity_label"]
    assert unnamed == {}
    # Each record holds the context of its alert, the one that failed in the synthesizer too.
    assert no_context == []

    documents = {a["_id"]: a["_source"]["event"]["severity_label"] for a in doc["alerts"]}
    assert len(doc["replays"]) == 3
    for replay in doc["replays"]:
        alert = _alert_context(replay)
        assert alert is not None
        assert alert["severity_label"] == documents[replay["alert_es_id"]], replay["alert_es_id"]


def test_a_demo_alert_context_has_a_severity_of_its_rule_on_the_alerts_page():
    """A stored label is one that the Alerts rows of the same rule hold.

    Each backtest investigation stored "low". A visitor saw the Emotet rule as High
    in one investigation and as Low in the backtest investigation of the same rule.
    """
    doc = load_fixtures()
    of_rule: dict[str, set[str]] = {}
    for alert in doc["alerts"]:
        source = alert["_source"]
        rule = source["notice"]["note"] if "notice" in source else source["rule"]["name"]
        of_rule.setdefault(rule, set()).add(source["event"]["severity_label"])
    wrong: dict[str, tuple[str, str]] = {}
    checked = 0
    for record in [*doc["investigations"], *doc["replays"]]:
        context = _alert_context(record)
        if context is None or context["rule_name"] not in of_rule:
            continue
        checked += 1
        if context["severity_label"] not in of_rule[context["rule_name"]]:
            wrong[record.get("id") or record["alert_es_id"]] = (
                context["rule_name"],
                context["severity_label"],
            )
    assert wrong == {}
    assert checked >= 35


def _named_alerts(node: Any) -> list[tuple[str, str]]:
    """The (rule, dataset) of each alert record of the fixtures.

    The three shapes: a grid document, the flat alert of a prefetch and the raw
    document of a tool result.
    """
    found: list[tuple[str, str]] = []
    if isinstance(node, list):
        for value in node:
            found += _named_alerts(value)
    if not isinstance(node, dict):
        return found
    for name, dataset in (("rule_name", "event_dataset"), ("rule.name", "event.dataset")):
        if node.get(name) and node.get(dataset):
            found.append((node[name], node[dataset]))
    if "@timestamp" in node and isinstance(node.get("event"), dict):
        rule = (node.get("rule") or {}).get("name") or (node.get("notice") or {}).get("note")
        if rule and node["event"].get("dataset"):
            found.append((rule, node["event"]["dataset"]))
    for value in node.values():
        found += _named_alerts(value)
    return found


def test_no_demo_alert_of_a_zeek_rule_or_a_sigma_rule_is_a_suricata_alert():
    """The rule and the type of each demo alert name the same detector.

    BZAR is a Zeek package. Its page read "Investigation of a Suricata alert", because
    the test grid recorded each alert under Suricata.
    """
    named = _named_alerts(load_fixtures())
    notices = {ds for rule, ds in named if "ATTACK::" in rule or "BZAR" in rule}
    sigma = {ds for rule, ds in named if rule.startswith("SIGMA ")}
    others = {rule for rule, ds in named if ds in ("zeek.notice", "sigma.alert")}
    assert notices == {"zeek.notice"}
    assert sigma == {"sigma.alert"}
    # The reverse: no Suricata rule is a notice or a Sigma alert.
    assert {r for r in others if r.startswith("ET")} == set()


async def test_the_zeek_notice_of_the_demo_is_one_row_of_the_alerts_page():
    """The product reads the demo grid: one row of the type notice, with its two events.

    A notice document with an alert tag counts two times, and a notice with a name
    that does not start with ATTACK has no row.
    """
    from scripts.demo.mock_es import load_fixture, search_docs
    from soc_ai.webui import alerts_query as aq

    grid = load_fixture(DEFAULT_FIXTURES)
    settings = Settings(**_base_settings_kwargs())

    async def search(_index: str, query: dict[str, Any], **options: Any) -> Any:
        body = {"query": query, "size": options.get("size", 10), "aggs": options.get("aggs")}
        answer = search_docs({**body, "sort": options.get("sort")}, grid.docs)
        return SimpleNamespace(
            hits=answer["hits"]["hits"],
            total=answer["hits"]["total"]["value"],
            aggregations=answer.get("aggregations"),
            incomplete=None,
        )

    elastic = SimpleNamespace(search=search)
    page = await aq.fetch_groups(elastic, settings, time_range="30d")
    rows = [(g.rule_name, g.kind, g.count) for g in page.groups if "ATTACK" in g.rule_name]
    assert rows == [("ATTACK::Execution_Service_Creation", "notice", 2)]
    assert page.total == sum(g.count for g in page.groups)
    assert "zeek.notice" not in {g.rule_name for g in page.groups}
    events = await aq.fetch_group_events(
        elastic, settings, rule_name=rows[0][0], kind="notice", time_range="30d"
    )
    assert [e.kind for e in events] == ["notice", "notice"]


def test_the_demo_investigation_of_a_notice_states_its_type_in_the_store():
    """The seed writes the type that the recorder writes for the same alert.

    The column takes "suricata" for a row with no type, and a page that reads the
    column before the server corrects it shows the wrong type.
    """
    from soc_ai.so_client.fields import detection_kind_of_alert_payload

    wrong: dict[str, tuple[str, str]] = {}
    for inv in load_fixtures()["investigations"]:
        alert = _alert_context(inv)
        if alert is None or inv.get("kind") == "hunt":
            continue
        want = detection_kind_of_alert_payload(alert)
        if inv.get("kind", "suricata") != want:
            wrong[inv["id"]] = (inv.get("kind", "suricata"), str(want))
        if "ATTACK::" in inv["rule_name"]:
            assert inv["kind"] == "notice"
    assert wrong == {}


def test_each_demo_hint_opens_with_the_words_that_the_console_reads():
    """The console holds the error of a press as a text. It reads a demo refusal
    from its first words (frontend/src/lib/demo.tsx, ``isDemoSentence``), so each
    hint of a 403 ``demo_mode`` opens with them."""
    from soc_ai.api.webui import action_rules, routes_actions, routes_chat_actions
    from soc_ai.demo import guard

    for hint in (
        guard.DEMO_READ_ONLY_HINT,
        guard.DEMO_NO_RECORDING_HINT,
        action_rules.DEMO_NOTE,
        routes_actions._HINT_UNDO_DEMO,
        routes_chat_actions._HINT_DEMO,
    ):
        assert re.match(r"The (read-only |public )?demo ", hint), hint
