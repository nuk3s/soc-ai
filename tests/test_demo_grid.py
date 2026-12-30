"""Tests for the grid of the interactive public demo (scripts/demo/demo_grid.py).

Each private copy of a visitor has its own view. The tests hold that a write shows
in its own view only, that the limits hold, and that no test control is reachable.
The clients are those of soc-ai, so a form that it does not send fails here. A
control in the tests shows that a check can fail.
"""

from __future__ import annotations

import copy
import http.client
import json
import os
import random
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import demo_grid, mock_es
from soc_ai.audit.logger import AuditLogger
from soc_ai.audit.verify import verify_audit_chain
from soc_ai.config import Settings
from soc_ai.demo import limits
from soc_ai.errors import SoApiError
from soc_ai.so_client.auth import KratosAuth
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.tools.ack_alert import ack_alert
from soc_ai.tools.add_case_comment import add_case_comment
from soc_ai.tools.escalate_to_case import escalate_to_case
from soc_ai.webui.case_links import case_ids_for_alerts

REPO = Path(__file__).resolve().parent.parent
PROGRAM = REPO / "scripts" / "demo" / "demo_grid.py"
ALERTS = [f"sample-alert-{n:02d}" for n in range(12)]
HISTORY_ALERT = "history-0007"
SIGNED_IN = {
    "Cookie": f"ory_kratos_session={mock_es.SESSION}",
    "X-Srv-Token": mock_es.SRV_TOKEN,
}
HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS


def _source(when: datetime, **rest: Any) -> dict:
    return {"@timestamp": mock_es._ms_text(mock_es._dt_ms(when)), **rest}


def _sample_docs() -> list[dict]:
    now = datetime.now(UTC)
    return [
        {
            "_index": "logs-suricata.alert-default",
            "_id": doc_id,
            "_source": _source(
                now - timedelta(hours=1 + n / 10),
                tags=["alert"],
                event={"kind": "alert", "acknowledged": False, "escalated": False},
                rule={"name": "TEST rule"},
                source={"ip": f"192.0.2.{n}"},
            ),
        }
        for n, doc_id in enumerate(ALERTS)
    ]


def _history_docs(anchor: datetime) -> list[dict]:
    """Records of four weeks before ``anchor``, one every three hours."""
    docs = []
    for n in range(28 * 8):
        when = anchor - timedelta(hours=3 * (28 * 8 - n))
        kind = n % 4
        source = _source(when, host={"name": f"host-{n % 5}"}, message=f"record {n}")
        if kind == 0:  # an alert, one in four
            source |= {"tags": ["alert"], "rule": {"name": f"TEST history rule {n % 3}"}}
            source["event"] = {"kind": "alert", "dataset": "suricata.alert", "acknowledged": False}
        elif kind == 1:
            source |= {"event": {"dataset": "zeek.dns"}, "dns.question.name": f"h{n}.example.com"}
        else:
            source["event"] = {"dataset": "zeek.conn", "category": ["network"]}
            source["destination"] = {"ip": f"198.51.100.{n % 6}", "port": 443}
        source["source"] = {"ip": [f"192.0.2.{n % 7}", "192.0.2.200"] if n % 11 == 0 else None}
        if source["source"]["ip"] is None:
            source["source"] = {"ip": f"192.0.2.{n % 7}", "bytes": n * 10}
        name = {0: "suricata.alert", 1: "zeek.dns"}.get(kind, "zeek.conn")
        docs.append(
            {"_index": f"logs-{name}-default", "_id": f"history-{n:04d}", "_source": source}
        )
    return docs


def _write_file(path: Path, docs: list[dict], anchor: datetime, form: str = "1") -> Path:
    """A history file in the form that the data build writes, with its search index."""
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            """
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE doc(ts INTEGER NOT NULL, idx TEXT NOT NULL, id TEXT NOT NULL,
                             body TEXT NOT NULL);
            CREATE INDEX doc_ts ON doc(ts);
            CREATE UNIQUE INDEX doc_id ON doc(id);
            """
        )
        rows = [
            (
                mock_es._value_ms(d["_source"]["@timestamp"]),
                d["_index"],
                d["_id"],
                json.dumps(d["_source"]),
            )
            for d in docs
        ]
        db.executemany("INSERT INTO doc VALUES(?, ?, ?, ?)", rows)
        meta = {"form": form, "anchor_ms": str(mock_es._dt_ms(anchor))}
        db.executemany("INSERT INTO meta VALUES(?, ?)", meta.items())
        db.commit()
    demo_grid.index_history(path)
    return path


# The end of the records of the tests. It is 5 days after now, so no move is
# necessary and the last 5 days are hidden.
def _anchor() -> datetime:
    return datetime.now(UTC) + timedelta(days=5)


@pytest.fixture
def history_file(tmp_path: Path) -> Path:
    anchor = _anchor()
    return _write_file(tmp_path / "history.db", _history_docs(anchor), anchor)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch, history_file: Path) -> Iterator[demo_grid.DemoGrid]:
    monkeypatch.setattr(mock_es, "REMEMBERS", True)
    grid = mock_es.FixtureGrid(docs=_sample_docs(), version=2, shifted=True)
    running = demo_grid.DemoGrid(0, demo_grid.Sample(grid, history_file))
    thread = threading.Thread(target=running.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield running
    finally:
        running.shutdown()
        running.server_close()


def _token() -> str:
    return secrets.token_urlsafe(limits.GRID_VIEW_TOKEN_BYTES)


def _ask(
    port: int,
    method: str,
    path: str,
    body: Any = None,
    *,
    view: str | None = None,
    headers: list[tuple[str, str]] | None = None,
) -> tuple[int, Any]:
    raw = b"" if body is None else json.dumps(body).encode()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.putrequest(method, path)
        conn.putheader("Content-Length", str(len(raw)))
        for name, value in [*SIGNED_IN.items(), *(headers or [])]:
            conn.putheader(name, value)
        if view is not None:
            conn.putheader(limits.GRID_VIEW_HEADER, view)
        conn.endheaders(raw)
        answer = conn.getresponse()
        text = answer.read()
    finally:
        conn.close()
    try:
        return answer.status, json.loads(text)
    except ValueError:
        return answer.status, text.decode()


@pytest.fixture
def ask(server: demo_grid.DemoGrid) -> Callable[..., tuple[int, Any]]:
    port = server.server_address[1]
    return lambda *args, **kwargs: _ask(port, *args, **kwargs)


@pytest.fixture
def views(ask) -> tuple[str, str]:
    pair = (_token(), _token())
    for token in pair:
        assert ask("PUT", f"/demo-view/{token}")[0] == 201
    return pair


def _all(ask, view: str | None = None) -> Any:
    """What a visitor finds: each event, each case and each audit record."""
    answers = []
    for index in ("logs-*,*:logs-*", "so-case*", "*-audit*"):
        query = {"bool": {"filter": [{"match_all": {}}]}}
        status, body = ask("POST", f"/{index}/_search", {"query": query, "size": 5000}, view=view)
        assert status == 200
        answers.append(body["hits"])
    return answers


def _date_range() -> dict[str, str]:
    form = "%Y/%m/%d %I:%M:%S %p"
    now = datetime.now(UTC)
    low, high = now - timedelta(days=60), now + timedelta(days=1)
    return {"dateRange": f"{low.strftime(form)} - {high.strftime(form)}", "timezone": "UTC"}


def _ack(ask, view: str | None, event_filter: dict, **rest: Any) -> tuple[int, Any]:
    body = {"eventFilter": event_filter, "acknowledge": True, **_date_range(), **rest}
    return ask("POST", "/api/events/ack", body, view=view)


# ---------------------------------------------------------------------------
# One view apart from another
# ---------------------------------------------------------------------------


@pytest.fixture
def clients(server, views, settings_kratos: Settings):
    """The real clients of soc-ai for a view, as a private copy builds them."""
    base = f"http://127.0.0.1:{server.server_address[1]}"
    settings = settings_kratos.model_copy(update={"so_host": base, "es_hosts": [base]})

    def make(view: str) -> tuple[Settings, ElasticClient, KratosAuth]:
        elastic, auth = ElasticClient(settings), KratosAuth(settings)
        elastic._client = elastic._client.options(headers={limits.GRID_VIEW_HEADER: view})
        auth._client.headers[limits.GRID_VIEW_HEADER] = view
        return settings, elastic, auth

    return make


async def test_the_writes_of_soc_ai_show_in_their_own_view_only(ask, views, clients):
    mine, other = views
    before_other, before_reader = _all(ask, other), _all(ask)
    settings, elastic, auth = clients(mine)
    try:
        await ack_alert(ALERTS[0], auth=auth)
        case_id = (await escalate_to_case(ALERTS[1], "A title", "marker-of-visitor-a", auth=auth))[
            "case_id"
        ]
        await add_case_comment(case_id, "marker-of-visitor-a", auth=auth)
        for _ in range(2):
            record = {"note": "marker-of-visitor-a"}
            await AuditLogger(settings, elastic).log_kind("s1", "tool_call", record, mutating=True)
        chain = await verify_audit_chain(elastic, settings.audit_index_alias)
        links = await case_ids_for_alerts(elastic, settings, [ALERTS[1]])
    finally:
        await elastic.aclose()
        await auth.aclose()

    own = json.dumps(_all(ask, mine))
    assert (chain.ok, chain.records_verified) == (True, 2)
    assert links == {ALERTS[1]: case_id}
    assert own.count("marker-of-visitor-a") >= 4
    assert _all(ask, other) == before_other
    assert _all(ask) == before_reader
    assert "marker-of-visitor-a" not in json.dumps([_all(ask, other), _all(ask)])
    assert ask("GET", f"/api/case/{case_id}", view=mine)[0] == 200
    for view in (other, None):
        assert ask("GET", f"/api/case/{case_id}", view=view)[0] == 404


async def test_the_reader_gets_no_security_onion_write(server, ask, settings_kratos):
    base = f"http://127.0.0.1:{server.server_address[1]}"
    settings = settings_kratos.model_copy(update={"so_host": base, "es_hosts": [base]})
    elastic, auth = ElasticClient(settings), KratosAuth(settings)
    before = _all(ask)
    try:
        with pytest.raises(SoApiError) as refused:
            await ack_alert(ALERTS[0], auth=auth)
        assert refused.value.status_code == 403
    finally:
        await elastic.aclose()
        await auth.aclose()

    assert _ack(ask, None, {"soc_id": ALERTS[0]})[0] == 403
    for path in ("/api/case/", "/api/case/events", "/api/case/comments"):
        assert ask("POST", path, {"title": "t", "description": "d"})[0] == 403
    assert _all(ask) == before


@pytest.mark.parametrize(
    ("method", "path", "body", "status"),
    [
        ("PUT", "/logs-soc-audit-1", {}, 200),
        ("PUT", "/logs-soc-audit-1/_doc/a", {"kind": "k", "text": "typed"}, 201),
        ("PUT", "/logs-soc-audit-1/_create/a", {"kind": "k", "text": "typed"}, 201),
        ("DELETE", f"/logs-suricata.alert-default/_doc/{ALERTS[0]}", None, 200),
        ("POST", "/logs-*/_delete_by_query", {"query": {"match_all": {}}}, 200),
        ("PUT", "/_index_template/audit", {}, 200),
    ],
)
def test_an_elasticsearch_write_of_the_reader_succeeds_and_stores_nothing(
    server, ask, method, path, body, status
):
    before = _all(ask)
    assert ask(method, path, body)[0] == status
    assert ask(method, path, body)[0] == status  # a second create finds no first one
    assert _all(ask) == before
    assert not server.reader._docs
    assert not server.reader._indices


def test_equal_ids_in_two_views_stay_apart(ask, views):
    path = "/logs-soc-audit-1/_doc/same-id"
    for view in views:
        assert ask("PUT", path + "?op_type=create", {"text": view}, view=view)[0] == 201
    for view in views:
        assert ask("GET", path, view=view)[1]["_source"] == {"text": view}
    assert ask("DELETE", path, view=views[0])[0] == 200
    assert ask("GET", path, view=views[0])[0] == 404
    assert ask("GET", path, view=views[1])[0] == 200


def test_writes_of_two_views_at_the_same_time_stay_apart(ask, views):
    failures: list[Any] = []

    def work(view: str, mark: int) -> None:
        for n in range(25):
            doc = {"text": view, "n": n}
            done = ask("PUT", f"/logs-soc-audit-1/_doc/{n}", doc, view=view)
            acked = _ack(ask, view, {"soc_id": ALERTS[mark]})
            if done[0] != 201 or acked[0] != 200:
                failures.append((done, acked))

    threads = [threading.Thread(target=work, args=(v, n)) for n, v in enumerate(views)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not failures
    for n, view in enumerate(views):
        rows = _all(ask, view)
        flagged = [
            h["_id"] for h in rows[0]["hits"] if h["_source"].get("event", {}).get("acknowledged")
        ]
        assert flagged == [ALERTS[n]]
        assert {h["_source"]["text"] for h in rows[2]["hits"]} == {view}


def test_the_sample_data_never_changes(server, ask, views):
    sample = server.sample
    before = copy.deepcopy(sample.grid.docs)
    _ack(ask, views[0], {"rule.name": "TEST rule"}, escalate=True)
    ask("POST", "/logs-*/_delete_by_query", {"query": {"match_all": {}}}, view=views[0])
    assert sample.grid.docs == before


# ---------------------------------------------------------------------------
# The life of a view
# ---------------------------------------------------------------------------


def test_a_view_is_made_and_dropped_one_time(server, ask):
    token = _token()
    path = f"/demo-view/{token}"
    assert ask("DELETE", path)[0] == 410
    assert ask("PUT", path)[0] == 201
    assert ask("PUT", path)[0] == 409
    assert ask("POST", "/logs-*/_search", {}, view=token)[0] == 200
    assert ask("DELETE", path) == (204, "")
    assert ask("DELETE", path)[0] == 410
    assert ask("POST", "/logs-*/_search", {}, view=token)[0] == 410
    assert _ack(ask, token, {"soc_id": ALERTS[0]})[0] == 410
    assert not server.views


@pytest.mark.parametrize(
    "token", ["", "short", "a" * 31, "a" * 33, "a" * 31 + ".", "a" * 31 + "%0A", "a" * 32 + "/x"]
)
def test_a_malformed_token_makes_no_view(server, ask, token):
    assert ask("PUT", f"/demo-view/{token}")[0] == 400
    assert not server.views


@pytest.mark.parametrize("method", ["GET", "POST", "HEAD", "PATCH", "OPTIONS"])
def test_another_method_on_a_view_path_gives_404(ask, views, method):
    assert ask(method, f"/demo-view/{views[0]}")[0] == 404
    assert ask(method, "/demo-view/")[0] == 404


def test_a_header_that_names_no_view_gives_410_and_makes_none(server, ask, views):
    header = limits.GRID_VIEW_HEADER
    cases = [
        [(header, _token())],
        [(header, "")],
        [(header, "malformed")],
        [(header, views[0]), (header, views[0])],
        [(header, views[0]), (header, views[1])],
        [(header, f"{views[0]}, {views[0]}")],
    ]
    for headers in cases:
        for method, path in (
            ("GET", "/"),
            ("HEAD", "/logs-x"),
            ("GET", "/api/info"),
            ("POST", "/logs-*/_search"),
            ("PUT", "/logs-soc-audit-1/_doc/a"),
            ("POST", "/api/case/"),
            ("PUT", f"/demo-view/{_token()}"),
        ):
            assert ask(method, path, {}, headers=headers)[0] == 410, (headers, method, path)
    assert set(server.views) == set(views)


def test_the_number_of_views_has_a_limit(server, ask):
    tokens = [_token() for _ in range(limits.MAX_COPIES)]
    assert {ask("PUT", f"/demo-view/{t}")[0] for t in tokens} == {201}
    assert ask("PUT", f"/demo-view/{_token()}")[0] == 503
    assert len(server.views) == limits.MAX_COPIES
    assert ask("DELETE", f"/demo-view/{tokens[0]}")[0] == 204
    assert ask("PUT", f"/demo-view/{_token()}")[0] == 201


# ---------------------------------------------------------------------------
# The limits of a view
# ---------------------------------------------------------------------------


def test_a_view_holds_a_limited_number_of_documents(server, ask, views):
    view = server.views[views[0]]
    for n in range(limits.GRID_VIEW_DOCUMENTS - 1):  # the index name counts too
        view.index_doc("", "logs-soc-audit-1", str(n), {}, create=True)

    status, body = ask("PUT", "/logs-soc-audit-1/_doc/more", {}, view=views[0])

    assert status == 429
    assert body["error"]["type"] == "demo_view_limit"
    assert _ack(ask, views[0], {"soc_id": ALERTS[0]})[0] == 429
    assert ask("PUT", "/logs-another", {}, view=views[0])[0] == 429
    assert ask("PUT", "/logs-soc-audit-1/_doc/1", {"new": 1}, view=views[0])[0] == 200
    assert ask("PUT", "/logs-soc-audit-1/_doc/more", {}, view=views[1])[0] == 201
    assert ask("DELETE", "/logs-soc-audit-1/_doc/1", view=views[0])[0] == 200
    assert ask("PUT", "/logs-soc-audit-1/_doc/more", {}, view=views[0])[0] == 201
    gone = ask(
        "POST", "/logs-*/_delete_by_query", {"query": {"exists": {"field": "x"}}}, view=views[0]
    )
    assert gone[1]["deleted"] == 0
    everything = {"query": {"match_all": {}}}
    assert ask("POST", "/logs-*/_delete_by_query", everything, view=views[0])[1]["deleted"] == 999
    assert (view._bytes, view._sizes) == (0, {})


def test_a_document_and_a_view_have_a_size_limit(server, ask, views):
    view = views[0]
    fits = {"text": "x" * (limits.GRID_VIEW_DOCUMENT_BYTES - 20)}
    assert ask("PUT", "/logs-soc-audit-1/_doc/a", {"text": fits["text"] * 2}, view=view)[0] == 429
    statuses = [
        ask("PUT", f"/logs-soc-audit-1/_doc/{n}", fits, view=view)[0]
        for n in range(demo_grid.VIEW_BYTES // limits.GRID_VIEW_DOCUMENT_BYTES + 1)
    ]
    assert statuses[0] == 201
    assert statuses[-1] == 429
    assert server.views[view]._bytes <= demo_grid.VIEW_BYTES
    long_case = {"title": "t", "description": fits["text"] * 2}
    assert ask("POST", "/api/case/", long_case, view=views[1])[0] == 429


def test_a_view_holds_a_limited_number_of_cases(ask, views):
    case = {"title": "t", "description": "d"}
    statuses = [
        ask("POST", "/api/case/", case, view=views[0])[0] for _ in range(limits.GRID_VIEW_CASES + 1)
    ]
    assert statuses == [200] * limits.GRID_VIEW_CASES + [429]
    assert ask("POST", "/api/case/", case, view=views[1])[0] == 200


def test_an_acknowledge_above_the_limit_changes_nothing(ask, views, monkeypatch):
    monkeypatch.setattr(limits, "GRID_VIEW_DOCUMENTS", 5)
    before = _all(ask, views[0])
    assert _ack(ask, views[0], {"rule.name": "TEST rule"})[0] == 429
    assert _all(ask, views[0]) == before
    assert _ack(ask, views[0], {"soc_id": ALERTS[0]})[0] == 200


@pytest.mark.parametrize("limit", ["documents", "bytes"])
def test_an_attach_above_a_limit_stores_no_link(server, ask, views, monkeypatch, limit):
    token = views[0]
    case_id = ask("POST", "/api/case/", {"title": "t", "description": "d"}, view=token)[1]["id"]
    attach = {"caseId": case_id, "fields": {"rule.name": "TEST rule"}, **_date_range()}
    view = server.views[token]
    before, held = _all(ask, token), view._bytes
    with monkeypatch.context() as patch:
        # There is room for some of the links, and there are 12.
        if limit == "documents":
            patch.setattr(limits, "GRID_VIEW_DOCUMENTS", 12)
        else:
            patch.setattr(demo_grid, "VIEW_BYTES", held + 1000)
        assert ask("POST", "/api/case/events", attach, view=token)[0] == 429
        assert ask("GET", f"/api/case/events?id={case_id}", view=token) == (200, [])
        assert (_all(ask, token), view._bytes) == (before, held)

    assert ask("POST", "/api/case/events", attach, view=token) == (202, {"count": len(ALERTS)})
    links = ask("GET", f"/api/case/events?id={case_id}", view=token)[1]
    assert {link["fields"]["soc_id"] for link in links} == set(ALERTS)


def test_the_first_document_of_an_index_counts_the_index_name_too(ask, views, monkeypatch):
    monkeypatch.setattr(limits, "GRID_VIEW_DOCUMENTS", 1)
    assert ask("PUT", "/logs-soc-audit-1/_doc/a", {}, view=views[0])[0] == 429
    assert ask("GET", "/_resolve/index/*", view=views[0])[1]["indices"] == []


def test_the_names_in_a_path_have_a_size_limit(server, ask, views):
    index, doc_id = "x" * 255, "i" * 512
    assert ask("PUT", f"/{index}", {}, view=views[0])[0] == 200
    assert ask("PUT", f"/{index}/_doc/{doc_id}", {}, view=views[0])[0] == 201
    for path in (f"/{index}x", f"/{index}x/_doc/a", f"/{index}/_doc/{doc_id}i"):
        status, answer = ask("PUT", path, {}, view=views[0])
        assert (status, answer["error"]["type"]) == (400, "illegal_argument_exception")
        assert index not in json.dumps(answer)
    view = server.views[views[0]]
    assert (list(view._indices), list(view._docs)) == ([index], [(index, doc_id)])


def test_a_body_above_the_limit_is_refused(server, ask):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    with closing(conn):
        conn.putrequest("POST", "/logs-*/_search")
        conn.putheader("Content-Length", str(10 * 1024 * 1024))
        conn.endheaders()
        assert conn.getresponse().status == 413
    assert ask("POST", "/logs-*/_search", {})[0] == 200


# ---------------------------------------------------------------------------
# No test control
# ---------------------------------------------------------------------------

CONTROLS = [
    "/__writes",
    "/__writes/reset",
    "/__degrade",
    "/__degrade/down",
    "/__mode",
    "/__mode/slow",
    "/__next",
    "/__stats",
    "/%5F%5Fwrites",
    "/%2F__writes",
    "//__degrade/down",
]


@pytest.mark.parametrize("path", CONTROLS)
def test_no_test_control_answers(ask, views, path):
    before = _all(ask, views[0])
    for method in ("GET", "POST", "PUT", "DELETE", "HEAD"):
        for view in (views[0], None):
            assert ask(method, path, view=view)[0] == 404
    assert mock_es.degrade_state() == "healthy"
    assert _all(ask, views[0]) == before


def test_an_unknown_route_does_not_name_the_testbed(ask, views):
    for method, path in (("POST", "/api/case/x"), ("DELETE", "/api/case/x")):
        answer = ask(method, path, {}, view=views[0])
        assert answer == (405, "The grid does not have this route.")


def test_the_same_probe_finds_the_controls_of_the_testbed(monkeypatch):
    """The control of the test above: on the grid of a tester the paths answer."""
    memory = mock_es.WriteMemory(mock_es.FixtureGrid(docs=[], shifted=True))
    monkeypatch.setattr(mock_es, "MEMORY", memory)
    monkeypatch.setattr(mock_es, "CONTROL_ENABLED", True)
    testbed = mock_es.ThreadingHTTPServer(("127.0.0.1", 0), mock_es.TestbedHandler)
    threading.Thread(target=testbed.serve_forever, args=(0.02,), daemon=True).start()
    try:
        for path in ("/__writes", "/__degrade"):
            assert _ask(testbed.server_address[1], "GET", path)[0] == 200
    finally:
        testbed.shutdown()
        testbed.server_close()


def test_the_demo_grid_holds_no_part_of_the_test_controls():
    names = {name for cls in demo_grid.DemoHandler.__mro__ for name in vars(cls)}
    assert mock_es.TestbedHandler not in demo_grid.DemoHandler.__mro__
    assert "_stall" in names  # the base of the plain mock. No path of this grid calls it.
    for memory in (demo_grid.View, demo_grid.Reader, mock_es.GridMemory):
        assert not issubclass(memory, mock_es.WriteMemory)
        assert not hasattr(memory, "reset")
        assert not hasattr(memory, "writes")


def test_a_grid_fault_of_the_testbed_does_not_reach_the_demo_grid(ask, views):
    """The fault state is a global of the module. No request of the demo reads it."""
    try:
        mock_es.set_degrade_state("down")
        assert ask("POST", "/logs-*/_search", {}, view=views[0])[0] == 200
        assert ask("HEAD", "/logs-x")[0] == 200
    finally:
        mock_es.set_degrade_state("healthy")


def test_a_malformed_query_gives_an_error_with_no_part_of_the_request(ask, capfd):
    body = {"size": 0, "aggs": {"a": {"composite": {"sources": "typed-marker"}}}}
    status, answer = ask("POST", "/logs-*/_search", body)
    assert status == 500
    assert "typed-marker" not in json.dumps(answer)
    assert "typed-marker" not in "".join(capfd.readouterr())


# ---------------------------------------------------------------------------
# The history file
# ---------------------------------------------------------------------------


def _moved(docs: list[dict], shift: timedelta, now: datetime) -> list[dict]:
    """The records as a reader finds them, computed with no use of the reader."""
    out = []
    for doc in docs:
        when = datetime.fromisoformat(doc["_source"]["@timestamp"]) + shift
        if when <= now:
            moved = copy.deepcopy(doc)
            moved["_source"]["@timestamp"] = mock_es._ms_text(mock_es._dt_ms(when))
            out.append(moved)
    return out


def _range(**bounds: str) -> dict:
    return {"range": {"@timestamp": bounds}}


ANY_ALERT = {
    "bool": {
        "should": [{"term": {"tags": "alert"}}, {"term": {"event.kind": "alert"}}],
        "minimum_should_match": 1,
    }
}
CLAUSES: list[dict] = [
    {"match_all": {}},
    {"match_none": {}},
    ANY_ALERT,
    _range(gte="now-24h"),
    _range(gte="now-7d", lt="now-2d"),
    _range(gt="now-10d/d", lte="now-1d/d"),
    {"term": {"tags": "alert"}},
    {"term": {"tags": {"value": "ALERT", "case_insensitive": True}}},
    {"term": {"source.ip": "192.0.2.3"}},
    {"term": {"source.ip": "192.0.2.200"}},
    {"term": {"source.ip": "192.0.2.0/29"}},
    {"terms": {"destination.ip": ["198.51.100.1", "198.51.100.2"]}},
    {"terms": {"host.name": ["host-1", "host-2"]}},
    {"term": {"host.name": {"value": "HOST-1", "case_insensitive": True}}},
    {"term": {"event.dataset": "zeek.dns"}},
    {"term": {"event.category": "network"}},
    {"term": {"event.acknowledged": False}},
    {"term": {"event.acknowledged": True}},
    {"term": {"_id": HISTORY_ALERT}},
    {"terms": {"_id": ["history-0001", "history-0002"]}},
    {"ids": {"values": ["history-0010", "history-0011", "missing"]}},
    {"exists": {"field": "dns.question.name"}},
    {"exists": {"field": "rule.name"}},
    {"exists": {"field": "no.such.field"}},
    {"wildcard": {"dns.question.name": "*7.example.com"}},
    {"wildcard": {"rule.name": {"value": "TEST*1"}}},
    {"prefix": {"host.name": "host-"}},
    {"match": {"message": "record 1"}},
    {"match_phrase": {"rule.name": "history rule"}},
    {"multi_match": {"query": "record 2", "fields": ["message^2", "rule.name"]}},
    {"range": {"source.bytes": {"gte": 900}}},
    {"constant_score": {"filter": {"term": {"tags": "alert"}}}},
    {"unknown_clause": {}},
]


def _queries() -> list[dict]:
    """The clauses alone, and 150 trees of them."""
    draw = random.Random(20261223)

    def tree(depth: int) -> dict:
        if depth == 0 or draw.random() < 0.3:
            return draw.choice(CLAUSES)
        spec: dict[str, Any] = {}
        for part in ("must", "filter", "should", "must_not"):
            if draw.random() < 0.5:
                spec[part] = [tree(depth - 1) for _ in range(draw.randint(1, 3))]
        if "should" in spec and draw.random() < 0.6:
            spec["minimum_should_match"] = draw.choice([0, 1, 2, "50%"])
        return {"bool": spec}

    return [{"bool": {"filter": [c]}} for c in CLAUSES] + [tree(3) for _ in range(150)]


@pytest.mark.parametrize("days_after_build", [-5, 0.2, 3, 5.5, 6.9, 40])
def test_the_history_search_finds_what_the_plain_engine_finds(
    tmp_path, monkeypatch, days_after_build
):
    monkeypatch.setattr(mock_es, "REMEMBERS", True)
    anchor = datetime.now(UTC) - timedelta(days=days_after_build)
    docs = _history_docs(anchor)
    sample = demo_grid.Sample(
        mock_es.FixtureGrid(docs=[], shifted=True), _write_file(tmp_path / "h.db", docs, anchor)
    )
    view = demo_grid.View(sample)
    shift = timedelta(milliseconds=sample.history.shift_ms)
    aggs = {
        "sets": {
            "terms": {"field": "event.dataset"},
            "aggs": {"m": {"max": {"field": "@timestamp"}}},
        },
        "days": {"date_histogram": {"field": "@timestamp", "calendar_interval": "day"}},
        "some": {
            "filter": {"term": {"host.name": "host-1"}},
            "aggs": {"last": {"top_hits": {"size": 2, "sort": [{"@timestamp": "desc"}]}}},
        },
        "pairs": {
            "terms": {"field": "source.ip"},
            "aggs": {"to": {"terms": {"field": "destination.ip"}}},
        },
        "talk": {
            "filter": {"multi_match": {"query": "192.0", "fields": ["source.ip^3"]}},
            "aggs": {"bytes": {"sum": {"field": "source.bytes"}}},
        },
    }
    matches = 0
    for query in _queries():
        plain = _moved(docs, shift, datetime.now(UTC))
        for body in (
            {"query": query, "size": 20, "sort": [{"@timestamp": "desc"}]},
            {"query": query, "size": 4, "aggs": {"sets": aggs["sets"], "pairs": aggs["pairs"]}},
            {"query": query, "size": 5, "from": 3, "_source": ["host.name", "event"], "aggs": aggs},
        ):
            expected = mock_es.search_docs(body, plain)
            found = view.search("logs-*,*:logs-*", body)
            for hit in found["hits"]["hits"]:
                hit.pop("sort", None)
            assert found == expected, query
        matches += expected["hits"]["total"]["value"] > 0
    assert matches > 40  # the queries are no empty test


def test_the_history_pages_with_search_after(ask):
    body = {
        "query": {"bool": {"filter": [{"term": {"event.dataset": "zeek.conn"}}]}},
        "size": 30,
        "sort": [{"@timestamp": "asc"}],
    }
    seen: list[str] = []
    while True:
        hits = ask("POST", "/logs-*/_search", body)[1]["hits"]["hits"]
        if not hits:
            break
        seen += [hit["_id"] for hit in hits]
        body["search_after"] = hits[-1]["sort"]
    assert len(seen) == len(set(seen)) > 60
    assert seen == sorted(seen)


def test_a_search_joins_the_sample_data_and_the_history(ask):
    body = {"query": {"bool": {"filter": [ANY_ALERT, _range(gte="now-7d")]}}, "size": 100}
    ids = {hit["_id"] for hit in ask("POST", "/logs-*/_search", body)[1]["hits"]["hits"]}
    assert set(ALERTS) < ids
    assert any(doc_id.startswith("history-") for doc_id in ids)
    counted = ask("POST", "/logs-*/_count", {"query": body["query"]})[1]["count"]
    assert counted == len(ids)


def test_an_index_that_the_records_are_not_in_finds_none(ask):
    body = {"query": {"bool": {"filter": [_range(gte="now-30d")]}}, "size": 100}
    for index in ("so-detection*", "logs-zeek.dns-default"):
        hits = ask("POST", f"/{index}/_search", body)[1]["hits"]["hits"]
        found = {h["_index"] for h in hits if h["_id"].startswith("history-")}
        assert found == ({index} if index.startswith("logs-") else set())


@pytest.mark.parametrize("days_after_build", [0.2, 1.5, 3, 5.9, 9, 40])
def test_the_records_move_by_whole_weeks_and_stay_near_now(tmp_path, days_after_build):
    now = datetime.now(UTC)
    anchor = now - timedelta(days=days_after_build)
    docs = _history_docs(anchor)
    history = demo_grid.History(_write_file(tmp_path / "h.db", docs, anchor), now=now)
    found = list(history.whole("", {"match_all": {}}, now))

    assert history.shift_ms % (7 * DAY_MS) == 0
    times = [mock_es._value_ms(d["_source"]["@timestamp"]) for d in found]
    now_ms = mock_es._dt_ms(now)
    assert now_ms - 3 * HOUR_MS <= max(times) <= now_ms
    assert 19 * DAY_MS <= now_ms - min(times) <= 26 * DAY_MS
    first, last = docs[0]["_source"]["@timestamp"], found[0]["_source"]["@timestamp"]
    before, after = datetime.fromisoformat(first), datetime.fromisoformat(last)
    assert (before.weekday(), before.time()) == (after.weekday(), after.time())
    # New records appear for 2 days or more after the start.
    later = now + timedelta(days=1.9)
    newest = max(
        mock_es._value_ms(d["_source"]["@timestamp"])
        for d in history.whole("", {"match_all": {}}, later)
    )
    assert newest >= mock_es._dt_ms(later) - 3 * HOUR_MS


def test_a_silent_span_of_the_sample_data_hides_its_records(tmp_path):
    anchor = _anchor()
    path = _write_file(tmp_path / "h.db", _history_docs(anchor), anchor)
    now = datetime.now(UTC)
    span = {
        "start": (now - timedelta(days=3)).isoformat(),
        "end": (now - timedelta(days=2)).isoformat(),
    }
    query = {"bool": {"filter": [_range(gte=span["start"], lt=span["end"])]}}

    assert list(demo_grid.History(path).whole("", query, now))
    silent = demo_grid.History(path, silent=[span])
    assert not list(silent.whole("", query, now))
    assert list(silent.whole("", {"match_all": {}}, now))


def test_a_write_to_a_history_record_shows_in_its_own_view_only(ask, views):
    find = {"query": {"term": {"_id": "history-0008"}}}
    path = "/logs-suricata.alert-default/_doc/history-0008"
    assert _ack(ask, views[0], {"soc_id": "history-0008"}, escalate=True)[1]["updatedCount"] == 1
    assert _ack(ask, views[0], {"soc_id": "history-0008"})[1]["unchangedCount"] == 1

    hits = ask("POST", "/logs-*/_search", find, view=views[0])[1]["hits"]
    assert hits["total"]["value"] == 1
    assert hits["hits"][0]["_source"]["event"]["acknowledged"] is True
    assert hits["hits"][0]["_source"]["message"] == "record 8"
    assert ask("GET", path, view=views[0])[1]["_source"]["event"]["escalated"] is True
    flagged = {"query": {"bool": {"filter": [{"term": {"event.escalated": True}}]}}}
    assert ask("POST", "/logs-*/_search", flagged, view=views[0])[1]["hits"]["total"]["value"] == 1
    for view in (views[1], None):
        assert ask("GET", path, view=view)[1]["_source"]["event"]["acknowledged"] is False
        assert ask("POST", "/logs-*/_search", flagged, view=view)[1]["hits"]["total"]["value"] == 0


def test_a_group_acknowledge_reaches_the_records_of_the_history(ask, views):
    status, body = _ack(ask, views[0], {"rule.name": "TEST history rule 0"})
    assert status == 200
    assert body["updatedCount"] > 5


def test_a_record_after_now_does_not_exist_yet(ask, views):
    last = f"history-{28 * 8 - 1:04d}"
    assert ask("GET", f"/logs-zeek.conn-default/_doc/{last}")[0] == 404
    assert _ack(ask, views[0], {"soc_id": last})[0] == 400


def test_a_search_for_alerts_reads_no_flow(history_file, monkeypatch):
    history = demo_grid.History(history_file)
    parsed: list[str] = []
    whole = history._source
    monkeypatch.setattr(history, "_source", lambda ts, body: parsed.append(body) or whole(ts, body))
    query = {"bool": {"must": [ANY_ALERT], "filter": [_range(gte="now-30d")]}}

    found = list(history.whole("logs-*", query, datetime.now(UTC)))

    assert found
    assert len(parsed) == len(found)
    parsed.clear()
    host = {"bool": {"filter": [{"term": {"destination.ip": "198.51.100.2"}}]}}
    assert len(list(history.whole("logs-*", host, datetime.now(UTC)))) == len(parsed) > 0


MISSES = {"query": {"match": {"message": "no such text"}}}  # it reads each record


@pytest.mark.parametrize("body", [{"query": {"match_all": {}}}, MISSES])
def test_one_large_search_at_a_time_reads_the_history(history_file, monkeypatch, body):
    monkeypatch.setattr(demo_grid, "_FREE_ROWS", 10)
    history = demo_grid.History(history_file)
    done = threading.Event()

    def second() -> None:
        with history.search("", body, frozenset()) as records:
            list(records)
        done.set()

    with history.search("", {"query": {"match_all": {}}}, frozenset()) as records:
        for _ in range(20):
            next(records)
        thread = threading.Thread(target=second)
        thread.start()
        assert not done.wait(0.3)
        # A small search does not wait.
        small = {"ids": {"values": [HISTORY_ALERT]}}
        assert len(list(history.whole("", small, datetime.now(UTC)))) == 1
    assert done.wait(10)
    thread.join()
    assert not history._big.locked()


def test_a_large_search_does_not_wait_without_end(server, ask, views, monkeypatch):
    monkeypatch.setattr(demo_grid, "_FREE_ROWS", 10)
    monkeypatch.setattr(demo_grid, "_WAIT_S", 0.1)
    ack_all = ({"rule.name": "TEST history rule 0"}, {"rule.name": "TEST history rule 1"})
    with server.sample.history._big:
        status, answer = ask("POST", "/logs-*/_search", MISSES)
        assert (status, answer["error"]["type"]) == (429, "demo_grid_busy")
        assert _ack(ask, views[0], ack_all[0])[0] == 429
    assert ask("POST", "/logs-*/_search", MISSES)[0] == 200
    # A write that stops at a limit frees the turn too.
    with monkeypatch.context() as patch:
        patch.setattr(limits, "GRID_VIEW_DOCUMENTS", 12)
        assert _ack(ask, views[0], ack_all[0])[1]["error"]["type"] == "demo_view_limit"
    assert not server.sample.history._big.locked()
    assert _ack(ask, views[0], ack_all[1])[0] == 200


def test_the_history_file_does_not_change(ask, views, history_file):
    before = history_file.read_bytes()
    _ack(ask, views[0], {"rule.name": "TEST history rule 0"})
    _all(ask, views[0])
    assert history_file.read_bytes() == before
    assert [p.name for p in history_file.parent.glob("history.db*")] == ["history.db"]


def test_the_index_of_a_history_file_is_the_same_each_time(tmp_path):
    anchor = datetime(2026, 11, 1, tzinfo=UTC)
    docs = _history_docs(anchor)
    first = _write_file(tmp_path / "a.db", docs, anchor).read_bytes()
    assert _write_file(tmp_path / "b.db", docs, anchor).read_bytes() == first


# ---------------------------------------------------------------------------
# The program
# ---------------------------------------------------------------------------


def _env(flag: str | None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "SOC_AI_DEMO"}
    return env if flag is None else {**env, "SOC_AI_DEMO": flag}


def _run(*args: Any, flag: str | None = "true") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PROGRAM), *map(str, args)],
        capture_output=True,
        text=True,
        timeout=60,
        env=_env(flag),
        check=False,
    )


FIXTURES = REPO / "soc_ai" / "demo" / "fixtures.json"


@pytest.mark.parametrize("flag", [None, "", "false", "0"])
def test_the_grid_refuses_to_start_without_the_demo_flag(flag):
    done = _run("--port", 0, "--fixtures", FIXTURES, flag=flag)
    assert done.returncode == 2
    assert "SOC_AI_DEMO is off" in done.stderr


@pytest.mark.parametrize(
    "option", ["--bind=0.0.0.0", "--testbed", "--degraded-control", "--stall-seconds=1"]
)
def test_the_grid_has_no_option_for_an_address_or_a_test_control(option):
    done = _run("--port", 0, "--fixtures", FIXTURES, option)
    assert done.returncode == 2
    assert "unrecognized arguments" in done.stderr


def test_the_grid_refuses_a_history_file_that_it_cannot_read(tmp_path):
    anchor = _anchor()
    old = _write_file(tmp_path / "old.db", _history_docs(anchor), anchor, form="0")
    bare = _write_file(tmp_path / "bare.db", _history_docs(anchor), anchor)
    with closing(sqlite3.connect(bare)) as db:
        db.executescript("DROP TABLE grid_doc; DROP TABLE grid_shape;")
    text = tmp_path / "text.db"
    text.write_text("no database")
    for path in (old, bare, text, tmp_path / "missing.db"):
        done = _run("--port", 0, "--fixtures", FIXTURES, "--history", path)
        assert done.returncode == 2, path
        assert "is not usable" in done.stderr


def test_the_program_serves_the_sample_data_on_loopback_only(history_file):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with closing(sqlite3.connect(history_file)) as db:
        db.executescript("DROP TABLE grid_doc; DROP TABLE grid_shape;")
    assert "indexed 224 record(s)" in _run("--index-history", history_file, flag=None).stdout
    args = ["--port", str(port), "--fixtures", str(FIXTURES), "--history", str(history_file)]
    process = subprocess.Popen(
        [sys.executable, str(PROGRAM), *args], env=_env("true"), stdout=subprocess.DEVNULL
    )
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                assert _ask(port, "GET", "/")[1]["cluster_name"] == "demo-grid"
                break
            except OSError:
                assert process.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.1)
        body = {"query": {"bool": {"filter": [{"term": {"tags": "alert"}}]}}, "size": 0}
        body["track_total_hits"] = True
        assert _ask(port, "POST", "/logs-*/_search", body)[1]["hits"]["total"]["value"] > 100
        assert _ask(port, "GET", "/__writes")[0] == 404
        rows = Path("/proc/net/tcp").read_text().splitlines()[1:]
        bound = [r.split()[1] for r in rows if r.split()[3] == "0A"]
        assert [a for a in bound if a.endswith(f":{port:04X}")] == [f"0100007F:{port:04X}"]
    finally:
        process.terminate()
        process.wait(timeout=10)
