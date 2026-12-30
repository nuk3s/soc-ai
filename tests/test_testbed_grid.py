"""Tests for the testbed mode of scripts/demo/mock_es.py (``--testbed``).

The clients are those of soc-ai: the Kratos login, the write tools, the search
client and the audit logger. A form that soc-ai does not send, or an answer that
it cannot read, fails here. The public demo serves the same file, so the last
tests hold that no demo start line passes the flag and that the file without
the flag answers as before.
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from scripts.demo import mock_es
from soc_ai.audit.logger import AuditLogger
from soc_ai.audit.verify import verify_audit_chain
from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.so_client.auth import GENERIC_400_TEXT, KratosAuth
from soc_ai.so_client.elastic import ElasticClient, GridPartialResultsError
from soc_ai.so_client.paging import read_pages
from soc_ai.tools.ack_alert import ack_alert
from soc_ai.tools.add_case_comment import add_case_comment
from soc_ai.tools.escalate_to_case import escalate_to_case
from soc_ai.tools.query_cases import query_cases
from soc_ai.tools.query_events import query_events_oql
from soc_ai.webui.case_links import case_ids_for_alerts, case_url

from tests.ports import port_block
from tests.testbed_guard import guard_process
from tests.testbed_server import serve_in_thread

REPO = Path(__file__).resolve().parent.parent
MOCK = REPO / "scripts" / "demo" / "mock_es.py"
ALERTS = [f"testbed-alert-{n:02d}" for n in range(12)]


def _alert(doc_id: str, hours: float = 1.0) -> dict:
    when = datetime.now(UTC) - timedelta(hours=hours)
    return {
        "_index": "logs-suricata.alert-default",
        "_id": doc_id,
        "_source": {
            "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "tags": ["alert"],
            "event": {"kind": "alert", "acknowledged": False, "escalated": False},
            "rule": {"name": "TEST rule"},
        },
    }


@contextmanager
def _serving(handler: type) -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    serve_in_thread(server)
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        mock_es.set_degrade_state("healthy")
        server.shutdown()
        server.server_close()


@pytest.fixture
def grid(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    docs = [_alert(doc_id, hours=1 + n / 10) for n, doc_id in enumerate(ALERTS)]
    for n, doc in enumerate(docs):
        doc["_source"]["host"] = {"name": f"host-{n % 4}"}
    memory = mock_es.WriteMemory(mock_es.FixtureGrid(docs=docs, version=2, shifted=True))
    monkeypatch.setattr(mock_es, "MEMORY", memory)
    monkeypatch.setattr(mock_es, "CONTROL_ENABLED", True)
    monkeypatch.setattr(mock_es, "STALL_SECONDS", 1.0)
    with _serving(mock_es.TestbedHandler) as base:
        yield base


@pytest.fixture
def settings(grid: str, settings_kratos: Settings) -> Settings:
    return settings_kratos.model_copy(
        update={"so_host": grid, "es_hosts": [grid], "es_request_timeout_s": 5}
    )


@pytest.fixture
async def elastic(settings: Settings) -> Any:
    client = ElasticClient(settings)
    yield client
    await client.aclose()


@pytest.fixture
async def auth(settings: Settings) -> Any:
    client = KratosAuth(settings)
    yield client
    await client.aclose()


# What a signed-in client sends with each write of the Security Onion API.
SIGNED_IN = {
    "Cookie": f"ory_kratos_session={mock_es.SESSION}",
    "X-Srv-Token": mock_es.SRV_TOKEN,
}


def _call(
    url: str, body: Any = None, method: str | None = None, signed: dict[str, str] | None = None
) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode()
    headers = {
        "Content-Type": "application/json",
        **(SIGNED_IN if signed is None else signed),
    }
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as err:
        status, raw = err.code, err.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode()


def _writes(base: str) -> list[dict]:
    status, body = _call(f"{base}/__writes")
    assert status == 200
    assert body["count"] == len(body["writes"])
    return body["writes"]


def _time_of(base: str, doc_id: str) -> str:
    _, body = _call(f"{base}/logs-*/_search", {"query": {"ids": {"values": [doc_id]}}})
    return body["hits"]["hits"][0]["_source"]["@timestamp"]


async def _open_alerts(elastic: ElasticClient, **options: Any) -> set[str]:
    query = {"bool": {"must_not": [{"term": {"event.acknowledged": True}}]}}
    found = await elastic.search("logs-*", query, size=100, **options)
    return {hit["_id"] for hit in found.hits}


# -- the memory of writes ---------------------------------------------------------


async def test_an_acknowledge_shows_in_the_alert_queries_and_in_the_counts(grid, auth, elastic):
    when = _time_of(grid, ALERTS[0])
    result = await ack_alert(ALERTS[0], alert_time=when, auth=auth)
    assert result["date_range"] == "narrow"
    assert result["raw"]["updatedCount"] == 1

    assert await _open_alerts(elastic) == set(ALERTS[1:])
    groups = await elastic.search(
        "logs-*",
        {"term": {"tags": "alert"}},
        size=0,
        aggs={
            "rules": {
                "terms": {"field": "rule.name"},
                "aggs": {"acked": {"filter": {"term": {"event.acknowledged": True}}}},
            }
        },
    )
    assert groups.aggregations is not None
    assert groups.aggregations["rules"]["buckets"][0]["acked"]["doc_count"] == 1

    (write,) = _writes(grid)
    assert write["type"] == "acknowledge"
    assert write["route"] == "POST /api/events/ack"
    assert write["ids"] == {"alert_ids": [ALERTS[0]]}
    assert write["answer"] == "sent"
    assert datetime.fromisoformat(write["time"]) <= datetime.now(UTC)


async def test_an_acknowledge_outside_its_date_range_takes_the_wide_range(grid, auth):
    old = (datetime.now(UTC) - timedelta(days=40)).isoformat()
    result = await ack_alert(ALERTS[1], alert_time=old, auth=auth)
    assert result["date_range"] == "wide"
    assert [w["type"] for w in _writes(grid)] == ["acknowledge"]


async def test_an_acknowledge_of_an_unknown_alert_is_refused_and_not_listed(grid, auth):
    with pytest.raises(SoApiError) as err:
        await ack_alert("no-such-alert", auth=auth)
    assert err.value.status_code == 400
    assert _writes(grid) == []


async def test_a_term_on_the_document_id_finds_the_document(grid, elastic, settings):
    found = await query_events_oql(
        f'_id:"{ALERTS[3]}" OR _id:"{ALERTS[4]}"', elastic=elastic, settings=settings
    )
    assert {hit["_id"] for hit in found.hits} == {ALERTS[3], ALERTS[4]}
    one = await elastic.search("logs-*", {"terms": {"_id": [ALERTS[5].upper(), ALERTS[6]]}})
    assert [hit["_id"] for hit in one.hits] == [ALERTS[6]]


async def test_the_case_link_of_the_console_opens_a_page(grid, auth, settings):
    """A browser asks for HTML. The Elasticsearch client of soc-ai gets the usual answer."""
    result = await escalate_to_case(ALERTS[2], "A test case", "The description", auth=auth)
    link = case_url(settings, result["case_id"])
    assert link.startswith(f"{grid}/#/case/")
    async with httpx.AsyncClient() as browser:
        page = await browser.get(link, headers={"Accept": "text/html,*/*;q=0.8"})
        plain = await browser.get(f"{grid}/")
    assert page.headers["Content-Type"] == "text/html; charset=utf-8"
    for route in ("/api/case/", "/api/case/events?id=", "/api/case/comments?id="):
        assert f'"{route}"' in page.text
    assert "innerHTML" not in page.text
    assert plain.json()["version"] == mock_es.ES_INFO["version"]


async def test_a_case_holds_its_alert_and_its_comment(grid, auth, elastic, settings):
    result = await escalate_to_case(ALERTS[2], "A test case", "The description", auth=auth)
    assert result["alert_linked"] is True
    assert result["marked_escalated"] is True
    case_id = result["case_id"]
    await add_case_comment(case_id, "The first comment", auth=auth)

    (case,) = await query_cases("test case", elastic=elastic, settings=settings)
    assert (case.id, case.title, case.status) == (case_id, "A test case", "new")
    assert len(await query_cases("*", elastic=elastic, settings=settings)) == 1
    links = await case_ids_for_alerts(elastic, settings, [ALERTS[2], ALERTS[3]])
    assert links == {ALERTS[2]: case_id}

    _, stored = _call(f"{grid}/api/case/{case_id}")
    assert stored["title"] == "A test case"
    _, comments = _call(f"{grid}/api/case/comments?id={case_id}")
    assert [c["description"] for c in comments] == ["The first comment"]
    _, events = _call(f"{grid}/api/case/events?id={case_id}")
    assert [e["fields"]["soc_id"] for e in events] == [ALERTS[2]]

    alert = await elastic.search("logs-*", {"ids": {"values": [ALERTS[2]]}})
    assert alert.hits[0]["_source"]["event"]["escalated"] is True
    assert alert.hits[0]["_source"]["event"]["acknowledged"] is True
    writes = _writes(grid)
    assert [w["type"] for w in writes] == ["case", "case_event", "escalate", "comment"]
    assert [w["n"] for w in writes] == [1, 2, 3, 4]
    assert writes[3]["ids"]["case_id"] == case_id


async def test_the_profile_pages_read_each_key_one_time(grid, elastic):
    """The host profiles read the network in pages of a composite aggregation."""
    pages = await read_pages(
        elastic,
        "logs-*",
        {"match_all": {}},
        name="alerts",
        field="host.name",
        aggs={"rules": {"terms": {"field": "rule.name"}}},
        page_size=2,
        ceiling=10,
    )

    assert [(b["key"], b["doc_count"]) for b in pages.buckets] == [
        ("host-0", 3),
        ("host-1", 3),
        ("host-2", 3),
        ("host-3", 3),
    ]
    assert pages.buckets[0]["rules"]["buckets"][0]["doc_count"] == 3
    assert pages.capped is False


@pytest.mark.parametrize(
    "query",
    [
        {"term": {"host.name": "host-1"}},
        {"term": {"host.name": {"value": "HOST-1", "case_insensitive": True}}},
        {"terms": {"host.name": ["host-1", "host-3", "host-9"]}},
        {"term": {"source.ip": "192.0.2.0/29"}},
        {"term": {"source.ip": "192.0.2.3"}},
        {"term": {"host.name": "no-such-host"}},
        {
            "bool": {
                "must": [{"exists": {"field": "rule"}}],
                "filter": {"term": {"host.name": "host-2"}},
            }
        },
        {
            "bool": {
                "should": [{"term": {"source.ip": "192.0.2.3"}}, {"term": {"host.name": "host-0"}}]
            }
        },
        {"bool": {"should": [{"term": {"host.name": "host-0"}}, {"exists": {"field": "rule"}}]}},
        {
            "bool": {
                "should": [{"term": {"host.name": "host-0"}}, {"term": {"source.ip": "192.0.2.4"}}],
                "minimum_should_match": 2,
            }
        },
        {
            "bool": {
                "filter": [{"term": {"tags": "alert"}}],
                "should": [{"term": {"host.name": "host-0"}}],
            }
        },
        {"bool": {"must_not": [{"term": {"host.name": "host-0"}}]}},
    ],
)
def test_the_term_index_leaves_out_no_match(query):
    docs = [_alert(doc_id, hours=1 + n / 10) for n, doc_id in enumerate(ALERTS)]
    for n, doc in enumerate(docs):
        doc["_source"] |= {"host": {"name": f"host-{n % 4}"}, "source": {"ip": f"192.0.2.{n}"}}
    body = {"query": query, "size": 50}
    memory = mock_es.WriteMemory(mock_es.FixtureGrid(docs=docs, version=2, shifted=True))

    found = memory.search("logs-*", body)["hits"]

    assert found == mock_es.search_docs(body, docs)["hits"]


def test_a_composite_page_past_the_last_key_is_empty(grid):
    source = {"k": {"terms": {"field": "host.name"}}}
    composite = {"size": 5, "sources": [source], "after": {"k": "host-3"}}
    body = {"size": 0, "aggs": {"p": {"composite": composite}}}

    _, answer = _call(f"{grid}/logs-*/_search", body)

    assert answer["aggregations"]["p"] == {"buckets": []}


async def test_an_attach_of_an_unknown_alert_counts_zero(grid, auth):
    result = await escalate_to_case("no-such-alert", "A test case", "Text", auth=auth)
    assert result["case_created"] is True
    assert result["alert_linked"] is False
    assert [w["type"] for w in _writes(grid)] == ["case"]


async def test_a_case_write_that_security_onion_refuses_is_not_stored(grid, auth):
    with pytest.raises(SoApiError):
        await add_case_comment("no-such-case", "Text", auth=auth)
    status, text = _call(f"{grid}/api/case/", {"title": "x" * 101, "description": "y"})
    assert (status, text) == (400, "title is too long (101/100)")
    assert _writes(grid) == []


async def test_the_audit_chain_survives_a_restart_and_verifies(grid, elastic, settings):
    for n in range(3):
        await AuditLogger(settings, elastic).log_kind("s1", "tool_call", {"n": n}, mutating=True)

    alias = settings.audit_index_alias
    found = await elastic.search(f"{alias}-*", {"match_all": {}}, sort=[{"seq": "asc"}])
    assert [hit["_source"]["seq"] for hit in found.hits] == [0, 1, 2]
    # A page of one record needs the search_after cursor of the mock.
    result = await verify_audit_chain(elastic, alias, page_size=1)
    assert result.ok is True
    assert result.records_verified == 3

    audits = [w for w in _writes(grid) if w["type"] == "audit"]
    assert [w["ids"]["id"] for w in audits] == ["seq-0", "seq-1", "seq-2"]
    assert {w["ids"]["kind"] for w in audits} == {"tool_call"}
    # The alerts and the audit records stay in their own indices.
    assert await _open_alerts(elastic) == set(ALERTS)


def test_a_second_create_of_an_audit_record_conflicts(grid):
    url = f"{grid}/soc-ai-audit-2026.12/_doc/seq-0?op_type=create"
    assert _call(url, {"seq": 0}, "PUT")[0] == 201
    status, body = _call(url, {"seq": 0}, "PUT")
    assert (status, body["error"]["type"]) == (409, "version_conflict_engine_exception")
    status, body = _call(f"{grid}/soc-ai-audit-2026.12", {}, "PUT")
    assert (status, body["error"]["type"]) == (400, "resource_already_exists_exception")
    _, body = _call(f"{grid}/_resolve/index/soc-ai-audit-*")
    assert [i["name"] for i in body["indices"]] == ["soc-ai-audit-2026.12"]
    assert _call(f"{grid}/soc-ai-audit-2026.12", method="HEAD")[0] == 200
    assert _call(f"{grid}/soc-ai-audit-2027.01", method="HEAD")[0] == 404


def test_a_stored_event_document_is_read_and_deleted(grid):
    doc = _alert("x")["_source"]
    _, made = _call(f"{grid}/logs-synth-a/_doc", doc, "POST")
    doc_url = f"{grid}/logs-synth-a/_doc/{made['_id']}"
    count = {"query": {"term": {"tags": "alert"}}}
    assert _call(f"{grid}/logs-*/_count", count)[1]["count"] == len(ALERTS) + 1
    assert _call(doc_url)[1]["found"] is True
    assert _call(doc_url, method="DELETE")[1]["result"] == "deleted"
    assert _call(doc_url)[0] == 404
    assert _call(f"{grid}/logs-*/_count", count)[1]["count"] == len(ALERTS)
    assert [w["type"] for w in _writes(grid)] == ["document", "delete"]


async def test_reset_clears_the_memory_and_restores_the_alerts(grid, auth, elastic, settings):
    await escalate_to_case(ALERTS[0], "A test case", "Text", auth=auth)
    status, body = _call(f"{grid}/__writes/reset", {}, "POST")
    assert (status, body) == (200, {"count": 0, "writes": []})
    assert await _open_alerts(elastic) == set(ALERTS)
    assert await query_cases("*", elastic=elastic, settings=settings) == []


def test_the_login_keeps_no_password(grid):
    secret = "changeme"
    _call(f"{grid}/auth/self-service/login?flow=x", {"password": secret}, "POST")
    assert secret not in json.dumps(_writes(grid))
    assert secret not in repr(vars(mock_es.MEMORY))


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/events/ack", {"eventFilter": {"soc_id": ALERTS[0]}, "acknowledge": True}),
        ("/api/case/", {"title": "A", "description": "B"}),
        ("/api/case/events", {"caseId": "x", "fields": {"soc_id": ALERTS[0]}}),
        ("/api/case/comments", {"caseId": "x", "description": "B"}),
    ],
)
def test_a_security_onion_write_with_no_sign_in_is_refused(grid, path, body):
    token = {"X-Srv-Token": mock_es.SRV_TOKEN}
    cookie = {"Cookie": SIGNED_IN["Cookie"]}
    for signed in ({}, token, {**token, "Cookie": "ory_kratos_session=other"}):
        assert _call(grid + path, body, signed=signed)[0] == 401
    for signed in (cookie, {**cookie, "X-Srv-Token": "other"}):
        status, text = _call(grid + path, body, signed=signed)
        assert (status, text.startswith(GENERIC_400_TEXT)) == (400, True)
    assert _writes(grid) == []


def test_the_session_of_the_api_login_is_accepted(grid):
    signed = {"X-Session-Token": mock_es.SESSION, "X-Srv-Token": mock_es.SRV_TOKEN}
    body = {"title": "A", "description": "B"}
    assert _call(f"{grid}/api/case/", body, signed=signed)[0] == 200


async def test_soc_ai_signs_in_again_after_a_lost_session(grid, auth):
    when = _time_of(grid, ALERTS[0])
    await ack_alert(ALERTS[0], alert_time=when, auth=auth)
    auth._client.cookies.clear()
    await ack_alert(ALERTS[1], alert_time=_time_of(grid, ALERTS[1]), auth=auth)
    assert [w["type"] for w in _writes(grid)] == ["acknowledge", "acknowledge"]


async def test_each_security_onion_write_of_soc_ai_is_listed_with_its_body(
    grid, settings, elastic, monkeypatch
):
    """The whole path of auth.py: the login flow, the srv-token, and then each write."""
    seen: list[tuple[str, str, str | None]] = []
    route = mock_es.TestbedHandler._route

    def spy(self: Any) -> None:
        path = self.path.partition("?")[0]
        if path.startswith(("/auth/", "/api/")):
            seen.append((self.command, path, self.headers.get("X-Srv-Token")))
        route(self)

    monkeypatch.setattr(mock_es.TestbedHandler, "_route", spy)
    auth = KratosAuth(settings)
    start = datetime.now(UTC) - timedelta(seconds=1)
    try:
        when = _time_of(grid, ALERTS[0])
        await ack_alert(ALERTS[0], alert_time=when, auth=auth)
        case_id = (await escalate_to_case(ALERTS[1], "A test case", "Text", auth=auth))["case_id"]
        await add_case_comment(case_id, "The first comment", auth=auth)
    finally:
        await auth.aclose()

    assert [row[:2] for row in seen[:3]] == [
        ("GET", "/auth/self-service/login/browser"),
        ("POST", "/auth/self-service/login"),
        ("GET", "/api/info"),
    ]
    posts = [row for row in seen if row[0] == "POST" and row[1].startswith("/api/")]
    assert {path.rstrip("/") for _, path, _ in posts} == {
        "/api/events/ack",
        "/api/case",
        "/api/case/events",
        "/api/case/comments",
    }
    assert {token for _, _, token in posts} == {"testbed-srv-token"}

    writes = {w["type"]: w for w in _writes(grid)}
    assert set(writes) == {"acknowledge", "case", "case_event", "escalate", "comment"}
    acknowledge = writes["acknowledge"]["body"]
    assert acknowledge["eventFilter"] == {"soc_id": ALERTS[0]}
    assert acknowledge["acknowledge"] is True
    assert " - " in acknowledge["dateRange"]
    assert writes["escalate"]["body"]["escalate"] is True
    assert (writes["case"]["body"]["title"], writes["case"]["body"]["description"]) == (
        "A test case",
        "Text",
    )
    assert writes["case_event"]["body"]["caseId"] == case_id
    assert writes["case_event"]["body"]["fields"] == {"soc_id": ALERTS[1]}
    assert writes["comment"]["body"]["caseId"] == case_id
    assert writes["comment"]["body"]["description"] == "The first comment"
    for write in writes.values():
        assert start <= datetime.fromisoformat(write["time"]) <= datetime.now(UTC)

    # The later reads: the alerts, a count, and the flags.
    count = {"query": {"bool": {"must_not": [{"term": {"event.acknowledged": True}}]}}}
    assert _call(f"{grid}/logs-*/_count", count)[1]["count"] == len(ALERTS) - 2
    escalated = await elastic.search("logs-*", {"term": {"event.escalated": True}})
    assert [hit["_id"] for hit in escalated.hits] == [ALERTS[1]]


async def test_an_audit_record_is_listed_with_its_body(grid, elastic, settings):
    await AuditLogger(settings, elastic).log_kind("s1", "tool_call", {"n": 7}, mutating=True)

    (audit,) = [w for w in _writes(grid) if w["type"] == "audit"]
    found = await elastic.search(f"{settings.audit_index_alias}-*", {"match_all": {}})
    assert [hit["_source"] for hit in found.hits] == [audit["body"]]
    assert audit["body"]["kind"] == "tool_call"
    assert '"n": 7' in json.dumps(audit["body"])


def test_each_elasticsearch_write_is_listed_with_its_body(grid):
    calls = [
        ("PUT", "/logs-synth-a", {"settings": {"number_of_replicas": 0}}),
        ("PUT", "/_index_template/audit", {"index_patterns": ["soc-ai-audit-*"]}),
        ("PUT", "/logs-synth-a/_doc/x", {"message": "text"}),
        ("POST", "/logs-synth-a/_delete_by_query", {"query": {"term": {"message": "text"}}}),
    ]
    for method, path, body in calls:
        assert _call(grid + path, body, method)[0] in (200, 201)
    assert [w["body"] for w in _writes(grid)] == [body for _, _, body in calls]


# -- the two faults ---------------------------------------------------------------


async def test_remote_skipped_has_the_shape_that_soc_ai_reads(
    grid, auth, elastic, settings, caplog
):
    await escalate_to_case(ALERTS[0], "A test case", "Text", auth=auth)
    everything = await elastic.search("*:logs-*", {"term": {"tags": "alert"}}, size=100)
    status, _ = _call(f"{grid}/__degrade/remote-skipped", {}, "POST")
    assert status == 200

    # An ordinary read gets the hits of the cluster that answered, and logs a warning.
    with caplog.at_level(logging.WARNING, logger="soc_ai.so_client.elastic"):
        partial = await elastic.search("*:logs-*", {"term": {"tags": "alert"}}, size=100)
    assert 0 < partial.total < everything.total == len(ALERTS)
    assert "sensor-b skipped" in caplog.text
    # A read that needs the whole grid refuses the answer.
    with pytest.raises(GridPartialResultsError, match=r"1 of 2 clusters.*sensor-b skipped"):
        await elastic.search("*:logs-*", {"term": {"tags": "alert"}}, require_complete=True)
    _, raw = _call(f"{grid}/*:logs-*/_search", {"query": {"term": {"tags": "alert"}}})
    assert raw["timed_out"] is False
    assert raw["_shards"]["failed"] == 0
    assert raw["_clusters"]["skipped"] == 1
    # The cases are on the local cluster.
    assert await case_ids_for_alerts(elastic, settings, [ALERTS[0]])
    # The next state restores the whole grid.
    _call(f"{grid}/__degrade/healthy", {}, "POST")
    assert (await elastic.search("*:logs-*", {"term": {"tags": "alert"}})).total == len(ALERTS)


async def test_write_lost_lands_and_gives_no_answer(grid, auth, elastic, settings):
    await auth.request("GET", "/api/info")
    _call(f"{grid}/__degrade/write-lost", {}, "POST")
    auth._client.timeout = httpx.Timeout(0.3)
    with pytest.raises(httpx.ReadTimeout):
        await ack_alert(ALERTS[4], auth=auth)

    assert ALERTS[4] not in await _open_alerts(elastic)
    (write,) = _writes(grid)
    assert (write["type"], write["answer"]) == ("acknowledge", "lost")
    # The audit record of the write gets its answer, or no write goes out.
    await AuditLogger(settings, elastic).log_kind("s1", "tool_call", {}, mutating=True)
    assert _writes(grid)[-1]["answer"] == "sent"


def test_write_lost_closes_the_connection_after_the_stall_time(grid):
    _call(f"{grid}/__degrade/write-lost", {}, "POST")
    start = time.monotonic()
    with pytest.raises(OSError):  # a reset or a closed connection
        _call(f"{grid}/api/case/", {"title": "A", "description": "B"})
    assert time.monotonic() - start >= 0.9
    assert [w["type"] for w in _writes(grid)] == ["case"]


# -- the file without the flag ----------------------------------------------------


@pytest.fixture
def free_port() -> Iterator[int]:
    with port_block() as port:
        yield port


@contextmanager
def _process(*flags: str) -> Iterator[str]:
    with port_block() as port:
        proc = subprocess.Popen(
            [sys.executable, str(MOCK), "--port", str(port), *flags],
            stdout=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if k != "SOC_AI_DEMO"},
        )
        guard_process(proc.pid)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(100):
                try:
                    _call(f"{base}/")
                    break
                except OSError:
                    time.sleep(0.1)
            yield base
        finally:
            proc.terminate()
            proc.wait(timeout=10)


WRITES = [
    ("POST", "/api/events/ack", {"eventFilter": {"soc_id": "demo-ev-emotet-01"}}),
    ("POST", "/api/case/", {"title": "A", "description": "B"}),
    ("PUT", "/soc-ai-audit-2026.12/_doc/seq-0?op_type=create", {"seq": 0}),
    ("GET", "/__writes", None),
    ("POST", "/__writes/reset", {}),
]


def test_without_the_flag_each_write_answers_as_before():
    """The literals are the answers of the file before the flag existed."""
    plain = {"acknowledged": True}
    created = {"result": "created", "_id": "demo", "_index": "demo"}
    before = [plain, plain, created, plain, plain]
    with _process() as base:
        assert [_call(base + path, body, m) for m, path, body in WRITES] == [
            (200, answer) for answer in before
        ]
        assert _call(f"{base}/__degrade/down", {}, "POST") == (200, plain)
        assert _call(f"{base}/__degrade") == (200, plain)
        assert _call(f"{base}/logs-a/_doc/1", method="DELETE")[0] == 501
    with _process("--testbed") as base:
        answers = [_call(base + path, body, m) for m, path, body in WRITES]
        assert all(got != (200, old) for got, old in zip(answers, before, strict=True))
        assert _call(f"{base}/__degrade")[1]["state"] == "healthy"


def test_without_the_flag_a_composite_answers_as_before():
    composite = {"size": 5, "sources": [{"k": {"terms": {"field": "rule.name"}}}]}
    body = {"size": 0, "aggs": {"p": {"composite": composite}}}
    assert mock_es.search_docs(body, [_alert("a")])["aggregations"] == {"p": {}}


def test_the_two_faults_need_the_flag():
    known = ["healthy", "down", "half-read", "saturated", "stalled"]
    with _process("--degraded-control") as base:
        for state in ("remote-skipped", "write-lost"):
            status, body = _call(f"{base}/__degrade/{state}", {}, "POST")
            assert (status, body) == (400, {"error": "unknown state", "known": known})
        assert _call(f"{base}/__degrade/half-read", {}, "POST")[1]["state"] == "half-read"
        assert _call(f"{base}/logs-*/_search", {})[1] == mock_es.half_read_response()


@pytest.mark.parametrize("address", ["0.0.0.0", "::", "192.0.2.10", "localhost"])
@pytest.mark.parametrize("flags", [["--testbed"], []])
def test_each_other_bind_address_is_refused(address, flags, free_port):
    command = [sys.executable, str(MOCK), "--port", str(free_port), "--bind", address, *flags]
    done = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
    assert done.returncode == 2
    assert "binds to 127.0.0.1 only" in done.stderr


@pytest.mark.parametrize("flags", [["--testbed"], []])
def test_the_listener_answers_on_127_0_0_1_only(flags):
    """A listener on 0.0.0.0 would also answer on 127.0.0.2, a second local address."""
    with _process(*flags) as base:
        port = int(base.rsplit(":", 1)[1])
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.2", port), timeout=5).close()


@pytest.mark.parametrize("word", ["1", "true", "t", "yes", "y", "on", "Y", "T"])
def test_the_flag_is_refused_in_the_public_demo(word, free_port):
    """Each word that the app reads as true refuses the flag."""
    done = subprocess.run(
        [sys.executable, str(MOCK), "--port", str(free_port), "--testbed"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        env={**os.environ, "SOC_AI_DEMO": word},
    )
    assert done.returncode == 2
    assert "SOC_AI_DEMO is on" in done.stderr


@pytest.mark.parametrize("flag", ["--test", "--testb", "--testbe"])
def test_a_short_form_of_the_flag_is_refused(flag, free_port):
    """The next test looks for the full name, so no short form may start the mode."""
    command = [sys.executable, str(MOCK), "--port", str(free_port), flag]
    done = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
    assert done.returncode == 2
    assert f"unrecognized arguments: {flag}" in done.stderr


def test_no_demo_start_line_passes_the_flag():
    files = [
        "Dockerfile",
        "docker-compose.demo.yml",
        "render.yaml",
        "docker/demo-entrypoint.sh",  # the three files start the mock through this script
    ]
    texts = {name: (REPO / name).read_text() for name in files}
    assert "demo-entrypoint.sh" in texts["docker-compose.demo.yml"]
    assert "demo-entrypoint.sh" in texts["render.yaml"]
    assert re.search(r"mock_es\.py --port 9200", texts["docker/demo-entrypoint.sh"])
    assert all("--testbed" not in text for text in texts.values())
    # The history stage of the Dockerfile takes the generator of the harness, and the
    # image gets its output only. tests/test_image_layout.py holds that list of files.
    head, found, runtime = texts["Dockerfile"].partition(" AS runtime\n")
    assert found and " AS runtime" not in runtime
    assert re.findall(r"scripts/testbed\S*", head) == [
        "scripts/testbed/seed_history.py",
        "scripts/testbed/",
    ]
    texts["Dockerfile"] = runtime
    for name, text in texts.items():
        assert "scripts/testbed" not in text, f"{name} ships a testbed tool"
        for tool in ("mock_llm", "local_app", "--degraded-control", "--no-offline"):
            assert tool not in text, f"{name} names {tool}"
