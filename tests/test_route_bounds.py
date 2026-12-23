"""No route answers 500 for a number or a time out of range in its address.

Review 2026-12-12, finding 7. The store is SQLite, and its INTEGER is a
signed 64-bit number. The sqlite3 driver raises OverflowError on a larger
Python int, so ``GET /investigations?offset=99999999999999999999`` answered
500. The measurement on the range found 26 writes with an integer id in the
path that answered 500. The local measurement on the code before the fix
found 33 such writes. A time query parameter had the same defect:
``GET /threats?until=0001-01-01T00:00:00Z`` subtracted 24 hours from the
first day of the calendar and answered 500.

The tests read the routes from the app, so a route added later is in them.
Every integer path or query parameter gets a number past each end of the
64-bit range, and every time query parameter gets a time before 1970 or
after the end of the calendar in UTC. Each must answer 422 from the
validation of the parameter. Every other parameter and the body get a valid
value, and a control request with an in-range value proves it: the control
reaches the route, so the request with the extreme value reaches the route
too on a server without the bounds. The ids name no row, so the writes
change nothing.

A bound of a time window gets the times a second time, with a valid time in
the other bounds of the window. A route that reads a window needs all its
bounds, and a probe of one bound alone did not reach that code. The times
include each end of the calendar without an offset, which the alert routes
read in the default so_timezone (review 2026-12-12, round 4).
"""

from __future__ import annotations

import logging
import types
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Any, Literal, Union, get_args, get_origin
from unittest.mock import AsyncMock, patch
from urllib.parse import quote

import pytest
from fastapi import APIRouter, Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr
from soc_ai.api.bounds import TIME_HINT
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import InvestigationEvent
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.conftest_security import _mock_grid_search

_ADMIN_PW = "route-bounds-admin-pw-7c1d"

# Past each end of the 64-bit range, and a number of more digits than int()
# reads from a text: the bound refuses them.
_INT_OUT = ("99999999999999999999", "-99999999999999999999", "9" * 5000)
# An in-range number with more than 4300 digits of zeros in front. Pydantic
# reads it, but int() refuses a text of that length (review 2026-12-12,
# round 3).
_PADDED_INT4 = "0" * 5000 + str(2**31)
# The two ends of the range, and the first numbers past each end of the
# 32-bit range: the route answers, and never with a 500. On the PostgreSQL
# store an id column is a 32-bit INTEGER, and the driver refuses to bind a
# larger number.
_INT_EDGES = (str(2**63 - 1), str(-(2**63)), str(2**31), str(-(2**31) - 1), _PADDED_INT4)
# Before 1970, or after the end of the calendar once the offset is applied.
_TIME_OUT = (
    "0001-01-01T00:00:00Z",
    "0001-01-01T00:00:00+05:00",
    "9999-12-31T23:59:59-05:00",
)
# The two ends of the accepted window.
_TIME_EDGES = ("9999-12-31T23:59:59Z", "1970-01-01T00:00:00Z")
# The ends of the calendar without an offset. The alert routes read such a
# time in so_timezone. The default zone is west of UTC, so the last hours of
# the calendar pass its end once the route makes them UTC. The route
# answered 500 (review 2026-12-12, round 4).
_TIME_NAIVE = ("0001-01-01T00:00:00", "9999-12-31T23:59:59")
# The names of the bounds of a time window. A route that reads a window needs
# all its bounds. A probe of one bound sends a valid time in the other bounds
# of the route. A probe of one bound alone stopped at "send both", so it never
# reached the code that reads the window (review 2026-12-12, round 4).
_WINDOW_BOUNDS = frozenset({"from", "from_", "to", "since", "until", "started_at", "ended_at"})
# The window probes that answered 500 before round 4. The introspection must
# find each one.
_WINDOW_MEASURED = {
    "GET /api/v1/alerts/empty-reason query:from",
    "GET /api/v1/alerts/empty-reason query:to",
    "POST /api/v1/alerts/ack-group body:from_",
    "POST /api/v1/alerts/escalate-group body:to",
}
# An in-range id that names no row, and an ordinary time.
_INT_CONTROL = "987654321"
_TIME_CONTROL = "2026-12-01T00:00:00Z"
_ORIGIN = {"Origin": "http://testserver"}
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# The requests that answered 500 on the range. The introspection must find
# each one, so a change to it cannot drop them without a failure.
_MEASURED = {
    "GET /api/v1/investigations query:offset",
    "GET /api/v1/investigations query:authorization",
    "GET /api/v1/investigations query:campaign",
    "GET /api/v1/dossiers query:offset",
    "GET /api/v1/threats query:until",
    "POST /api/v1/campaigns/{campaign_id}/acknowledge path:campaign_id",
    "POST /api/v1/hunts/leads/{lead_id}/promote path:lead_id",
    "POST /api/v1/config/users/{user_id}/toggle-disabled path:user_id",
    "DELETE /api/v1/runbooks/{runbook_id} path:runbook_id",
}


def _base_type(annotation: Any) -> Any:
    """The type under ``Annotated`` and ``| None``."""
    while True:
        origin = get_origin(annotation)
        if origin is Annotated:
            annotation = get_args(annotation)[0]
        elif origin is Union or origin is types.UnionType:
            rest = [a for a in get_args(annotation) if a is not type(None)]
            if len(rest) != 1:
                return annotation
            annotation = rest[0]
        else:
            return annotation


def _kind(param: Any) -> str:
    base = _base_type(param.field_info.annotation)
    if get_origin(base) is list:
        # A list parameter repeats in the query, as ?ip=a&ip=b. Its kind is
        # the kind of one item, and the probe sends one item.
        base = _base_type(get_args(base)[0]) if get_args(base) else str
    if base is int:
        return "int"
    if base is datetime:
        return "time"
    if base is str:
        return "text"
    return "other"


@dataclass(frozen=True)
class _Pair:
    """One route, one method and one parameter of the route."""

    method: str
    route: APIRoute
    where: str
    name: str
    kind: str

    @property
    def label(self) -> str:
        return f"{self.method} {self.route.path} {self.where}:{self.name}"


def _pairs(app: Any) -> list[_Pair]:
    out: list[_Pair] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        params = [("path", p) for p in route.dependant.path_params]
        params += [("query", p) for p in route.dependant.query_params]
        for where, param in params:
            kind = _kind(param)
            if kind == "other" or (kind in {"time", "text"} and where != "query"):
                continue
            for method in sorted(route.methods):
                if kind == "text" and method != "GET":
                    continue
                out.append(_Pair(method, route, where, param.alias, kind))
    return out


def _filler(param: Any) -> str:
    """A valid value for a parameter that the request does not probe."""
    base = _base_type(param.field_info.annotation)
    kind = _kind(param)
    if kind == "int":
        return _INT_CONTROL
    if kind == "time":
        return _TIME_CONTROL
    if base is bool:
        return "false"
    if get_origin(base) is Literal:
        return str(get_args(base)[0])
    return "no-such-value"


def _resolve(schema: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        schema = spec["components"]["schemas"][name]
    return schema


def _example(schema: dict[str, Any], spec: dict[str, Any], *, full: bool = False) -> Any:
    """The smallest value that the JSON schema of a body accepts.

    With ``full``, an object at the top holds every property, so a route
    that reads an optional field reaches the code that reads it.
    """
    schema = _resolve(schema, spec)
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    for key in ("anyOf", "oneOf", "allOf"):
        if key in schema:
            options = [_resolve(s, spec) for s in schema[key]]
            useful = [s for s in options if s.get("type") != "null"]
            return _example((useful or options)[0], spec)
    kind = schema.get("type")
    if kind == "object":
        props = schema.get("properties", {})
        names = list(props) if full else schema.get("required", [])
        return {name: _example(props[name], spec) for name in names}
    if kind == "array":
        return [_example(schema.get("items", {}), spec) for _ in range(schema.get("minItems", 0))]
    if kind == "string":
        if schema.get("format") == "date-time":
            return _TIME_CONTROL
        return "a readable value"[: max(schema.get("maxLength", 64), 1)]
    if kind == "integer":
        return int(schema.get("minimum", 1))
    if kind == "number":
        return float(schema.get("minimum", 1))
    if kind == "boolean":
        return False
    return None


def _body(pair: _Pair, spec: dict[str, Any]) -> Any:
    op = spec["paths"][pair.route.path_format][pair.method.lower()]
    body = op.get("requestBody")
    if body is None:
        return None
    schema = body["content"].get("application/json", {}).get("schema")
    return {} if schema is None else _example(schema, spec)


def _window_siblings(pair: _Pair) -> list[str]:
    """The other bounds of the window, when the probe names a bound of a query window."""
    if pair.where != "query" or pair.name not in _WINDOW_BOUNDS:
        return []
    return [
        p.alias
        for p in pair.route.dependant.query_params
        if p.alias in _WINDOW_BOUNDS and p.alias != pair.name
    ]


def _request(
    client: TestClient,
    pair: _Pair,
    value: str,
    spec: dict[str, Any],
    body: Any = None,
    *,
    window: bool = False,
) -> Any:
    """One probe. With ``window``, the other bounds of the window hold a valid time."""
    path = pair.route.path_format
    for param in pair.route.dependant.path_params:
        fill = value if param.alias == pair.name and pair.where == "path" else _filler(param)
        path = path.replace("{" + param.alias + "}", quote(fill, safe=""))
    siblings = _window_siblings(pair) if window else []
    query: dict[str, str] = {}
    for param in pair.route.dependant.query_params:
        if param.alias == pair.name and pair.where == "query":
            query[param.alias] = value
        elif param.alias in siblings:
            query[param.alias] = _TIME_CONTROL
        elif param.field_info.is_required():
            query[param.alias] = _filler(param)
    if body is None:
        body = _body(pair, spec)
    headers = _ORIGIN if pair.method in _MUTATING else {}
    kwargs: dict[str, Any] = {"params": query, "headers": headers}
    if body is not None:
        kwargs["json"] = body
    return client.request(pair.method, path, **kwargs)


def _body_text_pairs(app: Any, spec: dict[str, Any]) -> list[tuple[_Pair, dict[str, Any]]]:
    """Each route, method and top-level text field of a JSON body, with the body schema."""
    out: list[tuple[_Pair, dict[str, Any]]] = []
    for route in app.routes:
        if not isinstance(route, APIRoute) or route.path_format not in spec["paths"]:
            continue
        for method in sorted(route.methods):
            op = spec["paths"][route.path_format].get(method.lower(), {})
            content = op.get("requestBody", {}).get("content", {})
            schema = content.get("application/json", {}).get("schema")
            if schema is None:
                continue
            schema = _resolve(schema, spec)
            for name, raw in schema.get("properties", {}).items():
                prop = _resolve(raw, spec)
                options = [_resolve(o, spec) for o in prop.get("anyOf", [prop])]
                if any(o.get("type") == "string" and "enum" not in o for o in options):
                    out.append((_Pair(method, route, "body", name, "text"), schema))
    return out


def _body_window(pair: _Pair, schema: dict[str, Any]) -> list[str]:
    """The other bounds of the window, when the probe names a bound of a body window."""
    if pair.name not in _WINDOW_BOUNDS:
        return []
    return [b for b in schema.get("properties", {}) if b in _WINDOW_BOUNDS and b != pair.name]


def _control(pair: _Pair) -> str:
    """An in-range value: the default of the parameter, or an id that names no row."""
    if pair.kind == "time":
        return _TIME_CONTROL
    params = pair.route.dependant.path_params + pair.route.dependant.query_params
    default = next(p.field_info.default for p in params if p.alias == pair.name)
    return str(default) if isinstance(default, int) else _INT_CONTROL


def _reason(res: Any) -> str | None:
    if not res.headers.get("content-type", "").startswith("application/json"):
        return None
    detail = res.json().get("detail") if isinstance(res.json(), dict) else None
    return detail.get("reason") if isinstance(detail, dict) else None


def _reached_the_route(res: Any) -> bool:
    """False when the app refused the request before the route body ran."""
    if res.status_code in {401, 403, 405} or res.status_code >= 500:
        return False
    return not (res.status_code == 422 and _reason(res) == "bad_request")


def _refused_by_validation(res: Any) -> bool:
    return res.status_code == 422 and _reason(res) == "bad_request"


def _short(value: str) -> str:
    """A value for a failure line: a padded number has 5000 digits."""
    return value if len(value) <= 40 else f"{value[:20]}<{len(value)} chars>"


@pytest.fixture
def probe(audit_settings: Settings) -> Iterator[TestClient]:
    """An admin session. A 500 comes back as an answer, for the report.

    The admin is the bootstrap admin of the app, so the session works on the
    PostgreSQL store too. The audit harness seeds its users from a second
    event loop, and an asyncpg pool refuses a connection of another loop.

    The rate limit is off. A test sends more than 1200 requests, and the
    limit answered 429 to each request past that count in the same minute.
    A 429 is not a 500, so those probes passed and measured nothing.
    """
    settings = audit_settings.model_copy(
        update={"bootstrap_admin_password": SecretStr(_ADMIN_PW), "api_rate_limit_per_min": 0}
    )
    fake_es = AsyncMock()
    fake_es.search = AsyncMock(side_effect=_mock_grid_search)
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
        TestClient(create_app(), raise_server_exceptions=False) as client,
    ):
        res = client.post("/api/v1/login", json={"username": "admin", "password": _ADMIN_PW})
        assert res.status_code == 200, res.text
        yield client


@pytest.mark.postgres
def test_every_integer_and_time_parameter_refuses_an_out_of_range_value(
    probe: TestClient,
) -> None:
    spec = probe.app.openapi()
    pairs = [p for p in _pairs(probe.app) if p.kind in {"int", "time"}]
    assert {p.label for p in pairs} >= _MEASURED
    not_reached: list[str] = []
    errors: list[str] = []
    not_refused: list[str] = []
    sent = 0
    for pair in pairs:
        out, edges = (
            (_INT_OUT, _INT_EDGES) if pair.kind == "int" else (_TIME_OUT, _TIME_EDGES + _TIME_NAIVE)
        )
        for window in (False, True) if _window_siblings(pair) else (False,):
            label = f"{pair.label}{' window' if window else ''}"
            control = _control(pair)
            res = _request(probe, pair, control, spec, window=window)
            sent += 1
            if not _reached_the_route(res):
                not_reached.append(f"{label}={control} -> {res.status_code} {res.text[:200]}")
            for value in out + edges:
                res = _request(probe, pair, value, spec, window=window)
                sent += 1
                if res.status_code >= 500:
                    errors.append(f"{label}={_short(value)} -> {res.status_code}")
                elif value in out and not _refused_by_validation(res):
                    not_refused.append(
                        f"{label}={_short(value)} -> {res.status_code} {res.text[:120]}"
                    )
    ints = [p for p in pairs if p.kind == "int"]
    writes = [p for p in ints if p.where == "path" and p.method in _MUTATING]
    print(
        f"pairs={len(pairs)} int={len(ints)} time={len(pairs) - len(ints)} "
        f"write_pairs={len(writes)} requests={sent}"
    )
    # 26 is the measurement on the range. The local measurement found 33.
    assert len(writes) >= 26
    assert not not_reached, "the control did not reach the route:\n" + "\n".join(not_reached)
    assert not errors, f"{len(errors)} requests answered 500:\n" + "\n".join(errors)
    assert not not_refused, "validation did not refuse:\n" + "\n".join(not_refused)


# Requests that answered 500 on the PostgreSQL store for an id from 2**31
# (review 2026-12-12, round 2). The id passes the 64-bit bound, and the
# asyncpg driver refuses to bind it to a 32-bit INTEGER column.
_INT4_MEASURED = (
    "GET /api/v1/hunts/leads/{lead_id} path:lead_id",
    "POST /api/v1/hunts/leads/{lead_id}/promote path:lead_id",
    "POST /api/v1/campaigns/{campaign_id}/acknowledge path:campaign_id",
    "POST /api/v1/config/users/{user_id}/toggle-disabled path:user_id",
    "DELETE /api/v1/runbooks/{runbook_id} path:runbook_id",
    "DELETE /api/v1/internal-identifiers/{ident_id} path:ident_id",
    "GET /api/v1/investigations query:campaign",
    "GET /api/v1/investigations query:authorization",
)


@pytest.mark.postgres
def test_an_id_past_32_bits_answers_422_on_postgresql(
    probe: TestClient, postgres_store: str | None
) -> None:
    """The PostgreSQL store refuses the id with 422 ``out_of_range``.

    The SQLite store holds the id, so there the same request names no row
    and answers as an unknown id does.
    """
    spec = probe.app.openapi()
    by_label = {p.label: p for p in _pairs(probe.app)}
    # The padded id reached the safety net, and the net gave the text to
    # int(), which refuses more than 4300 digits (review 2026-12-12, round 3).
    for value in (str(2**31), _PADDED_INT4):
        for label in _INT4_MEASURED:
            res = _request(probe, by_label[label], value, spec)
            where = (label, _short(value), res.status_code, res.text[:200])
            if postgres_store is None:
                assert res.status_code < 500, where
                assert _reason(res) != "out_of_range", where
            else:
                assert res.status_code == 422, where
                assert _reason(res) == "out_of_range", where


def test_the_refusal_names_the_parameter_and_the_bound(probe: TestClient) -> None:
    res = probe.get("/api/v1/investigations", params={"offset": _INT_OUT[0]})
    assert res.json()["detail"]["hint"] == (
        f"offset must be {2**63 - 1} or less. soc-ai got '{_INT_OUT[0]}'."
    )
    res = probe.get("/api/v1/threats", params={"until": _TIME_OUT[0]})
    assert res.json()["detail"]["hint"] == (
        "until is not valid. Send a time from 1970-01-01T00:00:00Z to "
        f"9999-12-31T23:59:59Z. soc-ai got '{_TIME_OUT[0]}'."
    )


# The numbers that a text parameter gets: past each end of the 64-bit range,
# more digits than int() reads, and an in-range number padded past that limit.
_TEXT_NUMBERS = (*_INT_OUT, _PADDED_INT4)
# The shapes of a number in a text: the number alone, an id and a position
# as in INV-1:0, and a window as in 7d.
_TEXT_SHAPES = ("{}", "INV-1:{}", "{}d")
# A route parsed the position of an action with int() and answered 500 for a
# position of 5000 digits (review 2026-12-12, round 3).
_TEXT_MEASURED = {"GET /api/v1/needs-you/dismiss-scope query:action"}


_TIMES = _TIME_OUT + _TIME_EDGES + _TIME_NAIVE


def _text_values() -> tuple[str, ...]:
    numbers = tuple(shape.format(n) for n in _TEXT_NUMBERS for shape in _TEXT_SHAPES)
    return numbers + _TIMES


def _default_zone(client: TestClient) -> None:
    """The probes read a time without an offset in the default ``so_timezone``."""
    zone = client.app.state.settings.so_timezone
    assert zone == Settings.model_fields["so_timezone"].default == "America/New_York"


def test_no_text_query_parameter_answers_500_for_a_number_or_a_time_out_of_range(
    probe: TestClient,
) -> None:
    """A route that parses a number or a time from a text parameter has the same duty.

    ``GET /notifications?after=0001-01-01T00:00:00+05:00`` made the time UTC
    and answered 500. ``GET /needs-you/dismiss-scope?action=INV-1:<5000
    nines>`` gave the position to int() and answered 500. A text parameter is
    free text, so the test sends the numbers and the times to every text and
    list parameter of every read and asks only for no 500.

    A bound of a window gets the times a second time, with a valid time in
    the other bounds. ``GET /alerts/empty-reason`` with ``to`` at
    ``9999-12-31T23:59:59`` and a valid ``from`` read the bound in
    so_timezone, made it UTC and answered 500 (review 2026-12-12, round 4).
    """
    _default_zone(probe)
    spec = probe.app.openapi()
    pairs = [p for p in _pairs(probe.app) if p.kind == "text"]
    assert {p.label for p in pairs} >= _TEXT_MEASURED
    windowed = [p for p in pairs if _window_siblings(p)]
    assert {p.label for p in windowed} >= {w for w in _WINDOW_MEASURED if w.startswith("GET")}
    values = _text_values()
    errors: list[str] = []
    for pair in pairs:
        for value in values:
            res = _request(probe, pair, value, spec)
            if res.status_code >= 500:
                errors.append(f"{pair.label}={_short(value)} -> {res.status_code}")
    for pair in windowed:
        for value in _TIMES:
            res = _request(probe, pair, value, spec, window=True)
            if res.status_code >= 500:
                errors.append(f"{pair.label} window={value} -> {res.status_code}")
    sent = len(pairs) * len(values) + len(windowed) * len(_TIMES)
    print(f"text_pairs={len(pairs)} window_pairs={len(windowed)} requests={sent}")
    assert not errors, f"{len(errors)} requests answered 500:\n" + "\n".join(errors)


# The reads of the alert queue that take a custom window.
_ALERT_WINDOW_READS = (
    ("/api/v1/alerts", {}),
    ("/api/v1/alerts/empty-reason", {}),
    ("/api/v1/alerts/events", {"rule_name": "no-such-rule"}),
    ("/api/v1/alerts/representative", {"rule_name": "no-such-rule"}),
)


def test_the_alert_window_refuses_a_bound_out_of_range_in_so_timezone(probe: TestClient) -> None:
    """A bound without an offset is a time in so_timezone, for the check and for the route.

    The default zone is five hours behind UTC at the end of the calendar.
    ``9999-12-31T18:59:59`` is the last moment of the calendar in UTC there,
    and one second later is past the end. A refusal answers 422 ``bad_time``
    before the route reads the window.
    """
    _default_zone(probe)
    refused = (*_TIME_OUT, "9999-12-31T19:00:00", *_TIME_NAIVE)
    for path, extra in _ALERT_WINDOW_READS:
        for name, other in (("from", "to"), ("to", "from")):
            for value in refused:
                params = {**extra, name: value, other: _TIME_CONTROL}
                res = probe.get(path, params=params)
                assert res.status_code == 422, (path, name, value, res.text[:200])
                assert _reason(res) == "bad_time", (path, name, value)
                assert f"{name} is out of range." in res.json()["detail"]["hint"]
            for value in ("9999-12-31T18:59:59", *_TIME_EDGES):
                res = probe.get(path, params={**extra, name: value, other: _TIME_CONTROL})
                assert res.status_code != 422, (path, name, value, res.text[:200])
                assert res.status_code < 500, (path, name, value, res.text[:200])


def test_the_dismiss_scope_refuses_a_position_out_of_range(probe: TestClient) -> None:
    """A position is ASCII digits that name a number the store can hold.

    The route answered 500 for a position of more than 4300 digits, and for
    a superscript two: isdigit() accepts it, and int() does not read it. The
    console sends ASCII digits only.
    """
    for position in ("9" * 5000, str(2**63), "²", "٣"):
        res = probe.get("/api/v1/needs-you/dismiss-scope", params={"action": f"INV-1:{position}"})
        assert res.status_code == 422, (_short(position), res.status_code)
        assert _reason(res) == "bad_action", _short(position)
    for position in ("0", str(2**63 - 1), "0" * 5000 + "1"):
        res = probe.get("/api/v1/needs-you/dismiss-scope", params={"action": f"INV-1:{position}"})
        assert res.status_code == 200, (_short(position), res.text[:200])
        assert res.json() == {"leaves": []}


def test_no_text_field_of_a_body_answers_500_for_a_time_out_of_range(probe: TestClient) -> None:
    """A route that parses a time from a text field of its JSON body has the same duty.

    ``POST /hunts/shadow-hits/read-all`` with ``before`` at
    ``0001-01-01T00:00:00+05:00`` made the time UTC and answered 500, and
    ``POST /campaigns/{id}/authorize`` did the same with ``expiresAt``
    (review 2026-12-12, round 2). The test sends the times to every text
    field of every JSON body. It sends a body with the required fields
    only, and a body with every field, so a route that reads an optional
    field reaches that code. It asks only for no 500.

    A bound of a window gets the times a third time, in a body with a valid
    time in the other bounds. ``POST /alerts/ack-group`` with ``from_`` at
    ``0001-01-01T00:00:00+05:00`` and a valid ``to`` made the bounds UTC and
    answered 500 (review 2026-12-12, round 4).
    """
    _default_zone(probe)
    spec = probe.app.openapi()
    pairs = _body_text_pairs(probe.app, spec)
    labels = {pair.label for pair, _ in pairs}
    assert {
        "POST /api/v1/hunts/shadow-hits/read-all body:before",
        "POST /api/v1/hunts/shadow-hits/read-analytic body:before",
        "POST /api/v1/campaigns/{campaign_id}/authorize body:expiresAt",
        "POST /find-alert body:timestamp",
    } <= labels
    windowed = [
        (pair, schema, others) for pair, schema in pairs if (others := _body_window(pair, schema))
    ]
    assert {pair.label for pair, _, _ in windowed} >= {
        w for w in _WINDOW_MEASURED if w.startswith("POST")
    }
    errors: list[str] = []
    sent = 0
    for pair, schema in pairs:
        for full in (False, True):
            for value in _TIMES:
                body = {**_example(schema, spec, full=full), pair.name: value}
                res = _request(probe, pair, _INT_CONTROL, spec, body=body)
                sent += 1
                # A 503 is the answer of a route whose model or grid is down,
                # as both are in the test.
                if res.status_code == 500:
                    errors.append(f"{pair.label}={value} full={full} -> {res.status_code}")
    for pair, schema, others in windowed:
        for full in (False, True):
            for value in _TIMES:
                body = {**_example(schema, spec, full=full), **dict.fromkeys(others, _TIME_CONTROL)}
                res = _request(probe, pair, _INT_CONTROL, spec, body={**body, pair.name: value})
                sent += 1
                if res.status_code == 500:
                    errors.append(f"{pair.label} window={value} full={full} -> 500")
    print(f"body_text_pairs={len(pairs)} window_pairs={len(windowed)} requests={sent}")
    assert not errors, f"{len(errors)} requests answered 500:\n" + "\n".join(errors)


def test_the_group_writes_refuse_a_bound_out_of_range(probe: TestClient) -> None:
    """The ack and escalate bodies refuse the window that the alert reads refuse.

    The two routes answered 500 for a bound with an offset that passed an
    end of the calendar once made UTC (review 2026-12-12, round 4). Such a
    bound names one moment, so validation refuses it. A bound without an
    offset is a time in so_timezone, and the read of the group refuses it.
    """
    _default_zone(probe)
    for path in ("/api/v1/alerts/ack-group", "/api/v1/alerts/escalate-group"):
        for name, other in (("from_", "to"), ("to", "from_")):

            def post(value: str, name: str = name, other: str = other, path: str = path) -> Any:
                body = {"rule_name": "no-such-rule", name: value, other: _TIME_CONTROL}
                return probe.post(path, json=body, headers=_ORIGIN)

            for value in _TIME_OUT:
                res = post(value)
                assert res.status_code == 422, (path, name, value, res.text[:200])
                assert _reason(res) == "bad_request", (path, name, value)
                assert f"{name} is not valid. {TIME_HINT}" in res.json()["detail"]["hint"]
            for value in ("9999-12-31T19:00:00", *_TIME_NAIVE):
                res = post(value)
                assert res.status_code == 422, (path, name, value, res.text[:200])
                assert _reason(res) == "bad_time", (path, name, value)
            for value in ("9999-12-31T18:59:59", *_TIME_EDGES):
                res = post(value)
                assert res.status_code == 200, (path, name, value, res.text[:200])


def test_the_notifications_after_mark_refuses_a_time_out_of_range(probe: TestClient) -> None:
    for value in _TIME_OUT:
        res = probe.get("/api/v1/notifications", params={"after": value})
        assert res.status_code == 422, value
        assert _reason(res) == "bad_after"
    assert probe.get("/api/v1/notifications", params={"after": _TIME_EDGES[0]}).status_code == 200


def test_the_shadow_hit_reads_refuse_a_before_mark_out_of_range(probe: TestClient) -> None:
    """The bell's Dismiss all made ``before`` UTC and answered 500 (review 2026-12-12, round 2)."""
    for path, extra in (
        ("/api/v1/hunts/shadow-hits/read-all", {}),
        ("/api/v1/hunts/shadow-hits/read-analytic", {"analytic_id": "no-such-analytic"}),
    ):
        for value in _TIME_OUT:
            res = probe.post(path, json={"before": value, **extra}, headers=_ORIGIN)
            assert res.status_code == 422, (path, value, res.text)
            assert _reason(res) == "bad_before", (path, value)
        res = probe.post(path, json={"before": _TIME_EDGES[0], **extra}, headers=_ORIGIN)
        assert res.status_code == 200, (path, res.text)


def test_the_campaign_authorization_refuses_an_expiry_out_of_range(probe: TestClient) -> None:
    """``expiresAt`` answered 500 before the lookup of the campaign (review 2026-12-12, round 2)."""
    path = f"/api/v1/campaigns/{_INT_CONTROL}/authorize"
    body = {"label": "Range test", "machineKeys": []}
    for value in _TIME_OUT:
        res = probe.post(path, json={**body, "expiresAt": value}, headers=_ORIGIN)
        assert res.status_code == 422, (value, res.text)
        assert _reason(res) == "bad_expiry", value
    res = probe.post(path, json={**body, "expiresAt": _TIME_EDGES[0]}, headers=_ORIGIN)
    assert res.status_code == 404, res.text
    assert _reason(res) == "campaign_not_found"


def test_find_alert_searches_the_lookback_for_a_timestamp_at_the_calendar_end(
    probe: TestClient,
) -> None:
    """The window of 2 seconds around the timestamp passed the end of the calendar.

    The route answered 500. A timestamp it cannot use is a timestamp it
    cannot parse, so the lookback stage searches, as it does for any
    timestamp that does not parse.
    """
    for value in (*_TIME_OUT, _TIME_EDGES[0]):
        res = probe.post(
            "/find-alert", json={"rule_uuid": "no-such-rule", "timestamp": value}, headers=_ORIGIN
        )
        assert res.status_code == 200, (value, res.text)
        assert res.json()["found_via"] == "no_match", value


class _Number(BaseModel):
    """A JSON body with one number and no bound."""

    n: int


def _asyncpg_refusal(n: int) -> DBAPIError:
    """The error of the PostgreSQL store when it refuses to bind ``n`` to an INTEGER.

    The chain of causes is the one the store-postgres run logs: the codec
    raises ``OverflowError``, asyncpg raises its ``DataError`` from it, and
    SQLAlchemy raises a ``DBAPIError`` from that.
    """
    data = ValueError(f"invalid input for query argument $1: {n} (value out of int32 range)")
    data.__cause__ = OverflowError("value out of int32 range")
    err = DBAPIError("SELECT 1 WHERE $1::INTEGER = 1", (n,), data)
    err.__cause__ = data
    return err


def _safety_net_app(admin: TestClient) -> TestClient:
    """The app with routes that raise past the bounded types.

    ``/bind`` binds a number of its JSON body in a real SQLite query, as a
    route with an unbounded body field does. ``/server`` raises the error of
    a defect of the server, whatever the request holds. ``/store/{n}`` raises
    the refusal of the PostgreSQL store for ``n``, and ``/store-down`` raises
    a ``DBAPIError`` of a lost connection.
    """
    extra = APIRouter(prefix="/api/v1/test-overflow")

    @extra.post("/bind")
    async def _bind(request: Request, body: _Number) -> None:
        async with request.app.state.db_sessionmaker() as db:
            await db.execute(text("SELECT :n"), {"n": body.n})

    @extra.get("/server")
    async def _server(note: str = "") -> None:
        raise OverflowError("math range error")

    @extra.get("/store/{n}")
    async def _store(n: int) -> None:
        raise _asyncpg_refusal(n)

    @extra.get("/store-down")
    async def _store_down() -> None:
        raise DBAPIError("SELECT 1", None, ConnectionResetError("connection reset by peer"))

    admin.app.include_router(extra)
    return TestClient(admin.app, raise_server_exceptions=False)


def test_the_safety_net_refuses_a_value_of_the_request_out_of_range(admin: TestClient) -> None:
    client = _safety_net_app(admin)
    res = client.post("/api/v1/test-overflow/bind", json={"n": int(_INT_OUT[0])})
    assert res.status_code == 422, res.text
    assert _reason(res) == "out_of_range"
    assert client.post("/api/v1/test-overflow/bind", json={"n": 2**63 - 1}).status_code == 200
    res = client.get("/api/v1/test-overflow/server", params={"note": _INT_OUT[1]})
    assert res.status_code == 422
    assert _reason(res) == "out_of_range"
    res = client.get("/api/v1/test-overflow/server", params={"note": _TIME_OUT[2]})
    assert res.status_code == 422


def test_the_safety_net_reads_a_value_padded_past_4300_digits(admin: TestClient) -> None:
    """The net itself raised ValueError for a number with 5000 zeros in front.

    It gave the full text to int(), and int() refuses a text of more than
    4300 digits, so the request answered 500 (review 2026-12-12, round 3).
    """
    client = _safety_net_app(admin)
    padded_past_64 = "0" * 5000 + str(2**63)
    res = client.get("/api/v1/test-overflow/server", params={"note": padded_past_64})
    assert res.status_code == 422, res.text
    assert _reason(res) == "out_of_range"
    bind = client.post(
        "/api/v1/test-overflow/bind",
        params={"page": "0" * 5000 + "1"},
        json={"n": int(_INT_OUT[0])},
    )
    assert bind.status_code == 422, bind.text
    assert _reason(bind) == "out_of_range"
    res = client.get(f"/api/v1/test-overflow/store/{_PADDED_INT4}")
    assert res.status_code == 422, res.text
    assert _reason(res) == "out_of_range"


def test_the_safety_net_keeps_a_server_overflow_a_500(admin: TestClient) -> None:
    """An ``OverflowError`` that no request value explains is a defect of the server.

    The negative control of the handler: a 422 there would tell the caller
    to fix a request that has no fault.
    """
    client = _safety_net_app(admin)
    padded_in_range = "0" * 5000 + str(2**63 - 1)
    for note in ("", "24h", _INT_EDGES[0], _TIME_EDGES[0], padded_in_range):
        res = client.get("/api/v1/test-overflow/server", params={"note": note})
        assert res.status_code == 500, note


def test_the_safety_net_reads_a_time_without_an_offset_in_so_timezone(admin: TestClient) -> None:
    """The net reads such a time as UTC and as a time in so_timezone.

    A store route reads it as UTC, and an alert route reads it in
    so_timezone. The net read it as UTC only. ``9999-12-31T23:59:59`` is in
    range as UTC and past the end of the calendar in the default zone, so
    the net let an alert route answer 500 (review 2026-12-12, round 4).
    """
    client = _safety_net_app(admin)
    _default_zone(client)
    for note in ("9999-12-31T19:00:00", *_TIME_NAIVE):
        res = client.get("/api/v1/test-overflow/server", params={"note": note})
        assert res.status_code == 422, note
        assert _reason(res) == "out_of_range", note
    for note in ("9999-12-31T18:59:59", "2026-12-01T00:00:00"):
        res = client.get("/api/v1/test-overflow/server", params={"note": note})
        assert res.status_code == 500, note


def test_the_safety_net_refuses_a_number_the_postgresql_store_cannot_hold(
    admin: TestClient,
) -> None:
    """A ``DBAPIError`` of a refused bind answers 422. Any other stays a 500.

    The store-postgres run proves the real driver in
    ``test_an_id_past_32_bits_answers_422_on_postgresql``. This test pins the
    chain of causes on every run, and the negative control: a lost
    connection is a ``DBAPIError`` too, and a 422 there would tell the caller
    to fix a request that has no fault.
    """
    client = _safety_net_app(admin)
    res = client.get(f"/api/v1/test-overflow/store/{2**31}")
    assert res.status_code == 422, res.text
    assert _reason(res) == "out_of_range"
    assert client.get("/api/v1/test-overflow/store-down").status_code == 500


def test_a_taken_event_sequence_stays_a_500_with_a_value_out_of_range(admin: TestClient) -> None:
    """The unique index of migration 0078 refuses a taken event sequence.

    The store raises ``IntegrityError``, a ``DBAPIError``. The event helper
    retries on it, and an error that leaves a route is a fault of the store.
    The safety net must not read it as a refused number, also when a query
    value of the request is out of range.
    """
    extra = APIRouter(prefix="/api/v1/test-store-fault")

    @extra.get("/taken")
    async def _taken(request: Request, note: str = "") -> None:
        async with request.app.state.db_sessionmaker() as db:
            inv = await inv_svc.create(db, alert_es_id="ev-taken", started_by="admin")
            for _ in range(2):
                db.add(
                    InvestigationEvent(investigation_id=inv.id, sequence=1, kind="note", payload={})
                )
            await db.commit()

    admin.app.include_router(extra)
    client = TestClient(admin.app, raise_server_exceptions=False)
    for note in ("", _INT_OUT[0], _TIME_OUT[2]):
        res = client.get("/api/v1/test-store-fault/taken", params={"note": note})
        assert res.status_code == 500, (note, res.text)


def test_a_refused_bind_that_no_address_value_explains_logs_an_error(
    admin: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    """The refusal is a warning when a path or query value explains it.

    A number of a JSON body, or a number the server computed, leaves no
    trace in the path or the query. The handler cannot read the body, so it
    logs an error with the traceback, and a defect of the server stays
    visible in the log.
    """
    client = _safety_net_app(admin)
    with caplog.at_level(logging.WARNING, logger="soc_ai.main"):
        assert client.get(f"/api/v1/test-overflow/store/{2**31}").status_code == 422
        assert client.get("/api/v1/test-overflow/store/5").status_code == 422
        bind = client.post("/api/v1/test-overflow/bind", json={"n": int(_INT_OUT[0])})
        assert bind.status_code == 422
    lines = [(r.levelno, r.getMessage(), r.exc_info is not None) for r in caplog.records]
    refusals = [line for line in lines if "/api/v1/test-overflow/" in line[1]]
    assert [(level, has_trace) for level, _, has_trace in refusals] == [
        (logging.WARNING, False),
        (logging.ERROR, True),
        (logging.ERROR, True),
    ], refusals
