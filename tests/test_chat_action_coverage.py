"""The route ratchet of the chat actions (bulk plan, section 4, item 1).

Every state-changing route of ``create_app()`` is a registered chat action or
an exclusion with a reason from the closed set, and never both. A new route
fails the first test until a chat action replays it or ``EXCLUDED`` names it.

The other checks hold each entry of the registry to its route:

* ``role == "admin"`` exactly when ``require_admin_api`` guards the route.
* No action replays a route that takes or gives a secret, and no parameter
  name looks like a secret (``soc_ai.main._SECRET_FIELD_RE``).
* No parameter is free text: each one is grounded in the message.
* Each label and note renders from an example of the parameter schema and
  passes the dash, word and length rules. Each build of the example replays
  the route of its action.
* Each undo names a registered action, and the undo build takes the targets
  of the calls that landed.
* Each action whose route reaches ``execute_write_tool`` has the stakes
  ``grid_write``. A static scan of the call graph of ``soc_ai`` finds the
  routes. Two cut points stop the scan, each with a reason, and a body
  field can pin a route off its write. A start of an investigation reaches
  the automatic acknowledge through a method call that the scan cannot
  follow, so a pinned list names those routes.
* Each build of a schema example validates against the body model of its
  route, and sends no empty text that the operator did not type.
* Each text parameter refuses a blank value: the gate finds an empty text in
  each message.
* An action applies in the general chat and in the chat of its own record
  type only, and a start of model work takes at most three targets.
* The ``deferred`` list of ``tests/chat_action_coverage_baseline.json`` can
  only get shorter.

The control adds a dummy POST route to the app, and the first check fails.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from pydantic import BaseModel, ValidationError
from soc_ai.main import _SECRET_FIELD_RE, create_app
from soc_ai.webui import alerts_query, hunt_manager, rule_decisions
from soc_ai.webui.chat_actions import catalog_alerts, propose, registry, views
from soc_ai.webui.chat_actions.catalog_common import SEP, START_MAX, rule_key, scopes_for
from soc_ai.webui.chat_actions.grounding import ground_kind
from soc_ai.webui.chat_actions.registry import (
    EXCLUDE_REASONS,
    EXCLUDED,
    MUTATING_METHODS,
    REGISTRY,
    SECRET_PATH_RE,
    ChatAction,
    FrozenAction,
    InnerCall,
    Resolved,
    render_label,
)

REPO = Path(__file__).resolve().parents[1]
BASELINE = REPO / "tests" / "chat_action_coverage_baseline.json"
HINT = (
    "Register a chat action in soc_ai/webui/chat_actions/ "
    "or add the route to EXCLUDED with a reason."
)

Route = tuple[str, str]

# ── the app ───────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def app() -> FastAPI:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
    ):
        built = create_app()
    propose.load_catalogs()
    return built


def mutating_routes(app: FastAPI) -> dict[Route, APIRoute]:
    """Each ``(method, path_format)`` of the app that changes state."""
    out: dict[Route, APIRoute] = {}
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in sorted(route.methods & MUTATING_METHODS):
            out[(method, route.path_format)] = route
    return out


def _baseline() -> list[dict[str, str]]:
    data = json.loads(BASELINE.read_text())
    deferred = data.get("deferred")
    assert isinstance(deferred, list), "the baseline needs a list 'deferred'"
    return deferred


def _deferred() -> dict[Route, str]:
    out: dict[Route, str] = {}
    for entry in _baseline():
        method, _, path = str(entry.get("route", "")).partition(" ")
        out[(method, path)] = str(entry.get("reason", ""))
    return out


def uncovered(app: FastAPI) -> list[str]:
    """The failure lines of the first check: a route in neither table, or in both."""
    registered = registry.covered_routes()
    deferred = _deferred()
    lines: list[str] = []
    for method, path in sorted(mutating_routes(app)):
        key = (method, path)
        if key in registered and key in EXCLUDED:
            lines.append(
                f"{method} {path} is a registered action and an exclusion. Keep one of the two."
            )
        elif key not in registered and key not in EXCLUDED and key not in deferred:
            lines.append(f"{method} {path} has no chat action. {HINT}")
    return lines


# ── 1. each route is covered once ─────────────────────────────────────────────


def test_each_state_changing_route_is_an_action_or_an_exclusion(app: FastAPI) -> None:
    lines = uncovered(app)
    assert not lines, "\n".join(lines)


def test_control_a_dummy_post_route_fails_the_first_check(app: FastAPI) -> None:
    async def dummy() -> dict[str, bool]:
        return {"ok": True}

    app.add_api_route("/api/v1/probe-coverage-control", dummy, methods=["POST"])
    added = app.router.routes[-1]
    try:
        lines = uncovered(app)
    finally:
        app.router.routes.remove(added)
    assert lines == [f"POST /api/v1/probe-coverage-control has no chat action. {HINT}"]
    assert uncovered(app) == []


def test_each_exclusion_has_a_reason_of_the_closed_set_and_a_route(app: FastAPI) -> None:
    routes = mutating_routes(app)
    for key, reason in EXCLUDED.items():
        assert reason in EXCLUDE_REASONS, f"{key}: {reason!r} is not in {EXCLUDE_REASONS}"
        assert key in routes, f"EXCLUDED names {key[0]} {key[1]}, and the app has no such route"


def test_each_action_names_a_route_of_the_app(app: FastAPI) -> None:
    routes = mutating_routes(app)
    for action in REGISTRY.values():
        assert action.route in routes, f"{action.id}: the app has no route {action.route}"


def test_the_deferred_list_only_gets_shorter(app: FastAPI) -> None:
    registered = registry.covered_routes()
    routes = mutating_routes(app)
    for key, reason in _deferred().items():
        assert reason.strip(), f"the deferred route {key} needs a reason"
        assert key in routes, f"the deferred route {key} is not a route of the app. Remove it."
        assert key not in registered and key not in EXCLUDED, (
            f"the deferred route {key[0]} {key[1]} is covered now. Remove it from "
            "tests/chat_action_coverage_baseline.json: the list only gets shorter."
        )


# ── 2. the role, the secrets and the grounding of the parameters ─────────────


def _dependency_names(dependant: Any, acc: set[str]) -> set[str]:
    for dep in dependant.dependencies:
        acc.add(getattr(dep.call, "__name__", ""))
        _dependency_names(dep, acc)
    return acc


def test_the_role_is_admin_exactly_when_the_route_needs_an_admin(app: FastAPI) -> None:
    routes = mutating_routes(app)
    wrong = []
    for action in REGISTRY.values():
        admin = "require_admin_api" in _dependency_names(routes[action.route].dependant, set())
        if (action.role == "admin") != admin:
            wrong.append(f"{action.id}: role {action.role}, route admin {admin}")
    assert not wrong, "\n".join(wrong)


def test_no_action_replays_a_secret_route_and_no_parameter_is_a_secret() -> None:
    for action in REGISTRY.values():
        assert not SECRET_PATH_RE.search(action.path), f"{action.id} replays a secret route"
        for name in action.params.model_fields:
            assert not _SECRET_FIELD_RE.search(name), f"{action.id}: the field {name} is a secret"


def test_the_secret_pattern_names_each_secret_exclusion() -> None:
    secret = [path for (method, path), reason in EXCLUDED.items() if reason == "secret"]
    assert secret
    for path in secret:
        assert SECRET_PATH_RE.search(path), f"the secret route {path} escapes SECRET_PATH_RE"


def test_no_parameter_is_free_text() -> None:
    for action in REGISTRY.values():
        assert action.params.model_config.get("extra") == "forbid", action.id
        for name, info in action.params.model_fields.items():
            kind = ground_kind(name, info.annotation, info.json_schema_extra)
            assert kind != "free", f"{action.id}: the field {name} is free text"


def test_the_rule_key_of_the_catalog_equals_the_rule_key_of_the_api() -> None:
    for name in ("ET SCAN Nmap", "Rule #1 / ünïcode", "a" * 300):
        assert rule_key(name) == rule_decisions.rule_key(name)


# ── 3. the words of the card and the build ────────────────────────────────────


def _resolve(schema: dict[str, Any], defs: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in schema:
        schema = defs[schema["$ref"].rsplit("/", 1)[-1]]
    return schema


def schema_example(schema: dict[str, Any], defs: dict[str, Any]) -> Any:
    """A value that the JSON schema accepts, with every property of an object."""
    schema = _resolve(schema, defs)
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    for key in ("anyOf", "oneOf"):
        if key in schema:
            options = [_resolve(s, defs) for s in schema[key]]
            useful = [s for s in options if s.get("type") != "null"] or options
            return schema_example(useful[0], defs)
    kind = schema.get("type")
    if kind == "object" and isinstance(schema.get("propertyNames"), dict):
        names = _resolve(schema["propertyNames"], defs)
        extra = schema.get("additionalProperties")
        if "enum" in names and isinstance(extra, dict):
            return {names["enum"][0]: schema_example(extra, defs)}
    if kind == "string":
        if schema.get("format") == "date-time":
            return "2026-12-01T00:00:00Z"
        size = max(int(schema.get("minLength", 0)), 7)
        return ("example" * (size // 7 + 1))[:size]
    if kind == "integer":
        return max(int(schema.get("minimum", 1)), 1)
    if kind == "number":
        return 0.5
    if kind == "boolean":
        return True
    if kind == "array":
        return [schema_example(schema.get("items", {}), defs)]
    if kind == "object":
        if "properties" in schema:
            return {k: schema_example(v, defs) for k, v in schema["properties"].items()}
        extra = schema.get("additionalProperties")
        return {"example": schema_example(extra, defs)} if isinstance(extra, dict) else {}
    return "example"


def params_example(action: ChatAction) -> BaseModel:
    schema = action.params.model_json_schema()
    data = schema_example(schema, schema.get("$defs", {}))
    return action.params.model_validate(data)


# The example targets of a build whose target id has two parts.
_TWO_PART: dict[str, str] = {
    "investigation.acknowledge": "01JTESTINV#0",
    "investigation.acknowledge_alert": "01JTESTINV#0",
    "investigation.escalate": "01JTESTINV#0",
    "investigation.add_comment": "01JTESTINV#0",
    "investigation.dismiss_action": "01JTESTINV#0",
    "investigation.restore_action": "01JTESTINV#0",
    "alerts.acknowledge_group": "suricata#ET TEST",
    "alerts.escalate_group": "suricata#ET TEST",
    "campaign.exclude": "7#01JTESTINV",
    "campaign.include": "7#01JTESTINV",
    "campaign.undo_member": "7#01JTESTINV",
    "lead.close_promoted": "7#01JTESTINV",
    "lead.keep_open": "7#01JTESTINV",
    "hunt.investigate_finding": "01JTESTHUNT#2",
    "hunt.draft_analytic": "01JTESTHUNT#2",
    "host.set_field": "192.0.2.5#os",
    "host.clear_field": "192.0.2.5#os",
    "host.snooze_conflict": "192.0.2.5#os",
    "analytic.mark_analytic_hits_read": "local-example#2026-12-01T00:00:00Z",
}
# The example target of a build that reads a value the target read froze.
_FROZEN: dict[str, str] = {
    "alerts.auto_triage": "3d",
    "analytic.mark_all_hits_read": "2026-12-01T00:00:00Z",
    "backtest.start": "60",
    "hunt.start": "3",
}


def frozen_example(action: ChatAction, params: BaseModel) -> FrozenAction:
    target = _TWO_PART.get(action.id) or _FROZEN.get(action.id, "7")
    return FrozenAction(
        proposal_id=1,
        params=params,
        ids=(target,) if action.target is not None else (),
        count=1,
        since=None,
        until=None,
        scope_key=None,
        token="token-example",
        expected=1,
    )


def path_pattern(path_format: str) -> re.Pattern[str]:
    """The paths that a route of ``path_format`` takes: each parameter is one segment."""
    parts = re.split(r"\{[^}]+\}", path_format)
    return re.compile("^" + "[^/]+".join(re.escape(p) for p in parts) + "$")


def calls_of(action: ChatAction) -> list[InnerCall]:
    return action.build(frozen_example(action, params_example(action)))


_BANNED_WORDS = re.compile(
    r"\b(estate|kind|runs?|simply|just|silently|quietly|honest|members?)\b", re.IGNORECASE
)
LABEL_MAX = 64
SENTENCE_WORDS_MAX = 25


def _prose_problems(text: str, *, label: bool) -> list[str]:
    problems = []
    if "—" in text or "–" in text:
        problems.append("an em dash or an en dash")
    if "..." in text or "…" in text:
        problems.append("an ellipsis")
    if "(" in text or ")" in text:
        problems.append("a parenthetical aside")
    if "{" in text or "}" in text:
        problems.append("a template field that did not render")
    if any(c in text for c in "!?"):
        problems.append("a question or an exclamation")
    found = _BANNED_WORDS.search(text)
    if found:
        problems.append(f"the word {found.group(0)!r}")
    if not text or (not text[0].isupper() and not text.startswith("soc-ai")):
        problems.append("no capital letter at the start")
    if label:
        if len(text) > LABEL_MAX:
            problems.append(f"more than {LABEL_MAX} characters")
        if text.endswith("."):
            problems.append("a stop at the end of a label")
    else:
        if not text.endswith("."):
            problems.append("no stop at the end of a note")
        for sentence in re.split(r"(?<=\.)\s+", text):
            if len(sentence.split()) > SENTENCE_WORDS_MAX:
                problems.append(f"a sentence of more than {SENTENCE_WORDS_MAX} words: {sentence}")
    return problems


@pytest.mark.parametrize("action_id", sorted(REGISTRY))
def test_the_label_and_the_note_render_from_a_schema_example_and_pass_the_rules(
    action_id: str,
) -> None:
    action = REGISTRY[action_id]
    params_example(action)
    for count in (1, 2, 1121):
        label = render_label(action, Resolved(count=count, alerts=3, total=count + 5))
        problems = _prose_problems(label, label=True)
        assert not problems, f"{action_id} label {label!r}: {problems}"
    problems = _prose_problems(action.note, label=False)
    assert not problems, f"{action_id} note {action.note!r}: {problems}"


@pytest.mark.parametrize("action_id", sorted(REGISTRY))
def test_the_build_of_a_schema_example_replays_the_route_of_the_action(action_id: str) -> None:
    action = REGISTRY[action_id]
    calls = calls_of(action)
    assert calls, f"{action_id}: the build of the example made no call"
    pattern = path_pattern(action.path)
    for call in calls:
        assert call.method == action.method, f"{action_id}: {call.method} {call.path}"
        assert pattern.match(call.path), f"{action_id}: {call.path} is not {action.path}"
        assert not SECRET_PATH_RE.search(call.path)


def test_each_target_reads_a_known_view_or_has_its_own_read() -> None:
    for action in REGISTRY.values():
        spec = action.target
        if spec is None or spec.freeze == "bulk":
            continue
        if spec.resolve is not None and not spec.view:
            continue
        # A view target of the catalogs has its own read, through the same view.
        assert spec.view in views.VIEWS, f"{action.id}: no read view {spec.view!r}"
        assert views.VIEWS[spec.view].get_path or spec.freeze != "ids", action.id


def test_each_undo_names_a_registered_action_that_takes_the_targets_that_landed() -> None:
    for action in REGISTRY.values():
        if action.undo is None:
            continue
        assert action.undo in REGISTRY, f"{action.id}: the undo {action.undo} is not registered"
        assert action.undo != action.id, f"{action.id} is its own undo"
        if action.target is not None and action.target.freeze == "bulk":
            continue
        params = params_example(action)
        calls = action.build(frozen_example(action, params))
        landed = tuple(c.target for c in calls if c.target)
        assert len(landed) == len(calls), f"{action.id}: a call with an undo needs its target"
        undo = REGISTRY[action.undo]
        back = undo.build(
            FrozenAction(
                proposal_id=1,
                params=params,
                ids=landed,
                count=len(landed),
                since=None,
                until=None,
                scope_key=None,
            )
        )
        assert back, f"{action.id}: the undo {undo.id} made no call for {landed}"
        pattern = path_pattern(undo.path)
        for call in back:
            assert call.method == undo.method and pattern.match(call.path), (
                f"{action.id}: the undo replays {call.method} {call.path}, not {undo.route}"
            )


def test_the_stakes_hold_the_undo_and_the_role() -> None:
    for action in REGISTRY.values():
        assert action.stakes in registry.STAKES
        if action.stakes == "no_undo":
            assert action.undo is None, action.id
        if action.method == "DELETE" or action.id.endswith(".delete"):
            assert action.undo is None, f"{action.id}: a delete has no undo"
        if "No undo exists" in action.note:
            # The model reads the stakes in the catalog. An action whose card
            # says that no way back exists must not read as a store change.
            assert action.stakes in ("no_undo", "grid_write"), (
                f"{action.id}: the note states no undo, and the stakes are {action.stakes}"
            )
            assert action.undo is None, action.id
    for path in ("/api/v1/investigations/{inv_id}", "/api/v1/hunts/{hunt_id}"):
        for action in registry.actions_on("DELETE", path):
            assert action.stakes == "no_undo", action.id
    for action in registry.actions_on("POST", "/api/v1/hunts/bulk-delete"):
        assert action.stakes == "no_undo", action.id


# ── 4. the writes to Security Onion ───────────────────────────────────────────

SINK = "soc_ai.tools.write_exec.execute_write_tool"
# The cut points of the scan, each with its reason. The scan stops there.
AMBIENT: dict[str, str] = {
    "soc_ai.campaigns.service.ensure_fresh": (
        "A read of the campaign list rebuilds the campaigns too. A comment on an open case "
        "is a write of the campaign engine, and no press asks for it."
    ),
    "soc_ai.agent.orchestrator._maybe_auto_ack_fp_gated": (
        "The automatic acknowledge of the triage pipeline. The setting decides it, and each "
        "new alert reaches it with no press. A start of an investigation has the stakes cost."
    ),
}
# A route that writes to Security Onion only with one value of a body field.
# An action on the route that is not grid_write must pin the field to a value
# that makes no write.
PINNED: dict[Route, tuple[str, tuple[Any, ...]]] = {
    ("POST", "/api/v1/campaigns/{campaign_id}/close"): ("acknowledge", (False,)),
    ("POST", "/api/v1/rule-decisions/{rule_key}"): ("decision", ("leave_open",)),
}
# The routes that the scan must find: the positive control of the scan.
KNOWN_WRITERS: frozenset[Route] = frozenset(
    {
        ("POST", "/api/v1/alerts/ack-group"),
        ("POST", "/api/v1/alerts/ack-events"),
        ("POST", "/api/v1/alerts/escalate-group"),
        ("POST", "/api/v1/investigations/{inv_id}/actions/{index}/execute"),
        ("POST", "/api/v1/campaigns/{campaign_id}/case"),
        ("POST", "/api/v1/campaigns/{campaign_id}/acknowledge"),
        ("POST", "/api/v1/campaigns/{campaign_id}/close"),
        ("POST", "/api/v1/rule-decisions/{rule_key}"),
        ("POST", "/api/v1/auto-triage"),
    }
)


def _modname(path: Path) -> str:
    parts = list(path.relative_to(REPO).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


@dataclass
class CallGraph:
    """A static call graph of ``soc_ai``: each function and the names that it uses.

    A name resolves to a function of the same module, to an imported symbol,
    or to an attribute of an imported module. A method call on an object
    does not resolve, so the scan finds fewer paths than exist. The positive
    control of the scan pins the paths that matter.
    """

    defs: dict[str, ast.AST]
    imports: dict[str, dict[str, str]]

    @classmethod
    def build(cls) -> CallGraph:
        defs: dict[str, ast.AST] = {}
        imports: dict[str, dict[str, str]] = {}
        for path in sorted((REPO / "soc_ai").rglob("*.py")):
            module = _modname(path)
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names: dict[str, str] = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        names[alias.asname or top] = alias.name if alias.asname else top
                elif isinstance(node, ast.ImportFrom):
                    base = node.module or ""
                    if node.level:
                        pkg = module if path.name == "__init__.py" else module.rsplit(".", 1)[0]
                        for _ in range(node.level - 1):
                            pkg = pkg.rsplit(".", 1)[0]
                        base = f"{pkg}.{base}" if base else pkg
                    for alias in node.names:
                        names[alias.asname or alias.name] = f"{base}.{alias.name}"
            imports[module] = names
            for top_node in tree.body:
                if isinstance(top_node, ast.FunctionDef | ast.AsyncFunctionDef):
                    defs[f"{module}.{top_node.name}"] = top_node
                elif isinstance(top_node, ast.ClassDef):
                    for sub in top_node.body:
                        if isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef):
                            defs[f"{module}.{top_node.name}.{sub.name}"] = sub
        return cls(defs, imports)

    def _module_of(self, qualname: str) -> str:
        module = qualname.rsplit(".", 1)[0]
        return module if module in self.imports else module.rsplit(".", 1)[0]

    def _canonical(self, name: str) -> str:
        for _ in range(6):
            if name in self.defs:
                return name
            module, _, attr = name.rpartition(".")
            target = self.imports.get(module, {}).get(attr)
            if target is None:
                return name
            name = target
        return name

    def edges(self, qualname: str) -> set[str]:
        module = self._module_of(qualname)
        names = self.imports[module]
        out: set[str] = set()
        for node in ast.walk(self.defs[qualname]):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                local = f"{module}.{node.id}"
                target = local if local in self.defs else names.get(node.id)
                if target:
                    out.add(self._canonical(target))
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                base = names.get(node.value.id)
                if base:
                    out.add(self._canonical(f"{base}.{node.attr}"))
        return out

    def path_to(self, start: str, sink: str, *, cuts: frozenset[str] = frozenset()) -> list[str]:
        """The call path from ``start`` to ``sink``, or an empty list. The scan stops at a cut."""
        parent: dict[str, str] = {}
        todo, seen = [start], {start}
        while todo:
            name = todo.pop()
            if name == sink:
                path = [name]
                while path[-1] in parent:
                    path.append(parent[path[-1]])
                return list(reversed(path))
            if name in cuts or name not in self.defs:
                continue
            for target in self.edges(name):
                if target not in seen:
                    seen.add(target)
                    parent[target] = name
                    todo.append(target)
        return []


@pytest.fixture(scope="module")
def graph() -> CallGraph:
    return CallGraph.build()


def _endpoint(route: APIRoute) -> str:
    return f"{route.endpoint.__module__}.{route.endpoint.__name__}"


def grid_routes(app: FastAPI, graph: CallGraph) -> dict[Route, list[str]]:
    """Each mutating route whose endpoint reaches ``execute_write_tool``, with the path."""
    cuts = frozenset(AMBIENT)
    out: dict[Route, list[str]] = {}
    for key, route in mutating_routes(app).items():
        path = graph.path_to(_endpoint(route), SINK, cuts=cuts)
        if path:
            out[key] = path
    return out


def test_the_scan_finds_each_known_writer_and_no_store_route(
    app: FastAPI, graph: CallGraph
) -> None:
    found = grid_routes(app, graph)
    missing = sorted(KNOWN_WRITERS - set(found))
    assert not missing, f"the scan lost the write path of {missing}"
    # The negative control: a store route of the same router reaches no write.
    assert ("POST", "/api/v1/investigations/{inv_id}/handled") not in found
    assert ("POST", "/api/v1/hunts/leads/{lead_id}/dismiss") not in found


def test_each_cut_point_exists_and_cuts_a_real_write(app: FastAPI, graph: CallGraph) -> None:
    for name, reason in AMBIENT.items():
        assert name in graph.defs, f"the cut point {name} is gone"
        assert reason.strip()
        assert graph.path_to(name, SINK), f"the cut point {name} reaches no write"
    # A read of the campaign list runs the refresh too: the reason of the cut.
    campaigns = next(
        r
        for r in app.routes
        if isinstance(r, APIRoute) and r.path_format == "/api/v1/campaigns" and "GET" in r.methods
    )
    assert graph.path_to(_endpoint(campaigns), "soc_ai.campaigns.service.ensure_fresh")


def test_each_action_whose_route_writes_to_security_onion_has_the_stakes_grid_write(
    app: FastAPI, graph: CallGraph
) -> None:
    wrong = []
    for key, path in grid_routes(app, graph).items():
        for action in registry.actions_on(*key):
            if action.stakes == "grid_write":
                continue
            pin = PINNED.get(key)
            if pin is not None:
                field, safe = pin
                calls = calls_of(action)
                if calls and all(
                    isinstance(c.json, dict) and c.json.get(field, object()) in safe for c in calls
                ):
                    continue
            chain = " > ".join(p.rsplit(".", 1)[-1] for p in path)
            wrong.append(f"{action.id} has stakes {action.stakes}, and {key[1]} writes: {chain}")
    assert not wrong, "\n".join(wrong)


def test_a_pinned_route_pins_the_field_off_the_write() -> None:
    for key, (field, safe) in PINNED.items():
        actions = registry.actions_on(*key)
        assert actions, f"no action on the pinned route {key}"
        for action in actions:
            if action.stakes == "grid_write":
                continue
            for call in calls_of(action):
                assert isinstance(call.json, dict) and call.json.get(field) in safe, action.id


# The routes whose start runs the triage pipeline of an investigation with the
# writes to Security Onion on (``hunt_manager.start`` with ``allow_so_writes``
# true). The pipeline writes the automatic acknowledge of a false positive
# when the setting is on. The start is a method call on the manager, which the
# scan does not follow, so this list names the routes.
PIPELINE_WRITERS: frozenset[Route] = frozenset(
    {
        ("POST", "/api/v1/hunt"),
        ("POST", "/api/v1/investigations/rehunt"),
        ("POST", "/api/v1/investigations/{inv_id}/request-more-info"),
    }
)
# The routes that start model work for each target. Each start runs the model
# at the same time, and the bulk routes start at most three.
START_ROUTES: frozenset[Route] = PIPELINE_WRITERS | {
    ("POST", "/api/v1/hunts/rehunt"),
    ("POST", "/api/v1/hunts/leads/{lead_id}/hunt"),
    ("POST", "/api/v1/hunts/leads/{lead_id}/promote"),
    ("POST", "/api/v1/hunts/leads/bulk-hunt"),
}


def test_a_start_of_an_investigation_with_the_writes_on_has_the_stakes_grid_write() -> None:
    start = inspect.signature(hunt_manager.HuntManager.start).parameters["allow_so_writes"]
    assert start.default is True, "the pin holds only while a start writes by default"
    wrong = []
    for key in sorted(PIPELINE_WRITERS):
        actions = registry.actions_on(*key)
        assert actions, f"no action on {key}"
        for action in actions:
            if action.stakes != "grid_write":
                wrong.append(f"{action.id} has stakes {action.stakes}, and {key[1]} can write")
            assert "automatic acknowledge" in action.note, action.id
    assert not wrong, "\n".join(wrong)


def test_a_start_of_model_work_takes_at_most_three_targets() -> None:
    for action in REGISTRY.values():
        if action.route in START_ROUTES or action.stakes == "cost":
            if action.target is None:
                continue
            assert action.target.max_targets <= START_MAX, (
                f"{action.id} starts the model for {action.target.max_targets} targets"
            )


def test_an_action_applies_in_the_general_chat_and_the_chat_of_its_record_type() -> None:
    for action in REGISTRY.values():
        if action.id.startswith("bulk."):
            continue
        assert action.scopes == scopes_for(action.target), action.id
        assert "general" in action.scopes


def _texts(schema: dict[str, Any], defs: dict[str, Any]) -> bool:
    """Whether the schema holds a text, alone, in a list or as the value of a map."""
    schema = _resolve(schema, defs)
    options = [_resolve(s, defs) for s in schema.get("anyOf", [])] or [schema]
    for option in options:
        if option.get("type") == "string" and "enum" not in option and "format" not in option:
            return True
        if option.get("type") == "array" and _texts(option.get("items", {}), defs):
            return True
        extra = option.get("additionalProperties")
        if option.get("type") == "object" and isinstance(extra, dict) and _texts(extra, defs):
            return True
    return False


# The text parameters whose empty value is the default of the route: the
# model of the settings for a battery, and a runbook with no content.
EMPTY_IS_DEFAULT: frozenset[tuple[str, str]] = frozenset(
    {("settings.model_battery", "model"), ("runbook.create", "content")}
)


@pytest.mark.parametrize("action_id", sorted(a for a in REGISTRY if not a.startswith("bulk.")))
def test_each_text_parameter_refuses_a_blank_value(action_id: str) -> None:
    action = REGISTRY[action_id]
    schema = action.params.model_json_schema()
    defs = schema.get("$defs", {})
    base = params_example(action).model_dump()
    for name, prop in (schema.get("properties") or {}).items():
        info = action.params.model_fields[name]
        kind = ground_kind(name, info.annotation, info.json_schema_extra)
        if kind != "value" or not _texts(prop, defs):
            continue
        if (action_id, name) in EMPTY_IS_DEFAULT:
            continue
        for blank in ("", "   "):
            value = base[name]
            if isinstance(value, list):
                trial: Any = [blank]
            elif isinstance(value, dict):
                trial = {key: blank for key in value} or {"q": blank}
            else:
                trial = blank
            with pytest.raises(ValidationError):
                action.params.model_validate({**base, name: trial})


def _body_model(route: APIRoute) -> type[BaseModel] | None:
    params = route.dependant.body_params
    if len(params) != 1:
        return None
    annotation = params[0].field_info.annotation
    for arg in getattr(annotation, "__args__", (annotation,)):
        if inspect.isclass(arg) and issubclass(arg, BaseModel):
            return arg
    return None


# The body fields that a build sends empty: an optional note of the route
# that the operator did not type, the model of the settings, and the content
# of a new runbook that the request did not give.
EMPTY_BODY_FIELDS: frozenset[str] = frozenset({"note", "model", "content"})
# The actions whose empty text is the press: the clear of the status line.
EMPTY_BODY_ACTIONS: frozenset[tuple[str, str]] = frozenset({("me.clear_status", "status")})


@pytest.mark.parametrize("action_id", sorted(a for a in REGISTRY if not a.startswith("bulk.")))
def test_the_body_of_each_build_fits_the_body_model_of_its_route(
    app: FastAPI, action_id: str
) -> None:
    action = REGISTRY[action_id]
    route = mutating_routes(app)[action.route]
    model = _body_model(route)
    for call in calls_of(action):
        if isinstance(call.json, dict):
            empty = sorted(
                k
                for k, v in call.json.items()
                if v == "" and (action_id, k) not in EMPTY_BODY_ACTIONS
            )
            assert set(empty) <= EMPTY_BODY_FIELDS, (
                f"{action_id} sends an empty {empty}: the route takes a text that nobody typed"
            )
        # The schema example of a Dashboard panel holds no place and no size:
        # the route refuses it, and the gate never sees such a panel.
        if model is None or call.json is None or action.id == "me.set_dashboard_layout":
            continue
        model.model_validate(call.json)


def test_the_longest_group_window_is_the_longest_window_of_the_route() -> None:
    assert alerts_query._MAX_ABS_WINDOW == catalog_alerts.GROUP_WINDOW_MAX


def test_the_separator_of_a_two_part_target_is_in_no_example_id() -> None:
    # The examples of the build checks name two parts with the same separator
    # that the catalogs split on.
    for target in _TWO_PART.values():
        assert target.count(SEP) == 1
