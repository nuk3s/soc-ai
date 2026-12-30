"""The state of a module that the visitors of the interactive demo share.

Each visitor has an own store and an own ``app.state``. A cache at the level of a
module is outside of both, so it can give the facts of one visitor to another one.
``REASONS`` states for each such name why it does not. A new cache fails the test
until somebody reads what it holds and adds a line here.
"""

from __future__ import annotations

import ast
import asyncio
import dataclasses
import importlib
import pkgutil
import weakref
from importlib.util import find_spec
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import soc_ai
from pydantic import BaseModel

LOCK = "Locks only, by the id of a record or a rule. Two visitors can wait, and learn nothing."
STORE = "The key holds the store, and the end of a copy drops its entries."
CLIENT = "A weak key on the grid client. Each copy has a client of its own."
STATIC = "Facts of the code or of the files of the package. No request changes them."
START = "The start of the process sets it. No request of a visitor does."
MODEL = "Facts about a model gateway. The demo has no gateway."
OFF = "The demo does not run this code: an account, a sweep, or a message to a webhook."
LOGGED = "The keys of a log line that shows one time. No answer reads them."
PURE = "The answer depends on the argument only, so it holds no fact of another visitor."
TASKS = "References to tasks of the event loop. No answer reads them."

REASONS: dict[str, str] = {
    "agent.context_budget._window_cache": MODEL,
    "agent.doctrine.no_baseline_specs": STATIC,
    "agent.toolset._playbook_presence": CLIENT,
    "api.webui.routes_actions._ACTION_LOCKS": LOCK,
    "api.webui.routes_actions._FINDING_LOCKS": LOCK,
    "api.webui.routes_campaign_case._CASE_LOCKS": LOCK,
    "api.webui.routes_chat_actions._RUNNING": STORE,
    "api.webui.routes_hosts._live_sort_kept": CLIENT,
    "api.webui.routes_rule_decisions._LOCKS": LOCK,
    "audit.redact._close_re": PURE,
    "audit.redact._escaped_end_re": PURE,
    "audit.redact._is_secret_name": PURE,
    "audit.redact._opened_end_re": PURE,
    "bootstrap_credential._GENERATED_CACHE": START,
    "campaigns.case_comments._LOCKS": LOCK,
    "campaigns.case_comments._STATE": "The demo binds None.",
    "campaigns.refresh._LISTENER": START,
    "campaigns.service._ACTIVITY_CHECKED": STORE,
    "campaigns.service._EVENT_LOCKS": LOCK,
    "campaigns.service._LAST": STORE,
    "campaigns.service._LOCKS": LOCK,
    "campaigns.service._NO_END_PAIRS": STORE,
    "campaigns.service._READ_FAILED": STORE,
    "config._V1_DROP_LOGGED": LOGGED,
    "config.get_settings": START,
    "demo.edge._COOKIES": "The signing key of each registry, which no answer holds.",
    "demo.edge._RUNNING": TASKS,
    "demo.edge._WATCHES": "The connections of each server and their times, with no text.",
    "demo.edge._counts_file": "Numbers of requests for the load check, with no text.",
    "demo.egress._added": START,
    "demo.egress._allowed": START,
    "demo.egress.refused": "The targets that the hook refused, for the tests and the log.",
    "demo.egress.seen": "The address of the demo grid, for the tests.",
    "demo.model.load_script": STATIC,
    "enrichment.discovery._load_public_tlds": STATIC,
    "hunting.campaign_hunt._LOCKS": LOCK,
    "hunting.catalog_tiers._REFUSED": LOGGED,
    "hunting.lead_hunt._STARTS": LOCK,
    "hunting.prior_sweep._LOGGED_BLIND": OFF,
    "metrics._GLOBAL": "Counts with no text. The demo refuses /metrics.",
    "notify._dedup_seen": OFF,
    "oracle.breaker.BREAKER": MODEL,
    "oracle.client._UNCONFIGURED_WARNED": MODEL,
    "oracle.client._agg_field_names": STATIC,
    "oracle.client._agg_leaf_keys": STATIC,
    "oracle.client._static_tool_definitions": STATIC,
    "oracle.redact._label_domain_re": MODEL,
    "oracle.redact._structural_keys": STATIC,
    "so_client.fields._AGG_FIELD_CACHE": "The name of a field of an index. A write changes none.",
    "so_client.inventory._CACHE": CLIENT,
    "so_client.oql._WHITELIST": STATIC,
    "store.auth.login_ip_throttle": OFF,
    "store.auth.login_throttle": OFF,
    "store.auth.password_change_throttle": OFF,
    "store.db._MODE_WARNED": LOGGED,
    "store.host_dossier._env_profile_cache": STORE,
    "store.leads._grid_error_types": STATIC,
    "store.leads._techniques_by_analytic": STATIC,
    "tools._registry._REGISTRY": STATIC,
    "tools.write_exec._CUTS": TASKS,
    "webui.autotriage._HOLD_LOGGED": LOGGED,
    "webui.autotriage._NOT_ACKED_LOGGED": LOGGED,
    "webui.bulk_verbs._HANDLERS": STATIC,
    "webui.chat_actions.registry.EXCLUDED": STATIC,
    "webui.chat_actions.registry.REGISTRY": STATIC,
    "webui.chat_turn._PROGRESS_TASKS": TASKS,
    "webui.feed_hold._CACHE": CLIENT,
    "webui.hunt_manager._START_LOCKS": LOCK,
    "webui.inproc._RUNNING": TASKS,
}

_CHANGES = {
    *("add", "append", "appendleft", "clear", "discard", "extend", "insert", "move_to_end"),
    *("pop", "popitem", "remove", "setdefault", "update"),
}


class _Changed(ast.NodeVisitor):
    """The names that a function of the module rebinds or changes in place."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self._depth = 0

    def _inside(self, node: ast.AST) -> None:
        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _inside

    def _name(self, node: ast.AST) -> None:
        name = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", None)
        if self._depth and name:
            self.names.add(name)

    def visit_Global(self, node: ast.Global) -> None:
        self.names.update(node.names)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._name(node.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute) and node.func.attr in _CHANGES:
            self._name(node.func.value)
        self.generic_visit(node)


def _holds_state(value: Any, *, changed: bool) -> bool:
    kind = type(value)
    if hasattr(value, "cache_clear"):
        return True
    if isinstance(
        value,
        (weakref.WeakKeyDictionary, weakref.WeakValueDictionary, weakref.WeakSet, asyncio.Lock),
    ):
        return True
    if changed and not callable(value):
        return True
    frozen = dataclasses.is_dataclass(kind) and kind.__dataclass_params__.frozen  # type: ignore[attr-defined]
    plain = isinstance(value, (type, BaseModel, BaseException)) or frozen
    return kind.__module__.startswith("soc_ai") and not plain


def _state_of(module: ModuleType, source: str) -> set[str]:
    """The names at the top of the module that hold a state."""
    tree = ast.parse(source)
    changed = _Changed()
    changed.visit(tree)
    top: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            top |= {target.id for target in node.targets if isinstance(target, ast.Name)}
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            top.add(node.target.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top.add(node.name)
    return {
        name
        for name in top
        if hasattr(module, name)
        and _holds_state(getattr(module, name), changed=name in changed.names)
    }


# The optional packages of the statistics model. The image of the demo has none of them.
_NEEDS = {"soc_ai.hunting.estate_model.fit": "numpy"}


def test_each_shared_name_of_a_module_has_a_reason() -> None:
    found = set()
    for info in pkgutil.walk_packages(soc_ai.__path__, "soc_ai."):
        needs = _NEEDS.get(info.name)
        if (
            ".migrations" in info.name
            or info.name.endswith("__main__")
            or (needs is not None and find_spec(needs) is None)
        ):
            continue
        module = importlib.import_module(info.name)
        if module.__file__ is None:
            continue
        source = Path(module.__file__).read_text(encoding="utf-8")
        found |= {
            f"{info.name.removeprefix('soc_ai.')}.{name}" for name in _state_of(module, source)
        }
    assert found - set(REASONS) == set(), "read what the name holds, and add its reason"
    assert set(REASONS) - found == set(), "this name is gone"


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("KEPT = {}\ndef read(key):\n    KEPT[key] = 1", {"KEPT"}),
        ("KEPT = []\ndef read(key):\n    KEPT.append(key)", {"KEPT"}),
        ("KEPT = None\ndef read(key):\n    global KEPT\n    KEPT = key", {"KEPT"}),
        ("import functools\n@functools.cache\ndef read(key):\n    return key", {"read"}),
        ("import weakref\nKEPT = weakref.WeakKeyDictionary()", {"KEPT"}),
        ("WORDS = {'a': 1}\ndef read(key):\n    return WORDS[key]", set()),
    ],
)
def test_the_scan_finds_a_new_cache(source: str, found: set[str]) -> None:
    module = ModuleType("planted")
    exec(source, module.__dict__)
    assert _state_of(module, source) == found
