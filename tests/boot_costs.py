"""The two costs of an app boot that every test paid again.

A profile of tests/test_webui_api.py (297 tests, 267 boots) gave 66% of its
time to ``create_app()``. ``include_router`` builds each of the 260 API routes
again for each app: it reads the signature of the endpoint and of each
dependency, and it makes a pydantic validator for each parameter and each
response model. The input is the code of the product, so the result is the same
each time. The next 8% parsed the 18 YAML files of the shipped hunt catalog.

:func:`install` keeps both results for the life of the worker process.

What a test still owns: its app, each ``APIRoute`` object, the containers of
that route, the tree of dependants that the request handler reads, the handler
itself, the ``dependency_overrides`` of the app, and each ``HuntSpec``. What the
apps share is the analysed parameters and their validators, which FastAPI only
reads.

When the kept result does not apply, the real constructor runs:

* A route whose endpoint is not a module-level function of ``soc_ai``. A probe
  route that a test declares is never kept.
* A route with other arguments. Each argument is part of the key.
* A route with an annotation that reads another object now. The annotations of
  the product are strings, and FastAPI resolves them against the module when it
  builds the route. A test that patches the model of a body in a route module
  must therefore get a route with its patch, and the next test must not. Each
  kept route records the names its annotations read, with the objects.

tests/test_boot_costs.py holds this module to those rules.
"""

from __future__ import annotations

import ast
import builtins
import dataclasses
import inspect
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from fastapi.datastructures import DefaultPlaceholder
from fastapi.dependencies.models import Dependant
from fastapi.params import Depends
from fastapi.routing import APIRoute, request_response
from soc_ai.hunting import spec as hunt_spec

_MISSING = object()
# The attributes that belong to one app. They are never kept.
_PER_APP = ("app", "dependency_overrides_provider")

_PLAIN = frozenset({type(None), bool, int, float, str, bytes})
_DEPENDANT_LISTS = tuple(f.name for f in dataclasses.fields(Dependant) if f.default_factory is list)
_DEPENDANT_CACHED_LISTS = ("_security_dependencies", "oauth_scopes")

real_route_init = APIRoute.__init__
real_load_spec = hunt_spec.load_spec


@dataclasses.dataclass(frozen=True)
class _Name:
    """One dotted name that an annotation reads, and the object it named."""

    scope: dict[str, Any]
    path: tuple[str, ...]
    value: Any

    def unchanged(self) -> bool:
        return _resolve(self.scope, self.path) is self.value


@dataclasses.dataclass(frozen=True)
class _KeptRoute:
    attributes: dict[str, Any]
    names: tuple[_Name, ...]
    # Holds each argument alive, so that no id() in the key is used again.
    arguments: tuple[Any, ...]


_routes: dict[Any, _KeptRoute] = {}
_specs: dict[tuple[str, str], hunt_spec.HuntSpec] = {}


def _resolve(scope: dict[str, Any], path: tuple[str, ...]) -> Any:
    value = scope.get(path[0], _MISSING)
    if value is _MISSING:
        value = getattr(builtins, path[0], _MISSING)
    for attribute in path[1:]:
        value = getattr(value, attribute, _MISSING)
    return value


def _dotted(node: ast.AST) -> tuple[str, ...] | None:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        parent = _dotted(node.value)
        return None if parent is None else (*parent, node.attr)
    return None


def _names_in(annotation: str) -> Iterator[tuple[str, ...]]:
    for node in ast.walk(ast.parse(annotation, mode="eval")):
        path = _dotted(node)
        if path is not None:
            yield path


def _calls(dependant: Dependant) -> Iterator[Callable[..., Any]]:
    if dependant.call is not None:
        yield dependant.call
    for child in dependant.dependencies:
        yield from _calls(child)


def _names_read(dependant: Dependant) -> tuple[_Name, ...]:
    """Every name that the annotations of the endpoint and its dependencies read."""
    found: dict[tuple[int, tuple[str, ...]], _Name] = {}
    for call in _calls(dependant):
        scope = getattr(inspect.unwrap(call), "__globals__", {})
        signature = inspect.signature(call)
        annotations = [p.annotation for p in signature.parameters.values()]
        for annotation in (*annotations, signature.return_annotation):
            if isinstance(annotation, str):
                for path in _names_in(annotation):
                    found[(id(scope), path)] = _Name(scope, path, _resolve(scope, path))
    return tuple(found.values())


def _freeze(value: Any) -> Any:
    """A hashable key for one argument: by value for plain data, by identity otherwise."""
    if type(value) in _PLAIN:
        return (type(value), value)
    if type(value) in (list, tuple):
        return (type(value), tuple(_freeze(v) for v in value))
    if type(value) in (set, frozenset):
        return (type(value), frozenset(_freeze(v) for v in value))
    if type(value) is dict:
        return (dict, tuple((_freeze(k), _freeze(v)) for k, v in value.items()))
    if isinstance(value, DefaultPlaceholder):
        return (DefaultPlaceholder, _freeze(value.value))
    if isinstance(value, Depends):
        fields = dataclasses.fields(value)
        return (type(value), tuple(_freeze(getattr(value, f.name)) for f in fields))
    return (object, id(value))


def _is_product_endpoint(endpoint: Any) -> bool:
    return (
        inspect.isfunction(endpoint)
        and endpoint.__module__.startswith("soc_ai.")
        and "<locals>" not in endpoint.__qualname__
    )


def _own_containers(attributes: dict[str, Any]) -> dict[str, Any]:
    return {k: v.copy() if type(v) in (list, dict, set) else v for k, v in attributes.items()}


def _own_dependant(dependant: Dependant) -> Dependant:
    """The same tree with lists of its own. The parameters in the lists are shared.

    An app holds about 1,900 dependants, so this writes the attributes straight
    to a new object: ``copy.copy()`` took two thirds of the boot.
    """
    attributes = dependant.__dict__.copy()
    for name in _DEPENDANT_LISTS:
        attributes[name] = attributes[name][:]
    for name in _DEPENDANT_CACHED_LISTS:
        # FastAPI computes a cached property again when it reads it.
        attributes.pop(name, None)
    attributes["dependencies"] = [_own_dependant(child) for child in dependant.dependencies]
    own = object.__new__(Dependant)
    own.__dict__.update(attributes)
    return own


def _own_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    own = _own_containers(attributes)
    own["dependant"] = _own_dependant(attributes["dependant"])
    own["_flat_dependant"] = _own_dependant(attributes["_flat_dependant"])
    return own


def _route_init(self: APIRoute, path: str, endpoint: Callable[..., Any], **options: Any) -> None:
    if type(self) is not APIRoute or not _is_product_endpoint(endpoint):
        real_route_init(self, path, endpoint, **options)
        return
    provider = options.get("dependency_overrides_provider")
    shared = {k: v for k, v in options.items() if k != "dependency_overrides_provider"}
    key = (path, id(endpoint), _freeze(shared))
    kept = _routes.get(key)
    if kept is not None and all(name.unchanged() for name in kept.names):
        self.__dict__.update(_own_attributes(kept.attributes))
        self.dependency_overrides_provider = provider
        self.app = request_response(self.get_route_handler())
        return
    real_route_init(self, path, endpoint, **options)
    if kept is None:
        built = {k: v for k, v in self.__dict__.items() if k not in _PER_APP}
        _routes[key] = _KeptRoute(
            _own_attributes(built), _names_read(self.dependant), (endpoint, shared)
        )


def _load_spec(path: Path) -> hunt_spec.HuntSpec:
    """The real loader, once for each text of a shipped spec. The caller gets a copy."""
    if path.parent != hunt_spec.CATALOG_DIR:
        return real_load_spec(path)
    key = (path.stem, path.read_text())
    if key not in _specs:
        _specs[key] = real_load_spec(path)
    return _specs[key].model_copy(deep=True)


def install() -> None:
    """Keep the built routes and the parsed catalog for the life of the process."""
    APIRoute.__init__ = _route_init  # type: ignore[method-assign]
    hunt_spec.load_spec = _load_spec
