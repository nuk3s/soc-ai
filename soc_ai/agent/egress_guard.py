"""General cloud-egress guard for the ANALYST model path.

When the operator points ``settings.analyst_model`` at a cloud provider, every
payload the triage/hunt/chat agents send to that model — enriched alert
context, composed prompts, and tool results — is a privacy leak unless the
internal identifiers in it are redacted first.  The Oracle second-opinion path
already solved this with a reversible redaction tunnel
(:mod:`soc_ai.oracle.sanitize` / :mod:`soc_ai.oracle.redact`); this module
generalises the same primitives into a guard object the entrypoints can hang
on the :class:`~soc_ai.agent.context.InvestigationContext`.

One :class:`EgressGuard` instance holds ONE
:class:`~soc_ai.oracle.sanitize.Mapping` for its whole lifetime (one
investigation / hunt / chat-turn set), so the same real value always maps to
the same opaque label (``IP_01``, ``HOST_02``, …) across every payload of that
run — the model's cross-references between prompt, tool results, and its own
output stay consistent, and every label in the model's output can be restored
to the real value before storage/display.

Scope boundary (deliberate): the Oracle path keeps its OWN independent
sanitize/residue/desanitize pipeline in :mod:`soc_ai.oracle.client` — do NOT
refactor the oracle code onto this guard.  The Oracle pipeline is
adjudication-shaped (fail-closed residue sweep, refuse the whole adjudication on
leak); this guard is loop-shaped (many payloads, stable labels, reversible at
the tool boundary, best-effort ``check_or_raise``).

Update (2026-08-27, Oracle tool loop): when ``oracle_tools_enabled`` is on the
Oracle is ALSO loop-shaped — it runs the read-only ``oracle`` tool surface
between sanitize and verdict (design ``docs/dev/design/2026-08-27-oracle-tool-use.md``).
That path takes this guard's *shape* (stable labels across many payloads,
reversible at the tool boundary — see :class:`~soc_ai.oracle.client.OracleToolGuard`,
a thin wrapper bound to the adjudication ``Mapping``) while keeping the Oracle
pipeline's *strictness*: it sanitizes each tool result field-aware through
``sanitize_case`` (not plain ``sanitize``), refuses a hallucinated label rather
than executing, and fails the WHOLE adjudication closed on any wire-level
residue — never this guard's best-effort mode. It stays its OWN guard bound to
its OWN mapping, NOT a shared ``ctx.egress_guard``: when the analyst model is
also cloud there are two mappings alive at once, and the orchestrator's
cross-restore already handles that seam. So the "do NOT refactor onto this
guard" rule stands — the tool-running Oracle mirrors the shape, it does not
share the object.

Update (2026-12-21, finding P1 of review 3): the guard no longer uses the plain
shape-based :func:`~soc_ai.oracle.sanitize.sanitize`. That function has no rule
for a bare user name, a host name that sits in a field, or a NetBIOS name, so
``user.name: jdoe`` and ``host.name: filesrv`` reached the cloud model in clear.
The guard now runs the Oracle's field-aware pass
(:func:`~soc_ai.oracle.redact.sanitize_case`) on its ONE lifetime mapping, for
dicts, lists and JSON text. A plain string goes through the same pass, so a name
the guard learned from a field earlier in the run is replaced in later free text
(prompts, chat turns, text tool results). The Oracle's allow-known-safe backstop
is NOT applied here: it masks every unclassified scalar, which the analyst loop
cannot afford, and the analyst path keeps its best-effort default.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import logging
import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from soc_ai.oracle._evidence_words import is_evidence_user, is_evidence_word
from soc_ai.oracle.client import _ORACLE_REKEY_KEY, _oracle_rekey_identifiers
from soc_ai.oracle.identifiers import effective_internal_identifiers
from soc_ai.oracle.redact import (
    _build_learned_re,
    _drop_internal_domain_after_label,
    _structural_keys,
    sanitize_case,
)
from soc_ai.oracle.sanitize import (
    Mapping,
    OracleUnknownLabelError,
    Replacement,
    _resolve_suffixes,
    desanitize,
    find_unknown_oracle_labels,
    keep_each_key,
    redaction_replacements,
    redaction_summary,
    unsafe_residue,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from soc_ai.config import Settings

_LOGGER = logging.getLogger(__name__)

# The key a non-dict payload is wrapped under so the field-aware harvest can walk
# it (the same wrapper the Oracle tool guard uses). Never on the wire.
_WRAP_KEY = "result"

# The JSON layouts the analyst path serializes with: pydantic's
# ``model_dump_json`` (compact), ``json.dumps`` defaults, and an indented dump.
# A JSON payload is written back in the layout it arrived in, so the redaction
# changes the values and nothing else.
_JSON_LAYOUTS: tuple[dict[str, Any], ...] = (
    {"separators": (",", ":")},
    {},
    {"indent": 2},
)


# How deep a JSON text inside a string field is opened: an EVE ``message`` that
# holds JSON, and a JSON text inside that. A deeper one takes the plain pass.
# Level 4 took the plain pass, so a host name in it left (the D4 part of the
# recheck); 6 levels cover each layout the grid writes.
_MAX_JSON_TEXT_DEPTH = 6

# The most labels that :meth:`EgressGuard.export_labels` writes into the meta
# of one chat answer. A chat that names more names keeps the first ones.
_MAX_EXPORTED_LABELS = 2000

# A label of the mapping: its category and its number.
_LABEL_RE = re.compile(r"(USER|HOST|IP|MAC|EMAIL)_(\d+)")
# A label as a token of a text.
_LABEL_TOKEN_RE = re.compile(r"\b(USER|HOST|IP|MAC|EMAIL)_(\d+)\b")

# The private keys of a JSON text that :meth:`EgressGuard.sanitize_obj` opened
# inside a dict or a list. The NUL bytes keep them apart from any real key. The
# pass reads the parsed value under ``_JSON_VALUE_KEY``, so a field inside the
# text keeps its role (``message.http.hostname`` ends in ``hostname``). The
# layout key holds the text around the JSON and the ``json.dumps`` options, so
# the text is written back as it arrived. Never on the wire.
_JSON_VALUE_KEY = "\x00json_text\x00"
_JSON_LAYOUT_KEY = "\x00json_layout\x00"
# The private key of a text of JSON lines: one JSON value on each line.
_JSON_LINES_KEY = "\x00json_lines\x00"


def _prefixed_json(text: str) -> tuple[int, dict[str, Any] | list[Any]] | None:
    """(the start, the parsed value) of a JSON container after a text prefix.

    ``EVE: {"http": ...}`` holds one JSON object after a label. The text after
    the JSON may hold white space only.
    """
    starts = [i for i in (text.find("{"), text.find("[")) if i > 0]
    if not starts:
        return None
    start = min(starts)
    parsed = _json_container(text[start:])
    return (start, parsed) if parsed is not None else None


def _json_lines(text: str) -> list[str] | None:
    """The lines of *text* when each line that holds text is one JSON container."""
    if "\n" not in text:
        return None
    lines = text.split("\n")
    filled = [line for line in lines if line.strip()]
    if len(filled) < 2 or any(_json_container(line) is None for line in filled):
        return None
    return lines


def _json_container(text: str) -> dict[str, Any] | list[Any] | None:
    """The parsed object when *text* is one JSON object or array, else None."""
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        # A deeply nested text raises RecursionError in the parser (finding
        # D12). It then takes the plain pass, like any text that is no JSON.
        return None
    if not isinstance(parsed, (dict, list)) or not _nesting_within(parsed, _MAX_JSON_NESTING):
        # A text the parser reads but the recursive passes cannot walk takes
        # the plain pass too. Its values still meet each text rule.
        return None
    return parsed


# The deepest JSON value the field-aware pass walks. Its walkers recurse once a
# level, so a text of 3,000 brackets raised RecursionError (finding D12).
_MAX_JSON_NESTING = 64


def _nesting_within(value: Any, limit: int) -> bool:
    """True when *value* nests no deeper than *limit* dicts and lists."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            return False
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return True


def _open_json_texts(obj: Any, depth: int = 0) -> Any:
    """A copy of *obj* in which each string that holds one JSON object or
    array is replaced by its parsed value under the private keys.

    The field-aware pass gives a field role to a key inside a dict only. A
    Suricata alert keeps its whole EVE record as JSON text in ``message``, so
    ``http.hostname`` and ``smb.ntlmssp.host`` inside it went out in clear
    (finding D4). :func:`_close_json_texts` writes each one back as text.
    """
    if isinstance(obj, str):
        if depth >= _MAX_JSON_TEXT_DEPTH:
            return obj
        parsed = _json_container(obj)
        if parsed is None:
            # Two forms the plain pass read as text (the D4 part of the
            # recheck): JSON after a text prefix, and JSON lines.
            prefixed = _prefixed_json(obj)
            if prefixed is not None:
                start, value = prefixed
                body = obj[start:].strip()
                return {
                    _JSON_VALUE_KEY: _open_json_texts(value, depth + 1),
                    _JSON_LAYOUT_KEY: [
                        obj[:start],
                        obj[start + len(body) :],
                        _json_layout(value, body),
                    ],
                }
            lines = _json_lines(obj)
            if lines is not None:
                return {_JSON_LINES_KEY: [_open_json_texts(line, depth) for line in lines]}
            return obj
        body = obj.strip()
        start = obj.index(body[0])
        return {
            _JSON_VALUE_KEY: _open_json_texts(parsed, depth + 1),
            _JSON_LAYOUT_KEY: [obj[:start], obj[start + len(body) :], _json_layout(parsed, body)],
        }
    if isinstance(obj, dict):
        return {k: _open_json_texts(v, depth) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_open_json_texts(v, depth) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_open_json_texts(v, depth) for v in obj)
    return obj


def _close_json_texts(obj: Any) -> Any:
    """The inverse of :func:`_open_json_texts`, on the sanitized copy."""
    if isinstance(obj, dict):
        if set(obj) == {_JSON_VALUE_KEY, _JSON_LAYOUT_KEY}:
            lead, trail, layout = obj[_JSON_LAYOUT_KEY]
            value = _close_json_texts(obj[_JSON_VALUE_KEY])
            return f"{lead}{json.dumps(value, **layout)}{trail}"
        if set(obj) == {_JSON_LINES_KEY}:
            return "\n".join(str(_close_json_texts(line)) for line in obj[_JSON_LINES_KEY])
        return {k: _close_json_texts(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_close_json_texts(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_close_json_texts(v) for v in obj)
    return obj


def _json_layout(parsed: Any, text: str) -> dict[str, Any]:
    """The ``json.dumps`` options that reproduce *text*, compact when none does."""
    for ascii_only in (False, True):
        for layout in _JSON_LAYOUTS:
            if json.dumps(parsed, ensure_ascii=ascii_only, **layout) == text:
                return {"ensure_ascii": ascii_only, **layout}
    return {"ensure_ascii": False, **_JSON_LAYOUTS[0]}


# The end of a quoted key of a JSON text, also of an escaped one.
_KEY_END_RE = re.compile(r'\\*"\s*:')
# The border of a learned value in :func:`_build_learned_re`, and the same border
# after an escaped line break or tab of a JSON text. The enriched alert stands in
# a prompt as JSON text, where ``Account Name:\t\tjdoe`` holds a ``t`` before the
# name.
_LEARNED_BORDER = r"(?<!\w)"
_ESCAPE_BORDER = r"(?<=\\[nrt])"
# The end of a quoted key or value of a JSON text, also of a Python literal.
_QUOTE_END_RE = re.compile(r"""["']\s*[:,\]}]""")
# The longest dotted field name that :func:`_is_field_name` reads.
_MAX_FIELD_NAME = 80


def _backslashes_before(text: str, end: int) -> int:
    """The count of the backslashes that stand directly before *end*."""
    start = end
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    return end - start


def _quote_levels(text: str) -> frozenset[int]:
    """The count of backslashes before each closing quote of the JSON in *text*.

    0 for a JSON text, 1 for a JSON text inside its string, 3 one level deeper.
    An empty set means that *text* holds no JSON. A payload that is cut has no
    end, so no parser can read it here.
    """
    return frozenset(_backslashes_before(text, m.start()) for m in _QUOTE_END_RE.finditer(text))


def _is_escape(text: str, end: int, levels: frozenset[int]) -> bool:
    """True when the backslashes before *end* write a line break or a tab.

    An escape has one backslash more than the quotes of its level, and a
    backslash of the value takes twice that count. So ``C:\\\\tops1`` of a JSON
    text is a path and holds no tab.
    """
    count = _backslashes_before(text, end)
    return any(count % (2 * (level + 1)) == level + 1 for level in levels)


def _is_field_name(text: str, start: int, end: int) -> bool:
    """True when the match is a part of a field name, such as ``user`` of ``user.name``.

    A user can have the name ``user`` or ``source``. The label would then break
    each query of the log. The match counts as a field when it is a segment of a
    field rule, and it is a quoted key or stands in a dotted name whose other
    segments are words of the evidence.
    """
    keys = _structural_keys()
    if text[start:end].lower() not in keys:
        return False
    if text[start - 1 : start] == '"' and _KEY_END_RE.match(text, end):
        return True
    # A longer dotted text is no field name. The limit also bounds the work on a
    # text that repeats the name.
    first, last = max(0, start - _MAX_FIELD_NAME), min(len(text), end + _MAX_FIELD_NAME)
    while start > first and (text[start - 1].isalnum() or text[start - 1] in "._"):
        start -= 1
    while end < last and (text[end].isalnum() or text[end] in "._"):
        end += 1
    if end - start > _MAX_FIELD_NAME:
        return False
    segments = text[start:end].strip(".").lower().split(".")
    return len(segments) > 1 and all(s in keys or is_evidence_word(s) for s in segments)


class _LearnedRelabel:
    """The replacement of the learned values of a guard, for one model request.

    It replaces learned values only. No shape rule runs, so it learns nothing
    and a worked example of a prompt (``workstation-01``) stays.
    """

    def __init__(
        self,
        mapping: Mapping,
        learned_re: re.Pattern[str],
        *,
        suffixes: tuple[str, ...],
        static: tuple[str, ...],
        allowlist: tuple[str, ...],
    ) -> None:
        self._forward = mapping.forward
        self._folded: dict[str, str] = {}
        for value, label in mapping.forward.items():
            self._folded.setdefault(value.lower(), label)
        escaped = _ESCAPE_BORDER + learned_re.pattern.removeprefix(_LEARNED_BORDER)
        self._patterns = (learned_re, re.compile(escaped, re.IGNORECASE))
        self._suffixes = suffixes
        self._static = static
        self._allowlist = tuple(t for t in allowlist if t)

    def text(self, text: str, *, prompt: bool = False) -> str:
        """*text* with each learned value replaced. ``prompt`` keeps the static text."""
        out = text
        kept_texts = (*self._allowlist, *self._static) if prompt else self._allowlist
        for escaped, pattern in enumerate(self._patterns):
            source = out
            # None for the plain border, which needs no check of the escape.
            levels = _quote_levels(source) if escaped else None
            if levels is not None and not levels:
                break
            kept = [m.span() for t in kept_texts for m in re.finditer(re.escape(t), source)]

            def _one(
                m: re.Match[str], source: str = source, kept: Any = kept, levels: Any = levels
            ) -> str:
                start, end = m.span()
                if levels is not None and not _is_escape(source, start - 1, levels):
                    return m.group(0)
                if any(a <= start and end <= b for a, b in kept) or _is_field_name(
                    source, start, end
                ):
                    return m.group(0)
                value = m.group(0)
                return self._forward.get(value) or self._folded.get(value.lower(), value)

            out = pattern.sub(_one, source)
        low = out.lower()
        if out == text or not any(suffix in low for suffix in self._suffixes):
            return out
        # The short name of ``filesrv.corp.example.com`` leaves the domain behind.
        return _drop_internal_domain_after_label(out, self._suffixes)

    def value(self, obj: Any, *, args: bool = False) -> Any:
        """*obj* with each learned value replaced. ``args`` keeps every key.

        The key of a tool argument is the name of a parameter.
        """
        opened = _open_json_texts(obj)
        out = self._walk(opened, args=args)
        # The layout of a JSON text can change when it is written back, so an
        # unchanged value stays as it is.
        return obj if out == opened else _close_json_texts(out)

    def _walk(self, obj: Any, *, args: bool) -> Any:
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            if _JSON_LAYOUT_KEY in obj:
                lead, trail, layout = obj[_JSON_LAYOUT_KEY]
                return {
                    _JSON_VALUE_KEY: self._walk(obj[_JSON_VALUE_KEY], args=args),
                    _JSON_LAYOUT_KEY: [self.text(lead), self.text(trail), layout],
                }
            return keep_each_key(
                (k if args else self._key(k), self._walk(v, args=args)) for k, v in obj.items()
            )
        if isinstance(obj, list):
            return [self._walk(v, args=args) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self._walk(v, args=args) for v in obj)
        return obj

    def _key(self, key: Any) -> Any:
        """A key that names a user or a host is replaced. A field name stays."""
        if not isinstance(key, str) or key.lower() in _structural_keys() or is_evidence_user(key):
            return key
        return self.text(key)


def rewrite_message_parts(
    messages: list[Any], rewrite: Callable[[Any, str, Any], Any]
) -> list[Any]:
    """A copy of *messages* with the ``content`` and the ``args`` of each part rewritten.

    ``rewrite`` gets the part, the name of the attribute and its value. A part
    or a message of another shape stays as it is, and an unchanged part stays
    the same object.
    """
    out: list[Any] = []
    for msg in messages:
        parts = getattr(msg, "parts", None)
        if not parts or not dataclasses.is_dataclass(msg) or isinstance(msg, type):
            out.append(msg)
            continue
        new_parts: list[Any] = []
        for part in parts:
            changes: dict[str, Any] = {}
            if dataclasses.is_dataclass(part) and not isinstance(part, type):
                for attr in ("content", "args"):
                    value = getattr(part, attr, None)
                    if isinstance(value, (str, dict, list, tuple)):
                        rewritten = rewrite(part, attr, value)
                        if rewritten != value:
                            changes[attr] = rewritten
            new_parts.append(dataclasses.replace(part, **changes) if changes else part)
        out.append(dataclasses.replace(msg, parts=new_parts))
    return out


class EgressResidueError(Exception):
    """A composed outbound payload still carried internal identifiers.

    Raised by :meth:`EgressGuard.check_or_raise` when fail-closed mode is on and
    the INDEPENDENT :func:`~soc_ai.oracle.sanitize.unsafe_residue` sweep found
    identifiers that survived sanitization on the final outbound string.  The
    orchestrator catches it, refuses to call the analyst model, and lands a
    pipeline-error verdict.

    ``leaked`` holds the human-readable leak descriptions from
    :func:`~soc_ai.oracle.sanitize.unsafe_residue` — used ONLY for the count and
    for local diagnostics.  It MUST NOT be echoed into the persisted report or
    the audit payload (that would leak the very values the block exists to
    protect); callers surface ``len(leaked)`` and the leaked CLASS, never the
    values.
    """

    def __init__(self, leaked: list[str]) -> None:
        self.leaked = leaked
        # The message names only the COUNT — never the values — so an exception
        # string that lands in a log/summary cannot itself become the leak.
        super().__init__(
            f"{len(leaked)} internal identifier(s) survived sanitization on an "
            "analyst-egress payload"
        )


class EgressGuard:
    """Reversible redaction tunnel for one investigation / hunt / chat run.

    Construct once per run (via :meth:`for_settings` in the entrypoints) and
    attach to ``ctx.egress_guard``; every sanitize/desanitize call then shares
    the same :class:`~soc_ai.oracle.sanitize.Mapping`, keeping labels stable
    across the run's payloads.
    """

    def __init__(
        self,
        *,
        extra_hosts: tuple[str, ...],
        extra_suffixes: tuple[str, ...],
        allowlist: tuple[str, ...] = (),
    ) -> None:
        """Args mirror the oracle sanitizer's kwargs (they are threaded verbatim).

        Args:
            extra_hosts: Bare internal hostnames to redact beyond the
                shape/suffix rules (typically the *effective* set — env config
                unioned with DB-discovered identifiers).
            extra_suffixes: Internal DNS suffixes beyond the settings default.
            allowlist: Tokens that must pass through verbatim even if they
                would otherwise be redacted.
        """
        # ONE mapping for the guard's lifetime — label stability across every
        # sanitize/desanitize call of this run is the core invariant.
        self._mapping = Mapping()
        self._extra_hosts = extra_hosts
        self._extra_suffixes = extra_suffixes
        self._allowlist = allowlist
        # The values the field-aware pass declined to propagate into free text
        # (an AD realm, a short single-label name), for the guard's lifetime.
        # Fed back into every later pass so a later payload does not propagate
        # them either, and kept out of the residue sweep's learned set, exactly
        # as the Oracle client does for one case.
        self._no_propagate: set[str] = set()
        # The DNS domains the guard learned from the labelled host names, for
        # its lifetime (finding N6 of the recheck). Each later pass reads them
        # as internal suffixes, so an email or an FQDN of the domain in a later
        # payload is replaced too.
        self._learned_suffixes: set[str] = set()
        # The static text of the system prompts of this work, see
        # :meth:`keep_static`.
        self._static: list[str] = []

    def _case(self, case: dict[str, Any]) -> dict[str, Any]:
        """One field-aware pass over *case* on the lifetime mapping.

        Each JSON text inside the case is opened first, so its fields keep
        their roles, and written back after the pass.
        """
        opened: dict[str, Any] = _open_json_texts(case)
        sanitized = sanitize_case(
            opened,
            self._mapping,
            allowlist=self._allowlist,
            extra_hosts=self._extra_hosts,
            extra_suffixes=(*self._extra_suffixes, *sorted(self._learned_suffixes)),
            no_propagate_out=self._no_propagate,
            no_propagate_in=tuple(self._no_propagate),
            analyst=True,
            learned_suffixes_out=self._learned_suffixes,
        )
        closed: dict[str, Any] = _close_json_texts(sanitized)
        return closed

    def sanitize_obj(self, obj: Any, *, tool_name: str | None = None) -> Any:
        """Recursively redact internal identifiers in *obj* (str/dict/list/tuple).

        Field-aware, through :func:`~soc_ai.oracle.redact.sanitize_case`: a value
        in a host or user field (``host.name``, ``user.name``,
        ``TargetUserName``, ``WorkstationName`` and the like) is labelled by its
        field role, and every value the guard has learned so far is replaced
        wherever it appears in free text. A string that holds one JSON object or
        array is parsed, redacted field-aware and written back in its own layout.

        ``tool_name`` re-keys a known tool envelope (``t_field_values`` lists
        bare values under one ``field`` name) onto classifiable paths before the
        harvest, the same re-key the Oracle tool guard applies.
        """
        if isinstance(obj, str):
            parsed = _json_container(obj)
            if parsed is not None:
                redacted = self.sanitize_obj(parsed, tool_name=tool_name)
                body = obj.strip()
                start = obj.index(body[0])
                return (
                    obj[:start]
                    + json.dumps(redacted, **_json_layout(parsed, body))
                    + obj[start + len(body) :]
                )
            return self._case({_WRAP_KEY: obj})[_WRAP_KEY]
        if isinstance(obj, dict):
            rekey = _oracle_rekey_identifiers(tool_name, obj)
            if rekey:
                # A re-keyed VIEW of obj's own identifiers rides under a private
                # key so the harvest learns them; it is dropped after.
                wrapped = self._case({_ORACLE_REKEY_KEY: rekey, **obj})
                wrapped.pop(_ORACLE_REKEY_KEY, None)
                return wrapped
            return self._case(obj)
        if isinstance(obj, list):
            return self._case({_WRAP_KEY: obj})[_WRAP_KEY]
        if isinstance(obj, tuple):
            # Walked as a list, so the harvest reads its fields (finding D13).
            return tuple(self._case({_WRAP_KEY: list(obj)})[_WRAP_KEY])
        return obj

    def sanitize_text(self, text: str) -> str:
        """Redact internal identifiers in a single string (prompt/JSON blob)."""
        return str(self.sanitize_obj(text))

    def learn(self, obj: Any, *, tool_name: str | None = None) -> None:
        """Learn the identifiers of *obj* without sending it anywhere.

        A chat turn calls this with the alert of its investigation before it
        sanitizes the system prompt. The prompt names the alert's users and
        hosts in prose, where no field role marks them, so the guard must know
        them first. ``tool_name`` applies the re-key of a known tool result.
        """
        self.sanitize_obj(obj, tool_name=tool_name)

    # ----- The message log of a model request (finding M18) -----

    def keep_static(self, *texts: str) -> None:
        """Name repository text of a system prompt that :meth:`relabel_messages` keeps.

        The query guide names ``source.ip`` and ``event.module:zeek``. A user
        named ``source`` or a host named ``zeek`` would break those names for
        the rest of the work. A text of one word is not taken, because it could
        hide a name.
        """
        for text in texts:
            stripped = text.strip()
            if len(stripped.split()) > 1 and stripped not in self._static:
                self._static.append(stripped)

    def _relabel(self) -> _LearnedRelabel | None:
        learned_re = _build_learned_re(self._mapping, no_propagate=frozenset(self._no_propagate))
        if learned_re is None:
            return None
        return _LearnedRelabel(
            self._mapping,
            learned_re,
            suffixes=_resolve_suffixes((*self._extra_suffixes, *sorted(self._learned_suffixes))),
            static=tuple(self._static),
            allowlist=self._allowlist,
        )

    def relabel_messages(self, messages: list[Any]) -> list[Any]:
        """A copy of a message log with each value learned so far replaced.

        A prompt is sanitized once, and the model client sends it again with
        each request. A name that a later tool result taught the guard is
        replaced here, in the prompts, the tool results, the tool arguments and
        the answers of the model. The static text of a system prompt stays.
        """
        relabel = self._relabel()
        if relabel is None:
            return messages

        def _rewrite(part: Any, attr: str, value: Any) -> Any:
            if getattr(part, "part_kind", "") == "system-prompt":
                return relabel.text(value, prompt=True)
            if getattr(part, "part_kind", "") == "retry-prompt" and isinstance(value, list):
                # A list of pydantic errors. ``msg`` and ``loc`` are its field
                # names, and the model reads them also when a user has that name.
                return [
                    {k: relabel.value(v) for k, v in error.items()}
                    if isinstance(error, dict)
                    else relabel.value(error)
                    for error in value
                ]
            return relabel.value(value, args=attr == "args")

        out = rewrite_message_parts(messages, _rewrite)
        for i, msg in enumerate(out):
            instructions = getattr(msg, "instructions", None)
            if isinstance(instructions, str):
                text = relabel.text(instructions, prompt=True)
                if text != instructions:
                    out[i] = dataclasses.replace(msg, instructions=text)
        return out

    def relabel_prompt(self, text: str) -> str:
        """One system prompt or instruction text, by the rule of :meth:`relabel_messages`."""
        relabel = self._relabel()
        return text if relabel is None else relabel.text(text, prompt=True)

    def residue(self, text: str) -> list[str]:
        """Independent leak sweep over a FINAL composed outbound string.

        Delegates to :func:`~soc_ai.oracle.sanitize.unsafe_residue`, which
        re-implements identifier detection from scratch (it does NOT share code
        with :meth:`sanitize_text`) so a bug in the sanitize path cannot blind
        this safety net.  Threads the guard's own host/suffix/allowlist config
        plus the real values learned so far this run.

        Returns the human-readable leak descriptions from ``unsafe_residue`` —
        an EMPTY list means the string is clean.  Callers MUST refuse to
        transmit *text* when the result is non-empty (see
        :meth:`check_or_raise`).
        """
        # ``mapping.reverse`` maps opaque label -> real value, so its VALUES are
        # the real identifiers learned this run; any that still appear verbatim
        # in the composed string are residue (a sanitize miss).
        return unsafe_residue(
            text,
            allowlist=self._allowlist,
            extra_hosts=self._extra_hosts,
            extra_suffixes=(*self._extra_suffixes, *sorted(self._learned_suffixes)),
            # The learned set: a host name a text rule labelled in place only
            # (a 2-letter token, a common word) is not searched for elsewhere.
            # The values held back from propagation are excluded: they are
            # replaced only where a whole field equals them, so the same
            # substring inside a public name is not residue.
            known_values=tuple(
                v for v in self._mapping.learned_values() if v not in self._no_propagate
            ),
        )

    def check_or_raise(self, text: str, *, fail_closed: bool) -> None:
        """Fail closed on residual identifiers in a composed outbound string.

        When *fail_closed* is False this is a no-op (the current best-effort
        behavior — a sanitize miss still egresses).  When True, run
        :meth:`residue` and raise :class:`EgressResidueError` if it is
        non-empty, carrying the leak list so the caller can block the model call
        and land a pipeline error citing the COUNT (never the values).
        """
        if not fail_closed:
            return
        leaked = self.residue(text)
        if leaked:
            raise EgressResidueError(leaked)

    def desanitize_obj(self, obj: Any) -> Any:
        """Recursively restore opaque labels in *obj* to their real values."""
        return desanitize(obj, self._mapping)

    def desanitize_args(self, obj: Any) -> Any:
        """Restore the labels of a tool argument, and refuse a label this guard
        never allocated.

        A label the model invented (``HOST_99``) stayed as text, so the query
        ran against a placeholder and returned nothing, which reads as "no
        data" (finding D14). The tool boundary turns the
        :class:`~soc_ai.oracle.sanitize.OracleUnknownLabelError` into a tool
        error the model can correct, the same rule as the Oracle tool guard.
        """
        unknown = find_unknown_oracle_labels(obj, self._mapping)
        if unknown:
            raise OracleUnknownLabelError(unknown)
        return desanitize(obj, self._mapping)

    def unknown_labels(self, obj: Any) -> list[str]:
        """The label-shaped tokens of *obj* that this guard never allocated."""
        return find_unknown_oracle_labels(obj, self._mapping)

    def redaction_summary(self) -> dict[str, int]:
        """Per-category redaction counts for this guard's lifetime mapping.

        Delegates to :func:`~soc_ai.oracle.sanitize.redaction_summary` — the
        same ``{"IP": 3, "HOST": 1, …}`` shape the Oracle preview reports, and
        equally safe to log/display: counts only, never the redacted values.
        Used by the E5.2 analyst-path redaction preview so its summary chips
        render identically to the Oracle preview's.
        """
        return redaction_summary(self._mapping)

    def redaction_replacements(self) -> list[Replacement]:
        """Every (label ↔ value ↔ category) pair this guard has allocated.

        Read-only view of the lifetime mapping, via
        :func:`~soc_ai.oracle.sanitize.redaction_replacements`.  It DOES carry
        the real values — for the admin-gated redaction previews only (which
        already return the raw original to the same caller); never log it and
        never let it ride an egress payload.
        """
        return redaction_replacements(self._mapping)

    def known_names(self) -> list[tuple[str, str]]:
        """Each real value this guard learned, with its category.

        The web search and the page fetch remove these values from what they
        send out (finding P7 of review 3). The list carries real values: never
        log it and never let it ride a payload.

        The list leaves out a name that a free-text rule labelled in place
        only, the same rule as the residue sweep. It also leaves out a short
        name that only traffic names (a strict alias): the sender of a query
        for ``dnscat.corp.example`` must not stop a search for that tool. The
        full name stays in the list. It adds each learned DNS
        domain as a ``SUFFIX`` entry, so a name of that domain counts as
        internal in a search too.

        A HOST label whose value is a public dotted name (see
        :meth:`_is_public_host`) is left out with its short name: the
        ``http.hostname`` of an outbound request names the far end, which is
        the indicator that the search is for.
        """
        out: list[tuple[str, str]] = []
        m = self._mapping
        for value, label in m.forward.items():
            match = _LABEL_RE.fullmatch(label)
            if match is None or value in m.in_place_only or value in m.strict_aliases:
                continue
            if match.group(1) == "HOST" and self._is_public_host(m.reverse.get(label, value)):
                continue
            out.append((match.group(1), value))
        out.extend(("SUFFIX", s) for s in sorted(self._learned_suffixes))
        return out

    def _is_public_host(self, value: str) -> bool:
        """True for a dotted name that is not internal by the rule of a TLS server name.

        Internal: an address, a name of one label, a name on an internal or a
        learned suffix, and a name with a listed host as a label.
        """
        low = value.strip().lower().rstrip(".")
        if "." not in low or _is_ip(low):
            return False
        suffixes = _resolve_suffixes((*self._extra_suffixes, *self._learned_suffixes))
        if any(low.endswith(sfx) or low == sfx.lstrip(".") for sfx in suffixes):
            return False
        hosts = {h.strip().lower() for h in self._extra_hosts}
        return not any(label in hosts for label in low.split("."))

    def restore_public_names(self, obj: Any) -> Any:
        """Restore each HOST label of *obj* whose value is a public dotted name.

        The web search and the page fetch never restore a label in their
        argument, so no internal name leaves. A public name of an alert, such
        as the ``http.hostname`` of an outbound request, gets a HOST label too,
        and it is the external indicator that the search is for. Each other
        label stays as it is, and the tool removes it.
        """
        if isinstance(obj, str):

            def _one(m: re.Match[str]) -> str:
                if m.group(1) != "HOST":
                    return m.group(0)
                value = self._mapping.reverse.get(m.group(0))
                if value is None or not self._is_public_host(value):
                    return m.group(0)
                return value

            return _LABEL_TOKEN_RE.sub(_one, obj)
        if isinstance(obj, dict):
            return {k: self.restore_public_names(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.restore_public_names(v) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self.restore_public_names(v) for v in obj)
        return obj

    # ----- The label map of a chat (finding D9) -----

    def export_labels(self) -> dict[str, Any]:
        """The label map of this guard, for the meta of a stored chat answer.

        Each chat turn builds a new guard. A name that a tool result of turn 1
        taught the guard stood in clear in the stored answer, and turn 2 sent
        it in clear in the earlier answer (finding D9). The next turn of the
        same chat seeds its guard from this map with :meth:`seed_labels`. The
        map holds real values, so it stays in the local store and never goes
        into a payload. At most :data:`_MAX_EXPORTED_LABELS` labels.
        """
        m = self._mapping
        labels = list(m.reverse.items())[:_MAX_EXPORTED_LABELS]
        kept = {label for label, _ in labels}
        aliases = [
            [value, label]
            for value, label in m.forward.items()
            if label in kept and m.reverse.get(label) != value
        ][:_MAX_EXPORTED_LABELS]
        return {
            "version": 1,
            "labels": [[label, value] for label, value in labels],
            "aliases": aliases,
            "in_place": sorted(v for v in m.in_place_only if v in m.forward),
            "strict": sorted(v for v in m.strict_aliases if v in m.forward),
            "evidence": sorted(m.refused_words)[:_MAX_EXPORTED_LABELS],
            "held": sorted(self._no_propagate)[:_MAX_EXPORTED_LABELS],
            "suffixes": sorted(self._learned_suffixes),
        }

    def seed_labels(self, data: Any) -> None:
        """Seed this guard from the map of an earlier turn of the same chat.

        Each value keeps the label it had, so the earlier answers of the chat
        read with the labels the model saw. A malformed entry is skipped. Call
        it before the guard reads anything else, so no new label takes a
        number of the map.
        """
        if not isinstance(data, dict) or data.get("version") != 1:
            return
        m = self._mapping
        for entry in data.get("labels") or ():
            if not (isinstance(entry, list) and len(entry) == 2):
                continue
            label, value = entry
            match = _LABEL_RE.fullmatch(label) if isinstance(label, str) else None
            if match is None or not isinstance(value, str) or not value:
                continue
            if label in m.reverse or value in m.forward:
                continue
            category, number = match.group(1), int(match.group(2))
            m.forward[value] = label
            m.reverse[label] = value
            m.counters[category] = max(m.counters.get(category, 0), number)
            if category in ("HOST", "USER"):
                m.folded.setdefault(f"{category}:{value.casefold()}", label)
        for entry in data.get("aliases") or ():
            if isinstance(entry, list) and len(entry) == 2:
                value, label = entry
                if isinstance(value, str) and isinstance(label, str):
                    m.alias(value, label)
        for value in data.get("in_place") or ():
            if isinstance(value, str) and value in m.forward:
                m.in_place_only.add(value)
        for value in data.get("strict") or ():
            if isinstance(value, str) and value in m.host_aliases:
                m.hold_strict(value)
        words = {w.casefold() for w in data.get("evidence") or () if isinstance(w, str)}
        m.refused_words.update(words)
        m.protect(words)
        self._no_propagate.update(v for v in data.get("held") or () if isinstance(v, str))
        self._learned_suffixes.update(
            s for s in data.get("suffixes") or () if isinstance(s, str) and s.startswith(".")
        )

    @classmethod
    async def for_settings(
        cls,
        settings: Settings,
        db_sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    ) -> EgressGuard:
        """Build a guard with the deployment's effective internal identifiers.

        Mirrors how the Oracle client threads ``extra_hosts``/``extra_suffixes``:
        when a DB session factory is available, resolve the *effective* set
        (env config unioned with active detected/manual identifiers from the
        ``internal_identifier`` table, minus muted) via
        :func:`~soc_ai.oracle.identifiers.effective_internal_identifiers`.
        Best-effort: on any DB error — or with no session factory at all —
        fall back to the raw ``settings.oracle_extra_hosts`` /
        ``settings.oracle_internal_suffixes`` tuples, so a db-less caller
        (CLI / eval / tests) still gets the env-configured redaction floor.
        """
        hosts: tuple[str, ...] = tuple(settings.oracle_extra_hosts)
        suffixes: tuple[str, ...] = tuple(settings.oracle_internal_suffixes)
        if db_sessionmaker is not None:
            try:
                async with db_sessionmaker() as db:
                    effective = await effective_internal_identifiers(db, settings)
                hosts, suffixes = effective.hosts, effective.suffixes
            except Exception:
                # Never block an investigation on a DB hiccup — the env-config
                # floor still applies (the sanitizer re-adds the reserved
                # suffixes regardless), we just lose the DB-discovered names.
                _LOGGER.warning(
                    "egress_guard: failed to resolve effective internal identifiers; "
                    "falling back to env-config oracle_extra_hosts/oracle_internal_suffixes",
                    exc_info=True,
                )
        return cls(extra_hosts=hosts, extra_suffixes=suffixes)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def entity_identifiers(entities: Any) -> dict[str, Any]:
    """The field-aware form of ``[kind, value]`` entity pairs, for :meth:`EgressGuard.learn`.

    A lead, a hunt subject and a lead chat name their entities as pairs, and a
    prompt names them in prose where no field role marks them (finding N3 of
    the recheck). A host that is an address goes under ``related.ip``, any
    other host under ``host.name``. A user goes under ``user.name``. A logon
    name ``CORP\\jdoe`` or ``jdoe@corp`` also teaches the bare account, and its
    realm under the realm rule.
    """
    hosts: list[str] = []
    users: list[str] = []
    ips: list[str] = []
    realms: list[str] = []
    for pair in entities or ():
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            continue
        kind, value = pair
        if not isinstance(value, str) or not value.strip():
            continue
        value = value.strip()
        if kind in {"host", "ip"}:
            (ips if _is_ip(value) else hosts).append(value)
        elif kind == "user":
            users.append(value)
            realm, account = "", ""
            if "\\" in value:
                realm, account = value.split("\\", 1)
            elif "@" in value:
                account, realm = value.rsplit("@", 1)
            if account.strip():
                users.append(account.strip())
            if realm.strip():
                realms.append(realm.strip())
    out: dict[str, Any] = {}
    if hosts:
        out["host"] = {"name": hosts}
    if users:
        out["user"] = {"name": users}
    if ips:
        out["related"] = {"ip": ips}
    if realms:
        out["winlog"] = {"event_data": {"TargetDomainName": realms}}
    return out


def record_identifiers(row: Any, record_type: str) -> dict[str, Any]:
    """The names a soc-ai record holds as structure, in the field-aware form.

    The chat store tools project each record onto ``{type, id, title, time}``.
    For a machine the title is its name, and a campaign title names its
    machines in prose, so the guard must learn them from the record first
    (finding N1 of the recheck). A record type with no such structure gives
    an empty dict.
    """
    if not isinstance(row, dict):
        return {}
    hosts: list[str] = []
    ips: list[str] = []
    entities: list[Any] = []
    if record_type == "host":
        for key in ("name", "hostname"):
            if isinstance(row.get(key), str):
                hosts.append(row[key])
        for item in row.get("names") or ():
            if isinstance(item, dict) and isinstance(item.get("value"), str):
                hosts.append(item["value"])
        agent = row.get("agent")
        if isinstance(agent, dict) and isinstance(agent.get("name"), str):
            hosts.append(agent["name"])
        for key in ("primary_ip", "ip"):
            if isinstance(row.get(key), str):
                ips.append(row[key])
        ips.extend(a for a in row.get("addresses") or () if isinstance(a, str))
    for key in ("actors", "targets", "parties", "machines"):
        for party in row.get(key) or ():
            if not isinstance(party, dict):
                continue
            if isinstance(party.get("name"), str):
                hosts.append(party["name"])
            if isinstance(party.get("address"), str):
                ips.append(party["address"])
    raw_entities = row.get("entities")
    if isinstance(raw_entities, list):
        entities.extend(raw_entities)
    pairs = [*(["host", h] for h in hosts), *(["host", i] for i in ips), *entities]
    return entity_identifiers(pairs)


def claim_host_identifiers(hosts: Any) -> dict[str, Any]:
    """The field-aware form of finding hosts: ``filesrv (file server, 10.0.0.9)``.

    A hunt writes each host of a finding as an address, a bare name or
    ``name (role, ip)``. The ``subject_claim.hosts`` rule of the pass reads
    each form. Pass the result to :meth:`EgressGuard.learn` as it is: the rule
    reads that path at the top of the payload only.
    """
    names = [h for h in hosts or () if isinstance(h, str) and h.strip()]
    return {"subject_claim": {"hosts": names}} if names else {}


def report_host_identifiers(report: Any) -> dict[str, Any]:
    """The hosts of each finding of a stored hunt report, for the guard."""
    findings = report.get("findings") if isinstance(report, dict) else None
    hosts: list[str] = []
    for finding in findings or ():
        if isinstance(finding, dict):
            hosts.extend(h for h in finding.get("hosts") or () if isinstance(h, str))
    return claim_host_identifiers(hosts)


def subject_identifiers(subject: Any) -> list[dict[str, Any]]:
    """The names a hunt subject holds as structure: finding hosts and lead entities.

    The subject block of an investigation of a hunt finding names them in
    prose (finding N3 of the recheck). Each dict goes to
    :meth:`EgressGuard.learn` alone.
    """
    hosts: list[str] = []
    for finding in getattr(subject, "findings", None) or ():
        hosts.extend(h for h in getattr(finding, "hosts", None) or () if isinstance(h, str))
    entities: list[Any] = []
    for lead in getattr(subject, "related_leads", None) or ():
        entities.extend(getattr(lead, "entities", None) or ())
    out = [claim_host_identifiers(hosts), entity_identifiers(entities)]
    return [o for o in out if o]


def egress_ledger(ctx: Any) -> EgressGuard | None:
    """The guard whose names the web search and the page fetch remove, or None.

    With the cloud redaction on, it is the egress guard of *ctx*. With it off
    and the web search or the page fetch on, it is a guard that only learns:
    the model reads the raw data, and the two tools still carry no learned
    name out (finding P7 of review 3, owner decision of 2026-12-21). None
    when both tools are off, so the default path learns nothing.
    """
    guard = getattr(ctx, "egress_guard", None)
    if isinstance(guard, EgressGuard):
        return guard
    settings = getattr(ctx, "settings", None)
    if not (
        getattr(settings, "web_search_enabled", False) is True
        or getattr(settings, "crawl4ai_enabled", False) is True
    ):
        return None
    ledger = getattr(ctx, "egress_ledger", None)
    if isinstance(ledger, EgressGuard):
        return ledger
    hosts = getattr(ctx, "effective_internal_hosts", None)
    suffixes = getattr(ctx, "effective_internal_suffixes", None)
    if hosts is None:
        hosts = getattr(settings, "oracle_extra_hosts", None) or ()
    if suffixes is None:
        suffixes = getattr(settings, "oracle_internal_suffixes", None) or ()
    ledger = EgressGuard(extra_hosts=tuple(hosts), extra_suffixes=tuple(suffixes))
    for obj in getattr(ctx, "egress_teach", None) or ():
        ledger.learn(obj)
    try:
        ctx.egress_ledger = ledger
    except AttributeError:
        return ledger
    return ledger


def teach_egress_guard(ctx: Any, obj: Any) -> None:
    """Teach the guard of *ctx* the identifiers of *obj*, now or later.

    soc-ai resolves some names itself: the host coverage of a network alert,
    the hostname of a dossier. They reach a prompt as prose, where no field
    role marks them, so the guard must learn them from the structure first
    (finding D3). The guard of *ctx* learns *obj* at once. The object is also
    kept on ``ctx.egress_teach``, so a guard that a chat turn builds after its
    seed was composed learns it too.
    """
    pending = getattr(ctx, "egress_teach", None)
    if isinstance(pending, list):
        pending.append(obj)
    guard = getattr(ctx, "egress_guard", None)
    if isinstance(guard, EgressGuard):
        guard.learn(obj)
    ledger = getattr(ctx, "egress_ledger", None)
    if isinstance(ledger, EgressGuard) and ledger is not guard:
        ledger.learn(obj)


__all__ = [
    "EgressGuard",
    "EgressResidueError",
    "claim_host_identifiers",
    "egress_ledger",
    "entity_identifiers",
    "record_identifiers",
    "report_host_identifiers",
    "rewrite_message_parts",
    "subject_identifiers",
    "teach_egress_guard",
]
