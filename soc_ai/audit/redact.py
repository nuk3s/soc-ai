"""Regex-based redactor for audit event payloads.

ON by default (``AUDIT_REDACT=true``). soc-ai's audit log lands in a *shared* ES
cluster, so secret-shaped strings are redacted before the write. Set
``AUDIT_REDACT=false`` only if you need verbatim audit bodies and accept that
secret-shaped values will be written to the shared cluster.

Two rule sets run. :func:`soc_ai.oracle.credentials.mask_credentials` removes
the credentials of captured traffic, as the pass before a cloud model does.
The patterns of this module then remove the token shapes of soc-ai and each
email address. Until 1.6.3 only the patterns ran, and a Basic header, a
cookie, a token header and a ``?key=`` stayed in clear in the index.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable
from contextvars import ContextVar
from functools import lru_cache
from typing import Any

from soc_ai.oracle.credentials import (
    _COMMAND_ARG_KEYS,
    _PASS_COMMANDS,
    _PW_KEY_PATTERN,
    MARKER_PREFIX,
    marker,
    mask_credentials,
    mask_text,
)

# A marker of ``mask_credentials``. It holds a comma and spaces, so a pattern
# that ends at one of them must take the whole marker, or it cuts it in two.
_MARKER = r"\[credential removed, \d+ characters?\]"

# Pattern -> replacement label
#
# Order matters: the soc-ai-specific secret shapes (token, bearer, session,
# key=value) are listed BEFORE the broad email pattern so a credential carrying
# an "@" is redacted as a credential, not as an email. The key=value pattern is
# last among the secret shapes so a more specific token shape wins first.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # AWS access key
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:aws_access_key]"),
    # GitHub PAT (classic + fine-grained)
    (re.compile(r"\bgh[ps]_[A-Za-z0-9]{36,}\b"), "[REDACTED:github_token]"),
    # Slack incoming-webhook
    (
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
        "[REDACTED:slack_webhook]",
    ),
    # JWT (header.payload.signature)
    (
        re.compile(r"\beyJ[A-Za-z0-9+/_-]{10,}\.[A-Za-z0-9+/_-]{10,}\.[A-Za-z0-9+/_-]{10,}\b"),
        "[REDACTED:jwt]",
    ),
    # soc-ai API token (scai_… — issued by store.auth.create_api_token).
    (re.compile(r"\bscai_[A-Za-z0-9_-]{20,}"), "[REDACTED:scai_token]"),
    # The response of a Digest login. A password guess can test it offline. The
    # uri of a proxy login is a URL, which ``mask_credentials`` keeps as the mark
    # of an exploit, and the response stood beside it.
    (
        re.compile(r"(?i)\b(response=\\*[\"']?)[0-9a-f]{32,128}\b"),
        r"\1[REDACTED:digest_response]",
    ),
    # Authorization: Bearer <token>
    (re.compile(r"\bBearer\s+[A-Za-z0-9._-]+"), "Bearer [REDACTED:bearer]"),
    # X-Session-Token header value (header name + its value).
    (
        re.compile(rf"(?i)(X-Session-Token)\s*[=:]\s*(?:{_MARKER}|\S)+"),
        r"\1: [REDACTED:session_token]",
    ),
    # Generic key=value / key: value secrets (password, secret, api_key, …).
    # Capture the whole value up to a natural field delimiter (comma, semicolon,
    # or newline), NOT just the first \S+ token — a passphrase with spaces
    # ("correct horse battery staple") must be masked in full, not half-leaked.
    (
        re.compile(
            rf"(?i)(password|passwd|pwd|secret|api[_-]?key)\s*[=:]\s*(?:{_MARKER}|[^\n,;])+"
        ),
        r"\1=[REDACTED:secret]",
    ),
    # RFC 5322 email
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:email]",
    ),
]


def redact_text(s: str) -> tuple[str, bool]:
    """Apply every redaction pattern. Returns ``(text, was_modified)``."""
    modified = False
    for pat, repl in _PATTERNS:
        new_s, n = pat.subn(repl, s)
        if n:
            s = new_s
            modified = True
    return s, modified


# The deepest JSON text that the redactor opens. The walkers recurse once a level.
_MAX_JSON_NESTING = 64

# A key that holds ``password=`` or the like. The value of such a key can be the
# credential, because the sender of a body chooses where the key ends.
_SIGNED_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|X-Session-Token|cookie|authorization)"
    r"\s*[=:][^\n,;]*$"
)
# The keys whose number is a password. ``pass`` and ``secret`` can hold a count.
_NUMBER_KEY = r"(?:[\w.-]{0,40}[_.-])?(?:" + _PW_KEY_PATTERN + r"|passphrase|pwd|pw|api[_-]?key)"
_NUMBER_KEY_RE = re.compile(_NUMBER_KEY, re.IGNORECASE)
_NUMBER_PAIR_RE = re.compile(
    r"(?i)(?P<lead>(?<!\\)(?P<e>\\*)[\"']" + _NUMBER_KEY + r"(?P=e)[\"']\s*:\s*)"
    r"(?P<val>-?\d[\d.eE+-]*)"
)

# The start of a credential line in raw traffic, in a JSON text that does not
# parse, or in a command line. ``esc`` holds the backslashes of an escaped line
# break, so it gives the depth of the text in other texts. ``open`` is the place
# before the quote that opens a value of a cut JSON text, of a Python dict or of
# a Python call. A ``b`` before the quote opens the text of Python bytes. A space
# or a tab, escaped or not, can stand before the name.
#
# The wide form also takes a prefix such as ``rb`` or ``u``, a quote of the text
# before the name, and a line break as a code: ``\\u000a`` or ``\\x0a``.
_INDENT = r"(?:[ \t]|\\++(?:[tvf]|x0[9bcBC]|u000[9bcBC]))*+"
_WIDE_PREFIX = r"[bBuUrR]{0,2}"


def _line_re(*, wide: bool) -> re.Pattern[str]:
    prefix = _WIDE_PREFIX if wide else "b?"
    line_break = r"(?:[rn]|(?:u00|x)0[aAdD])" if wide else "[rn]"
    inner_quote = r"(?:\\*[\"'])?" if wide else ""
    return re.compile(
        r"(?:(?<![^\r\n])|(?<!\\)(?P<esc>\\+)" + line_break + r"|(?P<flag>(?<=-H)[ \t]*"
        r"|(?<=--header)[ \t=]*)"
        r"|(?P<open>(?<=[:,=\[{(])[ \t\r\n]*+(?=" + prefix + r"\\*[\"'])))"
        r"(?:" + prefix + r"(?P<quote>\\*[\"'])" + inner_quote + r")?" + _INDENT + r"(?:"
        r"(?P<name>(?i:Cookie|Authorization|[A-Za-z]{1,20}(?:-[A-Za-z0-9]{1,40}){1,6}))"
        r"[ \t]*:[ \t]*"
        r"(?i:(?:Basic|Bearer|Digest|NTLM|Negotiate|Token|AWS4-HMAC-SHA256)[ \t]+)?"
        r"|PASS[ \t]+"
        r"|[A-Za-z]{0,4}\d{1,6}[ \t]+(?i:LOGIN)[ \t]+(?:\\*\"[^\"\r\n]{0,128}\"|[^\s\"']+)[ \t]+)"
    )


# The start of the next line when it belongs to the header before it: a space or
# a tab, and then no other header. The lines of an indented dump stay apart.
_HEADER_START = r"[A-Za-z][A-Za-z0-9-]{0,40}[ \t]*:"
_FOLD = rf"[ \t]++(?!{_HEADER_START}|[\r\n]|$)"
_ESCAPED_FOLD = rf"(?:[ \t]|\\+t)++(?!{_HEADER_START}|\\+[rn]|[\r\n]|$)"
# The end of a raw line. An escaped line break counts when a header, an empty
# line, or the end of the text follows, so ``CORP\\nina`` does not end the line.
_RAW_END_RE = re.compile(r"[\r\n]|\\+r\\+n|(?<!\\)\\+n(?=\\+[rn]|[A-Za-z][A-Za-z0-9-]{0,40}:|\s|$)")
# The end of a raw header, which can go on in the next line.
_RAW_HEADER_END_RE = re.compile(
    rf"\r?\n(?!{_FOLD})|\r(?!\n|{_FOLD})|\\+r\\+n(?!{_ESCAPED_FOLD})"
    rf"|(?<!\\)\\+n(?=\\+[rn]|[A-Za-z][A-Za-z0-9-]{{0,40}}:|\s|$)(?!{_ESCAPED_FOLD})"
)


# The start of a quoted value in a text that is no JSON as a whole: a header
# pair, a key of a cut JSON text or of a Python dict, or an attribute. ``e``
# holds the backslashes before each quote of the pair. A ``b`` before a quote is
# the text of Python bytes, and the wide form takes each prefix of Python.
def _quoted_re(*, wide: bool) -> re.Pattern[str]:
    prefix = _WIDE_PREFIX if wide else "b?"
    return re.compile(
        r"(?<!\\)(?P<e>\\*)(?P<q>[\"'])"
        r"(?:name(?P=e)(?P=q)\s*:\s*" + prefix + r"(?P=e)(?P=q)(?P<name>[^\"'\\]{1,60})(?P=e)(?P=q)"
        r"\s*,\s*" + prefix + r"(?P=e)(?P=q)value|(?P<key>[^\"'\\]{1,60}))"
        r"(?P=e)(?P=q)\s*:\s*(?:\[\s*)?" + prefix + r"(?P=e)(?P<vq>[\"'])"
        r"|(?<![\w-])(?P<attr>[\w-]{1,60})\s*=\s*" + prefix + r"(?P<ae>\\*)(?P<aq>[\"'])"
    )


_NARROW = (_line_re(wide=False), _quoted_re(wide=False))
_WIDE = (_line_re(wide=True), _quoted_re(wide=True))
_MARKER_RE = re.compile(_MARKER)
# The name, the sign and the open quote of a pair that a rule of ``_PATTERNS`` masks.
_PAIR_START_RE = re.compile(
    r"(?i)(?:X-Session-Token|password|passwd|pwd|secret|api[_-]?key)\s*[=:]\s*"
    r"(?:[bur]{0,2}\\*[\"'])?"
)

# A run of base64 or hex characters, as long as 12 bytes in base64. The run also
# takes the two characters of URL-safe base64, and the path before it.
_ENCODED_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_STANDARD_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_URL_SAFE_RE = re.compile(r"[-_]")
_JOIN_RE = re.compile(r"[/_-]")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_HEX_PREFIX_RE = re.compile(r"(?<![0-9A-Za-z])(0[xX])((?:[0-9a-fA-F]{2}){12,})(?![0-9A-Za-z])")
# Bytes in hex with a sign between them: ``47:45``, ``\\x47\\x45``, ``0x47, 0x45``.
_HEX_BYTES_RE = re.compile(
    r"(?<![0-9A-Za-z])(?P<pre>\\{1,8}x|0[xX]|)[0-9a-fA-F]{2}(?P<sep>, ?|[:\- ]|)"
    r"(?:(?P=pre)[0-9a-fA-F]{2}(?P=sep)){10,}(?P=pre)[0-9a-fA-F]{2}(?![0-9A-Za-z])"
)
_SPACED_RUN_RE = re.compile(r"[A-Za-z0-9+/\s]+={0,2}\s*")
# Decoded bytes with no readable part hold no credential that a rule can find.
# The check keeps each hash and each identifier out of the text rules.
_READABLE_RE = re.compile(rb"[\t\r\n\x20-\x7e]{8,}")
# The limits of the work on one payload. The sender of the traffic chooses the
# text, so each layer of encoding and each part of a run has a bound.
_MAX_LAYERS = 5
_MAX_PARTS = 4
_LAYER: ContextVar[int] = ContextVar("audit_redact_layer", default=0)


class _DuplicateKey(ValueError):
    """An object of the JSON text holds a key two times."""


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise _DuplicateKey
    return out


def _nests_too_deep(value: Any) -> bool:
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth > _MAX_JSON_NESTING:
                return True
            children = node.values() if isinstance(node, dict) else node
            stack.extend((child, depth + 1) for child in children)
    return False


def _json_container(text: str) -> Any:
    """The parsed value when *text* is one JSON object or array, else None.

    A text with a duplicate key gives None: the tree loses the first value, and
    the record keeps the text.
    """
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        parsed = json.loads(text, object_pairs_hook=_object)
    except (ValueError, RecursionError):
        return None
    return None if _nests_too_deep(parsed) else parsed


def _redact_bytes(raw: bytes) -> bytes | None:
    """*raw* with its credentials removed, or None when no rule finds one."""
    layer = _LAYER.get()
    if layer >= _MAX_LAYERS or not _READABLE_RE.search(raw):
        return None
    token = _LAYER.set(layer + 1)
    try:
        # Latin-1 gives each byte one character, so the binary part comes back.
        masked, modified = redact_value(raw.decode("latin-1"))
    finally:
        _LAYER.reset(token)
    return masked.encode("latin-1", errors="replace") if modified else None


def _decode(run: str) -> bytes:
    # A cut text ends at any character. One character alone holds no byte.
    core = run.rstrip("=").replace("-", "+").replace("_", "/")
    core = core[:-1] if len(core) % 4 == 1 else core
    try:
        return base64.b64decode(core + "=" * (-len(core) % 4))
    except (binascii.Error, ValueError):
        return b""


def _redact_base64(run: str) -> str | None:
    data = _redact_bytes(_decode(run))
    if data is None:
        return None
    if not _URL_SAFE_RE.search(run):
        return base64.b64encode(data).decode("ascii")
    out = base64.urlsafe_b64encode(data).decode("ascii")
    return out if run.endswith("=") else out.rstrip("=")


def _is_text(run: str) -> bool:
    """True when most bytes of *run* decode to text."""
    head = _decode(run)
    return sum(b in b"\t\r\n" or 0x20 <= b <= 0x7E for b in head) * 4 >= len(head) * 3


def _redact_run(run: str) -> str:
    """*run* with the credentials of its decoded bytes removed, else *run* itself.

    The masked bytes are encoded again, so the record still holds the rest of
    the packet and a reader can decode it.
    """
    if len(run) % 2 == 0 and _HEX_RE.fullmatch(run):
        data = _redact_bytes(bytes.fromhex(run))
        return run if data is None else data.hex()
    # The path or the name before a payload joins the run and shifts the decode,
    # so each part after such a character is a candidate too.
    parts = 0
    last_url_safe = max(run.rfind("-"), run.rfind("_"))
    for start in [0, *(m.end() for m in _JOIN_RE.finditer(run))]:
        if start and (_LAYER.get() > 1 or not _is_text(run[start : start + 32])):
            continue
        # URL-safe base64 holds no slash, so a slash ends it.
        slash = run.find("/", start) if start <= last_url_safe else -1
        part = run[start : slash if slash >= 0 else len(run)]
        out = _redact_base64(part) if len(part) >= 16 else None
        if out is not None:
            return run[:start] + out + run[start + len(part) :]
        parts += len(part) >= 16
        if parts > _MAX_PARTS:
            break
    if _URL_SAFE_RE.search(run):
        # A payload in standard base64 with a name before it, such as ``raw-``.
        return _STANDARD_RE.sub(lambda m: _redact_base64(m.group()) or m.group(), run)
    return run


def _redact_hex_bytes(m: re.Match[str]) -> str:
    pre, sep = m.group("pre"), m.group("sep")
    if not pre and not sep:
        return m.group()
    raw = m.group().replace(pre, "") if pre else m.group()
    data = _redact_bytes(bytes.fromhex(raw.replace(sep, "") if sep else raw))
    return m.group() if data is None else sep.join(f"{pre}{b:02x}" for b in data)


def _redact_hex_prefix(m: re.Match[str]) -> str:
    data = _redact_bytes(bytes.fromhex(m.group(2)))
    return m.group() if data is None else m.group(1) + data.hex()


def _redact_encoded(text: str) -> str:
    if len(text) < 16:
        return text
    if any(c in text for c in " \t\r\n") and _SPACED_RUN_RE.fullmatch(text):
        # A payload in lines, or a hex dump with a space after each byte.
        compact = "".join(text.split())
        redacted = _redact_run(compact)
        if redacted != compact:
            return redacted
    text = _HEX_BYTES_RE.sub(_redact_hex_bytes, text)
    text = _HEX_PREFIX_RE.sub(_redact_hex_prefix, text)
    return _ENCODED_RE.sub(lambda m: _redact_run(m.group()), text)


def _join_marks(value: str) -> str:
    """One mark for *value*. A mark in it counts as the text that it stands for."""
    count = len(value)
    for m in _MARKER_RE.finditer(value):
        # The sender of the traffic can write a mark too, so a long number is no count.
        digits = re.sub(r"\D", "", m.group())
        count += int(digits) - len(m.group()) if len(digits) < 8 else 0
    return f"{MARKER_PREFIX}{count} character{'s' if count != 1 else ''}]"


def _mask_named(name: str, value: str) -> str:
    """*value* masked as the credential *name*. The earlier marks in it join the new one."""
    if _MARKER_RE.search(value):
        rest = _MARKER_RE.sub("", value)
        if not re.search(r"\w", rest) or _mask_named(name, rest) == rest:
            return value
        return _join_marks(value)
    return str(mask_credentials({"name": name, "value": value})["value"])


@lru_cache(maxsize=4096)
def _is_secret_name(name: str) -> bool:
    return _mask_named(name.strip(), "x") != "x"


@lru_cache(maxsize=256)
def _close_re(quote: str) -> re.Pattern[str]:
    """The end of a value that starts with *quote*, which has its backslashes."""
    return re.compile(r"(?<!\\)" + re.escape(quote))


def _escaped_line_end(depth: int, header: bool) -> str:
    """The pattern of a line break with *depth* backslashes that ends a line."""
    slashes = rf"(?<!\\)\\{{{depth}}}"
    if not header:
        return rf"{slashes}[rn]"
    return (
        rf"{slashes}r(?!\\{{{depth}}}n|{_ESCAPED_FOLD})|{slashes}n(?!{_ESCAPED_FOLD})"
        rf"|{slashes}r(?=\\{{{depth}}}n(?!{_ESCAPED_FOLD}))"
    )


@lru_cache(maxsize=64)
def _opened_end_re(quote: str, header: bool) -> re.Pattern[str]:
    """The end of the first line of a value that starts with *quote*.

    A line break in the value has one level of escapes more than the quote: a
    quote with 0, 1 or 3 backslashes goes with a line break of 1, 2 or 4.
    """
    return re.compile(rf"{_close_re(quote).pattern}|{_escaped_line_end(len(quote), header)}")


@lru_cache(maxsize=64)
def _escaped_end_re(depth: int, header: bool) -> re.Pattern[str]:
    """The end of a line whose line breaks have *depth* backslashes.

    A *header* can go on in the next line.

    A quote with fewer backslashes that a comma and a quote, a bracket, or the
    end of the text follows is the end of the field that holds the line.
    """
    return re.compile(
        rf"[\r\n]|{_escaped_line_end(depth, header)}"
        rf"|(?<!\\)\\{{0,{depth - 1}}}[\"']\s*(?:,\s*\\*[\"'{{\[]|[}}\]]|$)"
    )


def _mask_spans(
    text: str,
    lead: re.Pattern[str],
    span: Callable[[re.Match[str]], tuple[str, re.Pattern[str]] | None],
) -> str:
    """*text* with the value after each match of *lead* masked.

    *span* gives the name of the credential and the pattern of its end, or None
    for a match that starts no credential.
    """
    out: list[str] = []
    done = 0
    for m in lead.finditer(text):
        found = span(m) if m.start() >= done else None
        if found is None:
            continue
        name, end_re = found
        end = end_re.search(text, m.end())
        stop = end.start() if end else len(text)
        out += [text[done : m.end()], _mask_named(name, text[m.end() : stop])]
        done = stop
    return "".join([*out, text[done:]]) if out else text


def _line_span(m: re.Match[str]) -> tuple[str, re.Pattern[str]] | None:
    name = m.group("name") or "password"
    if not _is_secret_name(name):
        return None
    header = m.group("name") is not None
    if m.group("open") is not None:
        return name, _opened_end_re(m.group("quote"), header)
    if m.group("quote"):
        return name, _close_re(m.group("quote"))
    if m.group("flag") is not None:
        return None
    if m.group("esc"):
        return name, _escaped_end_re(len(m.group("esc")), header)
    return name, _RAW_HEADER_END_RE if header else _RAW_END_RE


def _quoted_span(m: re.Match[str]) -> tuple[str, re.Pattern[str]] | None:
    name = m.group("name") or m.group("key") or m.group("attr")
    if not _is_secret_name(name):
        return None
    if m.group("attr"):
        return name, _close_re(m.group("ae") + m.group("aq"))
    return name, _close_re(m.group("e") + m.group("vq"))


def _redact_and_keep_starts(text: str) -> str:
    """:func:`redact_text`, but the name and the sign of a pair stay as they are.

    ``X-Api-Key: a, b`` became ``X-Api-Key=[REDACTED:secret], b``, and no later
    pattern then found the header that ``b`` belongs to.
    """

    def keep(m: re.Match[str], label: str) -> str:
        start = _PAIR_START_RE.match(m.group())
        if start is None:
            return m.expand(label)
        rest = m.group()[start.end() :]
        return start.group() + (_join_marks(rest) if rest else "")

    for pattern, label in _PATTERNS:
        text = pattern.sub(lambda m, label=label: keep(m, label), text)  # type: ignore[misc]
    return text


def _mask_starts(text: str, starts: tuple[re.Pattern[str], re.Pattern[str]]) -> str:
    text = _mask_spans(text, starts[0], _line_span)
    text = _mask_spans(text, starts[1], _quoted_span)
    return _NUMBER_PAIR_RE.sub(lambda m: m.group("lead") + marker(m.group("val")), text)


def _mask_whole_values(text: str, *, keyed: bool = False) -> str:
    """*text* with each credential value masked up to its real end.

    The text rules of ``mask_credentials`` end a value at the first quote. A
    Digest login and a cookie can hold quotes, and the rest then stayed.

    The narrow patterns come first, and a text that the wide ones do not change
    ends there. A wide start moves the start and the end of the values behind
    it, so alone it left some values that the narrow patterns and the text
    rules mask. In such a text those rules all run before the wide patterns, so
    the wide ones can only mask more (review 1 of ret-needs-you).

    ``keyed`` says that a key names the text as a credential. The rule by key
    masks such a text as a whole, so it needs no wide pattern. A text that
    starts with a mark would escape that rule.
    """
    if not (":" in text or "=" in text or " " in text):
        return text
    text = _mask_starts(text, _NARROW)
    if keyed or _mask_starts(text, _WIDE) == text:
        return text
    return _mask_starts(_redact_and_keep_starts(mask_text(text)), _WIDE)


class _JsonText:
    """The text that :func:`_open_json_texts` opened, and its parsed value.

    It is no string, so ``mask_credentials`` returns it as it is.
    """

    def __init__(self, text: str, parsed: Any) -> None:
        self.text = text
        self.parsed = parsed


# The private keys of an opened JSON text. Never in a record.
_OPENED = "\x00json_value\x00"
_SOURCE = "\x00json_text\x00"


def _names_credential(key: Any, parent: dict[Any, Any]) -> bool:
    """True when a rule by key or by pair can mask the whole value of *key*."""
    if key in _COMMAND_ARG_KEYS:
        command = parent.get("command")
        return isinstance(command, str) and command.strip().lower() in _PASS_COMMANDS
    name = parent.get("name") if key == "value" else key
    return isinstance(name, str) and _is_secret_name(name)


def _open_json_texts(value: Any, *, keyed: bool = False) -> Any:
    """A copy of *value* where the tree of each JSON text takes the place of the text.

    A Suricata alert keeps its EVE record as text in ``message``, and the
    arguments of a tool call are a text too. The rules by key and by header
    pair need the tree. :func:`_redact_leaves` writes the text again.
    """
    if isinstance(value, str):
        parsed = _json_container(value)
        if parsed is None:
            return _mask_whole_values(value, keyed=keyed)
        return {_OPENED: _open_json_texts(parsed), _SOURCE: _JsonText(value, parsed)}
    if isinstance(value, dict):
        return {
            k: _open_json_texts(v, keyed=keyed or _names_credential(k, value))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_open_json_texts(v, keyed=keyed) for v in value]
    if isinstance(value, tuple):
        return tuple(_open_json_texts(v, keyed=keyed) for v in value)
    return value


def _mask_numbers(value: Any) -> Any:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return marker(str(value))
    if isinstance(value, dict):
        return {k: _mask_numbers(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_mask_numbers(v) for v in value]
    return value


def _mask_by_key(key: str, value: Any, pair_name: Any) -> Any:
    """*value* masked for the keys that ``mask_credentials`` does not read."""
    if _SIGNED_KEY_RE.search(key):
        value = mask_credentials({"password": value})["password"]
        return _mask_numbers(value) if key.rstrip()[-1:] in ("=", ":") else value
    name = pair_name if key == "value" and isinstance(pair_name, str) else key
    return _mask_numbers(value) if _NUMBER_KEY_RE.fullmatch(name.strip()) else value


def _redact_dict(value: dict[Any, Any]) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for key, item in value.items():
        new_key, child = key, item
        if isinstance(key, str):
            new_key = base = redact_value(key)[0]
            child = _mask_by_key(key, item, value.get("name"))
            # Two keys can become equal. Each one keeps its value.
            n = 2
            while new_key != key and (new_key in out or new_key in value):
                new_key = f"{base} ({n})"
                n += 1
        out[new_key] = _redact_leaves(child)
    return out


def _redact_leaves(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(_redact_encoded(value))[0]
    if isinstance(value, dict):
        source = value.get(_SOURCE)
        if isinstance(source, _JsonText):
            redacted = _redact_leaves(value[_OPENED])
            # With no change, the text keeps its own layout.
            return source.text if redacted == source.parsed else json.dumps(redacted)
        return _redact_dict(value)
    if isinstance(value, list):
        return [_redact_leaves(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact_leaves(v) for v in value)
    return value


def redact_value(value: Any) -> tuple[Any, bool]:
    """Redact each string of a dict/list/scalar tree. Returns ``(copy, was_modified)``.

    ``mask_credentials`` gets the whole tree, because a rule by key or by
    header pair needs the parent of the value. The patterns run after it: the
    other order gives the mask a label as the value.
    """
    out = _redact_leaves(mask_credentials(_open_json_texts(value)))
    return out, out != value
