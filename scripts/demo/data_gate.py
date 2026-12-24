"""The leak gate of the demo data files. It finds the files by a rule.

A list of file names goes stale: a new data file ships, and no gate reads it.
:func:`data_files` takes each file of ``soc_ai/demo`` and ``scripts/demo`` that is
no program, so a new chat file, model script or history file is in the gate on the
day it lands.

:func:`problems` holds one file to eight rules:

* no leak pattern of ``scripts/build-public-mirror.sh`` matches the text, or the bytes of
  a base64 or a hex value in it (``scripts/encoded_leaks.py``);
* each IPv4 address is internal, or in a documentation range of RFC 5737. A public
  address belongs to another party, and the demo must not show it as a threat. A public
  range with an ``x`` for its last number is such an address too;
* each internal address is a machine of the story (``scripts/demo/story.py``);
* each IPv6 address is in the documentation range of RFC 3849 or in a local range;
* each MAC address is in the documentation range of RFC 7042;
* each host name is below a reserved name or in :data:`SERVICE_NAMES`. The name of another
  party must not stand in the demo for the reason of its address;
* each community id is the id of a flow that the same file states (``scripts/demo/frames.py``).
  The id is a hash of the addresses and the ports, so the id of a recorded flow gives the
  real addresses to a person who tries each address of a network;
* no record names the capture file of a sensor. The name holds the path on the sensor and the
  start time of the capture.

The addresses and the names inside an encoded value follow the rules for a readable one too. A dot
in the form of a JSON escape or of a URL escape counts as a dot.

The limits. These forms pass, and a review of a new data file must look for them:

* a name whose last word is a file ending, such as ``.sh`` or ``.py``, because the texts name
  files;
* a name whose words are all words of a field, such as ``network.security``;
* a name with spaces around its dots, as Suricata writes it in the name of a rule;
* a name with the word ``dot`` in brackets for its dot;
* a compressed value inside base64, and a value in base32;
* an address as one decimal or one hex number;
* a name with a letter outside ASCII.

:func:`program_files` takes the programs of the two folders, because some of them write
sample values. The gate reads each text of a Python program, but no comment and no
docstring, and it reads the whole of another program. A program can name a loopback
address. The name rule does not read the files of :data:`NO_NAME_RULE`, and each one has
its reason there.

``scripts/demo/build_history.py`` writes a file outside the tree. Its test calls
:func:`problems` on that file.

``uv run python scripts/demo/data_gate.py`` checks each data file and each program. It
prints each problem and the counts, and it exits with 1 when a problem exists.
"""

from __future__ import annotations

import argparse
import ast
import ipaddress
import json
import re
import sqlite3
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.demo import story as st  # noqa: E402
from scripts.demo.build_fixtures import leak_patterns, scan_for_leaks  # noqa: E402
from scripts.demo.frames import flow_problems  # noqa: E402
from scripts.encoded_leaks import decoded_values, parse_frame, question_name  # noqa: E402

DATA_DIRS = ("soc_ai/demo", "scripts/demo")
# A program. Every other file of the two folders is data.
_PROGRAMS = frozenset({".py", ".mjs", ".sh", ".pyc"})
# The programs that the name rule does not read, because their texts hold the names of code.
# The other rules read them.
NO_NAME_RULE = {
    "soc_ai/demo/edge.py": "the names of the ASGI messages. It writes no sample value",
    "soc_ai/demo/egress.py": "the names of the Python audit events. It writes no sample value",
    "scripts/demo/demo_grid.py": "the columns of its SQL. Its records come from the data files",
    "scripts/demo/mock_es.py": "the script of its case page. Its records come from the data files",
    "scripts/demo/capture.mjs": "the calls of the browser. It writes no sample value",
    "scripts/demo/run_demo_capture.sh": "the names of files and modules. It writes no sample value",
}
_SQLITE = b"SQLite format 3\x00"

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_DOCUMENTATION = tuple(
    ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
# Hex groups and two or more colons, with an IPv4 form at the end. ``ipaddress`` then
# decides. A time of day and a MAC address are no address for it.
_IPV6_RUN = re.compile(r"(?=[0-9A-Fa-f]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]+(?:\.\d{1,3}){0,3}")
# The first group of each public address (2000::/3).
_PUBLIC_GROUP = re.compile(r"[23][0-9A-Fa-f]{3}:")
_MAX_IPV6 = 45
# Six pairs of hex characters. A longer list of pairs is a fingerprint.
_PAIRS = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}(?:([:-])[0-9A-Fa-f]{2})(?:\1[0-9A-Fa-f]{2})+\b"
)
_MAC_PAIRS = 6
_DOCUMENTATION_MAC = "00:00:5e:00:53:"
# An address with a letter for its last numbers.
_IPV4_RANGE = re.compile(r"(?<![\w.])\d{1,3}(?:\.(?:\d{1,3}|[xX])){2}\.[xX](?![\w.])")
# A dot that a JSON text or a URL writes as an escape.
_ESCAPED_DOT = re.compile(r"\\+u002e|%2e", re.IGNORECASE)
_LOCAL_IPV6 = tuple(
    ipaddress.IPv6Network(n)
    # The documentation range, no address, this host, unique local, link-local and the
    # multicast of one link.
    for n in ("2001:db8::/32", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff02::/16")
)

# The names of RFC 2606 and RFC 6761. No party can own a name below one of them.
RESERVED_NAMES = ("example.com", "example.net", "example.org", "example", "test", "invalid")
# The real names that the demo data may hold, each one with its reason. A person reviews
# each new line. None of them stands in a hostile role.
SERVICE_NAMES = {
    "ipify.org": "the address service that the rule of the IP lookup names",
    "ctldl.windowsupdate.com": "the server of the certificate list of Windows",
    "windowsupdate.com": "the search of a recorded hunt for that server",
    "urlhaus.abuse.ch": "the blocklist that a Suricata rule names",
    "lists.emergingthreats.net": "the reference inside the text of a Suricata rule",
    "dropbox.com": "the service that a Suricata rule names",
    "attack.mitre.org": "the page of an attack technique",
}

_DOTTED = re.compile(r"(?:[A-Za-z0-9_-]+\.)+[A-Za-z][A-Za-z0-9-]*(?![\w-])")
# A dotted word that is no host name: a field of a record or a tool result, a file, and an
# account of the story. The rule names what it accepts, so a new form fails. Each word of a
# field must be known, because a real domain can start with one: ``network.`` and a name.
_FIELD_ROOTS = frozenset(
    [
        "agent",
        "alert",
        "certificate",
        "client",
        "connection",
        "destination",
        "dns",
        "endpoint",
        "event",
        "event_data",
        "event_raw",
        "file",
        "hash",
        "host",
        "http",
        "kerberos",
        "log",
        "network",
        "notice",
        "observer",
        "path",
        "process",
        "related",
        "ja3",
        "result",
        "rule",
        "server",
        "sigma",
        "smb",
        "source",
        "ssl",
        "suricata",
        "synth",
        "system",
        "tls",
        "url",
        "user",
        "user_agent",
        "windows",
        "winlog",
        "x509",
        "zeek",
        "community_id_events",
        "typed_zeek",
    ]
)
_FILE_ENDINGS = frozenset(
    [
        "py",
        "sh",
        "jsonl",
        "mjs",
        "exe",
        "dll",
        "ps1",
        "htm",
        "html",
        "php",
        "png",
        "ico",
        "jsp",
        "war",
        "bin",
        "log",
        "db",
        "json",
    ]
)
# The words of a field after its first word. Add the word of a new field here. Do not add a
# word that a domain can have as its owner name. A few of the words are also public endings,
# such as ``name``, so a name of field words alone passes.
_FIELD_WORDS = frozenset(
    [
        "acknowledged",
        "action",
        "address",
        "alert",
        "answers",
        "auth",
        "bytes",
        "category",
        "channel",
        "cipher",
        "classtype",
        "client",
        "code",
        "code_name",
        "conn",
        "dataset",
        "dce_rpc",
        "dce_rpc_operation",
        "destination",
        "dhcp",
        "direction",
        "distinct_days",
        "distinct_src_hosts",
        "dns",
        "domain",
        "duration",
        "escalated",
        "established",
        "event",
        "event_data",
        "events",
        "evidence",
        "fields",
        "file",
        "filename",
        "files",
        "first",
        "forwarded",
        "hash",
        "host",
        "hostname",
        "http",
        "id",
        "ip",
        "issuer",
        "ja3",
        "ja3s",
        "kerberos",
        "kind",
        "level",
        "logontype",
        "lookback_days",
        "mac",
        "md5",
        "method",
        "mime_type",
        "module",
        "name",
        "noisiness",
        "none",
        "note",
        "notice",
        "operation",
        "original",
        "os",
        "outcome",
        "packets",
        "parent",
        "path",
        "port",
        "process",
        "protocol",
        "query",
        "question",
        "rarity",
        "rdp",
        "response",
        "role",
        "rule_metadata",
        "security",
        "server_name",
        "service",
        "severity",
        "sha256",
        "signature",
        "smb_files",
        "smb_mapping",
        "smb_name",
        "ssh",
        "ssl",
        "state",
        "status_code",
        "subject",
        "success",
        "sysmon_operational",
        "total",
        "total_fires",
        "transport",
        "type",
        "uri",
        "user",
        "user_agent",
        "uuid",
        "value",
        "version",
        "zeek",
    ]
)
# Three words with a dot in them, and an address with a letter for its last numbers.
_WORDS = frozenset({"e.g", "i.e", "win32_process.create"})
_ADDRESS_FORM = re.compile(r"\d+(?:\.(?:\d+|x))*\.x")
_INDEX = re.compile(r"\blogs-([a-z_.]+)-default\b")
_SLOT = re.compile(r"(?<=\{)([a-z_.]+)")
_ACCOUNTS = frozenset(
    {m.owner for m in st.MACHINES if m.owner} | set(st.ANALYSTS) | {st.ADMIN_ACCOUNT}
)
# A module of the product, in the text of a program.
_MODULE = re.compile(r"\bsoc_ai(?:\.\w+)+")
# A text can write a name in this form, so that no reader opens it by a mistake.
_DEFANGED = re.compile(r"\[\.\]|\(\.\)")
# JSON writes a line end in a text as two characters, and the second one is a letter.
_JSON_ESCAPE = re.compile(r"\\+(?:u[0-9a-fA-F]{4}|[bfnrt])")

# The field with a value, or the name of a file that a sensor writes.
_CAPTURE_FILE = re.compile(r"capture_file\\*[\"']\s*:|so-pcap\.\d")

# "Both IPs are internal (IP_29/24)": the server network, named in one recorded run.
_STORY_ADDRESSES = frozenset({m.ip for m in st.MACHINES} | {st.IP_LABELS["IP_29"]})


def data_files(root: Path = REPO) -> list[Path]:
    """Each data file of the demo below ``root``."""
    return sorted(
        path
        for folder in DATA_DIRS
        for path in (root / folder).rglob("*")
        if path.is_file() and path.suffix not in _PROGRAMS and "__pycache__" not in path.parts
    )


def program_files(root: Path = REPO) -> list[Path]:
    """Each program of the demo below ``root``."""
    return sorted(
        path
        for folder in DATA_DIRS
        for path in (root / folder).rglob("*")
        if path.is_file() and path.suffix in _PROGRAMS - {".pyc"}
    )


def address_problems(text: str) -> list[str]:
    """Each address of ``text`` that the demo must not show."""
    out: set[str] = set()
    for raw in set(_IPV4.findall(text)):
        try:
            address = ipaddress.IPv4Address(raw)
        except ValueError:  # a version string such as 1.2.3.400
            continue
        if raw in _STORY_ADDRESSES or any(address in net for net in _DOCUMENTATION):
            continue
        what = "public address" if address.is_global else "address of no machine of the story"
        out.add(f"{what} {raw}")
    for raw in set(_IPV4_RANGE.findall(text)):
        try:
            first = ipaddress.IPv4Address(re.sub("[xX]", "0", raw))
        except ValueError:
            continue
        if first.is_global and not any(first in net for net in _DOCUMENTATION):
            out.add(f"public range {raw}")
    return sorted(out)


def mac_problems(text: str) -> list[str]:
    """Each MAC address of ``text`` outside the documentation range.

    A search writes ``host.mac:`` directly before an address, and the name of the field can
    end in two hex characters. They are no pair of the address.
    """
    out = set()
    plain = _JSON_ESCAPE.sub(" ", text)
    for found in _PAIRS.finditer(plain):
        pairs = re.split("[:-]", found[0].lower())
        in_word = bool(re.match(r"\w", plain[found.start() - 1 : found.start()]))
        if in_word and len(pairs) > _MAC_PAIRS:
            pairs = pairs[1:]
        address = ":".join(pairs)
        if len(pairs) == _MAC_PAIRS and not address.startswith(_DOCUMENTATION_MAC):
            out.add(f"MAC address {address}")
    return sorted(out)


def _ipv6_at(run: str) -> tuple[ipaddress.IPv6Address, int] | None:
    """The longest address at the start of ``run``, with its length."""
    for size in range(min(len(run), _MAX_IPV6), 1, -1):
        try:
            return ipaddress.IPv6Address(run[:size]), size
        except ValueError:
            continue
    return None


def ipv6_problems(text: str) -> list[str]:
    """Each IPv6 address of ``text`` that is neither local nor for documentation.

    A search writes ``source.ip:`` directly before an address, and a name can end in a letter
    or an underscore there. A public address counts after each character. Another address
    counts as a word of its own or after a field, because the words ``ATTACK::Execution``
    hold the form of one.
    """
    out: set[str] = set()
    plain = _JSON_ESCAPE.sub(" ", text)
    for found in _IPV6_RUN.finditer(plain):
        run = found[0]
        in_word = bool(re.match(r"\w", plain[found.start() - 1 : found.start()]))
        cut = bool(re.match(r"\w", plain[found.end() : found.end() + 1]))
        at = 0
        while at < len(run):
            public = _PUBLIC_GROUP.match(run, at)
            starts = at == 0 or run[at - 1] == ":"
            address, size = (_ipv6_at(run[at:]) if starts or public else None) or (None, 1)
            if address is not None and not any(address in net for net in _LOCAL_IPV6):
                # The end of a field name can be hex too, as in "source:fec0::1".
                after_field = at > 0 and ":" not in run[: at - 1] and (at == 1 or in_word)
                alone = after_field or (at == 0 and not in_word)
                if public or (alone and not cut and not run[at + size :].strip(":")):
                    out.add(f"public address {address}")
                else:
                    size = 1
            at += size
    return sorted(out)


def _below(name: str, parents: Iterable[str]) -> bool:
    return any(name == parent or name.endswith(f".{parent}") for parent in parents)


def _is_no_host(token: str) -> bool:
    """Whether a dotted word is a field, a file or an account."""
    labels = token.lower().split(".")
    if token in _ACCOUNTS or token.lower() in _WORDS or labels[-1] in _FILE_ENDINGS:
        return True
    if _ADDRESS_FORM.fullmatch(token):
        return True
    return labels[0] in _FIELD_ROOTS and _FIELD_WORDS.issuperset(labels[1:])


def name_problems(text: str) -> list[str]:
    """Each host name of ``text`` that is neither reserved nor a reviewed service."""

    def path(found: re.Match[str]) -> str:
        """The name of an index, or a slot of the model script as in ``{flows.total}``.

        A slot starts with the label of a call, so only the words after it must be known.
        """
        return " " if _FIELD_WORDS.issuperset(found[1].split(".")[1:]) else found[0]

    plain = _SLOT.sub(path, _INDEX.sub(path, _JSON_ESCAPE.sub(" ", _DEFANGED.sub(".", text))))
    return sorted(
        f"name of another party {token}"
        for token in set(_DOTTED.findall(plain))
        if not _is_no_host(token)
        and not _below(token.lower(), RESERVED_NAMES)
        and not _below(token.lower(), SERVICE_NAMES)
    )


def capture_problems(text: str) -> list[str]:
    return ["capture file of a sensor"] if _CAPTURE_FILE.search(text) else []


def _value_problems(text: str) -> list[str]:
    text = _ESCAPED_DOT.sub(".", text)
    found = address_problems(text) + ipv6_problems(text) + mac_problems(text)
    return found + name_problems(text) + capture_problems(text)


# Most runs of base64 characters are plain words, and their bytes are no text. Twelve or
# more bytes that are all readable are a text. Fewer can be readable by chance, and then
# only the strict form of an IPv4 address counts.
_READABLE = re.compile(rb"[\t\n\r -~]+")
_MIN_TEXT = 12


def _hidden_problems(data: bytes) -> list[str]:
    """The problems of one decoded value: a captured frame or a text."""
    frame = parse_frame(data)
    if frame is not None:
        ends = [str(address) for address in frame.addresses]
        return _value_problems(" ".join([*ends, question_name(data, frame) or ""]))
    if not _READABLE.fullmatch(data):
        return []
    text = data.decode("ascii")
    return _value_problems(text) if len(data) >= _MIN_TEXT else address_problems(text)


def text_problems(text: str) -> list[str]:
    found = [f"mirror pattern {p!r}" for p in scan_for_leaks(text)] + _value_problems(text)
    hidden = {p for data in decoded_values(text) for p in _hidden_problems(data)}
    return found + sorted(f"encoded value: {p}" for p in hidden)


def _strings(source: str) -> str:
    """Each text of a Python program, one on a line. A docstring is no text of the program."""
    tree = ast.parse(source)
    docs = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
    }
    found = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and id(n) not in docs]
    texts = [n.value for n in found if isinstance(n.value, str)]
    texts += [n.value.decode("latin-1") for n in found if isinstance(n.value, bytes)]
    return "\n".join(texts)


_LOOPBACK = re.compile(r"(?<![\d.])127(?:\.\d{1,3}){3}(?!\.?\d)")


def program_problems(path: Path, root: Path = REPO) -> list[str]:
    """Why the program must not ship. An empty list is a clean program."""
    source = path.read_text(encoding="utf-8")
    text = _strings(source) if path.suffix == ".py" else source
    found = text_problems(_MODULE.sub(" ", _LOOPBACK.sub(" ", text))) + flow_problems(text)
    if path.relative_to(root).as_posix() in NO_NAME_RULE:
        return [p for p in found if "name of another party" not in p]
    return found


def _rows(path: Path) -> Iterable[tuple[Any, ...]]:
    """Each row of each table of a SQLite file."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        for (table,) in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall():
            yield from db.execute(f'SELECT * FROM "{table}"')
    finally:
        db.close()


def problems(path: Path) -> list[str]:
    """Why the file must not ship. An empty list is a clean file."""
    with path.open("rb") as handle:
        head = handle.read(len(_SQLITE))
    if head == _SQLITE:
        rows = [[str(value) for value in row] for row in _rows(path)]
        return text_problems("\n".join(" ".join(row) for row in rows)) + flow_problems(rows)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return ["the gate cannot read this file, so it must not ship"]
    try:
        node = json.loads(text)
    except ValueError:
        node = text
    return text_problems(text) + flow_problems(node)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check the data files and the programs of the demo."
    )
    parser.add_argument(
        "--root", type=Path, default=REPO, metavar="DIR", help="the tree that holds the files"
    )
    root = parser.parse_args(argv).root.resolve()
    if not leak_patterns():
        print("cannot read the leak patterns of scripts/build-public-mirror.sh", file=sys.stderr)
        return 1
    data, programs = data_files(root), program_files(root)
    found = [(path, problem) for path in data for problem in problems(path)]
    found += [(path, problem) for path in programs for problem in program_problems(path, root)]
    for path, problem in found:
        print(f"{path.relative_to(root)}: {problem}", file=sys.stderr)
    print(f"{len(data)} data files, {len(programs)} programs, {len(found)} problems")
    # A gate that reads no file proves nothing.
    return 1 if found or not data or not programs else 0


if __name__ == "__main__":
    raise SystemExit(main())
