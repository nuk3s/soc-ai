"""Post-turn grounding check for the chat agent's free-text answer.

The chat agent answers in prose. A read-only assistant that *rationalises* instead of
*investigating* will state concrete per-event facts — a hostname, an internal domain,
SMB/file-share activity, a specific IP — that it never actually pulled. The canonical
failure: a turn that made ZERO tool calls yet asserts ``DESKTOP-JSM4N2P`` resolved
``ad.local`` / ``wsus.internal`` and touched SMB shares, none of which is real.

This is the narrative analogue of :mod:`soc_ai.agent.proposal_validation` (the #49
evidence-aware grader pattern): a model-agnostic grader, not a voice-tuner. It detects
concrete artifact *assertions* in the answer text, then checks each against the
evidence corpus the turn actually had — (a) tool results from THIS turn, plus (b) the
seeded investigation context (alert / verdict / rationale / summary). An artifact that
appears in EITHER is grounded. We only raise a caveat when the answer asserts such
artifacts and NONE of them are grounded — so the alert's own host/IP/domain (which is
in the seed context) never trips it. Grounding is plain token/substring presence
against the corpus; no model is consulted.
"""

from __future__ import annotations

import fnmatch
import itertools
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import partial
from ipaddress import ip_address, ip_network
from typing import Any, NamedTuple

from soc_ai.dossier.coverage import HostCoverage
from soc_ai.dossier.coverage import describe as describe_coverage

# Ground-or-strip (2026-08-20, the owner's ruling; 2026-08-21: never bannered).
# A 2026-08-05 chat turn shipped a caveat banner naming its suspect claims
# inline, and a 2026-08-20 dogfood turn shipped one listing ordinary prose
# fragments ("closest-preceding", "package-update") as "unverified hostnames".
# The quiet line that replaced the banner ("Some unverifiable specifics were
# removed from this reply.") and the "(unverified)" placeholder were still the
# grounder talking to the analyst: a 2026-10-02 host chat reply carried both.
# `redact_ungrounded` now takes each claim out with its clause and says
# nothing. When nothing is left, the reply is this line, because an empty
# reply reads as an answer.
NOTHING_GROUNDED_REPLY = (
    "No statement in this answer had support in a tool result of this turn. "
    "Ask again, and name the host, the address or the dataset to check."
)


# Cap on artifacts named in a correction prompt — enough to be actionable
# without letting a pathological answer blow the turn's context budget.
_REGROUND_CAP = 8


def regrounding_instruction(ungrounded: list[str]) -> str:
    """Correction prompt for an answer that asserted ungrounded artifacts.

    The validator has always been able to NAME the fabricated claims; until now
    it only warned the analyst about them. Feeding the same finding back to the
    agent turns a caveat into a fix: verify the claim with a tool call, or take
    it out.

    The wording matters in two ways learned from live failures. It offers only
    those two resolutions — never "hedge it", because a softened fabrication is
    still a fabrication and reads as analysis. And it explicitly forbids
    manufacturing support, since the adjacent failure mode is an agent
    "grounding" a claim by describing a tool result it never received (the
    fabricated-tool-citation class this module already guards separately).

    Returns "" when there is nothing to correct, so the caller can treat an
    empty string as "no retry needed".
    """
    if not ungrounded:
        return ""
    shown = ungrounded[:_REGROUND_CAP]
    listing = ", ".join(f"`{a}`" for a in shown)
    more = (
        "" if len(ungrounded) <= _REGROUND_CAP else f" (and {len(ungrounded) - _REGROUND_CAP} more)"
    )
    return (
        "\n\nCORRECTION REQUIRED. Your previous answer stated these as observed "
        f"facts, but none of them appear in this turn's tool results or in the "
        f"investigation's evidence: {listing}{more}.\n"
        "Rewrite the answer. For EACH claim above, do exactly one of:\n"
        "  1. Call a tool that actually establishes it, then state it citing that "
        "tool result; or\n"
        "  2. Remove the claim entirely.\n"
        "Do NOT soften, hedge or re-word an unsupported claim to make it sound "
        "tentative. An unverified assertion is still unverified. Do NOT describe "
        "a tool result you did not receive. If a claim cannot be verified, say "
        "plainly that it is unknown and what you would need to check.\n"
        "Write the whole answer again for the analyst. Do not mention this correction, "
        "a removal or grounding in the answer."
    )


def redact_ungrounded(answer: str, ungrounded: list[str]) -> str:
    """Ground-or-strip's terminal half: take each ungrounded artifact out with its clause.

    The clause of a list item is the item: "no `a`, `b` or `c` data" loses `b`
    and keeps the rest of the sentence. Anywhere else the clause is the
    sentence, and a line that loses every sentence goes whole, its bullet
    included. No placeholder takes the place of a claim, and no line says that
    one went: a 2026-10-02 host chat reply carried "(unverified)" twice in one
    sentence and closed with "Some unverifiable specifics were removed". The
    match ignores case, takes every occurrence, and never starts or ends inside
    a longer token, so `192.0.2.6` cannot take out a sentence about
    `192.0.2.61`. Longest-first, as before, so a shorter artifact that is a
    prefix of a longer one cannot cut the longer one apart.
    """
    artifacts = sorted({a for a in ungrounded if a}, key=len, reverse=True)
    if not artifacts:
        return answer
    folded = {a.casefold() for a in artifacts}
    text = _ENUMERATION.sub(lambda m: _without_items(m.group(0), folded), answer)
    patterns = [_token_pattern(a) for a in artifacts]
    return strip_sentences(text, lambda sentence: any(p.search(sentence) for p in patterns))


def _token_pattern(artifact: str) -> re.Pattern[str]:
    """``artifact`` as a whole token: not inside a longer name or address."""
    return re.compile(rf"(?<![\w.-]){re.escape(artifact)}(?![\w-]|\.\w)", re.IGNORECASE)


# An item of an inline list: a code span, or a bare dotted or colon-joined
# token (a name, an address, an address with a port).
_ITEM = r"(?:`[^`\n]+`|(?<![\w`.:-])[A-Za-z0-9_-]+(?:[.:][A-Za-z0-9_-]+)+(?![\w`]|[.:]\w))"
_ITEM_RE = re.compile(_ITEM)
_JOIN = r"(?:[ \t]*,[ \t]*(?:(?:and|or)[ \t]+)?|[ \t]+(?:and|or)[ \t]+)"
_ENUMERATION = re.compile(rf"{_ITEM}(?:{_JOIN}{_ITEM})+", re.IGNORECASE)


def _without_items(run: str, folded: set[str]) -> str:
    """An inline list without the items in ``folded``, its conjunction kept.

    A list that would lose every item comes back unchanged: the sentence pass
    then takes the whole sentence out.
    """
    spans = list(_ITEM_RE.finditer(run))
    items = [m.group(0) for m in spans]
    joins = [run[a.end() : b.start()] for a, b in itertools.pairwise(spans)]
    keep = [item for item in items if item.strip("`").casefold() not in folded]
    if len(keep) == len(items) or not keep:
        return run
    words = [w for j in joins for w in re.findall(r"\b(?:and|or)\b", j, re.IGNORECASE)]
    conjunction = words[-1] if words else ""
    oxford = bool(joins) and bool(re.match(r"\s*,\s*(?:and|or)\s", joins[-1], re.IGNORECASE))
    if len(keep) == 1:
        return keep[0]
    if not conjunction:
        return ", ".join(keep)
    if len(keep) == 2:
        return f"{keep[0]} {conjunction} {keep[1]}"
    return f"{', '.join(keep[:-1])}{',' if oxford else ''} {conjunction} {keep[-1]}"


# A sentence ends at . ! or ? and any closing bold, code or quote marks, before
# whitespace or the end of the line. A dotted name has no space after its dots.
_SENTENCE_END = re.compile(r"[.!?]+(?:\*\*|__|[*_`\"')\]])*(?=\s|$)")
# A list bullet, a list number, a heading mark or a quote mark before the text.
_LINE_LEAD = re.compile(r"^\s*(?:[-*+•]\s+|\d+[.)]\s+|#{1,6}\s+|>\s+)?")


def _split_sentences(body: str) -> list[str]:
    out: list[str] = []
    start = 0
    for m in _SENTENCE_END.finditer(body):
        out.append(body[start : m.end()].strip())
        start = m.end()
    out.append(body[start:].strip())
    return [s for s in out if s]


def strip_sentences(text: str, drop: Callable[[str], bool]) -> str:
    """``text`` without each sentence that ``drop`` names.

    Works line by line, so a list keeps its shape. A line that loses every
    sentence goes whole, its bullet included. Paragraph breaks stay, and no run
    of blank lines is left behind. Text with nothing to drop comes back as it
    was, byte for byte.
    """
    lines: list[str] = []
    changed = False
    for line in text.split("\n"):
        if not line.strip():
            lines.append("")
            continue
        lead = _LINE_LEAD.match(line)
        prefix = lead.group(0) if lead else ""
        sentences = _split_sentences(line[len(prefix) :])
        kept = [s for s in sentences if not drop(s)]
        if len(kept) == len(sentences):
            lines.append(line)
            continue
        changed = True
        if kept:
            lines.append(prefix + " ".join(kept))
    if not changed:
        return text
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


# What a model writes about the correction retry in place of the answer. The
# retry prompt asks for none of it; this takes out what comes anyway.
_CORRECTION_TALK = re.compile(
    r"\b(?:the correction is now|properly grounded|as corrected"
    r"|corrected (?:answer|reply|version))\b",
    re.IGNORECASE,
)


def strip_correction_talk(answer: str) -> str:
    """``answer`` without the sentences that talk about the correction retry.

    Production 2026-10-02: "The correction is now properly grounded: this host
    ships no endpoint process events." The analyst never saw a correction, so
    a sentence about one is the grounder's vocabulary leaking into the reply.
    """
    return strip_sentences(answer, lambda sentence: bool(_CORRECTION_TALK.search(sentence)))


# ── Artifact detectors ──────────────────────────────────────────────────────
# Each pattern pulls *concrete identity claims* out of free text. We deliberately
# match the specific shapes a hallucination invents (Windows hostnames, FQDNs,
# internal domains, dotted IPs, JA3 hashes) rather than trying to parse prose.

# Windows / NetBIOS-style host labels: DESKTOP-XXXX, WIN11-01, DC01, SRV-FILE2 …
# Case-insensitive so the regex still FINDS a candidate written in lowercase
# (e.g. "desktop-jsm4n2p") or backticked lowercase — the char classes are
# ASCII-only, so IGNORECASE stays ASCII. Matching case-insensitively does not
# mean every case qualifies, though: `_hostname_qualifies` below is a second,
# non-regex gate a match must also clear, and as of 2026-08-21 it rejects
# anything with a lowercase letter in it unless backticked (see that
# function's docstring) — so this flag's practical job is narrower than it
# looks, mostly keeping backticked-lowercase names findable.
#
# The SHAPE alone over-matches: any hyphen-joined pair of alnum runs is also
# what ordinary hyphenated English compounds look like ("closest-preceding",
# "package-update"), and a 2026-08-20 dogfood turn shipped exactly those as a
# caveat banner's "hostnames".
_HOSTNAME = re.compile(
    r"\b(?:[A-Z][A-Z0-9]{1,14}-[A-Z0-9]{2,15}|DESKTOP-[A-Z0-9]{3,})\b", re.IGNORECASE
)
# Dotted FQDNs / domains: ad.local, wsus.internal, foo.corp.example.com.
# Requires at least one dot and an alphabetic TLD-ish final label (>=2 chars) so
# we don't catch version strings or "e.g".
#
# Two changes keep it LINEAR on dot-dense text (a payload_printable / DNS blob a
# model can echo into the narrative) instead of the old quadratic backtracking:
#   * the label-dot group repeats a BOUNDED {1,126} times (127 labels incl. the
#     TLD is the DNS maximum), so a failing match at each dotted start position
#     does O(1) work instead of re-walking the whole chain — this is what removes
#     the O(n^2);
#   * the optional interior run is POSSESSIVE (``?+``) so a single label has one
#     decomposition and never backtracks internally.
# Both preserve matching semantics for every real domain (verified by a
# same-matches test); only pathological >126-label strings differ.
_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?+\.){1,126}[a-zA-Z]{2,24}\b"
)
# IPv4 dotted-quad.
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
# JA3 / JA3S / MD5-shaped 32-hex fingerprints.
_JA3 = re.compile(r"\b[0-9a-fA-F]{32}\b")

# SMB / file-share *activity* claims (a behaviour, not an identifier). We treat a
# bare mention as an artifact only to require that some SMB/file evidence exists;
# the flag is driven by the identifier artifacts, with SMB as a supporting signal.
_SMB_CLAIM = re.compile(
    r"\b(?:smb|smb_files|file[\s-]?share|file[\s-]?shares|\\\\[A-Za-z0-9._-]+\\)\b",
    re.IGNORECASE,
)

# Domain-shaped tokens that are almost never real artifacts — common filenames,
# library/method dotted forms, and prose fragments that the FQDN regex would grab.
# Keeping this list short and obvious avoids tuning to any one model's voice.
_DOMAIN_STOP_SUFFIXES = (
    ".exe",
    ".dll",
    ".log",
    ".txt",
    ".json",
    ".py",
    ".md",
)
_DOMAIN_STOP_EXACT = {"e.g", "i.e", "etc.al"}

# ES / Zeek / Suricata field-namespace prefixes. A dotted token that *starts with*
# one of these is a field PATH the analyst (and our own prompt) names — e.g.
# `zeek.dns`, `event.dataset`, `dns.question.name`, `host.name`, `source.ip`,
# `network.community_id` — NOT a resolved domain. Excluding them is what keeps a
# perfectly good answer that says "I queried zeek.dns" from being flagged.
_FIELD_NAMESPACES = (
    "event.",
    "host.",
    "source.",
    "destination.",
    "network.",
    "dns.",
    "http.",
    "tls.",
    "ssl.",
    "url.",
    "file.",
    "zeek.",
    "suricata.",
    "sigma.",
    "rule.",
    "user.",
    "client.",
    "server.",
    "ja3.",
    "ja3s.",
    "related.",
    "threat.",
    "observer.",
    "ecs.",
    "log.",
    "agent.",
    "process.",
    "tags.",
)


@dataclass
class NarrativeArtifacts:
    hostnames: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    ja3: list[str] = field(default_factory=list)
    smb: bool = False

    def identifier_assertions(self) -> list[str]:
        """Concrete identity artifacts (everything except the bare SMB-behaviour flag)."""
        return [*self.hostnames, *self.domains, *self.ips, *self.ja3]

    def any_assertion(self) -> bool:
        return bool(self.identifier_assertions()) or self.smb


@dataclass
class NarrativeGrounding:
    grounded: bool
    """True when the narrative is acceptable (no ungrounded artifacts, or none asserted)."""
    asserted: list[str] = field(default_factory=list)
    ungrounded: list[str] = field(default_factory=list)
    reason: str | None = None


def _looks_like_domain(token: str) -> bool:
    low = token.lower().rstrip(".")
    if low in _DOMAIN_STOP_EXACT:
        return False
    if any(low.endswith(s.rstrip(".")) for s in _DOMAIN_STOP_SUFFIXES):
        return False
    # A log field PATH (event.dataset, zeek.dns, host.name …) is not a domain.
    if low.startswith(_FIELD_NAMESPACES):
        return False
    # An all-numeric final label means it's actually an IP — handled by _IPV4.
    return not low.split(".")[-1].isdigit()


def _hostname_qualifies(answer: str, match: re.Match[str]) -> bool:
    """Second gate a `_HOSTNAME`-shaped match must clear to count as an artifact.

    The regex shape (alnum-hyphen-alnum) is identical for a real machine name
    and for ordinary hyphenated English prose ("closest-preceding",
    "malicious-external", "origin-chain", "package-update" — the exact tokens a
    2026-08-20 dogfood turn shipped as a caveat banner's "hostnames").

    2026-08-20 ruling: a match counted if it contained a digit OR an uppercase
    letter ANYWHERE, or was backticked. That was still too loose — ordinary
    security prose is full of capitalized or digit-bearing hyphenated terms
    ("C2-like", "C2-style", "Origin-chain", "Tor-check", "Cloudflare-fronted").
    A live 2026-08-21 turn burned BOTH of its regrounding attempts chasing
    these as "unverified hostnames" before the terminal check flagged two of
    them again and redacted them out of an otherwise-correct answer.

    2026-08-21 ruling (this fix): a match counts only if it (a) is wrapped in
    backticks in the reply, or (b) is NetBIOS-shaped — EVERY character in the
    token is uppercase or a digit, i.e. no lowercase letter anywhere
    (``DESKTOP-JSM4N2P``, ``WIN-AB12CD``). A single lowercase letter anywhere —
    even next to a digit or an initial capital, as in "C2-style" or
    "Origin-chain" — now reads as prose, not a machine name. This is a further
    owner-ratified narrowing of the same tradeoff: false negatives on a rare
    unformatted-but-real hostname (now including ones with a stray digit, e.g.
    an unbackticked "desktop-jsm4n2p") beat flagging ordinary hyphenated
    security vocabulary as unverified. Code-formatting (backticks) remains the
    escape hatch for a genuine unformatted name.
    """
    token = match.group(0)
    if not any(ch.islower() for ch in token):
        return True
    start, end = match.span()
    return answer[start - 1 : start] == "`" and answer[end : end + 1] == "`"


def extract_artifacts(answer: str) -> NarrativeArtifacts:
    """Pull concrete identity claims out of the answer's free text."""
    ips = sorted({m.group(0) for m in _IPV4.finditer(answer)})
    ip_set = set(ips)
    hostnames = sorted(
        {m.group(0) for m in _HOSTNAME.finditer(answer) if _hostname_qualifies(answer, m)}
    )
    ja3 = sorted({m.group(0).lower() for m in _JA3.finditer(answer)})
    domains = sorted(
        {
            m.group(0)
            for m in _DOMAIN.finditer(answer)
            if m.group(0) not in ip_set and _looks_like_domain(m.group(0))
        }
    )
    smb = bool(_SMB_CLAIM.search(answer))
    return NarrativeArtifacts(hostnames=hostnames, domains=domains, ips=ips, ja3=ja3, smb=smb)


# ── Names a tool call used ──────────────────────────────────────────────────
# A dotted name. A "*" may stand for a label or the end of one.
_DOTTED_NAME = r"[A-Za-z0-9_*][\w*-]*(?:\.[\w*-]+)+"
# A field on the left of a comparison: "dhcp.hostname:", "winlog.event_id ==".
_QUERY_FIELD = re.compile(rf"(?<![\w.*-])({_DOTTED_NAME})\s*(?:==|!=|>=|<=|=|:|>|<)")
# The value of a dataset field: one name, or a list in brackets.
_QUERY_DATASET = re.compile(
    r"\b(?:event\.dataset|event\.module|data_stream\.dataset)\s*(?:==|!=|=|:|\s+in\s+)\s*"
    r"(?:\(([^)]*)\)|\[([^\]]*)\]|[\"']?([\w.*-]+)[\"']?)",
    re.IGNORECASE,
)
# The fields a pipe stage names: "| groupby event.dataset, host.name".
_QUERY_STAGE = re.compile(
    r"\|\s*(?:groupby|sortby|table|fields|count\s+by|by)\s+([^|]+)", re.IGNORECASE
)
# Named arguments that hold a dataset or a field.
_NAME_ARGUMENTS = frozenset({"dataset", "datasets", "field", "fields"})


def _tool_args(call: dict[str, object]) -> dict[str, Any]:
    raw = call.get("args")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    return raw if isinstance(raw, dict) else {}


def _query_names(query: str) -> set[str]:
    found = {m.group(1) for m in _QUERY_FIELD.finditer(query)}
    for m in _QUERY_DATASET.finditer(query):
        listed = next((g for g in m.groups() if g), "")
        found.update(re.findall(_DOTTED_NAME, listed))
    for m in _QUERY_STAGE.finditer(query):
        found.update(re.findall(_DOTTED_NAME, m.group(1)))
    return {name.lower() for name in found}


def argument_names(tool_calls: Iterable[dict[str, object]]) -> set[str]:
    """The dataset and field names this turn's tool calls used, lower case.

    Read from an OQL query (the value of a dataset field, a field on the left
    of a comparison, the fields of a pipe stage) and from a named ``dataset``
    or ``field`` argument. A value the call searched for is not read: a query
    for a made-up domain does not make the domain observed. A name may hold a
    "*", and :func:`_names_used` matches it only when a literal label comes
    first.
    """
    names: set[str] = set()
    for call in tool_calls:
        for key, value in _tool_args(call).items():
            if key in _NAME_ARGUMENTS:
                values = value if isinstance(value, list) else [value]
                names.update(v.strip().lower() for v in values if isinstance(v, str))
            elif key == "query" and isinstance(value, str):
                names.update(_query_names(value))
    return {name for name in names if "." in name}


def _names_used(artifact: str, used: set[str]) -> bool:
    """True when ``artifact`` is a name in ``used``, its namespace, or a "*" name covers it.

    A namespace is a leading run of whole labels: "endpoint.events" is the
    namespace of "endpoint.events.*" and of "endpoint.events.network". A
    pattern needs a literal first label: "endpoint.events.*" covers
    "endpoint.events.network", and "*.internal" covers nothing.
    """
    low = artifact.lower()
    if low in used or any(name.startswith(low + ".") for name in used):
        return True
    return any(
        "*" in name and "*" not in name.split(".", 1)[0] and fnmatch.fnmatchcase(low, name)
        for name in used
    )


def _corpus(seed_context: str, tool_evidence: list[dict[str, object]]) -> str:
    """Lower-cased evidence corpus: seed context + every tool result this turn."""
    parts = [seed_context or ""]
    for e in tool_evidence:
        parts.append(str(e.get("result", "")))
        parts.append(str(e.get("tool", "")))
    return "\n".join(parts).lower()


def check_narrative_grounding(
    answer: str,
    *,
    seed_context: str,
    tool_evidence: list[dict[str, object]],
    tool_calls: Iterable[dict[str, object]] = (),
) -> NarrativeGrounding:
    """Grade the answer's concrete artifacts against the turn's evidence corpus.

    ``seed_context`` is the per-investigation block embedded in the system prompt
    (alert summary + verdict + rationale + analyst summary). ``tool_evidence`` is the
    ``[{"tool", "result"}]`` list extracted from the run — empty when the turn made no
    tool calls. An artifact is GROUNDED if its (case-insensitive) text appears anywhere
    in the corpus. The narrative is flagged ONLY when it asserts concrete identifier
    artifacts and not one of them is grounded — so the alert's own host/IP/domain, which
    lives in the seed context, is always grounded and never trips a false positive.

    ``tool_calls`` is the ``[{"tool", "args"}]`` list of this turn's calls. A
    dotted name that a call used as a dataset or a field is grounded too, a
    zero-hit query included: the query that found nothing grounds the claim
    that the dataset holds nothing (see :func:`argument_names`).
    """
    artifacts = extract_artifacts(answer)
    identifiers = artifacts.identifier_assertions()

    # No concrete identity claim → nothing to ground; a bare SMB mention with no
    # identifiers is too weak to flag on its own (avoids false positives on prose
    # like "I'd want to check for SMB activity").
    if not identifiers:
        return NarrativeGrounding(grounded=True, asserted=[], ungrounded=[])

    corpus = _corpus(seed_context, tool_evidence)

    # Every identity artifact (hostname / domain / IP / JA3) the answer states as an
    # observed per-event fact must appear in the evidence corpus (a tool result this
    # turn or the seeded alert context). EVERY ungrounded one is flagged — a single
    # grounded artifact does NOT excuse the fabricated ones. The canonical failure is
    # exactly that mixed shape: anchor on the alert's own (grounded) host/IP, then
    # embellish with a fabricated hostname / internal DNS / SMB story (the
    # DESKTOP-JSM4N2P / ad.local case). "One ground → accept" would wave it through.
    used = argument_names(tool_calls)
    domains = {d.lower() for d in artifacts.domains}
    ungrounded = [
        a
        for a in identifiers
        if a.lower() not in corpus and not (a.lower() in domains and _names_used(a, used))
    ]
    # SMB / file-share activity asserted with no SMB evidence anywhere in the corpus.
    smb_unsupported = artifacts.smb and not any(
        tok in corpus for tok in ("smb", "file share", "file-share", "fileshare")
    )
    if smb_unsupported:
        # The claim rides in `ungrounded` as the text the answer actually used
        # ("SMB", "file shares"), not as a descriptive label: the regrounding
        # prompt and `redact_ungrounded` both work on that list, and neither can
        # act on a label that never appears in the answer. Before this, an
        # SMB-only failure came back with an empty list, so the chat engine
        # skipped the retry, stripped nothing, and still told the analyst
        # something had been removed while the claim shipped verbatim.
        seen: dict[str, str] = {}
        for m in _SMB_CLAIM.finditer(answer):
            seen.setdefault(m.group(0).lower(), m.group(0))
        ungrounded.extend(seen.values())

    if not ungrounded:
        return NarrativeGrounding(grounded=True, asserted=identifiers, ungrounded=[])

    reason = (
        "answer asserts per-event fact(s) "
        + ", ".join(repr(a) for a in ungrounded)
        + " that appear in neither a tool result nor the investigation context"
    )
    return NarrativeGrounding(
        grounded=False, asserted=identifiers, ungrounded=ungrounded, reason=reason
    )


# ── Host telemetry claims ───────────────────────────────────────────────────
# Production held twelve sentences like "No host-level telemetry exists" and
# "no host-level endpoint telemetry exists for <host>" about one Linux server
# that shipped system logs, auth logs and osquery. Every probe behind them
# asked Elastic Defend, which the host never ran. A sentence of this class is
# a claim about EVERY plane of a host. It is false while any plane is present.
#
# The patterns match the generic claim only. A plane-level sentence ("no
# endpoint process telemetry", "no host-level process visibility") names the
# plane it is about, and it is true on such a host, so it never matches: a
# plane word between the qualifier and the noun breaks every pattern below.
_HOST_GAP_CLAIMS: tuple[re.Pattern[str], ...] = (
    # "no host-level endpoint telemetry", "No host-level telemetry exists",
    # "(no host-level events)", "no host telemetry on X", "no host data".
    re.compile(
        r"\bno\s+host(?:[- ](?:level|side|based))?\s+(?:endpoint\s+)?"
        r"(?:telemetry|events?|data|visibility)\b",
        re.IGNORECASE,
    ),
    # "host-level endpoint telemetry is not indexed for this host".
    re.compile(
        r"\bhost[- ]level\s+(?:endpoint\s+)?telemetry\s+(?:is|was|are)\s+not\b",
        re.IGNORECASE,
    ),
    # "endpoint plane does not cover <host>", "endpoint telemetry does not
    # cover this host".
    re.compile(
        r"\b(?:endpoint|host)\s+(?:plane|telemetry|agent|coverage)\s+(?:does|did)\s+not\s+cover\b",
        re.IGNORECASE,
    ),
    # "not covered by endpoint telemetry" (but not "by endpoint process telemetry").
    re.compile(
        r"\bnot\s+covered\s+by\s+(?:any\s+)?(?:host|endpoint)\s+(?:telemetry|agent)\b",
        re.IGNORECASE,
    ),
    # "without host telemetry", "lacks host-level telemetry".
    re.compile(
        r"\b(?:lacks?|without)\s+(?:any\s+)?host(?:[- ]level)?\s+(?:telemetry|visibility)\b",
        re.IGNORECASE,
    ),
    # "no endpoint telemetry for <host>" (but not "no endpoint process telemetry").
    re.compile(r"\bno\s+endpoint\s+(?:telemetry|agent|coverage|visibility)\b", re.IGNORECASE),
)

# A sentence ends at . ! or ? before whitespace, or at a line break. A dotted
# name or a field path ("host.ip:192.0.2.41") has no space after its dots.
_SENTENCE_BREAK = re.compile(r"((?<=[.!?])[ \t]+|\n+)")


def claims_no_host_telemetry(sentence: str) -> bool:
    """True when ``sentence`` says a host has no host telemetry at all."""
    return any(p.search(sentence) for p in _HOST_GAP_CLAIMS)


def rewrite_host_gap_claims(
    text: str,
    replacement: Callable[[str], str | None],
) -> tuple[str, int]:
    """Rewrite each sentence of ``text`` that claims a host has no host telemetry.

    ``replacement`` gets the claiming sentence and returns the text to put in
    its place: the coverage sentences of the host it names, ``""`` to strip it,
    or ``None`` to keep it. A replacement that an earlier sentence in the same
    text already inserted is not inserted twice. Line breaks and the other
    sentences stay as they were. Returns the new text and the count of
    sentences changed.
    """
    if not text:
        return text, 0
    parts = _SENTENCE_BREAK.split(text)
    changed = 0
    inserted: set[str] = set()
    out: list[str] = []
    drop_break = False
    for i, part in enumerate(parts):
        if i % 2 == 1:
            # A stripped sentence takes the break after it, so no blank
            # line or double space is left behind.
            if not drop_break:
                out.append(part)
            drop_break = False
            continue
        if not claims_no_host_telemetry(part):
            out.append(part)
            continue
        new = replacement(part)
        if new is None:
            out.append(part)
            continue
        changed += 1
        if new and new not in inserted:
            inserted.add(new)
            # Keep a bullet or a list number that sat before the sentence.
            lead = re.match(r"^\s*(?:[-*\u2022]\s+|\d+[.)]\s+)?", part)
            out.append((lead.group(0) if lead else "") + new)
        else:
            drop_break = True
    if not changed:
        return text, 0
    return "".join(out).strip(), changed


@dataclass(frozen=True)
class CoverageSubject:
    """One host a report may write about, with the coverage soc-ai read for it.

    ``label`` is the name a replacement sentence uses. ``tokens`` are the
    spellings a sentence may name the host by: its address, its agent name
    and the names the coverage read searched.
    """

    label: str
    tokens: tuple[str, ...]
    coverage: HostCoverage


def coverage_subject(address: str, coverage: HostCoverage) -> CoverageSubject:
    """A subject for one address and the coverage read for it."""
    agent = coverage.agent
    label = agent.name if agent is not None and agent.name else address
    tokens = {address.lower(), *coverage.host_names()}
    return CoverageSubject(
        label=label, tokens=tuple(sorted(t for t in tokens if t)), coverage=coverage
    )


def _names_subject(sentence: str, subject: CoverageSubject) -> bool:
    low = sentence.lower()
    return any(
        re.search(rf"(?<![\w.-]){re.escape(token)}(?![\w-])", low) for token in subject.tokens
    )


def coverage_replacer(subjects: list[CoverageSubject]) -> Callable[[str], str | None]:
    """The replacement for a "no host telemetry" claim, read from the coverage.

    A claim that names a host gets that host's coverage sentences when the
    host ships any plane. A claim that names no host gets them only when every
    host the report concerns ships a plane, because then the claim is false
    whichever host it meant. A claim about a host that ships nothing, or whose
    coverage soc-ai could not read, stays: it may be true.
    """

    def _replace(sentence: str) -> str | None:
        named = [s for s in subjects if _names_subject(sentence, s)]
        targets = named or subjects
        if not targets or not all(t.coverage.covered for t in targets):
            return None
        return " ".join(
            line for t in targets for line in describe_coverage(t.coverage, subject=t.label)
        )

    return _replace


def ground_host_coverage_claims(report: Any, subjects: list[CoverageSubject]) -> tuple[Any, int]:
    """Rewrite the "no host telemetry" claims of a triage report from the coverage.

    Reads the summary, the field reconciliation and each recommended action's
    rationale. Returns the report (a copy when anything changed) and the count
    of sentences rewritten.
    """
    if not subjects:
        return report, 0
    replace = coverage_replacer(subjects)
    changed = 0
    update: dict[str, Any] = {}
    summary, n = rewrite_host_gap_claims(str(getattr(report, "summary", "") or ""), replace)
    if n:
        update["summary"] = summary
        changed += n
    reconciliation = getattr(report, "field_reconciliation", None)
    if isinstance(reconciliation, str):
        text, n = rewrite_host_gap_claims(reconciliation, replace)
        if n:
            update["field_reconciliation"] = text
            changed += n
    actions = list(getattr(report, "recommended_actions", None) or [])
    new_actions = []
    for action in actions:
        text, n = rewrite_host_gap_claims(str(getattr(action, "rationale", "") or ""), replace)
        if n:
            changed += n
            new_actions.append(action.model_copy(update={"rationale": text}))
        else:
            new_actions.append(action)
    if any(a is not b for a, b in zip(actions, new_actions, strict=True)):
        update["recommended_actions"] = new_actions
    if not update:
        return report, 0
    return report.model_copy(update=update), changed


# ── Machine names of a triage report ────────────────────────────────────────
# The 1.6.2 panel (F3) read "vpn01 (10.20.0.60) sent an OGNL expression to
# web01 (10.20.0.30)" on a stage ladder and in a Security Onion case, while the
# host pages had no name for either address. Only a prompt forbade the invented
# name. The rule here is ground it or strip it: the address takes the place of
# a name that no record holds, and a name with no address loses its sentence.
# The model wrote the address too, so it counts only when a record holds it:
# "scan01 (10.20.0.99)" must not put an invented address in the report.
# No text says that one went.
#
# The candidates are narrow, because the check changes a report and can lower a
# verdict. A word counts as a machine name in two places only:
#
#   * beside an address: "vpn01 (10.20.0.60)", "dc1 (domain controller,
#     10.20.0.5)", "10.20.0.60 (vpn01)" and "vpn01 at 10.20.0.60". An internal
#     address says that the word names a machine, so "server1" counts too. An
#     external address does not: "Quad9 (9.9.9.9)" names a service. There the
#     word itself or a machine word before it must say so;
#   * alone, when more than its number says so: a word of _MACHINE_WORDS
#     with a zero before the number ("scan01", "ws-sales-04"), or a place after
#     a word such as "host" ("the server web7", "the host acme07").
#
# In both places the word has the form of a numbered machine name. A word with
# no digit ("the gateway (10.20.0.1)") reads as prose, and it stays. So does a
# word after "user", "rule" and similar words, which say what the word names.

_MONTHS_AND_DAYS = (
    r"jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?"
    r"|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?"
    r"|(?:mon|tues|wednes|thurs|fri|satur|sun)day"
)
# The words whose number counts or identifies a thing that is no machine. No
# number makes a machine name of them, and an address beside them does not.
_COUNTED_WORDS = re.compile(
    rf"(?:as|asn|port|ports|vlan|subnet|{_MONTHS_AND_DAYS}|utc|gmt"
    r"|cve|cwe|capec|ghsa|kb|rfc|iso|nist|sid|gid|pid|uid|rid|eid|event|id|type|code|rev"
    r"|apt|fin|ta|unc|uac|storm|att|top|tier|level|layer|phase|stage|step|day|week|hour|epoch"
    r"|part|section|case|alert|rule|hunt|finding|run|round|note|item|line|page|figure|table"
    r"|severity|priority|score|version|release|sample|batch"
    r"|near|over|under|about|post|pre|mid|sub|non)"
    r"-?v?\d+[a-z]?(?:-\d+)*"
    r"|ipv?\d{1,2}|sha\d(?:-\d+)?|(?:eth|en|ens|eno|enp|wlan|tun|tap|bond|br|lo)\d+"
    # An identifier with more parts: CVE-2021-44228, MS17-010, CWE-79-2, DEV-0537.
    r"|(?:cve|cwe|capec|ghsa|kb|rfc|iso|nist|apt|unc)-?\d[\w-]*|ms\d\d-\d{3}|dev-\d{4}"
    # The version of an interface or a product: api-v1.
    r"|[a-z][a-z0-9-]*-v\d+"
    # A Windows Server by its year: WS2019.
    r"|ws-?20\d\d(?:-?r2)?"
    # A hash.
    r"|[0-9a-f]{12,}",
    re.IGNORECASE,
)
# A cipher, a protocol, an operating system, a product, a service, a tool or a
# malware family with its number: "sha256", "TLS13", "win11", "Windows-Server-2022",
# "SOCKS5", "mimikatz64". A zero before the number makes a machine name of it
# ("dhcp01"), because a version has none.
_VERSIONED_WORDS = re.compile(
    r"(?:sha|md|crc|base|ascii|utf|aes|rsa|des|rc|ecdsa|ed|curve|secp|ja|web3"
    r"|icmp|icmpv|http|tcp|udp|tls|tlsv|ssl|sslv|smb|smbv|ntlm|ntlmv|snmp|snmpv"
    r"|dhcp|dhcpv|ssh|sshv|ldap|ldapv|kerberos|krb|imap|pop|oauth|websocket|quic|wpa|usb|mp"
    r"|win|windows|linux|amd|arm|aarch|ie|office|server|exchange|sharepoint|sql|mssql|iis|ms"
    r"|php|python|java|jdk|node|nodejs|dotnet|log|struts|spring|nginx|apache|tomcat|jboss"
    r"|weblogic|websphere|haproxy|squid|varnish|openssh|openssl|openvpn|samba|vsftpd|proftpd"
    r"|postfix|exim|dovecot|bind|mysql|mariadb|postgres|postgresql|mongodb|redis|sqlite|oracle"
    r"|elasticsearch|kibana|jenkins|docker|kubernetes|wordpress|drupal|joomla"
    r"|chrome|firefox|edge|safari|mozilla|curl|wget|nmap|nessus|nuclei|sqlmap"
    r"|ios|ipados|macos|android|ubuntu|debian|centos|rhel|fedora|rocky|alma|kernel"
    r"|vmware|vsphere|esxi|fortios|junos|panos|pfsense"
    r"|emotet|lockbit|cobaltstrike|covid|dev|build|user|account"
    r"|socks|wmi|smtp|ftp|ntp|rdp|vnc|sip|rtp|ospf|bgp|gre|ec|quad|route"
    r"|mimikatz|zgrab|masscan|rustscan|psexec|procdump|netcat|ncat|nc|socat|plink|chisel"
    r"|rundll|regsvr|winpeas|linpeas|rubeus|seatbelt|sharphound|bloodhound|impacket"
    r"|metasploit|meterpreter|sliver|nikto|hydra|gobuster|ffuf|wpscan"
    r"|trickbot|qakbot|qbot|dridex|icedid|mirai|xmrig|redline|raccoon|formbook|njrat)"
    r"(?:-(?:server|sql|pro|home|enterprise|education|desktop|datacenter|standard|core|edition))*"
    r"-?v?[1-9]\d*[a-z]{0,2}\d?"
    r"(?:-(?:v?[1-9]\d*[a-z]?|0[46]|\d\dh[12]|r2|sp\d|lts|pro|home|enterprise|education|desktop"
    r"|datacenter|standard|core|server|edition|x64|x86|gcm|cbc|ctr))*",
    re.IGNORECASE,
)
# The words of the pattern above that are also the role of a machine. A small
# number names the machine ("server1", "redis2"), and a larger one is a version
# ("SQL2019", "office365").
_ROLE_NUMBER = re.compile(
    r"(?:server|sql|mssql|log|edge|dev|exchange|user|build|office|dhcp)-?[1-9]\d?"
    r"|(?:nginx|iis|redis|mysql|postgres|mongodb|haproxy|squid|docker|esxi|jenkins|node)"
    r"-?[1-3]",
    re.IGNORECASE,
)
# A part that says that a label names a rule, a case or a sample.
# fmt: off
_THING_WORDS = frozenset({
    "rule", "attack", "alert", "policy", "signature", "sig", "payload", "sample", "shell",
    "webshell", "exploit", "event", "hunt", "page", "case", "campaign",
})
# fmt: on
# The parts of a label that name a machine with no other word beside it. The
# roles of _VERSIONED_WORDS are not here: "log01" alone can be a file.
# fmt: off
_MACHINE_WORDS = frozenset({
    "scan", "scanner", "web", "www", "vpn", "srv", "svr", "ws", "wks", "wkstn", "workstation",
    "desktop", "laptop", "pc", "dc", "db", "app", "fs", "fileserver", "mail", "mx", "smtp",
    "dns", "ns", "ldap", "proxy", "fw", "firewall", "gw", "gateway", "router", "rtr", "sw",
    "switch", "host", "node", "vm", "esx", "esxi", "hv", "nas", "san", "jump", "jumphost",
    "bastion", "backup", "bkp", "print", "prn", "printer", "siem", "sensor", "kali", "kiosk",
    "pos", "hmi", "plc", "scada", "cam", "camera", "iot", "kube", "k8s", "docker", "registry",
    "citrix", "rdp", "rds", "sftp", "ftp", "ntp", "radius", "wsus", "sccm", "mgmt",
})
# fmt: on
# Alone after "host" or "server", these can be a file, a job or an account.
_AMBIGUOUS_WORDS = frozenset({"log", "build", "user"})
# The word before says that the next word names an account, a rule, a file or a job.
_NO_MACHINE_BEFORE = re.compile(
    r"\b(?:users?|usernames?|accounts?|logins?|logons?|rules?|signatures?|epoch|campaigns?"
    r"|botnets?|samples?|passwords?|malware|payloads?|files?|scripts?|jobs?|tasks?|process"
    r"|tickets?|(?<!in )cases?)[ \t]+[`'\"*]{0,2}$",
    re.IGNORECASE,
)
# Names of a challenge type of ACME, which read as a padded machine name.
_ACME_CHALLENGES = frozenset({"dns-01", "http-01"})
_MACHINE_LABEL = r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*"
# The label of a numbered machine name: "vpn01", "ws-ops-01", "ip-10-20-0-5",
# "DESKTOP-JSM4N2P". The digit ends the label, or a hyphen is in the label.
_NUMBERED_LABEL = re.compile(r"(?=.*\d)(?:[A-Za-z]{2}[A-Za-z0-9]*\d|[A-Za-z]{2}[A-Za-z0-9]*-.*)")
_MACHINE_TOKEN = rf"{_MACHINE_LABEL}(?:\.[A-Za-z0-9-]+)*"
# A code mark, a quotation mark or a bold mark around a name.
_MARK = r"[`'\"*]{0,2}"
_NAME_START = r"(?<![\w./\\@:=%$-])"
_IPV6 = r"(?<![0-9A-Fa-f.:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])"
_ANY_ADDRESS = re.compile(rf"(?:{_IPV4.pattern})|(?:{_IPV6})")
# After an address of a record: the size or the mask of a network, with any character
# after it ("10.20.0.0/24.", "10.20.0.0/24-a"). JSON can write the slash as "\/". In
# "10.20.0.4/10.20.0.5" the slash stands between two addresses. A number above the host
# size is no size: "10.20.0.40/443" holds an address and a port.
_RECORD_SLASH = r"\\?/(?!(?!255\.|0\.)(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d))"
_RECORD_V4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_RECORD_NETWORK = (
    rf"(?:{_RECORD_V4}{_RECORD_SLASH}(?:255\.(?:\d{{1,3}}\.){{2}}\d|0?(?:3[0-2]|[12]\d|0?\d)(?!\d))"
    rf"|{_IPV6}{_RECORD_SLASH}(?:12[0-8]|1[01]\d|0?\d?\d)(?!\d))"
)
_RECORD_VALUE = rf"(?:{_RECORD_V4}|{_IPV6})"
# Each address that a record holds as a whole value. A longer number, a domain name
# ("4.0.20.10.in-addr.arpa") and a network ("10.20.0.0/24") hold no address. The host
# of a URL is an address, and "/24" after it is a path. The record text can be JSON
# inside a string, where "\n" is two characters.
_RECORD_ADDRESS = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))(?<![A-Za-z0-9]\.)"
    rf"(?:(?<=//)|(?<=/\\/)|(?!{_RECORD_NETWORK}))"
    rf"{_RECORD_VALUE}(?![A-Za-z0-9]|\.[A-Za-z0-9])"
)
# The number after the slash of a network, such as "10.20.0.0/24".
_NETWORK_SIZE = re.compile(r"/\d")
# What the sentence rule reads as an address in a text of the report: four number groups,
# valid or not, or an IPv6 address, each with the size or the mask of a network after it.
# More number groups ("1.3.6.1.4.1") and a reverse name ("4.0.20.10.in-addr.arpa") are no
# address, and "::F" in "[Convert]::FromBase64String" is none.
_TEXT_ADDRESS = re.compile(
    r"(?<![A-Za-z0-9])(?<!\d\.)"
    r"(?:(?P<v4>\d+(?:\.\d+){3})(?!\.\d|\.in-addr\b)"
    r"|(?P<v6>[0-9A-F]{0,4}(?::[0-9A-F]{0,4}){2,7})(?!:))(?![A-Za-z0-9])"
    r"(?:/(?P<size>\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})(?!\d))?",
    re.IGNORECASE,
)
# A stop that ends no sentence: in brackets, or after a short form such as "i.e.".
_BRACKETS = re.compile(r"\([^()\n]*\)|\[[^\[\]\n]*\]")
_SHORT_FORM = re.compile(r"\b(?:i\.e|e\.g|a\.k\.a|vs|cf|viz|incl|resp)\.(?=\s)", re.IGNORECASE)
_INNER_STOP = re.compile(r"[.!?]+(?=\s)")
_HIDE_STOPS = str.maketrans(".!?", "\ue000\ue001\ue002")
_SHOW_STOPS = str.maketrans("\ue000\ue001\ue002", ".!?")
# The networks of a site. ``is_private`` holds more, such as the documentation nets.
_INTERNAL_NETS = tuple(
    ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
        "fe80::/10",
    )
)
_NAME_THEN_BRACKET = re.compile(
    rf"{_NAME_START}{_MARK}(?P<name>{_MACHINE_TOKEN}){_MARK}[ \t]*"
    r"(?:\((?P<round>[^()\n]{2,160})\)|\[(?P<square>[^\[\]\n]{2,160})\])"
)
_NAME_AT_ADDRESS = re.compile(
    rf"{_NAME_START}{_MARK}(?P<name>{_MACHINE_TOKEN}){_MARK}[ \t]+"
    rf"(?:at|with)[ \t]+(?:the[ \t]+)?(?:ip[ \t]+)?(?:address[ \t]+)?"
    rf"(?P<address>(?:{_IPV4.pattern})|(?:{_IPV6}))(?!/\d)",
    re.IGNORECASE,
)
_ADDRESS_AND_PORT = rf"(?P<address>(?:{_IPV4.pattern})|(?:{_IPV6}))(?P<port>:\d{{1,5}})?{_MARK}"
_ADDRESS_THEN_NAME = re.compile(
    rf"{_ADDRESS_AND_PORT}[ \t]*"
    rf"[(\[]{_MARK}(?P<name>{_MACHINE_TOKEN}){_MARK}(?P<rest>[,;][^()\[\]\n]{{0,160}})?[)\]]"
)
# "vpn01/10.20.0.60" and "10.20.0.60/vpn01". A network ("/24") and a URL are no pair.
_NAME_SLASH_ADDRESS = re.compile(
    rf"{_NAME_START}{_MARK}(?P<name>{_MACHINE_TOKEN})/(?P<address>(?:{_IPV4.pattern})|(?:{_IPV6}))"
    r"(?!/)"
)
_ADDRESS_SLASH_NAME = re.compile(
    rf"(?<![\w./:@-]){_ADDRESS_AND_PORT}/(?P<name>{_MACHINE_TOKEN})(?![\w/?=&%-])"
)
# "10.20.0.60, known as vpn01," says that both are one machine.
_ADDRESS_KNOWN_AS = re.compile(
    rf"{_ADDRESS_AND_PORT}(?:,?[ \t]{{1,3}}(?:also[ \t]{{1,3}})?(?:known[ \t]{{1,3}}as|aka)"
    rf"|,[ \t]{{1,3}}(?:also[ \t]{{1,3}})?(?:called|named|hostname|alias))[ \t]{{1,3}}"
    rf"{_MARK}(?P<name>{_MACHINE_TOKEN}){_MARK}(?![\w-]),?",
    re.IGNORECASE,
)
# "10.20.0.60, vpn01, sent it" says so too. In a list, each item is a machine of
# its own, so a comma or "and" before the pair, or one more item after it, is no pair.
_NOT_IN_A_LIST = r"(?<![,;:][ \t])(?<!\band[ \t])(?<!\bor[ \t])(?<![\w./:@-])"
_NO_ITEM_AFTER = (
    rf"(?![ \t]*(?:(?:and|or|plus|then|also|as[ \t]well)\b|&|(?:{_IPV4.pattern})|(?:{_IPV6})"
    rf"|(?:the[ \t]+)?{_MARK}[A-Za-z][A-Za-z-]*\d))"
)
_ADDRESS_COMMA_NAME = re.compile(
    rf"{_NOT_IN_A_LIST}{_ADDRESS_AND_PORT},[ \t]{{1,3}}"
    r"(?:(?:the[ \t]{1,3})?(?:host|machine|server|workstation)[ \t]{1,3})?"
    rf"{_MARK}(?P<name>{_MACHINE_TOKEN}){_MARK},{_NO_ITEM_AFTER}",
    re.IGNORECASE,
)
_NAME_COMMA_ADDRESS = re.compile(
    rf"{_NOT_IN_A_LIST}{_MARK}(?P<name>{_MACHINE_TOKEN}){_MARK},[ \t]{{1,3}}"
    r"(?:(?:at|with)[ \t]{1,3})?(?:the[ \t]{1,3})?(?:ip[ \t]{1,3})?(?:address[ \t]{1,3})?"
    rf"{_ADDRESS_AND_PORT},{_NO_ITEM_AFTER}",
    re.IGNORECASE,
)
# A comma also sets a tool or a malware family apart ("10.20.0.60, mimikatz64,
# dumped it"), so these two forms need a word that says more.
_COMMA_PAIRS = (_ADDRESS_COMMA_NAME, _NAME_COMMA_ADDRESS)
# Each form of a name beside one address, with the groups "name" and "address".
_PAIRS = (
    _NAME_AT_ADDRESS,
    _ADDRESS_THEN_NAME,
    _NAME_SLASH_ADDRESS,
    _ADDRESS_SLASH_NAME,
    _ADDRESS_KNOWN_AS,
    *_COMMA_PAIRS,
)
# A name alone. The number of the first form starts with a zero. ``_stands_alone``
# decides on the word itself.
_PADDED_NAME = re.compile(
    rf"{_NAME_START}(?P<name>[A-Za-z]{{2,}}(?:-[A-Za-z0-9]+)*-?0\d{{1,2}})(?![\w%-]|\.\w|:\S)"
)
_MACHINE_NOUN = (
    r"\b(?P<noun>host|hostname|server|machine|workstation|laptop|desktop|endpoint|scanner"
    rf"|controller|gateway|firewall)[ \t]+{_MARK}"
)
_ENDS_WITH_NOUN = re.compile(rf"{_MACHINE_NOUN}$", re.IGNORECASE)
_NAME_AFTER_NOUN = re.compile(
    rf"{_MACHINE_NOUN}(?P<name>{_MACHINE_LABEL})(?![\w%-]|\.\w|:\S)",
    re.IGNORECASE,
)
# What stands before an address inside the brackets, and says only that it is one.
_ADDRESS_LEAD = re.compile(r"(?:^|\s+)(?:at|on|ip|ips|address|is|:|=)\s*$", re.IGNORECASE)
# A mark that soc-ai puts in a summary, such as the note of the vote.
_SUMMARY_MARK = re.compile(r"\[[^\[\]]*\]")

NO_REASON_LEFT = (
    "No sentence of the reason is left. Each sentence named a machine that no record holds."
)
"""The text in the place of a summary or an action reason that lost every sentence.

It states what the check did. It must state nothing on the evidence, because the
check does not read it: the citations of such a report can all resolve."""


def is_no_reason_left(text: str | None) -> bool:
    """True for :data:`NO_REASON_LEFT`, or for its first sentence, the stored headline."""
    value = (text or "").strip().rstrip(".")
    return value in (NO_REASON_LEFT.rstrip("."), NO_REASON_LEFT.split(". ", maxsplit=1)[0])


# The text arguments of a write that the model writes. ``case_title`` and
# ``case_description`` go into the Security Onion case.
_ACTION_TEXTS = ("case_title", "case_description", "comment")

# Tools whose answer is no record of a machine. A case can hold the text of an
# earlier verdict of soc-ai, so an invented name would ground itself there.
_NO_NAME_RECORD = frozenset({"t_query_cases", "query_cases", "search_tools"})


def _is_machine_name(token: str) -> bool:
    """True when ``token`` has the form of a numbered machine name."""
    label = token.split(".", 1)[0]
    if len(label) < 3 or not _looks_like_domain(token) or not _NUMBERED_LABEL.fullmatch(label):
        return False
    parts = label.lower().split("-")
    if _names_no_machine(label) or _THING_WORDS.intersection(parts):
        return False
    # "IPv4-only" and "SHA256-hash" have a number in the general word only.
    return any(re.search(r"\d", part) and not _names_no_machine(part) for part in parts)


def _names_no_machine(word: str) -> bool:
    if _COUNTED_WORDS.fullmatch(word):
        return True
    return bool(_VERSIONED_WORDS.fullmatch(word)) and not _ROLE_NUMBER.fullmatch(word)


def _stands_alone(name: str, noun: str | None) -> bool:
    """True when a machine name with no address beside it is one with no doubt.

    A sentence goes for such a name, so a number is not enough: "epoch05" and
    "svc01" have one too. ``noun`` is the machine word before the name.
    """
    label = name.lower()
    # "scan-2024-05" names a month.
    if label in _ACME_CHALLENGES or re.search(r"-20\d\d-\d\d(?:-\d\d)?$", label):
        return False
    words = [re.sub(r"\d.*", "", part) for part in label.split("-")]
    if _MACHINE_WORDS.intersection([*label.split("-"), *words]):
        return True
    if noun is None or words[0] in _AMBIGUOUS_WORDS:
        return False
    # "The host iPhone15" and "the server Lighttpd1" name a product. A zero before
    # the number names a machine: "the host acme07".
    return bool(re.search(r"(?<!\d)0\d{1,2}$", label))


def _name_pattern(name: str) -> str:
    # The record text can be JSON inside a string, where "\n" is two characters.
    return rf"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])){re.escape(name)}(?![A-Za-z0-9])"


def _whole_value(text: str) -> str:
    """The pattern of ``text`` in a record, with no longer number or name around it."""
    return (
        r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))(?<![A-Za-z0-9]\.)"
        rf"{re.escape(text)}(?![A-Za-z0-9]|\.[A-Za-z0-9])"
    )


def _label(name: str) -> str:
    """The name of the machine in a full domain name: "vpn01" of "VPN01.corp.example"."""
    return name.lower().split(".", 1)[0]


def _mention(name: str) -> re.Pattern[str]:
    """Each place that names the machine ``name``, with the whole domain name around it."""
    return re.compile(
        rf"(?<![\w-])(?<!\w\.)(?P<lead>(?:[\w-]+\.)*){re.escape(name)}"
        r"(?P<rest>(?:\.[A-Za-z0-9-]+)*)(?![\w-])",
        re.IGNORECASE,
    )


_FILE_ENDING = re.compile(
    r"\.(?:pdf|docx?|xlsx?|zip|rar|7z|gz|tar|iso|img|bin|elf|exe|dll|msi|ps1|bat|cmd|vbs|js|jar"
    r"|sh|php|html?|xml|ya?ml|csv|conf|cfg|pcap|evtx|png|jpe?g|lnk|bak|tmp)$",
    re.IGNORECASE,
)


def _names_a_file(m: re.Match[str]) -> bool:
    """True for "vpn01.pdf", which holds the word and names no machine."""
    rest = m.group("rest")
    return bool(rest and (_FILE_ENDING.search(rest) or not _looks_like_domain(m.group(0))))


def _shown(address: str, m: re.Match[str]) -> str:
    """The address for a place that names the machine, or the text as it is."""
    return m.group(0) if m.group("lead") or _names_a_file(m) else address


def _record_leaves(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _record_leaves(item)
    elif isinstance(value, list | tuple | set):
        for item in value:
            yield from _record_leaves(item)


def tool_answers(messages: Iterable[Any]) -> list[dict[str, Any]]:
    """Each tool return of a message history: ``{"tool_name", "args", "result"}``."""
    calls: dict[str, Any] = {}
    answers: list[dict[str, Any]] = []
    for message in messages:
        for part in getattr(message, "parts", None) or []:
            kind = getattr(part, "part_kind", None)
            call_id = str(getattr(part, "tool_call_id", "") or "")
            if kind == "tool-call":
                calls[call_id] = getattr(part, "args", None)
            elif kind == "tool-return":
                answers.append(
                    {
                        "tool_name": str(getattr(part, "tool_name", "") or ""),
                        "args": calls.get(call_id),
                        "result": getattr(part, "content", None),
                    }
                )
    return answers


def _answer_leaves(answer: dict[str, Any]) -> Iterable[str]:
    """The text of one tool answer that a record holds. Never what the model asked for.

    A tool repeats its arguments in the answer, so a query for an invented name
    would ground the name. A search with no hit gives nothing. In an answer with
    data, a value at the top level that holds an argument gives nothing.
    """
    from soc_ai.agent.evidence import (  # noqa: PLC0415 - evidence imports the tools
        NON_EVIDENTIAL_TOOLS,
        _return_answers,
        is_output_tool,
        tool_return_is_evidence,
    )

    name, result = str(answer.get("tool_name") or ""), answer.get("result")
    if name in _NO_NAME_RECORD or is_output_tool(name) or not _return_answers(result):
        return
    if name not in NON_EVIDENTIAL_TOOLS and not tool_return_is_evidence(name, result):
        return
    if not isinstance(result, dict):
        yield from _record_leaves(result)
        return
    asked = [a.lower() for a in _record_leaves(list(_tool_args(answer).values())) if len(a) > 2]
    for key, value in result.items():
        if isinstance(value, str) and any(a in value.lower() for a in asked):
            continue
        yield str(key)
        yield from _record_leaves(value)


def _raw_documents(enriched: Any) -> Iterable[Any]:
    """The raw source of each document of the alert context. The dump leaves it out."""
    for name in type(enriched).model_fields:
        value = getattr(enriched, name, None)
        for item in value if isinstance(value, list) else [value]:
            raw = getattr(item, "raw", None)
            if isinstance(raw, dict):
                yield raw


def machine_name_records(
    enriched: Any,
    *,
    answers: Iterable[dict[str, Any]] = (),
    known: Iterable[str] = (),
) -> str | None:
    """The text that can hold a machine name, or None when it cannot be read.

    Three sources: the documents that soc-ai gathered for the alert, the tool
    answers, and ``known``. ``known`` is what the dossier, the operator and the
    analyst say: the dossier block, the internal host names, an analyst note.
    A text of the model is no source: its report, its arguments, a retry prompt
    or an earlier verdict. None stops the check, because a name must not go
    when the records were not read.
    """
    try:
        documents: list[Any] = [enriched.model_dump(mode="json"), *_raw_documents(enriched)]
        leaves = [leaf for document in documents for leaf in _record_leaves(document)]
    except Exception:
        return None
    for answer in answers:
        leaves.extend(_answer_leaves(answer))
    leaves.extend(text for text in known if text)
    return "\n".join(leaves).lower()


def _bracket_text(inner: str) -> tuple[str, str | None] | None:
    """The text for "name (inner)" with no name, and the address when there is one only.

    None when the brackets hold no address of a machine. "DMZ1 (10.20.0.0/24)"
    names a network.
    """
    found = _bracket_addresses(inner)
    if not found:
        return None
    if len({_normal_form(a) for a in found}) > 1:
        return inner.strip(), None
    address, rest = found[0], []
    shown = address
    for part in re.split(r"[,;]", inner):
        if address in part:
            before, _, after = part.partition(address)
            port = re.match(r":\d{1,5}\b", after)
            if port:
                shown, after = address + port.group(0), after[port.end() :]
            while _ADDRESS_LEAD.search(before):
                before = _ADDRESS_LEAD.sub("", before)
            words = f"{before.strip()} {after.strip()}".strip()
        else:
            words = part.strip()
        if words.strip("`'\"*"):
            rest.append(words)
    return (f"{shown} ({', '.join(rest)})" if rest else shown), address


def _bracket_addresses(inner: str) -> list[str]:
    """Each address of a machine in the brackets after a name. No network."""
    return [
        m.group(0)
        for m in _ANY_ADDRESS.finditer(inner)
        if _is_address(m.group(0)) and not _NETWORK_SIZE.match(inner, m.end())
    ]


def _is_internal(address: str, nets: Iterable[Any] = _INTERNAL_NETS) -> bool:
    ip = ip_address(address)
    return any(ip.version == net.version and ip in net for net in nets)


def _is_address(text: str) -> bool:
    try:
        ip_address(text)
    except ValueError:
        return False
    return True


def _hide_inner_stops(text: str) -> str:
    """``text`` with a mark for each stop that ends no sentence."""

    def _hide(m: re.Match[str]) -> str:
        return m.group(0).translate(_HIDE_STOPS)

    out = _BRACKETS.sub(lambda m: _INNER_STOP.sub(_hide, m.group(0)), text)
    return _SHORT_FORM.sub(_hide, out)


def _is_network(address: str, size: str) -> bool:
    """True for a size or a mask below the host size. "/32" is one IPv4 address."""
    try:
        net = ip_network(f"{address}/{size}", strict=False)
    except ValueError:
        return False
    return net.prefixlen < net.max_prefixlen


def _normal_form(address: str) -> str:
    """One form for each way to write an address: "FD00:0:0::5" is "fd00::5"."""
    return str(ip_address(address))


class _NameClaim(NamedTuple):
    """A word in the place of a machine name.

    ``address`` is "" for a word alone, and None beside more than one address or
    beside an address that no record holds. ``invented`` is True for the last one.
    ``accepted`` says that the word names a machine. ``sure`` says that the word
    itself or a machine word before it says so, with no help of the address.
    """

    name: str
    address: str | None
    accepted: bool
    sure: bool
    invented: bool = False


class MachineNameCheck:
    """The machine names of one report against the text of the records.

    Build it with every text of the report, because a name can stand beside its
    address in the summary and alone in the text of the case. ``internal_cidrs``
    adds the internal networks of the settings to the private ranges. The check reads
    an address only in a sentence that holds one of its ``names``.
    """

    def __init__(
        self, records: str, texts: Iterable[str], *, internal_cidrs: Iterable[Any] = ()
    ) -> None:
        self._records = records
        self._nets = (*_INTERNAL_NETS, *internal_cidrs)
        self._held: dict[str, bool] = {}
        self._addresses = {
            _normal_form(m.group(0))
            for m in _RECORD_ADDRESS.finditer(records)
            if _is_address(m.group(0))
        }
        claims = [
            claim for text in texts for claim in self._claims(text) if self._unheld(claim.name)
        ]
        accepted = {_label(claim.name) for claim in claims if claim.accepted}
        # A name beside an invented address gets no benefit of the doubt: its sentence
        # must go, or the name and the address stay in the report.
        self._sure = {_label(claim.name) for claim in claims if claim.sure or claim.invented}
        addresses: dict[str, set[str | None]] = {label: set() for label in accepted}
        for claim in claims:
            # Another place of an accepted name can give one more address.
            if _label(claim.name) in accepted and claim.address != "":
                addresses[_label(claim.name)].add(claim.address)
        # The address of each name that no record holds. None for a name with no
        # address that a record holds, and for a name beside two: nothing says
        # which one it means.
        self.names: dict[str, str | None] = {
            name: next(iter(seen)) if len(seen) == 1 else None
            for name, seen in sorted(addresses.items())
        }

    def _claims(self, text: str) -> Iterable[_NameClaim]:
        """Each word of ``text`` in the place of a machine name, with its address."""

        def _names_machine(m: re.Match[str]) -> bool:
            before = text[max(0, m.start() - 40) : m.start("name")]
            return _is_machine_name(m.group("name")) and not _NO_MACHINE_BEFORE.search(before)

        def _says_machine(m: re.Match[str]) -> bool:
            before = text[max(0, m.start("name") - 40) : m.start("name")]
            return _stands_alone(m.group("name"), "host") or bool(_ENDS_WITH_NOUN.search(before))

        for m in _NAME_THEN_BRACKET.finditer(text):
            inner = m.group("round") or m.group("square")
            shown = _bracket_text(inner)
            if shown is not None and _names_machine(m):
                sure, beside = _says_machine(m), _bracket_addresses(inner)
                internal = all(_is_internal(a, self._nets) for a in beside)
                yield self._claim(m.group("name"), shown[1], beside, sure or internal, sure)
        for pattern in _PAIRS:
            for m in pattern.finditer(text):
                address = m.group("address")
                if _names_machine(m) and _is_address(address):
                    sure = _says_machine(m)
                    internal = pattern not in _COMMA_PAIRS and _is_internal(address, self._nets)
                    yield self._claim(m.group("name"), address, [address], sure or internal, sure)
        for pattern in (_PADDED_NAME, _NAME_AFTER_NOUN):
            for m in pattern.finditer(text):
                noun = m.groupdict().get("noun")
                if _names_machine(m) and _stands_alone(m.group("name"), noun):
                    yield _NameClaim(m.group("name"), "", True, True)

    def _claim(
        self, name: str, address: str | None, beside: list[str], accepted: bool, sure: bool
    ) -> _NameClaim:
        """The claim for a name with the addresses ``beside`` it. An invented one gives none."""
        if not self._holds(beside):
            return _NameClaim(name, None, accepted, sure, invented=True)
        return _NameClaim(name, address and _normal_form(address), accepted, sure)

    def _holds(self, addresses: Iterable[str]) -> bool:
        """True when a record holds each address. No other address takes the place of a name."""
        return all(_is_address(a) and _normal_form(a) in self._addresses for a in addresses)

    def _addresses_hold(self, sentence: str) -> bool:
        """True when a record holds each address of ``sentence``. A network is no address."""
        pos = 0
        while m := _TEXT_ADDRESS.search(sentence, pos):
            address, size = m.group("v4") or m.group("v6"), m.group("size")
            pos = m.end()
            if m.group("v6") and not _is_address(address):
                # "fd00::5: the host" has a colon of the sentence at the end.
                address = address.removesuffix(":")
                if not _is_address(address):
                    continue  # a time or a MAC address
            if not _is_address(address):
                if not re.search(_whole_value(address), self._records):
                    return False
            else:
                # The host of a URL is an address, and "/24" after it is a path.
                in_url = sentence.endswith("//", 0, m.start())
                if size and not in_url and _is_network(address, size):
                    continue
                if not self._holds([address]):
                    return False
            if size:
                pos = m.start("size")  # "10.20.0.4/10.20.0.5" holds two
        return True

    def _without_unheld_addresses(self, text: str) -> str:
        """``text`` with no sentence that holds a name of the check and an unheld address."""
        mentions = [_mention(name) for name in self.names]

        def _drop(sentence: str) -> bool:
            named = any(not _names_a_file(m) for p in mentions for m in p.finditer(sentence))
            return named and not self._addresses_hold(sentence)

        return strip_sentences(_hide_inner_stops(text), _drop).translate(_SHOW_STOPS)

    def _unheld(self, name: str) -> bool:
        """True when no record holds the name. A record of "web01" holds "web01.example.com"."""
        label = _label(name)
        if label not in self._held:
            found = re.search(_name_pattern(label), self._records, re.IGNORECASE)
            self._held[label] = found is not None
        return not self._held[label]

    def _gone(self, name: str) -> bool:
        return _label(name) in self.names

    def names_in(self, text: str) -> list[str]:
        """The names of the check that ``text`` holds."""
        return [n for n in self.names if re.search(_name_pattern(n), text, re.IGNORECASE)]

    def text(self, text: str, *, keep_unsure: bool = False) -> str:
        """``text`` with the address in the place of each name, or with no such sentence.

        The sentence rule comes first, on the text as the model wrote it. A sentence
        that holds a name of the check and an address that no record holds goes, in
        each form and also with ``keep_unsure``. A network ("10.20.0.0/24") is no
        address of a machine, and the rule does not read it. A sentence with no name of
        the check stays as it is.
        Then the address takes the place of each name. A sentence with a name that has
        no address goes. With ``keep_unsure``, it goes only for a name that is sure.
        """
        if not self.names or not text:
            return text

        def _bracket(m: re.Match[str]) -> str:
            inner = m.group("round") or m.group("square")
            shown = _bracket_text(inner)
            if shown is None or not self._gone(m.group("name")):
                return m.group(0)
            return shown[0] if self._holds(_bracket_addresses(inner)) else m.group(0)

        def _pair(m: re.Match[str]) -> str:
            if not self._gone(m.group("name")) or not self._holds([m.group("address")]):
                return m.group(0)
            more = m.groupdict()
            rest = (more.get("rest") or "").strip(",; \t")
            return f"{m.group('address')}{more.get('port') or ''}" + (f" ({rest})" if rest else "")

        out = _NAME_THEN_BRACKET.sub(_bracket, self._without_unheld_addresses(text))
        for pattern in _PAIRS:
            out = pattern.sub(_pair, out)
        # A name with no address, and a domain name below the name of the machine.
        lost: list[re.Pattern[str]] = []
        for name, address in self.names.items():
            mention = _mention(name)
            if address is not None:
                out = mention.sub(partial(_shown, address), out)
            if name in self._sure or not keep_unsure:
                lost.append(mention)
        return strip_sentences(
            out,
            lambda sentence: any(not _names_a_file(m) for p in lost for m in p.finditer(sentence)),
        )


def _has_words(summary: str) -> bool:
    return bool(re.search(r"\w", _SUMMARY_MARK.sub("", summary)))


def ground_machine_names(
    report: Any,
    records: str | None,
    *,
    extra_texts: Iterable[str] = (),
    internal_cidrs: Iterable[Any] = (),
) -> tuple[Any, MachineNameCheck | None]:
    """The report with no machine name that ``records`` does not hold (F3).

    An address takes the place of a name only when ``records`` holds the address.
    A sentence that holds such a name and an address that no record holds goes, in
    each text (see :meth:`MachineNameCheck.text`). An address alone is outside the
    check. A word that is not sure in a comma pair is no such name, so
    "10.20.0.99, acme7, is the scanner" stays.
    Reads the summary, the field reconciliation, and the reason and the text
    arguments of each action. The text of a case is in those arguments. An
    argument that loses every sentence goes, and the execute route then binds
    the text from the stored investigation. ``extra_texts`` are texts beside
    the report that name the same machines. The caller corrects them with the
    check that this function returns. The check is None when nothing changed.
    ``internal_cidrs`` are the internal networks of the settings: a public
    address of the site proves a name as a private address does.
    The citations stay as the model wrote them, because the citation check read
    them before, and the page shows its result for each one.

    A settled verdict whose summary loses every sentence has no reason left. It
    becomes ``needs_more_info``, and it recommends no write. An address alone does
    not prove that a word names a machine, so such a word alone never causes this: the
    summary then keeps the sentences that hold only such words. A word beside an
    address that no record holds is no such word, and a sentence with such an address
    goes in each case.
    """
    if records is None or getattr(report, "resolution", None) is not None:
        return report, None
    actions = list(getattr(report, "recommended_actions", None) or [])
    texts = [str(report.summary or ""), str(report.field_reconciliation or "")]
    for action in actions:
        texts.append(str(action.rationale or ""))
        texts.extend(str(action.tool_args.get(key) or "") for key in _ACTION_TEXTS)
    check = MachineNameCheck(records, [*texts, *extra_texts], internal_cidrs=internal_cidrs)
    if not check.names:
        return report, None

    summary = check.text(texts[0])
    update: dict[str, Any] = {"field_reconciliation": check.text(texts[1]) or None}
    if _has_words(texts[0]) and not _has_words(summary):
        summary = check.text(texts[0], keep_unsure=True)
    if _has_words(texts[0]) and not _has_words(summary):
        summary = NO_REASON_LEFT
        if report.verdict in ("true_positive", "false_positive"):
            update["verdict"] = "needs_more_info"
            update["confidence"] = min(report.confidence, 0.4)
            actions = []
    update["summary"] = summary
    settled = []
    for action in actions:
        args = dict(action.tool_args)
        for key in _ACTION_TEXTS:
            if isinstance(args.get(key), str) and args[key]:
                args[key] = check.text(args[key])
                if not args[key]:
                    del args[key]
        reason = check.text(action.rationale) or (NO_REASON_LEFT if action.rationale else "")
        settled.append(action.model_copy(update={"tool_args": args, "rationale": reason}))
    update["recommended_actions"] = settled
    return report.model_copy(update=update), check
