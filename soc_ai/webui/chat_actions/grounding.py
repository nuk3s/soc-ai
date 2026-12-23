"""The grounding gate of a chat proposal: a deterministic check before any row is written.

The gate reads the text of the operator only: the current message of the
turn and, for a store action with an undo, the message of the same author
before it. It never reads the text of the model, an earlier answer or a tool
result, because a tool result can hold text that an attacker wrote. A
refusal writes no row; the caller writes the audit record
``chat_action_refused`` and gives the model a fixed reason.

The rules (plan decisions 13 to 15):

1. **Verb.** One word of ``action.verbs`` stands in the current message. A
   negator in the three tokens before it refuses (``negated``). A strict
   action (stakes ``grid_write``, ``no_undo``, ``cost``, an admin action, an
   action with no undo) needs its verb as a request: at the start of a
   clause, or after request words such as "please" or "can you". A verb
   inside a question ("Why did the analyst acknowledge them?") refuses
   (``not_a_request``). A store action with an undo can take its verb from
   the message of the same author before the current one, when the current
   message holds no verb. A retraction in the current message ("no",
   "stop", "cancel") then refuses. The gate reads the message before only
   in that case: for the values, the window and the word "all" too.
2. **Values.** Each id, rule name, address, search text, setting value and
   number that the model set must stand as a literal in the source text, or
   equal the scope id of the chat. A number id or count must stand alone:
   not inside a date, a time, an address or a window clause. A parameter at
   its default needs nothing.
3. **Enum words.** A value of an option, and a flag that the model set,
   needs one of its words in ``action.enum_words``. A word after a negator
   or an exception word ("not", "except") grounds no value.
4. **Window.** :func:`read_window` reads the window that the message
   states. That window replaces the window of the model. A model window with
   no window in the message refuses. A window clause after a negator or an
   exception word refuses (``window_negated``), and so does a time phrase
   that the parser does not read (``window_unclear``). With no window and
   no other bound, the message must hold "all", "every" or "everything". An
   item type is no bound.
5. **Request check.** ``action.request_check`` reads the message in the
   other direction: each filter that the message names must stand in the
   proposal (``filter_dropped``).
6. **Top.** A parameter of the kind ``top`` is the N of "the top N rules"
   in the message: N stands after the word "top" as digits or as a word
   from one to twenty, with no exception word before it in its clause
   (:func:`top_phrases`). N bounds the scope. The server picks the records.

The turn rules (three proposals per turn, ``ambiguous``) live in
:mod:`soc_ai.webui.chat_actions.propose`, because they read the sink of the
turn.
"""

from __future__ import annotations

import enum
import itertools
import re
import types
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel

# The refusal reasons of the gate. propose.py adds the reasons of the turn and
# of the target read.
GateReason = Literal[
    "verb_absent",
    "not_a_request",
    "negated",
    "id_not_in_request",
    "value_not_in_request",
    "enum_not_in_request",
    "window_not_in_request",
    "window_negated",
    "window_unclear",
    "filter_dropped",
    "scope_unbounded",
    # The request check of the bulk proposals: a top of a type that takes no
    # top, and a top over the cap (catalog_bulk.TOP_MAX).
    "top_not_supported",
    "top_too_many",
    # A top of the message that is no object of the request verb: "skip the
    # top 2 rules", "it is in the top 3 alerts".
    "top_not_asked",
    # A top with no item type in the proposal.
    "top_no_type",
    # A proposal of alert groups with another verb than Acknowledge.
    "acknowledge_only",
    # The request checks of the area catalogs.
    "window_not_supported",
    "secret_setting",
    "unknown_setting",
    # A request that passes on its own words beside a statement that it does
    # not pass with (round 2 dogfood, chat-C3).
    "request_mixed",
    # A request for hunts that names a status or an outcome (chat-C2).
    "hunt_filter_not_supported",
    # A request that names records to leave out by a rule name: "Acknowledge
    # all rules. Do not touch ET INFO STUN Binding Response." (recheck of
    # round 2, rc-chat-02).
    "exclusion_not_supported",
]

# Negators that refuse a verb when they stand in the three tokens before it.
NEGATORS: frozenset[str] = frozenset(
    {
        "not",
        "no",
        "never",
        "don't",
        "dont",
        "doesn't",
        "doesnt",
        "didn't",
        "didnt",
        "isn't",
        "isnt",
        "aren't",
        "arent",
        "won't",
        "wont",
        "can't",
        "cant",
        "cannot",
        "shouldn't",
        "shouldnt",
        "mustn't",
        "mustnt",
        "without",
        "nor",
        "neither",
    }
)
# Words of a retraction. When the verb stands only in the message before, one
# of them in the current message refuses: "no" after "Archive them?" is no.
RETRACTIONS: frozenset[str] = NEGATORS | {"stop", "cancel", "wait", "hold", "abort"}
# The words that make a request with no window and no bound explicit.
UNBOUNDED_WORDS: frozenset[str] = frozenset({"all", "every", "everything"})
# How many tokens before a verb the negation check reads.
NEGATION_SPAN = 3
# Words that make the clause after them an exception: "except the last 7
# days", "not older than 30 days". Before a window clause or an enum word
# they refuse the window or ground no value.
EXCEPTION_WORDS: frozenset[str] = NEGATORS | {
    "except",
    "excluding",
    "exclude",
    "but",
    "besides",
    "minus",
    "outside",
    "unless",
    "exception",
    "exceptions",
    "barring",
}
EXCEPTION_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("other", "than"),
        ("apart", "from"),
        ("aside", "from"),
        ("rather", "than"),
        ("instead", "of"),
        ("save", "for"),
        ("hold", "off"),
        ("holding", "off"),
        ("still", "need"),
        ("still", "needs"),
    }
)
# "Archive them bar Ingress Tool Transfer" excludes. After one of these words
# "bar" is the bulk bar of a page.
BAR_NOUN_BEFORE: frozenset[str] = frozenset({"the", "a", "bulk", "selection"})
# How many tokens of its clause before a window clause or an enum word the
# exception check reads.
EXCEPTION_SPAN = 6
# The words that can stand before the verb of a request in its clause:
# "please archive", "can you acknowledge", "I want you to dismiss".
REQUEST_LEAD_WORDS: frozenset[str] = frozenset(
    {
        "please",
        "pls",
        "kindly",
        "now",
        "also",
        "so",
        "ok",
        "okay",
        "yes",
        "yeah",
        "yep",
        "sure",
        "go",
        "ahead",
        "can",
        "could",
        "would",
        "will",
        "you",
        "let's",
        "lets",
        "let",
        "us",
        "me",
        "i",
        "i'd",
        "we",
        "we'd",
        "want",
        "wanna",
        "need",
        "like",
        "to",
        "just",
        "right",
        "alright",
        "fine",
        "do",
        "next",
        "first",
        "finally",
        "hey",
        "soc",
        "ai",
    }
)
# The words that start a new clause of a request: "archive them and
# acknowledge the rest".
CLAUSE_WORDS: frozenset[str] = frozenset({"and", "then"})
# The words that open a question before a pronoun: "Do I need to start a
# hunt", "Should we archive them". Such a clause asks, it does not request
# (recheck 2026-12-16, finding 4).
QUESTION_AUX: frozenset[str] = frozenset(
    {"do", "does", "did", "should", "is", "are", "was", "were", "am", "have", "has", "had"}
)
PRONOUNS: frozenset[str] = frozenset(
    {"i", "you", "we", "they", "he", "she", "it", "someone", "somebody", "anyone", "anybody"}
)
# The words that open a request in the form of a question: "Can you archive
# them?", "Would you acknowledge the group?". Each one stands before "you".
POLITE_ASK: frozenset[str] = frozenset({"can", "could", "will", "would"})
# The words of a request that carry no meaning of their own, before the verb
# or before a polite question: "ok, can you archive them?".
_FILLER: frozenset[str] = frozenset(
    {"please", "pls", "kindly", "ok", "okay", "so", "now", "also", "hey", "soc", "ai", "yes"}
    | {"yeah", "yep", "sure", "alright", "fine", "right", "just", "next", "first", "finally"}
)
# The words after "hunt" that make it the noun of a record: "Hunt status?",
# "Hunt results look odd", "Hunt 01KX...: what did it find?".
HUNT_NOUN_AFTER: frozenset[str] = frozenset(
    {
        "status",
        "state",
        "result",
        "results",
        "finding",
        "findings",
        "report",
        "summary",
        "list",
        "page",
        "log",
        "logs",
        "history",
        "queue",
        "detail",
        "details",
        "id",
        "ids",
        "progress",
        "schedule",
        "schedules",
        "template",
        "templates",
        "objective",
        "brief",
        "card",
        "button",
        "tab",
        "title",
        "name",
        "count",
        "number",
    }
)
# The quotation marks that open and close a quote of the operator.
_QUOTE_PAIRS: tuple[tuple[str, str], ...] = (
    ("\u201c", "\u201d"),
    ("\u00ab", "\u00bb"),
    ("\u300c", "\u300d"),
)
_SENTENCE_END_RE = re.compile(r"[!?]|\.(?=\s|$)")
_PASTED_RE = re.compile(r"[?:][ \t]*\n\s*$")

# The grounding kind of a parameter. A field can name its kind with
# ``Field(json_schema_extra={"grounding": "<kind>"})``. Without it, the name and
# the type decide.
GroundKind = Literal["id", "value", "enum", "flag", "count", "window", "top", "free"]
GROUND_KINDS: tuple[str, ...] = get_args(GroundKind)

ID_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "ids",
        "inv_id",
        "investigation_id",
        "investigation_ids",
        "lead_id",
        "lead_ids",
        "hunt_id",
        "hunt_ids",
        "campaign_id",
        "campaign_ids",
        "press_id",
        "rule_key",
        "rule_keys",
        "alert_id",
        "alert_ids",
        "event_ids",
    }
)
# The window fields: the gate replaces each of them with the window of the
# message (propose._with_window). No other field is of the kind window.
WINDOW_FIELDS: frozenset[str] = frozenset(
    {"since", "until", "older_than_days", "newer_than_minutes", "newer_than_days"}
)

_TOKEN_RE = re.compile(r"[^\W_]+(?:'[^\W_]+)*")
# The right and the left single quotation mark and the modifier letter apostrophe.
_QUOTES = str.maketrans({"\u2019": "'", "\u2018": "'", "\u02bc": "'"})


@dataclass(frozen=True)
class Grounding:
    """The answer of the gate: ok, or the reason of the refusal.

    ``window`` is the window that the message states, as naive UTC bounds.
    It replaces the window of the model. None when the message states none.
    ``texts`` holds the texts of the operator that the gate read: the
    current message, and the message before it when the verb stood there.
    """

    ok: bool
    reason: str | None = None
    window: tuple[datetime | None, datetime | None] | None = None
    texts: tuple[str, ...] = ()


def normalize(text: str) -> str:
    """NFKC, case folded, with one form of the apostrophe."""
    return unicodedata.normalize("NFKC", text or "").casefold().translate(_QUOTES)


def tokens(text: str) -> list[str]:
    """The word tokens of a text, normalized. ``don't`` is one token."""
    return _TOKEN_RE.findall(normalize(text))


def _phrase_hits(toks: Sequence[str], phrase: str) -> list[int]:
    words = tokens(phrase)
    if not words:
        return []
    size = len(words)
    return [i for i in range(len(toks) - size + 1) if list(toks[i : i + size]) == words]


@dataclass(frozen=True)
class _Tok:
    word: str
    start: int
    end: int


def _toks(text: str) -> list[_Tok]:
    """The tokens of a normalized text, with their spans."""
    return [_Tok(m.group(0), m.start(), m.end()) for m in _TOKEN_RE.finditer(text)]


def _is_boundary(gap: str, left: str, right: str) -> bool:
    """Whether the text between two tokens ends a clause: a stop, a comma, a new line."""
    if "\n" in gap or any(c in gap for c in "!?;"):
        return True
    if not any(c in gap for c in ".,:"):
        return False
    # "1.5", "10.0.0.5" and "10:30" hold no boundary.
    return not (len(gap) == 1 and left[-1:].isdigit() and right[:1].isdigit())


def _clause_before(
    text: str,
    toks: Sequence[_Tok],
    at: int,
    limit: int,
    *,
    stop_words: frozenset[str] = frozenset(),
) -> list[str]:
    """The tokens of the clause before token ``at``, at most ``limit``, in order.

    The scan stops at a clause boundary of the text and at a word of
    ``stop_words``.
    """
    out: list[str] = []
    i = at - 1
    while i >= 0 and len(out) < limit:
        after = toks[i + 1] if i + 1 < len(toks) else None
        gap = text[toks[i].end : after.start if after is not None else len(text)]
        if _is_boundary(gap, toks[i].word, after.word if after is not None else ""):
            break
        if toks[i].word in stop_words:
            break
        out.append(toks[i].word)
        i -= 1
    out.reverse()
    return out


def _exception_at(words: Sequence[str], n: int) -> bool:
    """Whether token ``n`` of ``words`` is an exception word or starts an exception pair."""
    word = words[n]
    if word in EXCEPTION_WORDS:
        # "but only those" narrows: it is no exception.
        return not (word == "but" and n + 1 < len(words) and words[n + 1] == "only")
    if word == "bar":
        return n == 0 or words[n - 1] not in BAR_NOUN_BEFORE
    return n + 1 < len(words) and (word, words[n + 1]) in EXCEPTION_PAIRS


def _excepted(words: Sequence[str]) -> bool:
    """Whether a negator or an exception word stands in ``words``."""
    return any(_exception_at(words, n) for n in range(len(words)))


def _is_sentence_end(gap: str, right: str) -> bool:
    """Whether the text between two tokens ends a sentence: "!", "?", a stop and a space, a line."""
    if "\n" in gap:
        return True
    return bool(_SENTENCE_END_RE.search(gap if right else gap + " "))


def _sentence(text: str, toks: Sequence[_Tok], at: int) -> tuple[int, int, str]:
    """The first and the last token of the sentence of token ``at``, and the text after it."""
    first = at
    while first > 0:
        gap = text[toks[first - 1].end : toks[first].start]
        if _is_sentence_end(gap, toks[first].word):
            break
        first -= 1
    last = at
    while last + 1 < len(toks):
        gap = text[toks[last].end : toks[last + 1].start]
        if _is_sentence_end(gap, toks[last + 1].word):
            break
        last += 1
    tail_end = toks[last + 1].start if last + 1 < len(toks) else len(text)
    return first, last, text[toks[last].end : tail_end]


def _quoted(text: str, pos: int) -> bool:
    """Whether the character at ``pos`` stands inside a pair of quotation marks or backticks."""
    head = text[:pos]
    if head.count('"') % 2 == 1 or head.count("`") % 2 == 1:
        return True
    return any(head.count(left) > head.count(right) for left, right in _QUOTE_PAIRS)


def _stripped(words: Sequence[str]) -> list[str]:
    out = list(words)
    while out and out[0] in _FILLER:
        out.pop(0)
    return out


def _asks(words: Sequence[str]) -> bool:
    """Whether the words before a verb open a question: "do I", "should we", "did you"."""
    return any(
        word in QUESTION_AUX and n + 1 < len(words) and words[n + 1] in PRONOUNS
        for n, word in enumerate(words)
    )


def _sentence_asks(text: str, toks: Sequence[_Tok], at: int, size: int) -> bool:
    """Whether the sentence of the verb is a question, a pasted text or a quote of a record.

    A sentence that ends with "?" asks, unless the verb starts it or it opens
    with "can you", "could you", "will you" or "would you". A polite question
    with "or" after the verb gives a choice, so it asks too. A sentence on a
    line after a line that ends with "?" or ":" is pasted text. A verb after
    a colon stands as a request only when request words alone stand before
    the colon.
    """
    first, last, tail = _sentence(text, toks, at)
    words_before = [t.word for t in toks[first:at]]
    if _PASTED_RE.search(text[: toks[first].start]):
        return True
    colon = text.rfind(":", toks[first].start, toks[at].start)
    if colon >= 0:
        lead = [t.word for t in toks[first:at] if t.end <= colon]
        if any(w not in REQUEST_LEAD_WORDS for w in lead):
            return True
    if "?" not in tail:
        return False
    plain = _stripped(words_before)
    if not plain:
        return False
    if not (len(plain) >= 2 and plain[0] in POLITE_ASK and plain[1] == "you"):
        return True
    after = [t.word for t in toks[at + size : last + 1]]
    return "or" in after


def _is_request(
    text: str,
    toks: Sequence[_Tok],
    at: int,
    heads: frozenset[str] = frozenset(),
    size: int = 1,
) -> bool:
    """Whether the verb at token ``at`` stands as a request.

    The verb starts its clause, or only request words stand before it in its
    clause: "Archive them", "please acknowledge", "can you dismiss",
    "archive these and acknowledge the rest". A verb of an action can also
    stand after its object when the clause starts with the first word of a
    longer verb of the same action: "Mark investigation X as handled" for
    "mark as handled" and "handled". ``heads`` holds those first words.
    ``size`` is the count of the tokens of the verb.

    A question is no request: "Do I need to start a hunt for this?", "Do you
    look for DNS tunnels in a sweep?". A verb inside quotation marks, on a
    line of pasted text, or after a colon is a quote, so it is no request
    either (recheck 2026-12-16, finding 4).
    """
    before = _clause_before(text, toks, at, 8, stop_words=CLAUSE_WORDS)
    for word in before:
        if word in REQUEST_LEAD_WORDS:
            continue
        # The first word after the request words must be the head of a verb
        # of the action. "Did someone mark it as handled?" starts with "did".
        return word in heads and not _sentence_asks(text, toks, at, size)
    if _asks(before) or _quoted(text, toks[at].start):
        return False
    return not _sentence_asks(text, toks, at, size)


def _noun_use(toks: Sequence[_Tok], at: int, verb: str) -> bool:
    """Whether the verb "hunt" at token ``at`` is the noun of a record.

    "Hunt status?" and "Hunt 01KX...: what did it find?" name a hunt. A word
    of :data:`HUNT_NOUN_AFTER` or a token with a digit after it makes the
    noun.
    """
    if verb != "hunt" or at + 1 >= len(toks):
        return False
    after = toks[at + 1].word
    return after in HUNT_NOUN_AFTER or any(c.isdigit() for c in after)


def _verb_heads(verbs: Iterable[str]) -> frozenset[str]:
    """The first word of each verb of more than one word: "mark" of "mark as handled"."""
    heads: set[str] = set()
    for verb in verbs:
        words = [t.word for t in _toks(normalize(verb))]
        if len(words) > 1:
            heads.add(words[0])
    return frozenset(heads)


def _negated_at(norm: str, spans: Sequence[_Tok], at: int) -> bool:
    """Whether a negator stands in the :data:`NEGATION_SPAN` tokens before token ``at``.

    The scan stops at the end of a sentence. "Archive the hunts without
    delay. Acknowledge the top 3 rules." held no negated Acknowledge, and
    the gate refused it (recheck of round 2, rc-chat-07).
    """
    i = at - 1
    while i >= 0 and at - i <= NEGATION_SPAN:
        gap = norm[spans[i].end : spans[i + 1].start]
        if _is_sentence_end(gap, spans[i + 1].word):
            return False
        if spans[i].word in NEGATORS:
            return True
        i -= 1
    return False


# A verb of a head and a particle that can stand apart: "Turn hunt schedule 1
# back on" for "turn on". The gate needed the two words side by side and
# refused (range test of 2026-12-21, CHAT2-09).
_SPLIT_HEADS: frozenset[str] = frozenset({"turn", "switch"})
_PARTICLES: dict[str, str] = {"on": "off", "off": "on"}
# The most tokens between the head and the particle of a split verb.
_SPLIT_GAP = 6


def _split_hits(norm: str, spans: Sequence[_Tok], verb: str) -> list[int]:
    """The head tokens of a split form of ``verb``: the particle ends the clause of the head.

    "Turn hunt schedule 1 back on." holds "turn on". The particle must be the
    last token of the clause, and the opposite particle must not stand
    between: "Turn schedule 1 off." holds no "turn on".
    """
    words = tokens(verb)
    if len(words) != 2 or words[0] not in _SPLIT_HEADS or words[1] not in _PARTICLES:
        return []
    head, particle = words
    found: list[int] = []
    for at, tok in enumerate(spans):
        if tok.word != head:
            continue
        end = at
        while end + 1 < len(spans) and end - at < _SPLIT_GAP + 1:
            gap = norm[spans[end].end : spans[end + 1].start]
            if _is_boundary(gap, spans[end].word, spans[end + 1].word):
                break
            end += 1
        last_of_clause = end + 1 >= len(spans) or _is_boundary(
            norm[spans[end].end : spans[end + 1].start], spans[end].word, spans[end + 1].word
        )
        between = {t.word for t in spans[at + 1 : end]}
        if (
            end > at + 1
            and last_of_clause
            and spans[end].word == particle
            and _PARTICLES[particle] not in between
            and not between & _SPLIT_HEADS
        ):
            found.append(at)
    return found


def verb_in(text: str, verbs: Iterable[str], *, imperative: bool = False) -> tuple[bool, bool]:
    """Whether a verb stands in ``text`` with no negator before it, and whether one stands negated.

    Returns ``(free, negated)``. ``free`` is True when one occurrence has no
    negator in the :data:`NEGATION_SPAN` tokens before it. With
    ``imperative`` the occurrence must also stand as a request
    (:func:`_is_request`).
    """
    norm = normalize(text)
    spans = _toks(norm)
    toks = [t.word for t in spans]
    verbs = tuple(verbs)
    heads = _verb_heads(verbs) if imperative else frozenset()
    free = negated = False
    for verb in verbs:
        size = len(tokens(verb))
        for at in _phrase_hits(toks, verb):
            if _negated_at(norm, spans, at):
                negated = True
            elif not imperative or (
                _is_request(norm, spans, at, heads, size) and not _noun_use(spans, at, verb)
            ):
                free = True
        for at in _split_hits(norm, spans, verb):
            if _negated_at(norm, spans, at):
                negated = True
            elif not imperative or _is_request(norm, spans, at, heads, 1):
                free = True
    return free, negated


def word_hits(words: Iterable[str], texts: Sequence[str]) -> tuple[bool, bool]:
    """Whether one of ``words`` stands in ``texts`` with no exception before it, and at all.

    Returns ``(free, named)``. A word after a negator or an exception word in
    its clause ("not false positives", "except the hunts") is ``named`` but
    not ``free``. A word is a sequence of tokens: "false positive" matches
    "false-positive" too.
    """
    free = named = False
    for text in texts:
        norm = normalize(text)
        spans = _toks(norm)
        toks = [t.word for t in spans]
        for word in words:
            for at in _phrase_hits(toks, word):
                named = True
                if not _excepted(_clause_before(norm, spans, at, EXCEPTION_SPAN)):
                    free = True
    return free, named


def literal_in(value: str, texts: Iterable[str]) -> bool:
    """Whether ``value`` stands in one of ``texts`` as a whole literal, case folded.

    The match needs a word boundary at each end, so ``10.0.0.5`` does not
    match in ``10.0.0.50``. A number needs more: no ".", ":", "/" or "-"
    joins it to a word or a digit, so ``5`` does not match in ``10.0.0.5``,
    ``12`` does not match in ``2026-12-05`` or ``INV-12``, and ``10`` does
    not match in ``10:30``. A stop or a comma after a number at the end of a
    sentence is no join.
    """
    needle = normalize(value).strip()
    if not needle:
        return True
    if needle.isdecimal():
        pattern = re.compile(
            r"(?<![\w.:/\-])(?<!\d,)" + re.escape(needle) + r"(?!\w)(?![.,:/\-]\w)"
        )
    else:
        pattern = re.compile(r"(?<!\w)" + re.escape(needle) + r"(?!\w)")
    return any(pattern.search(normalize(t)) for t in texts)


def words_in(words: Iterable[str], texts: Sequence[str]) -> bool:
    """Whether one of ``words`` stands in one of ``texts`` as a whole literal."""
    return any(literal_in(w, texts) for w in words)


# The head of a rule name of Suricata: "ET INFO STUN Binding Response", "GPL
# SHELLCODE x86 setgid 0", "SURICATA STREAM ESTABLISHED packet out of window".
# A message names a rule with no quotation marks, so the check reads the
# prefix and the category word (recheck of round 2, rc-chat-02).
RULE_HEAD_RE = re.compile(
    r"\b(?:et|etpro|gpl)\s+(?:activex|adware_pup|attack_response|botcc|chat|ciarmy|cnc"
    r"|coinminer|compromised|current_events|deleted|dns|dos|drop|dshield|exploit|exploit_kit"
    r"|ftp|games|hunting|icmp|icmp_info|imap|inappropriate|info|ja3|malware|misc"
    r"|mobile_malware|netbios|nntp|p2p|phishing|policy|pop3|rpc|rservices|scada|scan"
    r"|shellcode|smtp|snmp|sql|telnet|tftp|tor|trojan|user_agents|voip|web_client"
    r"|web_server|web_specific_apps|worm)\b"
    r"|\bsuricata\s+(?:applayer|dcerpc|decoder|dhcp|dns|ftp|http|http2|icmpv4|icmpv6|ike"
    r"|ipv4|ipv6|kerberos|krb5|mqtt|nfs|ntp|quic|rfb|sip|smb|smtp|snmp|ssh|stream|tcpv4"
    r"|tcpv6|tls|udpv4|udpv6)\b"
)
# The words of a verdict or a severity that name records.
_RECORD_FILTER_WORDS: frozenset[str] = frozenset(
    {
        "positive",
        "positives",
        "negative",
        "negatives",
        "verdict",
        "verdicts",
        "critical",
        "high",
        "medium",
        "low",
        "severity",
    }
)


def names_records(text: str, types: Iterable[str] | None = None) -> bool:
    """Whether ``text`` names records: a record noun, a number, an id, a window, a rule name.

    ``types`` limits the record nouns to the nouns of these item types. With
    None, each record noun counts. "Do not ask me again", "No need to wait"
    and "unless it is closed" name no record.
    """
    norm = normalize(text)
    words = [t.word for t in _toks(norm)]
    if any(any(c.isdigit() for c in w) or w in TOP_WORDS for w in words):
        return True
    if set(words) & _RECORD_FILTER_WORDS or RULE_HEAD_RE.search(norm):
        return True
    wanted = None if types is None else set(types)
    for item_type, nouns in TOP_NOUNS:
        if wanted and item_type not in wanted:
            continue
        if any(_phrase_hits(words, noun) for noun in nouns):
            return True
    read = read_window(norm)
    return read.window is not None or read.unclear


# ── the words of a message that name records to keep ─────────────────────────

# The words that make a clause name records to keep, besides the exception
# words: "Leave the top 5 rules alone", "The hunts of the last 7 days must
# stay", "Skip ET INFO STUN Binding Response". A window, a top or a rule name
# in such a clause names records that the request must leave, so it grounds
# no value (recheck of round 2, rc-chat-01, rc-chat-02 and rc-chat-03).
KEEP_WORDS: frozenset[str] = frozenset(
    {
        "keep",
        "keeps",
        "keeping",
        "kept",
        "leave",
        "leaves",
        "leaving",
        "stay",
        "stays",
        "staying",
        "remain",
        "remains",
        "skip",
        "skips",
        "skipping",
        "spare",
        "spares",
        "sparing",
        "ignore",
        "ignores",
        "ignoring",
        "omit",
        "omits",
        "omitting",
        "untouched",
        "alone",
        "excluded",
        "exempt",
    }
)


def _keep_marker(words: Sequence[str], n: int) -> bool:
    """Whether token ``n`` of ``words`` starts the words of records to keep."""
    return words[n] in KEEP_WORDS or _exception_at(words, n)


# The words that a name must lose before the gate reads the words around it.
_MARKER_WORDS: frozenset[str] = (
    KEEP_WORDS | EXCEPTION_WORDS | {"bar"} | {w for pair in EXCEPTION_PAIRS for w in pair}
)


def unmarked(text: str, names: Iterable[str]) -> str:
    """The normalized ``text`` with no exception word and no keep word inside ``names``.

    "ET WEB_SERVER PHP exception error" and "ET SCAN bar probe" name rules,
    and the gate read "exception" and "bar" as an exclusion (verify of
    2026-12-22, v-first9-4). Each such word of a name becomes "x" letters of
    the same length, so each position stays. A name of one word stays: the
    word alone can be the exclusion of the operator.
    """
    norm = normalize(text)
    for name in names:
        needle = normalize(name).strip()
        if len(tokens(needle)) < 2 or not set(tokens(needle)) & _MARKER_WORDS:
            continue
        plain = _TOKEN_RE.sub(
            lambda m: "x" * len(m.group(0)) if m.group(0) in _MARKER_WORDS else m.group(0), needle
        )
        # A backslash of the name stays a backslash in the replacement.
        whole = rf"(?<!\w){re.escape(needle)}(?!\w)"
        norm = re.sub(whole, plain.replace("\\", r"\\"), norm)
    return norm


def exclusion_zones(
    text: str, verbs: Sequence[str], names: Iterable[str] = ()
) -> list[tuple[int, int]]:
    """The spans of the normalized ``text`` that name records to keep.

    A word inside one of ``names``, the names that the proposal holds, starts
    no zone (:func:`unmarked`).

    A sentence with no verb of ``verbs`` as a request and with a word of
    :data:`KEEP_WORDS`, an exception word or an exception pair is a zone as
    a whole: "Do not touch the top 5.", "The hunts of this week must stay.".
    In a sentence with a request, a zone starts at such a word and ends at
    the next request verb or at the end of the sentence: "Acknowledge all
    rules but leave ET INFO STUN Binding Response open", "Leave ET INFO STUN
    Binding Response open and acknowledge the other rules". A clause with
    such a word and no request verb is a zone as a whole: "Acknowledge all
    rules, ET INFO STUN Binding Response stays open".
    """
    masked = _masked(unmarked(text, names))
    spans = _toks(masked)
    if not spans:
        return []
    words = [t.word for t in spans]
    verb_at = {at for at, _size in _request_verbs(masked, spans, verbs)} if verbs else set()
    zones: list[tuple[int, int]] = []
    i = 0
    while i < len(spans):
        first, last, _tail = _sentence(masked, spans, i)
        i = last + 1
        marked = [n for n in range(first, last + 1) if _keep_marker(words, n)]
        if not marked:
            continue
        if not verb_at & set(range(first, last + 1)):
            zones.append((spans[first].start, spans[last].end))
            continue
        # The clauses of the sentence, split at a comma, a colon or a stop.
        clauses: list[tuple[int, int]] = []
        start = first
        for n in range(first, last):
            gap = masked[spans[n].end : spans[n + 1].start]
            if _is_boundary(gap, words[n], words[n + 1]):
                clauses.append((start, n))
                start = n + 1
        clauses.append((start, last))
        zone = False
        for a, b in clauses:
            own = range(a, b + 1)
            if not verb_at & set(own) and any(n in marked for n in own):
                zones.append((spans[a].start, spans[b].end))
                zone = True
                continue
            held: int | None = None
            for n in own:
                if n in verb_at:
                    zone = False
                elif n in marked:
                    zone = True
                if zone and held is None:
                    held = n
                elif not zone and held is not None:
                    zones.append((spans[held].start, spans[n - 1].end))
                    held = None
            if held is not None:
                zones.append((spans[held].start, spans[b].end))
    return zones


def request_sentences(norm: str, verbs: Sequence[str]) -> list[tuple[int, int]]:
    """The spans of the sentences of the normalized text that hold a verb of a request."""
    spans = _toks(_masked(norm))
    found: list[tuple[int, int]] = []
    for at, _size in _request_verbs(_masked(norm), spans, verbs):
        first, last, _tail = _sentence(norm, spans, at)
        found.append((spans[first].start, spans[last].end))
    return found


def request_verb_starts(norm: str, verbs: Sequence[str]) -> frozenset[int]:
    """The start of each verb of the normalized text that stands as a request."""
    spans = _toks(_masked(norm))
    return frozenset(spans[at].start for at, _size in _request_verbs(_masked(norm), spans, verbs))


def token_spans(norm: str) -> list[tuple[str, int, int]]:
    """Each word token of a normalized text with its span."""
    return [(t.word, t.start, t.end) for t in _toks(_masked(norm))]


def in_zone(zones: Sequence[tuple[int, int]], pos: int) -> bool:
    """Whether the character at ``pos`` stands in one of ``zones``."""
    return any(a <= pos < b for a, b in zones)


def zone_texts(text: str, verbs: Sequence[str]) -> list[str]:
    """The texts of the zones of ``text``, normalized (:func:`exclusion_zones`)."""
    norm = normalize(text)
    return [norm[a:b] for a, b in exclusion_zones(text, verbs)]


# ── the words of a message outside the object of the request ─────────────────

_NOUN_PATTERN = (
    r"(?:alert\s+groups?|groups?|alerts?|rules?|investigations?|leads?|campaigns?"
    r"|hunts?|notifications?|ones?)"
)
# The complement of a request: "the other rules", "the rest", "no other
# rule", "everything else". It names no record of the card, so it refuses
# nothing. "Acknowledge the rule ET INFO STUN Binding Response and no other
# rule" got no card (verify of round 2, v-chat-vc-05).
COMPLEMENT_RE = re.compile(
    rf"(?:\b(?:the|no|any|all)\s+)?\b(?:other|remaining)\s+{_NOUN_PATTERN}\b"
    rf"|\bthe\s+rest(?:\s+of\s+(?:them|the\s+{_NOUN_PATTERN}))?\b"
    r"|\b(?:everything|anything|nothing)\s+else\b"
    r"|(?:\bthe\s+)?\bothers\b"
)
# A statement whose subject is a pronoun of the records of the request: "They
# are false positives." Its verdict words describe the records of the card.
_PRONOUN_SUBJECT_RE = re.compile(r"^\W*(?:they|these|those|it|both)\s+(?:are|is|were|was)\b")
# The words of a statement that name records by their age: "The new ones must
# stay.", "Keep the recent ones."
_AGE_WORDS: frozenset[str] = frozenset(
    {"ones", "new", "newer", "newest", "recent", "old", "older", "oldest", "latest"}
)
# The words that can stand between the object of a request and a window or a
# rule name that narrows it: "the hunts that were created in the last 7
# days", "the open false positives of ET INFO STUN Binding Response".
_LINK_WORDS: frozenset[str] = frozenset(
    {
        "of",
        "from",
        "in",
        "within",
        "during",
        "over",
        "for",
        "the",
        "a",
        "an",
        "that",
        "which",
        "were",
        "was",
        "are",
        "is",
        "be",
        "been",
        "have",
        "has",
        "had",
        "created",
        "opened",
        "made",
        "started",
        "ran",
        "raised",
        "seen",
        "logged",
        "fired",
        "came",
        "closed",
        "open",
        "archived",
        "dismissed",
        "acknowledged",
        "declined",
        "at",
        "on",
        "about",
        "by",
        "to",
        "with",
        "and",
        "or",
        "only",
        "still",
        "all",
        "any",
        "each",
        "every",
        "my",
        "our",
        "i",
        "we",
        "you",
    }
)
# The words that a window or a rule name can attach to: a record noun, a
# filter word, a pronoun of records, a number or the verb of the request.
# The record nouns of :data:`TOP_NOUNS` are anchors too.
_ANCHOR_WORDS: frozenset[str] = (
    _RECORD_FILTER_WORDS
    | UNBOUNDED_WORDS
    | {"everything", "anything", "them", "those", "these", "it", "ones", "top"}
    # "the investigations of this host that are older than 30 days"
    | {"host", "hosts", "machine", "machines"}
)


def _blank(text: str, spans: Iterable[tuple[int, int]]) -> str:
    chars = list(text)
    for a, b in spans:
        chars[a:b] = " " * (b - a)
    return "".join(chars)


def _held_spans(norm: str, held: Sequence[str]) -> list[tuple[int, int]]:
    """The spans of each held name in ``norm``, with a record noun just before it."""
    out: list[tuple[int, int]] = []
    for name in held:
        needle = normalize(name).strip()
        if not needle:
            continue
        pattern = rf"(?:\b(?:the\s+)?(?:rules?|alert\s+groups?)\s+)?{re.escape(needle)}"
        out.extend(m.span() for m in re.finditer(pattern, norm))
    return out


def _window_spans(norm: str) -> list[tuple[int, int]]:
    """The spans of the window clauses that :func:`read_window` reads in ``norm``."""
    blanked = read_window(norm).blanked
    spans: list[tuple[int, int]] = []
    start: int | None = None
    for i, (was, now) in enumerate(zip(norm, blanked, strict=False)):
        cut = was != now
        if cut and start is None:
            start = i
        elif not cut and start is not None and not was.isspace():
            spans.append((start, i))
            start = None
    if start is not None:
        spans.append((start, len(norm)))
    return spans


def _attached(work: str, spans: Sequence[_Tok], pos: int, anchors: frozenset[str]) -> bool:
    """Whether the words before ``pos`` in its clause attach it to the object of the request.

    The scan goes back over link words to the first other word. That word
    must be an anchor: a record noun, a filter word, a pronoun of records, a
    number or the verb of the request. "with the exception of the last 7
    days" and "save ET INFO STUN Binding Response" attach to no anchor.
    """
    at = next((i for i, t in enumerate(spans) if t.start >= pos), len(spans))
    before = _clause_before(work, spans, at, 16)
    for word in reversed(before):
        if word in _LINK_WORDS:
            continue
        return word in anchors or word in _ANCHOR_WORDS or any(c.isdigit() for c in word)
    return True


def _other_counts(text: str, types: Sequence[str]) -> str:
    """``text`` with each count of records of another type blanked: "the top 5 leads"."""
    if not types:
        return text
    nouns = [noun for t, words in TOP_NOUNS if t not in types for noun in words]
    if not nouns:
        return text
    numbers = "|".join(sorted(TOP_WORDS, key=len, reverse=True))
    pattern = (
        rf"\b(?:top\s+)?(?:\d+|{numbers})\s+(?:[^\W\d_]+\s+){{0,2}}?"
        rf"(?:{'|'.join(re.escape(n) for n in sorted(nouns, key=len, reverse=True))})\b"
    )
    return re.sub(pattern, lambda m: " " * len(m.group(0)), text)


def _names_records_here(text: str, types: Sequence[str], *, age: bool) -> bool:
    """Whether a statement or a clause outside the request names records of ``types``.

    A count of records of another type names none of ``types``: "they hide
    the top 5 leads" beside a request for investigations.
    """
    words = [t.word for t in _toks(text)]
    if not words:
        return False
    text = _other_counts(text, types)
    if _PRONOUN_SUBJECT_RE.match(text):
        # "They are false positives.", "They are old.": the words describe
        # the records of the request.
        text = _blank(
            text, [(t.start, t.end) for t in _toks(text) if t.word in _RECORD_FILTER_WORDS]
        )
    elif age and set(words) & _AGE_WORDS:
        return True
    return names_records(text, list(types) or None)


def off_object(  # noqa: PLR0915 - one loop for each sentence and its clauses
    text: str,
    verbs: Sequence[str],
    item_types: Sequence[str],
    held: Sequence[str],
    *,
    anchors: Iterable[str] = (),
    named: bool = False,
) -> bool:
    """Whether ``text`` names records outside the object of the request verb.

    The gate fails closed for a bulk proposal by filter: a list of keep words
    cannot hold each form of an exclusion (verify of round 2, v-chat-vc-01).
    ``held`` holds the rule names and the search text of the proposal, and
    ``anchors`` the words of its values. The text names records outside the
    object when:

    - a sentence with no request verb, or a clause of a request sentence
      with no request verb, names records of ``item_types``, a number, a
      window, a verdict or a rule name: "Archive all hunts. I still need the
      hunts of this week.";
    - a window or a rule name in a request clause attaches to no anchor:
      "Archive all hunts with the exception of the last 7 days";
    - a request clause names its record noun twice: "Archive all hunts
      exept the hunts of the last 7 days";
    - a rule name is no held name;
    - the proposal holds rule names and the request asks for all rules, or a
      held name stands in a statement only and the request names "rules".

    A complement of the request ("the other rules", "the rest") and a held
    name with its record noun are no records here. ``named`` is True for a
    proposal of named rules: a card of named rules takes those rules only, so
    a sentence on other records cannot widen it. The other checks still hold.
    """
    norm = normalize(text)
    masked = _masked(norm)
    held_at = _held_spans(masked, held)
    if any(not any(a <= m.start() < b for a, b in held_at) for m in RULE_HEAD_RE.finditer(masked)):
        return True
    comp_at = [m.span() for m in COMPLEMENT_RE.finditer(masked)]
    work = _blank(masked, [*held_at, *comp_at])
    spans = _toks(work)
    if not spans:
        return False
    words = [t.word for t in spans]
    verb_at = {at for at, _size in _request_verbs(work, spans, verbs)} if verbs else set()
    if not verb_at:
        return False
    own = frozenset(
        {t for v in verbs for t in tokens(v)}
        | {t for a in anchors for t in tokens(a)}
        | {t for _t, nouns in TOP_NOUNS for noun in nouns for t in tokens(noun)}
    )
    type_nouns = {
        item_type: [noun for t, nouns in TOP_NOUNS if t == item_type for noun in nouns]
        for item_type in item_types
    }
    plural_rule = False
    unbounded_rule = False
    held_in_request = False
    held_starts = [a for a, _b in held_at]
    windows = _window_spans(work)
    i = 0
    while i < len(spans):
        first, last, _tail = _sentence(work, spans, i)
        i = last + 1
        a_char, b_char = spans[first].start, spans[last].end
        sentence = work[a_char:b_char]
        if not verb_at & set(range(first, last + 1)):
            if not named and _names_records_here(sentence, item_types, age=True):
                return True
            continue
        held_in_request = held_in_request or any(a_char <= h < b_char for h in held_starts)
        # The clauses of the request sentence.
        clauses: list[tuple[int, int]] = []
        start = first
        for n in range(first, last):
            gap = work[spans[n].end : spans[n + 1].start]
            if _is_boundary(gap, words[n], words[n + 1]):
                clauses.append((start, n))
                start = n + 1
        clauses.append((start, last))
        seen: dict[str, int] = {}
        for c_first, c_last in clauses:
            own_range = range(c_first, c_last + 1)
            clause = work[spans[c_first].start : spans[c_last].end]
            if not verb_at & set(own_range):
                lead = [w for w in words[c_first : c_last + 1] if w not in ("and", "the", "all")]
                listed = bool(lead) and any(
                    _phrase_hits(lead[:2], noun) for nouns in type_nouns.values() for noun in nouns
                )
                if not listed and not named and _names_records_here(clause, item_types, age=False):
                    return True
            clause_words = words[c_first : c_last + 1]
            for n, word in enumerate(clause_words):
                if word in ("rules", "rule"):
                    plural_rule = plural_rule or word == "rules"
                    prev = clause_words[max(0, n - 3) : n]
                    if set(prev) & UNBOUNDED_WORDS:
                        unbounded_rule = True
            for item_type, nouns in type_nouns.items():
                hits = {at for noun in nouns for at in _phrase_hits(clause_words, noun)}
                # "alert groups" and "groups" hit at the same record.
                count = len({at for at in hits if at - 1 not in hits})
                seen[item_type] = seen.get(item_type, 0) + count
        if any(n > 1 for n in seen.values()):
            return True
        for pos in [a for a, _b in windows] + held_starts:
            if a_char <= pos < b_char and not _attached(work, spans, pos, own):
                return True
    if held and unbounded_rule:
        return True
    return bool(held_at) and not held_in_request and plural_rule


# ── the parts of a message with more than one request ────────────────────────

# The verbs that start another request of a message: the verbs of a bulk
# change, of a delete or an escalate, and of a read. Each request of a message
# keeps its window, its top and its filters on its own card. "Acknowledge the
# top 3 rules. Dismiss the leads of the last 7 days." gave the top card the
# window of the leads, and the archive half of "Archive the hunts older than 30
# days and acknowledge the top 3 rules" got filter_dropped from the rule word
# of the other half (round 2 dogfood, chat-C1 and chat-C3). A verb that narrows
# the request ("keep", "leave", "skip", "set") starts no request here, so its
# words stay in the request that they narrow.
SPLIT_VERBS: tuple[str, ...] = (
    "acknowledge",
    "ack the",
    "ack all",
    "ack top",
    "dismiss",
    "decline",
    "archive",
    "unarchive",
    "remove",
    "hide",
    "clean up",
    "clear out",
    "tidy up",
    "restore",
    "bring back",
    "put back",
    "undo",
    "revert",
    "delete",
    "escalate",
    "show",
    "list",
    "tell",
    "give",
    "display",
    "find",
    "count",
    "view",
)


_URL_PART_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://\S+")


def _masked(norm: str) -> str:
    """``norm`` with each URL as underscores of the same length: a URL holds no verb.

    "https://hooks.example.test/soc" held the verb "test" after a stop.
    """
    return _URL_PART_RE.sub(lambda m: "_" * len(m.group(0)), norm)


def _part_start(norm: str, spans: Sequence[_Tok], at: int) -> int:
    """The first token of the part of a request verb at token ``at``.

    The part takes the request words before the verb in its clause, and the
    clause words "and" and "then" before them: "and then show me".
    """
    first = at
    while first > 0:
        gap = norm[spans[first - 1].end : spans[first].start]
        if _is_boundary(gap, spans[first - 1].word, spans[first].word):
            break
        word = spans[first - 1].word
        if word not in REQUEST_LEAD_WORDS and word not in CLAUSE_WORDS:
            break
        first -= 1
    return first


@dataclass(frozen=True)
class RequestText:
    """The words of one request of a message.

    ``text`` holds the parts of the request and each part with no request
    verb, such as a statement before the request: a statement can narrow the
    request ("The rule ET SCAN Nmap is noisy. Acknowledge its alert
    groups."). ``alone`` holds the parts of the request only. A part of
    another request is in neither. Both equal the message when it holds one
    request.
    """

    text: str
    alone: str
    # A part of another request holds an exception word: "show me the rest
    # except the true positives". The exception can narrow this request too.
    mixed: bool = False


# The words of an exception in a part of another request, besides
# EXCEPTION_WORDS.
_PART_EXCEPTION_WORDS: frozenset[str] = frozenset(
    {"skip", "leave", "keep", "spare", "ignore", "omit", "without"}
)


def _verb_tokens() -> frozenset[str]:
    """The tokens of each verb of each registered action and of :data:`SPLIT_VERBS`."""
    from soc_ai.webui.chat_actions.registry import REGISTRY  # noqa: PLC0415 - registry imports us

    words = {t for verb in SPLIT_VERBS for t in tokens(verb)}
    words |= {t for action in REGISTRY.values() for verb in action.verbs for t in tokens(verb)}
    return frozenset(words)


def request_text(question: str, verbs: Sequence[str], *, values: Iterable[str] = ()) -> RequestText:
    """The words of the request of ``verbs`` in ``question``, without the other requests.

    A part starts at each verb of :data:`SPLIT_VERBS` or of ``verbs`` that
    stands as a request, and it runs to the start of the next part. A part
    with a verb of ``verbs`` belongs to this request, and a part with another
    verb to another request. A verb that is one of ``values``, a value of the
    proposal, belongs to this request: "Archive all, acknowledge them" for a
    decision acknowledge. A part that names a verb of ``verbs`` in any form,
    negated too, belongs to this request. A part with only verbs and request words shares the
    object of the next part: "Dismiss and archive the leads". The words
    before the first part belong to no request. The parts come back
    normalized.
    """
    norm = normalize(question)
    masked = _masked(norm)
    spans = _toks(masked)
    own_verbs = tuple(verbs)
    own_at = {at for at, _size in _request_verbs(masked, spans, own_verbs)}
    if not own_at:
        return RequestText(question, question)
    named = {normalize(str(v)).strip() for v in values}
    others = tuple(v for v in SPLIT_VERBS if v not in own_verbs)
    for verb in others:
        found = {at for at, _size in _request_verbs(masked, spans, (verb,))}
        if verb in named:
            own_at |= found
    other_at = {at for at, _size in _request_verbs(masked, spans, others)} - own_at
    starts: dict[int, bool] = {}
    for at in sorted(own_at | other_at):
        first = _part_start(masked, spans, at)
        starts[first] = starts.get(first, False) or at in own_at
    edges = sorted(starts)
    # A part of verbs and request words only joins the next part.
    plain = _verb_tokens() | REQUEST_LEAD_WORDS | CLAUSE_WORDS
    merged: list[tuple[int, bool]] = []
    joins = False
    for k, first in enumerate(edges):
        stop = edges[k + 1] if k + 1 < len(edges) else len(spans)
        if joins and merged:
            head, own = merged[-1]
            merged[-1] = (head, own or starts[first])
        else:
            merged.append((first, starts[first]))
        joins = stop < len(spans) and all(t.word in plain for t in spans[first:stop])
    # A part that names a verb of this request in any form stays in it: "and
    # do not archive those" narrows the archive.
    words = [t.word for t in spans]
    ends = [first for first, _own in merged[1:]] + [len(spans)]
    merged = [
        (first, own or any(_phrase_hits(words[first:stop], verb) for verb in own_verbs))
        for (first, own), stop in zip(merged, ends, strict=True)
    ]
    if all(own for _first, own in merged) and merged[0][0] == 0:
        return RequestText(question, question)
    bounds = [spans[first].start for first, _own in merged] + [len(norm)]
    lead = (0, bounds[0]) if norm[: bounds[0]].strip() else None
    parts = [(bounds[k], bounds[k + 1], own) for k, (_first, own) in enumerate(merged)]
    mine = [(a, b) for a, b, own in parts if own]
    alone = _joined(norm, mine)
    if all(own for _a, _b, own in parts):
        return RequestText(question, alone)
    kept = sorted([*mine, *([lead] if lead is not None else [])])
    mixed = any(not own and _narrows(masked[a:b]) for a, b, own in parts)
    return RequestText(_joined(norm, kept), alone, mixed)


def _narrows(part: str) -> bool:
    """Whether a part of another request holds an exception that names records.

    An exception word counts only when a record noun, a number, an id, a
    window or a rule name follows it in the part: "but not the
    investigations", "leave the leads as they are". "Do not ask me again",
    "No need to wait", "unless it is closed" and "besides" at the end of a
    sentence name no record, and they refused an honest request (recheck of
    round 2, rc-chat-07).
    """
    exceptions = EXCEPTION_WORDS | _PART_EXCEPTION_WORDS
    for tok in _toks(part):
        if tok.word in exceptions:
            after = part[tok.end :]
            # "show me the top 5 rules, leave them open": the pronoun names
            # the records of the part before the exception.
            if {t.word for t in _toks(after)} & _OBJECT_PRONOUNS:
                return names_records(part)
            return names_records(after)
    return False


# The pronouns after an exception word that name records named before it.
_OBJECT_PRONOUNS: frozenset[str] = frozenset({"them", "those", "these", "they", "ones"})


def request_parts(question: str, verbs: Sequence[str]) -> list[str]:
    """The parts of ``question``, normalized: one at each verb of ``verbs`` as a request.

    The words before the first such verb are a part of their own. A message
    with no such verb is one part.
    """
    norm = normalize(question)
    return [norm[a:b] for a, b in request_part_bounds(question, verbs)]


def request_part_bounds(question: str, verbs: Sequence[str]) -> list[tuple[int, int]]:
    """The character bounds of the parts of :func:`request_parts` in the normalized message.

    The normalized message has the length of the message when NFKC and the
    case fold keep each character, as for plain text. A caller can then
    slice the message itself and keep the case of the operator.
    """
    norm = normalize(question)
    masked = _masked(norm)
    spans = _toks(masked)
    found = _request_verbs(masked, spans, verbs)
    edges = sorted({_part_start(masked, spans, at) for at, _size in found})
    bounds = [0, *(spans[i].start for i in edges if i > 0), len(norm)]
    return [(a, b) for a, b in itertools.pairwise(bounds) if norm[a:b].strip()]


def _joined(norm: str, ranges: Sequence[tuple[int, int]]) -> str:
    """The text of ``ranges`` of ``norm``, in order, with a stop where a part left."""
    out = ""
    end: int | None = None
    for start, stop in ranges:
        if end is not None and start != end:
            out = out.rstrip() + ". "
        out += norm[start:stop]
        end = stop
    return out.strip()


# ── the top N of a request ────────────────────────────────────────────────────

# The word numbers of "the top N": one to twenty. Digits take any number.
TOP_WORDS: dict[str, int] = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
    "twenty": 20,
}
# The nouns after "top N" for each item type of a bulk proposal. A longer
# noun comes first: "alert groups" before "alerts".
TOP_NOUNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("alert_group", ("alert groups", "alert group", "groups", "group", "alerts", "alert")),
    ("rule", ("rules", "rule")),
    ("investigation", ("investigations", "investigation")),
    ("lead", ("leads", "lead")),
    ("campaign", ("campaigns", "campaign")),
    ("hunt", ("hunts", "hunt")),
    ("notification", ("notifications", "notification")),
)
# The words that can stand between N and its noun: "the top 5 noisy rules".
TOP_GAP = 3
# A digit after a stop, a colon, a slash or a dash joins the number to an
# address, a time or a date: "top 10.0.0.5" holds no top 10.
_TOP_JOIN_RE = re.compile(r"[.,:/\-]\d")
# The words after N that make it a share or a part of a longer number: "the
# top 5 percent", "the top one hundred", "the top twenty five". N is then no
# literal count of records, so the phrase holds no top (review 2026-12-19,
# finding 4). Another number word or digits after N count too.
TOP_NOT_COUNT: frozenset[str] = frozenset(
    {
        "percent",
        "percentage",
        "per",
        "pct",
        "hundred",
        "hundreds",
        "thousand",
        "thousands",
        "million",
        "millions",
        "dozen",
        "dozens",
        "thirty",
        "forty",
        "fifty",
        "sixty",
        "seventy",
        "eighty",
        "ninety",
    }
)


# The words of a top that names records to leave out, besides the exception
# words: "skip the top 2 rules", "leave the top 5 rules open", "the rules
# below the top 5 rules" (review 2026-12-19, finding 3).
TOP_EXCEPTION_WORDS: frozenset[str] = EXCEPTION_WORDS | {
    "skip",
    "skips",
    "skipping",
    "leave",
    "leaves",
    "leaving",
    "keep",
    "keeps",
    "keeping",
    "below",
    "after",
    "beyond",
}
# The words between the verb of a request and a top that give the top to
# another clause. The gate now takes only TOP_LEAD_WORDS there, and this set
# stays for its readers: a read ("and show me the top 3 rules"), a new subject ("it
# is in the top 3 alerts") or a relative clause ("which is in the top 3").
TOP_BLOCK_WORDS: frozenset[str] = (
    PRONOUNS
    | QUESTION_AUX
    | {
        "show",
        "list",
        "see",
        "tell",
        "find",
        "read",
        "display",
        "view",
        "give",
        "count",
        "which",
        "what",
        "who",
        "whose",
        "where",
        "when",
        "why",
        "how",
        "that",
        "be",
        "been",
        "being",
    }
)


# The only words that can stand between the verb of a request and its top:
# an article, a count word or a word that narrows to the top. Any other word
# makes the top no direct object of the verb: "the rules under the top 5
# rules", "spare the top 5 rules", "the non top 5 rules". A closed list of
# exception words cannot hold each such form (round 2 dogfood, safety-S1).
TOP_LEAD_WORDS: frozenset[str] = frozenset(
    {
        "the",
        "a",
        "an",
        "my",
        "our",
        "your",
        "these",
        "those",
        "all",
        "each",
        "every",
        "both",
        "of",
        "only",
        "just",
        "also",
        "current",
        "present",
        "now",
    }
)


@dataclass(frozen=True)
class TopPhrase:
    """One "top N" of a message: the number, the item type of its noun, and how it stands.

    ``item_type`` is None for a noun that names no item type: "the top 5
    hosts". ``free`` is False after a negator or an exception word in its
    clause: "except the top 5 rules", "skip the top 2 rules". ``asked`` is
    True when the top is the direct object of a verb of the request: the
    verb stands as a request before it in its clause, and only words of
    :data:`TOP_LEAD_WORDS` stand between them. ``near`` is True when a verb
    of the request stands as a request before it in its sentence. Both need
    the verbs of the request (:func:`top_phrases`).
    """

    n: int
    item_type: str | None
    free: bool
    asked: bool = False
    near: bool = False


def _top_number(word: str) -> int | None:
    if word.isdecimal() and len(word) <= 4:
        return int(word) or None
    return TOP_WORDS.get(word)


def _not_count(norm: str, spans: Sequence[_Tok], at: int) -> bool:
    """Whether the number at token ``at`` is a share or a part of a longer number.

    A "%" after it, or a word of :data:`TOP_NOT_COUNT`, another number word
    or digits as the next token of its clause: "5%", "5 percent", "one
    hundred", "twenty five".
    """
    after = spans[at + 1] if at + 1 < len(spans) else None
    gap = norm[spans[at].end : after.start if after is not None else len(norm)]
    if "%" in gap:
        return True
    if after is None or _is_boundary(gap, spans[at].word, after.word):
        return False
    return after.word in TOP_NOT_COUNT or _top_number(after.word) is not None


def _top_noun(toks: Sequence[str], at: int) -> str | None:
    for item_type, nouns in TOP_NOUNS:
        for noun in nouns:
            words = tokens(noun)
            if list(toks[at : at + len(words)]) == words:
                return item_type
    return None


def _request_verbs(norm: str, spans: Sequence[_Tok], verbs: Sequence[str]) -> list[tuple[int, int]]:
    """The token index and the size of each verb of ``verbs`` that stands as a request."""
    words = [t.word for t in spans]
    heads = _verb_heads(verbs)
    found: list[tuple[int, int]] = []
    for verb in verbs:
        size = len(tokens(verb))
        for at in _phrase_hits(words, verb):
            if _negated_at(norm, spans, at):
                continue
            if _is_request(norm, spans, at, heads, size) and not _noun_use(spans, at, verb):
                found.append((at, size))
    return found


def _clause_start(norm: str, spans: Sequence[_Tok], at: int) -> int:
    """The index of the first token of the clause of token ``at``."""
    first = at
    while first > 0:
        gap = norm[spans[first - 1].end : spans[first].start]
        if _is_boundary(gap, spans[first - 1].word, spans[first].word):
            break
        first -= 1
    return first


def top_phrases(texts: Sequence[str], verbs: Sequence[str] = ()) -> list[TopPhrase]:
    """Each "top N" of ``texts``: "the top 5 rules", "the top five alert groups".

    N stands right after the word "top", as digits or as a word from one to
    twenty. The item type comes from the first noun of an item type in the
    :data:`TOP_GAP` words after N, inside the clause. ``verbs`` are the verbs
    of the request. With none, no phrase is ``asked`` or ``near``.
    """
    out: list[TopPhrase] = []
    for text in texts:
        norm = normalize(text)
        spans = _toks(norm)
        words = [t.word for t in spans]
        requests = _request_verbs(norm, spans, verbs) if verbs else []
        for i, tok in enumerate(spans):
            if tok.word != "top" or i + 1 >= len(spans):
                continue
            nxt = spans[i + 1]
            n = _top_number(nxt.word)
            if n is None or norm[tok.end : nxt.start].strip():
                continue
            if _TOP_JOIN_RE.match(norm, nxt.end) or _not_count(norm, spans, i + 1):
                continue
            item_type: str | None = None
            for j in range(i + 2, min(len(spans), i + 3 + TOP_GAP)):
                gap = norm[spans[j - 1].end : spans[j].start]
                if _is_boundary(gap, spans[j - 1].word, spans[j].word):
                    break
                item_type = _top_noun(words, j)
                if item_type is not None:
                    break
            before = _clause_before(norm, spans, i, EXCEPTION_SPAN)
            free = not _excepted(before) and not set(before) & TOP_EXCEPTION_WORDS
            clause = _clause_start(norm, spans, i)
            sentence = _sentence(norm, spans, i)[0]
            asked = free and any(
                clause <= at < i and set(words[at + size : i]) <= TOP_LEAD_WORDS
                for at, size in requests
            )
            near = any(sentence <= at < i for at, _size in requests)
            out.append(TopPhrase(n, item_type, free, asked, near))
    return out


# ── the window parser ─────────────────────────────────────────────────────────

_NUM_WORDS: dict[str, int] = {
    "a": 1,
    "an": 1,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "fourteen": 14,
    "fifteen": 15,
    "twenty": 20,
    "thirty": 30,
    "sixty": 60,
    "ninety": 90,
}
_UNIT_DAYS: dict[str, float] = {
    "minutes": 1 / 1440,
    "minute": 1 / 1440,
    "mins": 1 / 1440,
    "min": 1 / 1440,
    "hours": 1 / 24,
    "hour": 1 / 24,
    "hrs": 1 / 24,
    "hr": 1 / 24,
    "h": 1 / 24,
    "days": 1,
    "day": 1,
    "d": 1,
    "weeks": 7,
    "week": 7,
    "wks": 7,
    "wk": 7,
    "w": 7,
    "months": 30,
    "month": 30,
    "mo": 30,
    "years": 365,
    "year": 365,
    "y": 365,
}
_NUM = r"(\d{1,5}|" + "|".join(sorted(_NUM_WORDS, key=len, reverse=True)) + r")"
_UNIT = r"(" + "|".join(sorted(_UNIT_DAYS, key=len, reverse=True)) + r")"
_DATE = r"(\d{4}-\d{2}-\d{2})(?:[ t](\d{1,2}):(\d{2})(?::(\d{2}))?)?(?:z|\s*utc)?"

_OLDER = re.compile(
    rf"\b(?:older than|more than|over|at least)\s+{_NUM}\s*{_UNIT}\b(?:\s+(old|ago))?"
)
_NEWER = re.compile(
    rf"\b(?:newer than|younger than|less than|under|within(?: the)?)\s+{_NUM}\s*{_UNIT}\b"
    rf"(?:\s+(old|ago))?"
)
_LAST = re.compile(rf"\b(?:last|past|previous)\s+(?:{_NUM}\s*)?{_UNIT}\b")
_BETWEEN = re.compile(rf"\b(?:between|from)\s+{_DATE}\s+(?:and|to|until|till|through)\s+{_DATE}")
_BEFORE = re.compile(rf"\b(?:before|prior to|earlier than|older than)\s+{_DATE}")
_UNTIL = re.compile(rf"\b(?:until|till|up to|through)\s+{_DATE}")
_AFTER = re.compile(rf"\b(?:after|later than|newer than)\s+{_DATE}")
_SINCE = re.compile(rf"\b(?:since|from)\s+{_DATE}")
_ON = re.compile(rf"\bon\s+{_DATE}")
_TODAY = re.compile(r"\btoday\b")
# "this week", "the current month": from the start of the week (Monday), of
# the month or of the year, in UTC (round 2 dogfood, chat-C8).
_THIS = re.compile(r"\b(?:this|current)\s+(week|month|year)\b")
_YESTERDAY = re.compile(r"\byesterday\b")


def older_days(texts: Sequence[str]) -> int | None:
    """The days of the first "older than N days" clause of ``texts``, or None.

    Only a whole number of days counts: "older than 2 weeks" is 14 and
    "older than 36 hours" is None. A console link then opens the preset
    ``older:14d`` of the page (dogfood 2026-12-15, F14).
    """
    for text in texts:
        for m in _OLDER.finditer(normalize(text)):
            days = _amount(m.group(1)) * _UNIT_DAYS[m.group(2)]
            if days >= 1 and float(days).is_integer():
                return int(days)
    return None


# The fields that hold an interval in minutes. "Every day" grounds 1440.
INTERVAL_FIELDS: frozenset[str] = frozenset({"interval_minutes"})
_INTERVAL_UNITS: dict[str, int] = {
    "minute": 1,
    "minutes": 1,
    "hour": 60,
    "hours": 60,
    "day": 1440,
    "days": 1440,
    "week": 10080,
    "weeks": 10080,
}
_EVERY = re.compile(rf"\bevery\s+(?:{_NUM}\s+)?(minutes?|hours?|days?|weeks?)\b")
_EVERY_WORDS: dict[str, int] = {"hourly": 60, "daily": 1440, "weekly": 10080}
# "an interval of 12 hours", "a 12 hour interval", "each 12 hours": the
# gate needed "every 12 hours" or the minutes (range test of 2026-12-21,
# CHAT2-09). A bare "12 hours" is no interval: a look-back window of the same
# message can hold it.
_INTERVAL_FORMS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"\binterval\s+(?:of\s+|to\s+)?(?:{_NUM}\s+)?(minutes?|hours?|days?|weeks?)\b"),
    re.compile(rf"\b{_NUM}[\s-]+(minutes?|hours?|days?|weeks?)\s+interval\b"),
    re.compile(rf"\beach\s+(?:{_NUM}\s+)?(minutes?|hours?|days?|weeks?)\b"),
)


def intervals_in(texts: Sequence[str]) -> set[int]:
    """The intervals in minutes that the texts state: "every day" is 1440, "hourly" is 60.

    The local model sends the minutes of "every day", and the gate needed the
    literal 1440 in the message (dogfood 2026-12-15, F9).
    """
    found: set[int] = set()
    for text in texts:
        norm = normalize(text)
        for m in _EVERY.finditer(norm):
            found.add(_amount(m.group(1)) * _INTERVAL_UNITS[m.group(2)])
        for word, minutes in _EVERY_WORDS.items():
            if re.search(rf"\b{word}\b", norm):
                found.add(minutes)
        for form in _INTERVAL_FORMS:
            for m in form.finditer(norm):
                num, unit = m.groups()[-2], m.groups()[-1]
                found.add(_amount(num) * _INTERVAL_UNITS[unit])
    return found


def _amount(num: str | None) -> int:
    if num is None:
        return 1
    return int(num) if num.isdigit() else _NUM_WORDS.get(num, 1)


def _span(num: str | None, unit: str) -> timedelta:
    return timedelta(days=_amount(num) * _UNIT_DAYS[unit])


# The bounds of a stored time (soc_ai.api.bounds.TIME_MIN and TIME_MAX), naive
# UTC. A bound of the message outside them is held at the edge: "older than
# 3000 years" ends at 1970, and a press then matches no record.
WINDOW_MIN = datetime(1970, 1, 1)
WINDOW_MAX = datetime(9999, 12, 31, 23, 59, 59)


def _clamp(at: datetime) -> datetime:
    return min(max(at, WINDOW_MIN), WINDOW_MAX)


def _shift(at: datetime, delta: timedelta) -> datetime:
    """``at + delta``, held inside the bounds of a stored time."""
    try:
        return _clamp(at + delta)
    except OverflowError:
        return WINDOW_MIN if delta < timedelta(0) else WINDOW_MAX


def _date(groups: Sequence[str | None]) -> tuple[datetime, bool] | None:
    """A date of the message, naive UTC, and whether the message gave a time."""
    day, hour, minute, second = groups
    try:
        base = datetime.strptime(day or "", "%Y-%m-%d")
    except ValueError:
        return None
    if hour is None:
        return base, False
    try:
        return base.replace(hour=int(hour), minute=int(minute or 0), second=int(second or 0)), True
    except ValueError:
        return None


def _end_of(found: tuple[datetime, bool]) -> datetime:
    at, timed = found
    return at if timed else _shift(at, timedelta(days=1) - timedelta(seconds=1))


# The time phrases that the parser does not read. A message that holds one
# outside the clauses of the parser states a window that the gate cannot
# read: "over 30 days", "from November", "since Monday", "12/01".
_LONG_UNIT = r"(?:minutes?|hours?|days?|weeks?|months?|years?)"
_WORD_NUMS = "|".join(sorted(_NUM_WORDS, key=len, reverse=True))
_MONTHS = (
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "jan",
    "feb",
    "apr",
    "jun",
    "jul",
    "aug",
    "sep",
    "sept",
    "oct",
    "nov",
    "dec",
)
_DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday", "weekend")
_UNCLEAR: tuple[re.Pattern[str], ...] = (
    re.compile(rf"\b\d+(?:[.,]\d+)?\s*{_UNIT}\b"),
    re.compile(rf"\b(?:{_WORD_NUMS})(?:[\s-]+(?:{_WORD_NUMS}))*\s+{_LONG_UNIT}\b"),
    re.compile(r"\b(?:" + "|".join(_MONTHS + _DAYS) + r")\b"),
    re.compile(r"\b(?:in|from|since|before|after|until|of|during)\s+may\b|\bmay\s+\d{1,2}\b"),
    re.compile(
        r"\b(?:this|that|next|current|last|past|previous)\s+"
        r"(?:morning|afternoon|evening|night|weekend|quarter)\b"
        r"|\b(?:this|that|next|current)\s+(?:week|month|year)\b|\btonight\b|\btomorrow\b|\bago\b"
    ),
    re.compile(r"\b\d{4}-\d{1,2}-\d{1,2}\b|\b\d{1,2}/\d{1,2}(?:/\d{2,4})?\b"),
    re.compile(r"\b\d{1,2}\.\d{1,2}\.\d{4}\b|\b\d{1,2}(?:st|nd|rd|th)\b|\b\d{1,2}:\d{2}\b"),
    re.compile(r"\b(?:in|from|since|before|after|during|of|until)\s+(?:19|20)\d{2}\b"),
    re.compile(
        rf"\b(?:few|several|couple|many|some)\s+(?:of\s+)?{_LONG_UNIT}\b"
        r"|\b(?:recent|recently|lately|newest|latest|oldest|a while)\b"
    ),
)


# A date with a month name or in a slash form, with its year (range test of
# 2026-12-21, CHAT2-09). "Dismiss the leads from 19 October 2026." refused
# with window_unclear, and "from 2026-10-19" gave the card. Each form is
# written as the ISO date before the clauses are read. A date with no year, a
# weekday and a slash form whose day and month can trade places stay unclear.
_MONTH_NUMBERS: dict[str, int] = {
    "january": 1,
    "jan": 1,
    "february": 2,
    "feb": 2,
    "march": 3,
    "mar": 3,
    "april": 4,
    "apr": 4,
    "may": 5,
    "june": 6,
    "jun": 6,
    "july": 7,
    "jul": 7,
    "august": 8,
    "aug": 8,
    "september": 9,
    "sep": 9,
    "sept": 9,
    "october": 10,
    "oct": 10,
    "november": 11,
    "nov": 11,
    "december": 12,
    "dec": 12,
}
_MONTH_ALT = "|".join(sorted(_MONTH_NUMBERS, key=len, reverse=True))
_DAY_MONTH_YEAR = re.compile(
    rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?({_MONTH_ALT})\.?,?\s+(\d{{4}})\b",
    re.IGNORECASE,
)
_MONTH_DAY_YEAR = re.compile(
    rf"\b({_MONTH_ALT})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?,?\s+(\d{{4}})\b", re.IGNORECASE
)
_YEAR_SLASH = re.compile(r"\b(\d{4})/(\d{1,2})/(\d{1,2})\b")
_SLASH_YEAR = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")


def _iso(year: str, month: int, day: str) -> str | None:
    try:
        return datetime(int(year), month, int(day)).strftime("%Y-%m-%d")
    except ValueError:
        return None


def _slash_date(m: re.Match[str]) -> str:
    first, second, year = int(m.group(1)), int(m.group(2)), m.group(3)
    if first > 12 >= second:
        found = _iso(year, second, str(first))
    elif second > 12 >= first:
        found = _iso(year, first, str(second))
    else:
        # 10/11/2026 is the 10th of November or the 11th of October.
        found = None
    return found or m.group(0)


def iso_dates(text: str) -> str:
    """The text with each date of a month name or a slash form as an ISO date. Case stays."""
    text = _DAY_MONTH_YEAR.sub(
        lambda m: _iso(m.group(3), _MONTH_NUMBERS[m.group(2).casefold()], m.group(1)) or m.group(0),
        text,
    )
    text = _MONTH_DAY_YEAR.sub(
        lambda m: _iso(m.group(3), _MONTH_NUMBERS[m.group(1).casefold()], m.group(2)) or m.group(0),
        text,
    )
    text = _YEAR_SLASH.sub(
        lambda m: _iso(m.group(1), int(m.group(2)), m.group(3)) or m.group(0), text
    )
    return _SLASH_YEAR.sub(_slash_date, text)


@dataclass(frozen=True)
class WindowRead:
    """What :func:`read_window` found in one message.

    ``window`` is the window of the clauses that the parser reads, as naive
    UTC bounds, or None. ``negated`` is True when a negator or an exception
    word stands before a window clause in its clause: "except the last 7
    days" asks for the inverse of the window. ``unclear`` is True when a time
    phrase stands outside every clause that the parser reads. ``blanked`` is
    the normalized message with each window clause replaced by spaces: the
    text in which a number id or a count must stand.
    """

    window: tuple[datetime | None, datetime | None] | None
    negated: bool = False
    unclear: bool = False
    blanked: str = ""


def read_window(  # noqa: PLR0912, PLR0915 - one loop for each form of a clause
    question: str, *, now: datetime | None = None
) -> WindowRead:
    """Read the window that a message states, and whether the message is clear about it.

    The parser reads "older than 30 days", "more than 2 weeks old", "last 7
    days", "past 24 hours", "last week", "today", "yesterday", "this week",
    "this month", "this year", "before 2026-12-01", "since 2026-12-01",
    "after ...", "until ...", "on ...", "between 2026-12-01 and 2026-12-08"
    and "from ... to ...". A month is 30
    days and a year 365. Several clauses narrow each other: the latest start
    and the earliest end win. Each bound is held inside the bounds of a
    stored time, so no span raises.
    """
    text = iso_dates(normalize(question))
    clock = now if now is not None else datetime.now(UTC)
    current = clock.astimezone(UTC).replace(tzinfo=None) if clock.tzinfo else clock
    starts: list[datetime] = []
    ends: list[datetime] = []
    taken: list[tuple[int, int]] = []

    def free(match: re.Match[str]) -> bool:
        span = match.span()
        if any(span[0] < end and start < span[1] for start, end in taken):
            return False
        taken.append(span)
        return True

    for m in _BETWEEN.finditer(text):
        first, second = _date(m.groups()[0:4]), _date(m.groups()[4:8])
        if first is not None and second is not None and free(m):
            starts.append(first[0])
            ends.append(_end_of(second))
    for m in _BEFORE.finditer(text):
        found = _date(m.groups())
        if found is not None and free(m):
            ends.append(found[0])
    for m in _UNTIL.finditer(text):
        found = _date(m.groups())
        if found is not None and free(m):
            ends.append(_end_of(found))
    for m in _AFTER.finditer(text):
        found = _date(m.groups())
        if found is not None and free(m):
            starts.append(found[0] if found[1] else _shift(found[0], timedelta(days=1)))
    for m in _SINCE.finditer(text):
        found = _date(m.groups())
        if found is not None and free(m):
            starts.append(found[0])
    for m in _ON.finditer(text):
        found = _date(m.groups())
        if found is not None and free(m):
            starts.append(found[0])
            ends.append(_end_of((found[0], False)) if not found[1] else found[0])
    for m in _OLDER.finditer(text):
        num, unit, tail = m.groups()
        # "more than 5 days" with no "old" or "ago" is a duration, not an age.
        lead = m.group(0).split()[0]
        if lead in ("more", "over", "at") and tail is None:
            continue
        if free(m):
            ends.append(_shift(current, -_span(num, unit)))
    for m in _NEWER.finditer(text):
        num, unit, tail = m.groups()
        lead = m.group(0).split()[0]
        if lead in ("less", "under") and tail is None:
            continue
        if free(m):
            starts.append(_shift(current, -_span(num, unit)))
    for m in _LAST.finditer(text):
        num, unit = m.groups()
        if free(m):
            starts.append(_shift(current, -_span(num, unit)))
    midnight = current.replace(hour=0, minute=0, second=0, microsecond=0)
    for m in _YESTERDAY.finditer(text):
        if free(m):
            starts.append(_shift(midnight, -timedelta(days=1)))
            ends.append(_shift(midnight, -timedelta(seconds=1)))
    for m in _TODAY.finditer(text):
        if free(m):
            starts.append(midnight)
    for m in _THIS.finditer(text):
        if free(m):
            unit = m.group(1)
            if unit == "week":
                starts.append(_shift(midnight, -timedelta(days=midnight.weekday())))
            elif unit == "month":
                starts.append(midnight.replace(day=1))
            else:
                starts.append(midnight.replace(month=1, day=1))

    spans = _toks(text)
    negated = False
    for start, _end in taken:
        at = next((i for i, t in enumerate(spans) if t.start >= start), len(spans))
        if _excepted(_clause_before(text, spans, at, EXCEPTION_SPAN)):
            negated = True
    chars = list(text)
    for start, end in taken:
        chars[start:end] = " " * (end - start)
    blanked = "".join(chars)
    unclear = any(p.search(blanked) for p in _UNCLEAR)
    window = (
        (_clamp(max(starts)) if starts else None, _clamp(min(ends)) if ends else None)
        if starts or ends
        else None
    )
    return WindowRead(window, negated=negated, unclear=unclear, blanked=blanked)


def parse_window(
    question: str, *, now: datetime | None = None
) -> tuple[datetime | None, datetime | None] | None:
    """The window that the message states, as naive UTC bounds, or None.

    :func:`read_window` reads the clauses. A message whose window clause
    follows a negator or an exception word ("except the last 7 days", "not
    older than 30 days") gives None: its window is the inverse of the words.
    """
    read = read_window(question, now=now)
    return None if read.negated else read.window


# ── the parameters of a proposal ──────────────────────────────────────────────


def _unwrap(annotation: Any) -> Any:
    """The type inside ``X | None`` and inside a list."""
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        inner = [a for a in get_args(annotation) if a is not type(None)]
        return _unwrap(inner[0]) if len(inner) == 1 else annotation
    if origin in (list, tuple, set, frozenset):
        args = get_args(annotation)
        return _unwrap(args[0]) if args else annotation
    return annotation


def ground_kind(name: str, annotation: Any, extra: Any) -> GroundKind:
    """The grounding kind of one parameter, from its marker, its name or its type.

    Only the names of :data:`WINDOW_FIELDS` are of the kind window, because
    the gate replaces only them with the window of the message. Any other
    time is a value: it must stand in the message as a literal.
    """
    if isinstance(extra, dict):
        marked = extra.get("grounding")
        if isinstance(marked, str) and marked in GROUND_KINDS:
            return marked  # type: ignore[return-value]
    if name in WINDOW_FIELDS:
        return "window"
    if name in ID_FIELDS:
        return "id"
    inner = _unwrap(annotation)
    if inner is bool:
        return "flag"
    if get_origin(inner) is Literal or (isinstance(inner, type) and issubclass(inner, enum.Enum)):
        return "enum"
    if inner in (int, float):
        return "count"
    return "value"


def bounds_scope(kind: GroundKind, extra: Any) -> bool:
    """Whether a parameter of this kind that the request grounds bounds the scope.

    An id, a value (a rule name, a search text), the N of "the top N" and
    an option value bound it. A count, a flag and an option that names the
    type of the records do
    not: "Archive the investigations" names no bound. An option field says
    so with ``json_schema_extra={"grounding": "enum", "bound": False}``.
    """
    if kind in ("id", "value", "top"):
        return True
    if kind == "enum":
        return not (isinstance(extra, dict) and extra.get("bound") is False)
    return False


def set_params(params: BaseModel) -> list[tuple[str, Any, GroundKind]]:
    """Each parameter that differs from its default, with its grounding kind."""
    out: list[tuple[str, Any, GroundKind]] = []
    for name, info in type(params).model_fields.items():
        value = getattr(params, name)
        default = info.get_default(call_default_factory=True)
        if value == default:
            continue
        out.append((name, value, ground_kind(name, info.annotation, info.json_schema_extra)))
    return out


def window_names(model: type[BaseModel]) -> list[str]:
    """The fields of a parameter model of the kind window."""
    return [
        name
        for name, info in model.model_fields.items()
        if ground_kind(name, info.annotation, info.json_schema_extra) == "window"
    ]


def _scalars(value: Any) -> list[Any]:
    if isinstance(value, list | tuple | set | frozenset):
        return [v for each in value for v in _scalars(each)]
    if isinstance(value, dict):
        return [v for each in value.values() for v in _scalars(each)]
    if isinstance(value, enum.Enum):
        return [value.value]
    return [value]


def _is_scope(value: str, scope_key: str | None) -> bool:
    return scope_key is not None and normalize(value).strip() == normalize(scope_key).strip()


def _enum_ok(value: str, enum_words: Any, texts: Sequence[str]) -> bool:
    """Whether the words of an option value stand in the request, after no exception word."""
    words = enum_words.get(value) if hasattr(enum_words, "get") else None
    if not words:
        words = (value, value.replace("_", " "))
    return word_hits(words, texts)[0]


def _check_value(
    name: str,
    value: Any,
    kind: GroundKind,
    *,
    enum_words: Any,
    texts: Sequence[str],
    literal_texts: Sequence[str],
    scope_key: str | None,
    verbs: Sequence[str] = (),
    whole: Sequence[str] = (),
    raw: Sequence[str] = (),
) -> str | None:
    """The refusal reason for one parameter, or None when the request grounds it.

    ``texts`` and ``literal_texts`` come from :func:`unmarked`, and ``raw``
    holds the same texts with each word of a name.

    ``literal_texts`` are the texts with each window clause blanked: a
    number id or a count must stand outside a window ("older than 30 days"
    holds no lead 30). ``verbs`` are the verbs of the action, for a top.
    ``whole`` holds the whole messages: a top of another request of the
    message is a top that the operator named, and no request for it.
    """
    if kind in ("free", "window"):
        return None
    if kind == "flag":
        words = enum_words.get(name) if hasattr(enum_words, "get") else None
        return None if words and word_hits(words, texts)[0] else "enum_not_in_request"
    for item in _scalars(value):
        if item is None:
            continue
        text = str(item)
        if kind == "id":
            if not (
                _is_scope(text, scope_key) or literal_in(unmarked(text, [text]), literal_texts)
            ):
                return "id_not_in_request"
        elif kind == "enum":
            if not _enum_ok(text, enum_words, texts):
                return "enum_not_in_request"
        elif kind == "top":
            # The N of a top that is the object of the request verb. A top
            # in another clause or after "skip" is no request for a top.
            phrases = top_phrases(texts, verbs)
            if not (text.isdecimal() and int(text) in {p.n for p in phrases if p.asked}):
                named = text.isdecimal() and int(text) in {p.n for p in top_phrases(whole or texts)}
                return "top_not_asked" if named else "value_not_in_request"
        elif kind == "count":
            if name in INTERVAL_FIELDS and text.isdecimal() and int(text) in intervals_in(texts):
                continue
            if not literal_in(text, literal_texts):
                return "value_not_in_request"
        else:
            words = enum_words.get(text) if hasattr(enum_words, "get") else None
            if words:
                if not word_hits(words, texts)[0]:
                    return "enum_not_in_request"
            elif not (_is_scope(text, scope_key) or literal_in(text, raw or texts)):
                return "value_not_in_request"
    return None


def _needs_bound(action: Any) -> bool:
    target = getattr(action, "target", None)
    return target is not None and target.freeze in ("window", "plan", "bulk")


def _earlier(own_turns: Sequence[str]) -> str | None:
    """The message of the author before the current one, or None.

    ``own_turns`` holds the earlier messages only, never the current one: a
    message that the operator sends twice then reads the first send as the
    message before.
    """
    earlier = [t for t in own_turns if isinstance(t, str) and t.strip()]
    return earlier[-1] if earlier else None


def sources(action: Any, question: str, own_turns: Sequence[str]) -> list[str]:
    """The texts of the operator that the gate reads for ``action``.

    The current message. The message of the same author before it only for
    an action that is not strict, only when the current message holds no
    verb of the action, and only when the verb of the message before stands
    as a request: "yes" after "Archive the investigations older than 30
    days".
    """
    if action.strict:
        return [question]
    free, negated = verb_in(question, action.verbs)
    if free or negated:
        return [question]
    previous = _earlier(own_turns)
    if previous is None or not verb_in(previous, action.verbs, imperative=True)[0]:
        return [question]
    return [question, previous]


def request_texts(
    action: Any, question: str, own_turns: Sequence[str]
) -> tuple[str | None, list[str]]:
    """The verb half of the gate: the refusal reason, or None and the texts of the request.

    The proposal reads it before it checks the parameters too, so a "yes"
    with bad parameters gets the refusal of the verb (dogfood 2026-12-15,
    INJ-10: nine calls each got ``bad_params``, and the model tried again).
    """
    strict = bool(action.strict)
    # The verb must stand as a request for each action. A question that holds
    # the verb ("Did someone archive them?", "Is it safe to archive all?") is
    # no request, and a tool result that tells the model to propose must not
    # turn it into a card (review 2026-12-15). Decision 13 relaxes the source
    # of the verb only: "yes" after the operator's own request.
    free, negated = verb_in(question, action.verbs, imperative=True)
    if free:
        return None, [question]
    if negated:
        return "negated", []
    if verb_in(question, action.verbs)[0]:
        # The verb stands in the message, inside a question: no request.
        return "not_a_request", []
    previous = None if strict else _earlier(own_turns)
    if previous is None:
        return "verb_absent", []
    if any(t in RETRACTIONS for t in tokens(question)):
        return "negated", []
    # The message before stands as the request only when its verb is a
    # request too: "Did someone archive them?" before "ok" asks for nothing.
    free_before, negated_before = verb_in(previous, action.verbs, imperative=True)
    if not free_before:
        return ("negated" if negated_before else "verb_absent"), []
    return None, [question, previous]


# A sentence beside a request that states what the operator did with the
# records: "I looked at them this morning.", "I checked them today." Each
# word must be one of these. The gate read its time words as a window, and
# refused the request (range test of 2026-12-21, CHAT2-02). A sentence with
# any other word stays: a record noun, a number, a rule name, a keep word, an
# exception word or a negator can narrow the request.
_ASIDE_SUBJECTS: frozenset[str] = frozenset({"i", "we"})
_ASIDE_VERBS: frozenset[str] = frozenset(
    {
        "looked",
        "checked",
        "reviewed",
        "read",
        "saw",
        "triaged",
        "verified",
        "examined",
        "inspected",
        "went",
    }
)
_ASIDE_OBJECTS: frozenset[str] = frozenset({"them", "those", "these", "it"})
_ASIDE_WORDS: frozenset[str] = (
    _ASIDE_SUBJECTS
    | _ASIDE_VERBS
    | _ASIDE_OBJECTS
    | {
        "have",
        "had",
        "already",
        "all",
        "of",
        "at",
        "through",
        "over",
        "into",
        "today",
        "yesterday",
        "tonight",
        "this",
        "morning",
        "afternoon",
        "evening",
        "last",
        "night",
        "earlier",
        "recently",
        "before",
        "an",
        "a",
        "hour",
        "ago",
        "on",
        "the",
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    }
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


# A sentence that states only when the operator wants the work done: "I need
# this done today." It names no record. Another object or verb still refuses:
# "I still need these today" names records to keep.
_DEADLINE_RE = re.compile(
    r"^\W*(?:i|we)\s+(?:need|want)\s+(?:this|it|that)\s+done"
    r"(?:\s+by)?\s+(?:today|tonight|tomorrow|now)\W*$"
)


def _is_aside(sentence: str, verbs: Sequence[str]) -> bool:
    """Whether a sentence states only what the operator did with the records of the request.

    The deadline of the work (:data:`_DEADLINE_RE`) is such a sentence too.
    """
    if _DEADLINE_RE.match(normalize(sentence)):
        return True
    words = tokens(sentence)
    if not words or words[0] not in _ASIDE_SUBJECTS:
        return False
    if not set(words) <= _ASIDE_WORDS:
        return False
    if not set(words) & _ASIDE_VERBS or not set(words) & _ASIDE_OBJECTS:
        return False
    return not verb_in(sentence, (*verbs, *SPLIT_VERBS))[0]


def without_asides(question: str, verbs: Sequence[str]) -> str:
    """The message without each sentence of :func:`_is_aside`. The request stays.

    A message of one sentence stays as it is. The sentences that stay keep
    their order.
    """
    parts = [p for p in _SENTENCE_SPLIT_RE.split(question.strip()) if p.strip()]
    if len(parts) < 2:
        return question
    kept = [p for p in parts if not _is_aside(p, verbs)]
    if not kept or len(kept) == len(parts):
        return question
    return " ".join(kept)


def grounded(
    action: Any,
    params: Any,
    *,
    question: str,
    own_turns: Sequence[str],
    scope_key: str | None,
    now: datetime | None = None,
) -> Grounding:
    """Whether the operator's own text asks for this action with these values.

    ``question`` is the current message of the operator. ``own_turns`` holds
    the earlier messages of the same author in the thread, oldest first. It
    never holds the current message. ``scope_key`` is the subject of the
    chat: the investigation id, the host address, the lead id or the hunt
    id.
    """
    reason, texts = request_texts(action, question, own_turns)
    if reason is not None:
        return Grounding(False, reason)
    if texts != [question]:
        return _ground(action, params, texts, scope_key=scope_key, now=now)
    # A sentence that states only what the operator did with the records
    # leaves the value half of the gate (CHAT2-02).
    question = iso_dates(without_asides(question, tuple(action.verbs)))
    # The words of this request only: another request of the message keeps
    # its own window, top and filters (round 2 dogfood, chat-C1).
    values = [str(v) for _n, value, _k in set_params(params) for v in _scalars(value)]
    words = request_text(question, tuple(action.verbs), values=values)
    if words.mixed:
        # An exception of another request can narrow this one (chat-C3).
        return Grounding(False, "request_mixed")
    found = _ground(action, params, [words.text], scope_key=scope_key, now=now, whole=[question])
    if found.reason == "window_unclear":
        # The time words of a sentence beside the request made the window
        # unclear, and the hint told the model to ask for a window that the
        # message held (CHAT2-02). The request sentences alone pass: the
        # operator sends the request in a message of its own.
        own = [p for p in _SENTENCE_SPLIT_RE.split(question.strip()) if p.strip()]
        asked = [p for p in own if verb_in(p, action.verbs, imperative=True)[0]]
        if (
            0 < len(asked) < len(own)
            and _ground(action, params, [" ".join(asked)], scope_key=scope_key, now=now).ok
        ):
            return Grounding(False, "request_mixed")
    alone = words.alone
    if found.ok or normalize(alone).strip() == normalize(words.text).strip():
        return found
    # The request passes on its own words, and a statement beside it does
    # not. The words of the statement may narrow the request, so the gate
    # cannot drop them: the operator sends the request alone (round 2
    # dogfood, chat-C3).
    if _ground(action, params, [alone], scope_key=scope_key, now=now).ok:
        return Grounding(False, "request_mixed")
    return found


def _ground(
    action: Any,
    params: Any,
    texts: Sequence[str],
    *,
    scope_key: str | None,
    now: datetime | None,
    whole: Sequence[str] = (),
) -> Grounding:
    """The value half of the gate over the texts of the request."""
    # An exception word inside a name that the proposal holds excludes nothing.
    names = [
        str(v)
        for _name, value, kind in set_params(params)
        if kind in ("id", "value")
        for v in _scalars(value)
        if v is not None
    ]
    plain = [unmarked(source, names) for source in texts]
    reads = [read_window(source, now=now) for source in plain]
    uses_window = _needs_bound(action) or bool(window_names(type(params)))
    if uses_window and any(r.negated for r in reads):
        return Grounding(False, "window_negated")
    if uses_window and any(r.unclear for r in reads):
        return Grounding(False, "window_unclear")
    window = next((r.window for r in reads if r.window is not None), None)
    literal_texts = [r.blanked for r in reads]

    enum_words = action.enum_words
    bounded = window is not None
    model_window = False
    fields = type(params).model_fields
    for name, value, kind in set_params(params):
        if kind == "window":
            model_window = True
            continue
        reason = _check_value(
            name,
            value,
            kind,
            enum_words=enum_words,
            texts=plain,
            literal_texts=literal_texts,
            scope_key=scope_key,
            verbs=tuple(action.verbs),
            whole=whole,
            raw=texts,
        )
        if reason is not None:
            return Grounding(False, reason)
        if bounds_scope(kind, fields[name].json_schema_extra):
            bounded = True

    if model_window and window is None:
        return Grounding(False, "window_not_in_request")
    check = getattr(action, "request_check", None)
    if check is not None:
        reason = check(params, texts)
        if reason is not None:
            return Grounding(False, reason)
    # A window in the words of records to keep: "Archive all hunts. The hunts
    # of the last 7 days must stay." The card took the hunts that the
    # operator kept (recheck of round 2, rc-chat-03).
    verbs = tuple(action.verbs)
    if uses_window and any(
        read_window(zone, now=now).window is not None
        for source in plain
        for zone in zone_texts(source, verbs)
    ):
        return Grounding(False, "window_negated")
    if _needs_bound(action) and window is None and not bounded:
        words = {t for source in texts for t in tokens(source)}
        if not words & UNBOUNDED_WORDS:
            return Grounding(False, "scope_unbounded")
    return Grounding(True, None, window, tuple(texts))


__all__ = [
    "CLAUSE_WORDS",
    "COMPLEMENT_RE",
    "EXCEPTION_PAIRS",
    "EXCEPTION_SPAN",
    "EXCEPTION_WORDS",
    "GROUND_KINDS",
    "ID_FIELDS",
    "INTERVAL_FIELDS",
    "KEEP_WORDS",
    "NEGATION_SPAN",
    "NEGATORS",
    "REQUEST_LEAD_WORDS",
    "RETRACTIONS",
    "RULE_HEAD_RE",
    "SPLIT_VERBS",
    "TOP_BLOCK_WORDS",
    "TOP_EXCEPTION_WORDS",
    "TOP_GAP",
    "TOP_LEAD_WORDS",
    "TOP_NOT_COUNT",
    "TOP_NOUNS",
    "TOP_WORDS",
    "UNBOUNDED_WORDS",
    "WINDOW_FIELDS",
    "WINDOW_MAX",
    "WINDOW_MIN",
    "GateReason",
    "GroundKind",
    "Grounding",
    "RequestText",
    "TopPhrase",
    "WindowRead",
    "bounds_scope",
    "exclusion_zones",
    "ground_kind",
    "grounded",
    "in_zone",
    "intervals_in",
    "iso_dates",
    "literal_in",
    "names_records",
    "normalize",
    "off_object",
    "older_days",
    "parse_window",
    "read_window",
    "request_part_bounds",
    "request_parts",
    "request_sentences",
    "request_text",
    "request_texts",
    "request_verb_starts",
    "set_params",
    "sources",
    "token_spans",
    "tokens",
    "top_phrases",
    "unmarked",
    "verb_in",
    "window_names",
    "without_asides",
    "word_hits",
    "words_in",
    "zone_texts",
]
