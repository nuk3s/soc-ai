"""The end of a sentence in a stored text: one rule for each reader of a first sentence.

A row or a headline states the first sentence of a summary. Three functions
found its end with three rules, and two of them cut a text after an initial, an
abbreviation or a stop inside quotes. These functions now read this module:
``agent.gates._headline_sentence``, ``hunting.hunt_words.lead_sentence`` and
``api.webui.reason_short.reason_short``. ``api.recorder`` reads it through the
first one.

The module is pure and light: it imports no other module of soc-ai.
"""

from __future__ import annotations

import re

__all__ = [
    "NUMBERED",
    "SENTENCE_GAP",
    "SENTENCE_STOP",
    "ends_a_sentence",
    "first_sentences",
    "first_whole_sentence",
    "is_closed",
]

# The stop of an abbreviation ends no sentence: "approx. 40 requests", and two
# letters with stops such as "e.g.", "U.S." and "a.m.". "No." is an
# abbreviation only before a number, because "No." also is a whole answer.
_STOP = (
    r"(?<=[.!?])(?<!\bapprox\.)(?<!\bincl\.)(?<!\bvs\.)(?<!\bcf\.)(?<!\b[a-z]\.[a-z]\.)"
    r"(?!(?<=\bno\.)\s+\d)\s+"
)
SENTENCE_STOP = re.compile(_STOP, re.IGNORECASE)
# The same end, when no lower case letter follows. A sentence of a model can
# hold a stop that no rule above names. A name with a number starts a sentence in
# lower case: "ws-1 ran a tool. web01 answered."
SENTENCE_GAP = re.compile(rf"{_STOP}(?-i:(?=[^a-z\s]|[a-z][a-z-]*\d))", re.IGNORECASE)
_PAIRS = (("(", ")"), ("[", "]"), ("\u201c", "\u201d"))


def is_closed(text: str) -> bool:
    """Whether each bracket and each double quote of ``text`` is closed."""
    return not text.count('"') % 2 and all(text.count(a) == text.count(b) for a, b in _PAIRS)


# Words with a stop that ends no sentence. The list cannot be complete, so
# ``_ABBREVIATION`` also takes a capital with one or two letters after it, and a
# capital with no vowel after it ("Msgr.").
_KNOWN_ABBREVIATIONS = (
    "acct|addr|al|approx|apr|assoc|asst|atty|aug|ave|avg|blvd|bros|ca|capt|cf|cmdr|co|col|comm"
    "|cont|corp|dec|dept|dist|dr|dst|ed|eds|elec|esq|est|etc|excl|ext|feb|fig|figs|fri|ft|gen|gov|govt"
    "|hon|hr|hrs|inc|incl|intl"
    "|jan|jr|jul|jun|llc|lt|ltd|maj|mar|max|messrs|min|mins|misc|mon|mr|mrs|ms|msg|mt|natl|no"
    "|nos|nov|oct|op|orig|para|pkt|plc|pp|prev|prof|prov|pt|rd|ref|refs|rep|resp|rev|sat|sec|secs"
    "|sect|sen|sep|sept|sgt|sr|src|st|sun|supt|tel|temp|thu|thur|thurs|tue|tues|univ|ver|vers|vol"
    "|vols|vs|wed"
)
# An initial ("J."), letters with stops ("U.S.", "Ph.D."), or an abbreviation.
_ABBREVIATION = re.compile(
    r"[A-Za-z]|(?:[A-Za-z]{1,2}\.)+[A-Za-z]{1,3}|[A-Z][a-z]{1,2}|[A-Z][b-df-hj-np-tv-xz]+"
    rf"|(?i:{_KNOWN_ABBREVIATIONS})"
)
_LAST_WORD = re.compile(
    r"(?P<word>[^\s\"'\u201c\u2018(\[]+?)(?P<mark>[.!?]?)[\"'\u201d\u2019)\]]*$"
)
# The zone of a clock is no abbreviation: "Active around 08:00 EST." ends there.
# "est." also is "established", so the words before it decide.
_CLOCK_ZONE = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})? (?:[A-Z]{2,5}|[+-]\d{2,4})[.!?]$")
_LIST_NUMBER = re.compile(r"\d{1,2}")
NUMBERED = re.compile(r"\d{1,2}[.)]\s")
# A single quote mark opens before a word and closes after one. The apostrophe
# of "don't" does neither.
_QUOTE_OPENS = re.compile(r"(?:^|(?<=[\s(\[\"\u201c]))['\u2018](?=\S)")
_QUOTE_CLOSES = re.compile(r"(?<=\S)['\u2019](?=$|[\s.,;:!?)\]\"\u201d])")


def _in_pair(part: str, rest: str) -> bool:
    """Whether ``part`` stops inside a bracket or double quotes that ``rest`` closes.

    A mark that nothing closes is a stray one. It holds no sentence open, or the
    first sentence of the text would be the whole text.
    """
    if part.count('"') % 2 and '"' in rest:
        return True
    return any(part.count(a) > part.count(b) and b in rest for a, b in _PAIRS)


def _in_single_quotes(part: str, rest: str) -> bool:
    """Whether ``part`` can stop inside single quotes that ``rest`` closes.

    A mark that nothing closes, as in "the '90s", holds no sentence open. An
    empty ``rest`` is a doubt: a stored headline can end inside the quotes.
    """
    opened = len(_QUOTE_OPENS.findall(part))
    if opened > len(_QUOTE_CLOSES.findall(part)):
        return not rest or _QUOTE_CLOSES.search(rest) is not None
    # The apostrophe of "the hosts' data" also reads as a closing mark.
    return bool(opened) and len(_QUOTE_CLOSES.findall(rest)) > len(_QUOTE_OPENS.findall(rest))


def ends_a_sentence(part: str, rest: str) -> bool:
    """Whether the stop at the end of ``part`` surely ends a sentence.

    ``rest`` is the text after the stop. A doubt counts as no: the reader then
    states a longer text that is whole. The last part of a text gets the same
    check in ``reason_short``, because a headline that an older release stored
    can itself end at such a stop: it split at each full stop and space.
    """
    if _in_pair(part, rest) or _in_single_quotes(part, rest):
        return False
    last = _LAST_WORD.search(part)
    if last is None:
        return False
    word, mark = last.group("word"), last.group("mark")
    if mark == "?":
        return True
    if mark == "!":
        # A name can hold the mark: "Yahoo! Mail".
        return not (rest and word[:1].isupper())
    if NUMBERED.match(rest):
        # The next item of a numbered list belongs to the same sentence.
        return False
    if _LIST_NUMBER.fullmatch(word):
        # The number of a list item: "Two checks ran: 1. The name".
        return not rest and not part[: last.start()].rstrip().endswith((":", ";"))
    return _ABBREVIATION.fullmatch(word) is None or _CLOCK_ZONE.search(part) is not None


def first_sentences(text: str, count: int, limit: int) -> str:
    """The first ``count`` whole sentences of ``text``, or fewer to stay in ``limit`` characters.

    The first sentence stands whole when it alone is longer than ``limit``.
    """
    out, rest = "", text.strip()
    for _ in range(count):
        first = first_whole_sentence(rest)
        joined = f"{out} {first}".strip()
        if not first or (out and len(joined) > limit):
            break
        out, rest = joined, rest[len(first) :].strip()
    return out


def first_whole_sentence(text: str) -> str:
    """The first sentence of ``text`` with its end mark, or the whole text.

    A stop that may end no sentence does not count, so the answer can hold more
    than one sentence. It is never a cut one. "No." alone is a whole answer: the
    gap of "No. 40" does not match.
    """
    for gap in SENTENCE_GAP.finditer(text):
        first = text[: gap.start()]
        if first.casefold() == "no." or ends_a_sentence(first, text[gap.end() :]):
            return first
    return text
