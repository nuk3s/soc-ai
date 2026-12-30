"""The console text of a chat answer: the prose rules of the owner, on the stored answer.

The chat model writes the answer, and the console shows it as written. The
prompt holds the rules (``CHAT_CONSOLE_TEXT_RULE`` of
:mod:`soc_ai.agent.chat_agent`), and the model still breaks them. Of 66
answers of the dogfood of 2026-12-15, 9 held an em dash and 5 held an
ellipsis on a cut id ("01KXBVTJ06…"). One answer gave the console link as a
cut text ("/hunts?range=custom&from=1970-01-01…&tab=leads"), and one started
with a bold marker that closed nothing ("grid configuration.**").

:func:`console_prose` is the last step of a chat turn before the store. It
changes the form of the answer and never its facts:

* A console path that a list read of the turn returned becomes a Markdown
  link to that path, also when the model cut it. A cut path that matches no
  such path becomes the name of its page, and its sentence stays.
* A cut id takes its full form when the tool results or the seed hold one id
  with that start. Else the cut id leaves the answer. A cut id has the form
  of a store id: eight or more letters and digits, as a ULID or a hash
  starts. A port, an event id, a host name, a time or a CVE before an
  ellipsis is no cut id, and it keeps its value (recheck 2026-12-16,
  finding 7).
* An em dash or an en dash becomes a sentence break, a comma pair for an
  aside, "to" for a range, or a hyphen for a list item. An ellipsis becomes
  a full stop, a comma, or "to" between two numbers.
* A bold marker that closes nothing leaves the line.
* "Needs You" becomes "Needs you", and a contraction becomes its two words.
* A page name that the console does not have becomes the page that holds
  those records: "the rules page" becomes "the Needs you page". The console
  has no rules page, and an answer sent the operator to it (range test of
  2026-12-21, ACK2-6).
* "over all time" in a line that links a list read of a shorter window becomes
  the window of that read, for example "from 2026-11-01 00:00 UTC to now". The
  window of the read is a fact of the server, and the words of the model
  stated a wider one (range test of 2026-12-21, ACK2-3).
* "at any age" beside such a link becomes the window only where it states the
  total of the linked list, and only when each list read of the turn has a
  limit. It is also the term of the leads and the waits, so the same line can
  hold it for another count that is true.

Fenced code stays as written. An inline code span keeps its text, except for
a cut id and a console path in it.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

# Built from the code points: the prose gate counts each dash in a string
# constant of the backend (tests/test_prose_style.py).
EM_DASH = chr(0x2014)
EN_DASH = chr(0x2013)
ELLIPSIS = chr(0x2026)

# The pages of the console that a chat tool links, with the name of each page.
CONSOLE_PAGES: dict[str, str] = {
    "/needs-you": "Needs you",
    "/investigations": "Investigations",
    "/alerts": "Alerts",
    "/campaigns": "Campaigns",
    "/hosts": "Hosts",
    "/hunts": "Hunts",
    "/notifications": "Notifications",
}

# The page names of the console, as the sidebar and the detail pages name
# them, with the route of each (frontend/src/App.tsx). A fixed chat sentence
# names only these pages (tests/test_chat_range_prep.py, ACK2-6).
PAGE_ROUTES: dict[str, str] = {
    "Needs you": "/needs-you",
    "Campaigns": "/campaigns",
    "Alerts": "/alerts",
    "Investigations": "/investigations",
    "Hosts": "/hosts",
    "Hunts": "/hunts",
    "Status": "/operate",
    "Notifications": "/notifications",
    "Runbooks": "/runbooks",
    "Backtest": "/backtest",
    "Settings": "/config",
    "investigation": "/investigation/:id",
    "lead": "/leads/:id",
    "host": "/hosts/:key",
    "campaign": "/campaigns/:id",
    "hunt": "/hunts/:id",
    "rule": "/needs-you/rule/:ruleKey",
}
# A page that the console does not have, and the page that holds its records.
_NO_SUCH_PAGE: dict[str, str] = {
    "rules": "Needs you",
    "rule list": "Needs you",
    "alert groups": "Alerts",
    "alert group": "Alerts",
    "leads": "Hunts",
    "lead list": "Hunts",
    "schedules": "Hunts",
    "hunt schedules": "Hunts",
    "schedule": "Hunts",
    "config": "Settings",
    "configuration": "Settings",
    "admin": "Settings",
    "operator": "Status",
}
_NO_SUCH_PAGE_RE = re.compile(
    r"\b(the\s+)("
    + "|".join(re.escape(k) for k in sorted(_NO_SUCH_PAGE, key=len, reverse=True))
    + r")\s+page\b",
    re.IGNORECASE,
)


def _page_names(text: str) -> str:
    """Each page name that the console does not have, as the page that holds the records."""
    return _NO_SUCH_PAGE_RE.sub(
        lambda m: f"{m.group(1)}{_NO_SUCH_PAGE[m.group(2).casefold()]} page", text
    )


# The tool whose result holds the console link of a list (views.console_href).
LIST_TOOL = "t_soc_list"

_CUT = rf"(?:{ELLIPSIS}|\.{{3}})"
_FENCE_RE = re.compile(r"```[\s\S]*?(?:```|$)")
_CODE_RE = re.compile(r"`([^`\n]+)`")
_MD_LINK_RE = re.compile(r"\[([^\]\n]*)\]\(([^)\s]+)\)")
_URL_RE = re.compile(r"\bhttps?://[^\s<>()]+")
_PAGE_ALT = "|".join(re.escape(p) for p in sorted(CONSOLE_PAGES, key=len, reverse=True))
# A console path with a query. The query runs to a space, a bracket, a quote
# or a backtick. An ellipsis inside it marks a cut.
_PATH_RE = re.compile(rf"(?<![\w/.])(?:{_PAGE_ALT})\?[^\s()\[\]<>`'\"]*")
# The characters of a link that the server writes with urlencode. A link of a
# tool result with another character, such as ")" or "[", is text of a record.
_HREF_SAFE_RE = re.compile(r"/[A-Za-z0-9\-._~%/?=&+:,]*")
# A token right before an ellipsis, with no word after it.
_CUT_ID_RE = re.compile(rf"(?<![\w-])([A-Za-z0-9][A-Za-z0-9_:\-]{{3,}}){_CUT}(?!\w)")
# The forms of a store id: a ULID start in Crockford base 32 and a hash start
# in hex, each with eight or more characters, or a document id of the grid
# with 16 or more characters in both cases.
_ULID_RE = re.compile(r"[0-9A-HJKMNP-TV-Z]{8,}")
_HEX_RE = re.compile(r"[0-9a-f]{8,}")
_GRID_ID_RE = re.compile(r"[A-Za-z0-9_\-]{16,}")
# A range: a word, an ellipsis or an en dash, and a word, with no space.
_RANGE_RE = re.compile(rf"(?<=\w)(?:{_CUT}|{EN_DASH})(?=\w)")
# A dash that opens a list item.
_DASH_ITEM_RE = re.compile(rf"(?m)^(\s*)[{EM_DASH}{EN_DASH}]\s+")
_DASH_RE = re.compile(rf"\s*[{EM_DASH}{EN_DASH}]+\s*")
_ELLIPSIS_RE = re.compile(rf"\s*{_CUT}")
_NEEDS_YOU_RE = re.compile(r"\bNeeds You\b")
_CONTRACTIONS: dict[str, str] = {
    "can't": "cannot",
    "don't": "do not",
    "doesn't": "does not",
    "didn't": "did not",
    "isn't": "is not",
    "aren't": "are not",
    "wasn't": "was not",
    "weren't": "were not",
    "won't": "will not",
    "hasn't": "has not",
    "haven't": "have not",
}
# The typographic apostrophe, from its code point.
_APOSTROPHE = chr(0x2019)
_CONTRACTION_RE = re.compile(
    r"\b("
    + "|".join(re.escape(c).replace("'", f"['{_APOSTROPHE}]") for c in _CONTRACTIONS)
    + r")\b",
    re.IGNORECASE,
)
# The longest aside between two dashes that becomes a comma pair.
_ASIDE_MAX = 80


def _list_href(result: Any) -> str | None:
    """The ``console_href`` of the top level of one list read, or None.

    The chat turn keeps each tool result as the text of a Python value. Only
    the server writes the key at the top level: a row of the list holds text
    of a record, and that text can name a link of an attacker (recheck
    2026-12-16, finding 12).
    """
    value = _read_value(result)
    href = value.get("console_href") if isinstance(value, Mapping) else None
    if not isinstance(href, str) or not _HREF_SAFE_RE.fullmatch(href):
        return None
    return href if href.split("?", 1)[0] in CONSOLE_PAGES else None


def _read_value(result: Any) -> Any:
    if not isinstance(result, str):
        return result
    try:
        return ast.literal_eval(result)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None


# The window sentence of a list read (views.window_label and list_records), as
# the words that stand in a sentence of the answer. None keeps "at any age" and
# "all time". A stored read keeps the first sentence, the one before HHC-33.
_WINDOW_FORMS: tuple[tuple[re.Pattern[str], str | None], ...] = (
    (re.compile(r"The window is all time\."), None),
    (re.compile(r"The filter reads items at any age\."), None),
    (re.compile(r"The list has no window\."), None),
    (re.compile(r"The window starts at ([^.]+)\."), r"from \1 to now"),
    (re.compile(r"The window ends at ([^.]+)\."), r"up to \1"),
    (re.compile(r"The window is (the last [^.]+)\."), r"in \1"),
    (re.compile(r"The window is (\d[^.]*) to ([^.]+)\."), r"from \1 to \2"),
    (re.compile(r"The window holds the records older than (\d+ days?)\."), r"older than \1"),
)
_ALL_TIME_RE = re.compile(r"\b(?:over|for|of|across|in|from)\s+all\s+time\b", re.IGNORECASE)
_ANY_AGE_RE = re.compile(r"\bat\s+any\s+age\b", re.IGNORECASE)
# The end of one clause. A console link holds no space, so no split cuts it.
_CLAUSE_RE = re.compile(r"(?<=[.,;:!?])(?=\s)|(?=\s(?:and|but|while)\s)")
_LIST_WORD_RE = re.compile(r"\blists?\b", re.IGNORECASE)
_COUNT_RE = re.compile(r"(?<![\w.,-])\d+(?:,\d{3})*(?![\w-]|[.,]\d)")


def _window_words(sentence: str) -> str | None:
    """The words of a window sentence for the answer, or None for a read with no limit."""
    for pattern, words in _WINDOW_FORMS:
        m = pattern.match(sentence)
        if m is not None:
            return None if words is None else m.expand(words)
    return None


def list_windows(tool_evidence: Iterable[Mapping[str, Any]]) -> dict[str, str | None]:
    """The window words of each console link of the list reads of the turn."""
    found: dict[str, str | None] = {}
    for item in tool_evidence:
        if item.get("tool") != LIST_TOOL:
            continue
        href = _list_href(item.get("result"))
        value = _read_value(item.get("result"))
        window = value.get("window") if isinstance(value, Mapping) else None
        if href is not None and isinstance(window, str):
            found.setdefault(href, _window_words(window))
    return found


def _list_totals(tool_evidence: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """The total of each console link, or nothing when a list read of the turn has no limit.

    The words "at any age" can speak of a read with no limit, also of one with
    no link. No text says which read, so the words of the model then stay.
    """
    found: dict[str, int] = {}
    for item in tool_evidence:
        value = _read_value(item.get("result")) if item.get("tool") == LIST_TOOL else None
        if not isinstance(value, Mapping) or not isinstance(value.get("window"), str):
            continue
        if _window_words(value["window"]) is None:
            return {}
        href = _list_href(value)
        total = value.get("total")
        if href is not None and isinstance(total, int):
            found.setdefault(href, total)
    return found


def _any_age(line: str, words: str, totals: set[int]) -> str:
    """``line`` with the window in each clause that states no count but the total of its list."""

    def of_the_list(clause: str) -> bool:
        said = _MD_LINK_RE.sub(r"\1", clause)
        names_list = said != clause or _LIST_WORD_RE.search(said) is not None
        counts = {int(n.replace(",", "")) for n in _COUNT_RE.findall(said)}
        return names_list and bool(counts) and counts <= totals

    return "".join(
        _ANY_AGE_RE.sub(words, clause) if of_the_list(clause) else clause
        for clause in _CLAUSE_RE.split(line)
    )


def _all_time(text: str, windows: Mapping[str, str | None], totals: Mapping[str, int]) -> str:
    """Each "over all time" or "at any age" of a linked read of a shorter window, replaced."""
    if not windows or not (_ALL_TIME_RE.search(text) or _ANY_AGE_RE.search(text)):
        return text
    lines: list[str] = []
    for line in text.split("\n"):
        linked = {h for _w, h in _MD_LINK_RE.findall(line) if h in windows}
        tied = {windows[h] for h in linked}
        words = next(iter(tied)) if len(tied) == 1 else None
        if words is not None:
            words = words.replace("\\", "")
            counts = {totals[h] for h in linked if h in totals}
            lines.append(_any_age(_ALL_TIME_RE.sub(words, line), words, counts))
        else:
            lines.append(line)
    return "\n".join(lines)


def console_hrefs(tool_evidence: Iterable[Mapping[str, Any]]) -> list[str]:
    """The console links that the list reads of the turn returned, in order, once each."""
    found: list[str] = []
    for item in tool_evidence:
        if item.get("tool") != LIST_TOOL:
            continue
        href = _list_href(item.get("result"))
        if href is not None and href not in found:
            found.append(href)
    return found


def _page_words(path: str) -> str:
    """The name of the page of a console path, for a cut path that names no link."""
    return f"the {CONSOLE_PAGES.get(path.split('?', 1)[0], 'console')} page"


def _link(href: str) -> str:
    # The words of the link stand inside a sentence of the model: "The full
    # list is at the Needs you page with this filter." The label "Open Needs
    # you with this filter" read as a button in the sentence (recheck of
    # round 2, WALK-22).
    page = CONSOLE_PAGES.get(href.split("?", 1)[0])
    words = f"the {page} page with this filter" if page else "the list with this filter"
    return f"[{words}]({href})"


def _resolve_path(path: str, hrefs: Sequence[str]) -> str | None:
    """The console link that ``path`` names, or None.

    A whole path must equal a link. A cut path matches the one link that
    starts with the part before the cut and ends with the part after it.
    """
    parts = re.split(_CUT, path)
    if len(parts) == 1:
        return path if path in hrefs else None
    head, tail = parts[0], parts[-1]
    found = [h for h in hrefs if h.startswith(head) and h.endswith(tail) and len(h) > len(head)]
    return found[0] if len(found) == 1 else None


def _complete_id(cut: str, known: str) -> str | None:
    """The one full id in ``known`` that starts with ``cut``, or None."""
    pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(cut)}[A-Za-z0-9_\-]+")
    found = set(pattern.findall(known))
    return found.pop() if len(found) == 1 else None


def _id_shaped(token: str) -> bool:
    """Whether a token has the form of a store id: a ULID, a hash or a grid document id start."""
    digit = any(c.isdigit() for c in token)
    letter = any(c.isalpha() for c in token)
    mixed = any(c.isupper() for c in token) and any(c.islower() for c in token)
    if (_ULID_RE.fullmatch(token) or _HEX_RE.fullmatch(token)) and digit and letter:
        return True
    return bool(_GRID_ID_RE.fullmatch(token)) and digit and mixed


def _whole_in(token: str, known: str) -> bool:
    """Whether ``known`` holds ``token`` as a whole token."""
    whole = re.compile(rf"(?<![A-Za-z0-9_\-]){re.escape(token)}(?![A-Za-z0-9_\-])")
    return whole.search(known) is not None


def _cut_id(token: str, known: str) -> str | None:
    """The text for a token before an ellipsis, or None to leave the token and its ellipsis.

    A token with no form of a store id is None: a port, an event id, a host
    name, a time or a CVE keeps its value, and the ellipsis becomes a stop
    or a comma. A store id that ``known`` holds whole keeps its value with no
    ellipsis: "8443..." never becomes "84431". A cut store id takes the one
    full form of ``known``, or leaves the answer.
    """
    if not _id_shaped(token):
        return None
    if _whole_in(token, known):
        return token
    return _complete_id(token, known) or ""


class _Pass:
    """One pass over one stretch of the answer outside fenced code."""

    def __init__(self, hrefs: Sequence[str], known: str) -> None:
        self.hrefs = hrefs
        self.known = known

    def paths(self, text: str) -> str:
        def md_link(m: re.Match[str]) -> str:
            # The words of a link can hold a cut id too: "[01KX…](/investigation/...)".
            label = self.cut_ids(m.group(1), protect=False).strip() or "the record"
            target = m.group(2)
            if not re.search(_CUT, target):
                return f"[{label}]({target})"
            href = _resolve_path(target, self.hrefs)
            return f"[{label}]({href})" if href else label

        def code(m: re.Match[str]) -> str:
            inner = m.group(1).strip()
            if _PATH_RE.fullmatch(inner):
                href = _resolve_path(inner, self.hrefs)
                if href:
                    return _link(href)
                if re.search(_CUT, inner):
                    return _page_words(inner)
                return m.group(0)
            cut = re.fullmatch(rf"([A-Za-z0-9][A-Za-z0-9_:\-]{{3,}}){_CUT}", inner)
            if cut:
                full = _cut_id(cut.group(1), self.known)
                if full is not None:
                    return f"`{full}`" if full else ""
            if re.search(_CUT, inner):
                # A cut quote in a code span: the ellipsis leaves it, and the
                # text of the quote stays (round 2 dogfood, chat-C13).
                kept = re.sub(rf"\s*{_CUT}\s*", " ", inner).strip()
                return f"`{kept}`" if kept else ""
            return m.group(0)

        def bare(m: re.Match[str]) -> str:
            raw = m.group(0)
            # A full stop after the path ends the sentence, and an ellipsis
            # at the end cuts the path.
            cut_end = re.search(rf"{_CUT}$", raw) is not None
            path = raw if cut_end else raw.rstrip(".,;:")
            rest = raw[len(path) :]
            href = _resolve_path(path, self.hrefs)
            if href:
                return _link(href) + rest
            if re.search(_CUT, path):
                return _page_words(path) + rest
            return raw

        out = _MD_LINK_RE.sub(md_link, text)
        out = _sub_outside_links(_CODE_RE, code, out)
        return _sub_outside_code(_PATH_RE, bare, out)

    def cut_ids(self, text: str, *, protect: bool = True) -> str:
        """``text`` with each cut id in its full form, or with no cut id."""

        def one(m: re.Match[str]) -> str:
            found = _cut_id(m.group(1), self.known)
            return m.group(0) if found is None else found

        if not protect:
            return _CUT_ID_RE.sub(one, text)
        return _sub_outside_code(_CUT_ID_RE, one, text)


def _split_code(text: str) -> list[tuple[bool, str]]:
    """``text`` as stretches, each with True for an inline code span, a link or a URL."""
    out: list[tuple[bool, str]] = []
    last = 0
    for m in re.finditer(rf"{_CODE_RE.pattern}|{_MD_LINK_RE.pattern}|{_URL_RE.pattern}", text):
        out.append((False, text[last : m.start()]))
        out.append((True, m.group(0)))
        last = m.end()
    out.append((False, text[last:]))
    return out


def _sub_outside_code(pattern: re.Pattern[str], repl: Any, text: str) -> str:
    return "".join(s if kept else pattern.sub(repl, s) for kept, s in _split_code(text))


def _sub_outside_links(pattern: re.Pattern[str], repl: Any, text: str) -> str:
    out: list[str] = []
    last = 0
    for m in _MD_LINK_RE.finditer(text):
        out.append(pattern.sub(repl, text[last : m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(pattern.sub(repl, text[last:]))
    return "".join(out)


def _sentence_case(rest: str) -> str:
    """``rest`` with a capital first letter when it starts with a plain lowercase word."""
    m = re.match(r"([*_]*)([a-z][a-z']*)(?=[\s,.;:!?*_]|$)", rest)
    if not m:
        return rest
    word = m.group(2)
    return m.group(1) + word[0].upper() + word[1:] + rest[m.end() :]


def _dashes_in_line(line: str) -> str:
    """The dashes of one line: a comma pair for a short aside, else a sentence break."""
    found = list(_DASH_RE.finditer(line))
    if not found:
        return line
    if len(found) == 2:
        between = line[found[0].end() : found[1].start()]
        after = line[found[1].end() :]
        if (
            between.strip()
            and len(between) <= _ASIDE_MAX
            and not re.search(r"[.!?]", between)
            and after[:1].islower()
        ):
            return f"{line[: found[0].start()]}, {between}, {after}"
    out = ""
    last = 0
    for m in found:
        out += line[last : m.start()]
        last = m.end()
        if not line[last:].strip():
            # A dash at the end of the line closes nothing.
            return out.rstrip()
        if not out.strip():
            # A dash at the start of the line opens nothing.
            continue
        out = out.rstrip()
        out += " " if out[-1:] in ".!?:;" else ". "
        # The capital changes one letter, so the later matches keep their place.
        line = line[:last] + _sentence_case(line[last:])
    return out + line[last:]


def _ellipses(text: str) -> str:
    def one(m: re.Match[str]) -> str:
        after = text[m.end() : m.end() + 2]
        gap = "" if not after[:1].isalnum() else " "
        if not after.strip() or after[:1] == "\n":
            return "."
        if after.lstrip()[:1].isupper():
            return "." + gap
        return "," + gap

    return _ELLIPSIS_RE.sub(one, text)


def _range(m: re.Match[str]) -> str:
    """ "to" for an en dash between two words, or an ellipsis between two numbers."""
    if m.group(0) == EN_DASH:
        return " to "
    left = re.search(r"\w+$", m.string[: m.start()])
    right = re.match(r"\w+", m.string[m.end() :])
    numbers = all(t is not None and any(c.isdigit() for c in t.group(0)) for t in (left, right))
    return " to " if numbers else m.group(0)


def _bold(line: str) -> str:
    """One line with no bold marker that closes nothing."""
    marks = [m.start() for m in re.finditer(r"\*\*", line)]
    if len(marks) % 2 == 0:
        return line
    first = marks[0]
    before = line[first - 1 : first] if first else ""
    after = line[first + 2 : first + 3]
    closer = bool(before.strip()) and (not after or not after.isalnum())
    at = first if closer else marks[-1]
    return line[:at] + line[at + 2 :]


def _contraction(m: re.Match[str]) -> str:
    word = m.group(1)
    full = _CONTRACTIONS[word.lower().replace(_APOSTROPHE, "'")]
    return full[0].upper() + full[1:] if word[0].isupper() else full


def _words(text: str) -> str:
    """One stretch of prose: the dashes, the ellipses, the page name and the contractions."""
    out = _RANGE_RE.sub(_range, text)
    out = _DASH_ITEM_RE.sub(r"\1- ", out)
    out = "\n".join(_dashes_in_line(line) for line in out.split("\n"))
    out = _ellipses(out)
    out = _NEEDS_YOU_RE.sub("Needs you", out)
    return _CONTRACTION_RE.sub(_contraction, out)


def _plain(text: str, run: _Pass) -> str:
    """One stretch of the answer outside fenced code."""
    text = run.paths(text)
    text = run.cut_ids(text)
    pieces: list[str] = []
    for kept, part in _split_code(text):
        pieces.append(part if kept else _words(part))
    text = "".join(pieces)
    text = "\n".join(_bold(line) for line in text.split("\n"))
    # A removed cut id leaves two spaces or a space before a mark. A mark
    # with a letter or a digit right after it is part of a name: "Query to
    # .cloud TLD" is a rule name, and "to.cloud" matched no rule (round 2
    # dogfood, chat-C5). Code spans keep their text.
    return "".join(part if kept else _spaces(part) for kept, part in _split_code(text))


def _spaces(text: str) -> str:
    """One stretch outside code with no double space and no space before a mark."""
    text = re.sub(r"(?<=\S) {2,}(?=\S)", " ", text)
    return re.sub(r" +([,.;:!?])(?![^\W_])", r"\1", text)


def console_prose(
    answer: str,
    tool_evidence: Iterable[Mapping[str, Any]] = (),
    *,
    seed: str = "",
) -> str:
    """``answer`` in the console form: no dash, no ellipsis, no cut id and links that work.

    ``tool_evidence`` is the ``[{tool, result}]`` list of the turn. Its console
    links and its ids complete a cut path and a cut id, and so does ``seed``,
    the context of the turn. An answer that holds no rule break comes back
    unchanged.
    """
    if not answer:
        return answer
    evidence = list(tool_evidence)
    known = "\n".join([seed, *(str(item.get("result") or "") for item in evidence)])
    run = _Pass(console_hrefs(evidence), known)
    windows, totals = list_windows(evidence), _list_totals(evidence)
    out: list[str] = []
    last = 0
    for m in _FENCE_RE.finditer(answer):
        out.append(_page_names(_all_time(_plain(answer[last : m.start()], run), windows, totals)))
        out.append(m.group(0))
        last = m.end()
    out.append(_page_names(_all_time(_plain(answer[last:], run), windows, totals)))
    text = "".join(out)
    return text.strip() or answer.strip()


__all__ = ["CONSOLE_PAGES", "PAGE_ROUTES", "console_hrefs", "console_prose", "list_windows"]
