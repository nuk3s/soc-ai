"""The words an analyst reads for one departure.

Every surface that shows a departure reads from here: the note on the result,
the summary stored on the observation, the CLI rendering, and the rewording of
rows an older build wrote. One home, because the second dogfood found the host
page showing ``novel connection_rate off x2782`` while the CLI showed a
sentence for the same row. Two renderings of one fact drift, and the one an
analyst reads is whichever screen they opened.

The module holds no query and no store. It imports the observation kind and
nothing else, so the evaluator can call it without importing the sweep that
calls the evaluator.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from soc_ai.hunting.weight import Kind
from soc_ai.hunting.window import DEFAULT_RECENT_HOURS

__all__ = [
    "LOCAL_TIME",
    "baseline_noun",
    "baseline_sentence",
    "estate_sentence",
    "local_hour",
    "noun",
    "novelty_reason",
    "peer_sentence",
    "phrase",
    "plural",
    "rate",
    "rate_phrase",
    "result_note",
    "reword_legacy_summary",
    "scope_sentence",
    "statistic_sentence",
    "times",
    "when",
]

# The noun an analyst would use for each profiled dimension. The dimension
# names are column names; a headline that says "novel peers_out: 10.0.0.5 x3"
# is the data model talking, and the second dogfood read it as noise.
_DIMENSION_NOUN: dict[str, str] = {
    "peers_out": "outbound peer",
    "dns_names": "DNS name",
    "served_ports": "served port",
    "consumed_ports": "outbound port",
    "process_names": "process",
    "process_parents": "parent/child process pair",
    "logon_users": "logon user",
    "connection_rate": "connection rate",
    "active_hours": "active hour",
}

_CELL_WORDS: dict[str, str] = {
    "work": "during working hours",
    "off": "during off-hours",
    "weekend": "at the weekend",
}


def noun(dimension: Any) -> str:
    key = str(dimension or "")
    return _DIMENSION_NOUN.get(key, key.replace("_", " ") or "value")


# The name of the baseline of one dimension, where it differs from the member
# noun. "no active hour baseline" reads as the baseline of one hour.
_BASELINE_NOUN: dict[str, str] = {
    "active_hours": "active hours",
}


def baseline_noun(dimension: Any) -> str:
    """The dimension as an operator names its baseline: "connection rate".

    The blind reason named the column. "no connection_rate profile has been
    built for this entity" reached the console as the data model talking.
    """
    key = str(dimension or "")
    return _BASELINE_NOUN.get(key, noun(key))


_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")

# The words for the zone of an hour whose zone the code cannot know. A row an
# older build stored holds a local hour and no zone, and the store keeps no
# history of ``so_timezone`` (owner decision 2026-11-24).
LOCAL_TIME = "in the local time of the analytic"


def local_hour(at: datetime, tz: str, *, weekday: bool = True) -> str:
    """The local hour of a baseline, with its zone: "Saturday 13:00 EST".

    The one form of the hour of the week and the hour of the day. The baseline
    keeps the local hour of ``tz``, so the label keeps it too and names the
    zone. A shadow hit read "Tuesday 03:00" beside "Busiest hours ... UTC" on
    the host page, and the lead page read "Tuesday 07:00" under "Times in UTC"
    (walk 2026-11-23, P2). A zone the store does not know reads as UTC, as the
    buckets do. ``weekday`` False gives the hour of the day: "13:00 EST".
    """
    try:
        zone = ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError):
        zone = ZoneInfo("UTC")
    local = (at if at.tzinfo is not None else at.replace(tzinfo=UTC)).astimezone(zone)
    clock = f"{local.hour:02d}:00 {local.tzname() or 'UTC'}"
    return f"{_WEEKDAYS[local.weekday()]} {clock}" if weekday else clock


def when(member: Any) -> str:
    """'during off-hours' for a rate cell, and the words for an hour of the day.

    An hour member is a local hour, and the member does not hold its zone. The
    words said "around 03:00 UTC" for 03:00 in New York. A caller that knows
    the zone states it with :func:`local_hour`.
    """
    key = str(member or "").strip().lower()
    if key in _CELL_WORDS:
        return _CELL_WORDS[key]
    try:
        return f"around {int(member):02d}:00 {LOCAL_TIME}"
    except (TypeError, ValueError):
        return f"around {member}"


def times(count: Any) -> str:
    try:
        n = int(count)
    except (TypeError, ValueError):
        return ""
    return "once" if n == 1 else f"{n} times"


def plural(count: Any, word: str) -> str:
    """'1 day' or '13 days'. The store writes ``day(s)``, which nobody says."""
    try:
        n = int(count)
    except (TypeError, ValueError):
        n = 0
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def baseline_sentence(baseline_size: Any, support_days: Any) -> str:
    """What the entity's own history holds behind this departure.

    A departure is unreadable without it. "445 is new on this switch" means one
    thing when the switch has served one port for thirty days and another when
    it has served two hundred for three.
    """
    return (
        f"The baseline holds {plural(baseline_size, 'value')} over {plural(support_days, 'day')}."
    )


def rate(value: Any) -> str:
    """A rate an analyst reads: 2446, or 0.5 when the fraction matters."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    return f"{number:.0f}" if abs(number - round(number)) < 0.05 else f"{number:.1f}"


def rate_phrase(
    dimension: Any,
    member: Any,
    *,
    value: Any,
    median: Any,
    ratio: Any,
    count: Any = 0,
    at: str | None = None,
    hours: Any = 0,
) -> str:
    """A rate departure, stated as numbers.

    The sentence said "far above this host's own median" for a 13 % move, and
    it named a median the profile panel disagreed with. "Far" is a judgement
    the reader should make, so the sentence gives them the rate, the median and
    the multiple and makes no claim of its own.

    A row written before the numbers travelled with the departure has only the
    count. It reads as the rate alone, which is what it is.

    ``at`` names the local hour of the week of the furthest hour with its
    zone, for a departure the hourly test found. See :func:`local_hour`. The
    sentence then names the expected count of that hour and how many hours
    the departure lasted.
    """
    measured = rate(value if value is not None else count)
    if at:
        text = (
            f"The {noun(dimension)} on {at} is {measured} per hour. "
            f"The baseline expects {rate(median if median is not None else 0)} per hour "
            "at that hour of the week"
        )
        if ratio is not None:
            number = float(ratio)
            text += (
                f". That is {number:.1f} times the expected rate"
                if number >= 1
                else (f". That is {number:.2f} of the expected rate")
            )
        try:
            lasted = int(hours)
        except (TypeError, ValueError):
            lasted = 0
        if lasted > 0:
            text += f". The departure lasted {plural(lasted, 'hour')}"
        return text
    head = f"The {noun(dimension)} {when(member)} is {measured} per hour"
    if median is None or ratio is None:
        return head
    return (
        f"{head}. The median is {rate(median)} per hour. "
        f"That is {float(ratio):.1f} times the median"
    )


def phrase(kind: Kind, departure: Any, *, window_hours: int = DEFAULT_RECENT_HOURS) -> str:
    """Say what actually departed, in words an analyst would use.

    Rendering every departure as "novel X" was wrong for the rate tests: a
    connection rate that collapsed was printed as "novel connection_rate: off",
    which reads as a new thing appearing rather than an existing one stopping.
    The hour-of-day tests name the hour, not the "cell" the baseline is kept in.

    A new value states its events in the window the sweep read. It
    said "The sweep saw it 2 times" beside a chip that said "seen 19 times",
    and the two counted different things. ``window_hours`` is the window the
    caller read; the default is the one the sweep defaults to.

    No trailing stop. The caller adds the baseline sentence after it.
    """
    dimension = getattr(departure, "dimension", "")
    member = getattr(departure, "member", "")
    count = getattr(departure, "observed_count", 0)
    if kind is Kind.OFF_HOURS:
        # The evaluator labels the local hour with its zone: "03:00 EST".
        at = getattr(departure, "peak_label", None)
        return (
            f"active {f'around {at}' if at else when(member)}. "
            f"This host is not normally active then. The sweep counted {count} events"
        )
    if kind in (Kind.ABOVE_BASELINE, Kind.BELOW_BASELINE):
        text = rate_phrase(
            dimension,
            member,
            value=getattr(departure, "observed_value", None),
            median=getattr(departure, "baseline_median", None),
            ratio=getattr(departure, "ratio", None),
            count=count,
            at=getattr(departure, "peak_label", None),
            hours=getattr(departure, "run_hours", 0),
        )
        # A host the recent read did not see at all is scored as zero in
        # every covered cell. That reads the same as a measured zero, and
        # the two mean different things: say which one this is.
        observed = getattr(departure, "observed", None)
        if isinstance(observed, dict) and observed.get("silent"):
            text += ". The sweep did not see the host in the window"
        return text
    try:
        events = int(count)
    except (TypeError, ValueError):
        events = 0
    text = f"new {noun(dimension)} for this host: {member}"
    if events > 0:
        text += f". {plural(events, 'event')} in the last {int(window_hours)} h"
    measured = getattr(departure, "estate_measured", None)
    if measured is not None:
        text += f". {estate_sentence(getattr(departure, 'estate_hosts', 0), measured)}"
    peers = getattr(departure, "peer_count", None)
    if peers is not None:
        holders = getattr(departure, "peer_holders", 0)
        text += f". {peer_sentence(holders, peers, getattr(departure, 'peer_role', None))}"
    return text


# The noun of a new value, by the start of its kind. A rate and an hour of the day
# are no new value.
_NEW_VALUE_DIMENSIONS = frozenset(_DIMENSION_NOUN) - {"connection_rate", "active_hours"}


def novelty_reason(observation: Any, limit: int) -> str | None:
    """A new value of one host and how many hosts hold it, from the stored fields.

    "New outbound port for this host: 4443. None of the 107 profiled hosts holds
    it." The count is there when the observation stores that statistic and the
    text has at most ``limit`` characters. A value that is too long leaves the
    sentence: "New DNS name for this host." None for another observation, and
    for one of an older build that stores no fields.
    """
    evidence = getattr(observation, "evidence_json", None)
    block = evidence.get("baseline") if isinstance(evidence, dict) else None
    kind = str(getattr(observation, "kind", "") or "")
    if not isinstance(block, dict) or not (
        kind.startswith("novel_") or kind == Kind.RARE_FOR_PEERS.value
    ):
        return None
    dimension, member = (
        str(block.get("dimension") or ""),
        " ".join(str(block.get("member") or "").split()),
    )
    if dimension not in _NEW_VALUE_DIMENSIONS or not member:
        return None
    head = f"New {noun(dimension)} for this host: {member}."
    if len(head) > limit:
        return f"New {noun(dimension)} for this host."
    held = {"estate_hosts": estate_sentence, "peer_share": _peer_share}.get(
        str(getattr(observation, "statistic", None) or "")
    )
    value, of = observation.statistic_value, observation.baseline_value
    if held is None or value is None or of is None:
        return head
    both = f"{head} {held(value, of)}."
    return both if len(both) <= limit else head


def _peer_share(holders: Any, peers: Any) -> str:
    return peer_sentence(holders, peers, None)


def peer_sentence(holders: Any, peers: Any, role: Any) -> str:
    """How many peers in the role hold a member, without a trailing stop."""
    try:
        held, of = int(holders or 0), int(peers or 0)
    except (TypeError, ValueError):
        return ""
    group = f"{role} peers" if role else "peers"
    if held == 0:
        return f"None of the {of} {group} holds it"
    verb = "holds" if held == 1 else "hold"
    return f"{held} of the {of} {group} {verb} it"


def estate_sentence(holders: Any, measured: Any) -> str:
    """How many profiled hosts hold a member, without a trailing stop."""
    try:
        held, of = int(holders or 0), int(measured or 0)
    except (TypeError, ValueError):
        return ""
    if held == 0:
        return f"None of the {plural(of, 'profiled host')} holds it"
    verb = "holds" if held == 1 else "hold"
    return f"{held} of {plural(of, 'profiled host')} {verb} it"


def scope_sentence(dimension: Any, member: Any, *, hosts: int, holders: Any) -> str:
    """One member that several hosts gained in one sweep, without a trailing stop."""
    text = f"{plural(hosts, 'host')} gained the {noun(dimension)} {member} in one sweep"
    if holders is not None:
        text += f". {plural(int(holders), 'host')} held it before"
    return text


def _number(value: Any) -> str:
    """A statistic as a reader reads it: 7.4, 12, or 0.25."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if abs(number - round(number)) < 0.005:
        return f"{number:.0f}"
    return f"{number:.2f}" if abs(number) < 1 else f"{number:.1f}"


def statistic_sentence(statistic: Any, value: Any, baseline: Any) -> str:
    """The statistic an observation stores, in one or two sentences.

    Empty when the row stores no statistic. A row written before the
    statistic travelled with the observation says nothing it does not hold.
    The console formats the same names in ``lib/statistics.ts``.
    """
    name = str(statistic or "")
    if not name or value is None:
        return ""
    v = _number(value)
    b = _number(baseline) if baseline is not None else None
    if name == "documents":
        if b is None:
            return f"{plural(value, 'event')} matched."
        return (
            f"{plural(value, 'event')} in the recent window. "
            f"The set it is new to holds {plural(baseline, 'value')}."
        )
    if name == "hour_documents":
        return f"{plural(value, 'event')} in an hour with no activity in the baseline."
    if name == "robust_z":
        return f"A robust z of {v} against a median of {b} per hour."
    if name == "residual_z":
        return f"A residual z of {v} against an expected {b} per hour for that hour of the week."
    if name == "estate_hosts":
        held = int(float(value))
        verb = "holds" if held == 1 else "hold"
        return f"{held} of {plural(baseline, 'profiled host')} {verb} this value."
    if name == "peer_share":
        held = int(float(value))
        verb = "holds" if held == 1 else "hold"
        return f"{held} of {plural(baseline, 'peer')} in the role {verb} this value."
    if name == "hosts_departing":
        text = f"{plural(value, 'host')} gained this value in one sweep."
        return text + (f" {plural(baseline, 'host')} held it before." if b is not None else "")
    if name == "plane_documents":
        text = f"{plural(value, 'event')} from the log source in the hours it stopped."
        return text + (f" The baseline expects {b} in those hours." if b is not None else "")
    if name == "chain_minutes":
        text = f"The attempt came {v} {'minute' if v == '1' else 'minutes'} after the session."
        if b is None:
            return text
        return f"{text} The host held {plural(baseline, 'learned outbound edge')}."
    return f"{name} {v}" + (f" against a baseline of {b}." if b is not None else ".")


def result_note(
    kind: Kind,
    departures: Any,
    *,
    baseline_size: Any,
    support_days: Any,
    window_hours: int = DEFAULT_RECENT_HOURS,
) -> str:
    """The note on one evaluated prior, in the same words as the summary.

    The note said "9 novel consumed_ports against a baseline of 15 over 30
    day(s)": the column name, the count and nothing an analyst could act on.
    """
    base = baseline_sentence(baseline_size, support_days)
    rows = list(departures or ())
    if not rows:
        return f"Nothing departed. {base}"
    lead = f"{phrase(kind, rows[0], window_hours=window_hours)}. "
    if len(rows) > 1:
        lead += f"{len(rows) - 1} more of the same type followed. "
    return lead + base


# Summaries are stored when an observation is recorded and refreshed only when
# it recurs, so rows written by an older build keep the data model's wording
# for days after the sentence changed. Read them through this on the way out.
_LEGACY_HOUR = re.compile(r"active at hour (\d+) — outside this entity's measured hours")
_LEGACY_ABOVE = re.compile(
    r"connection_rate in the (work|off|weekend) cell is far ABOVE its own median"
)
_LEGACY_BELOW = re.compile(
    r"connection_rate in the (work|off|weekend) cell has COLLAPSED against its own median"
)
_LEGACY_CELL = re.compile(r"connection rate around (work|off|weekend) (is far above|has collapsed)")
# The colon is optional: one build wrote "novel peers_out: 10.0.0.5 x3" and an
# earlier one wrote "novel connection_rate off x2782".
_LEGACY_NOVEL = re.compile(r"novel (\w+):? (\S+) x(\d+)")
_LEGACY_SEEN = re.compile(r"\s*\(seen (once|\d+ times?)\)")
_LEGACY_BASELINE = re.compile(r"\s*[—-]\s*against a baseline of (\d+) over (\d+)d")
# An older catalog build wrote "(1 documents)".
_LEGACY_ONE_DOCUMENTS = re.compile(r"\(1 documents\)")
# The count of a catalog row: "<title>: <scope> (3 documents)", then the end of
# the text or the quoted fields. An even older build wrote no title.
_CATALOG_COUNT = re.compile(r"^((?:\S+|.*?: .+?) \()(\d+) documents?(?=\)(?:\.?$|\. ))")
# The same count where the caller names no source. The scope is then one word,
# as a host, an address and most accounts are. The title of a hunt finding can
# have the same form, "Exfil: a large copy (3 documents)", and it can count
# files.
_UNSOURCED_CATALOG_COUNT = re.compile(r"^((?:.*?: )?\S+ \()(\d+) documents?(?=\)(?:\.?$|\. ))")
# The sources whose summary holds the words of another writer: the title of a
# hunt finding and the name of a rule. Their counts keep their word.
_OTHER_WRITERS = frozenset({"hunt", "alert"})
# The count sentences of the sweeps said "documents" before 2026-12-25: the
# window count of a new value, and the two counts of a log source that fell
# silent. The patterns name the whole sentence part, so that a text of another
# writer keeps its words where the caller names no source.
_LEGACY_DOCUMENT_COUNT = re.compile(
    r"(?:(?<=\. )(\d+) document(s?)(?= in the last \d+ h\b)"
    r"|\b(\d+) document(s?)"
    r"(?= in \d+ hours?\. The baseline expects | against an expected ))"
)
_LOWER_START = re.compile(r"^(active|new|connection rate)(?= )")
# The hour of a baseline is local (owner decision 2026-11-24). Two older forms
# do not say so. A rate sentence before 2026-11-19 named the hour of the week
# with no zone: "The connection rate on Tuesday 07:00 is 313 per hour". An
# off-hours sentence named every local hour UTC: "active around 03:00 UTC".
# Neither row stores the zone of the writer, and the store keeps no history of
# the setting, so the read names no zone for them. A new sentence names its
# zone, and neither pattern matches it.
_UNZONED_WEEK_HOUR = re.compile(
    r"^(The [\w ]+? on (?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday) \d{2}:00)"
    r"(?= is )"
)
_UTC_OFF_HOURS = re.compile(r"^([Aa]ctive around (\d{2}):00) UTC(?=[.,])")


def _legacy_novel(dimension: str, member: str, count: str) -> str:
    """One legacy "novel X" headline, in today's words for that dimension."""
    if dimension == "connection_rate":
        # The stored text holds the rate and nothing else. The median and the
        # multiple are not in it and are not invented here.
        return rate_phrase(dimension, member, value=count, median=None, ratio=None)
    if dimension == "active_hours":
        return (
            f"active {when(member)}. This host is not normally active then. "
            f"The sweep counted {count} events"
        )
    return f"new {noun(dimension)} for this host: {member}. The sweep saw it {times(count)}"


def _in_utc_hour(observed_at: datetime | None, hour: str) -> bool:
    """True when the stored event time falls in ``hour`` of the UTC day."""
    if observed_at is None:
        return False
    at = observed_at if observed_at.tzinfo is not None else observed_at.replace(tzinfo=UTC)
    return at.astimezone(UTC).hour == int(hour)


def _zone_words(text: str, observed_at: datetime | None) -> str:
    """An older sentence with its baseline hour on a stated clock.

    The off-hours row keeps the time of its newest document. When that time is
    in the stated hour of the UTC day, the label UTC was true and stays.
    """
    s = _UNZONED_WEEK_HOUR.sub(lambda m: f"{m.group(1)} {LOCAL_TIME}", text)
    return _UTC_OFF_HOURS.sub(
        lambda m: (
            m.group(0) if _in_utc_hour(observed_at, m.group(2)) else f"{m.group(1)} {LOCAL_TIME}"
        ),
        s,
    )


def reword_legacy_summary(
    text: str | None, *, observed_at: datetime | None = None, source: str | None = None
) -> str | None:
    """An observation summary in today's words, whichever build wrote it.

    ``observed_at`` is the event time the row stores. It tells whether an
    older off-hours sentence that says UTC is true. ``source`` is the source
    the row stores. With it, the count in a finding title or a rule name keeps
    its word, and a catalog scope can hold a space. The store keeps its row.
    """
    if not text:
        return text
    text = _zone_words(text, observed_at)
    s = _LEGACY_HOUR.sub(
        lambda m: f"active {when(m.group(1))}. This host is not normally active then",
        text,
    )
    s = _LEGACY_ABOVE.sub(
        lambda m: f"connection rate {when(m.group(1))} is far above this host's own median", s
    )
    s = _LEGACY_BELOW.sub(
        lambda m: f"connection rate {when(m.group(1))} is far below this host's own median",
        s,
    )
    s = _LEGACY_CELL.sub(lambda m: f"connection rate {when(m.group(1))} {m.group(2)}", s)
    s = _LEGACY_NOVEL.sub(
        lambda m: _legacy_novel(m.group(1), m.group(2), m.group(3)),
        s,
    )
    s = _LEGACY_SEEN.sub(lambda m: f". The sweep saw it {m.group(1)}", s)
    s = _LEGACY_BASELINE.sub(
        lambda m: f". {baseline_sentence(m.group(1), m.group(2))}",
        s,
    )
    if source not in _OTHER_WRITERS:
        # First, because a scope with a space and no source keeps its count word.
        s = _LEGACY_ONE_DOCUMENTS.sub("(1 document)", s)
        catalog = _CATALOG_COUNT if source else _UNSOURCED_CATALOG_COUNT
        s = catalog.sub(lambda m: f"{m.group(1)}{plural(m.group(2), 'event')}", s)
        s = _LEGACY_DOCUMENT_COUNT.sub(
            lambda m: f"{m.group(1) or m.group(3)} event{m.group(2) or m.group(4) or ''}", s
        )
    # The summary is the first sentence on the card, so it starts with a capital.
    # Only the words this module writes are raised: a summary that opens with an
    # entity name keeps that name as the grid holds it.
    return _LOWER_START.sub(lambda m: m.group(1).capitalize(), s)
