"""The reason of a verdict in one sentence, for a list row (decision P-08).

A row states one reason, and the page wraps it. No text is cut. The reason of
an investigation is a whole sentence of its report: the first sentence of the
reason, else the first sentence of the summary. The first of the two with at
most :data:`MAX_CHARS` characters stands. When both are longer, the first
sentence of the reason stands whole, so a reason of a report can pass the
limit. No later sentence stands in, because no pattern can tell a fact from a
sentence about the verdict or a step. The open row keeps the full reason.

A template took the place of a sentence of more than 72 characters, and it
counted the citations: "The verdict cites 3 lookups." The picture review of
1.7.0-rc1 found that such a sentence does not say why. A report stores no
field for who did what to whom: only its sentences say it. So a template
stands only for a report with no usable sentence and for the sentence of a
gate, and it states the activity (:func:`activity_sentence`).

The function is pure: it reads no store and no grid. The rows of Needs you and
the rows of Alerts use the same function, so one investigation has one short
reason.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from soc_ai.sentence_end import (
    NUMBERED,
    SENTENCE_GAP,
    ends_a_sentence,
    is_closed,
)

# The longest text that code builds for a row: the reason of a lead and of a campaign, and
# the activity. An open question above it, and a first sentence above it, gives way to the
# next text of the report.
MAX_CHARS = 160

ReasonLabel = Literal["why", "open"]


@dataclass(frozen=True)
class ReasonShort:
    """The reason, and the label in front of it: "Why:" or "Open:"."""

    text: str
    label: ReasonLabel = "why"


# A sentence of one or two words ("Reopened.", "1.") states no reason.
_MIN_WORDS = 3
_ELLIPSIS = re.compile(r"\.\.|\u2026")
_END = re.compile(r"[.!?][\"'\u201d\u2019)]*$")
_OPEN_END = re.compile(r"[:;,(\[-]$")


def _whole(text: str) -> str | None:
    """``text`` with its end mark when it is a whole sentence, else None."""
    if len(text.split()) < _MIN_WORDS or _ELLIPSIS.search(text):
        return None
    if not is_closed(text):
        return None
    if not _END.search(text):
        if _OPEN_END.search(text):
            return None
        text = f"{text}."
    return text


def _plain(text: str | None) -> str:
    """The plain text of ``hunt_words.lead_sentence``, before its split."""
    from soc_ai.hunting.hunt_words import (  # noqa: PLC0415 - light, lazy
        _BULLET,
        _HEADING_LINE,
        plain_marks,
    )

    body = _HEADING_LINE.sub("", text or "")
    return " ".join(_BULLET.sub("", plain_marks(body if body.strip() else text or "")).split())


def first_sentence(text: str | None, *, complete: bool = False) -> str | None:
    """The first sentence of ``text`` when it is whole, else None.

    The stored headline of an older release can end at the stop of an
    abbreviation, because the recorder split at each full stop and space. So a
    text that ends at such a stop counts as cut. ``complete`` states that
    ``text`` is a whole stored text, and its end is then the end of a sentence.
    """
    plain = _plain(text)
    if NUMBERED.match(plain):
        return None
    for gap in SENTENCE_GAP.finditer(plain):
        if ends_a_sentence(plain[: gap.start()], plain[gap.end() :]):
            return _whole(plain[: gap.start()])
    return _whole(plain) if complete or ends_a_sentence(plain, "") else None


def first_that_fits(*texts: str) -> str:
    """The first of ``texts`` in the limit, else the last one."""
    return next((text for text in texts if len(text) <= MAX_CHARS), texts[-1])


def activity_sentence(run: Any) -> str | None:
    """Which rule fired on which machines, from the columns of an investigation.

    The row of a report with no usable sentence states it. The investigation of a
    hunt finding has no rule, so its sentence names the machines alone, or the
    title of the finding when the columns name no machine. A rule name or a title
    that is too long for the limit stays on line 1 of the row, and the sentence
    names the machines alone. A host name that is too long gives way to the
    address, and then the sentence names no machine. None when the columns name nothing.
    """
    rule = " ".join((getattr(run, "rule_name", None) or "").split())
    source, target = getattr(run, "src_ip", None), getattr(run, "dest_ip", None)
    address = source or target
    machine = getattr(run, "host_name", None) or address
    if getattr(run, "kind", None) == "hunt":
        if source and target:
            return first_that_fits(
                f"The hunt found activity from {source} to {target}.",
                "The hunt reported a finding.",
            )
        if machine:
            return first_that_fits(
                f"The hunt found activity on {machine}.",
                f"The hunt found activity on {address or 'a host'}.",
                "The hunt reported a finding.",
            )
        titled = f'The hunt reported the finding "{rule}".'
        return first_that_fits(titled, "The hunt reported a finding.") if rule else None
    if not rule:
        return None
    where, shorter = "", ["An alert fired."]
    if source and target:
        where = f" on traffic from {source} to {target}"
    elif machine:
        where = f" on {machine}"
        if address and address != machine:
            shorter.insert(0, f"An alert fired on {address}.")
    return first_that_fits(f"The rule {rule} fired{where}.", f"An alert fired{where}.", *shorter)


# The words of the impact chip (CHIP_IMPACT in frontend/src/lib/tooltips.ts).
_IMPACT_WORDS = {
    "succeeded": "The attack succeeded.",
    "attempted": "The attack was attempted.",
    "unknown": "The impact is unknown.",
    "none": "The attack had no impact.",
}
_NO_SENTENCE = "The report gives no reason in a whole sentence."


def set_by_a_person(report: Any) -> bool:
    """Whether the newest verdict on record is of a person, so the reason is too."""
    from soc_ai.store.investigations import ANALYST_RESOLUTIONS  # noqa: PLC0415 - lazy

    resolution = report.get("resolution") if isinstance(report, Mapping) else None
    return isinstance(resolution, Mapping) and resolution.get("resolved_via") in ANALYST_RESOLUTIONS


def _summary_sentence(report: Mapping[str, Any]) -> str | None:
    """The first sentence of the stored summary, or None.

    None after a verdict of a person: the summary of the model can contradict it.
    """
    from soc_ai.agent.narrative_grounding import is_no_reason_left  # noqa: PLC0415 - heavy
    from soc_ai.secret_scrub import scrub_secrets  # noqa: PLC0415 - lazy

    summary = report.get("summary")
    if not isinstance(summary, str) or set_by_a_person(report) or is_no_reason_left(summary):
        return None
    sentence = first_sentence(summary, complete=True)
    return scrub_secrets(sentence) if sentence else None


# The two headlines of ``_timeline.list_headline`` for a verdict that a person set
# with no reason. The first one repeats a sentence that soc-ai wrote before.
_BEFORE_A_PERSON = re.compile(
    r"Before (?P<name>.+?) set the verdict, soc-ai wrote: (?P<said>.+)", re.DOTALL
)
_LOWERED_ENDS = (
    ", but the evidence does not settle the verdict.",
    ", but the evidence settles no verdict.",
)
_NO_REASON_OF_A_PERSON = re.compile(r"(?P<name>.+) set the verdict and gave no reason\.")


def _fit(activity: str, ends: Sequence[str]) -> str:
    """``activity`` with the first of ``ends`` that keeps it in the limit, else alone.

    A long rule name takes a shorter end: the row also states the verdict.
    """
    return first_that_fits(*(f"{activity}{end}" for end in ends), f"{activity}.")


def _missing_evidence(report: Mapping[str, Any]) -> list[str]:
    """The evidence that a gate found missing, as the report states it."""
    change = report.get("verdict_change")
    missing = change.get("missing") if isinstance(change, Mapping) else None
    return [str(m).strip() for m in missing] if isinstance(missing, list) else []


class MissingEvidence(str):
    """An entry of the open questions that a gate wrote, and that is no question.

    The gate events of an older release hold it, and the report does not.
    """

    __slots__ = ()


def _first_question(questions: Sequence[str], report: Mapping[str, Any]) -> str | None:
    """The first question that the model asked, or None.

    The open questions of an investigation start with the evidence that a gate
    found missing: "A blocklist or MISP entry that matches an indicator." It is
    no question, so the open row alone states it.
    """
    from soc_ai.hunting.hunt_words import plain_marks  # noqa: PLC0415 - light, lazy

    missing = _missing_evidence(report)
    for asked in questions:
        text = (asked or "").strip()
        if text and not isinstance(asked, MissingEvidence) and not any(text in m for m in missing):
            return _whole(" ".join(plain_marks(text).split()))
    return None


def _is_of_a_gate(sentence: str, report: Mapping[str, Any]) -> bool:
    """Whether ``sentence`` is what soc-ai wrote when a gate lowered the verdict.

    It is the general sentence (``gates._NOT_SUPPORTED``) or the reason of the
    gate: "The alert comes from a decoy." It names no activity of a machine.
    """
    from soc_ai.agent.gates import _NOT_SUPPORTED  # noqa: PLC0415 - heavy

    change = report.get("verdict_change")
    reason = str(change.get("reason") or "") if isinstance(change, Mapping) else ""
    return sentence == _NOT_SUPPORTED or bool(reason and reason.startswith(sentence))


def _of_a_gate(reason: str, report: Mapping[str, Any], fallback: str | None) -> str | None:
    """The reason of a report whose verdict a gate or a person changed with no reason, or None.

    A sentence of a gate names no machine and no activity, so many rows stated
    the same words. ``fallback`` names them. The text of the model does not
    stand in, because it argues for the verdict that the gate refused. A person
    can have set the verdict after the gate, with no reason: the row then names
    the activity and that person. A headline that repeats a sentence of the model
    stands whole at each length.
    """
    activity = _whole((fallback or "").strip())
    if activity is None:
        return None
    activity = activity.removesuffix(".")
    if set_by_a_person(report):
        found = _BEFORE_A_PERSON.fullmatch(reason)
        silent = _NO_REASON_OF_A_PERSON.fullmatch(reason)
        if found and _is_of_a_gate(found["said"], report):
            silent = found
        if silent is None:
            return None
        set_by = f", and {silent['name']} set the verdict"
        return _fit(activity, (f"{set_by} with no reason.", f"{set_by}."))
    sentence = first_sentence(reason)
    if sentence is None or not _is_of_a_gate(sentence, report):
        return None
    return _fit(activity, _LOWERED_ENDS)


def reason_short(
    reason: str | None,
    *,
    verdict: str | None = None,
    report: Mapping[str, Any] | None = None,
    questions: Sequence[str] = (),
    fallback: str | None = None,
) -> ReasonShort:
    """The reason of one row in one whole sentence.

    ``reason`` is the text that the row can show in full: the headline of the
    investigation (``_timeline.list_headline``). ``questions`` are its open
    questions, and only "needs more info" reads them. ``report`` is the stored
    report. ``fallback`` is a sentence that code writes from stored facts:
    :func:`activity_sentence` for an investigation, and the detail of an item
    with no report.

    The order: the first question that the model asked in "needs more info", the
    first sentence of the reason, then the first sentence of the summary. Each one
    stands when it has at most :data:`MAX_CHARS` characters. When none does, the
    first sentence of the report stands whole. ``fallback`` stands only for a report
    with no usable sentence, and for the sentence of a gate (:func:`_of_a_gate`).
    Then come the long question and the words of the impact. No text is cut. A note
    of a person stands at each length.
    """
    from soc_ai.triage_models import stored_impact  # noqa: PLC0415 - lazy

    stored = report or {}
    question = _first_question(questions, stored) if verdict == "needs_more_info" else None
    if question and len(question) <= MAX_CHARS:
        return ReasonShort(question, "open")
    if text := _of_a_gate((reason or "").strip(), stored, fallback):
        return ReasonShort(text)
    person = set_by_a_person(stored)
    first = first_sentence(reason, complete=person)
    if first and person:
        return ReasonShort(first)
    told = [text for text in (first, _summary_sentence(stored)) if text]
    if told:
        return ReasonShort(next((text for text in told if len(text) <= MAX_CHARS), told[0]))
    # Code writes the fallback, so it is whole with each abbreviation.
    if text := _whole((fallback or "").strip()):
        return ReasonShort(text)
    if question:
        return ReasonShort(question, "open")
    impact = stored_impact(dict(stored), verdict)
    return ReasonShort(_IMPACT_WORDS.get(impact or "", _NO_SENTENCE))
