"""The one outcome of a hunt, and the words every surface prints for it.

The hunt list, the hunt page and the bell each read a hunt. The second dogfood
found a catalog run that could not reach the grid under the headline "No
threat observed" with a green "Complete" chip, and a free-text hunt whose
narrative said the answer "cannot be confirmed or ruled out" under the same
headline and a 0.75 confidence ring. A run that did not test its objective is
not a clean run, so this module names five outcomes and every surface reads
them from here:

* ``threat_found``: at least one finding claims a threat.
* ``no_threat``: the hunt tested its objective and found no threat.
* ``no_answer``: the hunt ran and could not test its objective. Every finding
  is a visibility gap, a part of the run failed, the first sentence of the
  narrative states the assessment "can't determine", or the hunt holds no
  observation finding and the narrative says that the answer can be neither
  confirmed nor ruled out.
* ``suspicious``: the hunt holds no threat finding and states a suspicion. The
  field ``assessment`` of the report reads ``suspicious``, or ``malicious``
  with no threat finding to show it (design 2026-11-24).
* ``could_not_run``: the hunt stopped (error, cancel or restart), or every
  finding is the record that a query failed.
* ``running``: the hunt has not ended.

A hunt investigates its subject findings as part of the hunt (2026-10-07,
:mod:`soc_ai.webui.hunt_findings`). Four outcomes come from that phase:

* ``investigating``: the hunt landed its report and the investigations of its
  findings run. The label counts them: "Investigating 2 of 3 findings".
* ``threats_confirmed``: at least one investigation of a finding reached the
  verdict true positive. The label counts them: "2 confirmed, 1 needs more
  info, of 3 threat findings".
* ``no_threat_confirmed``: the investigations reached verdicts, none is a
  true positive, and each threat finding is a false positive.
* ``not_confirmed``: the investigations reached verdicts and none is a true
  positive, but at least one threat finding has no false positive verdict: a
  needs more info or inconclusive verdict, a failed run, or no run. The label
  counts them: "Did not confirm a threat · 1 finding needs more info". The
  study of 2026-11-22 found such a hunt under "confirmed no threat" on the
  lead list, and an analyst reads that as a clean host.

A hunt whose investigations reached no verdict keeps the outcome its report
gives. So does a hunt with no subject finding, and a hunt from before the phase.

The lead store keeps its own four codes in :func:`soc_ai.hunting.findings.hunt_outcome`
because a lead settles on them. This module maps them to the public outcomes and
adds the narrative test, :func:`states_no_answer`. The lead store and the hunt
answers read that one test too, so a hunt that gave no answer closes no lead
and records no answer for a campaign (owner decision 2026-11-23).

The report field ``assessment`` states the answer of the model as one of four
values (:mod:`soc_ai.hunting.assessment`). The outcome reads it on read, after
every gate. A report with no valid field keeps the rules above, the text rule
included. A report with the field keeps the text rule too: with no threat
finding, a hunt gives no clean answer when the reading is ``suspicious`` or
``cannot_determine``, or when the text rule says so (owner decision
2026-11-24, :func:`answer_withheld`). A wrong match keeps a lead open and
closes none.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from soc_ai.hunting.assessment import (
    FAILED_QUERY,
    ONLY_GAPS,
    normalize_assessment,
    read_assessment,
)
from soc_ai.hunting.findings import (
    finding_category,
    hunt_outcome,
    plain_error,
    restate_failure,
)
from soc_ai.hunting.hunt_words import first_sentence, plain_marks, split_sentences

__all__ = [
    "DEGRADED_KEY",
    "DEGRADED_LABEL",
    "NO_REASONING_REASON",
    "OPEN_THREAT_OUTCOMES",
    "OUTCOMES",
    "OUTCOME_LABEL",
    "UNKNOWN_FAILURE",
    "FindingVerdicts",
    "answer_withheld",
    "bottom_line_undecided",
    "could_not_run_reason",
    "degraded_note",
    "degraded_reason",
    "failure_cause",
    "grid_reason",
    "is_run_failure",
    "needs_more_info_words",
    "not_confirmed_label",
    "outcome_headline",
    "outcome_label",
    "public_outcome",
    "restate_hunt_failure",
    "states_no_answer",
    "stored_failure_detail",
    "threat_count_sentence",
]


@dataclass(frozen=True)
class FindingVerdicts:
    """What the investigations of a hunt's subject findings concluded.

    ``total`` counts the subject findings. ``investigated`` counts those whose
    investigation ended, a failed one included. ``decided`` counts those whose
    investigation reached a verdict. ``threats`` counts the true positives.
    ``false_positives`` counts the false positives.
    ``findings`` counts every finding of the report, a failed-query record
    excluded. ``threat_findings`` counts the threat findings of the report, a
    subject or not. Both are 0 when the caller did not read the report.

    ``held`` counts the threat findings that a campaign holds
    (:mod:`soc_ai.hunting.campaign_hold`). Such a finding restates the
    activity of the campaign, and it has no investigation of its own. It is
    in no other count: ``total`` and ``threat_findings`` leave it out, so it
    reads neither as confirmed nor as not judged.
    """

    total: int = 0
    investigated: int = 0
    decided: int = 0
    threats: int = 0
    findings: int = 0
    false_positives: int = 0
    threat_findings: int = 0
    held: int = 0

    @property
    def threat_total(self) -> int:
        """The threat findings the count sentence counts. A subject is a
        threat finding, so the subject count is the floor."""
        return max(self.threat_findings, self.total)

    @property
    def not_judged(self) -> int:
        """The threat findings with no true positive and no false positive:
        a failed or cancelled run, a run that ended in needs more info or
        inconclusive, a finding with no run, and a finding that restates an
        earlier finding that no longer answers for it. The analyst text
        calls them the findings that need more info."""
        return max(0, self.threat_total - self.threats - self.false_positives)


OUTCOMES: tuple[str, ...] = (
    "threat_found",
    "no_threat",
    "no_answer",
    "suspicious",
    "could_not_run",
    "running",
    "investigating",
    "threats_confirmed",
    "no_threat_confirmed",
    "not_confirmed",
)

# One label per outcome. The list, the hunt page, the lead pill and the bell
# print these words and no others. The outcomes of the investigation phase
# carry counts: :func:`outcome_label` writes them, and these are the words for
# a surface that holds no count.
OUTCOME_LABEL: dict[str, str] = {
    "threat_found": "Threat found",
    "no_threat": "No threat found",
    "no_answer": "No answer",
    "suspicious": "Suspicious",
    "could_not_run": "Could not run",
    "running": "Running",
    "investigating": "Investigating findings",
    "threats_confirmed": "Threats confirmed",
    "no_threat_confirmed": "No threat confirmed",
    "not_confirmed": "Did not confirm a threat",
}

# The outcomes that say the hunt left a threat finding open: a threat the
# report claims, a confirmed threat, or a threat finding that needs more info.
# A reader that sorts a hunt into "threat" and "no threat" reads this set.
OPEN_THREAT_OUTCOMES: frozenset[str] = frozenset(
    {"threat_found", "threats_confirmed", "not_confirmed"}
)


def _findings(n: int) -> str:
    return f"{n} finding" if n == 1 else f"{n} findings"


def needs_more_info_words(n: int) -> str:
    """The count of the threat findings with no true or false positive verdict."""
    return f"{n} needs more info" if n == 1 else f"{n} need more info"


def threat_count_sentence(verdicts: FindingVerdicts) -> str:
    """The one threat count format of the console.

    "3 confirmed, 1 needs more info, of 4 threat findings". A false
    positive count joins the sentence when there is one, so the parts add up
    to the threat findings: "2 confirmed, 1 false positive, 1 needs more
    info, of 4 threat findings". The hunt list, the hunt page, the lead
    pages and the bell print these words. A row read "7 · 4 threat" beside "3
    of 7 findings are threats" before this (review 2026-11-12). The part that
    read "not judged" reads "needs more info" since the study of 2026-11-22.
    The parts read with commas, because the sentence stands inside lines that
    use the separator (HHC-32).
    """
    total = verdicts.threat_total
    parts = [f"{verdicts.threats} confirmed"]
    if verdicts.false_positives:
        noun = "false positive" if verdicts.false_positives == 1 else "false positives"
        parts.append(f"{verdicts.false_positives} {noun}")
    parts.append(needs_more_info_words(verdicts.not_judged))
    parts.append(f"of {total} threat finding" if total == 1 else f"of {total} threat findings")
    return ", ".join(parts)


def not_confirmed_label(verdicts: FindingVerdicts) -> str:
    """The label of a hunt that did not confirm a threat, with its counts.

    "Did not confirm a threat · 1 finding needs more info". A false positive
    count joins when there is one: "Did not confirm a threat · 1 false
    positive · 1 finding needs more info". No true positive is in the
    counts, so the parts add up to the threat findings.
    """
    parts = [OUTCOME_LABEL["not_confirmed"]]
    if verdicts.false_positives:
        noun = "false positive" if verdicts.false_positives == 1 else "false positives"
        parts.append(f"{verdicts.false_positives} {noun}")
    n = verdicts.not_judged
    parts.append(f"{_findings(n)} {'needs' if n == 1 else 'need'} more info")
    return " · ".join(parts)


def outcome_label(outcome: str, verdicts: FindingVerdicts | None = None) -> str:
    """The words for one outcome, with the counts when the outcome has them.

    ``investigating`` reads "Investigating 2 of 3 findings": the subject
    findings. ``threats_confirmed`` reads the count sentence of
    :func:`threat_count_sentence`. ``not_confirmed`` reads
    :func:`not_confirmed_label`. A ``no_threat_confirmed`` over a threat
    finding that needs more info reads that label too: "No threat confirmed"
    over a failed run is not a clean answer. Without a summary each reads its
    plain label.
    """
    if verdicts is not None and verdicts.total > 0:
        total = verdicts.total
        if outcome == "investigating":
            return f"Investigating {verdicts.investigated} of {_findings(total)}"
        if outcome == "threats_confirmed":
            return threat_count_sentence(verdicts)
        if outcome in ("not_confirmed", "no_threat_confirmed") and verdicts.not_judged:
            return not_confirmed_label(verdicts)
    return OUTCOME_LABEL.get(outcome, "")


# The title suffix the catalog composer writes on the finding that records a
# failed query (soc_ai.hunting.findings.candidate_findings).
_RUN_FAILURE_SUFFIX = ": could not run"

_STOPPED = frozenset({"error", "cancelled", "interrupted"})

# A narrative that says it could neither confirm nor rule out its question.
# The pairing is required: "could not rule out" alone also appears in a
# narrative that found a threat and in one that names a residual risk.
_NO_ANSWER_RE = re.compile(
    r"\b(?:can ?not|could not|can't|couldn't|unable to)\s+(?:be\s+)?"
    r"(?:confirm(?:ed)?|establish(?:ed)?|determine[d]?)\s+(?:or|nor)\s+(?:be\s+)?"
    r"rul(?:e|ed)\s+out\b"
    r"|\bneither\s+(?:be\s+)?confirm(?:ed)?\s+nor\s+(?:be\s+)?rul(?:e|ed)\s+out\b"
    r"|\bthe\s+(?:result|answer)\s+is\s+unknown\b",
    re.IGNORECASE,
)

# The label of the line that the window gate puts before the text of the model
# (soc_ai.hunting.earlier.all_clear_line). earlier imports this module, so the
# label is written here, and a test pins the two equal.
_WINDOW_LINE_MARK = "**Confirmed activity in the window.**"

# The assessment "can't determine" at the start of the first sentence. The
# hunt prompt asks for one of four assessments there (soc_ai.agent.hunt):
# no malicious indication, suspicious, malicious and can't determine. The verb
# needs "whether", "if" or a stop after it: "I could not determine any
# malicious activity" states an answer. A dash and an opening bracket are
# stops too: "Can't determine", then a dash, then the reason, is the word of
# the prompt with a common separator (review of 2026-11-23). A miss closes a
# lead as clean, and a wrong match keeps a lead open, so the rule leans to
# the match. The prompt of 2026-11-25 names the assessment "cannot determine",
# and the replay of 72 reports read "The assessment is cannot determine:" and
# "The hunt cannot determine which hosts" in first sentences.
_STOP = r"[:.,;(\u2014\u2013-]"
_UNDECIDED_RE = re.compile(
    r"^(?:(?:bottom line|assessment)\s*[:\u2014\u2013-]\s*)?"
    r"(?:(?:(?:i|we|it|soc-ai|this hunt|the hunt)\s+)?"
    r"(?:can ?not|can['\u2019]t|could not|couldn['\u2019]t|(?:am|is|was|were)\s+unable to"
    r"|unable to|(?:is|was)\s+not\s+possible\s+to)\s+"
    r"(?:determine|tell|establish|conclude|be\s+determined)"
    rf"(?:\s+(?:whether|if|which|what|who|how|when|where|why)\b|\s*(?:{_STOP}|$))"
    rf"|inconclusive\s*(?:{_STOP}|$)"
    r"|(?:the\s+)?(?:assessment|result|answer)\s+is\s+"
    r"(?:inconclusive|can['\u2019]t\s+determine|can\s?not\s+determine)\b)",
    re.IGNORECASE,
)
# A list number before the first sentence: "1. Can't determine whether".
_LIST_NUMBER_RE = re.compile(r"^\s*\d+[.)]\s+")


def bottom_line_undecided(narrative: str | None) -> bool:
    """True when the first sentence of the model states "can't determine".

    Only the start of the first sentence counts, because the prompt puts the
    assessment there. A later sentence that cannot determine one part is a
    caveat of an answer. The window line of the gate is no sentence of the
    model, so the test reads the text after it.
    """
    text = narrative or ""
    if text.startswith(_WINDOW_LINE_MARK):
        text = text.partition("\n\n")[2]
    head = first_sentence(_LIST_NUMBER_RE.sub("", text, count=1)).lstrip("\"'“ ")
    return bool(_UNDECIDED_RE.match(head))


def states_no_answer(findings: Any, narrative: str | None) -> bool:
    """Whether the text of the model says that the hunt has no answer.

    A threat finding outranks the test, so each caller decides the threat
    first. Two shapes give no answer. The first sentence states the assessment "can't
    determine" (:func:`bottom_line_undecided`). Or the hunt holds no finding
    other than a visibility gap, and the narrative says that the answer can
    be neither confirmed nor ruled out.

    The second shape needs the missing conclusion. A hunt with an
    observation finding looked, explained what it saw and found no threat.
    Its "cannot be confirmed or ruled out" sentence names a coverage limit,
    the same caveat a gap finding beside an observation is in hunt_outcome.
    Prod hunt 01M7G85Z... read "No answer" over 8 observations and "found no
    malicious activity" (dogfood N2).
    """
    if bottom_line_undecided(narrative):
        return True
    concluded = any(finding_category(f) != "visibility_gap" for f in _rows(findings))
    return not concluded and bool(_NO_ANSWER_RE.search(narrative or ""))


def answer_withheld(findings: Any, narrative: str | None, assessment: Any = None) -> bool:
    """Whether a hunt with no threat finding gives no clean answer.

    A threat finding outranks the test, a finding that a campaign holds
    included, so this is False beside one. Otherwise the hunt gives no clean
    answer when the reading of the field ``assessment`` is ``suspicious`` or
    ``cannot_determine``, or when the text of the model says that the hunt
    has no answer (:func:`states_no_answer`). The text rule holds with the
    field too: a report whose field reads no malicious indication and whose
    first sentence cannot determine closes no lead (owner decision
    2026-11-24). A wrong match keeps a lead open and closes none. With no
    valid field the test is :func:`states_no_answer`, the rule of 2026-11-23.
    """
    rows = _rows(findings)
    if any(finding_category(f) == "threat" for f in rows):
        return False
    reading, _reason = read_assessment(assessment, rows)
    if reading in ("suspicious", "cannot_determine"):
        return True
    return states_no_answer(rows, narrative)


# The narrative blames the age of the data or the query window. The hunt tools
# answer 30 days back (soc_ai.tools.query_events._MAX_TIME_RANGE_MINUTES).
_DATA_AGE_RE = re.compile(
    r"\b\d+\s+days?\s+old\b|\bolder than\b|\boutside (?:the|its)\b[^.]*\bwindow\b"
    r"|\bretention\b|\bbeyond (?:the )?\d+\s*(?:-|\s)?days?\b|\bends on\b",
    re.IGNORECASE,
)
GRID_WINDOW_SENTENCE = "The grid answers 30 days back."

# What a failed grid query said, as one plain sentence about the grid. The
# catalog composer already turned the exception into a phrase
# (soc_ai.hunting.findings.plain_error); this maps that phrase to the grid.
_GRID_REASONS: tuple[tuple[str, str], ...] = (
    ("the answer is incomplete", "The grid answered from part of its shards."),
    ("did not accept a connection", "The grid did not accept a connection."),
    ("did not answer in time", "The grid did not answer in time."),
    ("rejected the credentials", "The grid refused the credentials."),
    ("refused the query", "The grid refused the query."),
    ("rejected the query", "The grid refused the query."),
)
_DEFAULT_GRID_REASON = "The grid refused the query."
_HUNT_AGAIN = "Hunt again when the grid is healthy."


def _rows(findings: Any) -> list[Mapping[str, Any]]:
    if not isinstance(findings, Sequence) or isinstance(findings, (str, bytes)):
        return []
    return [f for f in findings if isinstance(f, Mapping)]


def is_run_failure(finding: Mapping[str, Any]) -> bool:
    """True for the finding that records a failed query and nothing else.

    It has no severity an analyst can act on, no evidence to promote and no
    behaviour to draft an analytic from.
    """
    title = str(finding.get("title") or "")
    return finding_category(finding) == "visibility_gap" and title.endswith(_RUN_FAILURE_SUFFIX)


def public_outcome(
    status: str,
    findings: Any,
    narrative: str | None = None,
    verdicts: FindingVerdicts | None = None,
    assessment: Any = None,
) -> str:
    """The outcome of one hunt, one of :data:`OUTCOMES`.

    ``verdicts`` is the summary of the investigations of the hunt's subject
    findings. When one of them reached a verdict, the verdicts decide the
    outcome of a complete hunt, because an investigated finding is the better
    answer than the hunt's own claim. A true positive gives
    ``threats_confirmed``. With no true positive, a threat finding that needs
    more info gives ``not_confirmed``. Only a hunt whose every threat finding
    is a false positive gives ``no_threat_confirmed``.

    ``assessment`` is the stored value of the report field. A new threat
    finding and a hunt whose every finding is a failed query keep their
    outcome for every value. Else a valid value decides through its reading
    (:func:`_assessed_outcome`). With no valid value the rules of 2026-11-23
    apply.
    """
    if status == "investigating":
        return "investigating"
    if status in ("running", "queued"):
        return "running"
    if status in _STOPPED or status != "complete":
        return "could_not_run"
    if verdicts is not None and verdicts.decided:
        if verdicts.threats:
            return "threats_confirmed"
        return "not_confirmed" if verdicts.not_judged else "no_threat_confirmed"
    rows = _rows(findings)
    threats, internal = hunt_outcome(status, list(rows))
    # A threat finding that a campaign holds is no new threat of this hunt.
    if threats - (verdicts.held if verdicts is not None else 0) > 0:
        return "threat_found"
    if rows and all(is_run_failure(f) for f in rows):
        return "could_not_run"
    reading, _reason = read_assessment(assessment, rows)
    if reading is not None:
        stated = normalize_assessment(assessment)
        return _assessed_outcome(reading, stated, threats, rows, narrative)
    if internal in ("gap", "failed"):
        return "no_answer"
    # The narrative test comes after the threat, the failed query and the
    # gap, so a threat finding outranks it (owner decision 2026-11-23).
    if states_no_answer(rows, narrative):
        return "no_answer"
    return "no_threat"


def _assessed_outcome(
    reading: str,
    stated: str | None,
    threats: int,
    rows: list[Mapping[str, Any]],
    narrative: str | None,
) -> str:
    """The outcome of a complete hunt with a valid field and no new threat finding.

    ``threats`` above 0 means that a campaign holds each threat finding. The
    hunt then states no new threat, so the code is ``no_threat``, or
    ``no_answer`` when it cannot determine. Otherwise the reading decides: no
    malicious indication gives ``no_threat``, suspicious gives ``suspicious``
    and cannot determine gives ``no_answer``. The text rule of 2026-11-23
    holds beside the field: a first sentence that cannot determine gives
    ``no_answer`` over the field no malicious indication.
    """
    undecided = states_no_answer(rows, narrative)
    if threats:
        return "no_answer" if stated == "cannot_determine" or undecided else "no_threat"
    if reading == "suspicious":
        return "suspicious"
    if reading == "cannot_determine" or undecided:
        return "no_answer"
    return "no_threat"


def grid_reason(text: str | None) -> str:
    """One sentence about the grid, from a failed run's stored sentence."""
    lowered = (text or "").lower()
    for needle, sentence in _GRID_REASONS:
        if needle in lowered:
            return sentence
    return _DEFAULT_GRID_REASON


# ── Why a hunt was lost, in plain words ─────────────────────────────────────
#
# The page of prod hunt 01M69M3FVK9D6KECGCAXJK9F6Z read "The hunt failed:
# UsageLimitExceeded. hunt hit its budget and partial synthesis failed: The
# next tool call(s) would exceed the tool_calls_limit of 0 (tool_calls=2)."
# An analyst cannot act on that text. The page states the cause in plain
# words, and the raw error stays behind a toggle (``HuntOut.errorDetail``).

# The runner's own words for a hunt that reached a limit and then got no
# report (soc_ai.api.hunt_runner._synthesis_failed_event).
_SYNTHESIS_MARK = "partial synthesis failed"
_TIME_LIMIT_MARK = "hit its time limit"

_GATEWAY_NEXT = "Check the model gateway in Settings. Then hunt again."
_HUNT_AGAIN_PLAIN = "Hunt again."
# The cause of an error with a shape this build does not know.
UNKNOWN_FAILURE = "The hunt stopped on an error. The technical detail holds the text of the error."

# The narrative an older build stored for an errored hunt: "The hunt failed:
# <exception name>. <raw message>" (soc_ai.api.hunt_recorder.error_narrative).
_STORED_FAILURE_RE = re.compile(
    r"^The hunt failed: (?P<type>[A-Za-z_][A-Za-z0-9_]*)\.(?:\s+(?P<message>.*))?$", re.DOTALL
)

_STATUS_CODE_RE = re.compile(r"status_code:\s*(\d{3})")


# The marks of an error that the model path raised. The grid client words a
# refused connection the same way, so the gateway causes apply only to an
# error that carries one of these, or to a failed report writer, which calls
# the model and nothing else.
_MODEL_MARKS: tuple[str, ...] = (
    "modelhttperror",
    "modelapierror",
    "apiconnectionerror",
    "apitimeouterror",
    "apistatuserror",
    "ratelimiterror",
    "model_name:",
    "litellm",
)


def _gateway_cause(text: str) -> str | None:
    """What the model gateway did, from the lowered error text, or None.

    The status code decides when the error holds one. A body can quote any
    text, and "rate limit" in the body of a 400 is no rate limit.
    """
    if any(
        needle in text
        for needle in (
            "cannot connect to host",
            "connect call failed",
            "apiconnectionerror",
            "connection error",
            "all connection attempts failed",
        )
    ):
        return "The model backend did not accept a connection."
    status = _STATUS_CODE_RE.search(text)
    code = int(status.group(1)) if status else 0
    if code:
        if code == 429:
            return "The model gateway refused the request. The rate limit or the quota is used up."
        if code in (401, 403):
            return "The model gateway refused the credentials."
        if code >= 500:
            return f"The model gateway returned an error with status {code}."
        if code >= 400:
            return f"The model gateway refused the request with status {code}."
        return None
    if "ratelimiterror" in text:
        return "The model gateway refused the request. The rate limit or the quota is used up."
    if "authenticationerror" in text:
        return "The model gateway refused the credentials."
    if "apitimeouterror" in text or "request timed out" in text:
        return "The model did not answer in time."
    return None


# The redaction guard stopped a prompt (soc_ai.agent.egress_guard.EgressResidueError).
_RESIDUE_MARKS: tuple[str, ...] = ("egressresidueerror", "survived sanitization")
_RESIDUE_FACT = (
    "The text holds an internal name that the redaction cannot remove, so no text went to "
    "the model."
)
_RESIDUE_NEXT = "Check the redaction settings. Then hunt again."
# The marks of an error that the grid client raised.
_GRID_MARKS: tuple[str, ...] = (
    "connectiontimeout",
    "elastic",
    "transporterror",
    "shards",
    "precondition:",
    "undecided:",
    "detection:",
)
_UNNAMED_TIMEOUT = (
    "A request of the hunt did not answer in time. The error text does not name the service. "
    "Hunt again."
)


def _synthesis_cause(text: str, gateway: str | None) -> str:
    """The cause of a hunt that reached a limit and then got no report.

    One sentence for each way the report writer can stop, because each one
    has another remedy: the redaction stopped it before a model call, the
    gateway failed, the model answered with a tool call, the model used up
    its requests, or it wrote nothing that soc-ai can read.
    """
    limit = "its time limit" if _TIME_LIMIT_MARK in text else "its budget"
    head = f"The hunt reached {limit} before it wrote a report."
    trace = "The trace shows what the hunt read."
    if any(mark in text for mark in _RESIDUE_MARKS):
        return (
            f"{head} The redaction then stopped the report writer. {_RESIDUE_FACT} {_RESIDUE_NEXT}"
        )
    if gateway:
        return f"{head} {gateway} The hunt has no report. {_GATEWAY_NEXT}"
    if "tool_calls_limit" in text:
        return (
            f"{head} The model then answered with a tool call and wrote no report. "
            f"{trace} {_HUNT_AGAIN_PLAIN}"
        )
    if "request_limit" in text:
        return (
            f"{head} The model then used every request of the report writer and wrote no "
            f"report. {trace} {_HUNT_AGAIN_PLAIN}"
        )
    return f"{head} The model then wrote no report. {trace} {_HUNT_AGAIN_PLAIN}"


def failure_cause(message: str | None, exc_type: str | None) -> str:
    """Why a hunt was lost, in plain sentences with the next step.

    Reads the exception name and its message. The classes come from the lost
    hunts of prod: a hunt that reached a limit and then got no report, a
    prompt that the redaction stopped, a model gateway that failed, a model
    that wrote no report, and the grid shapes that
    :func:`soc_ai.hunting.findings.plain_error` already words. Each class
    states what happened and nothing else. Any other error gives
    :data:`UNKNOWN_FAILURE`. The raw text is never in the answer.
    """
    raw = (message or "").strip()
    name = (exc_type or "").strip()
    text = f"{name} {raw}".lower()
    from_model = _SYNTHESIS_MARK in text or any(mark in text for mark in _MODEL_MARKS)
    gateway = _gateway_cause(text) if from_model else None
    if _SYNTHESIS_MARK in text:
        return _synthesis_cause(text, gateway)
    if any(mark in text for mark in _RESIDUE_MARKS):
        return (
            "The redaction stopped the hunt before the model read the prompt. "
            f"{_RESIDUE_FACT} {_RESIDUE_NEXT}"
        )
    if gateway:
        return f"{gateway} {_GATEWAY_NEXT}"
    if name == "EmptyResult" or "produced no report" in text:
        return f"The model ended the hunt and wrote no report. {_HUNT_AGAIN_PLAIN}"
    if "unexpectedmodelbehavior" in text:
        return (
            "The model did not write a report that soc-ai can read. "
            f"{_HUNT_AGAIN_PLAIN} If the next hunt fails the same way, check the model in Settings."
        )
    if "usagelimitexceeded" in text:
        return f"The hunt reached its budget and wrote no report. {_HUNT_AGAIN_PLAIN}"
    if ("timeout" in text or "timed out" in text) and not any(m in text for m in _GRID_MARKS):
        # A timeout that names no service. The grid client and the model
        # client both raise one, and the text does not say which.
        return _UNNAMED_TIMEOUT
    plain = plain_error(raw)
    if plain and plain != raw:
        return plain
    return UNKNOWN_FAILURE


def restate_hunt_failure(narrative: str | None) -> str:
    """The stored sentence of an errored hunt, as the page reads it.

    A row stored before the plain causes holds "The hunt failed: <exception
    name>. <raw message>". That one shape is mapped on read
    (:func:`failure_cause`), so an old row reads right with no rewrite of the
    store. Any other text comes back as it was stored.
    """
    text = (narrative or "").strip()
    stored = _STORED_FAILURE_RE.match(text)
    if stored is None:
        return text
    return failure_cause(stored.group("message"), stored.group("type"))


def stored_failure_detail(narrative: str | None) -> str | None:
    """The raw error an older build stored in the narrative, or None.

    The technical detail of a row that holds no ``error`` event.
    """
    stored = _STORED_FAILURE_RE.match((narrative or "").strip())
    if stored is None:
        return None
    message = (stored.group("message") or "").strip()
    return f"{stored.group('type')}: {message}" if message else stored.group("type")


# ── The degraded mark of a hunt that completed (C4) ─────────────────────────
#
# A hunt can complete and still be weaker than a normal run. The runner
# records that on the stored report under DEGRADED_KEY, as
# ``{"reason": <code>, ...}``. It is apart from the blind run of the
# evidence-count gate, which finalizes as an error.

DEGRADED_KEY = "degraded"
# The model responses of the hunt carried no reasoning trace, and the earlier
# hunts of this deployment carried one.
NO_REASONING_REASON = "no_reasoning_trace"
DEGRADED_LABEL = "Degraded"
_DEGRADED_NOTES: dict[str, str] = {
    NO_REASONING_REASON: (
        "The model returned no reasoning trace in this hunt. Earlier hunts carried one. "
        "Check each finding against its evidence."
    ),
}
_DEGRADED_DEFAULT_NOTE = (
    "This hunt ran in a degraded state. Check each finding against its evidence."
)


def degraded_reason(report: Any) -> str | None:
    """The reason code of a completed hunt's degraded mark, or None."""
    if not isinstance(report, Mapping):
        return None
    mark = report.get(DEGRADED_KEY)
    if not isinstance(mark, Mapping):
        return None
    reason = str(mark.get("reason") or "").strip()
    return reason or None


def degraded_note(reason: str | None) -> str | None:
    """The sentence the page prints for a degraded mark, or None with no mark."""
    if not reason:
        return None
    return _DEGRADED_NOTES.get(reason, _DEGRADED_DEFAULT_NOTE)


def _without_window_line(narrative: str | None) -> str:
    """The narrative with no window line of the gate.

    The line names true positives on other machines, so it is no part of the
    reason of a stop (HHC-02). It can stand after the banner of a blind hunt.
    The stored narrative does not change, and the hunt page prints the line on
    its own.
    """
    paragraphs = (narrative or "").split("\n\n")
    return "\n\n".join(p for p in paragraphs if not p.startswith(_WINDOW_LINE_MARK))


# The banner that the runner puts before the text of the model when a hunt read
# nothing (soc_ai.api.hunt_runner, _mark_blind_hunt). The runner wrote other
# words for a rejected query before 2026-10-01. A test runs the three marks of
# the runner through this pattern.
_BLIND_BANNER_RE = re.compile(
    r"^\*\*(?:Grid unavailable|The grid rejected every query|Every grid query was rejected"
    r"|No grid reads)\b[^*]*\*\*"
)
# The end of the banner: the effect, and the origin of the text below it.
_BANNER_EFFECT_RE = re.compile(r"(?:, so)?\s+nothing below\s+rules anything out\b.*$", re.I | re.S)


def _blind_banner(text: str) -> str | None:
    """What a blind hunt could not read and which queries failed, or None.

    The text of the model stands under the banner, and the hunt wrote it with
    no grid data. It is no reason of the stop, and the finding of the hunt
    states the effect (HHC-34). The stored narrative keeps each sentence.
    """
    banner = text.split("\n\n", 1)[0].strip()
    if not _BLIND_BANNER_RE.match(banner):
        return None
    short = _BANNER_EFFECT_RE.sub("", banner)
    return short if short.endswith((".", "**")) else f"{short}."


def could_not_run_reason(status: str, findings: Any, narrative: str | None) -> str:
    """Why a hunt could not run, in one or two short sentences.

    A stopped hunt names its stop. A hunt that read nothing names the outage
    and its failed queries. Any other error keeps its whole text. A hunt whose
    every finding is a failed query names what the grid did, and the next step.
    """
    if status == "cancelled":
        return "A cancel request stopped this hunt before it finished."
    if status == "interrupted":
        return "A service restart stopped this hunt before it finished."
    if status == "error":
        text = restate_hunt_failure(_without_window_line(narrative))
        return (
            _blind_banner(text)
            or text
            or "The hunt ended in an error. The server recorded no reason."
        )
    failures = [f for f in _rows(findings) if is_run_failure(f)]
    # A hunt stored before the plain words keeps the grid client's raw text,
    # and the raw text read as a refused query (V1-H7).
    source = " ".join(restate_failure(f.get("detail")) for f in failures) or (narrative or "")
    return f"{grid_reason(source)} {_HUNT_AGAIN}"


def _gap_sentence(narrative: str | None) -> str | None:
    """The narrative's own sentence that says it could not answer."""
    # A bold sentence ends in ".**", and the mark hid the end of the sentence.
    for sentence in split_sentences(plain_marks(narrative or "").strip()):
        if _NO_ANSWER_RE.search(sentence):
            return sentence.strip()
    return None


def _gap_titles(findings: Any) -> list[str]:
    return [
        str(f.get("title") or "").strip()
        for f in _rows(findings)
        if finding_category(f) == "visibility_gap"
        and not is_run_failure(f)
        and str(f.get("title") or "").strip()
    ]


# The assessment that the chip of each outcome claims. The sentence of the
# assessment shows only when the hunt states another one.
_CHIP_CLAIM: dict[str, str] = {
    "threat_found": "malicious",
    "threats_confirmed": "malicious",
    "no_threat": "no_malicious_indication",
    "no_threat_confirmed": "no_malicious_indication",
    "not_confirmed": "suspicious",
    "suspicious": "suspicious",
    "no_answer": "cannot_determine",
}
# What the hunt states, one sentence for each value of the field.
_STATES: dict[str, str] = {
    "no_malicious_indication": "The hunt states no malicious indication.",
    "suspicious": "The hunt states that the activity is suspicious.",
    "malicious": "The hunt states that the activity is malicious.",
    "cannot_determine": "The hunt states that it cannot determine an answer.",
}
_VERDICT_CODES = frozenset({"threats_confirmed", "no_threat_confirmed", "not_confirmed"})
_BY_VERDICTS = "The verdicts of the investigations decide the outcome."
_BY_FINDINGS = "The findings of the hunt decide the outcome."
_BY_HOLD = "A campaign holds each threat finding."
_BY_FIRST_SENTENCE = "The first sentence of the narrative decides the outcome."
_BY_NARRATIVE = "The narrative of the hunt decides the outcome."


def _decided_by(outcome: str, findings: Any, narrative: str | None, reason: str | None) -> str:
    """The fact that decides the outcome, when the hunt states another assessment."""
    if outcome in _VERDICT_CODES:
        return _BY_VERDICTS
    if outcome == "threat_found":
        # One wording for any count. A campaign can hold some of the threat
        # findings, and then one new finding decides (review 2026-11-25).
        return "A threat finding of the hunt decides the outcome."
    if outcome == "no_threat":
        # A hunt that states a threat reads no_threat only when a campaign
        # holds each threat finding.
        return _BY_HOLD
    if outcome == "suspicious" or reason in (ONLY_GAPS, FAILED_QUERY):
        return _BY_FINDINGS
    return _BY_FIRST_SENTENCE if bottom_line_undecided(narrative) else _BY_NARRATIVE


def _assessment_sentence(
    outcome: str,
    findings: Any,
    narrative: str | None,
    assessment: Any,
    gap: str | None,
) -> str | None:
    """The second fact under the chip: the assessment of the hunt, or None.

    The verdicts, the threat findings, a campaign hold or the text rule can
    decide a chip that claims another assessment than the one the hunt
    states (design 2026-11-24, section 3). The sentence names the stated
    assessment and the fact that decides. It states no count: the support
    line of the page states the counts. When the chip claims the stated
    assessment there is no sentence, with one exception: a hunt that cannot
    determine, whose first sentence states an answer and whose page holds no
    gap sentence, states its assessment.
    """
    stated = normalize_assessment(assessment)
    claim = _CHIP_CLAIM.get(outcome)
    if stated is None or claim is None:
        return None
    if stated == claim:
        if outcome == "no_answer" and not gap and not bottom_line_undecided(narrative):
            return _STATES[stated]
        return None
    _reading, reason = read_assessment(stated, findings)
    return f"{_STATES[stated]} {_decided_by(outcome, findings, narrative, reason)}"


def outcome_headline(
    outcome: str,
    status: str,
    findings: Any,
    narrative: str | None = None,
    assessment: Any = None,
) -> str | None:
    """The sentence under the outcome label, or None when the label says it all.

    ``could_not_run`` names the stop or the grid's refusal. ``no_answer`` names
    the gap: the narrative's own sentence when it states one, else the
    telemetry the gap findings name. A gap blamed on the age of the data adds
    how far back the grid answers.

    ``assessment`` is the stored value of the report field. When the chip
    claims another assessment than the hunt states, the sentence of the
    assessment follows (:func:`_assessment_sentence`). With no valid field
    the headline is the headline of 2026-11-23. The code of the outcome
    carries what the verdicts and a campaign hold decided.

    The brief, the hunt list and the bell print the headline as text, so it
    holds no Markdown mark (:func:`plain_marks`). The stored narrative keeps
    its marks.
    """
    if outcome == "could_not_run":
        return plain_marks(could_not_run_reason(status, findings, narrative))
    gap = _no_answer_headline(findings, narrative) if outcome == "no_answer" else None
    second = _assessment_sentence(outcome, findings, narrative, assessment, gap)
    return plain_marks(" ".join(part for part in (gap, second) if part)) or None


def _no_answer_headline(findings: Any, narrative: str | None) -> str | None:
    """The gap that a hunt with no answer names, or None."""
    sentence = _gap_sentence(narrative)
    if sentence:
        sentence = sentence if sentence.endswith((".", "!", "?")) else f"{sentence}."
        if _DATA_AGE_RE.search(sentence):
            return f"{sentence} {GRID_WINDOW_SENTENCE}"
        return sentence
    titles = _gap_titles(findings)
    if titles:
        named = titles[0].rstrip(".")
        more = len(titles) - 1
        tail = f" The report names {more} more gap{'' if more == 1 else 's'}." if more else ""
        return f"The hunt could not see all of the data it needs. Gap: {named}.{tail}"
    failures = [f for f in _rows(findings) if is_run_failure(f)]
    if failures:
        return "A part of the run could not reach the grid. The result is incomplete."
    return None
