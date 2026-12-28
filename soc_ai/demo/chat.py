"""Canned chat replies for demo mode: no LLM, no egress.

Looks up a scripted assistant answer for a question on a page of the demo in
the ``chats[]`` section of the fixture set. Each page has a recorded sample
answer for each of its suggested questions (``scripts/demo/demo_answers.py``),
and a few pages have one more authored question. Any other question gets the
fallback of its surface, which says that the demo answers only those questions
(cloud review 1, D3).

In the interactive demo, :func:`page_reply` answers. A new investigation of a visitor
has no recorded answer there, so its suggested questions get an answer from its own
report. The console adds a note to a recorded answer after the first action of the
visitor.
"""

from __future__ import annotations

import re
from itertools import pairwise
from typing import Any

from soc_ai.demo.guard import DEMO_NO_ANSWER_TEXT, interactive

_FALLBACK = (
    "This is a recorded demo, so soc-ai runs no live analysis here. In a real "
    "deployment, soc-ai pulls the PCAP, checks the reputation of the destination, "
    "and cites the events behind the verdict. Open the investigations and the "
    "hunts of the demo to read their recorded reasoning."
)

# Added to each fallback. The suggested questions above the box are the ones
# with a recorded answer.
SUGGESTED_NOTE = "The suggested questions of this page have recorded sample answers."

_SPACE = re.compile(r"\s+")


def _same_question(a: str, b: str) -> bool:
    def norm(text: str) -> str:
        return _SPACE.sub(" ", text).strip().rstrip("?.! ").casefold()

    return norm(a) == norm(b)


def _recorded(
    fixtures: dict[str, Any] | None, target: str, target_id: str, question: str
) -> str | None:
    for entry in (fixtures or {}).get("chats") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("target") != target or str(entry.get("id")) != str(target_id):
            continue
        messages = [m for m in entry.get("messages", []) or [] if isinstance(m, dict)]
        for asked, answer in pairwise(messages):
            if (
                asked.get("role") == "user"
                and answer.get("role") == "assistant"
                and answer.get("content")
                and _same_question(str(asked.get("content") or ""), question)
            ):
                return str(answer["content"])
    return None


def canned_reply(
    fixtures: dict[str, Any] | None,
    target: str,
    target_id: str,
    question: str = "",
    fallback: str = _FALLBACK,
) -> str:
    """The recorded answer to *question* on (target, id), or the fallback.

    Never raises: a missing or None fixture set, a ``chats`` section that is
    absent or explicitly ``None``, an unseeded id or a question with no recorded
    answer all resolve to *fallback* with :data:`SUGGESTED_NOTE`.
    """
    found = _recorded(fixtures, target, target_id, question)
    return f"{fallback} {SUGGESTED_NOTE}" if found is None else found


# --- the interactive demo -----------------------------------------------------

# The first words of an answer from the report of a new investigation. The console knows a
# recorded answer by its own first words, "Recorded sample answer.".
REPORT_LEAD = "Sample answer from the report of this investigation. The demo asks no model."

# The suggested questions of an investigation page, by verdict. They are the starters of
# frontend/src/components/AskPanel.tsx (scripts/demo/demo_answers.py holds them too).
_FIRST_QUESTION = {
    "false_positive": "Why not a true positive?",
    "true_positive": "Why not a false positive?",
}
_FIRST_QUESTION_OTHER = "What evidence would settle this verdict?"
_EVIDENCE_QUESTION = "What evidence supports this verdict?"
_NEXT_QUESTION = "What should I check next?"
# "Resolve in chat" asks this at once (RESOLVE_PROMPT of frontend/src/screens/Investigation.tsx).
RESOLVE_QUESTION = "What would resolve this verdict?"

_VERDICT_WORDS = {
    "true_positive": "true positive",
    "false_positive": "false positive",
    "needs_more_info": "needs more info",
}
_FIRST_REASON = {
    "false_positive": "A true positive needs hostile activity. The report names none.",
    "true_positive": "A false positive needs a benign cause. The report names none.",
}
_NO_ACTION = "The report holds no action that the console can execute."

# The sentences of the recorded answers that hold for the replay demo only.
_REPLAY_ONLY = re.compile(
    r"\s*(?:The demo changes no record\. A live deployment runs the action\."
    r"|This is a read-only demo, so I can't [^.]*\.)"
)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9])")


def suggested_questions(verdict: str | None) -> tuple[str, str, str]:
    """The suggested questions of an investigation page with this verdict."""
    first = _FIRST_QUESTION.get(str(verdict), _FIRST_QUESTION_OTHER)
    return first, _EVIDENCE_QUESTION, _NEXT_QUESTION


def _changed(report: dict[str, Any] | None) -> bool:
    """Whether an analyst set the verdict of this report.

    This is the mark of a verdict change (soc_ai.store.investigations). A failed
    investigation has a resolution with no ``resolved_via``.
    """
    return "resolved_via" in ((report or {}).get("resolution") or {})


# The label of the citations on the investigation page (frontend/src/screens/Investigation.tsx).
# The page names soc-ai as their author after an analyst set the verdict.
_CITED = '"Cited evidence"'
_CITED_BY_SOC_AI = '"Evidence that soc-ai cited"'


def report_reply(
    verdict: str | None, report: dict[str, Any] | None, question: str = ""
) -> str | None:
    """The answer to a suggested question from the report itself, or None.

    ``verdict`` is the verdict that stands. An analyst can change it after the report, so
    the answer then names both.
    """
    if not isinstance(report, dict) or str(verdict) not in _VERDICT_WORDS:
        return None
    summary = str(report.get("summary") or "").strip()
    stated = f"The verdict is {_VERDICT_WORDS[str(verdict)]}."
    changed = _changed(report)
    if changed:
        stated += " An analyst set it, and the report is older."
    first, evidence, following = suggested_questions(verdict)
    if _same_question(question, first):
        parts = [stated, summary]
        if not changed:
            parts.append(_FIRST_REASON.get(str(verdict), ""))
    elif _same_question(question, evidence):
        cited = len(report.get("citations") or [])
        if cited:
            parts = [stated, f"The report cites {cited} record{'' if cited == 1 else 's'}."]
            label = _CITED_BY_SOC_AI if changed else _CITED
            parts.append(f"The page lists each one under {label}.")
        else:
            # The page of a report with no citation has no such list.
            parts = [stated, "The report cites no record."]
    elif _same_question(question, following):
        from soc_ai.agent.model_answer import action_reason  # noqa: PLC0415 - heavy package

        actions = report.get("recommended_actions") or []
        first_action = actions[0] if actions and isinstance(actions[0], dict) else {}
        last = _SENTENCE_END.split(summary)[-1]
        parts = [last, action_reason(report, first_action.get("rationale")) or _NO_ACTION]
    else:
        return None
    return " ".join([REPORT_LEAD, *[part for part in parts if part]])


def resolve_reply(
    fixtures: dict[str, Any] | None,
    verdict: str | None,
    report: dict[str, Any] | None,
    question: str = "",
) -> str | None:
    """The answer to "Resolve in chat" on a new investigation, or None.

    An analyst can change the verdict after the report. The text then fits no more, so the
    answer is None.
    """
    from soc_ai.demo.model import resolve_text  # noqa: PLC0415 - it imports this package

    if not isinstance(report, dict) or not _same_question(question, RESOLVE_QUESTION):
        return None
    if verdict != report.get("verdict") or str(verdict) not in _VERDICT_WORDS:
        return None
    text = resolve_text(fixtures, report)
    stated = f"The verdict is {_VERDICT_WORDS[str(verdict)]}."
    return None if text is None else f"{REPORT_LEAD} {stated} {text}"


def page_reply(
    state: Any,
    target: str,
    target_id: str,
    question: str = "",
    *,
    fallback: str = _FALLBACK,
    verdict: str | None = None,
    report: dict[str, Any] | None = None,
) -> str:
    """The answer of a chat of the demo, for the demo with copies and for the one without.

    ``verdict`` and ``report`` are those of the investigation on the page.
    """
    fixtures = getattr(state, "demo_fixtures", None)
    live = interactive(getattr(state, "settings", None))
    found = _recorded(fixtures, target, target_id, question)
    if found is not None and _changed(report):
        # The recorded answer names the label of a page with no verdict of an analyst.
        found = found.replace(_CITED, _CITED_BY_SOC_AI)
    if not live:
        return found or canned_reply(fixtures, target, target_id, question, fallback)
    if found is None:
        return (
            report_reply(verdict, report, question)
            or resolve_reply(fixtures, verdict, report, question)
            or DEMO_NO_ANSWER_TEXT
        )
    return _REPLAY_ONLY.sub("", found).strip()


def fallback_reply(state: Any, fallback: str) -> str:
    """The text of a turn that some other path starts. The route answers in the demo."""
    return DEMO_NO_ANSWER_TEXT if interactive(getattr(state, "settings", None)) else fallback
