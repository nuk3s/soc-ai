"""Canned chat replies for demo mode: no LLM, no egress.

Looks up a scripted assistant answer for a question on a page of the demo in
the ``chats[]`` section of the fixture set. Each page has a recorded sample
answer for each of its suggested questions (``scripts/demo/demo_answers.py``),
and a few pages have one more authored question. Any other question gets the
fallback of its surface, which says that the demo answers only those questions
(cloud review 1, D3).
"""

from __future__ import annotations

import re
from itertools import pairwise
from typing import Any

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
    return f"{fallback} {SUGGESTED_NOTE}"
