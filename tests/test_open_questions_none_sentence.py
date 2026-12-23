"""A model sentence that says no question is open is no open question.

Final review F10, walker D9: the demo investigation of a DNS TXT query listed
"No open questions ..." as its one residual open question, and offered
"Investigate again with these questions" for it. A real model can write the
same sentence, so the read drops it.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from soc_ai.api.webui import _timeline


@pytest.mark.parametrize(
    "sentence",
    [
        "No open questions — the evidence is sufficient to call this a false positive.",
        "No open questions.",
        "no open question remains",
        "  No open questions: the verdict is settled.",
        "None",
        "N/A",
        "There are no open questions.",
        "No remaining open questions.",
        "No further questions.",
        "No outstanding questions on this alert.",
        "No residual questions",
        "**No open questions**",
        "- No open questions",
        "None identified.",
        "None - evidence is sufficient",
        "None. The verdict is settled.",
        "**No open questions**: the evidence is sufficient. The verdict is settled.",
    ],
)
def test_a_sentence_of_no_open_question_is_dropped(sentence: str) -> None:
    assert _timeline._open_questions_out({"open_questions": [sentence]}, []) == []


def test_the_transcript_sentence_of_no_open_question_is_dropped() -> None:
    event = SimpleNamespace(
        kind="investigation_transcript",
        payload={"open_questions": ["No open questions, the evidence is sufficient."]},
    )
    assert _timeline._open_questions_out({}, [event]) == []


def test_negative_control_a_real_question_stays() -> None:
    questions = [
        "No open questions remain about the source.",
        "Does the host have no open ports beyond 443?",
        "Which process opened the socket?",
    ]
    out = _timeline._open_questions_out({"open_questions": questions}, [])
    assert out == questions[1:]


@pytest.mark.parametrize(
    "sentence",
    [
        "No open questions about the source, but the endpoint process on ws-01 is unknown.",
        "No open questions; however, which process started it is not known.",
        "No further questions except the owner of the account.",
        "No open questions remain, although no log shows the parent process.",
        "None of the hosts answered. Which one opened the socket?",
        "None of the DNS answers names the server.",
        "No questions of the resolver reached the log.",
    ],
)
def test_negative_control_a_sentence_that_names_a_gap_stays(sentence: str) -> None:
    """The filter read the first words only, and the analyst lost the gap."""
    assert _timeline._open_questions_out({"open_questions": [sentence]}, []) == [sentence]


@pytest.mark.parametrize(
    "sentence",
    [
        "None. The process that opened the socket was not identified.",
        "None - the parent process is missing from the logs.",
        "N/A - no endpoint logs exist for ws-01.",
        "None: verify the owner of ws-01.",
        "No further questions until the PCAP is read.",
        "No open questions about the source; the endpoint process on ws-01 could not be "
        "determined.",
        "No open questions on the network side. The process on ws-01 was not identified.",
        "No open questions remain. Confirm the owner of the account.",
        "No open questions. The verdict is settled. Confirm the owner of the account.",
        "No open questions, the evidence is sufficient for the source only.",
        "No open questions?",
    ],
)
def test_negative_control_any_other_text_after_the_start_stays(sentence: str) -> None:
    """A list of gap words missed these, so the filter keeps a line by default."""
    assert _timeline._open_questions_out({"open_questions": [sentence]}, []) == [sentence]
