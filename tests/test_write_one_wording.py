"""One fact of a write to Security Onion has one wording on each surface.

tests/test_audit_one_wording.py holds the sentences of a failing audit trail.
This file holds the sentences of a write that Security Onion did not accept,
the Security Onion row of the Status page and the toast of an escalation. The
merge of the fix lanes of 2026-12-13 found each of these sentences in two
copies that no test bound. One copy was on the server and one in the console,
or both copies were on the server.

- The refused write: the server builds "Security Onion did not accept the
  acknowledge." in :func:`soc_ai.tools.write_exec.refused_text`, and the
  toast of a group press builds the same sentence in writeWords.ts.
- The Security Onion row: the record of refused writes and the write pause
  of auto-triage each build the sentence of a refused acknowledge for the
  row. The console states the cause of the pause in ackPause.ts, and the log
  line of the pause states it too.
- The escalation toast: the action card states "soc-ai opened no second
  case." from the server, and the toast of a group escalate states it from
  groupWriteMessages.ts.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from soc_ai.tools.write_exec import (
    GRID_CHECK,
    NO_SECOND_CASE,
    SYSTEMIC_GRID,
    GridWriteRecord,
    WriteError,
    refused_text,
)
from soc_ai.webui.autotriage_health import _WRITE_CAUSE_WORDS, WRITE_CAUSE_GRID

from tests.test_audit_one_wording import _console_constant
from tests.test_grid_write_record import _T0, _leg, _refused, _state

_LIB = Path(__file__).resolve().parent.parent / "frontend" / "src" / "lib"

# The two group writes of the console, by the word of the console and the
# tool of the server.
_GROUP_WRITES = {"acknowledge": "ack_alert", "escalation": "escalate_to_case"}


def _grid_cause_template() -> str:
    """The sentence of the grid cause in failedCauseWords of writeWords.ts."""
    text = (_LIB / "writeWords.ts").read_text(encoding="utf-8")
    match = re.search(r"if \(cause === 'grid'\) \{\s*return `([^`]*)`;", text)
    assert match, "writeWords.ts has no sentence for the grid cause"
    return match.group(1)


# The verb of the grid sentence in writeWords.ts: "answer" when the write that
# stopped the press got no answer (failed_no_answer), else "accept".
_NO_ANSWER_VERB = "${noAnswer ? 'answer' : 'accept'}"


@pytest.mark.parametrize("answered", [True, False])
@pytest.mark.parametrize(("word", "tool"), sorted(_GROUP_WRITES.items()))
def test_the_toast_states_the_refused_write_of_the_server(
    word: str, tool: str, answered: bool
) -> None:
    """The toast of a group press and the action card of one write state one sentence."""
    template = _grid_cause_template()
    assert _NO_ANSWER_VERB in template
    console = (
        template.replace(_NO_ANSWER_VERB, "accept" if answered else "answer")
        .replace("${write}", word)
        .replace("${GRID_CHECK}", _console_constant("GRID_CHECK"))
    )
    assert "${" not in console
    refused = WriteError(
        f"{tool} returned 503: busy", SYSTEMIC_GRID, refused=True, answered=answered
    )
    assert refused_text(tool, refused) == console
    assert console.endswith(GRID_CHECK)


@pytest.mark.parametrize("tool", ["open_finding_case", "open_campaign_case"])
@pytest.mark.parametrize("status", [401, 429, 500, 502, None])
def test_the_status_row_states_a_case_write_with_the_certainty_of_the_card(
    tool: str, status: int | None
) -> None:
    """Review 2026-12-13: after a case write with a 502, the card said "did not
    confirm that it opened the case" and the Status row it points to said "did
    not accept a case write". A 5xx or a silent create proves nothing."""
    if status is None:
        error = WriteError(
            "tool invocation failed: ConnectTimeout: x", SYSTEMIC_GRID, refused=True, answered=False
        )
    else:
        error = WriteError(f"{tool} returned {status}: x", SYSTEMIC_GRID, refused=True)
    card = refused_text(tool, error)
    record = GridWriteRecord()
    record.note(tool, error, at=_T0)
    if status is not None and status < 500:
        assert card == f"Security Onion did not open the case. {GRID_CHECK}"
        assert record.sentence().startswith("Security Onion did not accept a case write at ")
    else:
        assert card == f"Security Onion did not confirm that it opened the case. {GRID_CHECK}"
        assert record.sentence().startswith("Security Onion did not confirm a case write at ")


def test_the_toast_states_the_no_second_case_sentence_of_the_server() -> None:
    assert _console_constant("NO_SECOND_CASE") == NO_SECOND_CASE
    messages = (_LIB / "groupWriteMessages.ts").read_text(encoding="utf-8")
    assert "sentences.push(NO_SECOND_CASE)" in messages
    assert f"'{NO_SECOND_CASE}'" not in messages


def _console_pause_cause() -> str:
    text = (_LIB / "ackPause.ts").read_text(encoding="utf-8")
    match = re.search(r"ACK_PAUSE_CAUSE[^=]*=\s*\{[^}]*?grid: '([^']*)'", text)
    assert match, "ackPause.ts has no cause sentence for the grid"
    return match.group(1)


@pytest.mark.parametrize("answered", [True, False])
def test_the_cause_of_the_pause_is_true_for_a_refusal_and_for_a_lost_answer(answered: bool) -> None:
    """The row of the record and the cause of the pause never disagree.

    The cause ``grid`` covers both, and the pause does not hold which one it
    met. "did not confirm" says that the write can have landed, and that is
    false after a refusal (panel of 1.6.2, F10).
    """
    cause = _console_pause_cause()
    first, second = cause.removesuffix(".").split(" or ")
    assert second == "did not answer it"
    record = GridWriteRecord()
    record.note("ack_alert", _refused(answered=answered), at=_T0)
    leg = _leg(_state(record=record, pause_cause=WRITE_CAUSE_GRID))
    assert leg["detail"].startswith(f"{record.sentence()} soc-ai paused automatic acknowledge.")
    if answered:
        assert record.sentence() == f"{first} at 2026-12-13 01:01 UTC."
        assert leg["kind"] == "writes_refused"
    else:
        assert leg["kind"] == "writes_unconfirmed"


@pytest.mark.parametrize("answered", [True, False])
def test_a_pause_whose_record_a_landed_write_closed_claims_neither_cause(answered: bool) -> None:
    """The kind and the sentence of a refusal do not change to "did not confirm"."""
    record = GridWriteRecord()
    record.note("ack_alert", _refused(answered=answered), at=_T0)
    record.note("ack_alert", None)
    leg = _leg(_state(record=record, pause_cause=WRITE_CAUSE_GRID))
    assert leg["kind"] == "writes_paused"
    assert leg["detail"] == (
        f"{_console_pause_cause().removesuffix('.')} at 2026-12-13 01:01 UTC. "
        "soc-ai paused automatic acknowledge. The API answers the health check."
    )


def test_the_console_states_the_cause_of_the_pause_in_the_words_of_the_server() -> None:
    """ackPause.ts, the log line of the pause and the row state one sentence."""
    assert _console_pause_cause() == f"{_WRITE_CAUSE_WORDS[WRITE_CAUSE_GRID]}."
