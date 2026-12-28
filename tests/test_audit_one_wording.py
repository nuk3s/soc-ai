"""One fact of a failing audit trail has one wording on each surface.

The merge of the fixes after the range walk of 2026-12-12 put several
wordings of one fact side by side. The console said "soc-ai cannot write the
audit trail." (frontend/src/lib/writeWords.ts). The bell row said "Audit
writes fail.", the push said "Audit writes fail: ...", and the log line of the
write pause said "The audit trail cannot be written". The doctor said "Each
acknowledge, escalation and comment stops, because the audit is fail-closed."
beside the bell sentence "... stops until an audit write succeeds.". The
press text of a stopped write said "Check the Audit trail row on the Status
page." and the toast of a group press said "Open Status to see the cause.".

The server keeps the sentences in :mod:`soc_ai.audit.write_health`, and the
console keeps the same sentences in writeWords.ts. These tests hold the two
files and each surface of the server to them.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai import doctor, notify
from soc_ai.api.webui.routes_meta import _audit_write_notifications
from soc_ai.audit.write_health import (
    AUDIT_CHECK,
    AUDIT_FAILING,
    AUDIT_FALLBACK,
    AUDIT_LOSES,
    AUDIT_RECOVERED,
    AUDIT_STOPS,
    FAILURE_SENTENCE,
    NOT_KNOWN_YET,
    AuditWriteHealth,
    fallback_sentence,
)
from soc_ai.config import Settings
from soc_ai.store.audit_outbox import MAX_WAITING
from soc_ai.tools.write_exec import GRID_CHECK, audit_stopped_text
from soc_ai.webui.autotriage_health import WRITE_CAUSE_AUDIT, WritePause

from tests.test_audit_write_health import _ProdElastic
from tests.test_doctor_audit_rows import _no_audit_index, _row
from tests.test_doctor_preflight import _FakeElastic, _FakeSecurity, _patch_elastic

_WRITE_WORDS = Path(__file__).resolve().parent.parent / "frontend" / "src" / "lib" / "writeWords.ts"


def _console_constant(name: str) -> str:
    """The value of one string constant of writeWords.ts."""
    text = _WRITE_WORDS.read_text(encoding="utf-8")
    match = re.search(rf"export const {name} =\s*'([^']*)';", text)
    assert match, f"writeWords.ts has no constant {name}"
    return match.group(1)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AUDIT_FAILING", AUDIT_FAILING),
        ("AUDIT_STOPS", AUDIT_STOPS),
        ("AUDIT_LOSES", AUDIT_LOSES),
        ("AUDIT_FALLBACK", AUDIT_FALLBACK),
        ("AUDIT_CHECK", AUDIT_CHECK),
        ("AUDIT_RECOVERED", AUDIT_RECOVERED),
        ("AUDIT_NOT_KNOWN", NOT_KNOWN_YET),
        ("GRID_CHECK", GRID_CHECK),
    ],
)
def test_the_console_states_the_sentences_of_the_server(name: str, value: str) -> None:
    assert _console_constant(name) == value


def test_the_sentence_of_the_waiting_records_states_the_limit_of_the_queue() -> None:
    assert f"up to {MAX_WAITING:,} audit records" in AUDIT_LOSES


def test_the_fallback_sentence_of_the_server_has_the_words_of_the_console() -> None:
    """The health leg names the index. The console names no index."""
    stem = AUDIT_FALLBACK.removesuffix(" an older index.")
    assert stem in fallback_sentence("soc-ai-audit-2026.12", "soc-ai-audit-2026.12.07")


def _failing() -> AuditWriteHealth:
    record = AuditWriteHealth()
    for _ in range(2):
        record.note_failure("shard_limit", aborted=True)
    return record


def _bell(alarm: dict[str, Any], *, fail_closed: bool = True) -> list[Any]:
    state = SimpleNamespace(
        _audit_verify_status=SimpleNamespace(write_alarm=alarm),
        audit=SimpleNamespace(write_health=_failing()),
        settings=SimpleNamespace(audit_fail_closed=fail_closed),
    )
    request = SimpleNamespace(app=SimpleNamespace(state=state))
    return _audit_write_notifications(request)  # type: ignore[arg-type]


def test_the_bell_row_states_the_sentences_of_the_console() -> None:
    failure = FAILURE_SENTENCE["shard_limit"]
    rows = _bell({"since": "2026-12-12T22:10:00+00:00", "failure": failure})
    assert len(rows) == 1
    assert rows[0].title == f"{AUDIT_FAILING} {failure} {AUDIT_STOPS}"


def test_a_bell_row_with_no_failure_class_states_no_second_form() -> None:
    """The slot of an older process has no failure. The row said "The audit writes fail." then."""
    rows = _bell({"since": "2026-12-12T22:10:00+00:00"}, fail_closed=False)
    assert rows[0].title == f"{AUDIT_FAILING} {AUDIT_LOSES}"


def test_the_push_states_the_sentences_of_the_console() -> None:
    failure = FAILURE_SENTENCE["timeout"]
    event = notify.event_for_audit_writes_failing(
        since="2026-12-12T22:10:00+00:00",
        failure=failure,
        detail="The last 2 audit writes failed.",
        fail_closed=True,
        settings=SimpleNamespace(notify_on_audit_chain_break=True),
    )
    assert event is not None
    assert event.title == f"{AUDIT_FAILING} {failure}"
    assert event.body.endswith(AUDIT_STOPS)


def test_the_log_line_of_the_write_pause_states_the_words_of_the_console(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger="soc_ai.webui.autotriage_health"):
        assert WritePause().record_failure(WRITE_CAUSE_AUDIT, at=datetime.now(UTC))
    message = caplog.records[-1].getMessage()
    assert AUDIT_FAILING in message
    assert message.startswith(f"auto-triage: {AUDIT_FAILING} Automatic acknowledge is paused.")
    assert "cannot be written" not in message


def test_the_press_text_of_a_stopped_write_gives_the_step_of_the_console() -> None:
    assert AUDIT_CHECK in audit_stopped_text("shard_limit")


async def test_the_doctor_row_of_a_full_grid_states_the_effect_of_the_bell(
    tmp_path: Path,
) -> None:
    row = await _row(tmp_path, _no_audit_index(_ProdElastic()))
    assert row.status == "FAIL"
    assert AUDIT_STOPS in row.detail
    assert "because the audit is fail-closed" not in row.detail


async def test_the_doctor_grant_row_states_the_effect_of_the_bell(
    monkeypatch: pytest.MonkeyPatch, settings_kratos: Settings
) -> None:
    """The card of the action shows the stop text now, so "The UI shows no error." went."""
    index_name = f"soc-ai-audit-{datetime.now(tz=UTC):%Y.%m}"
    granted = dict.fromkeys(
        ("auto_configure", "create_index", "index", "read", "view_index_metadata"), True
    )
    resp = {"has_all_requested": False, "index": {index_name: {**granted, "write": False}}}
    _patch_elastic(monkeypatch, _FakeElastic(_FakeSecurity(resp=resp)))
    result = await doctor.check_audit_write_privileges(settings_kratos)
    assert result.status == "FAIL"
    assert AUDIT_STOPS in result.detail
    assert "The UI shows no error." not in result.detail
    assert "Every ack, escalate and comment aborts." not in result.detail
