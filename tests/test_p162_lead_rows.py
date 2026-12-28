"""The refusal of a press on a closed lead names who closed it, in words.

The console prints the hint of the 409. The hint held the stored code of the
reason, such as ``hunt_clean``, and named no person (dogfood of 1.6.2, NY-06).
"""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.api.webui.routes_hunts import _lead_is_closed

AT = datetime(2026, 11, 22, 10, 5)


def _hint(lead: Any, verb: str = "close") -> str:
    exc = _lead_is_closed(lead, verb)
    assert exc.status_code == 409
    detail: Any = exc.detail
    assert detail["reason"] == "lead_is_closed"
    return str(detail["hint"])


def _dismissed(by: str | None, reason: str | None, at: datetime | None = AT) -> SimpleNamespace:
    return SimpleNamespace(
        id=16, status="dismissed", dismissed_by=by, dismissed_reason=reason, dismissed_at=at
    )


@pytest.mark.parametrize(
    ("by", "reason", "words"),
    [
        (
            "auto-hunt",
            "hunt_clean",
            "soc-ai closed lead 16 on 2026-11-22, after its hunt.",
        ),
        (
            "system:campaign",
            "campaign_closed",
            "soc-ai dismissed lead 16 on 2026-11-22. Reason: An analyst closed the campaign.",
        ),
        (
            "avery",
            "known_change",
            "avery dismissed lead 16 on 2026-11-22. Reason: A known change.",
        ),
        (
            "token:nightly",
            "lab_host",
            "API token nightly dismissed lead 16 on 2026-11-22. Reason: Lab or test host.",
        ),
        ("anonymous", "other", "An analyst dismissed lead 16 on 2026-11-22. Reason: Other."),
        (None, None, "An analyst dismissed lead 16 on 2026-11-22."),
    ],
)
def test_the_refusal_names_the_hand_and_the_reason_in_words(
    by: str | None, reason: str | None, words: str
) -> None:
    assert _hint(_dismissed(by, reason)) == f"{words} Reopen it before you close it."


def test_a_dismissal_with_no_time_states_none() -> None:
    assert _hint(_dismissed("avery", "other", None), "hunt") == (
        "avery dismissed lead 16. Reason: Other. Reopen it before you hunt it."
    )


def test_a_close_on_the_verdicts_names_no_analyst() -> None:
    """soc-ai closed the lead, and the hint said that an analyst opened the investigation."""
    decision = {"action": "promoted", "by": "system:hunt", "reason": "finding_verdict"}
    lead = SimpleNamespace(
        id=16, status="promoted", investigation_id="inv-16", decisions_json=[decision]
    )
    assert _hint(lead) == (
        "soc-ai closed lead 16 on the verdicts of its hunt. Reopen it before you close it."
    )


def _promoted(*decisions: dict[str, Any]) -> SimpleNamespace:
    return SimpleNamespace(
        id=16, status="promoted", investigation_id="inv-16", decisions_json=list(decisions)
    )


@pytest.mark.parametrize(
    ("by", "reason", "words"),
    [
        ("avery", None, "avery opened investigation inv-16 on lead 16."),
        ("avery", "finding_verdict", "avery closed lead 16 on the verdict of its investigation."),
        (
            "token:nightly",
            "finding_verdict",
            "API token nightly closed lead 16 on the verdict of its investigation.",
        ),
        ("anonymous", None, "An analyst opened investigation inv-16 on lead 16."),
        (None, "finding_verdict", "An analyst closed lead 16 on the verdict of its investigation."),
    ],
)
def test_a_close_with_an_investigation_names_the_hand_and_the_act(
    by: str | None, reason: str | None, words: str
) -> None:
    """The hint said "An analyst opened investigation" for a close on a verdict.

    soc-ai opened that investigation, and a colleague closed the lead on it.
    """
    lead = _promoted({"action": "promoted", "by": by, "reason": reason})
    assert _hint(lead, "hunt") == f"{words} Reopen it before you hunt it."


def test_the_newest_close_with_an_investigation_decides() -> None:
    first = {"action": "promoted", "by": "casey", "reason": None}
    reopened = {"action": "reopened", "by": "casey"}
    newest = {"action": "promoted", "by": "avery", "reason": "finding_verdict"}
    assert _hint(_promoted(first, reopened, newest)) == (
        "avery closed lead 16 on the verdict of its investigation. Reopen it before you close it."
    )


def test_a_lead_with_no_record_of_the_close_names_no_person() -> None:
    """NEGATIVE CONTROL: a record of an earlier version holds no decision."""
    assert _hint(_promoted()) == (
        "An analyst opened investigation inv-16 on lead 16. Reopen it before you close it."
    )
