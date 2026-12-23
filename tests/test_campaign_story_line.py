"""The short story line of a campaign on Needs you.

The detail lane of wave 2b (E2) leads the campaign page with "What happened",
the stages in the order of time. The Needs you row of a campaign still read
"The campaign has no decision." The row now states the first step and, with
more stages, the last step, in the words of frontend/src/lib/campaignStory.ts.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui.routes_meta import _campaign_items
from soc_ai.campaigns.ladder import held_by
from soc_ai.campaigns.story import gap_words, story_line

T0 = datetime(2026, 12, 21, 13, 27)


def _step(stage: str, minutes: int | None, run: str | None, reached: bool = True) -> Any:
    at = T0 + timedelta(minutes=minutes) if minutes is not None else None
    return SimpleNamespace(stage=stage, reached=reached, first_at=at, proof_run_id=run)


def _member(run: str, src: str | None, dst: str | None, src_ip: str | None = None) -> Any:
    return SimpleNamespace(
        run_id=run,
        source_key=src,
        target_key=dst,
        source_address=src_ip,
        target_address="198.51.100.9",
    )


PARTIES = [
    SimpleNamespace(machine_key="m-jump", name="jump01", addresses=["10.0.0.5"]),
    SimpleNamespace(machine_key="m-fs", name=None, addresses=["10.0.0.9"]),
]
MEMBERS = [
    _member("r1", "m-jump", "m-fs"),
    _member("r2", "m-jump", "m-fs"),
    _member("r3", None, None, "192.0.2.4"),
]


def test_one_stage_states_its_time_and_its_two_machines() -> None:
    line = story_line([_step("access", 0, "r1")], MEMBERS, PARTIES)
    # A party with no name reads as its first address, as on the page.
    assert line == "2026-12-21 13:27 UTC: Access, from jump01 to 10.0.0.9."


def test_more_stages_state_the_first_and_the_last_step() -> None:
    ladder = [
        _step("action", 40, "r3"),
        _step("attempt", 0, "r1"),
        _step("access", 6, "r2"),
        _step("movement", None, None, reached=False),
    ]
    line = story_line(ladder, MEMBERS, PARTIES)
    assert line == (
        "2026-12-21 13:27 UTC: Attempt, from jump01 to 10.0.0.9. "
        "40 minutes later: Action on the target, from 192.0.2.4 to 198.51.100.9."
    )


def test_a_lower_stage_with_a_later_proof_states_its_first_proof() -> None:
    ladder = [_step("access", 6, "r2"), _step("action", 0, "r1")]
    assert story_line(ladder, MEMBERS, PARTIES) == (
        "2026-12-21 13:27 UTC: Action on the target, from jump01 to 10.0.0.9. "
        "6 minutes later: first proof of Access, from jump01 to 10.0.0.9."
    )


def test_a_lower_last_stage_reads_the_step_that_the_line_leaves_out() -> None:
    ladder = [_step("attempt", 0, "r1"), _step("action", 3, "r2"), _step("access", 6, "r2")]
    line = story_line(ladder, MEMBERS, PARTIES)
    assert line is not None
    assert line.endswith("6 minutes later: first proof of Access, from jump01 to 10.0.0.9.")


def test_the_first_proof_words_hold_for_a_stage_with_no_inferred_time() -> None:
    """The guide said that the timeline infers the time of each such stage. It does for Access."""
    ladder = [_step("reconnaissance", 6, "r2"), _step("attempt", 0, "r1")]
    line = story_line(ladder, MEMBERS, PARTIES)
    assert line is not None
    assert "6 minutes later: first proof of Reconnaissance" in line
    assert held_by({s.stage: s.first_at for s in ladder}) == {}
    assert set(held_by({"access": T0 + timedelta(minutes=6), "action": T0})) == {"access"}


def test_negative_control_no_reached_stage_gives_no_line() -> None:
    ladder = [_step("access", None, "r1"), _step("action", 5, "r1", reached=False)]
    assert story_line(ladder, MEMBERS, PARTIES) is None


def test_a_stage_with_no_proof_states_no_machines() -> None:
    assert (
        story_line([_step("access", 0, None)], MEMBERS, PARTIES) == "2026-12-21 13:27 UTC: Access."
    )


def test_the_gap_words_of_the_console() -> None:
    assert gap_words(T0, T0 + timedelta(seconds=20)) == "In the same minute"
    assert gap_words(T0, T0 + timedelta(minutes=1)) == "1 minute later"
    assert gap_words(T0, T0 + timedelta(minutes=90)) == "2 hours later"
    assert gap_words(T0, T0 + timedelta(days=2)) == "2026-12-23 13:27 UTC"


def _row(cid: int) -> Any:
    return SimpleNamespace(
        id=cid,
        title="jump01 against fs01",
        stage="access",
        alerts=None,
        targets=(),
        actors=(),
        targets_more=0,
        waits_since=T0,
        first_event=T0,
        last_event=T0,
        status="open",
        since_decision=None,
    )


def test_the_row_states_the_story_and_keeps_the_old_sentence_with_none() -> None:
    story = "2026-12-21 13:27 UTC: Access, from jump01 to 10.0.0.9."
    told, untold = _campaign_items([_row(1), _row(2)], stories={1: story})
    assert told.why == story
    # NEGATIVE CONTROL: a campaign with no story keeps the old sentence.
    assert untold.why == ny_facts.CAMPAIGN_WHY
