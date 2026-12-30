"""The words of a hunt on the list, the page and the bell (visual dogfood, second pass)."""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.agent.hunt import HuntReport
from soc_ai.api import hunt_runner
from soc_ai.hunting import earlier, outcome
from soc_ai.hunting.outcome import outcome_headline

_MODEL_TEXT = "The hunt cannot determine the answer.\n\nThe model read no row."


def _headline(narrative: str) -> str | None:
    return outcome_headline("could_not_run", "error", [], narrative)


@pytest.mark.parametrize(
    ("mark", "headline"),
    [
        (
            lambda r: hunt_runner._mark_grid_outage(r, 2),
            "Grid unavailable. The hunt could not read the network. Both grid queries failed.",
        ),
        (
            lambda r: hunt_runner._mark_queries_rejected(r, 3),
            "The grid rejected every query. The hunt read nothing. "
            "The grid rejected all 3 queries as invalid.",
        ),
        (
            hunt_runner._mark_no_grid_reads,
            "No grid reads. The hunt did not query the network. No grid query ran.",
        ),
    ],
    ids=["outage", "rejected", "no-reads"],
)
def test_the_headline_of_a_blind_hunt_states_the_outage_and_the_queries(
    mark: Any, headline: str
) -> None:
    """HHC-34: six sentences stood under the chip, with the text of the model."""
    report = mark(HuntReport(narrative=_MODEL_TEXT))
    assert _headline(report.narrative) == headline
    # The stored narrative keeps each sentence.
    assert "Nothing below rules anything out." in report.narrative
    assert report.narrative.endswith(_MODEL_TEXT)
    # The window line of the gate can stand on each side of the banner.
    fact = earlier.Confirmed(phrase="a true positive on 10.20.30.5", hosts=("10.20.30.5",))
    line = earlier.all_clear_line([fact])
    assert _headline(f"{line}\n\n{report.narrative}") == headline


@pytest.mark.parametrize(
    ("banner", "headline"),
    [
        (
            "**Grid unavailable. This hunt could not read the network.** All 3 grid queries "
            "failed and none succeeded, so nothing below rules anything out. The write-up that "
            "follows was produced without grid data.",
            "Grid unavailable. This hunt could not read the network. "
            "All 3 grid queries failed and none succeeded.",
        ),
        (
            "**Every grid query was rejected \u2014 this hunt read nothing.** All 2 queries were "
            "rejected as invalid and none succeeded, so nothing below rules anything out. The "
            "write-up that follows was produced without grid data.",
            "Every grid query was rejected \u2014 this hunt read nothing. "
            "All 2 queries were rejected as invalid and none succeeded.",
        ),
        (
            "**No grid reads. This hunt never queried the network.** Not one grid query ran, so "
            "nothing below rules anything out. The write-up that follows was produced without "
            "grid data.",
            "No grid reads. This hunt never queried the network. Not one grid query ran.",
        ),
    ],
    ids=["outage", "rejected", "no-reads"],
)
def test_the_headline_of_an_older_blind_hunt_is_short_too(banner: str, headline: str) -> None:
    assert _headline(f"{banner}\n\n{_MODEL_TEXT}") == headline


@pytest.mark.parametrize(
    "text",
    [
        "The model gateway refused the request.\n\nSelect Hunt again.",
        "No grid reads are in this text.\n\nNothing below rules anything out.",
        "**The hunt stopped.** Nothing below rules anything out.\n\nThe second paragraph.",
    ],
)
def test_a_crash_text_with_no_banner_stays_whole(text: str) -> None:
    """NEGATIVE CONTROL: only a banner of a blind hunt makes the headline shorter."""
    assert outcome.could_not_run_reason("error", [], text) == text


def test_the_count_sentence_joins_its_parts_with_commas() -> None:
    """HHC-32: a separator stood before "of 1 threat finding"."""
    one = outcome.FindingVerdicts(total=1, threats=1)
    assert (
        outcome.threat_count_sentence(one) == "1 confirmed, 0 need more info, of 1 threat finding"
    )
    four = outcome.FindingVerdicts(total=4, threats=2, false_positives=1)
    assert outcome.threat_count_sentence(four) == (
        "2 confirmed, 1 false positive, 1 needs more info, of 4 threat findings"
    )
    # NEGATIVE CONTROL: three readers split this label at its separator.
    none = outcome.FindingVerdicts(total=1)
    assert outcome.not_confirmed_label(none) == (
        "Did not confirm a threat \u00b7 1 finding needs more info"
    )
