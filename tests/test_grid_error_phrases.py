"""A refused grid query reads as a sentence on the hunt page (lab round 2026-11-22, AN3).

One grid error wrote seven catalog hunts "Could not run". The finding detail
showed the raw ``ApiError(503, 'cluster_block_exception', ...)``, because the
phrase table had no needle for it and ``plain_error`` returned the raw text.
"""

from __future__ import annotations

import pytest
from soc_ai.hunting.execute import SpecRun
from soc_ai.hunting.findings import candidate_findings, plain_error, restate_failure, spec_report
from soc_ai.hunting.spec import CATALOG_DIR, HuntSpec, load_catalog

_BLOCKED = (
    "precondition: ApiError(503, 'cluster_block_exception', "
    "'blocked by: [SERVICE_UNAVAILABLE/2/no master];')"
)
_UNNAMED = "detection: ApiError(500, 'some_new_exception', 'shard 3 of logs-*')"


def _spec() -> HuntSpec:
    return next(s for s in load_catalog(CATALOG_DIR).values() if s.evaluator == "match")


def _failed(error: str) -> SpecRun:
    spec = _spec()
    return SpecRun(spec.id, "now-1h", "now", False, 0, 0, error=error)


def test_a_blocked_cluster_reads_as_a_sentence() -> None:
    assert plain_error(_BLOCKED) == "The grid blocked the query during the precondition query."


def test_the_failed_run_finding_holds_no_raw_error() -> None:
    for error in (_BLOCKED, _UNNAMED):
        run = _failed(error)
        [finding] = candidate_findings(_spec(), run)
        narrative = spec_report(_spec(), run)["narrative"]
        for text in (finding["detail"], narrative):
            assert "ApiError" not in text
            assert "_exception" not in text
            assert "logs-*" not in text


def test_an_error_with_no_phrase_gets_the_general_sentence() -> None:
    [finding] = candidate_findings(_spec(), _failed(_UNNAMED))
    assert finding["detail"].endswith(
        "The grid returned an error during the detection query. "
        "The application log holds the text of the error."
    )


def test_a_stored_blocked_row_reads_in_todays_words() -> None:
    """A hunt stored before this build holds the raw text. The page maps it on read."""
    stored = "The analytic dcsync could not run on the grid. The result is unknown. " + _BLOCKED
    assert restate_failure(stored) == (
        "The analytic dcsync could not run on the grid. The result is unknown. "
        "The grid blocked the query during the precondition query."
    )


# --- Negative controls: the known phrases map as before -----------------------


@pytest.mark.parametrize(
    ("raw", "sentence"),
    [
        (
            "precondition: ConnectionTimeout caused by TimeoutError(...)",
            "The data source did not answer in time during the precondition query.",
        ),
        (
            "detection: ConnectionError(Connection refused)",
            "The data source did not accept a connection during the detection query.",
        ),
        (
            "AuthenticationException(401, 'security_exception')",
            "The data source rejected the credentials.",
        ),
        (
            "detection: AuthorizationException(403, 'security_exception')",
            "The data source refused the query during the detection query.",
        ),
        (
            "precondition: BadRequestError(400, 'search_phase_execution_exception')",
            "The data source rejected the query during the precondition query.",
        ),
    ],
)
def test_the_known_phrases_map_as_before(raw: str, sentence: str) -> None:
    assert plain_error(raw) == sentence


def test_plain_error_still_returns_an_unknown_text_unchanged() -> None:
    """The callers that test ``plain != raw`` keep their own default."""
    assert plain_error(_UNNAMED) == _UNNAMED


def test_a_stored_sentence_in_todays_words_stays_as_it_is() -> None:
    """The general sentence is no rewrite of a tail that is already a sentence."""
    stored = (
        "The analytic x could not run on the grid. The result is unknown. "
        "The data source did not answer in time during the precondition query."
    )
    assert restate_failure(stored) == stored
