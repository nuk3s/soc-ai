"""Lane server-guards of the second repair wave, X-02: a denial that names a session.

Under an authorization that holds, no open question can say that the authorization is
missing. A gap of the evidence stays.
"""

from __future__ import annotations

import pytest
from soc_ai.api.webui._timeline import open_question_gap
from soc_ai.store.authorized_activity import denies_activity_authorization, questions_for_mark

from tests.test_p162_verdict_text_readers import _inv, _mark

OWNER = "Who owns the source?"


@pytest.mark.parametrize(
    "denial",
    [
        "No authorized login explains this session.",
        "No authorized user session explains it.",
        "No evidence shows whether this session is by an authorized user.",
        "No authorized login accounts for this session.",
        "No authorized user can account for the login.",
        "No authorized logins account for these sessions.",
        "The session is not explained by an authorized login.",
        "It is not known whether the session was opened by an authorised account.",
    ],
)
def test_a_denial_that_names_a_session_goes_under_a_mark(denial: str) -> None:
    assert questions_for_mark([denial, OWNER], _mark()) == [OWNER]
    report = {"verdict": "needs_more_info", "summary": denial}
    assert open_question_gap(report, _inv(report, None), [], _mark()) is None
    # No mark, and a mark that an analyst revoked: the question stays.
    for mark in (None, _mark(holds=False)):
        assert questions_for_mark([denial, OWNER], mark) == [denial, OWNER]


@pytest.mark.parametrize(
    "gap",
    [
        "No record shows which authorized account made these connections.",
        "The authorized_keys file was not read.",
        "The authorized_keys file was not read, and it can explain the login.",
        "No authorized key explains this login.",
        "No record shows whether the key was used by an authorized user.",
        "No record shows which authorized account explains this session.",
        "No record explains how the authorized user opened the session.",
        "No record shows the authorized account for this session.",
        "No record lists the authorized accounts for the login.",
        "The authorization log of the server does not explain the login.",
        "No record shows that the session was opened by an authorized account.",
    ],
)
def test_a_gap_of_the_evidence_stays_under_a_mark(gap: str) -> None:
    """NEGATIVE CONTROLS: an authorization of the activity does not close them."""
    assert not denies_activity_authorization(gap)
    assert questions_for_mark([gap], _mark()) == [gap]
