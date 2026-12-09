"""The body of a comment press, as the execute route reads it (review 2026-11-22, C3).

The comment card of the investigation page sends ``caseId`` with the press.
The route compares it with the case that the records of soc-ai give, and it
compares only when the key is present. The row of the pending-action list
sends no ``caseId``. No test fixed the answer for that body on an
investigation that a campaign with a case holds.

A press with no ``caseId`` writes to the case that the server binds. It
never widens the target: the case id of the model is no target, and an
investigation with no case writes nothing. The frontend half is
``frontend/src/lib/api.executeAction.caseId.test.ts``, which reads the key on
the wire.

The data is synthetic. The grid and Security Onion are fakes.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.test_campaign_case import (  # noqa: F401 - ``client`` is the shared fixture
    _press,
    _so,
    client,
)
from tests.test_comment_case import _comment_card, _execute, _seed


def test_a_press_with_no_case_id_writes_to_the_case_that_the_server_binds(
    client: TestClient,  # noqa: F811
) -> None:
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    assert _comment_card(client, runs["a"])["case"]["id"] == "case-77"
    res = _execute(client, runs["a"])
    assert res.status_code == 200, res.text
    body = res.json()
    assert (body["status"], body["detail"]) == ("executed", "Comment added to case case-77.")
    # The model wrote CASE-EVIL. The server bound the case of the campaign.
    assert _so(client).comments == [
        {"caseId": "case-77", "description": "The upload used port 8080."}
    ]
    done = _comment_card(client, runs["a"])
    assert (done["applied"], done["case"]["id"]) == (True, "case-77")


def test_the_key_on_the_wire_is_the_key_that_the_route_compares(
    client: TestClient,  # noqa: F811
) -> None:
    """The console posts ``caseId``. With that key the route refuses another case."""
    runs = _seed(client)
    _press(client, runs["A"])
    res = _execute(client, runs["a"], {"caseId": "case-other"})
    assert (res.status_code, res.json()["detail"]["reason"]) == (409, "case_changed")
    assert _so(client).comments == []
    # The same press with the case of the card writes one comment.
    assert _execute(client, runs["a"], {"caseId": "case-77"}).status_code == 200
    assert [c["caseId"] for c in _so(client).comments] == ["case-77"]


def test_a_press_with_no_case_id_writes_nothing_when_no_case_covers_the_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL. Campaign A has a case. No other investigation reaches it."""
    runs = _seed(client, model_case="case-77")
    _press(client, runs["A"])
    held_by_b = _execute(client, runs["b"])
    assert (held_by_b.status_code, held_by_b.json()["detail"]["reason"]) == (
        409,
        "no_campaign_case",
    )
    alone = _execute(client, runs["alone"])
    assert (alone.status_code, alone.json()["detail"]["reason"]) == (400, "no_case_for_comment")
    assert _so(client).comments == []
