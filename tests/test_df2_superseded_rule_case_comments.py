"""A failed investigation alone adds no automatic comment to a case (X-03).

A campaign with a case gets one comment for a new machine and for a higher
stage, with no press. A verdict that a person sets on a failed investigation
counts for the campaign. The comment waits until a complete investigation of
the campaign shows the same machine or the same stage.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.store.models import Investigation
from sqlalchemy import select

from tests.test_campaign_case import (  # noqa: F401 - the fixture
    TARGET_2,
    _add_run,
    _do,
    _opened,
    _so,
    _step,
    client,
)

_PERSON = {"resolution": {"resolved_via": "manual", "resolved_by": "analyst1"}}
_CAUSES = pytest.mark.parametrize(
    ("run", "words"),
    [({"dst": TARGET_2}, "web-2"), ({"report": {"stage": "access"}}, "the stage Access")],
    ids=["machine", "stage"],
)


def _set_status(client: TestClient, alert_id: str, status: str) -> None:  # noqa: F811
    async def work(db: Any) -> None:
        row = await db.scalar(select(Investigation).where(Investigation.alert_es_id == alert_id))
        row.status, row.report = status, {**(row.report or {}), **_PERSON}
        await db.commit()

    _do(client, work)


def _waiting_change(client: TestClient, run: dict[str, Any]) -> None:  # noqa: F811
    """A change of the campaign whose comment Security Onion did not take."""
    _opened(client)
    _so(client).comment_status = 500
    _add_run(client, "alert-0101", **run)
    _so(client).comment_status = 200
    assert len(_so(client).comments) == 1, "the comment that was refused"


@_CAUSES
@pytest.mark.parametrize("status", ["error", "cancelled", "interrupted"])
def test_a_failed_investigation_alone_adds_no_comment(
    client: TestClient,  # noqa: F811
    status: str,
    run: dict[str, Any],
    words: str,
) -> None:
    _waiting_change(client, run)
    _set_status(client, "alert-0101", status)
    assert _step(client) == 0
    assert len(_so(client).comments) == 1
    # The comment waits. It goes when the investigation that shows the fact is complete.
    _set_status(client, "alert-0101", "complete")
    assert _step(client) == 1
    _refused, comment = _so(client).comments
    assert words in comment["description"]


@_CAUSES
def test_a_failed_investigation_holds_no_comment_of_a_complete_one(
    client: TestClient,  # noqa: F811
    run: dict[str, Any],
    words: str,
) -> None:
    """The control: another investigation of the campaign failed, and it shows an older fact."""
    _waiting_change(client, run)
    _set_status(client, "alert-0001", "error")
    assert _step(client) == 1
    _refused, comment = _so(client).comments
    assert words in comment["description"]
