"""A group acknowledge states that a cluster did not answer its read (X-05).

With ``skip_unavailable=true``, a remote cluster that does not answer is
skipped, and the answer is HTTP 200 with no error. The group acknowledge wrote
the alerts that it read and answered as a complete one, so the rule left the
Alerts list while alerts of the skipped cluster stayed open.

The answer of the grid is the raw one, so the note of the client is a part of
the test. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

_RULE = "ET SCAN Placeholder Rule"


@pytest.fixture
def es() -> AsyncMock:
    return AsyncMock()


@pytest.fixture
def client(settings_kratos: Settings, es: AsyncMock) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _hit(idx: int, *, acked: bool) -> dict[str, Any]:
    return {
        "_id": f"ev-{idx}",
        "_source": {
            "@timestamp": "2026-12-20T00:00:00Z",
            "event": {"acknowledged": acked, "severity_label": "high"},
            "rule": {"name": _RULE},
        },
    }


def _answer(hits: list[dict[str, Any]], *, skipped: int) -> dict[str, Any]:
    return {
        "took": 1,
        "timed_out": False,
        "_shards": {"total": 4, "successful": 4, "skipped": 0, "failed": 0},
        "_clusters": {
            "total": 2,
            "successful": 2 - skipped,
            "skipped": skipped,
            "running": 0,
            "partial": 0,
            "failed": 0,
        },
        "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits},
    }


def _press(client: TestClient, es: AsyncMock, answers: Any) -> tuple[dict[str, Any], list[str]]:
    writes: list[str] = []

    async def write(_tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, None]:
        writes.append(str(args["alert_id"]))
        return {"acknowledged": True}, None

    es.search = AsyncMock(side_effect=answers)
    with patch("soc_ai.tools.write_exec.execute_write_tool", write):
        res = client.post("/api/v1/alerts/ack-group", json={"rule_name": _RULE})
    assert res.status_code == 200, res.text
    return res.json(), writes


@pytest.mark.parametrize("skipped", [1, 0], ids=["skipped_cluster", "whole_read"])
def test_the_answer_states_an_incomplete_read(
    client: TestClient, es: AsyncMock, skipped: int
) -> None:
    page = _answer([_hit(1, acked=False), _hit(2, acked=False)], skipped=skipped)
    body, writes = _press(client, es, lambda **_kw: page)
    # The alerts of the read take their write in both cases.
    assert sorted(writes) == ["ev-1", "ev-2"]
    assert (body["acked"], body["remaining"], body["capped"]) == (2, 0, False)
    assert body["read_incomplete"] is bool(skipped)


def test_a_press_with_nothing_to_write_states_it_too(client: TestClient, es: AsyncMock) -> None:
    """Only the second read, of the handled alerts, met the skipped cluster."""
    answers = [_answer([], skipped=0), _answer([_hit(1, acked=True)], skipped=1)]
    body, writes = _press(client, es, answers)
    assert writes == []
    assert (body["acked"], body["already_acked"]) == (0, 1)
    assert body["read_incomplete"] is True


def test_control_one_incomplete_press_does_not_mark_the_next(
    client: TestClient, es: AsyncMock
) -> None:
    for skipped in (1, 0):
        page = _answer([_hit(1, acked=False)], skipped=skipped)
        body, _writes = _press(client, es, lambda **_kw: page)  # noqa: B023 - used in this turn
        assert body["read_incomplete"] is bool(skipped)


# ── The count before the press, and the escalate (review 1) ────────────────

_SCOPE = "/api/v1/alerts/ack-group/scope"
_UNREAD = "soc-ai did not read every alert of this alert group. Some alerts can still be open."


def _scope(client: TestClient, es: AsyncMock, hits: list[dict[str, Any]], skipped: int) -> Any:
    es.search = AsyncMock(side_effect=lambda **_kw: _answer(hits, skipped=skipped))
    res = client.get(_SCOPE, params={"rule_name": _RULE})
    assert res.status_code == 200, res.text
    return res.json()


@pytest.mark.parametrize(
    ("acked", "whole", "short"),
    [
        (
            None,
            "soc-ai has no alert of this rule to acknowledge from the last 24 hours.",
            "soc-ai found no alert of this rule to acknowledge from the last 24 hours.",
        ),
        (
            True,
            "Security Onion already holds the alerts of this rule as acknowledged or on a case. "
            "The press records your decision. It writes nothing to Security Onion.",
            "Each alert of this rule that soc-ai read is already acknowledged or on a case. "
            "The press records your decision. It writes nothing to Security Onion.",
        ),
        (
            False,
            "Acknowledge 1 alert of this rule from the last 24 hours.",
            "Acknowledge 1 alert of this rule from the last 24 hours.",
        ),
    ],
    ids=["no_alert", "handled", "open"],
)
def test_the_count_before_the_press_states_an_incomplete_read(
    client: TestClient, es: AsyncMock, acked: bool | None, whole: str, short: str
) -> None:
    hits = [] if acked is None else [_hit(1, acked=acked)]
    body = _scope(client, es, hits, 1)
    assert body["count"] == (1 if acked is False else 0)
    assert body["sentence"] == f"{short} {_UNREAD}"
    assert body["read_incomplete"] is True
    control = _scope(client, es, hits, 0)
    assert (control["sentence"], control["read_incomplete"]) == (whole, False)


@pytest.mark.parametrize("skipped", [1, 0], ids=["skipped_cluster", "whole_read"])
def test_a_group_escalate_states_an_incomplete_read(
    client: TestClient, es: AsyncMock, skipped: int
) -> None:
    es.search = AsyncMock(side_effect=lambda **_kw: _answer([], skipped=skipped))
    res = client.post("/api/v1/alerts/escalate-group", json={"rule_name": _RULE})
    assert res.status_code == 200, res.text
    assert res.json()["escalated"] == 0
    assert res.json()["read_incomplete"] is bool(skipped)
