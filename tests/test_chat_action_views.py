"""The read views of the chat: GET replays of the console routes, fixed paths only.

``list_records`` and ``get_record`` replay a GET route with the caller of the
turn, so the count in the chat equals the count on the page. A filter that the
route does not declare is refused: a route ignores an unknown query parameter,
and the count would then not obey the filter.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui.chat_actions.views import console_href, project, window_label

from tests.chat_action_helpers import ORIGIN, app_client, seed


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def view(client: TestClient, record_type: str, **body: Any) -> dict[str, Any]:
    res = client.post(
        "/api/v1/probe/view", json={"record_type": record_type, **body}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def test_a_list_read_counts_what_the_route_counts(client: TestClient) -> None:
    ids = seed(client, [40, 50, 2])
    until = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    out = view(client, "probe", typed={"until": until, "limit": 1})
    assert out["total"] == 2
    assert out["shown"] == 1
    assert out["more"] is True
    row = out["rows"][0]
    assert row["id"] in ids[:2]
    assert row["type"] == "investigation"
    assert row["href"] == f"/investigation/{row['id']}"
    assert out["window"].startswith("The window ends at ")
    assert out["console_href"].startswith("/investigations?range=custom&from=1970-01-01")


def test_the_real_investigation_list_replays_with_the_caller(client: TestClient) -> None:
    ids = seed(client, [1, 2])
    out = view(client, "investigations", typed={"limit": 5})
    assert "error" not in out, out
    assert {r["id"] for r in out["rows"]} >= set(ids)
    assert out["console_href"] == "/investigations?range=all"


def test_a_filter_that_the_route_lacks_is_refused(client: TestClient) -> None:
    out = view(client, "needs_you", typed={"verdict": "true_positive"})
    assert out["error"] == "bad_filter"
    # /hosts declares no verdict: the read refuses and does not count wrong.
    out = view(client, "hosts", typed={"verdict": "true_positive"})
    assert out["error"] == "bad_filter"
    assert "has no filter verdict" in out["hint"]
    # Lane D gave /hosts a window, so the same read with since is no refusal.
    out = view(client, "hosts", typed={"since": "2026-12-01T00:00:00Z"})
    assert out.get("error") != "bad_filter", out
    out = view(client, "probe", typed={"color": "red"})
    assert out["error"] == "bad_filter"


def test_an_unknown_type_a_bad_window_and_no_app_are_refused(client: TestClient) -> None:
    assert view(client, "secrets")["error"] == "unknown_type"
    out = view(
        client, "probe", typed={"since": "2026-12-02T00:00:00Z", "until": "2026-12-01T00:00:00Z"}
    )
    assert out["error"] == "bad_window"
    assert view(client, "probe", typed={"since": "yesterday"})["error"] == "bad_window"
    assert view(client, "probe", no_app=True)["error"] == "replay_unavailable"


def test_a_record_read_and_a_missing_record(client: TestClient) -> None:
    (inv_id,) = seed(client, [1])
    out = view(client, "probe", id=inv_id)
    assert out["id"] == inv_id
    assert out["href"] == f"/investigation/{inv_id}"
    assert view(client, "probe", id="INV-404")["error"] == "not_found"
    assert view(client, "needs_you", id="x")["error"] == "unknown_type"


def test_the_words_and_the_links_of_a_view() -> None:
    since = datetime(2026, 12, 1, 0, 0)
    until = datetime(2026, 12, 8, 12, 30)
    assert window_label(None, None) == "The filter reads items at any age."
    assert window_label(since, None) == "The window starts at 2026-12-01 00:00 UTC."
    assert window_label(None, until) == "The window ends at 2026-12-08 12:30 UTC."
    assert window_label(since, until) == (
        "The window is 2026-12-01 00:00 UTC to 2026-12-08 12:30 UTC."
    )
    assert console_href("/needs-you", None, None, extra={"type": "rule"}) == (
        "/needs-you?range=all&type=rule"
    )
    assert console_href("/needs-you", since, until) == (
        "/needs-you?range=custom&from=2026-12-01T00%3A00%3A00.000Z&to=2026-12-08T12%3A30%3A00.000Z"
    )
    # A page with no preset of all time reads range=all as its default: the
    # link holds the custom window of all time (integration, 2026-12-15).
    now = datetime(2026, 12, 15, 9, 0)
    assert console_href("/notifications", None, None, now=now) == (
        "/notifications?range=custom&from=1970-01-01T00%3A00%3A00.000Z"
        "&to=2026-12-15T09%3A00%3A00.000Z"
    )
    assert console_href("/hunts", None, None, now=now, extra={"tab": "hunts"}).startswith(
        "/hunts?range=custom&from=1970-01-01"
    )
    assert console_href("/campaigns", None, None) == "/campaigns?range=all"
    row = project({"ruleKey": "k1", "ruleName": "x" * 300, "at": "t", "secret": "no"}, "rule")
    assert row["id"] == "k1"
    assert len(row["title"]) == 200
    assert "secret" not in row
    assert row["href"] == "/needs-you/rule/k1"
