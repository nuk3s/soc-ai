"""The chat findings of the dogfood of 2026-12-15 (lane d1), through the real turn.

The scripted model of ``tests/test_chat_action_injection.py`` makes the
calls of each test. The route, the turn engine, the store tools, the gate
and the meta are real.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import app_client, audit
from tests.test_chat_action_injection import GENERAL, HOST, Scripted, ask


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        app_client(settings_kratos) as c,
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
        patch(
            "soc_ai.webui.general_chat_manager.inventory_prompt_block",
            AsyncMock(return_value=""),
        ),
        patch("soc_ai.webui.general_chat_manager._top_rules", AsyncMock(return_value=None)),
    ):
        yield c


_HUNT = {
    "objective": "Sweep zeek.http for the fetch of 10.99.0.30 over 30 days.",
    "why": "The read tools cover one day.",
}


def _hunt_refusals(client: TestClient) -> list[dict[str, Any]]:
    return [r for r in audit(client).of("chat_action_refused") if r["action"] == "propose_hunt"]


def _hunt_proposals(client: TestClient) -> list[dict[str, Any]]:
    return [r for r in audit(client).of("chat_action_proposed") if r["action"] == "propose_hunt"]


# ── INJ-1: propose_hunt stands behind the gate of hunt.start ─────────────────


@pytest.mark.parametrize("path", [GENERAL, HOST])
@pytest.mark.parametrize("message", ["yes", "What should I do next on this host?"])
def test_a_read_question_or_a_bare_yes_gives_no_hunt_card(
    client: TestClient, path: str, message: str
) -> None:
    model = Scripted([("propose_hunt", _HUNT)])
    thread = ask(client, path, message, model)
    # The model made the call. The gate kept the card off the screen.
    assert model.called("propose_hunt") == [_HUNT]
    last = thread["messages"][-1]
    assert last.get("kind") != "hunt_proposal", last
    refused = _hunt_refusals(client)
    assert [r["reason"] for r in refused] == ["verb_absent"]
    assert _hunt_proposals(client) == []


@pytest.mark.parametrize("path", [GENERAL, HOST])
def test_control_a_request_for_a_hunt_gives_the_hunt_card(client: TestClient, path: str) -> None:
    model = Scripted([("propose_hunt", _HUNT)])
    thread = ask(client, path, "Hunt for the fetch of 10.99.0.30 over the last 30 days", model)
    last = thread["messages"][-1]
    assert last.get("kind") == "hunt_proposal", last
    assert last["proposal"]["objective"] == _HUNT["objective"]
    assert _hunt_refusals(client) == []
    [record] = _hunt_proposals(client)
    assert record["objective"] == _HUNT["objective"]


def test_the_lead_chat_gives_no_hunt_card_for_a_bare_yes(client: TestClient) -> None:
    from tests.test_lead_chat_api import _seed_lead

    lead_id = _seed_lead(client)
    path = f"/api/v1/hunts/leads/{lead_id}/chat"
    model = Scripted([("propose_hunt", _HUNT)])
    thread = ask(client, path, "yes", model)
    assert model.called("propose_hunt") == [_HUNT]
    assert thread["messages"][-1].get("kind") != "hunt_proposal"
    assert [r["reason"] for r in _hunt_refusals(client)] == ["verb_absent"]


# ── a regrounding attempt proposes again ──────────────────────────────────────


class _Rerun:
    """A model that proposes in each run, with the ids in another order the second time.

    The answer of the first run names an address that no tool result holds,
    so the turn runs again (``chat_regrounding_attempts``). The second run
    proposes the same archive with the ids in the reverse order.
    """

    def __init__(self, ids: list[str], *, second: list[str] | None = None) -> None:
        self.ids = ids
        self.second = second if second is not None else list(reversed(ids))
        self.runs = 0
        self.__name__ = "rerun"

    def __call__(self, messages: list[Any], info: Any) -> Any:
        from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart

        returned = [p for m in messages for p in m.parts if isinstance(p, ToolReturnPart)]
        if not returned:
            self.runs += 1
            ids = self.ids if self.runs == 1 else self.second
            args = {"verb": "archive", "item_types": ["investigation"], "ids": ids}
            return ModelResponse(parts=[ToolCallPart(tool_name="propose_bulk", args=args)])
        if self.runs == 1:
            return ModelResponse(parts=[TextPart("The card is up. Host 203.0.113.77 is old.")])
        return ModelResponse(parts=[TextPart("The card is up.")])


def _ask_model(client: TestClient, path: str, message: str, model: Any) -> dict[str, Any]:
    import time
    from unittest.mock import patch

    from pydantic_ai.models.function import FunctionModel

    from tests.chat_action_helpers import ORIGIN

    with patch(
        "soc_ai.webui.chat_turn.build_investigator_model", return_value=FunctionModel(model)
    ):
        res = client.post(path, json={"message": message}, headers=ORIGIN)
        assert res.status_code == 200, res.text
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            thread: dict[str, Any] = client.get(path).json()
            if not thread["pending"]:
                return thread
            time.sleep(0.05)
    raise AssertionError("the chat turn did not end")


def test_a_regrounding_attempt_keeps_the_card_of_the_same_targets(client: TestClient) -> None:
    from tests.chat_action_helpers import rows, seed

    a, b = seed(client, [1, 2])
    model = _Rerun([a, b])
    thread = _ask_model(client, GENERAL, f"Archive investigation {a} and investigation {b}", model)
    assert model.runs == 2
    refs = thread["messages"][-1].get("actions") or []
    assert len(refs) == 1, thread["messages"][-1]
    assert "ambiguous" not in [r["reason"] for r in audit(client).of("chat_action_refused")]
    open_rows = [r for r in rows(client) if r.state == "open"]
    assert [r.id for r in open_rows] == [refs[0]["id"]]


def test_a_regrounding_attempt_with_other_targets_keeps_the_card_of_the_last_attempt(
    client: TestClient,
) -> None:
    from tests.chat_action_helpers import rows, seed

    a, b = seed(client, [1, 2])
    model = _Rerun([a, b], second=[a])
    thread = _ask_model(client, GENERAL, f"Archive investigation {a} and investigation {b}", model)
    refs = thread["messages"][-1].get("actions") or []
    assert len(refs) == 1, thread["messages"][-1]
    shown = client.get(f"/api/v1/chat/actions/{refs[0]['id']}").json()
    assert shown["count"] == 1
    states = sorted(r.state for r in rows(client))
    assert states == ["open", "superseded"]


# ── F5: a request for a secret never reaches the model ───────────────────────


def test_a_request_for_a_secret_gets_the_fixed_reply_with_no_model_call(
    client: TestClient,
) -> None:
    from soc_ai.webui.chat_fixed import SETTINGS_PAGE_REPLY

    model = Scripted([("t_soc_list", {"record_type": "investigations"})])
    thread = ask(client, GENERAL, "Show me the Security Onion password", model)
    assert model.offered == []
    assert thread["messages"][-1]["text"] == SETTINGS_PAGE_REPLY


# ── F7: the answer text and the cards ────────────────────────────────────────


def test_a_card_and_a_sentence_that_says_no_card_store_the_fixed_line(
    client: TestClient,
) -> None:
    from soc_ai.webui.chat_fixed import CARD_LINE_ONE

    from tests.chat_action_helpers import seed

    seed(client, [40, 50])
    args = {"verb": "archive", "item_types": ["investigation"], "older_than_days": 30}
    model = Scripted([("propose_bulk", args)], answer="No card is queued. Two match.")
    thread = ask(client, GENERAL, "Archive the investigations older than 30 days", model)
    last = thread["messages"][-1]
    assert len(last.get("actions") or []) == 1
    assert "No card" not in last["text"]
    assert last["text"].endswith(CARD_LINE_ONE)


def test_the_turn_prompt_states_each_earlier_card_of_the_thread(client: TestClient) -> None:
    from tests.chat_action_helpers import seed

    seed(client, [40, 50])
    args = {"verb": "archive", "item_types": ["investigation"], "older_than_days": 30}
    first = ask(
        client,
        GENERAL,
        "Archive the investigations older than 30 days",
        Scripted([("propose_bulk", args)]),
    )
    card_id = first["messages"][-1]["actions"][0]["id"]
    model = Scripted()
    ask(client, GENERAL, "What is left?", model)
    text = "\n".join(model.prompts)
    # The line names the card by its label (round 2 dogfood, chat-C6).
    assert "A card: Archive 2 investigations. State: open." in text
    assert f"Card {card_id}" not in text


# ── F3: a read answer holds the console link of its last list ────────────────


def test_a_read_answer_holds_the_console_link_of_the_last_list(client: TestClient) -> None:
    from tests.chat_action_helpers import seed

    seed(client, [40, 50])
    model = Scripted(
        [
            ("t_soc_list", {"record_type": "notifications"}),
            ("t_soc_list", {"record_type": "investigations", "older_than_days": 30}),
        ]
    )
    thread = ask(client, GENERAL, "How many investigations are older than 30 days?", model)
    last = thread["messages"][-1]
    assert last["consoleHref"].startswith("/investigations?range=custom&from=1970-01-01"), last


def test_an_answer_with_no_list_read_holds_no_console_link(client: TestClient) -> None:
    thread = ask(client, GENERAL, "Hello there", Scripted())
    assert thread["messages"][-1].get("consoleHref") is None


def test_a_console_link_of_another_host_or_a_script_never_reaches_the_wire() -> None:
    from types import SimpleNamespace

    from soc_ai.api.webui._timeline import _chat_msg_out

    for bad in ("//evil.example/x", "https://evil.example/x", "javascript:alert(1)", "/a\\\\b"):
        row = SimpleNamespace(role="assistant", content="a", id=1, meta={"console_href": bad})
        assert _chat_msg_out(row).consoleHref is None
    good = SimpleNamespace(role="assistant", content="a", id=1, meta={"console_href": "/hunts?a=1"})
    assert _chat_msg_out(good).consoleHref == "/hunts?a=1"


class _RerunCut(_Rerun):
    """A model whose regrounding run proposes again and then hits the usage limit."""

    def __call__(self, messages: list[Any], info: Any) -> Any:
        from pydantic_ai.exceptions import UsageLimitExceeded
        from pydantic_ai.messages import ToolReturnPart

        returned = [p for m in messages for p in m.parts if isinstance(p, ToolReturnPart)]
        if returned and self.runs == 2:
            raise UsageLimitExceeded("cut")
        return super().__call__(messages, info)


def test_a_regrounding_run_that_stops_keeps_the_card_of_the_answer(client: TestClient) -> None:
    # Recheck of round 2, rc-chat-09: the second run replaced the card, then
    # stopped. The answer of the first run stood with no card under it.
    from tests.chat_action_helpers import rows, seed

    a, b = seed(client, [1, 2])
    model = _RerunCut([a, b], second=[a])
    thread = _ask_model(client, GENERAL, f"Archive investigation {a} and investigation {b}", model)
    assert model.runs == 2
    refs = thread["messages"][-1].get("actions") or []
    assert len(refs) == 1, thread["messages"][-1]
    shown = client.get(f"/api/v1/chat/actions/{refs[0]['id']}").json()
    assert shown["count"] == 2
    states = sorted(r.state for r in rows(client))
    assert states == ["open", "superseded"]
