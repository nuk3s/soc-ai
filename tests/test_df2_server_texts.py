"""The server texts of the second repair wave: one retired key, one help text and three terms."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from soc_ai.agent.evidence import is_refused_call
from soc_ai.agent.orchestrator import refused_call_result
from soc_ai.config import Settings
from soc_ai.hunting.step_words import search_title
from soc_ai.store import config_overrides as cfg
from soc_ai.store.models import Investigation
from soc_ai.store.run_usage import ENTRY_ORDER, investigation_entry

from tests.test_review_20260730_config import _client

_ROOT = Path(__file__).resolve().parents[1]
_RETIRED = "maxmind_license_key"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


# SS2-18: no command and no page uses the MaxMind key, so the panel offers no row for it.


def test_the_api_keys_panel_has_no_row_for_the_retired_key(client: TestClient) -> None:
    keys = {row["key"] for row in client.get("/api/v1/config/api-keys").json()}
    assert _RETIRED not in keys
    assert keys == {
        "shodan_api_key",
        "greynoise_api_key",
        "misp_api_key",
        "abuse_ch_auth_key",
        "crawl4ai_token",
    }


def test_the_retired_key_stays_a_known_secret() -> None:
    """The chat reads the table to refuse a message that names a secret (E-29)."""
    spec = cfg.WHITELIST_BY_KEY[_RETIRED]
    assert spec.retired
    assert spec.secret
    assert [s.key for s in cfg.WHITELIST if s.retired] == [_RETIRED]


def test_the_env_example_does_not_offer_the_retired_key() -> None:
    text = (_ROOT / ".env.example").read_text(encoding="utf-8")
    words = " ".join(line.lstrip("# ") for line in text.splitlines())
    assert "soc-ai does not use MAXMIND_LICENSE_KEY." in words
    assert "This covers GreyNoise, Shodan, abuse.ch and MISP." in words
    assert "shows as configured" not in words


@pytest.mark.parametrize("name", ["BLOCKLISTS.md", "DOCKER.md"])
def test_no_page_says_that_data_sources_shows_the_key(name: str) -> None:
    """The MaxMind row of Data sources shows the files and never the key."""
    text = " ".join((_ROOT / "docs" / name).read_text(encoding="utf-8").split())
    assert "whether a key is on file" not in text
    assert "soc-ai does not use" in text


# SS-33: the line under the row states the default, so the help does not repeat it.


def test_the_help_of_the_automatic_acknowledge_repeats_no_default() -> None:
    text = cfg.WHITELIST_BY_KEY["auto_ack_fp_enabled"].help
    assert "default" not in text
    assert "Turn this setting off" not in text
    # Each sentence on the alerts that wait for a person stays.
    assert (
        "soc-ai holds these alerts for a person: a critical or high alert, a malware or "
        "exploit alert, and a decoy alert."
    ) in text
    assert text.endswith("Every other guard stays.")


# X-07: the subject of a refused step and of a help text is soc-ai or the model (T-19).


@pytest.mark.parametrize(
    ("tool", "content", "reason", "message"),
    [
        (
            "t_ack_alert",
            "",
            "write_not_allowed",
            "soc-ai does not let the model write to Security Onion. "
            "An analyst carries out a recommended action.",
        ),
        (
            "t_nothing",
            "Unknown tool name: 't_nothing'",
            "unknown_tool",
            "The model asked for a tool that does not exist.",
        ),
    ],
)
def test_a_refused_call_names_the_model(tool: str, content: str, reason: str, message: str) -> None:
    result = refused_call_result(tool, content)
    assert (result["reason"], result["message"]) == (reason, message)
    # The record stays a refusal, so no gate reads it as evidence.
    assert is_refused_call(result)


@pytest.mark.parametrize("key", ["fast_triage_enabled", "web_search_max_results"])
def test_a_help_text_names_the_model(key: str) -> None:
    text = cfg.WHITELIST_BY_KEY[key].help
    assert "the model" in text
    assert "the agent" not in text


# X-08: one community id names one connection (T-22).


def test_the_title_of_a_zeek_search_names_the_connection() -> None:
    title = search_title("t_query_zeek_logs", {"community_id": "1:abc="}, None, running=True)
    assert title == "Searching the Zeek logs of the connection 1:abc="


# X-06: the usage command says "investigated again" (T-12).


def test_the_usage_command_names_an_investigation_that_an_analyst_repeats() -> None:
    again = "Analyst, investigated again"
    deep = "Analyst, investigated again with the read tools"
    assert investigation_entry(Investigation(started_by="analyst"), earlier_run=True) == again
    assert (
        investigation_entry(Investigation(started_by="analyst", run_class="deep"), earlier_run=True)
        == deep
    )
    # The report reads its rows from this order, so a name that is missing here loses its row.
    assert {again, deep} <= set(ENTRY_ORDER)
    assert "re-run" not in json.dumps(ENTRY_ORDER)
