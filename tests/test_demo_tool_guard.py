"""The two agent tools and the Oracle client of the evaluation ask the demo guard first.

``get_pcap`` starts no ``ssh`` process, ``crawl_page`` sends no DNS query, and
``call_oracle`` sends no request while the demo flag is on, also with their
settings filled in. The controls hold the behavior of a deployment.
"""

from __future__ import annotations

import socket
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from soc_ai.config import get_settings
from soc_ai.demo.guard import DemoEgressBlocked
from soc_ai.eval.oracle_client import OracleResponse, call_oracle
from soc_ai.tools import crawl_page as crawl_mod
from soc_ai.tools import get_pcap as pcap_mod


def _pcap_settings(tmp_path: Path, **over: Any) -> Any:
    base: dict[str, Any] = {
        "soc_ai_demo": True,
        "soc_ai_demo_copies": 0,
        "pcap_enabled": True,
        "so_ssh_host": "192.0.2.53",
        "so_ssh_user": "soc-ai",
        "so_ssh_key": None,
        "so_ssh_sudo": "sudo",
        "so_suripcap_dir": "/nsm/suripcap",
        "so_ssh_timeout_s": 5,
        "so_ssh_known_hosts": None,
        "soc_ai_data_dir": tmp_path / "pcap",
        "pcap_max_packets": 10,
    }
    return SimpleNamespace(**{**base, **over})


@pytest.fixture
def processes(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    started: list[list[str]] = []

    def start(args: list[str], **_kw: Any) -> Any:
        started.append(args)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", start)
    return started


@pytest.mark.parametrize("copies", [0, 5])
async def test_the_demo_starts_no_ssh_for_a_packet_capture(
    copies: int, tmp_path: Path, processes: list[list[str]]
) -> None:
    settings = _pcap_settings(tmp_path, soc_ai_demo_copies=copies)
    got = await pcap_mod.get_pcap_facts(
        settings=settings, src_ip="192.0.2.10", dst_ip="198.51.100.7"
    )
    assert got == {
        "ok": False,
        "error": "demo mode: outbound packet capture over ssh is disabled",
    }
    now = datetime.now(UTC)
    with pytest.raises(DemoEgressBlocked):
        pcap_mod.fetch_pcap_bytes(
            settings, "192.0.2.10", "198.51.100.7", None, None, now - timedelta(minutes=2), now
        )
    assert processes == []
    assert not (tmp_path / "pcap").exists()


async def test_control_a_deployment_starts_ssh_for_a_packet_capture(
    tmp_path: Path, processes: list[list[str]]
) -> None:
    # A number of copies does nothing with the demo flag off.
    settings = _pcap_settings(tmp_path, soc_ai_demo=False, soc_ai_demo_copies=5)
    got = await pcap_mod.get_pcap_facts(
        settings=settings, src_ip="192.0.2.10", dst_ip="198.51.100.7"
    )
    assert not isinstance(got, dict)
    assert [args[0] for args in processes] == ["ssh"]


def _crawl_settings(**over: Any) -> Any:
    base: dict[str, Any] = {
        "soc_ai_demo": True,
        "soc_ai_demo_copies": 0,
        "crawl4ai_enabled": True,
        "crawl4ai_url": "http://127.0.0.1:9",
        "crawl4ai_verify_ssl": True,
        "crawl4ai_timeout_s": 1,
        "crawl4ai_token": None,
        "crawl_max_chars": 100,
        "internal_cidrs": [],
        "oracle_internal_suffixes": (),
    }
    return SimpleNamespace(**{**base, **over})


@pytest.fixture
def lookups(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    asked: list[str] = []

    def lookup(host: str, *_a: Any, **_kw: Any) -> list[Any]:
        asked.append(host)
        raise socket.gaierror("no name")

    monkeypatch.setattr(crawl_mod.socket, "getaddrinfo", lookup)
    return asked


@pytest.mark.parametrize("copies", [0, 5])
async def test_the_demo_looks_up_no_name_for_a_page_read(copies: int, lookups: list[str]) -> None:
    got = await crawl_mod.crawl_page(
        "https://www.example.com/page", settings=_crawl_settings(soc_ai_demo_copies=copies)
    )
    assert got == {"ok": False, "error": "DemoEgressBlocked"}
    assert lookups == []


async def test_control_a_deployment_looks_up_the_name_of_a_page(lookups: list[str]) -> None:
    got = await crawl_mod.crawl_page(
        "https://www.example.com/page", settings=_crawl_settings(soc_ai_demo=False)
    )
    assert got["ok"] is False
    assert "did not resolve" in got["error"]
    assert lookups == ["www.example.com"]


def _ask_the_oracle() -> OracleResponse:
    return call_oracle(
        base_url="http://llm.example.com:4000",
        api_key="changeme",
        verify_ssl=False,
        model="oracle",
        max_tokens=10,
        system_prompt="s",
        user_message="u",
    )


def _demo_env(monkeypatch: pytest.MonkeyPatch, demo: str, copies: str) -> None:
    # The client has no settings in its signature, so it reads those of the process.
    monkeypatch.setenv("SOC_AI_DEMO", demo)
    monkeypatch.setenv("SOC_AI_DEMO_COPIES", copies)
    get_settings.cache_clear()


@pytest.mark.parametrize("copies", ["0", "5"])
def test_the_demo_sends_no_request_to_the_oracle_of_the_evaluation(
    copies: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _demo_env(monkeypatch, "true", copies)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post("http://llm.example.com:4000/v1/chat/completions").mock(
            return_value=httpx.Response(200, json={"choices": []})
        )
        with pytest.raises(DemoEgressBlocked):
            _ask_the_oracle()
    assert route.call_count == 0


def test_control_a_deployment_sends_the_request_to_the_oracle_of_the_evaluation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A number of copies does nothing with the demo flag off.
    _demo_env(monkeypatch, "false", "5")
    with respx.mock() as mock:
        route = mock.post("http://llm.example.com:4000/v1/chat/completions").mock(
            return_value=httpx.Response(
                200, json={"choices": [{"message": {"content": "an answer"}}]}
            )
        )
        assert _ask_the_oracle().text == "an answer"
    assert route.call_count == 1
