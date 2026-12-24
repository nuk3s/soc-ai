"""Hard requirement 3 of the interactive demo, for the process: its environment and its children.

Each test arms the audit hook for a grid of its own, so no other demo runs here.
"""

from __future__ import annotations

import _posixsubprocess
import multiprocessing
import os
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.demo import egress
from soc_ai.demo.egress import EgressRefused
from soc_ai.so_client import auth

from tests.conftest import _base_settings_kwargs
from tests.demo_app import STATUS, running_demo

PROXY = "http://127.0.0.1:9"


@pytest.fixture
def proxy_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, PROXY)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)


@pytest.mark.asyncio
async def test_a_proxy_variable_of_the_host_does_not_change_an_acknowledge(
    tmp_path: Path, proxy_variables: None
) -> None:
    async with running_demo(tmp_path) as demo:
        async with demo.visitor() as client:
            assert (await client.get(STATUS)).status_code == 200
            body = {"es_ids": demo.alerts[:1]}
            answer = await client.post("/api/v1/alerts/ack-events", json=body)
            assert answer.status_code == 200, answer.text
            assert (answer.json()["acked"], answer.json()["failed"]) == (1, 0)
        assert egress.refused == {}


@pytest.mark.parametrize(("demo", "copies"), [(False, 0), (False, 5), (True, 0)])
def test_the_grid_client_of_each_other_mode_reads_the_proxy_variables(
    proxy_variables: None, demo: bool, copies: int
) -> None:
    """Requirement 6. The control also shows that the variables have an effect."""
    grid = {"so_host": "http://127.0.0.1:9200"} if demo else {}
    settings = Settings(**{**_base_settings_kwargs(), **grid}).model_copy(
        update={"soc_ai_demo": demo, "soc_ai_demo_copies": copies}
    )
    client = auth._make_async_client(settings)
    assert client.trust_env is True
    assert client._mounts
    on = settings.model_copy(update={"soc_ai_demo": True, "soc_ai_demo_copies": 5})
    if demo:
        private = auth._make_async_client(on)
        assert private.trust_env is False
        assert not private._mounts


@pytest.fixture
def armed() -> Iterator[None]:
    egress.install("127.0.0.1", 9200)
    yield
    egress.release()


def _child() -> None:
    os._exit(7)


def _start(method: str) -> Callable[[], Any]:
    def start() -> Any:
        process = multiprocessing.get_context(method).Process(target=_child)
        process.start()
        process.join(30)
        return process.exitcode

    return start


WAYS = {
    "fork": _start("fork"),
    "spawn": _start("spawn"),
    "forkserver": _start("forkserver"),
    "posix_spawn": lambda: os.posix_spawn("/bin/true", ["true"], {}),
    "posix_spawnp": lambda: os.posix_spawnp("true", ["true"], {}),
    "exec": lambda: os.execv("/nonexistent/program", ["program"]),
    "subprocess": lambda: subprocess.run(["true"], check=False),
}


@pytest.mark.parametrize("way", sorted(WAYS))
def test_the_hook_refuses_each_new_process(armed: None, way: str) -> None:
    with pytest.raises(EgressRefused):
        WAYS[way]()
    assert egress.refused


def test_a_release_lets_a_new_process_start_again() -> None:
    """The control. Outside the interactive demo, nothing stands in front of the function."""
    before = egress._fork_exec
    egress.install("127.0.0.1", 9200)
    egress.release()
    assert _posixsubprocess.fork_exec is before
    assert _start("spawn")() == 7


def test_the_record_of_a_refusal_has_a_bound_on_its_text(armed: None) -> None:
    with pytest.raises(EgressRefused):
        os.system("x" * 10_000)
    [line] = egress.refused
    assert len(line) < 300
