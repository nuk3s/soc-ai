"""Each refusal of the public demo ignores the case of the name SOC_AI_DEMO.

The settings of the app ignore it, so ``soc_ai_demo=1`` starts the public demo. The fake
grid and the scripted model must then refuse their test controls too.
"""

from __future__ import annotations

import sys
from types import ModuleType

import pytest
from scripts.demo import mock_es
from scripts.testbed import mock_llm
from soc_ai.config import Settings

from tests.test_testbed_model import _http, _serving, _url
from tests.test_testbed_seed_colleague import _load

NAMES = ("SOC_AI_DEMO", "soc_ai_demo", "Soc_Ai_Demo")
TRUE = ("1", "true", "t", "yes", "y", "on", "TRUE", "Yes", " on ")
FALSE = ("", "0", "false", "no", "off", "2", "enabled")
GRID_FLAGS = ("--testbed", "--degraded-control", "--whole-hours", "--fixed-ids")


@pytest.fixture(autouse=True)
def _no_demo(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="module")
def helper() -> ModuleType:
    return _load("start_helper")


@pytest.mark.parametrize("name", NAMES)
def test_each_tool_reads_the_same_values(
    monkeypatch: pytest.MonkeyPatch, helper: ModuleType, name: str
) -> None:
    checks = (mock_es.demo_flag_on, mock_llm.demo_flag_on, helper.demo_is_on)
    assert [check() for check in checks] == [False] * 3
    for words, wanted in ((TRUE, True), (FALSE, False)):
        for word in words:
            monkeypatch.setenv(name, word)
            assert [check() for check in checks] == [wanted] * 3, word


@pytest.mark.parametrize("name", NAMES)
def test_the_app_reads_each_name(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(name, "1")
    given = {"so_host": "http://127.0.0.1:9", "so_username": "x", "so_password": "x"}
    given |= {"es_hosts": "http://127.0.0.1:9", "litellm_base_url": "http://127.0.0.1:9"}
    assert Settings(_env_file=None, **given).soc_ai_demo is True  # type: ignore[arg-type, call-arg]


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("flag", GRID_FLAGS)
def test_the_grid_refuses_each_test_flag(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str, flag: str
) -> None:
    def no_server(*_args: object) -> None:
        pytest.fail("the grid opened its port")

    monkeypatch.setattr(mock_es, "ThreadingHTTPServer", no_server)
    monkeypatch.setenv(name, "1")
    monkeypatch.setattr(sys, "argv", ["mock_es.py", "--port", "0", flag])
    with pytest.raises(SystemExit) as stopped:
        mock_es.main()
    assert stopped.value.code == 2
    assert f"{flag} is refused, because SOC_AI_DEMO is on" in capsys.readouterr().err


@pytest.mark.parametrize("name", NAMES)
def test_the_model_refuses_the_varied_answers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    monkeypatch.setattr(
        mock_llm.ScriptedModel, "serve_forever", lambda _self: pytest.fail("the model serves")
    )
    monkeypatch.setenv(name, "1")
    assert mock_llm.main(["--port", "0", "--answers", "varied"]) == 2
    assert "the varied answers are refused, because SOC_AI_DEMO is on" in capsys.readouterr().err


@pytest.mark.parametrize("name", NAMES)
def test_a_model_that_is_up_refuses_the_switch(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    with _serving(mock_llm.ScriptedModel(0)) as server:
        monkeypatch.setenv(name, "1")
        status, body = _http(f"{_url(server)}/__answers/varied?seed=7", post=True)
        assert (status, "SOC_AI_DEMO is on" in body["error"]) == (400, True)
        assert _http(f"{_url(server)}/__answers") == (200, {"answers": "fixed"})
