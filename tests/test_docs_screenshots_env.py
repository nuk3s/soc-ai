"""The environment of the app that scripts/docs-screenshots.py boots.

The main screenshot of release 1.6.1 showed "1 down" and 10 system warnings
(cloud review, Part 2 item 6). The stack of the script ran as a plain install
with an SO_HOST that does not resolve, so the Security Onion probe and the
doctor checks of a real grid failed. ``--demo-mode`` runs the app as the
hosted demo runs it, and the probes then answer for the replayed demo.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import yaml

_ROOT = Path(__file__).resolve().parents[1]
_MOCK = "http://127.0.0.1:19420"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "docs_screenshots", _ROOT / "scripts" / "docs-screenshots.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _env(tmp_path: Path, *, demo_mode: bool) -> dict[str, str]:
    env: dict[str, str] = _script()._app_env(
        tmp_path, tmp_path / "data", _MOCK, demo_mode=demo_mode
    )
    return env


def test_the_demo_mode_runs_the_app_as_the_hosted_demo(tmp_path: Path) -> None:
    env = _env(tmp_path, demo_mode=True)
    blueprint = yaml.safe_load((_ROOT / "render.yaml").read_text(encoding="utf-8"))
    hosted = {e["key"]: str(e.get("value", "")) for e in blueprint["services"][0]["envVars"]}
    assert env["SOC_AI_DEMO"] == hosted["SOC_AI_DEMO"] == "true"
    assert env["API_AUTH_REQUIRED"] == hosted["API_AUTH_REQUIRED"] == "false"
    # The hosted demo points Security Onion, Elasticsearch and the gateway at
    # its loopback mock, and so does the script.
    assert hosted["SO_HOST"] == hosted["ES_HOSTS"] == hosted["LITELLM_BASE_URL"]
    assert env["SO_HOST"] == env["ES_HOSTS"] == env["LITELLM_BASE_URL"] == _MOCK


def test_the_default_stack_stays_a_plain_install(tmp_path: Path) -> None:
    env = _env(tmp_path, demo_mode=False)
    assert "SOC_AI_DEMO" not in env
    assert "API_AUTH_REQUIRED" not in env
    assert env["SO_HOST"] == "https://securityonion.demo.example.com"


def test_no_mode_lets_a_developer_env_in(tmp_path: Path) -> None:
    for demo_mode in (False, True):
        env = _env(tmp_path, demo_mode=demo_mode)
        assert env["PATH"] == "/usr/bin:/bin"
        assert env["HOME"] == str(tmp_path)
        assert env["SOC_AI_DATA_DIR"] == str(tmp_path / "data")
        hosts = [v for k, v in env.items() if k in {"SO_HOST", "ES_HOSTS", "LITELLM_BASE_URL"}]
        assert all(h.startswith("http://127.0.0.1:") or "example.com" in h for h in hosts)


def test_the_demo_mode_is_a_flag_of_the_script() -> None:
    assert _script().parse_args(["--demo-mode"]).demo_mode is True
    assert _script().parse_args([]).demo_mode is False
