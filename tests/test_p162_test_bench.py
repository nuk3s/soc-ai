"""The tools of the testbed: one address check, the true reason, and no program start.

The addresses with a user name are the ones of ``test_testbed_loopback.py``. Each other
machine is a documentation address.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch

import pytest
from scripts.testbed import warm_profiles
from soc_ai.hunting.estate_model import ml_installed

from tests.test_testbed_loopback import COMMANDS, REMOTE, _commands, _main
from tests.test_testbed_seed_colleague import _load
from tests.test_testbed_start import REPO, _run, _tree
from tests.test_testbed_warm_profiles import _settings

LOCAL = "http://127.0.0.1:30201"
WITH_NAME = tuple(address for address in REMOTE if "@" in address)
# An address of this machine, so that the user name is the only fault of it.
NAMED = "http://name@127.0.0.1:30201"


@pytest.fixture
def helper() -> ModuleType:
    return _load("start_helper")


# -- the profile tool has the check of the other tools ---------------------------


@pytest.mark.parametrize("address", REMOTE)
def test_the_profile_tool_refuses_each_address_that_the_other_tools_refuse(
    tmp_path: Path, address: str
) -> None:
    settings = _settings(tmp_path).model_copy(update={"es_hosts": [LOCAL, address]})
    assert warm_profiles.refusal(settings)
    assert warm_profiles.refusal(_settings(tmp_path, es_hosts=[LOCAL])) is None


def test_the_profile_tool_refuses_a_user_name_before_any_step(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    named = _settings(tmp_path / "data", es_hosts=[NAMED])
    with (
        patch("soc_ai.config.get_settings", return_value=named),
        patch.object(warm_profiles, "_run", side_effect=AssertionError("a step started")),
    ):
        assert warm_profiles.main([]) == warm_profiles.EXIT_REFUSED
    assert capsys.readouterr().err == (
        "Refused: ES_HOSTS holds a user name. This tool is for a throwaway copy only.\n"
    )
    assert not (tmp_path / "data").exists()


# -- the refusal states the true reason ------------------------------------------


@pytest.mark.parametrize("command", COMMANDS)
def test_a_command_names_the_user_name_as_the_reason(
    tmp_path: Path,
    helper: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    assert _main(helper, monkeypatch, _commands(tmp_path, NAMED)[command]) == 2
    assert capsys.readouterr().err == (
        "REFUSED: the given address holds a user name. No request was sent.\n"
    )


@pytest.mark.parametrize("address", WITH_NAME)
def test_the_night_and_the_colleague_name_the_user_name_as_the_reason(address: str) -> None:
    night, colleague = _load("night"), _load("colleague")
    reason = "an address holds a user name."
    assert night.refusal(iter([LOCAL, address])) == reason
    assert colleague.refusal(address, LOCAL) == colleague.refusal(LOCAL, address) == reason


@pytest.mark.parametrize("option", ["--grid-url", "--model-url"])
def test_the_start_names_the_user_name_as_the_reason(tmp_path: Path, option: str) -> None:
    result = _run(_tree(tmp_path / "repo"), "start", option, "http://name:changeme@127.0.0.1:30201")

    assert result.returncode == 2
    assert result.stderr == (
        "REFUSED: the given address holds a user name. "
        "The testbed accepts only a loopback address with no user name.\n"
    )


def test_a_setting_with_two_addresses_gets_the_reason_of_the_refused_one(
    helper: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in helper.ADDRESS_SETTINGS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setenv("ES_HOSTS", json.dumps([LOCAL, NAMED]))
    assert helper.check_addresses([]) == 2
    assert "ES_HOSTS in the environment holds a user name. " in capsys.readouterr().err
    monkeypatch.setenv("ES_HOSTS", f"{LOCAL},http://192.0.2.9:1")
    assert helper.check_addresses([]) == 2
    assert "ES_HOSTS in the environment is not an address of this" in capsys.readouterr().err


# -- the profile tool starts no program ------------------------------------------

# scikit-learn counts the processors at the first fit. It starts lscpu for that count
# when the process can use each processor of the machine. The probe sets their number,
# because a test process can have fewer of them. ``main`` gets a step that does a fit.
_PROBE = """
import os, sys

count = int(sys.argv[1])
os.cpu_count = lambda: count
os.sched_getaffinity = lambda pid: set(range(count))
started = []
sys.addaudithook(lambda e, a: started.append(a[0]) if e == "subprocess.Popen" else None)

from unittest.mock import patch
from scripts.testbed import warm_profiles


async def fit(settings):
    from sklearn.cluster import KMeans

    KMeans(n_clusters=2, n_init=1).fit([[0.0], [0.1], [5.0], [5.1]])
    return {"measured_hosts": 1, "errors": []}


with (
    patch("soc_ai.config.get_settings"),
    patch.object(warm_profiles, "refusal", return_value=None),
    patch.object(warm_profiles, "_run", fit),
):
    if sys.argv[2] == "tool":
        assert warm_profiles.main([]) == 0
    else:
        import asyncio

        asyncio.run(fit(None))
print(started)
"""


def _started(tmp_path: Path, processors: int, how: str, **env: str) -> str:
    probe = tmp_path / "probe.py"
    probe.write_text(_PROBE)
    limits = ("LOKY_MAX_CPU_COUNT", "OMP_NUM_THREADS")
    clean: dict[str, Any] = {k: v for k, v in os.environ.items() if k not in limits}
    done = subprocess.run(
        [sys.executable, str(probe), str(processors), how],
        env=clean | {"PYTHONPATH": str(REPO)} | env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()[-1]


@pytest.mark.skipif(not ml_installed(), reason="the ml extra is not installed")
@pytest.mark.parametrize("processors", [1, 4])
def test_the_profile_tool_starts_no_program_for_the_network_model(
    tmp_path: Path, processors: int
) -> None:
    # Negative control: the same fit without the tool starts one.
    assert "lscpu" in _started(tmp_path, processors, "fit alone")
    assert _started(tmp_path, processors, "tool") == "[]"


@pytest.mark.skipif(not ml_installed(), reason="the ml extra is not installed")
@pytest.mark.parametrize("processors", [1, 4])
def test_the_app_of_a_copy_gets_the_same_limits(tmp_path: Path, processors: int) -> None:
    """The app fits the model again after 24 hours, and its guard logs each program."""
    script = (REPO / "scripts" / "testbed" / "start.sh").read_text()
    line = next(line for line in script.splitlines() if "ESTATE_MODEL_ENABLED=true" in line)
    words = line.strip().removeprefix("APP_ENV+=(").removesuffix(")").split()
    env = dict(word.split("=", 1) for word in words)
    assert _started(tmp_path, processors, "fit alone", **env) == "[]"
