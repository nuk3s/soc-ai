"""The settings and the words of the files that start or describe the public demo.

The demo has two forms. ``SOC_AI_DEMO_COPIES`` at 0 gives the replay demo, and a value
above 0 gives each visitor a private copy. ``render.yaml`` keeps 0, and the owner sets
another value in the dashboard of the hosting service, so a sentence that names one form
only is false for some readers.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError
from soc_ai.config import Settings
from soc_ai.demo import guard, limits
from soc_ai.demo.hunt_replay import pick_canned_hunt
from soc_ai.tls_status import inspect_tls

REPO = Path(__file__).resolve().parents[1]
START_FILES = (
    "render.yaml",
    "docker-compose.demo.yml",
    "docker/demo-entrypoint.sh",
    ".github/workflows/demo-deploy.yml",
    "Dockerfile",
)
# The pages that a reader of the repository gets, without the history of a release.
DOCS = (
    "README.md",
    ".github/SECURITY.md",
    "docs/index.md",
    "docs/quickstart.md",
    "docs/HUNTING.md",
    "docs/SAFETY_MODEL.md",
    "docs/WEBUI_GUIDE.md",
    "docs/AGENT_TOOLS.md",
    "docs/DOCKER.md",
)


def _read(name: str) -> str:
    return (REPO / name).read_text(encoding="utf-8")


def _flat(name: str) -> str:
    """The text on one line, without the comment signs, so a line break hides no words."""
    return " ".join(re.sub(r"^\s*#+", " ", _read(name), flags=re.MULTILINE).split())


def _hosted() -> dict[str, str]:
    (service,) = yaml.safe_load(_read("render.yaml"))["services"]
    assert service["autoDeploy"] is False
    return {entry["key"]: str(entry["value"]) for entry in service["envVars"]}


def _local(**env: str) -> dict[str, str]:
    """The environment of the compose file, with its ``${NAME:-default}`` values filled in."""
    service = yaml.safe_load(_read("docker-compose.demo.yml"))["services"]["soc-ai-demo"]
    return {
        key: re.sub(r"\$\{(\w+):-([^}]*)\}", lambda m: env.get(m[1]) or m[2], value)
        for key, value in service["environment"].items()
    }


def test_the_hosted_demo_keeps_the_copies_off_until_the_owner_changes_it() -> None:
    (service,) = yaml.safe_load(_read("render.yaml"))["services"]
    assert service["plan"] == "free"
    env = _hosted()
    assert env["SOC_AI_DEMO_COPIES"] == "0"
    assert env["SOC_AI_DEMO_PUBLIC_ORIGIN"].startswith("https://")
    text = _flat("render.yaml")
    # The comment gives the first value for the free plan, and the largest measured one.
    assert f"Set SOC_AI_DEMO_COPIES to {limits.FREE_PLAN_COPIES} there." in text
    assert f"The load check measured {limits.HOSTED_COPIES} copies on 1 CPU." in text
    assert "The free plan stops a service with no traffic after 15 minutes." in text
    assert "A sync of the Blueprint writes the 0 of this file back." in text


def test_the_steps_for_the_owner_name_a_way_that_works_in_the_public_tree() -> None:
    """The leak gate of the workflow fails where the publish removes its patterns."""
    excluded = REPO / "scripts" / "public-mirror-exclude.txt"
    if excluded.exists():  # the publish removes this list too
        assert "scripts/build-public-mirror.sh" in excluded.read_text(encoding="utf-8").split()
    text = _flat("render.yaml")
    assert "press Manual Deploy in the Render dashboard" in text
    assert "workflow fails in the public tree" in text
    # A sync of the Blueprint is not a deploy of a push, so autoDeploy does not stop it.
    assert "With the automatic sync on, a push that changes this file can" in text


def test_the_local_demo_has_the_copies_of_the_plan_and_a_way_back() -> None:
    assert _local()["SOC_AI_DEMO_COPIES"] == str(limits.LOCAL_COPIES)
    assert _local()["SOC_AI_DEMO_PUBLIC_ORIGIN"] == ""
    assert _local(SOC_AI_DEMO_COPIES="0")["SOC_AI_DEMO_COPIES"] == "0"
    # The app reads an empty value as 0, and the compose file does not.
    empty = _local(SOC_AI_DEMO_COPIES="")["SOC_AI_DEMO_COPIES"]
    assert f"`docker-compose.demo.yml` reads an empty value as {empty}." in _flat(
        "docs/SAFETY_MODEL.md"
    )


def test_a_slow_start_of_the_local_demo_is_not_unhealthy() -> None:
    """The defect: with 0.1 CPU, the container was unhealthy before its first answer."""
    service = yaml.safe_load(_read("docker-compose.demo.yml"))["services"]["soc-ai-demo"]
    period = service["healthcheck"]["start_period"]
    # The slowest measured start took 146 s, see docs/dev/demo-load.md.
    assert int(period.removesuffix("s")) >= 2 * 146


def test_the_compose_file_passes_the_settings_of_a_proxy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An operator with a proxy sets both without an edit of the file."""
    monkeypatch.chdir(tmp_path)  # no .env of a developer

    def settings(**env: str) -> Settings:
        for key, value in _local(**env).items():
            monkeypatch.setenv(key, value)
        return Settings()  # type: ignore[call-arg]

    unset = settings()
    assert unset.proxy_trusted_ips == []
    assert unset.soc_ai_demo_peer_check is Settings.model_fields["soc_ai_demo_peer_check"].default
    both = settings(PROXY_TRUSTED_IPS="192.0.2.1,198.51.100.0/24", SOC_AI_DEMO_PEER_CHECK="false")
    assert both.proxy_trusted_ips == ["192.0.2.1", "198.51.100.0/24"]
    assert both.soc_ai_demo_peer_check is False
    assert "| `PROXY_TRUSTED_IPS` | empty |" in _flat("docs/quickstart.md")


@pytest.mark.parametrize("copies", ["0", "30"])
@pytest.mark.parametrize("where", ["hosted", "local"])
def test_the_app_accepts_the_environment_of_each_start_file(
    where: str, copies: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The conditions that the demo with copies checks at its start."""
    env = {**(_hosted() if where == "hosted" else _local()), "SOC_AI_DEMO_COPIES": copies}
    monkeypatch.chdir(tmp_path)  # no .env of a developer
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    settings = Settings()  # type: ignore[call-arg]
    assert settings.soc_ai_demo is True
    assert settings.soc_ai_demo_copies == int(copies)
    assert settings.api_auth_required is False
    assert [str(host) for host in settings.es_hosts] == [str(settings.so_host)]
    assert settings.so_timezone == "UTC"
    assert "SOC_AI_DATABASE_URL" not in env


@pytest.mark.parametrize(
    ("key", "good", "bad"),
    [
        ("SOC_AI_DEMO_COPIES", "30", str(limits.MAX_COPIES + 1)),
        (
            "SOC_AI_DEMO_PUBLIC_ORIGIN",
            "https://demo.example.com",
            "https://demo.example.com/path",
        ),
    ],
)
def test_the_docs_state_what_a_setting_does_with_the_demo_off(
    key: str, good: str, bad: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in ("docs/quickstart.md", "docs/SAFETY_MODEL.md"):
        assert "have no effect. A value that is not valid still stops the start" in _flat(name)
    monkeypatch.chdir(tmp_path)  # no .env of a developer
    for name, value in {**_local(), "SOC_AI_DEMO": "false", key: good}.items():
        monkeypatch.setenv(name, value)
    settings = Settings()  # type: ignore[call-arg]
    assert guard.demo_copies(settings) == 0
    assert guard.demo_public_origin(settings) == ""
    monkeypatch.setenv(key, bad)
    with pytest.raises(ValidationError, match=key.lower()):
        Settings()  # type: ignore[call-arg]


HARNESS_CONTROLS = (
    *("--testbed", "--degraded-control", "mock_llm", "seed_blind"),
    *("--whole-hours", "--fixed-ids", "colleague"),
    *("--night", "/__arrivals", "--varied-answers"),
    *("/__writes", "/__next", "/__mode", "/__degrade", "/__stats", "/__answers"),
)


def test_no_start_file_holds_a_control_of_the_test_harness() -> None:
    for name in START_FILES:
        text = _read(name)
        for control in HARNESS_CONTROLS:
            assert control not in text, (name, control)


# A sentence that is false in one of the two forms, or in both.
RETIRED = (
    "read-only demo",
    "read-only replay",
    "read-only public demo",
    "demo read-only middleware",
    "service does not exist",
    "stateless",
    "except the two replay triggers",
)


@pytest.mark.parametrize("name", [*START_FILES, *DOCS, "soc_ai/demo/__init__.py"])
def test_no_file_holds_a_retired_sentence_of_the_demo(name: str) -> None:
    text = _flat(name).lower()
    assert [words for words in RETIRED if words in text] == []


def test_a_retired_sentence_across_two_comment_lines_is_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative control: the header of render.yaml of release 1.6.2 broke the line."""
    monkeypatch.setitem(globals(), "_read", lambda _: "# acceptable: it is\n#  stateless by design")
    with pytest.raises(AssertionError):
        test_no_file_holds_a_retired_sentence_of_the_demo("render.yaml")


@pytest.mark.parametrize("name", ["docs/HUNTING.md", "docs/WEBUI_GUIDE.md", "docs/quickstart.md"])
def test_a_page_that_names_one_form_of_the_demo_names_the_other(name: str) -> None:
    text = _flat(name)
    copies = len(re.findall(r"demo with private copies", text))
    replay = len(re.findall(r"replay demo", text))
    assert copies >= 1
    assert replay >= 1


@pytest.mark.parametrize(
    "name",
    [
        *("render.yaml", "docker-compose.demo.yml", "docker/demo-entrypoint.sh"),
        *("docs/quickstart.md", "docs/SAFETY_MODEL.md", ".github/SECURITY.md"),
        "soc_ai/demo/__init__.py",
    ],
)
def test_the_list_of_the_replay_demo_is_complete(name: str) -> None:
    """The three things that the demo with copies at 0 does at a press."""
    assert (
        "replays recorded investigations, opens a sample hunt, and gives recorded chat "
        "answers. It refuses each other action."
    ) in _flat(name)


def test_the_hunt_that_start_hunt_opens_is_a_sample() -> None:
    """No recording: a script or a person wrote each hunt of the sample data."""
    fixtures = json.loads(_read("soc_ai/demo/fixtures.json"))
    hunt = pick_canned_hunt(fixtures)
    assert hunt is not None
    assert hunt["origin"] == "sample"


def test_the_two_security_pages_state_the_limit_of_the_demo() -> None:
    for name in ("docs/SAFETY_MODEL.md", ".github/SECURITY.md"):
        text = _flat(name)
        assert "The demo is no security boundary for real data." in text
        assert "Do not connect the demo to a real grid." in text


def test_the_quickstart_states_the_limits_of_the_code() -> None:
    text = _flat("docs/quickstart.md")
    assert f"after {limits.COPY_IDLE_SECONDS // 60} minutes with no action" in text
    assert f"after {limits.COPY_LIFE_SECONDS // 3600} hours" in text
    assert f"from 0 to {limits.MAX_COPIES}" in text
    assert f"| `SOC_AI_DEMO_COPIES` | {limits.LOCAL_COPIES} |" in text


def _image_check(tmp_path: Path, env: dict[str, str], answers: str) -> tuple[int, list[str]]:
    """The check of the image with a curl that knows one address. The code and the addresses."""
    text = _read("Dockerfile").partition("\nHEALTHCHECK ")[2].partition(" CMD ")[2]
    command = re.split(r"(?<!\\)\n", text, maxsplit=1)[0].replace("\\\n", "")
    log = tmp_path / "asked"
    log.write_text("")
    curl = tmp_path / "curl"
    curl.write_text(
        f'#!/bin/sh\nfor last; do :; done\necho "$last" >> {log}\n[ "$last" = "{answers}" ]\n'
    )
    curl.chmod(0o755)
    path = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    done = subprocess.run(["/bin/sh", "-c", command], env={**path, **env}, check=False, timeout=20)
    return done.returncode, log.read_text().split()


def test_the_check_of_the_image_finds_the_port_of_the_demo_and_changes_no_deployment(
    tmp_path: Path,
) -> None:
    tls, plain = "https://127.0.0.1:8443/healthz", "http://127.0.0.1:8443/healthz"
    cert = {"SOC_AI_TLS_CERT": "/etc/soc-ai/cert.pem"}
    demo = {**cert, "SOC_AI_DEMO": "true"}
    assert _image_check(tmp_path, cert, tls) == (0, [tls])
    assert _image_check(tmp_path, {}, plain) == (0, [plain])
    # A deployment that is down asks no third address, whatever PORT says.
    assert _image_check(tmp_path, {**cert, "PORT": "8080"}, "none") == (1, [tls, plain])
    assert _image_check(tmp_path, {}, "none") == (1, [plain, tls])
    # Another program on 8080 does not stand in for a deployment that sets the demo off.
    off = {**cert, "SOC_AI_DEMO": "false"}
    assert _image_check(tmp_path, off, "http://127.0.0.1:8080/healthz") == (1, [tls, plain])
    for env, port in ((demo, 8080), ({**demo, "PORT": "10000"}, 10000)):
        address = f"http://127.0.0.1:{port}/healthz"
        assert _image_check(tmp_path, env, address) == (0, [tls, plain, address])
    assert _image_check(tmp_path, demo, "none")[0] == 1


def test_the_local_demo_names_no_certificate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The defect: the image names a file that the demo does not have, and each start logged it.

    The hosted file keeps the values of the image. Nobody tried empty values on the hosting service.
    """
    image = dict(re.findall(r"(SOC_AI_TLS_\w+)=\"([^\"]+)\"", _read("Dockerfile")))
    assert set(image) == {"SOC_AI_TLS_CERT", "SOC_AI_TLS_KEY"}
    monkeypatch.chdir(tmp_path)  # no .env of a developer
    for name, value in {**image, **_local()}.items():
        monkeypatch.setenv(name, value)
    settings = Settings()
    assert inspect_tls(settings.soc_ai_tls_cert, settings.soc_ai_tls_key).mode == "off"


def test_the_local_demo_keeps_no_data_in_a_volume() -> None:
    service = yaml.safe_load(_read("docker-compose.demo.yml"))["services"]["soc-ai-demo"]
    assert "volumes" not in service
    text = _flat("docs/quickstart.md")
    assert "Each start of the demo has fresh sample data" in text
    assert "docker compose -f docker-compose.demo.yml down" in text
