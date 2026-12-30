"""CONTRIBUTING.md and the pull request template name the commands that CI runs.

The guide tells a contributor to run the commands of CI on their machine. It
left out five of them, and the template left out scripts/ and the frontend
tests. Each new check command of the workflow must reach the guide.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from tests.test_backend_shards import SHARD_OPTIONS

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
GUIDE = ROOT / "CONTRIBUTING.md"
TEMPLATE = ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"

# These commands prepare the runner. They check nothing.
INSTALLS = ("uv python install", "uv sync", "npm ci", "uv run playwright install")


def _commands(script: str) -> list[str]:
    """The commands of a shell text, one string each, with single spaces."""
    lines = script.replace("\\\n", " ").splitlines()
    bare = (re.sub(r"(^|\s)#.*", "", line) for line in lines)
    parts = (" ".join(part.split()) for line in bare for part in line.split("&&"))
    return [part for part in parts if part]


def _same_machine(command: str) -> str:
    """The parts that differ between the runner and a machine, made equal.

    The docs job holds only the docs group, so it runs with --no-sync. A
    contributor adds the group to a full environment.

    A backend job of the runner takes one shard of the suite, and a contributor runs
    the whole suite. tests/test_backend_shards.py pins the options of the shard.
    """
    command = command.replace(" " + " ".join(SHARD_OPTIONS), "")
    command = command.replace('"${RUNNER_TEMP}/requirements.txt"', "/tmp/requirements.txt")
    return re.sub(r"^uv run (--no-sync|--group docs) ", "uv run ", command)


def _ci(*jobs: str) -> list[str]:
    """The check commands of the named jobs, or of each job."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    found = [
        _same_machine(command)
        for name, job in workflow["jobs"].items()
        if not jobs or name in jobs
        for step in job["steps"]
        for command in _commands(step.get("run", ""))
    ]
    return [command for command in found if not command.startswith(INSTALLS)]


def _guide() -> set[str]:
    blocks = re.findall(r"^```bash\n(.*?)^```", GUIDE.read_text(encoding="utf-8"), re.M | re.S)
    return {_same_machine(command) for block in blocks for command in _commands(block)}


def test_the_reader_of_the_workflow_finds_the_commands() -> None:
    """A control: a changed layout of the workflow must not empty the list."""
    commands = _ci()

    assert "uv run mypy soc_ai/" in commands
    assert "uv run pytest -n auto --dist loadfile" in commands
    assert "npm run test:loaded" in commands
    assert "uv run mkdocs build --strict" in commands
    assert any(c.startswith("uvx pip-audit==") and c.endswith("--strict") for c in commands)


def test_the_guide_names_each_check_command_of_ci() -> None:
    assert [command for command in _ci() if command not in _guide()] == []


def test_the_template_names_each_check_command_of_the_two_main_jobs() -> None:
    spans = re.findall(r"`([^`\n]+)`", TEMPLATE.read_text(encoding="utf-8"))
    named = {command for span in spans for command in _commands(span)}

    commands = _ci("lint", "backend", "frontend", "frontend-test", "frontend-test-loaded")
    assert len(commands) == 8
    assert [command for command in commands if command not in named] == []


def test_the_guide_says_how_to_run_one_test_file() -> None:
    """One test file never reaches the coverage gate, so pytest exits with 1."""
    assert re.search(r"uv run pytest tests/\S+\.py --no-cov", GUIDE.read_text(encoding="utf-8"))
