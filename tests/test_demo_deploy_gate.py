"""The public demo deploy job fails when it cannot check the fixtures (review 3, T3).

On the public mirror, ``scripts/build-public-mirror.sh`` is absent, so the two
gate modules skip as a whole. The job ran pytest anyway and went green with 46
skipped tests and no check. The step now runs no test in that tree and fails,
so no deploy follows. The error and the job summary say how to make the check
possible (owner decision, 2026-12-21). In a tree with the pattern source, the
step runs the two gate modules as before.

The test runs the shell text of the step with ``bash``, with a stand-in ``uv``
on ``PATH``. No network, no GitHub runner.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "demo-deploy.yml"


def _gate_step() -> str:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["leak-gate"]["steps"]
    runs = [str(step["run"]) for step in steps if "test_demo_leak_gate.py" in str(step.get("run"))]
    assert len(runs) == 1, runs
    return runs[0]


def _run_step(tree: Path) -> tuple[subprocess.CompletedProcess[str], str, str]:
    """Run the step in *tree*. The output, the job summary and the calls of ``uv``."""
    bindir = tree / "bin"
    bindir.mkdir()
    calls = tree / "uv-calls.txt"
    stub = bindir / "uv"
    stub.write_text(f'#!/bin/sh\necho "$@" >> "{calls}"\n', encoding="utf-8")
    stub.chmod(0o755)
    summary = tree / "summary.md"
    summary.touch()
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    bash = shutil.which("bash")
    assert bash is not None
    done = subprocess.run(
        [bash, "-e", "-c", _gate_step()],
        cwd=tree,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    called = calls.read_text(encoding="utf-8") if calls.exists() else ""
    return done, summary.read_text(encoding="utf-8"), called


def test_a_tree_with_no_pattern_source_fails_and_runs_no_test(tmp_path: Path) -> None:
    done, summary, called = _run_step(tmp_path)

    # The job fails, so the deploy job that needs it does not run.
    assert done.returncode == 1, done.stdout
    assert "::error title=Demo fixture leak gate cannot check the fixtures::" in done.stdout
    assert "::warning" not in done.stdout
    assert "## Demo fixture leak gate: failed" in summary
    # The line says how to make the check possible.
    assert "To make the check possible, run this workflow in a tree that holds" in summary
    assert "scripts/build-public-mirror.sh" in summary
    assert "skipped" not in summary.lower()
    # No pytest: a green list of skipped tests read as a check.
    assert called == ""


def _triggers(text: str) -> set[str]:
    """The events that start a workflow. YAML 1.1 reads the key ``on`` as ``True``."""
    on = yaml.safe_load(text)[True]
    return {on} if isinstance(on, str) else set(on)


def test_only_a_person_starts_the_deploy() -> None:
    assert _triggers(WORKFLOW.read_text(encoding="utf-8")) == {"workflow_dispatch"}


@pytest.mark.parametrize(
    "extra", ['push:\n    tags: ["v*"]', "schedule:\n    - cron: '0 6 * * 1'", "workflow_call:"]
)
def test_another_trigger_of_the_deploy_is_found(extra: str) -> None:
    """Negative control: the same file with one more trigger."""
    text = WORKFLOW.read_text(encoding="utf-8")
    changed = text.replace("\n  workflow_dispatch:\n", f"\n  workflow_dispatch:\n  {extra}\n")
    assert changed != text
    assert _triggers(changed) != {"workflow_dispatch"}


def test_no_other_workflow_can_start_the_deploy() -> None:
    """The secret of the deploy hook and the name of the workflow are in one file only."""
    files = sorted(WORKFLOW.parent.glob("*.y*ml"))
    assert len(files) > 1
    holders = [
        path.name
        for path in files
        if re.search(r"RENDER_DEPLOY_HOOK_URL|demo-deploy", path.read_text(encoding="utf-8"))
    ]
    assert holders == [WORKFLOW.name]


def test_the_deploy_job_needs_the_gate_job() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert workflow["jobs"]["deploy"]["needs"] == "leak-gate"


def test_a_tree_with_the_pattern_source_runs_the_gate_modules(tmp_path: Path) -> None:
    """Negative control: the lab tree runs both modules, and says no skip."""
    present = tmp_path / "scripts" / "build-public-mirror.sh"
    present.parent.mkdir(parents=True)
    present.write_text("#!/bin/sh\n", encoding="utf-8")

    done, summary, called = _run_step(tmp_path)

    assert done.returncode == 0, done.stderr
    assert "skipped" not in done.stdout.lower()
    assert summary == ""
    assert "run pytest tests/test_demo_leak_gate.py tests/test_demo_story.py" in called
