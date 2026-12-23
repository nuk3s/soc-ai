"""The install recording of the quickstart shows the product of this checkout.

The recording showed version 1.2.8 and the health status "ok", and the API answers
"alive". The operator typed one gateway address, and the doctor row named
another one.
"""

from __future__ import annotations

import json
import re
import runpy
from pathlib import Path
from typing import Any

import pytest
from soc_ai import __version__
from soc_ai.api.schemas import LivenessResponse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs" / "demo" / "make_walkthrough_cast.py"
CAST = ROOT / "docs" / "demo" / "install-walkthrough.cast"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _screen(cast: str) -> str:
    """The text of a recording, with no color code."""
    events = [json.loads(line) for line in cast.splitlines()[1:]]
    return _ANSI.sub("", "".join(e[2] for e in events)).replace("\r\n", "\n")


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The recording that the script writes now, in a scratch directory."""
    root = tmp_path_factory.mktemp("cast")
    script = root / "docs" / "demo" / SCRIPT.name
    script.parent.mkdir(parents=True)
    script.write_text(SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
    (root / "pyproject.toml").write_text(
        (ROOT / "pyproject.toml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    runpy.run_path(str(script))
    return (script.parent / CAST.name).read_text(encoding="utf-8")


def test_the_recording_shows_the_health_answer_of_this_version(built: str) -> None:
    screen = _screen(built)
    shown: dict[str, Any] = json.loads(
        screen.split("healthz | jq\n", 1)[1].split("\n}\n", 1)[0] + "}"
    )
    want = LivenessResponse(version=__version__, so_auth="kratos", misp_configured=False)
    assert shown == want.model_dump(mode="json")
    assert f"Up — {json.dumps(shown, separators=(',', ':'))}\n" in screen


def test_the_recording_names_one_gateway(built: str) -> None:
    screen = _screen(built)
    typed = re.search(r"Gateway URL, .*: (\S+)\n", screen)
    checked = re.search(r"PASS  gateway +(\S+) serves", screen)
    assert typed and checked
    assert typed.group(1) == checked.group(1)
    assert "Config →" not in screen


def test_the_recording_shows_the_texts_of_setup(built: str) -> None:
    """setup.sh is the source of these texts, so a change there fails this test."""
    screen = _screen(built)
    setup = (ROOT / "setup.sh").read_text(encoding="utf-8")
    for part in ("docs/LESSER_MODELS.md, section", "Turn it off in "):
        [line] = [text for text in setup.splitlines() if part in text]
        shown = line.split('"', 1)[1].rsplit('"', 1)[0].strip()
        assert shown in screen, shown
    # The two lines showed an older text than setup.sh.
    for text in (
        "Waiting for the service to answer…",
        "/app   Accept the self-signed cert on the first visit.",
    ):
        assert text in setup.replace("${N}", ""), text
        assert text in screen, text


def test_the_recording_states_that_the_doctor_table_is_cut(built: str) -> None:
    """The recording showed 6 rows with a total of 6. The doctor prints about 40 rows,
    and a fresh install holds a WARN row, so setup.sh never prints "Preflight clean."."""
    screen = _screen(built)
    table = screen.split("Preflight — ", 1)[1].split("Installing the runbook", 1)[0]
    rows = re.findall(r"^(PASS|WARN|FAIL|INFO)  (\S+(?: \S+)*?)  ", table, re.M)
    doctor = (ROOT / "soc_ai" / "doctor.py").read_text(encoding="utf-8")
    for _, name in rows:
        assert f'"{name}"' in doctor, name
    assert f"# The recording shows {len(rows)} rows of the table." in table
    assert "The doctor prints more rows and the totals." in table
    assert "0 failure(s)" not in table
    # The admin password of a fresh install is the generated one (check_admin_password).
    assert ("WARN", "admin password") in rows
    line = "The doctor found no FAIL line. Read each WARN line above."
    assert line in table
    assert f'warn "{line}"' in (ROOT / "setup.sh").read_text(encoding="utf-8")
    assert "Preflight clean." not in table


def test_the_committed_recording_is_the_output_of_the_script(built: str) -> None:
    """A version bump alone does not fail this test. The release makes a new recording."""
    committed = CAST.read_text(encoding="utf-8")
    version = re.compile(r'(\\"version\\": ?\\")\d+\.\d+\.\d+')
    assert version.search(built)
    assert version.sub(r"\1X", committed) == version.sub(r"\1X", built)


def test_the_alt_text_describes_the_last_frame(built: str) -> None:
    """The alt text put the URL and the password in the last frame. They scroll away."""
    header = json.loads(built.splitlines()[0])
    last = "\n".join(_screen(built).splitlines()[-header["height"] :])
    page = (ROOT / "docs" / "quickstart.md").read_text(encoding="utf-8")
    alt = page.split("](img/install-walkthrough.gif)", 1)[0].rsplit("![", 1)[1]
    assert "triage_report" in last
    assert "Password:" not in last
    assert "The last frame shows the triage report." in alt
    for step in ("the health check", "the sign-in", "the first triage"):
        assert step in alt
