"""scripts/check-commit-msg.sh gives one answer in each locale.

The hook matched code points, which grep refuses in a C locale. The script read
that error as "no dash", so the message passed.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "scripts" / "check-commit-msg.sh"
EM_DASH = "\u2014"
EN_DASH = "\u2013"

pytestmark = pytest.mark.parametrize("locale", ["C", "C.UTF-8"])


def _hook(message: Path, locale: str, path: str = "") -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "LANG" and not k.startswith("LC_")}
    env["LC_ALL"] = locale
    env["PATH"] = path + env["PATH"]
    return subprocess.run(
        [str(HOOK), str(message)],
        capture_output=True,
        encoding="utf-8",
        check=False,
        env=env,
        timeout=60,
    )


def _message(tmp_path: Path, text: str) -> Path:
    message = tmp_path / "COMMIT_EDITMSG"
    message.write_text(text, encoding="utf-8")
    return message


@pytest.mark.parametrize("dash", [EM_DASH, EN_DASH], ids=["em", "en"])
def test_a_dash_is_refused_and_its_line_is_named(tmp_path: Path, locale: str, dash: str) -> None:
    message = _message(tmp_path, f"fix: a subject\n\nOne thing {dash} an aside.\n# a comment\n")

    result = _hook(message, locale)

    assert result.returncode == 1
    assert "the message contains an em dash or an en dash" in result.stderr
    assert f"  3:One thing {dash} an aside." in result.stderr


@pytest.mark.parametrize(
    "text",
    [
        "fix: a plain-hyphen subject\n",
        # Other characters that start with the same two bytes as a dash.
        "fix: the \u201cquoted\u201d word\n",
        f"fix: a subject\n# Git writes this line {EM_DASH} and drops it.\n",
        "",
    ],
    ids=["plain", "quotes", "comment", "empty"],
)
def test_a_message_with_no_dash_passes(tmp_path: Path, locale: str, text: str) -> None:
    result = _hook(_message(tmp_path, text), locale)

    assert (result.returncode, result.stderr) == (0, "")


def test_a_file_that_grep_cannot_read_is_refused(tmp_path: Path, locale: str) -> None:
    assert _hook(tmp_path / "missing", locale).returncode == 2


def test_an_error_of_grep_is_not_a_pass(tmp_path: Path, locale: str) -> None:
    tools = tmp_path / "bin"
    tools.mkdir()
    grep = tools / "grep"
    grep.write_text("#!/bin/sh\nexit 2\n")
    grep.chmod(0o755)

    result = _hook(_message(tmp_path, "fix: a subject\n"), locale, path=f"{tools}{os.pathsep}")

    assert result.returncode == 2
    assert "grep could not read the message" in result.stderr
