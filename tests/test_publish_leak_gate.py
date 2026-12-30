"""Leak gate for the WHOLE publishable tree, run on every suite instead of at publish.

The hard gate in ``scripts/build-public-mirror.sh`` already refuses to build a
public tree containing a lab identifier. It just ran too late to be useful: it
fires when someone publishes, so a real internal subnet committed in a test
fixture sits on ``main`` until the next release. That is exactly what happened:
a lab address reached ``main`` in the oracle-client tests and another in the
quality-spine tests, survived two merges, and was caught only when 1.4.0 was
staged for GitHub.

This module runs the same scan, over the same pattern set, at pytest time. The
patterns come from the mirror script through :func:`leak_patterns`, the publish
gate's single source of truth, so the two can never drift.

Scope is every file that WOULD ship, tracked or merely staged-to-be: the
exclusion list is parsed from ``scripts/public-mirror-exclude.txt``, so a path
exempted for the publisher is exempted here too and there is one place to change.
Untracked-but-not-ignored files count, because the first version of this module
listed only tracked files and therefore could not see itself before it was
committed. It shipped a lab address in its own docstring on the first try.

Like ``test_demo_leak_gate``, this skips on a public clone, where the pattern
source does not exist. Needles in this file are assembled from fragments so the
file itself passes the scan it enforces.
"""

from __future__ import annotations

import functools
import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
EXCLUDE_FILE = REPO / "scripts/public-mirror-exclude.txt"

pytestmark = pytest.mark.skipif(
    not (REPO / "scripts/build-public-mirror.sh").exists(),
    reason="mirror build script not in this tree (public clone) — no leak-pattern source",
)

from scripts import encoded_leaks  # noqa: E402
from scripts.demo.build_fixtures import leak_patterns  # noqa: E402
from scripts.encoded_leaks import scan_file, scan_text  # noqa: E402

from tests.frame_builder import b64, udp_frame  # noqa: E402

# Binary and generated paths the mirror scan skips via `grep -I`, plus the
# lockfile (upstream package names, not our identifiers).
_UNSCANNED_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf", ".mmdb"}
)


def _excluded_paths() -> tuple[list[str], list[str]]:
    """(directory prefixes, exact file paths) excluded from the public mirror."""
    dirs: list[str] = []
    files: list[str] = []
    for raw in EXCLUDE_FILE.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        (dirs if line.endswith("/") else files).append(line)
    return dirs, files


def _publishable_files() -> list[str]:
    """Every path that would ship, minus the mirror exclusions.

    ``--cached --others --exclude-standard`` is tracked files PLUS untracked
    ones git is not ignoring, i.e. everything a ``git add -A`` would sweep in.
    Listing only tracked files leaves a new file invisible to this gate until
    after it is committed, which is one commit too late.
    """
    try:
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "--cached", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
    except FileNotFoundError:
        # Fail, never skip: a gate that quietly stands down when its tool is
        # missing is the false all-clear it exists to prevent. The CI image
        # lacked git for a run of pipelines and this was the only symptom.
        pytest.fail("git is not installed, so the leak gate cannot enumerate the tree")
    dirs, files = _excluded_paths()
    excluded_files = set(files)
    return [
        path
        for path in tracked
        if path not in excluded_files
        and not any(path.startswith(d) for d in dirs)
        and Path(path).suffix not in _UNSCANNED_SUFFIXES
    ]


def test_exclusion_list_is_readable_and_nonempty():
    """A silently-empty exclusion list would make every other test here vacuous."""
    dirs, files = _excluded_paths()
    assert dirs, "no directory exclusions parsed from public-mirror-exclude.txt"
    assert files, "no file exclusions parsed from public-mirror-exclude.txt"
    assert "docs/dev/" in dirs


def test_the_scan_actually_catches_a_planted_identifier():
    """Negative control: prove the pattern set is live before trusting a clean result."""
    needle = ".".join(["10", "9", "8", "253"])
    assert any(re.search(p, needle) for p in leak_patterns()), (
        "the lab-subnet pattern no longer matches a lab address — the gate is dead"
    )
    assert any(re.search(p, "x" + ".".join(["home", "lan"])) for p in leak_patterns())


@pytest.mark.parametrize("form", [str.lower, str.capitalize, str.upper, str.swapcase])
def test_the_given_name_is_caught_in_each_letter_case(tmp_path: Path, form: Callable[[str], str]):
    """A comment and a test value held the name with a capital, and the pattern was lower case.

    The mirror script and the publish script read the list with ``grep``. The tests, the
    builders of the demo and the encoded gate read it with ``re``.
    """
    name = form("cR" + "aIg")
    page = tmp_path / "page.md"
    page.write_text(f"{name} dismissed the action.\n")
    args = [part for pattern in leak_patterns() for part in ("-e", pattern)]
    found = subprocess.run(
        ["grep", "-rIl", *args, str(tmp_path)], capture_output=True, text=True, check=False
    )
    assert found.stdout.splitlines() == [str(page)]
    assert any(re.search(p, page.read_text()) for p in leak_patterns())
    for value in (b64(name.encode()), name.encode().hex()):
        assert any("decoded text matches" in f for f in scan_text(value, leak_patterns()))


@pytest.mark.parametrize("parts", [("Git", "Lab"), ("HAR", "BOR"), ("Mer", "idian")])
def test_the_other_patterns_keep_their_letter_case(parts: tuple[str, ...]):
    """The product name of a code hosting service and a public top-level domain are no leak."""
    assert not any(re.search(p, "".join(parts)) for p in leak_patterns())


def test_a_host_of_the_second_lab_domain_is_caught(tmp_path: Path):
    """The lab holds two DNS domains, and the gate held a pattern for one only.

    The scan is the real ``grep`` of the mirror script, because the pattern has
    to work in its dialect too. ``soc-ai.lan`` is an invented host of the docs
    and has to pass.
    """
    needle = ".".join(["wiki", "ai", "lan"])
    (tmp_path / "host.md").write_text(f"Open https://{needle}/start\n")
    (tmp_path / "docs.md").write_text("Open https://soc-ai.lan/app\n")
    args = [part for pattern in leak_patterns() for part in ("-e", pattern)]
    found = subprocess.run(
        ["grep", "-rIl", *args, str(tmp_path)], capture_output=True, text=True, check=False
    )
    assert found.stdout.splitlines() == [str(tmp_path / "host.md")]


@pytest.mark.parametrize(
    ("line", "caught"),
    [
        ("{d}", True),
        ("{d} is the domain", True),
        ("Open https://{d}/start", True),
        ("Open wiki.{d}", True),
        # NEGATIVE CONTROL: the invented host of the docs passes.
        ("soc-{d}", False),
    ],
)
def test_the_bare_second_domain_is_caught_at_each_place(
    tmp_path: Path, line: str, caught: bool
) -> None:
    """The pattern needed one character before the domain, so a line that opened with it passed."""
    page = tmp_path / "page.md"
    page.write_text(line.format(d=".".join(["ai", "lan"])) + "\n")
    args = [part for pattern in leak_patterns() for part in ("-e", pattern)]
    found = subprocess.run(["grep", "-Il", *args, str(page)], capture_output=True, check=False)
    assert (found.returncode == 0) is caught


def test_no_lab_identifier_reaches_the_publishable_tree():
    """The gate itself. Every shipping file, every mirror pattern."""
    patterns = [re.compile(p) for p in leak_patterns()]
    assert len(patterns) >= 8, "suspiciously few patterns parsed from the mirror script"

    hits: list[str] = []
    for rel in _publishable_files():
        try:
            text = (REPO / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            for pattern in patterns:
                if pattern.search(line):
                    hits.append(f"{rel}:{line_no} matches /{pattern.pattern}/")
                    break

    assert not hits, (
        "lab/identity strings found in files that would be published to GitHub.\n"
        "Scrub them, or add the path to scripts/public-mirror-exclude.txt:\n  "
        + "\n  ".join(hits[:40])
        + (f"\n  ... and {len(hits) - 40} more" if len(hits) > 40 else "")
    )


@pytest.mark.parametrize("network", [("10", "9", "8"), ("10", "61", "61"), ("10", "80", "80")])
def test_a_lab_address_in_a_base64_frame_is_caught(network: tuple[str, ...]) -> None:
    """Negative control of the encoded arm: the text arm does not read this frame."""
    value = b64(udp_frame(src=".".join([*network, "7"])))
    assert not any(re.search(p, value) for p in leak_patterns())
    assert any("a header address matches" in f for f in scan_text(value, leak_patterns()))


@pytest.mark.parametrize("network", [("10", "9", "8"), ("10", "61", "61"), ("10", "80", "80")])
def test_a_lab_address_in_a_hex_frame_or_a_split_frame_is_caught(network: tuple[str, ...]) -> None:
    """A split inside the IP header leaves no part that holds the whole header."""
    frame = udp_frame(src=".".join([*network, "7"]))
    value = b64(frame)
    texts = [
        frame.hex(),
        json.dumps({"packet": [value[:38], value[38:]]}, indent=2),
        json.dumps({"packet_a": value[:40], "packet_b": value[40:]}),
    ]
    for text in texts:
        assert not any(re.search(p, text) for p in leak_patterns())
        assert any("a header address matches" in f for f in scan_text(text, leak_patterns()))


@pytest.mark.parametrize("parts", [("10", "9", "8", "7"), ("nas", "home", "lan"), ("cr" + "aig",)])
def test_a_short_encoded_lab_value_is_caught(parts: tuple[str, ...]) -> None:
    raw = ".".join(parts).encode()
    for value in (b64(raw), raw.hex()):
        found = scan_text(json.dumps({"payload": value}), leak_patterns())
        assert any("the decoded text matches" in f for f in found)


def test_a_lab_name_in_a_base64_frame_is_caught() -> None:
    value = b64(udp_frame(name=".".join(["wiki", "home", "lan"])))
    assert any("the decoded text matches" in f for f in scan_text(value, leak_patterns()))


def test_no_encoded_lab_value_reaches_the_publishable_tree(monkeypatch: pytest.MonkeyPatch) -> None:
    """The demo alerts held frames of the lab in base64, and the text arm passed them.

    An identifier or a word of 7 characters is a base64 run too, so the tree holds 641,000
    runs and only 180,000 different ones. The scan of a file checks each run of that file
    one time. The cache does the same for the tree: the check reads the run and the
    patterns alone, and each run still goes through the real check.
    """
    check = functools.cache(encoded_leaks._check_run)
    monkeypatch.setattr(
        encoded_leaks,
        "_check_run",
        lambda encoding, raw, patterns, nesting=0: check(encoding, raw, tuple(patterns), nesting),
    )
    patterns = leak_patterns()
    files = [REPO / rel for rel in _publishable_files() if (REPO / rel).is_file()]
    assert len(files) > 100
    hits = [f"{f.relative_to(REPO)}: {hit}" for f in files for hit in scan_file(f, patterns)]
    assert not hits, "lab data in the encoded values of the public tree:\n  " + "\n  ".join(hits)


@pytest.mark.parametrize("script", ["build-public-mirror.sh", "github-update.sh"])
def test_both_publish_paths_scan_the_encoded_values(script: str) -> None:
    text = (REPO / "scripts" / script).read_text()
    call = text.index('if ! python3 "$REPO_ROOT/scripts/encoded_leaks.py"')
    assert "exit 1" in text[call : text.index("\nfi\n", call)]


def test_the_publish_script_scans_for_the_same_patterns_as_the_mirror():
    """The two gates hold one pattern list, so a name that one refuses the other refuses too.

    Review 3, T2, added the names of consumer devices from a recorded demo run
    to both lists. A list that drifts lets a name through one of the two paths.
    """
    publish = (REPO / "scripts/github-update.sh").read_text()
    assert re.findall(r"-e '([^']+)'", publish) == leak_patterns()
