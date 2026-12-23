"""The secret scan pins gitleaks, checks its sha256 and lists no matched value (review 3, T5).

No secret scanner ran in pre-commit, CI or the mirror build. ``scripts/gitleaks-scan.sh``
now runs a pinned gitleaks release, and ``.gitleaksignore`` lists the known
false positives by fingerprint. These tests are hermetic: they read the files
and run the script against a wrong tarball, with no network.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "gitleaks-scan.sh"
IGNORE = REPO_ROOT / ".gitleaksignore"

# path:rule:line, the fingerprint of a `gitleaks dir` finding. No other form.
_FINGERPRINT = re.compile(r"^(?P<path>[\w./-]+):(?P<rule>[a-z0-9-]+):(?P<line>\d+)$")


def _entries() -> list[re.Match[str]]:
    out: list[re.Match[str]] = []
    for raw in IGNORE.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.startswith("#"):
            continue
        match = _FINGERPRINT.match(raw)
        assert match is not None, f"not a fingerprint: {raw!r}"
        out.append(match)
    return out


def test_the_ignore_file_lists_fingerprints_only() -> None:
    """Each entry is path:rule:line. A matched value would put the secret in the repo."""
    entries = _entries()
    assert len(entries) == 17
    assert len({m.group(0) for m in entries}) == len(entries)


def test_each_fingerprint_names_a_line_of_a_tracked_file() -> None:
    """A stale entry hides nothing and only grows the list.

    ``docs/dev/`` does not ship to the public mirror, so a public clone lacks it.
    """
    for match in _entries():
        path = REPO_ROOT / match.group("path")
        if not path.exists() and match.group("path").startswith("docs/dev/"):
            continue
        assert path.is_file(), match.group(0)
        lines = path.read_text(encoding="utf-8").splitlines()
        assert int(match.group("line")) <= len(lines), match.group(0)


# The shape that each rule of the ignore file matches, close to the rule of
# gitleaks 8.30.1. A fingerprint names a line, so a change above the line moves
# the finding. The old fingerprint then names some other line, and gitleaks
# reports the moved line as a new secret (final review F1: line 307 of the
# walkthrough script became 298, and the suite stayed green).
_RULE_SHAPES = {
    "generic-api-key": re.compile(
        r"(?i)[\w.-]{0,50}?(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key"
        r"|passw(?:or)?d|secret|token)(?:[ \t\w.-]{0,20})[\s'\"]{0,3}"
        r"(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'\"\s=]{0,5}"
        r"(?:[\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\x60'\"\s;]|\\[nr]|$)"
    ),
    "aws-access-token": re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"),
    "curl-auth-user": re.compile(r"\bcurl\b.*\s(?:-u|--user)[ =]?\S{3,}:\S{3,}"),
}


def _rule_matches_at(text: str, rule: str, line: int) -> bool:
    """True when the shape of the rule starts on the line. A match can run into
    the next lines, as the separator classes of gitleaks match a newline."""
    lines = text.splitlines()
    head = lines[line - 1]
    window = "\n".join(lines[line - 1 : line + 2])
    return any(m.start() <= len(head) for m in _RULE_SHAPES[rule].finditer(window))


def test_each_fingerprint_names_a_line_that_the_rule_matches() -> None:
    """A fingerprint that names a line with no match of its rule is stale."""
    for match in _entries():
        path = REPO_ROOT / match.group("path")
        if not path.exists() and match.group("path").startswith("docs/dev/"):
            continue
        rule = match.group("rule")
        assert rule in _RULE_SHAPES, f"add the shape of {rule} to _RULE_SHAPES"
        text = path.read_text(encoding="utf-8")
        assert _rule_matches_at(text, rule, int(match.group("line"))), (
            f"{match.group(0)}: the line holds no match of the rule. "
            "A change above it moved the finding. Write the new line number."
        )


# The first 8 characters of the sha256 of each fingerprinted line. The shape test
# has no entropy check and reads the next lines too, so a line near the finding
# can also pass it (verification of the final review, N-g1-2). The digest holds
# for one line only. It is too short to match a rule of gitleaks itself.
# After a new fingerprint, run
# ``sed -n '<line>p' <path> | tr -d '\\n' | sha256sum | cut -c1-8``.
_LINE_DIGESTS = dict(
    [
        (".env.example", "08fd9de6"),
        ("docs/demo/make_walkthrough_cast.py", "1724ac97"),
        ("docs/dev/reviews/2026-10-06-dogfood2/first-hour.md", "f995ad0c"),
        ("frontend/src/lib/loginReason.ts", "2697f4c0"),
        ("frontend/src/shell/Topbar.test.tsx", "f93d37b0"),
        ("scripts/tls-proxy.sh", "50ad7e33"),
        ("soc_ai/store/config_overrides.py", "30047936"),
        ("tests/test_admin_audit_records.py", "94580b37"),
        ("tests/test_chat_action_catalog_review.py", "5017c46c"),
        ("tests/test_chat_manager.py", "c381c56a"),
        ("tests/test_chat_turn.py", "140cb98b"),
        ("tests/test_discovery_service_records.py", "787c94aa"),
        ("tests/test_egress_credentials.py", "9ed1da35"),
        ("tests/test_hunts_api.py", "c381c56a"),
        ("tests/test_investigation_detail_truth.py", "be1ddd49"),
        ("tests/test_oracle_failure_truth.py", "970936c4"),
        ("tests/test_secret_scrub.py", "1a82d4f7"),
    ]
)


def _digest(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()[:8]


def test_each_fingerprint_names_the_line_that_was_checked_by_hand() -> None:
    """A move by any offset fails, also to a line with the same shape."""
    entries = _entries()
    assert {m.group("path") for m in entries} == set(_LINE_DIGESTS)
    for match in entries:
        path = REPO_ROOT / match.group("path")
        if not path.exists() and match.group("path").startswith("docs/dev/"):
            continue
        line = path.read_text(encoding="utf-8").splitlines()[int(match.group("line")) - 1]
        assert _digest(line) == _LINE_DIGESTS[match.group("path")], (
            f"{match.group(0)}: the line is not the line of the entry. "
            "A change above it moved the finding. Write the new line number."
        )


def test_negative_control_a_near_line_with_the_same_shape_fails_the_digest() -> None:
    """Thirteen lines above its finding, config_overrides.py passes the shape test."""
    name = "soc_ai/store/config_overrides.py"
    entry = next(m for m in _entries() if m.group("path") == name)
    text = (REPO_ROOT / name).read_text(encoding="utf-8")
    near = int(entry.group("line")) - 13
    assert _rule_matches_at(text, entry.group("rule"), near)
    assert _digest(text.splitlines()[near - 1]) != _LINE_DIGESTS[name]


def test_negative_control_a_moved_fingerprint_fails_the_shape_check() -> None:
    """The state of the final review: the fingerprint named line 307 of the
    walkthrough script after the password line had moved to 298."""
    text = (REPO_ROOT / "docs/demo/make_walkthrough_cast.py").read_text(encoding="utf-8")
    lines = text.splitlines()
    found = [n for n in range(1, len(lines) + 1) if _rule_matches_at(text, "generic-api-key", n)]
    assert found, "the sample password line of the walkthrough is gone"
    stale = found[0] + 9
    assert not _rule_matches_at(text, "generic-api-key", stale)


def test_the_script_pins_a_version_and_a_sha256() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert re.search(r'^GITLEAKS_VERSION="\d+\.\d+\.\d+"$', text, re.M)
    assert re.search(r'^GITLEAKS_SHA256_LINUX_X64="[0-9a-f]{64}"$', text, re.M)
    assert "sha256sum --check" in text
    assert "--redact" in text
    assert "--gitleaks-ignore-path" in text


def _run(env_extra: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash is not None
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        **env_extra,
    }
    return subprocess.run(
        [bash, str(SCRIPT), str(tmp_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_tarball_with_a_wrong_sha256_never_runs(tmp_path: Path) -> None:
    """A changed release tarball stops the scan, and the cache keeps no copy of it."""
    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        return
    fake = tmp_path / "fake.tar.gz"
    fake.write_bytes(b"not the release")

    done = _run({"GITLEAKS_TARBALL": str(fake)}, tmp_path)

    assert done.returncode == 2, done.stdout + done.stderr
    assert "does not match the pinned value" in done.stderr
    cached = list((tmp_path / "cache").rglob("*.tar.gz"))
    assert cached == []


def test_a_plain_run_downloads_nothing(tmp_path: Path) -> None:
    """With no cached tarball and no --fetch, the script stops and names the step."""
    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        return

    done = _run({}, tmp_path)

    assert done.returncode == 2
    assert "--fetch" in done.stderr
    assert "Downloading" not in done.stdout
