"""Harness for scripts/setup-audit-index.sh: runs the real script under bash
with a stub ``so-elasticsearch-query`` on PATH.

The script refuses to run unless EUID is 0 (so-elasticsearch-query needs the
root-only curl.config), so it runs inside a user namespace where the caller
maps to uid 0; where ``unshare -Ur`` is unavailable the test skips.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "setup-audit-index.sh"

UNSHARE = ["unshare", "-Ur"]

# A stock analyst role plus the one thing the PUT API rejects, and a
# document-level-security query — a JSON string whose own quotes are
# backslash-escaped, the shape any real role with a DLS/FLS query carries.
ROLE_JSON = {
    "analyst": {
        "cluster": ["monitor"],
        "indices": [
            {
                "names": ["logs-*"],
                "privileges": ["read"],
                "query": '{"match_all":{}}',
                "allow_restricted_indices": False,
            }
        ],
        "applications": [],
        "run_as": [],
        "metadata": {},
        "transient_metadata": {"enabled": True},
    }
}

# GET answers with the role; PUT records its -d body and answers like ES;
# anything else (the bootstrap index PUT) records its path and body and
# answers {}.
STUB = """#!/bin/sh
case "${1:-}" in
  _security/role/*)
    if [ "${2:-}" = "-X" ]; then
      while [ $# -gt 1 ]; do [ "$1" = "-d" ] && printf '%s' "$2" > "$STUB_LOG"; shift; done
      echo '{"role":{"created":true}}'
    else cat "$STUB_ROLE"; fi ;;
  *)
    printf '%s\\n' "$1" > "$STUB_BOOT"
    while [ $# -gt 1 ]; do [ "$1" = "-d" ] && printf '%s' "$2" >> "$STUB_BOOT"; shift; done
    echo '{}' ;;
esac
"""


def _user_namespace_available() -> bool:
    if shutil.which("unshare") is None:
        return False
    try:
        probe = subprocess.run([*UNSHARE, "true"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


needs_user_namespace = pytest.mark.skipif(
    not _user_namespace_available(),
    reason="unprivileged user namespaces are not available here (unshare -Ur failed)",
)


def _run(tmp_path: Path) -> tuple[subprocess.CompletedProcess[str], Path]:
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    (stubbin / "so-elasticsearch-query").write_text(STUB)
    (stubbin / "so-elasticsearch-query").chmod(0o755)
    role = tmp_path / "role.json"
    role.write_text(json.dumps(ROLE_JSON))
    log = tmp_path / "put-body.json"
    # python3 and date must resolve too; the interpreter running this suite is
    # the one guaranteed to exist.
    path = f"{stubbin}:{Path(sys.executable).parent}:{os.environ['PATH']}"
    env = {
        "PATH": path,
        "HOME": str(tmp_path),
        "STUB_ROLE": str(role),
        "STUB_LOG": str(log),
        "STUB_BOOT": str(tmp_path / "bootstrap.txt"),
    }
    proc = subprocess.run(
        [*UNSHARE, "bash", str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return proc, log


@needs_user_namespace
def test_role_with_escaped_query_is_granted_intact(tmp_path: Path) -> None:
    """Pins: a role whose JSON carries backslash escapes (a DLS ``query`` string
    here) is read, amended and PUT back with the escapes intact.

    The role body used to be spliced into Python source as a triple-quoted
    literal, so Python's own escape processing ran on it first: ``\\"`` became
    ``"`` and json.loads failed with a traceback after step [1/3], under
    ``set -e``, before the PUT — the documented remedy for the warning of a
    dropped audit write died on exactly the roles that carry a query. The
    body now reaches Python through the environment.
    """
    proc, log = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "JSONDecodeError" not in proc.stderr
    body = json.loads(log.read_text())
    assert "transient_metadata" not in body
    blocks = {tuple(block["names"]): block for block in body["indices"]}
    assert blocks[("logs-*",)]["query"] == '{"match_all":{}}'
    grant = blocks[("soc-ai-audit-*",)]
    assert grant["privileges"] == [
        "auto_configure",
        "create_index",
        "index",
        "read",
        "view_index_metadata",
        "write",
    ]
    assert grant["allow_restricted_indices"] is False


@needs_user_namespace
def test_the_bootstrap_creates_this_months_index_with_the_payload_mapping(
    tmp_path: Path,
) -> None:
    """Pins: the bootstrap PUT names the monthly index the logger writes to.

    soc-ai writes one audit index per UTC month since 2026-12. A daily
    bootstrap index costs a shard a day, the defect that filled the production
    grid. On a new install the bootstrap can run before soc-ai installs its
    template, so the body carries the payload mapping of that template.
    """
    month = datetime.now(UTC).strftime("%Y.%m")
    proc, _log = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    path, body = (tmp_path / "bootstrap.txt").read_text().split("\n", 1)
    if datetime.now(UTC).strftime("%Y.%m") != month:  # the month turned during the run
        pytest.skip("the UTC month changed during the run")
    assert path == f"soc-ai-audit-{month}"
    created = json.loads(body)
    assert created["settings"] == {"number_of_shards": 1, "number_of_replicas": 0}
    assert created["mappings"]["properties"]["payload"] == {
        "type": "flattened",
        "ignore_above": 8191,
    }


@needs_user_namespace
def test_bootstrap_index_carries_the_audit_mapping(tmp_path: Path) -> None:
    """Pins: the index that the script creates for this month has the mapping
    and the settings of the audit logger.

    The logger creates each later monthly index with that mapping. This
    month's index exists already after the script, so the logger uses it as
    it is. Without the mapping here, date detection could fix a free-text
    field of this month's index as ``date`` (review of 2026-12-12).
    """
    from soc_ai.audit.logger import _AUDIT_INDEX_MAPPINGS, _AUDIT_INDEX_SETTINGS

    proc, _log = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    _path, raw = (tmp_path / "bootstrap.txt").read_text().split("\n", 1)
    body = json.loads(raw)
    assert body["mappings"] == _AUDIT_INDEX_MAPPINGS
    assert body["settings"] == _AUDIT_INDEX_SETTINGS["index"]
