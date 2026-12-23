"""The web shell investigation of the demo shows the rows of its step.

The detail lane of wave 2b (F1) shows the rows that a tool returned under an
open step. The demo seed of the web shell investigation gave the Zeek step a
count and a summary, and no rows, so the demo showed the summary alone. The
seed now gives the step its 3 HTTP rows. scripts/demo/build_story.py writes
soc_ai/demo/fixtures.json from the seed.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from soc_ai.api.webui._timeline import _build_timeline

_FIXTURES = Path(__file__).resolve().parents[1] / "soc_ai" / "demo" / "fixtures.json"
_WEB_SHELL = "01DEMOD76ECJH7M1PRCCFE1TEM"
_OTHER_ATTACK = "ws-ops-01 sent a SQL injection string to the login form of app01"


def _investigation(match: str) -> dict[str, Any]:
    data = json.loads(_FIXTURES.read_text(encoding="utf-8"))
    return next(
        inv for inv in data["investigations"] if inv["id"] == match or match in inv["summary"]
    )


def _zeek_step(inv: dict[str, Any]) -> Any:
    events = [
        SimpleNamespace(**{k: e[k] for k in ("kind", "sequence", "payload")}) for e in inv["events"]
    ]
    steps = _build_timeline(events, None)[0]
    return next(s for s in steps if s.tool == "t_query_zeek_logs")


def test_the_web_shell_step_shows_its_three_rows() -> None:
    step = _zeek_step(_investigation(_WEB_SHELL))
    assert step.rows is not None
    assert len(step.rows) == 3
    assert step.rowsFound == 3
    for row in step.rows:
        assert row.fields["http.uri"] == "/console/cmd.jsp"
        assert row.fields["destination.port"] == "8080"
        assert row.fields["http.status_code"] == "200"
    # The demo has no grid address, so the step has no Hunt link.
    assert step.huntUrl is None


def test_negative_control_another_attack_step_keeps_the_summary_alone() -> None:
    step = _zeek_step(_investigation(_OTHER_ATTACK))
    assert step.rows is None
