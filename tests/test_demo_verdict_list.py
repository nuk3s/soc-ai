"""The alerts of the demo whose stored and new investigations have different verdicts.

The interactive demo shows the stored investigation of an alert, and "Investigate" gives the
one of the script. The owner reads a list of the differences. The list named 1 of 5, so this
test computes it from the data and compares it with the table of the repository.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from soc_ai.demo import fixtures as fx
from soc_ai.demo.model import Script, load_script, rule_of

TABLE = Path(__file__).parent / "fixtures" / "demo_verdict_differences.json"


def _words(verdict: str | None, confidence: float | None) -> str:
    return f"{verdict} {confidence:g}" if verdict and confidence is not None else "no verdict"


def _differences(doc: dict[str, Any], script: Script) -> dict[str, list[dict[str, str]]]:
    alerts = {a["_id"]: a["_source"] for a in doc["alerts"]}

    def row(alert_id: str, run: dict[str, Any]) -> dict[str, str] | None:
        entry = script.entry(alert_id, rule_of(alerts[alert_id]))
        assert entry is not None, alert_id
        if entry.verdict == run["verdict"]:
            return None
        return {
            "alert": alert_id,
            "stored": _words(run["verdict"], run["confidence"]),
            "new": _words(entry.verdict, entry.confidence),
        }

    # An investigation of a hunt finding reads a record that is no alert.
    runs = [
        {"investigation": run["id"], **found}
        for run in doc["investigations"]
        if run["alert_es_id"] in alerts and (found := row(run["alert_es_id"], run))
    ]
    replays = [
        found for r in doc["replays"] if (found := row(r["alert_es_id"], r["investigation"]))
    ]
    return {
        "investigations": sorted(runs, key=lambda r: r["investigation"]),
        "replays": sorted(replays, key=lambda r: r["alert"]),
    }


def test_the_table_names_each_difference_of_the_data() -> None:
    table = json.loads(TABLE.read_text(encoding="utf-8"))
    doc, script = fx.load_fixtures(), load_script()
    found = _differences(doc, script)
    assert found == {key: table[key] for key in ("investigations", "replays")}
    # The control: one more stored verdict that differs gives one more row.
    [first] = [r for r in doc["investigations"] if r["id"] == "01DEMOPGZVMA2X3SZFE25S10GS"]
    first["verdict"] = "false_positive"
    assert len(_differences(doc, script)["investigations"]) == len(found["investigations"]) + 1
