"""The list of the writes of the quality eval in docs/SAFETY_MODEL.md, against the code.

An operator reads this list to learn what an unattended eval does to the grid,
the store and the webhook. Each test holds one row to the code that makes the
write.
"""

from __future__ import annotations

from pathlib import Path

from soc_ai.config import Settings
from soc_ai.eval.nightly import _STALE_PLANT_AGE
from soc_ai.store.models import QualityEvalAttempt, QualitySnapshot

_ROOT = Path(__file__).resolve().parents[1]


def _section() -> str:
    text = (_ROOT / "docs" / "SAFETY_MODEL.md").read_text(encoding="utf-8")
    section = text[text.index("### Writes of the quality eval") :]
    return section[: section.index("\n### ", 1)]


def _rows() -> dict[str, tuple[str, str, str]]:
    """Destination, condition and setting of each write, by the name of the write."""
    rows: dict[str, tuple[str, str, str]] = {}
    for line in _section().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and len(cells) == 4:
            rows[cells[0]] = (cells[1], cells[2], cells[3])
    return rows


def _default(name: str) -> str:
    return "on" if Settings.model_fields[name].default else "off"


def test_the_list_names_the_notice_of_an_oracle_pause() -> None:
    """tests/test_oracle_breaker.py shows the send with no audit logger."""
    destination, when, setting = _rows()["Notice of an Oracle pause"]
    assert "`NOTIFY_WEBHOOK_URL`" in destination
    assert "no audit record" in destination
    assert "opens the pause" in when
    assert f"`ORACLE_ENABLED`, {_default('oracle_enabled')}." in setting
    assert f"`NOTIFY_ENABLED`, {_default('notify_enabled')}." in setting
    assert f"`notify_on_oracle_failure`, {_default('notify_on_oracle_failure')}." in setting


def test_the_list_separates_the_attempt_record_from_the_snapshot() -> None:
    """An eval with no eligible alert writes an attempt and no snapshot."""
    rows = _rows()
    assert "Result of the eval" not in rows
    destination, when, setting = rows["Record of the attempt"]
    assert f"`{QualityEvalAttempt.__tablename__}`" in destination
    assert "schedule or the Run now button" in when
    assert "also when the eval finds no alert or fails" in when
    assert setting == "No setting"
    destination, when, setting = rows["Snapshot of the result"]
    assert f"`{QualitySnapshot.__tablename__}`" in destination
    assert "at least one alert" in when
    assert setting == "No setting"
    assert "Batch files" in rows


def test_the_texts_state_when_a_failed_delete_goes_again() -> None:
    hours = int(_STALE_PLANT_AGE.total_seconds() // 3600)
    _destination, when, _setting = _rows()["Synthetic alert documents"]
    guide = " ".join((_ROOT / "docs" / "DOCKER.md").read_text(encoding="utf-8").split())
    guide = guide[guide.index("If a delete fails, the eval reports the failure.") :]
    guide = guide[: guide.index("#### Alarm rules")]
    assert f"the first eval that starts {hours} hours or more after the write tries again" in when
    assert f"The first eval that starts {hours} hours or more after the write" in guide
    for text in (when, guide):
        assert "`soc-ai synth-clean`" in text
        assert "next eval tries again" not in text
        assert "next run" not in text
    # No plant without a scenario that this deployment can detect.
    assert "an eligible scenario" in when


def test_the_texts_name_the_validate_commands() -> None:
    """They investigate real alerts through the harness of the eval."""
    changelog = " ".join((_ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split())
    entry = changelog[changelog.index("- **Quality eval.** The nightly quality eval and") :]
    entry = entry[: entry.index(" ### ")]
    for text in (" ".join(_section().split()), entry):
        assert "`soc-ai validate` and `soc-ai validate-batch`" in text
