"""The audit leg before the first audit write of the server.

Range walk of 2026-12-12: after each start the Audit trail row read "Up" and
the pill read "connected" until the first audit write. The detail was true,
"soc-ai has written no audit record since it started.", and on a grid that
refused the audit index the row stayed green for at least 5 minutes.

The server now reads the grid facts of the doctor once at its start: does the
monthly index exist, and if not, does the grid have a free shard and an older
audit index. Facts that say a write cannot land read "failing". Facts that say
it lands in an older index read "degraded". Facts that soc-ai cannot read
read "unknown", and the detail says that soc-ai does not know yet. The review
of 2026-12-12, round 3, saw a green "Up" and a green pill over that detail,
with the documented grant.
"""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai import main
from soc_ai.audit.write_health import NO_WRITE_YET, NOT_KNOWN_YET, AuditWriteHealth

from tests.test_audit_write_health import _grid_with_no_audit_index, _ProdElastic
from tests.test_doctor import _settings as _doctor_settings
from tests.test_doctor_audit_rows import _denied, _no_audit_index


async def _outlook(tmp_path: Path, elastic: Any, record: AuditWriteHealth | None = None) -> Any:
    record = record or AuditWriteHealth()
    app = SimpleNamespace(state=SimpleNamespace(audit=SimpleNamespace(write_health=record)))
    with patch("soc_ai.doctor.ElasticClient", return_value=elastic):
        await main._read_audit_outlook(app, _doctor_settings(tmp_path))
    return record


async def test_a_grid_that_cannot_take_the_first_write_reads_failing(tmp_path: Path) -> None:
    record = await _outlook(tmp_path, _no_audit_index(_ProdElastic()))
    leg = record.component()
    assert (leg["ok"], leg["state"], leg.get("kind")) == (False, "failing", "failing")
    detail = str(leg["detail"])
    assert detail.startswith(NO_WRITE_YET)
    assert "No older audit index exists, so the next audit write fails." in detail
    # No write failed, so no alarm starts and no count of stopped actions shows.
    assert record.sustained_failure() is False
    assert "stopped" not in detail


async def test_a_grid_with_an_older_index_reads_the_fallback(tmp_path: Path) -> None:
    record = await _outlook(tmp_path, _ProdElastic())
    leg = record.component()
    assert (leg["ok"], leg["state"], leg.get("kind")) == (False, "degraded", "fallback")
    assert "soc-ai writes the audit records to the older index" in str(leg["detail"])


async def test_an_existing_index_reads_ok_with_the_fact(tmp_path: Path) -> None:
    record = await _outlook(tmp_path, _ProdElastic(monthly_exists=True))
    leg = record.component()
    assert (leg["ok"], leg["state"]) == (True, "ok")
    assert "exists, so the next record goes there." in str(leg["detail"])


async def test_facts_that_soc_ai_cannot_read_say_not_yet_known(tmp_path: Path) -> None:
    """The documented grant gives no monitor privilege, and no audit index exists."""
    record = await _outlook(tmp_path, _no_audit_index(_ProdElastic(health_exc=_denied())))
    leg = record.component()
    assert (leg["ok"], leg["state"], leg.get("kind")) == (False, "unknown", "unknown")
    assert str(leg["detail"]).startswith(NO_WRITE_YET)
    assert "cannot read the shard count" in str(leg["detail"])


def test_with_no_facts_yet_the_leg_says_not_yet_known() -> None:
    leg = AuditWriteHealth().component()
    assert leg["detail"] == f"{NO_WRITE_YET} {NOT_KNOWN_YET}"
    assert (leg["ok"], leg["state"], leg.get("kind")) == (False, "unknown", "unknown")


def test_the_signature_changes_when_the_outlook_becomes_known() -> None:
    """The cache of the Setup health card drops when the leg leaves "unknown"."""
    record = AuditWriteHealth()
    before = record.signature()
    record.note_outlook("lands", "The audit index soc-ai-audit-2026.12 exists.")
    assert record.signature() != before
    assert record.component()["ok"] is True


@pytest.mark.parametrize("landed", [True, False])
async def test_the_first_write_replaces_the_outlook(tmp_path: Path, landed: bool) -> None:
    record = await _outlook(tmp_path, _no_audit_index(_ProdElastic()))
    if landed:
        record.note_ok()
        assert record.state() == "ok"
        assert str(record.component()["detail"]).startswith("The last audit write succeeded")
    else:
        record.note_failure("shard_limit", aborted=True)
        assert record.state() == "failing"
        assert str(record.component()["detail"]).startswith("The last 1 audit write failed.")


async def test_a_write_before_the_facts_wins(tmp_path: Path) -> None:
    record = AuditWriteHealth()
    record.note_ok()
    await _outlook(tmp_path, _no_audit_index(_ProdElastic()), record)
    assert record.state() == "ok"
    assert record.outlook == "unknown"


async def test_a_grid_that_does_not_answer_leaves_the_outlook_unknown(tmp_path: Path) -> None:
    elastic = _ProdElastic()
    elastic.indices.exists = AsyncMock(side_effect=ConnectionError("no route"))  # type: ignore[method-assign]
    record = await _outlook(tmp_path, elastic)
    assert record.state() == "unknown"
    assert "could not read whether the audit index" in str(record.component()["detail"])


def test_the_start_of_the_server_reads_the_facts_out_of_the_request_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The whole app: after the start, /health carries the outlook with no write."""
    from soc_ai.main import create_app

    monkeypatch.setattr(main, "AUDIT_OUTLOOK_AT_START", True)
    settings = _doctor_settings(tmp_path)
    with (
        patch(
            "soc_ai.so_client.elastic.AsyncElasticsearch",
            return_value=_grid_with_no_audit_index(),
        ),
        patch("soc_ai.doctor.ElasticClient", return_value=_no_audit_index(_ProdElastic())),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            deadline = time.monotonic() + 10
            leg: dict[str, Any] = {}
            while time.monotonic() < deadline:
                leg = client.get("/api/v1/health").json()["audit"]
                if leg["state"] not in ("ok", "unknown"):
                    break
                time.sleep(0.05)
    assert (leg["ok"], leg["state"], leg.get("kind")) == (False, "failing", "failing")
    assert leg["detail"].startswith(NO_WRITE_YET)


async def test_a_defect_in_the_outlook_stays_out_of_the_task(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Review 2026-12-12, round 3: facts.outlook() ran outside the try block.

    An exception there stayed in the task, and the shutdown await raised it
    inside the cleanup of the lifespan. The read logs the defect and leaves
    the outlook unknown.
    """
    import logging

    record = AuditWriteHealth()

    def _boom(_self: Any) -> Any:
        raise RuntimeError("a defect in the outlook")

    with (
        patch("soc_ai.doctor.AuditWriteFacts.outlook", _boom),
        caplog.at_level(logging.INFO, logger="soc_ai.main"),
    ):
        await _outlook(tmp_path, _ProdElastic(monthly_exists=True), record)
    assert record.outlook == "unknown"
    assert any("could not read the facts" in r.getMessage() for r in caplog.records)
