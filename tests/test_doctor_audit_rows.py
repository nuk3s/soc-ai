"""The "audit writes" row of the doctor states one fact in whole sentences.

Hermetic walk of 2026-12-12:

- State C with the documented grant (no monitor privilege): the in-app row
  joined the server record "The grid has no free shard to create the audit
  index." with "soc-ai cannot tell whether the grid has a free shard".
- Each merged row joined the record and a row detail that starts lowercase,
  so a sentence started lowercase in the middle of the row. State C stated
  the shard fact twice.
- State B had two severities. The health leg said degraded, and the doctor
  row was FAIL or WARN by the privilege of the ES identity.

The rule now: while the writes land in the fallback index, the row is WARN
with the words of the health leg, whatever the privilege. FAIL is for writes
that do not land or cannot land.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

from elasticsearch import AuthorizationException
from soc_ai import doctor
from soc_ai.audit.logger import audit_index_name
from soc_ai.audit.write_health import AuditWriteHealth

from tests.es_doubles import _meta
from tests.test_audit_write_health import _ProdElastic
from tests.test_doctor import _settings as _doctor_settings

_ALIAS = "soc-ai-audit"
_OLDER = "soc-ai-audit-2026.12.07"


def _denied() -> AuthorizationException:
    return AuthorizationException("security_exception", meta=_meta(403), body={})


def _no_audit_index(elastic: _ProdElastic) -> _ProdElastic:
    async def _none(**_kw: Any) -> dict[str, Any]:
        return {"indices": [], "aliases": [], "data_streams": []}

    elastic.indices.resolve_index = _none  # type: ignore[method-assign]
    return elastic


def _failing(failure: str = "shard_limit", n: int = 3) -> AuditWriteHealth:
    record = AuditWriteHealth()
    for _ in range(n):
        record.note_failure(failure, aborted=True)  # type: ignore[arg-type]
    return record


def _fallback() -> AuditWriteHealth:
    record = AuditWriteHealth()
    record.note_ok()
    record.note_fallback(_OLDER, audit_index_name(_ALIAS, datetime.now(tz=UTC)))
    return record


async def _row(tmp_path: Path, elastic: _ProdElastic, record: Any = None) -> doctor.CheckResult:
    settings = _doctor_settings(tmp_path)
    with patch("soc_ai.doctor.ElasticClient", return_value=elastic):
        return await doctor.check_audit_writes(settings, write_health=record)


def _lowercase_starts(text: str) -> list[str]:
    """Each sentence after the first that starts lowercase, except the name soc-ai."""
    return [m for m in re.findall(r"\. ([a-z][\w-]*)", text) if m != "soc-ai"]


# ── (a) one consistent fact ───────────────────────────────────────────────────


async def test_a_failing_record_replaces_the_unread_shard_count(tmp_path: Path) -> None:
    """State C with the documented grant: the record knows that no shard is free."""
    elastic = _no_audit_index(_ProdElastic(health_exc=_denied()))
    row = await _row(tmp_path, elastic, _failing())
    assert row.status == "FAIL"
    assert "The grid had no free shard to create the audit index." in row.detail
    assert "cannot tell whether the grid has a free shard" not in row.detail
    assert "No older audit index exists" in row.detail


async def test_a_failing_record_of_another_cause_keeps_the_unread_shard_count(
    tmp_path: Path,
) -> None:
    """The record names another cause, so the shard count can still matter."""
    elastic = _no_audit_index(_ProdElastic(health_exc=_denied()))
    row = await _row(tmp_path, elastic, _failing("auth"))
    assert row.status == "FAIL"
    assert row.detail.startswith("The last 3 audit writes failed.")
    assert "refused the ES identity" in row.detail
    assert "soc-ai cannot read the shard count of the grid, because" in row.detail
    assert "section 3" in row.hint


async def test_a_failing_row_gives_the_fix_of_its_failure_class(tmp_path: Path) -> None:
    """The hermetic walk: a grant hint beside "soc-ai cannot connect to the grid"."""
    elastic = _ProdElastic()

    async def _down(**_kw: Any) -> bool:
        raise ConnectionError("no route")

    elastic.indices.exists = _down  # type: ignore[method-assign]
    row = await _row(tmp_path, elastic, _failing("unreachable", n=1))
    assert row.status == "FAIL"
    assert "view_index_metadata" not in row.hint
    assert row.hint.startswith("Fix the connection from soc-ai to the grid.")


# Review 2026-12-12, round 3: the cause of a past failed write read as a fact
# of now. One row said "The grid has no free shard to create the audit
# index." and "The grid has free shards.", and its fix said "Free shards on
# the grid."


async def test_a_failing_record_on_a_grid_with_free_shards_says_the_next_write_can_land(
    tmp_path: Path,
) -> None:
    elastic = _no_audit_index(_ProdElastic(used=900, limit=1000))
    row = await _row(tmp_path, elastic, _failing())
    assert row.status == "FAIL"
    assert "The grid had no free shard to create the audit index." in row.detail
    assert "The grid has no free shard" not in row.detail
    assert "The grid has free shards." in row.detail
    assert "no index to write to" not in row.detail
    assert "The next audit write can land." in row.detail
    assert "Free shards" not in row.hint
    assert "consolidate-audit-indices" not in row.hint


async def test_a_failing_record_beside_an_existing_index_says_the_next_write_can_land(
    tmp_path: Path,
) -> None:
    row = await _row(tmp_path, _ProdElastic(monthly_exists=True), _failing())
    assert row.status == "FAIL"
    assert "The audit index soc-ai-audit-" in row.detail
    assert "The next audit write can land." in row.detail
    assert "Free shards" not in row.hint


async def test_negative_control_a_failing_record_on_a_full_grid_keeps_the_shard_fix(
    tmp_path: Path,
) -> None:
    row = await _row(tmp_path, _no_audit_index(_ProdElastic()), _failing())
    assert "The next audit write can land." not in row.detail
    assert row.hint.startswith("Free shards on the grid.")


# ── (b) whole sentences, no fact twice ────────────────────────────────────────


async def test_state_c_states_the_shard_fact_once_in_whole_sentences(tmp_path: Path) -> None:
    elastic = _no_audit_index(_ProdElastic())
    row = await _row(tmp_path, elastic, _failing())
    assert row.status == "FAIL"
    assert row.detail.count("no free shard") == 1, row.detail
    assert "1000 of 1000 shards" in row.detail
    assert _lowercase_starts(row.detail) == [], row.detail


async def test_a_recovered_row_starts_each_sentence_upper_case(tmp_path: Path) -> None:
    record = AuditWriteHealth()
    record.note_failure("timeout", aborted=True)
    record.note_ok()
    row = await _row(tmp_path, _ProdElastic(monthly_exists=True), record)
    assert row.status == "WARN"
    assert "Each later audit write succeeded." in row.detail
    assert ". The audit index soc-ai-audit-" in row.detail
    assert _lowercase_starts(row.detail) == [], row.detail


async def test_a_healthy_row_ends_with_the_record_in_a_whole_sentence(tmp_path: Path) -> None:
    record = AuditWriteHealth()
    record.note_ok()
    row = await _row(tmp_path, _ProdElastic(monthly_exists=True), record)
    assert row.status == "PASS"
    assert "The next record goes there. The last audit write succeeded at" in row.detail


async def test_the_row_of_an_unread_shard_count_names_the_status_page(tmp_path: Path) -> None:
    """Review 2026-12-12, round 3, state C: the CLI doctor had no failing audit row while
    each acknowledge stopped. It cannot read the record of the server, so the
    row names the surface that states whether the audit writes fail."""
    row = await _row(tmp_path, _no_audit_index(_ProdElastic(health_exc=_denied())))
    assert row.status == "WARN"
    assert row.hint.startswith(
        "Read the Audit trail row on the Status page. It states whether the audit writes fail."
    )


# ── (c) one severity for the fallback ─────────────────────────────────────────


async def test_the_fallback_is_warn_with_the_words_of_the_health_leg_whatever_the_privilege(
    tmp_path: Path,
) -> None:
    record = _fallback()
    leg = str(record.component()["detail"])
    with_monitor = await _row(tmp_path, _ProdElastic(), record)
    without_monitor = await _row(tmp_path, _ProdElastic(health_exc=_denied()), record)
    for row in (with_monitor, without_monitor):
        assert row.status == "WARN", row
        assert row.detail.startswith(leg), row.detail
        assert _lowercase_starts(row.detail) == [], row.detail
    assert "1000 of 1000 shards" in with_monitor.detail


async def test_the_cli_row_of_a_full_grid_with_an_older_index_is_warn(tmp_path: Path) -> None:
    """With no server record the grid facts say that the next write lands in the fallback."""
    row = await _row(tmp_path, _ProdElastic())
    assert row.status == "WARN"
    assert "soc-ai writes the audit records to the older index" in row.detail
    assert "1000 of 1000 shards" in row.detail


async def test_a_full_grid_with_no_audit_index_still_fails(tmp_path: Path) -> None:
    """The negative control: a write that cannot land is a FAIL."""
    row = await _row(tmp_path, _no_audit_index(_ProdElastic()))
    assert row.status == "FAIL"
    assert "No older audit index exists, so each audit write fails." in row.detail


# ── the fix line fits the state (item 1 of the review) ────────────────────────
#
# The hermetic walk of state C: the row said "No older audit index exists",
# and the fix said to run scripts/consolidate-audit-indices.sh. That script
# merges the daily audit indices, so with no audit index it frees no shard.

_MERGE = "consolidate-audit-indices.sh"
_DOCS = Path(__file__).resolve().parent.parent / "docs" / "SECURITY-ONION-SETUP.md"


def _only(names: list[str], elastic: _ProdElastic) -> _ProdElastic:
    async def _listing(**_kw: Any) -> dict[str, Any]:
        return {
            "indices": [{"name": n, "attributes": ["open"]} for n in names],
            "aliases": [],
            "data_streams": [],
        }

    elastic.indices.resolve_index = _listing  # type: ignore[method-assign]
    return elastic


async def test_no_audit_index_gives_the_steps_that_free_a_shard(tmp_path: Path) -> None:
    row = await _row(tmp_path, _no_audit_index(_ProdElastic()))
    assert row.status == "FAIL"
    assert _MERGE not in row.hint
    assert "Delete or close the indices that you no longer need" in row.hint
    assert "cluster.max_shards_per_node" in row.hint
    # The chain check reads each audit index, so the fix keeps them.
    assert "Keep each audit index." in row.hint
    assert "section Shard limit" in row.hint


async def test_daily_audit_indices_give_the_merge_script(tmp_path: Path) -> None:
    row = await _row(tmp_path, _ProdElastic())
    assert row.status == "WARN"
    assert _MERGE in row.hint
    assert "2 daily audit indices" in row.hint


def test_the_merge_fix_claims_no_freed_shard_it_cannot_promise() -> None:
    """Review 2026-12-12, round 3, state B: with 1 daily index, the fix said that the
    merge frees shards. The script printed "The merge frees 0 shards", and on a
    full grid it stops at the create of the month index."""
    one = doctor._shard_fix(1)
    assert "frees shards" not in one
    assert "moves the 1 daily audit index into the index of its month" in one
    # The script needs --apply and a number. Only the run with --apply prints
    # the number (review 2026-12-12, round 4).
    assert (
        "On a full grid, the script with --apply stops and prints a value for N. Then run "
        "the script with --apply --raise-limit N." in one
    )
    many = doctor._shard_fix(12)
    assert "moves each of the 12 daily audit indices into the index of its month" in many
    assert (
        "Each merged daily index frees one shard. Each month index that the merge creates "
        "takes one shard." in many
    )


async def test_a_monthly_older_index_alone_gives_the_steps_that_free_a_shard(
    tmp_path: Path,
) -> None:
    """The fallback writes to last month's index. No daily index exists to merge."""
    row = await _row(tmp_path, _only(["soc-ai-audit-2026.11"], _ProdElastic()))
    assert row.status == "WARN"
    assert _MERGE not in row.hint
    assert "cluster.max_shards_per_node" in row.hint


async def test_the_server_record_of_state_c_gives_the_steps_that_free_a_shard(
    tmp_path: Path,
) -> None:
    elastic = _no_audit_index(_ProdElastic(health_exc=_denied()))
    row = await _row(tmp_path, elastic, _failing())
    assert row.status == "FAIL"
    assert _MERGE not in row.hint
    assert "cluster.max_shards_per_node" in row.hint


async def test_the_fallback_record_names_the_merge_for_a_daily_fallback(tmp_path: Path) -> None:
    row = await _row(tmp_path, _ProdElastic(health_exc=_denied()), _fallback())
    assert row.status == "WARN"
    assert _MERGE in row.hint


async def test_the_unread_shard_count_hint_holds_no_loose_period(tmp_path: Path) -> None:
    row = await _row(tmp_path, _ProdElastic(health_exc=_denied()))
    assert row.status == "WARN"
    assert " ." not in row.hint
    assert "_health_report/shards_capacity" in row.hint
    assert "section Shard limit" in row.hint


def test_the_shard_limit_section_names_the_steps() -> None:
    text = _DOCS.read_text(encoding="utf-8")
    start = text.index("### Shard limit")
    section = text[start : text.index("\n### ", start + 1)]
    for words in (
        "consolidate-audit-indices.sh",
        "Delete",
        "_close",
        "cluster.max_shards_per_node",
        "_health_report/shards_capacity",
    ):
        assert words in section, words


async def test_the_fallback_warning_names_the_fix_that_fits_the_fallback_index(
    settings_kratos: Any, caplog: Any
) -> None:
    """A monthly fallback index says nothing of daily indices to merge."""
    import logging

    from tests.test_audit_monthly_index import _chain, _event, _FullGrid, _logger

    for fallback, merge in (("soc-ai-audit-2026.11", False), ("soc-ai-audit-2026.12.07", True)):
        grid = _FullGrid(free_shards=0)
        grid.store[fallback] = {}
        grid.seed(fallback, _chain(0, 2, "0" * 64, datetime(2026, 11, 30, tzinfo=UTC)))
        audit, _clock = _logger(grid, settings_kratos)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
            await audit.log(_event(0), mutating=True)
        lines = [r.getMessage() for r in caplog.records if "refused to create" in r.getMessage()]
        assert len(lines) == 1, lines
        assert (_MERGE in lines[0]) is merge, lines[0]
        if not merge:
            assert "section Shard limit" in lines[0]
