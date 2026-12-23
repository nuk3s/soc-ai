"""The monthly audit index gets a fixed mapping before its first record (review of 2026-12-12).

The documented audit grant (``scripts/setup-audit-index.sh``) holds no index
template privilege, so the template that maps ``payload`` as ``flattened``
never installs on such a grid. The audit index then used dynamic mapping, and
Elasticsearch date detection fixed a new string field as ``date`` when its
first value looked like a date. A caller with no session could send five
wrong sign-ins with the username ``2026-12-13`` just after midnight. The
``sign_in_locked`` record then mapped ``payload.username`` as ``date``, and
the grid refused every later record with a username for the rest of that
index. Measured on Elasticsearch 8.17.4: of ``sign_in_locked``,
``user_created``, ``user_disabled``, ``user_password_reset`` and
``api_token_created``, the index held only the first and the last.

The logger now creates each monthly index itself, before the first write of
the month, with date detection off, ``timestamp`` as ``date`` and ``payload``
as ``flattened``. The ``create_index`` privilege of the documented grant
allows that request. The data is synthetic.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from unittest.mock import patch

import pytest
from elastic_transport import ConnectionError as TransportConnectionError
from elasticsearch import ApiError, AuthorizationException
from soc_ai.audit.chain import GENESIS_PREV_HASH, compute_hash, verify_chain
from soc_ai.audit.logger import _AUDIT_INDEX_MAPPINGS, AuditLogger, AuditWriteError
from soc_ai.audit.schemas import AuditEvent
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient

from tests.es_doubles import (
    ES_DETECTED_AS_DATE,
    ES_NOT_DETECTED,
    DynamicMappingES,
    _meta,
    es_detects_date,
)

DAY_ONE = datetime(2026, 12, 13, 0, 0, 5, tzinfo=UTC)
DAY_TWO = datetime(2027, 1, 1, 0, 0, 5, tzinfo=UTC)
INDEX_ONE = "soc-ai-audit-2026.12"
INDEX_TWO = "soc-ai-audit-2027.01"


def _logger(es: DynamicMappingES, settings: Settings) -> AuditLogger:
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es):
        elastic = ElasticClient(settings)
    return AuditLogger(settings, elastic)


def _head_read_answers(es: DynamicMappingES) -> None:
    """Let the head search of *es* answer while ``es.outage`` holds the other calls.

    Review 3, R16b: a head read that fails no longer starts the chain at
    genesis. The write stops before the create, so a test of a failed create
    needs a head read that answers.
    """
    real_search = es.search

    async def search(**kw: Any) -> dict[str, Any]:
        held, es.outage = es.outage, None
        try:
            return await real_search(**kw)
        finally:
            es.outage = held

    es.search = search  # type: ignore[method-assign]


def _event(kind: str, payload: dict[str, object], ts: datetime = DAY_ONE) -> AuditEvent:
    return AuditEvent(
        session_id="accounts",
        kind=kind,  # type: ignore[arg-type]
        payload=payload,
        user="anonymous",
        timestamp=ts,
    )


def _audit_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno >= logging.WARNING and r.name.startswith("soc_ai.audit")
    ]


@pytest.mark.parametrize("text", ES_DETECTED_AS_DATE)
def test_the_double_detects_what_the_grid_detected(text: str) -> None:
    """Measured on a real Elasticsearch 8.17.4 grid, so the double stays honest."""
    assert es_detects_date(text)


@pytest.mark.parametrize("text", ES_NOT_DETECTED)
def test_the_double_skips_what_the_grid_skipped(text: str) -> None:
    assert not es_detects_date(text)


def test_the_double_detects_the_timestamp_of_a_record() -> None:
    assert es_detects_date("2026-12-13T00:00:05.000001Z")


@pytest.mark.asyncio
async def test_a_date_shaped_first_username_does_not_block_later_records(
    settings_kratos: Settings,
) -> None:
    """The review scenario, through the real logger and a grid with no template right."""
    es = DynamicMappingES(template_allowed=False)
    logger = _logger(es, settings_kratos)

    await logger.log(
        _event(
            "sign_in_locked",
            {"actor": "anonymous", "username": "2026-12-13", "scope": "username"},
        )
    )
    await logger.log(_event("user_created", {"actor": "admin", "username": "backdoor"}))
    await logger.log(_event("user_disabled", {"actor": "admin", "username": "backdoor"}))
    await logger.log(_event("api_token_created", {"actor": "admin", "token_name": "2026-12-13"}))

    assert es.refused == []
    assert [d["kind"] for d in es.docs] == [
        "sign_in_locked",
        "user_created",
        "user_disabled",
        "api_token_created",
    ]


@pytest.mark.asyncio
async def test_the_monthly_index_is_created_with_the_fixed_mapping_once(
    settings_kratos: Settings,
) -> None:
    es = DynamicMappingES(template_allowed=False)
    logger = _logger(es, settings_kratos)

    await logger.log(_event("user_created", {"username": "grace"}))
    await logger.log(_event("user_enabled", {"username": "grace"}))
    assert es.create_calls == [INDEX_ONE]
    mapping = es.mappings[INDEX_ONE]
    assert mapping["date_detection"] is False
    assert mapping["fields"]["timestamp"] == "date"
    assert mapping["fields"]["payload"] == "flattened"
    assert es.index_settings[INDEX_ONE] == {
        "index": {"number_of_shards": 1, "number_of_replicas": 0}
    }

    # The next UTC month gets its own index, created the same way.
    await logger.log(_event("user_disabled", {"username": "grace"}, ts=DAY_TWO))
    assert es.create_calls == [INDEX_ONE, INDEX_TWO]
    assert es.mappings[INDEX_TWO]["fields"]["payload"] == "flattened"
    assert [d["kind"] for d in es.docs] == ["user_created", "user_enabled", "user_disabled"]


@pytest.mark.asyncio
async def test_an_existing_monthly_index_is_used_with_no_warning(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """The setup script or another process made this month's index first."""
    es = DynamicMappingES(template_allowed=True)
    es.make_index(INDEX_ONE)
    logger = _logger(es, settings_kratos)

    with caplog.at_level(logging.WARNING):
        await logger.log(_event("user_created", {"username": "grace"}))
        await logger.log(_event("user_enabled", {"username": "grace"}))

    assert _audit_warnings(caplog) == []
    assert es.create_calls == [INDEX_ONE]
    assert [d["kind"] for d in es.docs] == ["user_created", "user_enabled"]


@pytest.mark.asyncio
async def test_a_refused_create_logs_one_warning_and_the_record_still_lands(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """A grant with no create_index right: the write creates the index as before."""
    es = DynamicMappingES(template_allowed=True)
    es.create_failure = AuthorizationException(
        "security_exception", meta=_meta(403), body={"error": {"type": "security_exception"}}
    )
    logger = _logger(es, settings_kratos)

    with caplog.at_level(logging.WARNING):
        await logger.log(_event("user_created", {"username": "grace"}))
        await logger.log(_event("user_enabled", {"username": "grace"}))

    warnings = _audit_warnings(caplog)
    assert len(warnings) == 1, warnings
    assert INDEX_ONE in warnings[0]
    # The grid answered, so the logger does not ask again for the same index.
    assert es.create_calls == [INDEX_ONE]
    assert [d["kind"] for d in es.docs] == ["user_created", "user_enabled"]


@pytest.mark.asyncio
async def test_a_create_with_no_answer_is_tried_again_at_the_next_write(
    settings_kratos: Settings,
) -> None:
    """No answer from the grid: the next write tries the create again."""
    es = DynamicMappingES(template_allowed=False)
    es.outage = TransportConnectionError("connection refused")
    _head_read_answers(es)
    logger = _logger(es, settings_kratos)

    await logger.log(_event("user_created", {"username": "grace"}))
    es.outage = None
    await logger.log(_event("user_enabled", {"username": "grace"}))

    assert es.create_calls == [INDEX_ONE, INDEX_ONE]
    assert es.mappings[INDEX_ONE]["fields"]["payload"] == "flattened"
    assert [d["kind"] for d in es.docs] == ["user_enabled"]


@pytest.mark.asyncio
async def test_the_template_carries_the_same_mapping(settings_kratos: Settings) -> None:
    """A monthly index that the template makes gets the same mapping."""
    es = DynamicMappingES(template_allowed=True)
    logger = _logger(es, settings_kratos)

    await logger.log(_event("user_created", {"username": "grace"}))

    ((_patterns, template),) = es.templates.values()
    assert template["mappings"]["date_detection"] is False
    assert template["mappings"]["properties"]["timestamp"] == {"type": "date"}
    assert template["mappings"]["properties"]["payload"] == {
        "type": "flattened",
        "ignore_above": 8191,
    }
    assert template["settings"] == {"index": {"number_of_shards": 1, "number_of_replicas": 0}}


# ── The chain head read and the explicit create ──────────────────────────────

# The bootstrap body of the setup script in soc-ai 1.6.1 and earlier: settings
# only. An install that ran it and wrote no record that day holds an empty
# audit index that maps no field.
RELEASED_BOOTSTRAP_SETTINGS = {"number_of_shards": 1, "number_of_replicas": 0}
OCTOBER = "soc-ai-audit-2026.10"
NOVEMBER = "soc-ai-audit-2026.11"


def _chain_ok(docs: list[dict[str, object]]) -> tuple[bool, int | None]:
    return verify_chain(sorted(docs, key=lambda d: int(str(d["seq"]))))


@pytest.mark.asyncio
async def test_an_empty_index_of_an_earlier_month_does_not_stop_the_trail(
    settings_kratos: Settings,
) -> None:
    """Review of the auth lane, finding 1 (2026-12-12), on the merged design.

    The setup script made the empty index of November, and no record landed
    in it. The first record comes in December. The merged logger created the
    empty December index before it read the chain head, and neither index
    mapped ``seq``. The head read sorts on ``seq``: the grid skipped one shard,
    queried the other, and answered with one failed shard of two. The logger
    refused that partial read, so it dropped each record and stopped each
    mutating action. No record could land, so no index could map ``seq``, and
    the state did not end.
    """
    assert settings_kratos.audit_fail_closed is True
    es = DynamicMappingES(template_allowed=False)
    es.make_index(NOVEMBER, settings=RELEASED_BOOTSTRAP_SETTINGS)
    logger = _logger(es, settings_kratos)

    for n in range(3):
        await logger.log(_event("user_created", {"username": f"u{n}"}), mutating=n == 1)

    assert [d["seq"] for d in es.docs] == [0, 1, 2]
    assert es.docs[0]["prev_hash"] == GENESIS_PREV_HASH
    assert _chain_ok(es.docs) == (True, None)
    assert logger.write_health.dropped == 0
    assert logger.write_health.aborted == 0


@pytest.mark.asyncio
async def test_two_empty_earlier_indices_do_not_stop_the_trail(settings_kratos: Settings) -> None:
    """Two indices that map no ``seq`` exist before the first record.

    The head read meets one failed shard of two even before the logger
    creates an index, so the order of the steps alone does not close the
    finding. The sort names ``unmapped_type``, and a shard that does not map
    ``seq`` then answers with no hit.
    """
    es = DynamicMappingES(template_allowed=False)
    es.make_index(OCTOBER, settings=RELEASED_BOOTSTRAP_SETTINGS)
    es.make_index(NOVEMBER, settings=RELEASED_BOOTSTRAP_SETTINGS)
    logger = _logger(es, settings_kratos)

    await logger.log(_event("user_created", {"username": "grace"}), mutating=True)

    assert [d["seq"] for d in es.docs] == [0]
    (head_read,) = es.searches
    assert head_read["sort"] == [{"seq": {"order": "desc", "unmapped_type": "long"}}]


@pytest.mark.asyncio
async def test_the_head_is_read_before_the_monthly_index_is_created(
    settings_kratos: Settings,
) -> None:
    es = DynamicMappingES(template_allowed=False)
    real_search = es.search
    creates_before_read: list[int] = []

    async def search(**kw: Any) -> dict[str, Any]:
        creates_before_read.append(len(es.create_calls))
        return await real_search(**kw)

    es.search = search  # type: ignore[method-assign]
    logger = _logger(es, settings_kratos)

    await logger.log(_event("user_created", {"username": "grace"}))

    assert creates_before_read == [0]
    assert es.create_calls == [INDEX_ONE]


@pytest.mark.asyncio
async def test_the_monthly_index_maps_the_fields_of_the_chain_head_read(
    settings_kratos: Settings,
) -> None:
    """The create maps ``seq``, so the next head read never meets an empty index without it."""
    es = DynamicMappingES(template_allowed=False)
    logger = _logger(es, settings_kratos)

    await logger.log(_event("user_created", {"username": "grace"}))

    fields = es.mappings[INDEX_ONE]["fields"]
    assert fields["seq"] == "long"
    for name in ("hash", "prev_hash", "kind", "session_id"):
        assert fields[name] == "text"


def test_the_chain_fields_keep_the_types_of_dynamic_mapping() -> None:
    """The types that Elasticsearch 8 dynamic mapping gave these fields in each older index.

    An integer maps as ``long`` and a string as ``text`` with a ``keyword``
    sub-field of ``ignore_above`` 256. A sort on ``seq`` across old and new
    indices then sorts one numeric type, and ``kind.keyword``, which
    soc_ai/audit/counts.py reads, exists in each index.
    """
    properties = _AUDIT_INDEX_MAPPINGS["properties"]
    assert properties["seq"] == {"type": "long"}
    dynamic_text = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}
    for name in ("hash", "prev_hash", "kind", "session_id"):
        assert properties[name] == dynamic_text, name


@pytest.mark.asyncio
async def test_a_failed_shard_still_stops_the_head_read(settings_kratos: Settings) -> None:
    """``unmapped_type`` covers a shard with no ``seq`` mapping, not a shard that failed.

    Two monthly indices hold the chain, and the shard of the newer one fails.
    The head read is partial, so a mutating write stops under fail-closed, as
    before.
    """
    es = DynamicMappingES(template_allowed=False)
    first = _chained(0, 2, GENESIS_PREV_HASH, datetime(2026, 10, 3, tzinfo=UTC))
    second = _chained(2, 2, str(first[-1]["hash"]), datetime(2026, 11, 3, tzinfo=UTC))
    es.seed(OCTOBER, first)
    es.seed(NOVEMBER, second)
    es.failed_shards.add(NOVEMBER)
    logger = _logger(es, settings_kratos)

    with pytest.raises(AuditWriteError):
        await logger.log(_event("user_created", {"username": "grace"}), mutating=True)
    assert es.create_calls == []
    assert len(es.docs) == 0


def _chained(start: int, n: int, prev_hash: str, at: datetime) -> list[dict[str, object]]:
    """``n`` linked records the way the logger stamps them."""
    out: list[dict[str, object]] = []
    for offset in range(n):
        seq = start + offset
        content: dict[str, object] = {
            "session_id": "accounts",
            "user": "anonymous",
            "kind": "user_created",
            "payload": {"n": seq},
            "seq": seq,
            "prev_hash": prev_hash,
            "timestamp": at.isoformat(),
        }
        digest = compute_hash(content, prev_hash)
        out.append({**content, "hash": digest})
        prev_hash = digest
    return out


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "error_type"),
    [(429, "es_rejected_execution_exception"), (503, "cluster_block_exception")],
)
async def test_a_busy_answer_to_the_create_is_tried_again(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture, status: int, error_type: str
) -> None:
    """Review of the auth lane, note 3 (2026-12-12): a busy grid is not a final answer.

    The grid answers every request with 429 or 503 while it starts, then
    recovers. The create must not count as done for the month. Before, the
    logger logged one WARNING, marked the index as created and never asked
    again, so the first write after the recovery created the monthly index
    with dynamic mapping and date detection on, for the whole month.
    """
    es = DynamicMappingES(template_allowed=False)
    es.outage = ApiError(error_type, meta=_meta(status), body={"error": {"type": error_type}})
    _head_read_answers(es)
    logger = _logger(es, settings_kratos)

    with caplog.at_level(logging.WARNING):
        await logger.log(_event("user_created", {"username": "grace"}))
    es.outage = None
    await logger.log(_event("user_enabled", {"username": "grace"}))

    assert es.create_calls == [INDEX_ONE, INDEX_ONE]
    mapping = es.mappings[INDEX_ONE]
    assert mapping["date_detection"] is False
    assert mapping["fields"]["payload"] == "flattened"
    assert [d["kind"] for d in es.docs] == ["user_enabled"]
    assert not [w for w in _audit_warnings(caplog) if "could not be created" in w]


@pytest.mark.asyncio
async def test_a_long_payload_text_of_any_kind_reaches_the_grid(
    settings_kratos: Settings,
) -> None:
    """Review of the auth lane, note 2 (2026-12-12): the leaf limit of a flattened field.

    The explicit create maps ``payload`` as ``flattened`` for each record
    type. A leaf above 32766 bytes made the grid refuse the whole record.
    The auth lane cut only the account and setting records. A
    ``model_response`` record holds the reasoning trace of the model in its
    payload, with no cap. With ``ignore_above`` 8191, the grid keeps such a
    leaf in the record and does not index it. A character takes at most 4
    bytes, so a leaf of 8191 characters fits in the term limit.
    """
    es = DynamicMappingES(template_allowed=False)
    logger = _logger(es, settings_kratos)
    trace = "the model reasons at length. " * 1400
    wide = "é" * 9000

    await logger.log(_event("model_response", {"content": "done", "reasoning_trace": trace}))
    await logger.log(_event("model_response", {"content": "done", "reasoning_trace": wide}))

    assert len(trace.encode()) > 32766
    assert es.refused == []
    assert [d["payload"]["reasoning_trace"] for d in es.docs] == [trace, wide]
    assert _AUDIT_INDEX_MAPPINGS["properties"]["payload"] == {
        "type": "flattened",
        "ignore_above": 8191,
    }
