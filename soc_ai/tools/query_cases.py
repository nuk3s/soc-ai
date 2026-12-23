"""``query_cases`` tool - search SOC cases."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient, GridPartialResultsError
from soc_ai.so_client.models import CaseReadError, SoCase
from soc_ai.tools._registry import tool

# The case index of Security Onion 3 holds four more document types beside the
# case: artifact, related event, comment and history. ``so_kind`` names the
# type. An older grid writes a flat case document with no ``so_kind``.
_CASE_DOCUMENT: dict[str, Any] = {
    "bool": {
        "should": [
            {"term": {"so_kind": "case"}},
            {"bool": {"must_not": {"exists": {"field": "so_kind"}}}},
        ],
        "minimum_should_match": 1,
    }
}


# The creation time of a case, in the nested and in the flat shape.
_CREATE_TIME_FIELDS = ("so_case.createTime", "createTime")


def _created_between(start: datetime, end: datetime) -> dict[str, Any]:
    """The filter of the cases created from ``start`` to ``end``, both aware.

    Each update of a case moves its ``@timestamp``, so that field gives a
    lower bound only. It decides for a document with no creation time that the
    index can search. A document with neither time matches.
    """
    since, until = (at.astimezone(UTC).isoformat() for at in (start, end))
    return {
        "bool": {
            "should": [
                *(
                    {"range": {field: {"gte": since, "lte": until}}}
                    for field in _CREATE_TIME_FIELDS
                ),
                {
                    "bool": {
                        "must_not": [
                            *({"exists": {"field": field}} for field in _CREATE_TIME_FIELDS),
                            {"range": {"@timestamp": {"lt": since}}},
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def _is_case_document(source: dict[str, Any]) -> bool:
    """True when the document is a case, in the nested or in the flat shape.

    The grid also holds one placeholder document with only ``@timestamp``.
    That document is not a case, and it is not an unreadable case.
    """
    kind = source.get("so_kind")
    if isinstance(kind, list):
        kind = kind[0] if kind else None
    if kind is not None and kind != "case":
        return False
    if isinstance(source.get("so_case"), dict):
        return True
    return "id" in source or "title" in source


@tool(read_only=True, description="Search SOC cases by free-text query.")
async def query_cases(
    query: str,
    *,
    elastic: ElasticClient,
    settings: Settings,
    status: str | None = None,
    max_results: int = 25,
    require_complete: bool = False,
    created_between: tuple[datetime, datetime] | None = None,
    case_ids: list[str] | None = None,
) -> list[SoCase | CaseReadError]:
    """Full-text search across case titles, descriptions, and tags.

    Args:
        query: free-text search. Pass ``"*"`` to match everything (then optionally
            constrain by ``status``).
        elastic: client for the SO ES cluster.
        settings: app settings (uses ``cases_index_pattern``).
        status: optional exact-match status filter (e.g. ``"new"``, ``"in progress"``,
            ``"closed"``).
        max_results: hard cap on returned cases.
        require_complete: raise on a partial read, and when more than
            ``max_results`` documents match. For a caller that reads "no case"
            as a fact (:func:`soc_ai.webui.no_answer.lost_cases`).
        created_between: only the cases created in this time, both ends aware.
        case_ids: only the cases with these ids.
    """
    if max_results <= 0:
        raise ValueError(f"max_results must be positive, got {max_results}")

    must: list[dict[str, Any]] = []
    if query and query.strip() and query.strip() != "*":
        must.append(
            {
                "multi_match": {
                    "query": query,
                    # Flat fields (SOC API, older grids) and the SO 3.3
                    # ``so_case.*`` nesting.
                    "fields": [
                        "title",
                        "description",
                        "tags",
                        "so_case.title",
                        "so_case.description",
                        "so_case.tags",
                    ],
                }
            }
        )
    filters: list[dict[str, Any]] = [_CASE_DOCUMENT]
    if status:
        # The flat field, and the ``so_case.*`` nesting of Security Onion 3.
        filters.append(
            {
                "bool": {
                    "should": [
                        {"term": {"status": status}},
                        {"term": {"so_case.status": status}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )

    if created_between is not None:
        filters.append(_created_between(*created_between))
    if case_ids is not None:
        filters.append(
            {
                "bool": {
                    "should": [
                        {"ids": {"values": case_ids}},
                        {"terms": {"so_case.id": case_ids}},
                        {"terms": {"id": case_ids}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )

    es_query: dict[str, Any] = {"bool": {"must": must, "filter": filters}}

    # SO 3.0.0's `so-case-*` mapping only carries `@timestamp` for case docs;
    # earlier code used `updateTime` which doesn't exist on this grid and
    # caused a search_phase_execution_exception that crashed the agent run.
    # Use `@timestamp` and tolerate docs without it via unmapped_type.
    result = await elastic.search(
        settings.cases_index_pattern,
        es_query,
        size=max_results,
        sort=[{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        require_complete=require_complete,
    )
    if require_complete and result.total > len(result.hits):
        raise GridPartialResultsError(
            f"the case search matched {result.total} documents and read {len(result.hits)}"
        )
    out: list[SoCase | CaseReadError] = []
    for hit in result.hits:
        hit_id = hit.get("_id")
        source = hit.get("_source") or {}
        if not _is_case_document(source):
            continue
        try:
            out.append(SoCase.from_so_doc(source, doc_id=str(hit_id) if hit_id else None))
        except Exception as exc:  # one bad document costs one entry (BLE001 ok)
            out.append(
                CaseReadError(
                    id=str(hit_id) if hit_id else None,
                    reason=f"{type(exc).__name__}: {str(exc)[:200]}",
                )
            )
    return out
