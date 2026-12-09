"""``so-case*`` documents in the Security Onion 3.3 shape (dogfood 2026-10-01 RA4).

The MCP ``cases`` tool and the agent's ``t_query_cases`` crashed with
KeyError 'id' in ``SoCase.from_so_doc``: the 3.3 index document nests the case
under ``so_case`` and carries its id only as the hit's ``_id``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.models import CaseReadError, SoCase
from soc_ai.tools.query_cases import query_cases

# Modelled on an SO 3.3 so-case document: no top-level id, the case nested
# under so_case, list-wrapped scalars possible.
SO33_CASE_SOURCE: dict[str, Any] = {
    "@timestamp": "2026-09-30T12:00:00.000Z",
    "so_kind": "case",
    "so_case": {
        "title": "NTLM session setup from a workstation",
        "description": "Escalated from the alerts grid.",
        "status": "new",
        "severity": "medium",
        "assigneeId": "analyst-1",
        "createTime": "2026-09-30T12:00:00Z",
        "tags": ["escalated"],
    },
}


def test_so33_case_reads_its_id_from_the_hit() -> None:
    case = SoCase.from_so_doc(SO33_CASE_SOURCE, doc_id="hit-id-1")
    assert case.id == "hit-id-1"
    assert case.title == "NTLM session setup from a workstation"
    assert case.status == "new"
    assert case.severity == "medium"
    assert case.assignee_id == "analyst-1"
    assert case.tags == ["escalated"]
    assert case.created == datetime(2026, 9, 30, 12, 0, 0, tzinfo=UTC)


def test_so33_case_prefers_the_nested_id() -> None:
    doc = {"so_case": {"id": ["case-nested"], "title": "x"}}
    assert SoCase.from_so_doc(doc, doc_id="hit-id").id == "case-nested"


def test_a_case_with_only_an_id_reads() -> None:
    case = SoCase.from_so_doc({"so_case": {}}, doc_id="bare")
    assert case.id == "bare"
    assert case.title == ""
    assert case.status == "unknown"


def test_a_case_with_no_id_anywhere_raises_value_error() -> None:
    with pytest.raises(ValueError, match="no id"):
        SoCase.from_so_doc({"so_case": {"title": "x"}})


@pytest.mark.asyncio
async def test_query_cases_maps_a_malformed_doc_to_an_error_entry(
    settings_kratos: Settings,
) -> None:
    fake_es = AsyncMock()
    fake_es.search.return_value = {
        "took": 1,
        "hits": {
            "total": {"value": 3},
            "hits": [
                {"_id": "case-a", "_source": SO33_CASE_SOURCE},
                # No _id and no id anywhere: unreadable.
                {"_source": {"so_case": {"title": "orphan"}}},
                {"_id": "case-c", "_source": {"id": "case-c", "title": "Flat", "status": "closed"}},
            ],
        },
    }
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        elastic = ElasticClient(settings_kratos)
    out = await query_cases("*", elastic=elastic, settings=settings_kratos)
    assert len(out) == 3
    assert isinstance(out[0], SoCase)
    assert out[0].id == "case-a"
    assert isinstance(out[1], CaseReadError)
    dumped = out[1].model_dump(mode="json")
    assert dumped["error"] == "unreadable_case"
    assert "ValueError" in dumped["reason"]
    assert isinstance(out[2], SoCase)
    assert out[2].title == "Flat"
    # The MCP tool and t_query_cases serialise every entry the same way.
    assert all(isinstance(c.model_dump(mode="json"), dict) for c in out)


# The types of one case document on a Security Onion 3 grid (range grid, read
# 2026-11-20). ``priority`` is an integer, ``tags`` is null and two time fields
# are null. The first fixture of this file had no ``priority``, and the tests
# passed while the tool read 0 of 59 real cases.
GRID_CASE_SOURCE: dict[str, Any] = {
    "@timestamp": "2026-11-18T09:30:00.000Z",
    "so_kind": "case",
    "so_case": {
        "title": "Kerberos service ticket requests from one workstation",
        "description": "Escalated by an investigation.",
        "status": "new",
        "severity": "high",
        "priority": 0,
        "category": "general",
        "template": "default",
        "tlp": "amber",
        "pap": "amber",
        "assigneeId": "user-1",
        "userId": "user-1",
        "createTime": "2026-11-18T09:30:00Z",
        "startTime": None,
        "completeTime": None,
        "tags": None,
    },
}


def test_a_grid_case_with_an_integer_priority_reads() -> None:
    case = SoCase.from_so_doc(GRID_CASE_SOURCE, doc_id="hit-grid-1")
    assert case.title == "Kerberos service ticket requests from one workstation"
    assert case.status == "new"
    assert case.severity == "high"
    assert case.priority == "0"
    assert case.tags == []
    assert case.created == datetime(2026, 11, 18, 9, 30, 0, tzinfo=UTC)


@pytest.mark.asyncio
async def test_query_cases_returns_the_cases_and_no_other_document_type(
    settings_kratos: Settings,
) -> None:
    fake_es = AsyncMock()
    fake_es.search.return_value = {
        "took": 1,
        "hits": {
            "total": {"value": 6},
            "hits": [
                {"_id": "case-1", "_source": GRID_CASE_SOURCE},
                {"_id": "art-1", "_source": {"so_kind": "artifact", "so_artifact": {"value": "x"}}},
                {"_id": "rel-1", "_source": {"so_kind": "related", "so_related": {"fields": {}}}},
                {
                    "_id": "com-1",
                    "_source": {"so_kind": "comment", "so_comment": {"description": "x"}},
                },
                # The placeholder document of the index: a time and nothing else.
                {"_id": "empty-1", "_source": {"@timestamp": "2026-01-01T00:00:00.000Z"}},
                {"_id": "case-2", "_source": {"id": "case-2", "title": "Flat", "status": "closed"}},
            ],
        },
    }
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        elastic = ElasticClient(settings_kratos)
    out = await query_cases("*", elastic=elastic, settings=settings_kratos)
    assert [type(c) for c in out] == [SoCase, SoCase]
    assert [c.id for c in out] == ["case-1", "case-2"]
    assert all(isinstance(c, SoCase) and c.title for c in out)
