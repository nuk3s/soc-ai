"""The time of a document that the store holds, for a lookup with no record named.

Review 2026-12-13: a chip with no time read the grid with no window, waited
12.0 s on the range and answered 503. The store often holds the document and
its time already. :func:`document_spans.stored_span` reads it first. The read
matches the id in the JSON text, so these tests run on SQLite and on
PostgreSQL (tests/conftest.py, POSTGRES_MODULES).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.id_lookup import Span
from soc_ai.store import document_spans
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import EntityObservation, Hunt
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

_T = datetime(2026, 10, 17, 12, 0, tzinfo=UTC)
# An id with the LIKE wildcard "_", as Elasticsearch ids often hold.
_ID = "Rp-c_X6ABvPAn45WMoUt2"


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _investigation_hit(maker: async_sessionmaker[AsyncSession], doc_id: str) -> None:
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id="the-alert", started_by="tester")
        await inv_svc.append_events(
            db,
            inv.id,
            [
                {
                    "sequence": 1,
                    "kind": "tool_result",
                    "payload": {
                        "result": {
                            "hits": [
                                {"_id": doc_id, "_source": {"@timestamp": "2026-10-17T12:00:00Z"}}
                            ]
                        }
                    },
                }
            ],
        )


async def test_a_stored_hit_of_an_investigation_is_the_time_of_the_document(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    await _investigation_hit(maker, _ID)
    assert await document_spans.stored_span(maker, _ID) == (Span(_T, _T), False)


async def test_the_document_of_an_alert_context_is_the_time_of_the_document(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id="the-alert", started_by="tester")
        await inv_svc.append_events(
            db,
            inv.id,
            [
                {
                    "sequence": 1,
                    "kind": "enriched_alert_context",
                    "payload": {"alert": {"id": _ID, "timestamp": "2026-10-17T12:00:00Z"}},
                }
            ],
        )
    assert await document_spans.stored_span(maker, _ID) == (Span(_T, _T), False)


async def test_a_stored_hit_of_a_hunt_is_the_time_of_the_document(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        hunt = await hunt_svc.create(db, objective="Find the beacon.", started_by="tester")
        await hunt_svc.append_events(
            db,
            hunt.id,
            [
                {
                    "sequence": 1,
                    "kind": "tool_result",
                    "payload": {
                        "result": [{"_id": _ID, "fields": {"@timestamp": [_T.isoformat()]}}]
                    },
                }
            ],
        )
    assert await document_spans.stored_span(maker, _ID) == (Span(_T, _T), False)


async def test_an_observation_that_cites_the_document_gives_its_span_as_a_hint(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        db.add(
            EntityObservation(
                entity_kind="host",
                entity_key="10.1.10.254",
                kind="above_baseline",
                spec_id="profile-connection-rate-spiked",
                fingerprint="fp-7",
                born_at=_T.replace(tzinfo=None),
                observed_at=_T.replace(tzinfo=None),
                occurrences=1,
                evidence_json={"sample_ids": [_ID]},
            )
        )
        await db.commit()
    assert await document_spans.stored_span(maker, _ID) == (
        Span(_T - document_spans.SWEEP_WINDOW, _T),
        True,
    )


async def test_a_hunt_finding_that_cites_the_document_gives_the_span_of_the_hunt(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        db.add(
            Hunt(
                id="01M83KWGNHRTWZCDHEWTQHP9RT",
                objective="Find the beacon.",
                status="complete",
                created_at=_T.replace(tzinfo=None),
                finished_at=(_T + timedelta(minutes=20)).replace(tzinfo=None),
                report={"findings": [{"title": "Beacon", "citations": [_ID]}]},
            )
        )
        await db.commit()
    assert await document_spans.stored_span(maker, _ID) == (
        Span(_T - document_spans.HUNT_WINDOW, _T + timedelta(minutes=20)),
        True,
    )


@pytest.mark.parametrize(
    "asked",
    [
        # SQLite LIKE ignores the case of ASCII letters.
        _ID.upper(),
        # "_" is a LIKE wildcard. An escaped pattern matches it as itself.
        _ID.replace("_", "x"),
        # A part of a stored id is no stored id.
        _ID[:-1],
    ],
)
async def test_negative_control_an_id_that_only_resembles_a_stored_id_takes_no_time(
    maker: async_sessionmaker[AsyncSession], asked: str
) -> None:
    await _investigation_hit(maker, _ID)
    assert await document_spans.stored_span(maker, asked) is None


async def test_negative_control_a_store_failure_gives_no_time() -> None:
    def broken() -> AsyncSession:
        raise RuntimeError("the store is gone")

    assert await document_spans.stored_span(broken, _ID) is None
