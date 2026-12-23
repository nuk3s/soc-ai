"""The feed facts of an alert and of an investigation, for the writes that a rule decision makes.

The unattended acknowledge holds an alert when a blocklist or MISP lists an
indicator of it (``ioc_hit``). A rule decision lifts no such hold. This module
gives the decision the same two readings that the unattended paths use:

* the stored enrichment of an investigation (:func:`stored_feeds`), through
  the readers of :mod:`soc_ai.agent.gates`;
* a lookup on the blocklist that is loaded now (:func:`lookup`). A feed can
  list an indicator after the investigation. The lookup is local: it adds no
  egress and no grid query.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.campaigns.facts import chunked
from soc_ai.enrichment.blocklists import host_indicator
from soc_ai.store.models import InvestigationEvent

_LOGGER = logging.getLogger(__name__)

_CONTEXT_KIND = "enriched_alert_context"
_HASH_TEXT = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)


@dataclass(frozen=True)
class FeedLookup:
    """The answer of the loaded blocklist: the hits, and the lookups that raised."""

    hits: dict[str, list[Any]] = field(default_factory=dict)
    failed: list[str] = field(default_factory=list)

    def feeds(self) -> list[dict[str, Any]]:
        """The feeds of each hit, in the shape of :func:`soc_ai.agent.gates.ioc_hit_feeds`."""
        return [
            {"indicator": i, "feeds": sorted({str(getattr(h, "source", "unknown")) for h in hits})}
            for i, hits in sorted(self.hits.items())
        ]

    @property
    def holds(self) -> bool:
        """Whether an alert with these indicators stays open.

        A lookup that raised holds too: soc-ai cannot say that no feed lists
        the indicator.
        """
        return bool(self.hits or self.failed)


def lookup(blocklist: Any, indicators: Mapping[str, str]) -> FeedLookup:
    """Look up each indicator on the blocklist that is loaded now.

    ``indicators`` maps an indicator to its type, as
    :func:`soc_ai.tools.get_alert_context.alert_document_indicators` gives it.
    """
    found = FeedLookup()
    if blocklist is None:
        return found
    for indicator, kind in indicators.items():
        try:
            if kind == "ip":
                hits = blocklist.lookup_ip(indicator)
            elif kind == "domain":
                hits = blocklist.lookup_domain(indicator)
            else:
                hits = blocklist.lookup_hash(indicator)
        except Exception:
            _LOGGER.warning("feed hold: the blocklist lookup of an indicator failed", exc_info=True)
            found.failed.append(indicator)
            continue
        if hits:
            found.hits[indicator] = list(hits)
    return found


def loaded_blocklist(app_state: Any) -> Any:
    """The blocklist that is loaded now, or None. A reload replaces it."""
    return getattr(getattr(app_state, "enrichment", None), "blocklist", None)


@dataclass(frozen=True)
class StoredFeeds:
    """The feed facts that one investigation recorded.

    ``hit`` is a blocklist or MISP hit, ``unread`` a lookup that failed, and
    ``flow_unread`` a failed grid query for the records of the flow.
    ``indicators`` holds each indicator that the investigation looked up, with
    its type, for a new lookup on the blocklist of now.
    """

    hit: bool = False
    unread: bool = False
    flow_unread: bool = False
    indicators: Mapping[str, str] = field(default_factory=dict)


NO_FEEDS = StoredFeeds()


def typed_indicator(indicator: str) -> tuple[str, str]:
    """The indicator with the type that its text shows."""
    if _HASH_TEXT.fullmatch(indicator):
        return indicator, "hash"
    return host_indicator(indicator)


def _typed(indicator: str, record: Any) -> tuple[str, str]:
    """The indicator with its type. An older record can hold no type."""
    kind = record.get("indicator_type") if isinstance(record, dict) else None
    if isinstance(kind, str) and kind:
        return indicator, kind
    return typed_indicator(indicator)


def _feeds_of(enrichments: Any, gaps: Any, hashes: Any) -> StoredFeeds:
    from soc_ai.agent.gates import (  # noqa: PLC0415 - lazy: a heavy module
        flow_unread,
        ioc_hit_indicators,
        ioc_unread_indicators,
    )

    dump = {"enrichments": enrichments, "prefetch_gaps": gaps}
    return StoredFeeds(
        hit=bool(ioc_hit_indicators(dump)),
        unread=bool(ioc_unread_indicators(dump)),
        flow_unread=flow_unread(dump),
        indicators={
            **{str(h): "hash" for h in (hashes if isinstance(hashes, list) else ())},
            **dict(
                _typed(str(i), record)
                for i, record in (enrichments if isinstance(enrichments, dict) else {}).items()
            ),
        },
    )


# The facts of each investigation, for each store. Needs you reads the open
# false positives often, and the stored context of one investigation is a large
# document that does not change after the investigation ends. An investigation
# with no context is not kept, so a later read asks the store again.
_CACHE: WeakKeyDictionary[Any, dict[str, StoredFeeds]] = WeakKeyDictionary()
_CACHE_MAX = 50_000


async def stored_feeds(db: AsyncSession, run_ids: Sequence[str]) -> dict[str, StoredFeeds]:
    """The feed facts of each complete investigation that recorded an enrichment.

    An investigation with no recorded context has no entry.
    """
    cache = _CACHE.setdefault(db.get_bind(), {})
    missing = sorted({i for i in run_ids if i and i not in cache})
    read: dict[str, StoredFeeds] = {}
    for ids in chunked(missing):
        rows = await db.execute(
            select(
                InvestigationEvent.investigation_id,
                InvestigationEvent.payload["enrichments"],
                InvestigationEvent.payload["prefetch_gaps"],
                InvestigationEvent.payload["hashes_checked"],
            )
            .where(
                InvestigationEvent.investigation_id.in_(ids),
                InvestigationEvent.kind == _CONTEXT_KIND,
            )
            .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
        )
        # The newest context of an investigation comes last and wins.
        for run_id, enrichments, gaps, hashes in rows.all():
            read[str(run_id)] = _feeds_of(enrichments, gaps, hashes)
    out = {i: cache[i] for i in run_ids if i in cache} | read
    if len(cache) + len(read) > _CACHE_MAX:
        cache.clear()
    cache.update(read)
    return out


__all__ = [
    "NO_FEEDS",
    "FeedLookup",
    "StoredFeeds",
    "loaded_blocklist",
    "lookup",
    "stored_feeds",
    "typed_indicator",
]
