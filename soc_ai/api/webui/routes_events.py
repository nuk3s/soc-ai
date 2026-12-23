"""One document from the grid, by id.

An evidence id on a lead, a shadow hit or a hunt finding opens here. The route
reads the document the same way the agent's ``get_event_raw`` tool does.

A lookup by id with no time window opens every shard of the grid. On the range
one took 37.8 s against the 12 s bound, so the chip answered 503 on each press
(review 2026-12-12). The lookup searches a window around a known time
(:mod:`soc_ai.so_client.id_lookup`). The first source is the event time of an
investigation of the document, because it is the time of the document itself.
The second source is the span of the observation or of the hunt that cites
the document, when the console names one (:mod:`soc_ai.store.document_spans`).
The third source is the ``at`` that the console sends. A span and ``at`` are
only near the document: a lead hunt can cite a document of its lead that is
older than both windows. So a document that the windows of a hint miss is
searched with no window too.

That last search has a short bound of its own, :data:`UNWINDOWED_BOUND_S`. On
the range it takes 27 s to 38 s cold, so the chip of a document that aged out
waited 12 s and answered 503 (round 3 of the review). When both windows
answered with no hit and the last search does not answer in its bound, the
route answers 404 ``not_found_near_event_time`` with the window it searched.
This result is for this read-only route only. Every write path and every
anchor or acknowledge-state reader keeps "unknown" apart from "not found".

A chip with no time and no record read the grid with no window. On the range
it waited 12.0 s and answered the generic 503 ``grid_unavailable``, for a
missing id and for a recent id (review 2026-12-13). The route now reads the
store before that search: a stored hit of the document in the events of an
investigation or of a hunt, an observation that cites it, or a hunt finding
that cites it (:func:`soc_ai.store.document_spans.stored_span`). When the
store holds no time and the search with no window does not finish in its
bound, the route answers 504 ``document_search_unfinished`` with the bound and
the next step. When the last health probe found Elasticsearch down, it keeps
the 503 grid card. Each read asks for a complete answer, so a window that read
only some shards is never read as "not found".
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel

from soc_ai.api.bounds import StoreInt
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import router
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_unavailable
from soc_ai.config import Settings
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import document_spans
from soc_ai.store import investigations as inv_svc
from soc_ai.tools.get_event_raw import get_event_raw
from soc_ai.webui.grid_gap_probe import grid_seen_down

# The bound of the last search, the one with no window, after both windows of
# a console time missed. The windows already answered, so a slow last search
# says that the document is not near the time. It does not say that the grid
# is down.
UNWINDOWED_BOUND_S = 2.5
NOT_NEAR_REASON = "not_found_near_event_time"
# The reason of the 504 of a read with no known time whose search with no
# window did not finish in the bound of the console.
UNFINISHED_REASON = "document_search_unfinished"


class EventDocumentOut(BaseModel):
    id: str
    dataset: str | None = None
    timestamp: str | None = None
    source: dict[str, Any]


def _get(source: dict[str, Any], *path: str) -> Any:
    node: Any = source
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _missing(source: Any) -> bool:
    return not isinstance(source, dict) or source.get("error") == "event not found"


def _iso(at: datetime) -> str:
    return at.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _not_near(span: id_lookup.Span) -> HTTPException:
    """The 404 of a document that no window around ``span`` holds."""
    days = id_lookup.FAR.days
    return HTTPException(
        status_code=404,
        detail={
            "reason": NOT_NEAR_REASON,
            "hint": (
                f"The grid holds no document with this id within {days} days of the "
                "event time. The document may have aged out."
            ),
            "window": {
                "start": _iso(span.start - id_lookup.FAR),
                "end": _iso(span.end + id_lookup.FAR),
                "days": days,
            },
        },
    )


# How old the last health probe of the grid can be when the route reads it.
# The console reads GET /health each 60 s.
_PROBE_MAX_AGE_S = 120.0


def _grid_seen_down(request: Request) -> bool:
    """Whether the last health probe, at most 2 minutes old, found Elasticsearch down.

    A grid that takes the connection and never answers ran into the bound of
    the console. The 504 of an unfinished search named no fault of the grid
    (review 2026-12-13, a note). The route then keeps the 503 grid card. It
    reads the cache of :func:`soc_ai.api.webui.routes_meta._cached_health_probes`
    and probes nothing.
    """
    return grid_seen_down(request.app.state, max_age_s=_PROBE_MAX_AGE_S)


def unfinished_hint(settings: Settings) -> str:
    """The sentence of a search with no known time that did not finish in its bound.

    The step told the analyst to open the document from an investigation or a
    hunt. The walk of 2026-12-13 saw it for a chip of the Cited evidence of an
    investigation page. :func:`soc_ai.store.document_spans.stored_span` reads
    the stored hits, the observations and the hunt findings for each chip, so
    another page gives no time that the store does not give. The step names
    the Retry button of the drawer, which shows on each surface. The drawer
    holds the same sentence with no bound (DocumentDrawer.tsx).
    """
    return (
        "The grid did not finish the search for this document in "
        f"{settings.webui_grid_timeout_s:g} s. soc-ai does not know the time of the document, "
        "so the search had no time window. Press Retry. A second search can be faster."
    )


@router.get("/events/{event_id}", response_model=EventDocumentOut)
async def get_event(
    request: Request,
    event_id: str,
    at: str | None = Query(
        None,
        description=(
            "An ISO time near the time of the document, such as the time of the "
            "observation or of the hunt. The grid searches a window around it."
        ),
    ),
    # The id of the observation that cites the document.
    observation: StoreInt | None = None,
    hunt: str | None = Query(
        None, max_length=64, description="The id of the hunt that cites the document."
    ),
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> EventDocumentOut:
    """The full source of one document. 404 if the grid does not hold it.

    The reason ``not_found_near_event_time`` says that both windows of the
    console time answered with no hit, and the last search did not answer in
    its own bound. The body names the window that the grid searched.

    A 504 with the reason ``document_search_unfinished`` says that soc-ai
    knew no time of the document, and the search with no window did not
    finish in the bound of the console. The route knows nothing of the id.
    """
    # The store time is the time of the document. The span of the observation
    # or of the hunt and the console time are hints, and a time that does not
    # parse is no time.
    maker = getattr(request.app.state, "db_sessionmaker", None)
    stored: datetime | id_lookup.Span | None = await inv_svc.lookup_time(maker, event_id)
    hint = None
    if stored is None:
        hint = await document_spans.console_span(
            maker, event_id, observation=observation, hunt=hunt
        ) or id_lookup.as_span(at)
    if stored is None and hint is None:
        # No record and no time came with the chip. The store can still hold
        # the document, or a record that cites it.
        known = await document_spans.stored_span(maker, event_id)
        if known is not None:
            span, is_hint = known
            if is_hint:
                hint = span
            else:
                stored = span
    # The same bound and the same error mapping as every other console grid
    # read: fail fast with the retryable 503 card instead of holding the chip
    # request for the ES client's whole retry budget and then answering 500.
    # Each read asks for a complete answer: a window that read only some
    # shards is no "not found" (review 2026-12-12, round 3, finding 9).
    bound = asyncio.timeout(settings.webui_grid_timeout_s)
    try:
        async with bound:
            source = await get_event_raw(
                event_id,
                elastic=elastic,
                settings=settings,
                at=stored or hint,
                require_complete=True,
            )
    except TimeoutError as exc:
        # Only the bound of the console says how long the search ran. A
        # timeout of the client or of a socket keeps the 503.
        if bound.expired() and stored is None and hint is None and not _grid_seen_down(request):
            raise api_error(504, UNFINISHED_REASON, unfinished_hint(settings)) from exc
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except TransportError as exc:
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    if _missing(source) and hint is not None:
        # Both windows of a hint answered with no hit. The search with no window
        # finds a document that lies further out, when it answers in time.
        try:
            async with asyncio.timeout(UNWINDOWED_BOUND_S):
                source = await get_event_raw(
                    event_id, elastic=elastic, settings=settings, require_complete=True
                )
        except TimeoutError as exc:
            raise _not_near(hint) from exc
        except TransportError as exc:
            raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
        except ApiError as exc:
            raise _es_api_error_http(exc) from exc
    if _missing(source):
        raise api_error(
            404,
            "event_not_found",
            f"The grid holds no document with id {event_id}. It may have aged out.",
        )
    dataset = _get(source, "event", "dataset") or _get(source, "data_stream", "dataset")
    return EventDocumentOut(
        id=event_id,
        dataset=str(dataset) if dataset else None,
        timestamp=str(source.get("@timestamp")) if source.get("@timestamp") else None,
        source=source,
    )
