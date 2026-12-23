"""The live activity of one host over an absolute window.

:func:`soc_ai.webui.host_activity.fetch_host_activity` reads one of two
ranges, 24 hours or 7 days, up to now. The host page and the entity page now
take the time filter of the console: 24 hours, 7 days, 30 days or a custom
window (decision 45 of the bulk plan). This module reads the same three
searches over ``[since, until]``:

* the connection records of the host, with the peers, the volume chart and
  the newest record, from the builders of ``host_activity``. Each range on
  ``@timestamp`` gets the upper bound, and the chart ends at ``until``;
* the alerts that involve the host, scoped by ``alerts_query.build_filter``
  with absolute bounds, the call of the alerts console;
* the accounts of the auth log of the host, from the reader of
  ``host_activity`` with the upper bound added.

The folds, the caps and the degraded answers are those of
``host_activity``. In a windowed answer ``alerts_7d`` and ``alerts`` both
count the alerts of the window.
"""

from __future__ import annotations

import asyncio
import copy
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.webui import host_activity as base
from soc_ai.webui.alerts_query import build_filter, feed_sources

# The volume chart buckets by the hour up to this span, by the day up to the
# next, and by the week past it. A chart of 30 days holds 31 day buckets.
_HOURLY_MAX = timedelta(days=2)
_DAILY_MAX = timedelta(days=120)


def interval_of(since: datetime, until: datetime) -> str:
    """The calendar interval of the volume chart for a window."""
    span = until - since
    if span <= _HOURLY_MAX:
        return "hour"
    if span <= _DAILY_MAX:
        return "day"
    return "week"


def _iso(value: datetime) -> str:
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _bounded(query: Any, since_iso: str, until_iso: str) -> Any:
    """A copy of a query: each ``@timestamp`` range from ``since_iso`` ends at ``until_iso``."""
    out = copy.deepcopy(query)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            stamp = node.get("range", {}).get("@timestamp") if "range" in node else None
            if isinstance(stamp, dict) and stamp.get("gte") == since_iso:
                stamp["lte"] = until_iso
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(out)
    return out


class _BoundedSearch:
    """An Elasticsearch client whose searches end at ``until``.

    The readers of ``host_activity`` build a range ``gte`` from the window
    that they get. This client adds the ``lte`` to each such range, so one
    builder serves the window up to now and the window with an end.
    """

    def __init__(self, elastic: ElasticClient, since_iso: str, until_iso: str) -> None:
        self._elastic = elastic
        self._since = since_iso
        self._until = until_iso

    async def search(self, index: str, query: Any, **kw: Any) -> Any:
        if "aggs" in kw and kw["aggs"] is not None:
            kw["aggs"] = _bounded(kw["aggs"], self._since, self._until)
        return await self._elastic.search(index, _bounded(query, self._since, self._until), **kw)


async def _alert_edges(
    elastic: ElasticClient, settings: Settings, *, ip: str, since_iso: str, until_iso: str
) -> tuple[int, int, set[str]]:
    """``(alerts of the window, alerts of the window, peers that alerted in it)``."""
    query = build_filter(
        settings,
        time_range="24h",
        severity=None,
        oql=None,
        dataset_oqls=feed_sources(settings),
        abs_from=since_iso,
        abs_to=until_iso,
    )
    query["bool"]["filter"].append(base._detection_scope(ip))
    result = await elastic.search(
        settings.events_index_pattern,
        query,
        size=0,
        track_total_hits=True,
        aggs={
            "src": {"terms": {"field": "source.ip", "size": base._ALERT_PEER_AGG_SIZE}},
            "dst": {"terms": {"field": "destination.ip", "size": base._ALERT_PEER_AGG_SIZE}},
        },
    )
    aggregations = result.aggregations or {}
    alerted = {
        str(bucket.get("key"))
        for side in ("src", "dst")
        for bucket in base._buckets(aggregations, side)
        if bucket.get("key")
    }
    alerted.discard(ip)
    return result.total, result.total, alerted


async def fetch_host_activity_between(
    elastic: ElasticClient,
    settings: Settings,
    ip: str,
    *,
    since: datetime,
    until: datetime | None = None,
    dossier_lookup: base.PeerNameLookup | None = None,
    investigation_lookup: base.InvestigationLookup | None = None,
) -> tuple[base.HostActivity, str]:
    """One host's live activity over ``[since, until]``, and the interval of its chart.

    ``until`` None is the server clock of the read. The three Elasticsearch
    failures propagate, as in :func:`host_activity.fetch_host_activity`: the
    route maps them to the grid-unavailable answer of the console.
    """
    read_at = datetime.now(UTC)
    end = until if until is not None else read_at.replace(tzinfo=None)
    since_naive = since.astimezone(UTC).replace(tzinfo=None) if since.tzinfo else since
    end_naive = end.astimezone(UTC).replace(tzinfo=None) if end.tzinfo else end
    since_iso, until_iso = _iso(since_naive), _iso(end_naive)
    interval = interval_of(since_naive, end_naive)
    bounded = _BoundedSearch(elastic, since_iso, until_iso)
    aggs = base._conn_aggs(ip, interval, since_iso)
    aggs["volume"]["date_histogram"]["extended_bounds"]["max"] = until_iso
    conn_out, edges_out, users_out, latest_out = await asyncio.gather(
        bounded.search(
            settings.events_index_pattern,
            base._conn_query(ip, since_iso),
            size=0,
            aggs=aggs,
        ),
        _alert_edges(elastic, settings, ip=ip, since_iso=since_iso, until_iso=until_iso),
        base._fetch_users(bounded, settings, ip=ip, window=since_iso),  # type: ignore[arg-type]
        base._latest_investigation(investigation_lookup, ip),
        return_exceptions=True,
    )
    aggregations = base._unwrap(conn_out).aggregations or {}
    alerts_total, alerts_in_window, alerted = base._unwrap(edges_out)
    users, users_truncated = base._unwrap(users_out)
    latest = base._unwrap(latest_out)

    peers, peers_truncated = base._fold_peers(aggregations, ip)
    for peer in peers:
        peer.alerted = peer.ip in alerted
    if dossier_lookup is not None and peers:
        try:
            names = await dossier_lookup([peer.ip for peer in peers])
        except Exception as exc:  # a failed name lookup degrades to unnamed peers
            base._LOGGER.warning("host activity: peer name lookup failed for %s: %s", ip, exc)
            names = {}
        for peer in peers:
            peer.hostname = names.get(peer.ip)

    activity = base.HostActivity(
        peers=peers,
        volume=base._fold_volume(aggregations),
        users=users,
        alerts_7d=alerts_total,
        alerts=alerts_in_window,
        latest_investigation=latest,
        peers_truncated=peers_truncated,
        users_truncated=users_truncated,
        conn_datasets=base._fold_conn_datasets(aggregations),
        auth_datasets=list(base._AUTH_DATASETS),
        newest_event=base._fold_newest(aggregations),
        window_end=until_iso,
    )
    return activity, interval


__all__ = ["fetch_host_activity_between", "interval_of"]
