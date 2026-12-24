"""Shared routers, auth deps and tiny formatting helpers for the /api/v1 webui API."""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from soc_ai.api.security import require_api_auth, require_csrf_safe
from soc_ai.demo.guard import DEMO_ADMIN_OFF_HINT, interactive, is_demo
from soc_ai.webui import alerts_query as aq
from soc_ai.webui.deps import current_user

_LOGGER = logging.getLogger(__name__)

router = APIRouter(dependencies=[Depends(require_api_auth), Depends(require_csrf_safe)])

# Pre-auth endpoints (login / logout) — NOT covered by require_api_auth.
# Mounted under the same /api/v1 prefix in main.py but on a separate router
# so the blanket auth dependency above doesn't apply.
open_router = APIRouter()


def peer_is_trusted_proxy(peer: str, settings: Any) -> bool:
    """Whether *peer* is a proxy whose forwarded headers soc-ai trusts.

    ``proxy_trusted_ips`` holds addresses and CIDR blocks. A proxy in a
    container has no fixed address, so the operator lists the Docker
    address pool. An entry that is not an address or a block trusts nothing.
    """
    entries = list(getattr(settings, "proxy_trusted_ips", None) or ())
    if not entries:
        return False
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    # A dual-stack listener reports a v4 peer as ::ffff:a.b.c.d. Match the v4 form.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    for entry in entries:
        text = str(entry).strip()
        try:
            if "/" in text:
                if address in ipaddress.ip_network(text, strict=False):
                    return True
            elif address == ipaddress.ip_address(text):
                return True
        except ValueError:
            continue
    return False


def _request_is_https(request: Request, settings: Any = None) -> bool:
    """True when the client connection is HTTPS, honoring a TLS-terminating proxy.

    The canonical deployment terminates TLS in uvicorn (``request.url.scheme`` is
    already ``https``). When the app sits behind a reverse proxy that terminates
    TLS and forwards over plain HTTP, ``request.url.scheme`` reports ``http`` but
    the proxy sets ``X-Forwarded-Proto: https`` — honor that so the ``Secure``
    cookie flag is still applied. Plain-HTTP dev (no forwarded header, scheme
    ``http``) stays False so local login isn't broken by an unsendable Secure
    cookie.

    ``X-Forwarded-Proto`` is trusted ONLY from a peer in ``proxy_trusted_ips`` —
    same rule ``client_ip`` applies to ``X-Forwarded-For``. An arbitrary client
    could otherwise send ``X-Forwarded-Proto: https`` over plain HTTP and flip the
    ``Secure`` flag. When no proxy list is configured, no forwarded header is
    trusted (only the real socket scheme counts).
    """
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else "?"
    if not peer_is_trusted_proxy(peer, settings):
        return False
    forwarded = request.headers.get("x-forwarded-proto", "")
    # Take the LEFT-most entry. Unlike X-Forwarded-For — where the left-most hop is
    # the forgeable client IP and we must walk in from the right — X-Forwarded-Proto's
    # left-most value is the protocol the client used at the trust boundary (the edge
    # proxy), which is exactly what decides whether the end-user connection is secure.
    # Forgery is already prevented by the trusted-peer guard above: an untrusted
    # client's header never reaches this line.
    return forwarded.split(",")[0].strip().lower() == "https"


def forwarded_for(request: Request) -> str:
    """The whole ``X-Forwarded-For`` chain, joined over repeated header lines.

    A proxy can add its hop to the existing line, or send a line of its own (the
    HAProxy ``option forwardfor`` does). ``headers.get`` returns the FIRST line
    only, and that is the line a client can send itself. Lines of one name join
    with a comma in their order, so the hop of the nearest proxy stays right-most.
    """
    return ", ".join(request.headers.getlist("x-forwarded-for"))


def client_ip(request: Request, settings: Any) -> str:
    """The caller's IP for per-IP throttling / rate-limiting.

    Normally the socket peer. When the app runs behind a reverse proxy whose IP is
    listed in ``proxy_trusted_ips``, trust the right-most untrusted ``X-Forwarded-For`` entry
    so per-IP controls attribute to the real client, not the shared proxy IP.
    ``X-Forwarded-For`` is NEVER trusted from a peer that is not allowlisted — any
    client could otherwise forge it and evade (or poison) the throttles.
    """
    peer = request.client.host if request.client else "?"
    if peer_is_trusted_proxy(peer, settings):
        # Append-style reverse proxies (nginx ``$proxy_add_x_forwarded_for``,
        # Caddy, Traefik, HAProxy) put the REAL peer at the RIGHT and leave the
        # left-most entries fully client-forgeable. Walk right-to-left, skipping
        # hops that are themselves trusted proxies, and return the first remaining
        # value — the closest address we did not add. Taking ``[0]`` (the
        # left-most) would let a client forge its own throttling key.
        for hop in reversed(forwarded_for(request).split(",")):
            candidate = hop.strip()
            if candidate and not peer_is_trusted_proxy(candidate, settings):
                return candidate
    return peer


async def require_admin_api(request: Request) -> None:
    """Admin gate for sensitive reads (config, the user table, the secrets-set map).

    Demo mode (``SOC_AI_DEMO``) refuses admin reads outright — the read-side
    mirror of the demo write lock in :func:`soc_ai.main.create_app`. A public demo
    runs with ``API_AUTH_REQUIRED=false``, so without this branch the gate below
    would no-op and every admin-gated read (users, config, ``/config/danger``,
    data-sources, egress-policy) would answer anonymously.

    Outside demo mode with API auth OFF — an operator who declined ``setup.sh``'s
    auth prompt — the gate stays a no-op: the documented open-dev posture,
    unchanged. ``setup.sh`` warns there that admin reads are open on the LAN.
    """
    settings = request.app.state.settings
    if is_demo(settings):
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "demo_mode",
                "hint": (
                    DEMO_ADMIN_OFF_HINT
                    if interactive(settings)
                    else "The demo is read-only. The admin config is off."
                ),
            },
        )
    if not settings.api_auth_required:
        return
    user = await current_user(request)
    if user is None or user.role != "admin":
        raise HTTPException(status_code=403, detail={"reason": "admin_required"})


# The React unions are narrower than what the backend can emit; coerce to them
# so the client never sees a value outside its TypeScript types.
#
# ``unknown`` is in the set because it is a real answer, not a fallback: it is
# what the alerts query reports for a document with no ``event.severity_label``.
# Folding it into ``low`` put a Low badge on 37 Elastic Defend endpoint alerts
# and 3 OpenCanary honeypot hits, which were the entire 24 hour queue on the
# measured grid, and the Severity=Low filter then matched none of them because
# that filter is a term query on the field they do not carry. The badge and the
# filter have to be able to name the same thing.
_FE_SEV = {"critical", "high", "medium", "low", aq.UNKNOWN_SEVERITY}
# 'suricata' | 'sigma' | 'notice' are detector-flag kinds (the alert feed's
# vocabulary); 'hunt' marks a promoted hunt finding (migration 0031).
# 'unnamed' is not a detector: it is the group of alerts that carry no
# rule.name, named by their dataset instead. It has to survive coercion because
# the SPA posts a group's kind back to expand or acknowledge the group, and
# every other kind resolves the group's name against a name field these
# documents do not have.
# 'alert' is not a detector either: it is what ``_kind_for`` returns for an
# alert-labelled document whose ``event.dataset`` is none of the three it maps.
# Coercing it to 'suricata' put a SURICATA badge on 37 Elastic Defend endpoint
# alerts, 37 of the 40 in the measured 24 hour queue. No Suricata sensor
# produced them, they carry no network flow, and the badge named both the wrong
# tool and the wrong shape of evidence.
_FE_KIND = {"suricata", "sigma", "notice", "hunt", "unnamed", "alert"}


def _sev(value: str | None) -> str:
    """Normalize a severity for the client. Anything unrecognized, absent or
    empty is reported as unknown, never as a severity the document does not
    claim. "Low" is a finding; "we were not told" is a different one."""
    v = (value or "").lower()
    return v if v in _FE_SEV else aq.UNKNOWN_SEVERITY


def _kind(value: str | None) -> str:
    """Normalize a detection kind for the client. An unrecognized or absent kind
    falls back to the generic 'alert', never to a detector's name: naming a
    detector is a claim about where the detection came from, and this is the
    branch that has no idea."""
    v = (value or "").lower()
    return v if v in _FE_KIND else "alert"


def _verdict(value: str | None) -> str:
    return value or "untriaged"


def _inv_ago(inv: Any) -> str | None:
    """Short relative label for when an investigation ran (its created_at)."""
    return _ago(inv.created_at.isoformat()) if inv.created_at else None


def _ago(ts: str) -> str:
    """ES ``@timestamp`` (ISO-8601) → a short relative label (now/3m/2h/5d)."""
    if not ts:
        return ""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return ts
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    secs = (datetime.now(UTC) - dt).total_seconds()
    if secs < 60:
        return "now"
    if secs < 3600:
        return f"{int(secs // 60)}m"
    if secs < 86400:
        return f"{int(secs // 3600)}h"
    return f"{int(secs // 86400)}d"


def _iso_utc(dt: datetime | None) -> str:
    """Serialize a stored timestamp as a TIMEZONE-AWARE ISO-8601 string.

    Store timestamps are naive UTC (``store.auth.utcnow`` / SQLite ``func.now()``
    both produce UTC). A NAIVE ISO string (``2026-07-02T11:23:49``) has no offset,
    so a browser parses it as LOCAL time — off by the client's UTC offset (the
    "1h-old run shows 8h ago" bug). Stamping ``+00:00`` lets the browser localize
    it correctly. An already-aware datetime is passed through unchanged.
    """
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.isoformat()


# The source value the first shadow sweep wrote. It named the analytic's
# lifecycle status, which now lives on the analytic itself, and it duplicated
# the observation's own ``shadow`` flag. Rows written under it stay in the
# table, so every route that shows a source has to translate it.
LEGACY_OBSERVATION_SOURCE = "candidate"


def observation_source(stored: str | None) -> str:
    """The source one observation shows. A retired 'candidate' reads as 'catalog'.

    A candidate analytic is a query analytic that an analyst has not approved.
    Its observations come from the catalog. Whether it was live is the
    ``shadow`` flag, and whether it is live now is the analytic's status.
    """
    value = str(stored or "profile")
    return "catalog" if value == LEGACY_OBSERVATION_SOURCE else value


def _iso_z(dt: datetime | None) -> str | None:
    """A stored (naive UTC) timestamp as ISO-8601 with an explicit ``Z``.

    Naive means a browser parses it as local time; :func:`_iso_utc` solves the
    same problem with ``+00:00`` and renders ``None`` as ``""``, which a
    nullable field must not become. The hunt-catalog and quality-freshness
    read-models use this one.
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")
