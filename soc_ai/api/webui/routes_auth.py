"""Pre-auth login/logout endpoints (open_router)."""

from __future__ import annotations

import logging
import math
from contextlib import ExitStack

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from soc_ai.api.webui._admin_audit import (
    ACCOUNTS_AUDIT_SESSION,
    ANONYMOUS,
    write_admin_record,
)
from soc_ai.api.webui._shared import (
    _request_is_https,
    client_ip,
    open_router,
)
from soc_ai.store import auth as auth_svc

_LOGGER = logging.getLogger(__name__)

# Warn on the sign-in form when this many failed attempts or fewer remain
# before the lock. Silence until the lock was the dogfood complaint
# (2026-10-19, H1-D17): tries 1 to 5 gave no warning.
_WARN_AT_FAILURES_LEFT = 2


def _minutes(seconds: float) -> str:
    """'5 minutes' / '1 minute' for a wait, rounded up to the next minute."""
    n = max(1, math.ceil(seconds / 60))
    return f"{n} minute" if n == 1 else f"{n} minutes"


def _locked_response(seconds: float, scope: str) -> HTTPException:
    """The 429 a locked key gets: how long, and what the lock holds."""
    return HTTPException(
        status_code=429,
        detail={
            "reason": "too_many_attempts",
            "hint": f"Too many failed sign-ins {scope}. Try again in {_minutes(seconds)}.",
        },
        headers={"Retry-After": str(max(1, math.ceil(seconds)))},
    )


def _failed_hint(throttle: auth_svc.LoginThrottle, ip: str, username: str, locked: bool) -> str:
    """The 401 hint: the generic sentence, then the lock warning near the limit.

    The count is per (address, username) and grows for a username that does
    not exist exactly as for one that does, so it reveals no account.
    """
    base = "The username or the password is wrong."
    lock = _minutes(throttle.cooldown_s)
    if locked:
        return f"{base} soc-ai locked this username for {lock}."
    left = throttle.failures_left(ip, username)
    if 0 < left <= _WARN_AT_FAILURES_LEFT:
        verb = "locks" if left == 1 else "lock"
        noun = "sign-in" if left == 1 else "sign-ins"
        return f"{base} {left} more failed {noun} {verb} this username for {lock}."
    return base


async def _record_lock(
    request: Request, throttle: auth_svc.LoginThrottle, username: str, ip: str, scope: str
) -> None:
    """One audit record for a lock that this failure engaged. Fails open.

    The record names the username that was tried and the address. It never
    holds the password that was tried.
    """
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "sign_in_locked",
        {
            "username": username,
            "address": ip,
            "scope": scope,
            "cooldown_s": int(throttle.cooldown_s),
        },
        actor=ANONYMOUS,
    )


class LoginIn(BaseModel):
    # Bounded so an unauthenticated caller can't force this pre-auth endpoint
    # to buffer/process an arbitrarily large credential string; mirrors the
    # admin-create-user bounds (routes_admin.CreateUserIn).
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


@open_router.post("/login")
async def api_login(body: LoginIn, request: Request) -> JSONResponse:
    """Authenticate and set the session cookie.  No auth gate — this IS the gate.

    A per-(client IP, username) sliding-window throttle locks out further
    attempts after repeated failures to blunt online password brute-forcing.
    Both throttle slots are reserved before the bcrypt await, so a burst of
    concurrent requests gets at most the limit of password checks per key.
    """
    settings = request.app.state.settings
    caller_ip = client_ip(request, settings)
    throttle = auth_svc.login_throttle
    ip_throttle = auth_svc.login_ip_throttle  # per-IP across all usernames (spray)
    with ExitStack() as held:
        try:
            # The username slot first, so its 429 wins when both keys refuse.
            # When the address slot refuses, the stack gives the username slot
            # back as the 429 leaves this block.
            user_slot = held.enter_context(throttle.attempt(caller_ip, body.username))
            ip_slot = held.enter_context(ip_throttle.attempt(caller_ip, ""))
        except auth_svc.ThrottleRefusedError as refused:
            _LOGGER.warning(
                "login locked out for user=%r from ip=%s (too many failed attempts)",
                body.username,
                caller_ip,
            )
            scope = "for this username" if refused.throttle is throttle else "from this address"
            raise _locked_response(refused.retry_after, scope) from None
        async with request.app.state.db_sessionmaker() as db:
            user = await auth_svc.authenticate(db, body.username, body.password)
            if user is not None:
                user_slot.succeeded()
                # Also FULLY drain the per-IP spray bucket. That bucket aggregates every
                # failure from this apparent source across all usernames — behind one NAT
                # egress (or with proxy_trusted_ips unset behind a reverse proxy, which
                # collapses every client to the proxy's socket IP) that is a whole SOC's
                # worth of teammates' typos, and without the drain it only ever grows
                # until a VALID credential is refused 429 for the cooldown. A successful
                # login is proof this source is a legitimate egress, so a full clear (not
                # a decrement) is right: a decrement still locks the shared IP whenever
                # typos merely outpace logins inside one window, while the spray defence
                # loses nothing — the per-(ip,username) throttle above independently caps
                # guessing per account, and a source that only ever fails (a real spray
                # bot) never reaches this line to clear anything.
                ip_slot.succeeded()
                raw = await auth_svc.create_session(db, user, settings.session_ttl_hours)
        if user is None:
            # Settled after the store session closes, so the audit write
            # below holds no database session open.
            locked = user_slot.failed()
            ip_locked = ip_slot.failed()  # count toward the per-IP spray limit
            if locked:
                _LOGGER.warning(
                    "login throttle engaged for user=%r from ip=%s after repeated failures",
                    body.username,
                    caller_ip,
                )
                await _record_lock(request, throttle, body.username, caller_ip, "username")
            if ip_locked:
                await _record_lock(request, ip_throttle, body.username, caller_ip, "address")
            raise HTTPException(
                status_code=401,
                detail={
                    "reason": "invalid_credentials",
                    "hint": _failed_hint(throttle, caller_ip, body.username, locked),
                },
            )
    resp = JSONResponse({"ok": True, "username": user.username, "role": user.role})
    resp.set_cookie(
        auth_svc.SESSION_COOKIE,
        raw,
        httponly=True,  # always: keep the session token out of reach of JS / XSS
        samesite="lax",  # blocks cross-site cookie replay (CSRF) on state-changing nav
        # HTTPS-only flag, gated on the scheme so plain-HTTP dev login still works.
        secure=_request_is_https(request, settings),
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return resp


class AuthStatusOut(BaseModel):
    auth_required: bool


@open_router.get("/auth-status", response_model=AuthStatusOut)
async def auth_status(request: Request) -> AuthStatusOut:
    """Whether this server asks for a sign-in. Open (pre-auth), boolean only.

    The sign-in page reads it before it draws the form. With authentication
    off every visitor already has admin access, and a full form there read as
    a gate that did not exist (dogfood 2026-10-19, R1-D20).
    """
    return AuthStatusOut(auth_required=bool(request.app.state.settings.api_auth_required))


@open_router.post("/logout")
async def api_logout(request: Request) -> JSONResponse:
    """Delete the current session cookie (best-effort — no CSRF needed to log yourself out)."""
    raw = request.cookies.get(auth_svc.SESSION_COOKIE)
    if raw is not None:
        async with request.app.state.db_sessionmaker() as db:
            await auth_svc.delete_session(db, raw)
    settings = request.app.state.settings
    resp = JSONResponse({"ok": True})
    # The same attributes the login set. A browser matches a cookie on its
    # attributes when it clears it.
    resp.delete_cookie(
        auth_svc.SESSION_COOKIE,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_request_is_https(request, settings),
    )
    return resp
