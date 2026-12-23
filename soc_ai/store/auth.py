"""Password hashing and session/API-token lifecycle for the web UI.

Passwords use bcrypt (CPU-bound, run in a thread). Session and API tokens
are high-entropy random strings; only their SHA-256 is stored.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast

import bcrypt
from pydantic import SecretStr
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.models import ApiToken, User, UserSession

if TYPE_CHECKING:
    from sqlalchemy import CursorResult

_LOGGER = logging.getLogger(__name__)

SESSION_COOKIE = "soc_ai_session"
_BCRYPT_MAX_BYTES = 72
TOKEN_PREFIX = "scai_"  # noqa: S105
VALID_ROLES = ("admin", "analyst")

#: Floor for every caller-chosen password — admin create-user AND the
#: self-service change (``POST /api/v1/me/password``). ONE constant on purpose:
#: two independently-worded rules is how a UI ends up promising a minimum the
#: server doesn't hold (or refusing one it would have accepted).
MIN_PASSWORD_LENGTH = 8


# ---------------------------------------------------------------------------
# Login brute-force throttle (in-memory, no external dependency)
# ---------------------------------------------------------------------------


def _source_bucket(ip: str) -> str:
    """Collapse an IPv6 client address to its /64 for throttle keying.

    One IPv6 host owns a whole /64 (SLAAC privacy extensions hand it a fresh
    interface identifier whenever it likes, and ISPs delegate at least a /64),
    so keying on the full 128-bit address would let a single machine reset its
    failure count for free just by rotating the low bits. Bucketing by /64
    makes that rotation land on the same key, which is the same shared-source
    trade-off the throttle already accepts for an IPv4 NAT egress.

    IPv4 addresses and IPv4-mapped IPv6 (``::ffff:a.b.c.d``) keep the raw
    string. So does anything that does not parse as an address: the value can
    come from an ``X-Forwarded-For`` hop and the throttle must never crash on a
    malformed one, only key it as the opaque string it is.
    """
    if not ip:
        return "?"
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if not isinstance(parsed, ipaddress.IPv6Address) or parsed.ipv4_mapped is not None:
        return ip
    return str(ipaddress.ip_network((parsed, 64), strict=False))


class ThrottleRefusedError(Exception):
    """A throttle refused a credential check before the password check ran.

    ``throttle`` is the instance that refused, so a caller that holds slots in
    two throttles can name the one that applies. ``retry_after`` is the wait in
    seconds the 429 answer reports.
    """

    def __init__(self, throttle: LoginThrottle, retry_after: float) -> None:
        super().__init__("the credential throttle refused the attempt")
        self.throttle = throttle
        self.retry_after = retry_after


class ThrottleSlot:
    """One credential check that holds a slot in a :class:`LoginThrottle`.

    Enter it (``with``) BEFORE the bcrypt await. Entry checks the lock and
    reserves the slot in one synchronous step, with no await in between, so a
    burst of concurrent requests cannot all pass the check before the first
    failure lands. Entry raises :class:`ThrottleRefusedError` when the key is
    locked or when every remaining try is already held by a request in flight.

    Settle the slot with :meth:`failed` or :meth:`succeeded` once the password
    check answers. A slot that leaves the ``with`` block unsettled (an
    exception before the verdict) gives its reservation back and counts
    nothing, which is what the route did before when an exception skipped the
    failure record.
    """

    __slots__ = ("_held", "_ip", "_throttle", "_username")

    def __init__(self, throttle: LoginThrottle, ip: str, username: str) -> None:
        self._throttle = throttle
        self._ip = ip
        self._username = username
        self._held = False

    def __enter__(self) -> ThrottleSlot:
        self._throttle._reserve(self._ip, self._username)
        self._held = True
        return self

    def __exit__(self, *_exc: object) -> None:
        self._release()

    def _release(self) -> None:
        if self._held:
            self._held = False
            self._throttle._unreserve(self._ip, self._username)

    def _settle(self) -> None:
        if not self._held:
            raise RuntimeError("settle a throttle slot once, inside its with block")
        self._release()

    def failed(self) -> bool:
        """Count the held slot as a failure. Returns True if the key is now locked."""
        self._settle()
        return self._throttle.record_failure(self._ip, self._username)

    def succeeded(self) -> None:
        """Clear the key's failure state. Slots that other requests hold stay held."""
        self._settle()
        self._throttle.clear(self._ip, self._username)


class LoginThrottle:
    """Sliding-window failed-login throttle keyed by (client IP, username).

    After ``max_failures`` failures inside ``window_s``, the key is locked for
    ``cooldown_s``. A successful login clears the key. State is in-memory and
    bounded (``max_keys``): BOTH the failure map (``_fails``) and the lockout map
    (``_locked``) evict when full, so a flood of distinct keys cannot grow either
    dict without limit. Per-process only — adequate for the single-process
    deployment; not shared across workers. An IPv6 client is keyed by its /64
    (see ``_source_bucket``) so one host cannot dodge the lock by rotating
    addresses inside its own prefix.

    A route guards a credential check with :meth:`attempt`, never with
    ``is_locked`` before the await and ``record_failure`` after it. That
    check-then-act pair let a burst of concurrent requests all pass the check
    before the first failure landed (finding 5, 2026-12-12: 40 concurrent wrong
    sign-ins answered 40 times 401). A slot reserved at entry counts as held
    until it settles, so at most ``max_failures`` checks per key can be in
    flight or failed inside one window. The in-flight map (``_pending``) holds
    one entry per key with a request in flight, so the server's own request
    concurrency bounds it.
    """

    __slots__ = (
        "_fails",
        "_locked",
        "_pending",
        "cooldown_s",
        "max_failures",
        "max_keys",
        "window_s",
    )

    def __init__(
        self,
        *,
        max_failures: int = 5,
        window_s: float = 15 * 60,
        cooldown_s: float = 5 * 60,
        max_keys: int = 4096,
    ) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self.cooldown_s = cooldown_s
        self.max_keys = max_keys
        # key -> list of failure timestamps (monotonic seconds), pruned to window.
        self._fails: dict[tuple[str, str], list[float]] = {}
        # key -> unlock-at timestamp (monotonic seconds).
        self._locked: dict[tuple[str, str], float] = {}
        # key -> number of slots that requests in flight hold (see ThrottleSlot).
        self._pending: dict[tuple[str, str], int] = {}

    @staticmethod
    def _key(ip: str, username: str) -> tuple[str, str]:
        return (_source_bucket(ip), (username or "").lower())

    def attempt(self, ip: str, username: str) -> ThrottleSlot:
        """A slot for one credential check. Enter it before the password check."""
        return ThrottleSlot(self, ip, username)

    def _reserve(self, ip: str, username: str) -> None:
        # The lock check and the reservation run in one synchronous step. There
        # is no await between them, so no other request on the event loop can
        # pass the same check before this one counts.
        if self.is_locked(ip, username):
            raise ThrottleRefusedError(self, self.retry_after(ip, username))
        key = self._key(ip, username)
        window_start = time.monotonic() - self.window_s
        failed = sum(1 for t in self._fails.get(key, ()) if t >= window_start)
        in_flight = self._pending.get(key, 0)
        if failed + in_flight >= self.max_failures:
            # Every remaining try is held by a request in flight. If those
            # requests fail, the key locks for the cooldown, so the refusal
            # reports that wait. A success among them frees the key at once.
            raise ThrottleRefusedError(self, self.cooldown_s)
        self._pending[key] = in_flight + 1

    def _unreserve(self, ip: str, username: str) -> None:
        key = self._key(ip, username)
        left = self._pending.get(key, 0) - 1
        if left > 0:
            self._pending[key] = left
        else:
            # Also the path after reset() dropped the map under a held slot.
            self._pending.pop(key, None)

    def _evict_if_full(self) -> None:
        # Cheap bound: when over capacity, drop ~one entry. Locked keys are kept
        # preferentially (they're the security-relevant ones). Keys that are
        # near the lockout threshold are also protected from eviction: without
        # this, an attacker could interleave a few failures against a targeted
        # username with a flood of throwaway usernames to keep evicting (and so
        # resetting) the targeted key's failure count before it ever reaches
        # max_failures, defeating the lockout indefinitely.
        while len(self._fails) >= self.max_keys:
            candidates = {k: v for k, v in self._fails.items() if len(v) < self.max_failures - 1}
            pool = candidates if candidates else self._fails
            oldest_key = min(pool, key=lambda k: self._fails[k][-1] if self._fails[k] else 0.0)
            self._fails.pop(oldest_key, None)

    def _evict_locked_if_full(self, now: float) -> None:
        # Mirror _evict_if_full for the lockout map. is_locked() only reclaims a
        # locked key LAZILY (when that exact key is re-probed after cooldown), so
        # a spray of distinct keys that never come back would grow _locked without
        # bound. When at capacity, first drop locks whose cooldown already elapsed
        # (dead weight), then evict the entries nearest to expiry until under cap.
        if len(self._locked) < self.max_keys:
            return
        for k in [k for k, until in self._locked.items() if until <= now]:
            self._locked.pop(k, None)
        while len(self._locked) >= self.max_keys:
            soonest_key = min(self._locked, key=lambda k: self._locked[k])
            self._locked.pop(soonest_key, None)

    def is_locked(self, ip: str, username: str) -> bool:
        """True iff this (ip, username) is currently in cooldown."""
        key = self._key(ip, username)
        until = self._locked.get(key)
        if until is None:
            return False
        if time.monotonic() >= until:
            # Cooldown elapsed — clear the lock and the failure history.
            self._locked.pop(key, None)
            self._fails.pop(key, None)
            return False
        return True

    def record_failure(self, ip: str, username: str) -> bool:
        """Record a failed attempt. Returns True if the key is now locked."""
        key = self._key(ip, username)
        now = time.monotonic()
        window_start = now - self.window_s
        hits = [t for t in self._fails.get(key, ()) if t >= window_start]
        hits.append(now)
        self._evict_if_full()
        self._fails[key] = hits
        if len(hits) >= self.max_failures:
            self._evict_locked_if_full(now)
            self._locked[key] = now + self.cooldown_s
            return True
        return False

    def retry_after(self, ip: str, username: str) -> float:
        """Seconds until this key unlocks; 0.0 when it is not locked."""
        until = self._locked.get(self._key(ip, username))
        if until is None:
            return 0.0
        return max(0.0, until - time.monotonic())

    def failures_left(self, ip: str, username: str) -> int:
        """Failed attempts this key may still make before the lock engages."""
        key = self._key(ip, username)
        if self._locked.get(key, 0.0) > time.monotonic():
            return 0
        window_start = time.monotonic() - self.window_s
        hits = [t for t in self._fails.get(key, ()) if t >= window_start]
        return max(0, self.max_failures - len(hits))

    def clear(self, ip: str, username: str) -> None:
        """Clear all failure state for a key (call on a successful login).

        Slots that requests in flight hold stay held. Each one settles on its
        own, so a failure that lands after the success still counts.
        """
        key = self._key(ip, username)
        self._fails.pop(key, None)
        self._locked.pop(key, None)

    def reset(self) -> None:
        """Drop all state (test helper)."""
        self._fails.clear()
        self._locked.clear()
        self._pending.clear()


# Module-level singleton used by the login endpoint. A single process serves the
# app, so a per-process throttle is sufficient; reset() in tests.
login_throttle = LoginThrottle()

# Second throttle keyed per-IP across ALL usernames (uses the "" username bucket),
# so a password-spray that rotates usernames to stay under the per-(IP,username)
# limit still trips a coarser per-IP lockout. Higher threshold for shared/NAT IPs.
login_ip_throttle = LoginThrottle(max_failures=20, window_s=15 * 60, cooldown_s=15 * 60)

# THIRD, SEPARATE instance, for the self-service password change. That endpoint
# also asks "prove you know this password", so it is the same online guessing
# oracle login is — and a worse one to leave open: an attacker holding a stolen
# session cookie already has app access but NOT the plaintext credential, and the
# plaintext is what also opens the analyst's other systems (and what would let
# the attacker lock them out). Same limits as login.
#
# Deliberately NOT the shared ``login_throttle``. Both key on (ip, username), so
# reusing it would mean five fat-fingered attempts in the change-password modal
# ALSO lock the analyst out of the login page — punishing the legitimate user, on
# a screen they only reached by being logged in, for a typo.
password_change_throttle = LoginThrottle()

# Precomputed bcrypt hash for authenticate()'s constant-time path: verified
# against when the account is missing/disabled so login timing is uniform.
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(b"soc-ai-constant-time", bcrypt.gensalt()).decode()


def utcnow() -> datetime:
    """Naive UTC now — the single producer for store timestamp comparisons."""
    return datetime.now(UTC).replace(tzinfo=None)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def csrf_token_for(raw_session_token: str) -> str:
    """Stateless CSRF token derived from the (HttpOnly) session cookie."""
    return _sha256("csrf:" + raw_session_token)


class PasswordTooLongError(ValueError):
    """Raised when a caller-supplied password exceeds bcrypt's 72-byte limit."""


async def hash_password(password: str) -> str:
    # bcrypt.hashpw() raises a bare ValueError above 72 bytes; guard here (the
    # one place every caller-supplied password funnels through — create_user()
    # and reset_user_password()) so that surfaces as a clean, catchable error
    # instead of an unhandled 500. Mirrors the guard authenticate() already
    # applies before verify_password().
    if len(password.encode()) > _BCRYPT_MAX_BYTES:
        raise PasswordTooLongError(f"password exceeds bcrypt's {_BCRYPT_MAX_BYTES}-byte limit")

    def _hash() -> str:
        return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    return await asyncio.to_thread(_hash)


async def verify_password(password: str, password_hash: str) -> bool:
    # bcrypt 5 checkpw() raises ValueError above 72 bytes. hash_password()
    # refuses such a password, so no stored hash can match one: it is a wrong
    # password, and the caller's ordinary "wrong" path (a 400, a throttle
    # count) applies. The /me/password route reached checkpw() with no guard
    # and answered 500 (review 2026-12-13).
    if len(password.encode()) > _BCRYPT_MAX_BYTES:
        return False

    def _verify() -> bool:
        return bool(bcrypt.checkpw(password.encode(), password_hash.encode()))

    return await asyncio.to_thread(_verify)


async def create_user(
    db: AsyncSession, username: str, password: str, role: str = "analyst"
) -> User:
    user = User(username=username, password_hash=await hash_password(password), role=role)
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


async def authenticate(db: AsyncSession, username: str, password: str) -> User | None:
    if len(password.encode()) > _BCRYPT_MAX_BYTES:
        return None
    user = await db.scalar(select(User).where(User.username == username))
    if user is None or user.disabled:
        # Constant-time: run a bcrypt comparison against a fixed dummy hash so the
        # response time doesn't reveal whether the account exists / is enabled
        # (closes the login user-enumeration timing oracle).
        await verify_password(password, _DUMMY_PASSWORD_HASH)
        return None
    if not await verify_password(password, user.password_hash):
        return None
    user.last_login_at = utcnow()
    await db.commit()
    return user


async def create_session(db: AsyncSession, user: User, ttl_hours: int) -> str:
    raw = secrets.token_urlsafe(32)
    db.add(
        UserSession(
            token_hash=_sha256(raw),
            user_id=user.id,
            expires_at=utcnow() + timedelta(hours=ttl_hours),
        )
    )
    await db.commit()
    return raw


async def get_session_user(db: AsyncSession, raw_token: str) -> User | None:
    session = await db.scalar(
        select(UserSession).where(UserSession.token_hash == _sha256(raw_token))
    )
    if session is None or session.expires_at < utcnow():
        return None
    user = await db.get(User, session.user_id)
    if user is None or user.disabled:
        return None
    return user


async def purge_expired_sessions(db: AsyncSession) -> int:
    """Delete every ``UserSession`` whose TTL has elapsed; returns the row count.

    :func:`get_session_user` rejects an expired session but leaves the row, and
    the only other deletes are the explicit-logout path and the per-user wipe in
    :func:`reset_user_password`. So a cookie that is simply abandoned leaves a
    permanent row (a token hash + user id) — thousands accumulate over a year of
    analysts across tabs. This is the maintenance sweep the startup reap runs,
    matching how ``_reap_orphans_at_startup`` resolves the other tables the prior
    process left behind.
    """
    result = await db.execute(delete(UserSession).where(UserSession.expires_at < utcnow()))
    await db.commit()
    # cast: AsyncSession.execute is typed Result, but a DELETE returns a
    # CursorResult, whose rowcount is the number of rows removed.
    return int(cast("CursorResult[Any]", result).rowcount or 0)


async def delete_session(db: AsyncSession, raw_token: str) -> None:
    session = await db.scalar(
        select(UserSession).where(UserSession.token_hash == _sha256(raw_token))
    )
    if session is not None:
        await db.delete(session)
        await db.commit()


async def create_api_token(db: AsyncSession, name: str, created_by: int) -> str:
    raw, _token = await mint_api_token(db, name, created_by)
    return raw


async def mint_api_token(db: AsyncSession, name: str, created_by: int) -> tuple[str, ApiToken]:
    """Create an API token. Returns the raw value and the stored row.

    The row gives the audit record its token id. The raw value goes to the
    caller once and is never stored.
    """
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token = ApiToken(token_hash=_sha256(raw), name=name, created_by=created_by)
    db.add(token)
    await db.commit()
    return raw, token


async def check_api_token(db: AsyncSession, raw_token: str) -> ApiToken | None:
    token = await db.scalar(select(ApiToken).where(ApiToken.token_hash == _sha256(raw_token)))
    if token is None or token.revoked:
        return None
    # A token is only as valid as the account that minted it: disabling/offboarding
    # an operator must cut off the tokens they created, matching session auth (which
    # already rejects a disabled user). created_by is a non-nullable FK, so every
    # token has a resolvable creator.
    creator = await db.get(User, token.created_by)
    if creator is None or creator.disabled:
        return None
    # Throttle the last_used_at write: updating + committing on EVERY authenticated
    # request is a needless DB write per call. Only persist when the timestamp has
    # advanced by more than a minute (last_used_at is a coarse "recently used" signal).
    now = utcnow()
    if token.last_used_at is None or (now - token.last_used_at) > timedelta(seconds=60):
        token.last_used_at = now
        await db.commit()
    return token


# ---------------------------------------------------------------------------
# Admin management helpers (increment 2 — users + API tokens)
# ---------------------------------------------------------------------------


async def list_users(db: AsyncSession) -> list[User]:
    """All users, ordered by username (for the admin Users table)."""
    return list((await db.scalars(select(User).order_by(User.username))).all())


async def get_user_by_id(db: AsyncSession, user_id: int) -> User | None:
    """Fetch a single user by primary key, or ``None`` if absent."""
    return await db.get(User, user_id)


async def set_user_disabled(db: AsyncSession, user_id: int, disabled: bool) -> None:
    """Enable/disable a user account."""
    user = await db.get(User, user_id)
    if user is None:
        return
    user.disabled = disabled
    await db.commit()


async def reset_user_password(db: AsyncSession, user_id: int, new_password: str) -> None:
    """Set a new password hash and invalidate the user's existing sessions
    and API tokens.

    Deleting the sessions forces a fresh login with the new credential, and
    revoking every token this account minted closes the gap a password reset
    alone would leave: ``check_api_token`` only honors ``revoked``/creator-
    ``disabled``, so a bearer token minted before the reset would otherwise
    keep authenticating indefinitely after the "incident response" reset.
    """
    user = await db.get(User, user_id)
    if user is None:
        return
    user.password_hash = await hash_password(new_password)
    await db.execute(delete(UserSession).where(UserSession.user_id == user_id))
    await db.execute(update(ApiToken).where(ApiToken.created_by == user_id).values(revoked=True))
    await db.commit()


async def change_own_password(
    db: AsyncSession, user_id: int, new_password: str, *, keep_raw_token: str | None
) -> None:
    """Re-hash a user's password on their own request, sparing the calling session.

    Deliberately narrower than :func:`reset_user_password`. That one is an
    *admin* action against *someone else's* account — an offboarding/incident
    lever — so it revokes every session and every API token the account minted.
    This one is the analyst rotating their own credential from the account menu:
    signing them out of the very tab they typed it in would be a bug, not a
    security win. So the session identified by ``keep_raw_token`` survives and
    every OTHER session for the user is deleted (a shared-workstation tab, or a
    stolen cookie, loses access the moment the password changes).

    API tokens are left alone for the same reason: they are named, separately
    revocable integration credentials, not a side effect of the login the
    analyst is rotating.
    """
    user = await db.get(User, user_id)
    if user is None:
        return
    user.password_hash = await hash_password(new_password)
    stmt = delete(UserSession).where(UserSession.user_id == user_id)
    if keep_raw_token is not None:
        stmt = stmt.where(UserSession.token_hash != _sha256(keep_raw_token))
    await db.execute(stmt)
    await db.commit()


async def set_user_role(db: AsyncSession, user_id: int, role: str) -> None:
    """Set a user's role. Only ``admin``/``analyst`` are accepted."""
    if role not in VALID_ROLES:
        raise ValueError(f"invalid role: {role!r}")
    user = await db.get(User, user_id)
    if user is None:
        return
    user.role = role
    await db.commit()


async def set_user_status(db: AsyncSession, user_id: int, status: str) -> None:
    """Set a user's free-text status string (trimmed, capped at 64 chars)."""
    user = await db.get(User, user_id)
    if user is None:
        return
    user.status = status[:64]
    await db.commit()


async def count_enabled_admins(db: AsyncSession) -> int:
    """Number of enabled users with the ``admin`` role (last-admin guard)."""
    count: Any = await db.scalar(
        select(func.count()).select_from(User).where(User.role == "admin", User.disabled.is_(False))
    )
    return int(count or 0)


async def list_api_tokens(db: AsyncSession) -> list[ApiToken]:
    """All API tokens, newest first."""
    return list((await db.scalars(select(ApiToken).order_by(ApiToken.created_at.desc()))).all())


async def revoke_api_token(db: AsyncSession, token_id: int) -> ApiToken | None:
    """Mark an API token revoked (``check_api_token`` then rejects it).

    Returns the token, or ``None`` when no token has the id. The route writes
    an audit record only for a token that exists.
    """
    token = await db.get(ApiToken, token_id)
    if token is None:
        return None
    token.revoked = True
    await db.commit()
    return token


async def bootstrap_admin(db: AsyncSession, fixed_password: SecretStr | None) -> str | None:
    """Create the initial admin if the users table is empty.

    Returns the generated password when one was invented (caller logs it);
    returns None when the table was non-empty or the operator supplied the
    password via settings (no reason to write a known secret to the journal).
    """
    count: Any = await db.scalar(select(func.count()).select_from(User))
    if count:
        return None
    if fixed_password is not None:
        await create_user(db, "admin", fixed_password.get_secret_value(), role="admin")
        return None
    password = secrets.token_urlsafe(12)
    await create_user(db, "admin", password, role="admin")
    return password
