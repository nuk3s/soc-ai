"""Admin: API tokens and user management.

Each action writes one audit record after its store write. The records fail
open. :mod:`soc_ai.api.webui._admin_audit` states the reason and the payloads.
"""

from __future__ import annotations

import logging
import secrets

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from soc_ai.api.bounds import StoreInt
from soc_ai.api.webui._admin_audit import (
    ACCOUNTS_AUDIT_SESSION,
    actor_of,
    request_actor,
    write_admin_record,
)
from soc_ai.api.webui._shared import (
    require_admin_api,
    router,
)
from soc_ai.bootstrap_credential import clear_bootstrap_credential
from soc_ai.store import auth as auth_svc
from soc_ai.webui.deps import current_user

_LOGGER = logging.getLogger(__name__)


class TokenCreateIn(BaseModel):
    # Charset-restricted: the token name surfaces in the alerts-grid owner field
    # (owner = "token:<name>"), so keep it to a safe, non-injectable set.
    name: str = Field(min_length=1, max_length=64, pattern=r"^[\w .\-]+$")


@router.post("/config/tokens", dependencies=[Depends(require_admin_api)])
async def create_token(request: Request, body: TokenCreateIn) -> dict[str, str]:
    """Mint an API token — the raw ``scai_…`` value is returned ONCE.

    Requires a real authenticated session user as the creator. ``created_by`` is
    a non-null FK to ``users.id``; we refuse rather than persist a token attributed
    to user 0 / null (which would happen for a bearer-token caller or a dev session
    that passed the auth gate without a resolvable session user).
    """
    name = body.name.strip() or "token"
    user = await current_user(request)
    if user is None:
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "no_session_user",
                # The console showed this to an operator with authentication
                # off as a refusal of a bearer-token caller (R5-D11).
                "hint": (
                    "A token needs a signed-in user to own it. This request has none. "
                    "Sign in as an admin at /app/login, then create the token."
                ),
            },
        )
    async with request.app.state.db_sessionmaker() as db:
        raw, token = await auth_svc.mint_api_token(db, name, user.id)
        token_id, token_name = token.id, token.name
    # The record names the token by id and name. The raw value and its hash
    # never go into a record.
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "api_token_created",
        {"token_id": token_id, "token_name": token_name},
        actor=actor_of(user),
    )
    return {"token": raw}


@router.post("/config/tokens/{token_id}/revoke", dependencies=[Depends(require_admin_api)])
async def revoke_token(request: Request, token_id: StoreInt) -> dict[str, bool]:
    """Revoke an API token. An unknown id answers ok and writes no audit record.

    The route names the caller before the revoke. A token that revokes itself
    is no longer valid after the revoke, and the record would name nobody.
    """
    actor = await request_actor(request)
    async with request.app.state.db_sessionmaker() as db:
        token = await auth_svc.revoke_api_token(db, token_id)
        token_name = token.name if token is not None else None
    if token is not None:
        await write_admin_record(
            request,
            ACCOUNTS_AUDIT_SESSION,
            "api_token_revoked",
            {"token_id": token_id, "token_name": token_name},
            actor=actor,
        )
    return {"ok": True}


# ── User management (admin) ────────────────────────────────────────────────


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    disabled: bool
    status: str
    lastLoginAt: str | None


class UsersListOut(BaseModel):
    users: list[UserOut]


class CreateUserIn(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[\w.\-@]+$")
    password: str = Field(min_length=1, max_length=1024)
    role: str


class SetRoleIn(BaseModel):
    role: str


class ToggleDisabledIn(BaseModel):
    """The state that the caller wants. With none, the route inverts the state.

    A chat card names the state it wants, so a stale card "Disable the user"
    does not enable a user that another admin disabled (review 2026-12-15).
    """

    disabled: bool | None = None


@router.get("/config/users", response_model=UsersListOut, dependencies=[Depends(require_admin_api)])
async def list_users_endpoint(request: Request) -> UsersListOut:
    async with request.app.state.db_sessionmaker() as db:
        users = await auth_svc.list_users(db)
    return UsersListOut(
        users=[
            UserOut(
                id=u.id,
                username=u.username,
                role=u.role,
                disabled=u.disabled,
                status=u.status,
                lastLoginAt=u.last_login_at.isoformat() if u.last_login_at is not None else None,
            )
            for u in users
        ]
    )


@router.post("/config/users", dependencies=[Depends(require_admin_api)])
async def create_user_endpoint(request: Request, body: CreateUserIn) -> dict[str, bool]:
    """Create a user with a caller-chosen password and role.

    Requires a real authenticated session user — the same ``no_session_user``
    floor as :func:`reset_user_password_endpoint`. With auth on the admin gate
    already guarantees one; with auth off the gate no-ops, and without this
    check an anonymous LAN caller could persist an admin login that keeps
    working after the operator flips auth on. A logged-in admin session works
    either way.
    """
    caller = await current_user(request)
    if caller is None:
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "no_session_user",
                "hint": (
                    "Creating a user requires an authenticated admin session. "
                    "Log in at /app/login. Anonymous callers and bearer-token "
                    "callers cannot create users."
                ),
            },
        )
    username = body.username.strip()
    if not username:
        raise HTTPException(
            status_code=400,
            detail={"reason": "username_required", "hint": "Username must not be empty."},
        )
    if len(body.password) < auth_svc.MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "password_too_short",
                "hint": (f"Password must be at least {auth_svc.MIN_PASSWORD_LENGTH} characters."),
            },
        )
    if body.role not in auth_svc.VALID_ROLES:
        raise HTTPException(
            status_code=400,
            detail={"reason": "invalid_role", "hint": "Role must be admin or analyst."},
        )
    async with request.app.state.db_sessionmaker() as db:
        existing = await auth_svc.list_users(db)
        if any(u.username == username for u in existing):
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "username_taken",
                    "hint": f"Username {username!r} is already taken.",
                },
            )
        try:
            created = await auth_svc.create_user(db, username, body.password, role=body.role)
        except IntegrityError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "username_taken",
                    "hint": f"Username {username!r} is already taken.",
                },
            ) from exc
        except auth_svc.PasswordTooLongError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "password_too_long",
                    "hint": "The password is too long. Use 72 bytes or fewer.",
                },
            ) from exc
        created_id = created.id
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "user_created",
        {"user_id": created_id, "username": username, "role": body.role},
        actor=actor_of(caller),
    )
    return {"ok": True}


@router.post(
    "/config/users/{user_id}/toggle-disabled",
    dependencies=[Depends(require_admin_api)],
)
async def toggle_user_disabled(
    request: Request, user_id: StoreInt, body: ToggleDisabledIn | None = None
) -> dict[str, bool | int]:
    # require_admin_api already guarantees only a session-authenticated admin
    # reaches this point (a bearer-token-only caller is rejected before the
    # handler runs whenever api_auth_required is True), so the self-disable
    # guard only needs the session user.
    caller = await current_user(request)
    if caller is not None and caller.id == user_id:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "cannot_disable_self",
                "hint": "You cannot disable your own account.",
            },
        )
    actor = actor_of(caller) if caller is not None else await request_actor(request)
    async with request.app.state.db_sessionmaker() as db:
        target = await auth_svc.get_user_by_id(db, user_id)
        if target is None:
            raise HTTPException(
                status_code=400,
                detail={"reason": "user_not_found", "hint": f"No user with id {user_id}."},
            )
        will_disable = not target.disabled
        if body is not None and body.disabled is not None and body.disabled != will_disable:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "no_change",
                    "hint": (
                        "The user is disabled already."
                        if target.disabled
                        else "The user is enabled already."
                    ),
                },
            )
        if will_disable and target.role == "admin":
            count = await auth_svc.count_enabled_admins(db)
            if count <= 1:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "reason": "last_admin",
                        "hint": "Cannot disable the last enabled admin.",
                    },
                )
        target_name = target.username
        await auth_svc.set_user_disabled(db, user_id, will_disable)
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "user_disabled" if will_disable else "user_enabled",
        {"user_id": user_id, "username": target_name},
        actor=actor,
    )
    return {"ok": True, "disabled": will_disable}


@router.post(
    "/config/users/{user_id}/reset-password",
    dependencies=[Depends(require_admin_api)],
)
async def reset_user_password_endpoint(
    request: Request, user_id: StoreInt
) -> dict[str, str | bool]:
    """Reset a user's password to a fresh random value (returned once, in plaintext).

    Requires a real authenticated session user — mirroring :func:`create_token`'s
    ``no_session_user`` refusal. With auth on, ``require_admin_api`` already
    guarantees a session admin; this check is the defence-in-depth floor for the
    auth-off posture, where the gate no-ops and an anonymous caller could
    otherwise mint a plaintext credential that SURVIVES a later flip back to
    auth-on (and lock the operator out — the reset revokes the target's sessions
    and tokens and retires the bootstrap sidecar). A logged-in admin session
    keeps working whether auth is on or off.
    """
    caller = await current_user(request)
    if caller is None:
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "no_session_user",
                "hint": (
                    "Resetting a password requires a signed-in admin session. "
                    "Log in at /app/login. An anonymous or bearer-token caller "
                    "cannot reset a password."
                ),
            },
        )
    # A self-reset revokes the caller's own session, so the page that holds
    # the new password is signed out before it can show it. On a fresh install
    # that locked out the only admin (dogfood 2026-10-19, H1-D1).
    if caller.id == user_id:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "cannot_reset_self",
                "hint": (
                    "You cannot reset your own password here. Open the account menu "
                    "and select Change password."
                ),
            },
        )
    async with request.app.state.db_sessionmaker() as db:
        target = await auth_svc.get_user_by_id(db, user_id)
        if target is None:
            raise HTTPException(
                status_code=400,
                detail={"reason": "user_not_found", "hint": f"No user with id {user_id}."},
            )
        new_pw = secrets.token_urlsafe(12)
        username = target.username
        await auth_svc.reset_user_password(db, user_id, new_pw)
    # An admin reset invalidates the bootstrap sidecar's contents just as surely
    # as a self-service change does, so retire the file here too — otherwise a
    # dead credential lingers at mode 0600 in the data dir with nothing to tell
    # the operator it is stale.
    clear_bootstrap_credential(request.app.state.settings, username)
    # The new password goes to the caller once. It never goes into a record.
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "user_password_reset",
        {"user_id": user_id, "username": username},
        actor=actor_of(caller),
    )
    return {"ok": True, "password": new_pw}


@router.post(
    "/config/users/{user_id}/set-role",
    dependencies=[Depends(require_admin_api)],
)
async def set_user_role_endpoint(
    request: Request, user_id: StoreInt, body: SetRoleIn
) -> dict[str, bool]:
    """Change a user's role.

    Promoting an account to admin mints the same class of persistent
    credential as creating one, so it carries the same ``no_session_user``
    floor for the auth-off posture (see :func:`create_user_endpoint`).
    """
    caller = await current_user(request)
    if caller is None:
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "no_session_user",
                "hint": (
                    "Changing a role requires an authenticated admin session. "
                    "Log in at /app/login. Anonymous callers and bearer-token "
                    "callers cannot change roles."
                ),
            },
        )
    if body.role not in auth_svc.VALID_ROLES:
        raise HTTPException(
            status_code=400,
            detail={"reason": "invalid_role", "hint": "Role must be admin or analyst."},
        )
    async with request.app.state.db_sessionmaker() as db:
        target = await auth_svc.get_user_by_id(db, user_id)
        if target is None:
            raise HTTPException(
                status_code=400,
                detail={"reason": "user_not_found", "hint": f"No user with id {user_id}."},
            )
        if target.role == "admin" and body.role != "admin" and not target.disabled:
            count = await auth_svc.count_enabled_admins(db)
            if count <= 1:
                raise HTTPException(
                    status_code=400,
                    detail={"reason": "last_admin", "hint": "Cannot demote the last admin."},
                )
        old_role, target_name = target.role, target.username
        await auth_svc.set_user_role(db, user_id, body.role)
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "user_role_changed",
        {
            "user_id": user_id,
            "username": target_name,
            "old_role": old_role,
            "new_role": body.role,
        },
        actor=actor_of(caller),
    )
    return {"ok": True}
