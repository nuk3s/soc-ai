"""Audit records for the account actions and the setting changes.

Finding 6 of the 2026-12-12 review: no account action and no setting change
wrote an audit record, although the documentation calls the audit trail the
record of every action. Each of these routes now writes one record through
:func:`write_admin_record` after its store write:

* ``routes_admin``: ``api_token_created``, ``api_token_revoked``,
  ``user_created``, ``user_role_changed``, ``user_disabled``,
  ``user_enabled`` and ``user_password_reset``.
* ``routes_meta``: ``user_password_changed`` and ``password_change_locked``.
* ``routes_auth``: ``sign_in_locked``.
* ``routes_config``: ``setting_changed`` and ``setting_cleared``.

The CLI command ``soc-ai users reset-password`` writes ``user_password_reset``
too, through :func:`soc_ai.audit.admin_record.log_admin_record`. Its actor is
``cli:`` and the user of the shell, with the role ``cli``. The CLI has no
other command that changes an account.

Each record names the actor: the username and the role of the caller. It
names the target: a user id and a username, a token id and a token name, or a
setting key. A setting that is not secret also carries the old and the new
value. No record holds a password, a token value or a hash. A setting that the
config console treats as secret (``SettingSpec.secret``) records only that it
changed.

A text value that starts like a date, for example ``2026-12-13``, goes into a
record in quotes as JSON text (``"2026-12-13"``). A text value that starts
with a quote goes in the same way, so a reader can tell the two apart. The
reason: the caller of the sign-in form chooses the username of a lock record,
and an admin chooses a setting value. On an audit index with dynamic mapping,
Elasticsearch date detection maps a new field as ``date`` when its first value
looks like a date, and the grid then refuses every later record with a name in
that field for the rest of that index (review of 2026-12-12). The logger
creates each new monthly index with date detection off, so this guard covers
an index that exists already, such as the index of the month of the deploy.

The records fail open. A failed audit write logs one WARNING, and the action
stands. The reason: the operator must be able to change ``audit_fail_closed``,
rotate the audit credential and repair the deployment while the audit trail
is down. A fail-closed record here would lock the operator out of the page
that repairs the fault. The write is not ``mutating``, so the logger itself
drops a failed grid write with its own WARNING, and this wrapper logs the
WARNING for any other failure.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request

from soc_ai.api.security import identify_caller
from soc_ai.audit.admin_record import (
    ACCOUNTS_AUDIT_SESSION,
    ANONYMOUS,
    SETTINGS_AUDIT_SESSION,
    Actor,
    actor_of,
    index_safe_text,
    log_admin_record,
)
from soc_ai.webui.deps import current_user

# The routes import these names from here. The request-free part lives in
# soc_ai.audit.admin_record, so the account commands of the CLI write the same
# records without the import of the route package.
__all__ = [
    "ACCOUNTS_AUDIT_SESSION",
    "ANONYMOUS",
    "SETTINGS_AUDIT_SESSION",
    "Actor",
    "actor_of",
    "index_safe_text",
    "request_actor",
    "write_admin_record",
]


async def request_actor(request: Request) -> Actor:
    """The actor of a request: the session user, else the token, else anonymous.

    With authentication on, the admin gate lets only a signed-in admin through.
    With authentication off, the gate lets every caller through, and the record
    then names the token or ``anonymous``.
    """
    user = await current_user(request)
    if user is not None:
        return actor_of(user)
    name = await identify_caller(request)
    return Actor(name=name, role="token" if name.startswith("token:") else "none")


async def write_admin_record(
    request: Request,
    session_id: str,
    kind: str,
    payload: dict[str, Any],
    *,
    actor: Actor,
) -> None:
    """Write one audit record for an account action or a setting change.

    Call it after the store write, with a payload that holds no secret. Get
    the *actor* before the store write. A token that revokes itself is not
    valid after the revoke, and a fault in the lookup after the write answers
    500 for a change that stands with no record. The record fails open: a
    failed write logs one WARNING, and the action stands. The module docstring
    states the reason.
    """
    audit = getattr(request.app.state, "audit", None)
    if audit is None:
        return
    await log_admin_record(audit, session_id, kind, payload, actor=actor)
