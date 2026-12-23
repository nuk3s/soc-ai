"""The audit record of an account action or a setting change, with no request.

:mod:`soc_ai.api.webui._admin_audit` writes these records for the routes, and
the account commands of the CLI write the same records. This module holds the
part that needs no FastAPI request, so the CLI can import it without the
route package. That import takes about 3 s, and this one takes a tenth.

The docstring of :mod:`soc_ai.api.webui._admin_audit` states what each record
holds, why a date-shaped text goes in as JSON text, and why the records fail
open.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from soc_ai.store.models import User

_LOGGER = logging.getLogger(__name__)

# The audit session ids. An account record and a setting record each get
# their own, so a search for one session finds one class of action.
ACCOUNTS_AUDIT_SESSION = "accounts"
SETTINGS_AUDIT_SESSION = "settings"

# The start of every text that Elasticsearch date detection can read as a date.
# The default dynamic date formats (strict_date_optional_time and yyyy/MM/dd)
# begin with a year of 4 digits, with an optional sign, followed by "-", "/"
# or "T". Measured on a real 8.17.4 grid on 2026-12-12: "2026-12", "-2026-12-13",
# "2026T10" and "2026/12/13" map a new field as date, and a bare number such as
# "4096" does not; this pattern does not match a bare number. Wider than the
# grid on purpose: a false match costs two quote characters, and a miss costs a
# day of records.
_DATE_SHAPED = re.compile(r"\s*[+-]?\d{4,}[-/Tt]")


def index_safe_text(value: str) -> str:
    """*value*, or *value* as JSON text when it starts like a date or a quote.

    The docstring of :mod:`soc_ai.api.webui._admin_audit` states the reason.
    A value in quotes decodes back with ``json.loads``.
    """
    if value.startswith('"') or _DATE_SHAPED.match(value):
        return json.dumps(value, ensure_ascii=False)
    return value


# The most characters of one text value that a record holds. A setting value
# has no length bound, and a ``flattened`` field refuses a term above 32766
# bytes: the grid then refuses the whole record, and the fail-open path drops
# it while the change stands. 2000 characters stay below that limit also in
# the worst case of UTF-8 and JSON quoting.
_TEXT_LIMIT = 2000


def _index_safe(payload: dict[str, Any]) -> dict[str, Any]:
    """The payload with each text value cut and passed through :func:`index_safe_text`.

    A text longer than :data:`_TEXT_LIMIT` is cut to that length, and the
    record holds its full length in ``<field>_length``.
    """
    out: dict[str, Any] = {}
    for key, value in payload.items():
        if not isinstance(value, str):
            out[key] = value
            continue
        if len(value) > _TEXT_LIMIT:
            out[f"{key}_length"] = len(value)
        out[key] = index_safe_text(value[:_TEXT_LIMIT])
    return out


@dataclass(frozen=True)
class Actor:
    """The caller of an audited action: a username and a role."""

    name: str
    role: str


# The caller of the sign-in form. That caller has no account yet.
ANONYMOUS = Actor(name="anonymous", role="none")

# The role of an account command of the CLI. The name of such an actor is
# "cli:" and the user of the shell, for example "cli:root", so a record of the
# host tells apart from a record of the console, where the name is a username
# and the role is the role of that account.
CLI_ROLE = "cli"


def actor_of(user: User) -> Actor:
    """The actor for a signed-in user."""
    return Actor(name=user.username, role=user.role)


def cli_actor(shell_user: str) -> Actor:
    """The actor of an account command of the CLI, run by *shell_user*."""
    shell_user = shell_user.strip()
    return Actor(name=f"cli:{shell_user}" if shell_user else "cli", role=CLI_ROLE)


async def log_admin_record(
    audit: Any,
    session_id: str,
    kind: str,
    payload: dict[str, Any],
    *,
    actor: Actor,
) -> None:
    """Write one account or setting record to *audit*, the audit logger.

    Call it after the store write, with a payload that holds no secret. The
    record fails open: a failed write logs one WARNING, and the action stands.
    The write is not ``mutating``, so the logger drops a failed grid write
    with its own WARNING, and this function logs the WARNING for any other
    failure.
    """
    record = _index_safe({"actor": actor.name, "actor_role": actor.role, **payload})
    try:
        await audit.log_kind(session_id, kind, record, user=index_safe_text(actor.name))
    except Exception:
        _LOGGER.warning(
            "The audit record %s did not reach the audit trail. The change stands.",
            kind,
            exc_info=True,
        )
