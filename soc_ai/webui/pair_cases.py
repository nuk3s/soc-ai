"""The cases of other alerts with the same rule on the same machines.

An escalate opens a case for one alert. The next alert of the same rule on the
same two machines then offered "Escalate to case" and named no case, so a
second case for one activity was easy to open (panel 1.6.2, M8, pilot item 8).
The scope of the escalate and the page now name the earlier case. It is
information and no block: the analyst decides whether the activity is the same.

The link comes from two tables of soc-ai. An investigation holds the rule and
the machines of its alert, and the escalation ledger holds the case of an
alert. A case that a person opened in the Security Onion console, and an alert
with no investigation, are in neither.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import AlertEscalation, Investigation

_LOGGER = logging.getLogger(__name__)

# An older case says little about the alert of today.
PAIR_CASE_DAYS = 30
# The newest cases that one answer names.
PAIR_CASE_LIMIT = 3


async def cases_of_pair(db_sessionmaker: Any, inv_id: str) -> list[str]:
    """The cases of other alerts with the rule and the machines of ``inv_id``.

    The newest case comes first. The pair is the key of the verdict
    inheritance (:func:`soc_ai.store.investigations.pair_key`): the source and
    the target in their order, and the machine of a detection with no flow. A
    promotion has no alert, so it has no pair and gives none. Best-effort: a
    failed read gives an empty list, and the escalate stays usable.
    """
    try:
        return await _read(db_sessionmaker, inv_id)
    except Exception:
        _LOGGER.warning("pair cases: the store could not be read", exc_info=True)
        return []


async def _read(db_sessionmaker: Any, inv_id: str) -> list[str]:
    async with db_sessionmaker() as db:
        own = (
            await db.execute(
                select(
                    Investigation.alert_es_id,
                    Investigation.kind,
                    Investigation.rule_name,
                    Investigation.src_ip,
                    Investigation.dest_ip,
                    Investigation.host_name,
                    Investigation.subject_json,
                ).where(Investigation.id == inv_id)
            )
        ).first()
        if own is None or inv_svc.is_promoted(own) or not own.rule_name:
            return []
        key = inv_svc.pair_key(own.rule_name, own.src_ip, own.dest_ip, own.host_name)
        if not inv_svc.names_a_subject(key):
            return []
        _rule, src, dest, host = key
        since = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=PAIR_CASE_DAYS)
        matches = [
            Investigation.rule_name == own.rule_name,
            func.coalesce(Investigation.src_ip, "") == src,
            func.coalesce(Investigation.dest_ip, "") == dest,
        ]
        if host:
            matches.append(Investigation.host_name == host)
        newest = func.max(AlertEscalation.created_at)
        rows = await db.scalars(
            select(AlertEscalation.case_id)
            .join(Investigation, Investigation.alert_es_id == AlertEscalation.alert_id)
            .where(
                *matches,
                Investigation.kind.not_in(inv_svc.PROMOTED_KINDS),
                inv_svc.not_hunt_subject(),
                AlertEscalation.alert_id != own.alert_es_id,
                AlertEscalation.case_id.is_not(None),
                AlertEscalation.created_at >= since,
            )
            .group_by(AlertEscalation.case_id)
            .order_by(newest.desc())
            .limit(PAIR_CASE_LIMIT)
        )
        return [case_id for case_id in rows if case_id]
