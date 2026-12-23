"""The story of a campaign in one short line. Pure.

The campaign page leads with "What happened": each stage that the campaign
reached, at its first proof, with the two machines of the investigation that
proves it (review 2, E2; ``frontend/src/lib/campaignStory.ts``). The row of a
campaign on Needs you read "The campaign has no decision." and told nothing of
the campaign. The row now states the first step of that story and, for a
campaign with more stages, the last step, in the words of the page. A last
step whose stage is lower than an earlier stage reads "first proof of" before
its name. For Access, the timeline of the page infers the earlier time from
the later stage (``ladder.held_by``). It infers no time for another stage.

Code writes the line from the structure of the campaign. The model writes no
part of it.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from soc_ai.campaigns.types import STAGES
from soc_ai.campaigns.words import stage_words


def _utc(at: datetime) -> datetime:
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def utc_stamp(at: datetime) -> str:
    """ "2026-12-21 08:47 UTC", as ``utcStamp`` of the console."""
    return f"{_utc(at):%Y-%m-%d %H:%M} UTC"


def _round(value: float) -> int:
    # Math.round of the console: a half rounds up.
    return int(value + 0.5)


def gap_words(start: datetime, end: datetime) -> str:
    """The gap between two steps, as ``gapWords`` of the console: "6 minutes later"."""
    seconds = (_utc(end) - _utc(start)).total_seconds()
    if seconds < 0:
        return utc_stamp(end)
    minutes = _round(seconds / 60)
    if minutes < 1:
        return "In the same minute"
    if minutes < 60:
        return f"{minutes} {'minute' if minutes == 1 else 'minutes'} later"
    hours = _round(minutes / 60)
    if hours < 24:
        return f"{hours} {'hour' if hours == 1 else 'hours'} later"
    return utc_stamp(end)


def _party_names(parties: Iterable[Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    for party in parties:
        name = (getattr(party, "name", None) or "").strip()
        addresses = tuple(getattr(party, "addresses", ()) or ())
        names[party.machine_key] = name or (str(addresses[0]) if addresses else party.machine_key)
    return names


def _ends(proof: Any, names: dict[str, str]) -> str:
    if proof is None:
        return ""
    source = (proof.source_key and names.get(proof.source_key)) or proof.source_address
    target = (proof.target_key and names.get(proof.target_key)) or proof.target_address
    if source and target:
        return f", from {source} to {target}"
    if source:
        return f", from {source}"
    if target:
        return f", on {target}"
    return ""


def story_line(ladder: Sequence[Any], members: Sequence[Any], parties: Sequence[Any]) -> str | None:
    """The first step of the story and, with more stages, the last step.

    ``ladder`` holds the stage steps (``stage``, ``reached``, ``first_at``,
    ``proof_run_id``), ``members`` the member views (``run_id``,
    ``source_key``, ``target_key``, ``source_address``, ``target_address``)
    and ``parties`` the party views (``machine_key``, ``name``,
    ``addresses``). None when the campaign reached no stage with a time.
    """
    reached = sorted(
        (
            step
            for step in ladder
            if step.reached and step.first_at is not None and stage_words(step.stage)
        ),
        key=lambda step: _utc(step.first_at),
    )
    if not reached:
        return None
    names = _party_names(parties)
    by_run = {member.run_id: member for member in members}

    def text(step: Any, when: str, late: bool = False) -> str:
        proof = by_run.get(step.proof_run_id) if step.proof_run_id else None
        proven = "first proof of " if late else ""
        return f"{when}: {proven}{stage_words(step.stage)}{_ends(proof, names)}."

    first = reached[0]
    line = text(first, utc_stamp(first.first_at))
    if len(reached) == 1:
        return line
    last = reached[-1]
    late = any(STAGES.index(s.stage) > STAGES.index(last.stage) for s in reached[:-1])
    return f"{line} {text(last, gap_words(first.first_at, last.first_at), late)}"
