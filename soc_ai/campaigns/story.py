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
from types import SimpleNamespace
from typing import Any

from soc_ai.campaigns.types import STAGES
from soc_ai.campaigns.words import sides, stage_words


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


def _machines(proof: Any, names: dict[str, str]) -> tuple[str | None, str | None]:
    """The two ends of the investigation that proves a stage, by name or address."""
    if proof is None:
        return None, None
    return (
        (proof.source_key and names.get(proof.source_key)) or proof.source_address,
        (proof.target_key and names.get(proof.target_key)) or proof.target_address,
    )


def _ends(proof: Any, names: dict[str, str]) -> str:
    source, target = _machines(proof, names)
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


# What the machines did at each stage. The words follow the stages of the
# report (``TriageReport.stage``).
_STAGE_FACTS = {
    "reconnaissance": "{source} probed {target}.",
    "attempt": "{source} attacked {target}, and no record shows that the attack worked.",
    "access": "{source} got access to {target}.",
    "action": "{source} ran a command, or read or wrote a file, on {target}.",
    "movement": "{source}, a target of the attack, acted against {target}.",
}


def stage_proof(view: Any) -> Any | None:
    """The member of ``view`` that proves the stage that the campaign reached, or None."""
    run_id = next((s.proof_run_id for s in view.ladder if s.stage == view.stage), None)
    return next((m for m in view.members if m.run_id == run_id), None) if run_id else None


def machine_names(view: Any, member: Any) -> tuple[str, ...]:
    """The names and the addresses of the two ends of one member of the campaign."""
    if member is None:
        return ()
    found = (*_machines(member, _party_names(view.parties)), member.source_address)
    return tuple(dict.fromkeys(value for value in (*found, member.target_address) if value))


def proof_machines(view: Any) -> tuple[str, ...]:
    """The names and the addresses of the two ends of the proof of the stage."""
    return machine_names(view, stage_proof(view))


def _unnamed(party: Any) -> Any:
    """``party`` with no name, so its first address stands for it."""
    return SimpleNamespace(
        machine_key=party.machine_key,
        name=None,
        addresses=party.addresses,
        role=party.role,
        beyond=party.beyond,
    )


def stage_fact(view: Any, limit: int) -> str | None:
    """What the machines did at the stage that the campaign reached, or None for no stage.

    ``view`` is the campaign with its ``stage``, ``ladder``, ``members`` and
    ``parties``. The machines are those of the investigation that proves the
    stage. With no such investigation, they are the parties of the campaign.

    The text has at most ``limit`` characters. When the names of the machines
    are too long for it, their addresses stand, and no name is cut. When the
    addresses are too long too, the text names no machine: line 1 of the row does.
    """
    fact = _STAGE_FACTS.get(view.stage or "")
    if fact is None:
        return None
    proof = stage_proof(view)
    for names, parties in (
        (_party_names(view.parties), view.parties),
        ({}, [_unnamed(party) for party in view.parties]),
    ):
        source, target = _machines(proof, names)
        if not (source and target):
            actors, targets = sides(parties)
            source, target = source or actors, target or targets
        text = fact.format(source=source, target=target)
        if len(text) <= limit:
            return text
    return fact.format(source="The source", target="the target")
