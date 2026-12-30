"""The title and the bottom line of a campaign. Pure.

Code writes both from the structure of the campaign: the actors, the targets,
the period and the stage. The model writes neither.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from soc_ai.campaigns.types import ROLE_ACTOR, ROLE_TARGET, CampaignDraft, Party

# The stage in the words that a person reads. The console uses the same words
# (STAGE_LABEL in frontend/src/lib/campaignWords.ts). Every backend text that
# names a stage goes through stage_words or stage_sentence, never the raw value.
STAGE_WORDS: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "attempt": "Attempt",
    "access": "Access",
    "action": "Action on the target",
    "movement": "Movement beyond the target",
}

# An attempt whose result soc-ai does not know. "Stage reached: Attempt." alone
# reads as an attack that failed (tester panel 1.6.2, F8).
RESULT_NOT_KNOWN = "soc-ai does not know if the attack worked."

# The most names that one sentence lists. More read as a count.
MAX_NAMES = 3


def stage_words(stage: str | None) -> str | None:
    """The words of a stage, or None for no stage or a value off the ladder."""
    return STAGE_WORDS.get(stage or "")


def stage_sentence(stage: str | None) -> str:
    """``Stage reached: Access.``, or ``No stage is proven.``"""
    words = stage_words(stage)
    return f"Stage reached: {words}." if words else "No stage is proven."


def party_name(party: Party) -> str:
    """The name of a party: its name, else its first address, else its machine key."""
    if party.name:
        return party.name
    if party.addresses:
        return party.addresses[0]
    return party.machine_key


def _join(names: Sequence[str]) -> str:
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _group(parties: Sequence[Party], noun: str) -> str:
    """The names of a group of parties, or a count with the noun."""
    if len(parties) > MAX_NAMES:
        return f"{len(parties)} {noun}"
    return _join([party_name(p) for p in parties])


def sides(parties: Sequence[Party]) -> tuple[str, str]:
    """The actors and the targets of a campaign, each as the words of one group."""
    actors = [p for p in parties if p.role == ROLE_ACTOR]
    targets = [p for p in parties if p.role == ROLE_TARGET and not p.beyond]
    if not targets:
        targets = [p for p in parties if p.role == ROLE_TARGET]
    return (_group(actors, "actors") or "An unknown source", _group(targets, "hosts") or "a host")


def title(draft: CampaignDraft) -> str:
    """``<actors> against <targets>``."""
    actors, targets = sides(draft.parties)
    return f"{actors} against {targets}"


def period(first: datetime, last: datetime) -> str:
    """``on 2026-11-18`` or ``from 2026-10-24 to 2026-11-18``."""
    a, b = first.date().isoformat(), last.date().isoformat()
    return f"on {a}" if a == b else f"from {a} to {b}"


def _result_not_known(draft: CampaignDraft) -> bool:
    """True for a campaign at the stage attempt when the result of an attempt is unknown.

    A stated success that the impact guard lowered to ``attempted`` counts too:
    the report cites no record that proves it, so the result stays unknown.
    A higher stage has its own proof, so the sentence is for ``attempt`` only.
    """
    return draft.stage == "attempt" and any(
        m.stage == "attempt" and (m.run.impact == "unknown" or m.run.impact_lowered)
        for m in draft.members
    )


#: The last sentence of the bottom line of a campaign with no investigation
#: beyond the target. soc-ai counts the investigations that prove a movement.
#: No search looked for more, so the sentence states no absence (dogfood of
#: 1.6.2, WK-32, decision D-14). The stage ladder says "Not proven".
NO_PROOF_BEYOND = "soc-ai has no proof of activity beyond the target."
#: The sentence of a release up to 1.6.3. A stored bottom line can hold it.
_OLD_NO_ACTIVITY = "No activity beyond the target."


def bottom_line(draft: CampaignDraft) -> str:
    """The bottom line: who acted on what and when, the stage, and the movement.

    The movement stays the last sentence: the console matches it at the end
    (shownBottomLine in frontend/src/lib/campaignWords.ts).
    """
    actors, targets = sides(draft.parties)
    period_words = period(draft.first_event, draft.last_event)
    stage = stage_sentence(draft.stage)
    if _result_not_known(draft):
        stage = f"{stage} {RESULT_NOT_KNOWN}"
    beyond = draft.beyond_runs
    if beyond == 0:
        moved = NO_PROOF_BEYOND
    else:
        noun = "investigation" if beyond == 1 else "investigations"
        moved = f"Activity beyond the target: {beyond} {noun}."
    return f"{actors} acted against {targets} {period_words}. {stage} {moved}"


def with_present_words(line: str) -> str:
    """The stored bottom line with the last sentence of this release.

    A rebuild writes the new sentence. A campaign that no rebuild touches, for
    example a withdrawn one, keeps the old text in the store. Only the end of
    the line is replaced, because the engine writes that sentence last.
    """
    if not line.endswith(_OLD_NO_ACTIVITY):
        return line
    return line.removesuffix(_OLD_NO_ACTIVITY) + NO_PROOF_BEYOND


def with_close(line: str, false_positive_at: datetime | None, who: str = "The analyst") -> str:
    """The bottom line with the close as a false positive first, at that time.

    ``who`` is the person who closed the campaign (``service.decider_words``).

    The close changes no verdict of an investigation, so the story after it
    stays as soc-ai reported it. With None the line stays as it is. Apply it
    after :func:`with_last_activity`: the close sentence holds a date, and
    that function replaces the first period that it finds.
    """
    if false_positive_at is None:
        return line
    day = false_positive_at.date().isoformat()
    return f"{who} closed this campaign as a false positive on {day}. soc-ai reported: {line}"


def with_last_activity(
    line: str, first_event: datetime, last_event: datetime, last_alert_at: datetime | None
) -> str:
    """The stored bottom line with its period to the last activity of the campaign.

    The rebuild writes the period to the last investigation event. A later
    alert event of a confirmed rule between the machines extends it. A line
    that holds no such period stays as it is.
    """
    if last_alert_at is None or last_alert_at <= last_event:
        return line
    old, new = period(first_event, last_event), period(first_event, last_alert_at)
    if old == new:
        return line
    return line.replace(f" {old}. ", f" {new}. ", 1)
