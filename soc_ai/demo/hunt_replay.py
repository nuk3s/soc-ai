"""Demo hunt-start selection — pick the canned hunt the demo answers with.

In demo mode ``POST /api/v1/hunts/chat`` neither runs nor replays a hunt: the
egress guard blocks the model, and persisting a fresh Hunt row (plus a background
task) per anonymous POST would let a visitor grow the store without bound —
finding ``demo-readonly-contract-violated-by-hunt-start``. Instead the route
returns the id of a SEEDED canned hunt: already a complete store row
(``seed_fixtures`` at startup) carrying its narrative + timeline + report, so the
SPA polls ``GET /api/v1/hunts/{id}`` and renders a finished hunt. The return is a
read — the hunt-side mirror of ``routes_chat._demo_thread``. This module owns the
selection of that canned hunt.
"""

from __future__ import annotations

import re
from typing import Any, cast

# The hint for a hunt with no sample, in the interactive demo. The New hunt panel, each
# "Hunt this entity" button and "Hunt again" on the page of a hunt show it. The page of a hunt
# has no New hunt button, so the hint names the page that has one. That page is Hunts, and
# each of its tabs has the button.
DEMO_NO_HUNT_HINT = (
    "The demo has no sample hunt for this. Open the Hunts page and press New hunt to see the "
    "questions that have a sample hunt. A live deployment starts the hunt."
)
# The hunts that answer a question of a person or of a schedule. The objective of
# another hunt names a lead or a campaign, so it is no question.
_QUESTION_KINDS = frozenset({"chat", "scheduled"})
_SPACE = re.compile(r"\s+")


def pick_canned_hunt(fixtures: dict[str, Any] | None) -> dict[str, Any] | None:
    """The first seeded hunt whose events include a ``hunt_report`` — the hunt the
    demo hunt-start answers with.

    *fixtures* is the cached fixture document (``app.state.demo_fixtures``) —
    ``None`` when the fixture file was missing/invalid at startup (fail-soft
    boot). A ``hunt_report`` event is REQUIRED, not merely any event: only a hunt
    that carries a report was seeded as a complete row worth showing; a
    report-less row renders as an empty/errored hunt.
    """
    for hunt in (fixtures or {}).get("hunts") or []:
        if not isinstance(hunt, dict):
            continue
        events = hunt.get("events") or []
        if any(isinstance(e, dict) and e.get("kind") == "hunt_report" for e in events):
            return cast("dict[str, Any]", hunt)
    return None


def recorded_questions(fixtures: dict[str, Any] | None) -> dict[str, str]:
    """The hunt questions of the interactive demo: the objective, then the id of its hunt.

    The console lists the ones of the kind ``chat``.
    """
    found: dict[str, str] = {}
    for hunt in (fixtures or {}).get("hunts") or []:
        if hunt.get("kind") in _QUESTION_KINDS and hunt.get("status") == "complete":
            found.setdefault(str(hunt["objective"]), str(hunt["id"]))
    return found


def recorded_hunt_for(fixtures: dict[str, Any] | None, objective: str) -> str | None:
    """The id of the recorded hunt of this question, or None. Spaces and case do not count."""

    def norm(text: str) -> str:
        return _SPACE.sub(" ", text).strip().casefold()

    asked = norm(objective)
    return next(
        (hid for text, hid in recorded_questions(fixtures).items() if norm(text) == asked), None
    )
