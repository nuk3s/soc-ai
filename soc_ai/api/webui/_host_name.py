"""The machine of an address, as the names read, the alert list and the event list state it.

The model lives in this leaf module. ``routes_hosts`` imports ``routes_alerts``,
so the alert routes cannot import it from there.
"""

from __future__ import annotations

from pydantic import BaseModel


class HostNameOut(BaseModel):
    """The name and the role of the machine that holds one address."""

    key: str
    name: str | None = None
    # The role slug. A role the resolver withheld as a guess carries
    # ``roleGuess`` True, and the console marks it as a guess.
    role: str | None = None
    roleGuess: bool = False
