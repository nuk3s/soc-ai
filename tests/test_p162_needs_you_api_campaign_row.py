"""The machines of a campaign row in Needs you: the order of the title, and the direction.

The title reads "ws-1 against srv-1". The row showed srv-1 first and no arrow (dogfood of
1.6.3, NY-19). The data is synthetic.
"""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from typing import Any

from soc_ai.api.webui.needs_you_facts import NeedsYouMachineOut
from soc_ai.api.webui.routes_meta import _campaign_items, _campaign_machines
from soc_ai.campaigns.service import CampaignRow, PartyBrief

AT = datetime(2026, 12, 20, 12, 0)


def _parties(*names: str) -> tuple[PartyBrief, ...]:
    return tuple(PartyBrief(machine_key=f"agent:{n}", name=n) for n in names)


def _row(actors: tuple[PartyBrief, ...], targets: tuple[PartyBrief, ...], more: int = 0) -> Any:
    return CampaignRow(
        id=1,
        title="a campaign",
        status="active",
        stage="access",
        actors=actors,
        targets=targets,
        targets_more=more,
        first_event=AT,
        last_event=AT,
        members=2,
    )


def _shown(row: Any) -> tuple[list[str | None], int, bool]:
    (item,) = _campaign_items([row])
    return [m.name for m in item.machines or []], item.machinesMore, item.machinesDirected


def test_the_actor_comes_first_and_the_row_shows_the_direction() -> None:
    assert _shown(_row(_parties("ws-1"), _parties("srv-1"))) == (["ws-1", "srv-1"], 0, True)


def test_a_party_with_an_address_only_has_a_direction_too() -> None:
    actor = (PartyBrief(machine_key="ip:192.0.2.10", address="192.0.2.10"),)
    (item,) = _campaign_items([_row(actor, _parties("srv-1"))])
    assert item.machines is not None
    assert (item.machines[0].address, item.machines[1].name) == ("192.0.2.10", "srv-1")
    assert item.machinesDirected is True


def test_two_targets_have_no_direction() -> None:
    row = _row(_parties("ws-1"), _parties("srv-1", "srv-2"))
    assert _shown(row) == (["ws-1", "srv-1", "srv-2"], 0, False)


def test_two_actors_have_no_direction() -> None:
    row = _row(_parties("ws-1", "ws-2"), _parties("srv-1"))
    assert _shown(row) == (["ws-1", "ws-2", "srv-1"], 0, False)


def test_targets_past_the_list_have_no_direction() -> None:
    assert _shown(_row(_parties("ws-1"), _parties("srv-1"), more=2)) == (
        ["ws-1", "srv-1"],
        2,
        False,
    )


def test_a_target_with_no_name_and_no_address_gives_no_direction() -> None:
    row = _row(_parties("ws-1"), (PartyBrief(machine_key="agent:x"),))
    assert _shown(row) == (["ws-1"], 0, False)


def test_a_hidden_second_target_gives_no_direction() -> None:
    """Two targets, one with no name and no address: the row names two machines, not a pair."""
    row = _row(_parties("ws-1"), (*_parties("srv-1"), PartyBrief(machine_key="agent:x")))
    assert _shown(row) == (["ws-1", "srv-1"], 0, False)


def test_the_first_target_keeps_a_place_beside_many_actors() -> None:
    row = _row(_parties("ws-1", "ws-2", "ws-3", "ws-4"), _parties("srv-1", "srv-2"))
    assert _shown(row) == (["ws-1", "ws-2", "srv-1"], 3, False)


def test_the_machines_of_the_new_investigations_stay_first() -> None:
    row = _row(_parties("ws-1", "ws-2", "ws-3", "ws-4"), _parties("srv-1", "srv-2"))
    since = SimpleNamespace(actors=_parties("ws-4"), targets=_parties("srv-2"))
    machines, more, directed = _campaign_machines(row, since)
    assert machines is not None
    assert [m.name for m in machines] == ["ws-4", "srv-2", "ws-1"]
    assert (more, directed) == (3, False)


def test_three_new_actors_keep_their_places() -> None:
    """The place for a target never hides a machine that acted again."""
    row = _row(_parties("ws-1", "ws-2", "ws-3", "ws-4"), _parties("srv-1"))
    since = SimpleNamespace(actors=_parties("ws-2", "ws-3", "ws-4"), targets=())
    machines, more, _ = _campaign_machines(row, since)
    assert machines == [
        NeedsYouMachineOut(name=n, machineKey=f"agent:{n}") for n in ("ws-2", "ws-3", "ws-4")
    ]
    assert more == 2
