"""A peer of a host carries the machine key (lab round 2026-11-22, WI4).

``HostPeerOut`` had an address and a name and no machine key. Each peer link
of the host page opened ``/entity/<address>`` and then redirected. The peer now
carries the key of the machine that holds the address, when the Hosts data
holds it, and the console links an internal machine straight to its page. The
negative control: an address that no machine holds carries no key.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.test_analytic_hits_console import _machine
from tests.test_dossier_api import _ACTIVITY_IP, _client, _grid_responder


@pytest.fixture
def activity_client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos, es_search=_grid_responder())


def test_a_peer_that_a_machine_holds_carries_the_machine_key(
    activity_client: TestClient,
) -> None:
    _machine(activity_client, "mainsrv", ["192.168.10.40", "192.168.10.41"])
    body = activity_client.get(
        f"/api/v1/dossiers/{_ACTIVITY_IP}/activity", params={"range": "24h"}
    ).json()
    peers = {p["ip"]: p for p in body["peers"]}
    assert peers["192.168.10.40"]["machine_key"] == "agent:mainsrv"
    # NEGATIVE CONTROL. No machine holds this address.
    assert peers["192.168.20.226"]["machine_key"] is None
