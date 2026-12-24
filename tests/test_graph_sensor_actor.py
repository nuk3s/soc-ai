"""Review 2, A6: the graph named the sensor as the actor.

On a Suricata or Zeek alert, host.name names the sensor that wrote the
document. The graph labelled the source node and its note with that name:
"so-sensor-1 contacted 2 peers.", and on a true positive drew the sensor as
compromised. The source label is the host name only when the host name does
not name the shipper.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.api.webui._timeline import _entity_graph, _graph_scope

SRC = "10.20.10.24"
DST = "162.243.103.246"
ENRICH = {SRC: {"internal": True}, DST: {"internal": False}}


def _inv(kind: str = "suricata") -> Any:
    return SimpleNamespace(verdict="true_positive", src_ip=SRC, dest_ip=DST, kind=kind)


def _src_node(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    return next(n for n in nodes if n["id"] == SRC)


def test_a_suricata_alert_does_not_name_the_sensor_as_the_source() -> None:
    alert = {
        "source_ip": SRC,
        "destination_ip": DST,
        "host_name": "so-sensor-1",
        "event_dataset": "suricata.alert",
        "event_module": "suricata",
    }
    nodes, _edges, note = _entity_graph(alert, ENRICH, _inv())
    assert _src_node(nodes)["label"] == SRC
    assert note is not None
    assert note.startswith(f"{SRC} contacted")
    assert "so-sensor-1" not in note


def test_an_older_alert_with_no_dataset_reads_the_kind_of_the_investigation() -> None:
    alert = {"source_ip": SRC, "destination_ip": DST, "host_name": "so-sensor-1"}
    nodes, _edges, note = _entity_graph(alert, ENRICH, _inv("zeek"))
    assert _src_node(nodes)["label"] == SRC
    assert "so-sensor-1" not in (note or "")


def test_a_host_name_of_the_source_itself_stays() -> None:
    # NEGATIVE CONTROL: an endpoint document whose host.ip holds the source.
    alert = {
        "source_ip": SRC,
        "destination_ip": DST,
        "host_name": "ws-sales-04",
        "host_ip": [SRC],
        "event_dataset": "windows.sysmon_operational",
    }
    nodes, _edges, note = _entity_graph(alert, ENRICH, _inv("sysmon"))
    assert _src_node(nodes)["label"] == "ws-sales-04"
    assert (note or "").startswith("ws-sales-04 contacted")


def test_a_sensor_with_its_own_host_ip_is_no_source() -> None:
    alert = {
        "source_ip": SRC,
        "destination_ip": DST,
        "host_name": "so-sensor-1",
        "host_ip": ["10.20.0.5"],
    }
    nodes, _edges, _note = _entity_graph(alert, ENRICH, _inv("other"))
    assert _src_node(nodes)["label"] == SRC


def test_an_alert_with_no_sign_of_a_sensor_keeps_its_host_name() -> None:
    # NEGATIVE CONTROL: no dataset, no module, no host.ip and no sensor kind.
    alert = {"source_ip": SRC, "destination_ip": DST, "host_name": "ws-finance-07"}
    nodes, _edges, _note = _entity_graph(alert, ENRICH, _inv("other"))
    assert _src_node(nodes)["label"] == "ws-finance-07"


DOCUMENTATION = ["203.0.113.21", "198.51.100.42", "192.0.2.77"]


@pytest.mark.parametrize(
    ("address", "scope"),
    [
        *((address, "outbound") for address in DOCUMENTATION),
        ("8.8.8.8", "outbound"),
        ("172.16.4.9", "lateral"),
        ("100.64.0.9", "lateral"),
    ],
)
def test_an_address_with_no_enrichment_gets_its_side_in_the_demo(address: str, scope: str) -> None:
    """A documentation address is an external host of the sample data."""
    alert = {"source_ip": SRC, "destination_ip": address}
    assert _graph_scope(alert, {}, _inv(), sample_data=True) == scope
    # What enrichment says about the ranges of the network comes first.
    told = {address: {"internal": True}}
    assert _graph_scope(alert, told, _inv(), sample_data=True) == "lateral"


@pytest.mark.parametrize("address", DOCUMENTATION)
def test_a_deployment_keeps_the_side_of_a_documentation_address(address: str) -> None:
    """The rule of the sample data does not apply when the demo is off."""
    alert = {"source_ip": address, "destination_ip": SRC}
    assert _graph_scope(alert, {}, _inv()) == "lateral"
    assert _entity_graph(alert, {}, _inv())[0][0]["sub"] == "source · internal"
    assert _graph_scope(alert, {}, _inv(), sample_data=True) == "inbound"
    nodes, _edges, _note = _entity_graph(alert, {}, _inv(), sample_data=True)
    assert nodes[0]["sub"] == "source · external"
    # An external source of a true positive is not a compromised host.
    assert nodes[0]["kind"] == "host"
