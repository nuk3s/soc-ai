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

from soc_ai.api.webui._timeline import _entity_graph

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
