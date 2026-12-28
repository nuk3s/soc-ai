"""The answers of the chat cards (visual dogfood of 1.6.2, lane chat-acks).

* HHC-26: the card of an acknowledge by id names the rule, the host and the
  verdict of each alert. It read only a document id, and it offered a press
  for an id that the grid does not hold.
* HHC-51: the refusal of the audit trail speaks no term of the mechanism.
* HHC-25: a card that is not bulk states who pressed it and when.
* obs-4: a press on a replaced card says that a newer card replaced it.

The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.config import Settings
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import ActionProposal, Investigation
from sqlalchemy import update

from tests.chat_action_helpers import (
    ORIGIN,
    action_call,
    app_client,
    audit,
    card,
    confirm,
    proposal,
    rows,
    run,
    seed,
    turn,
)

RULE = "ET MALWARE Quasar RAT CnC Checkin"
ALERT = "AckCardAlert00000001"
OTHER = "AckCardAlert00000002"
UNKNOWN = "NoSuchAlertId00000001"
WARNING = "This writes to Security Onion. No undo exists."


def _source(**extra: Any) -> dict[str, Any]:
    return {
        "@timestamp": "2026-12-18T10:00:00.000Z",
        "event": {"dataset": "suricata.alert", "severity_label": "medium"},
        "rule": {"name": RULE},
        "source": {"ip": "10.20.10.33"},
        "destination": {"ip": "203.0.113.21"},
        **extra,
    }


class Grid:
    """A grid that holds some alerts by id. ``down`` makes each read fail."""

    def __init__(self, **docs: dict[str, Any]) -> None:
        self.docs = docs
        self.down = False
        self.calls: list[dict[str, Any]] = []

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> EsSearchResult:
        self.calls.append({"query": query, **kwargs})
        if self.down:
            raise ConnectionError("the grid does not answer")
        text = str(query)
        hits = [{"_id": i, "_source": s} for i, s in self.docs.items() if i in text]
        return EsSearchResult(total=len(hits), took_ms=1, hits=hits)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _grid(client: TestClient, **docs: dict[str, Any]) -> Grid:
    grid = Grid(**docs)
    client.app.state.elastic = grid  # type: ignore[attr-defined]
    return grid


def _judged(client: TestClient, alert_id: str, verdict: str, **values: Any) -> None:
    async def work(maker: Any) -> None:
        async with maker() as db:
            inv = await inv_svc.create(db, alert_es_id=alert_id, started_by="seed", rule_name=RULE)
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(status="complete", verdict=verdict, **values)
            )
            await db.commit()

    run(client, work)


def _ack(*ids: str) -> dict[str, Any]:
    return action_call("alerts.acknowledge_events", {"alert_ids": list(ids)})


def _view(client: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    found: dict[str, Any] = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return found


# ── HHC-26 ────────────────────────────────────────────────────────────────────


def test_the_acknowledge_card_names_the_rule_the_host_and_the_verdict(client: TestClient) -> None:
    grid = _grid(client, **{ALERT: _source()})
    _judged(client, ALERT, "true_positive")
    view = _view(client, card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT)))
    assert view["label"] == "Acknowledge 1 alert"
    [sample] = view["sample"]
    assert sample["title"] == f"{RULE}: host 10.20.10.33, verdict true positive"
    assert (sample["id"], sample["eventAt"]) == (ALERT, "2026-12-18T10:00:00.000Z")
    assert view["warning"] == f"{WARNING} 1 alert has the verdict true positive."
    # A part of an answer could hide an alert, so the read asks for all of it.
    assert grid.calls and all(c["require_complete"] is True for c in grid.calls)


def test_the_warning_counts_the_true_positives_and_the_high_alerts(client: TestClient) -> None:
    high = _source(
        event={"dataset": "sigma.alert", "severity_label": "high"}, host={"name": "ws-13"}
    )
    _grid(client, **{ALERT: high, OTHER: high})
    _judged(client, ALERT, "true_positive")
    _judged(client, OTHER, "true_positive")
    question = f"Acknowledge the alerts {ALERT} and {OTHER}"
    view = _view(client, card(client, question, _ack(ALERT, OTHER)))
    assert view["label"] == "Acknowledge 2 alerts"
    assert view["sample"][0]["title"] == f"{RULE}: host ws-13, verdict true positive"
    assert view["warning"] == (
        f"{WARNING} 2 alerts have the verdict true positive. 2 alerts are high or critical."
    )
    assert view["highAlerts"] == 2


def test_control_a_false_positive_adds_no_warning(client: TestClient) -> None:
    _grid(client, **{ALERT: _source(), OTHER: _source()})
    _judged(client, ALERT, "false_positive")
    question = f"Acknowledge the alerts {ALERT} and {OTHER}"
    view = _view(client, card(client, question, _ack(ALERT, OTHER)))
    assert [s["title"] for s in view["sample"]] == [
        f"{RULE}: host 10.20.10.33, verdict false positive",
        f"{RULE}: host 10.20.10.33, no verdict",
    ]
    assert view["warning"] == WARNING


def test_the_verdict_of_a_person_stands_over_a_later_investigation(client: TestClient) -> None:
    _grid(client, **{ALERT: _source()})
    resolution = {
        "resolved_via": "manual",
        "resolved_by": "dana",
        "resolved_at": "2026-12-18T11:00:00+00:00",
    }
    _judged(client, ALERT, "true_positive", report={"resolution": resolution})
    _judged(client, ALERT, "false_positive")
    view = _view(client, card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT)))
    assert view["sample"][0]["title"].endswith("verdict true positive")


FLOW = {"src_ip": "10.20.10.33", "dest_ip": "203.0.113.21"}


def test_an_alert_takes_the_verdict_of_its_rule_and_flow(client: TestClient) -> None:
    """Alerts shows this verdict on the row, and the card said "no verdict"."""
    _grid(client, **{ALERT: _source(), OTHER: _source()})
    _judged(client, ALERT, "true_positive", **FLOW)
    view = _view(client, card(client, f"Acknowledge the alert {OTHER}", _ack(OTHER)))
    assert view["sample"][0]["title"] == f"{RULE}: host 10.20.10.33, verdict true positive"
    assert view["warning"] == f"{WARNING} 1 alert has the verdict true positive."
    # The Alerts page and the card state one verdict for one alert.
    question = f"Acknowledge the alerts {ALERT} and {OTHER}"
    view = _view(client, card(client, question, _ack(ALERT, OTHER)))
    assert view["warning"] == f"{WARNING} 2 alerts have the verdict true positive."


def test_a_host_alert_takes_the_verdict_of_its_rule_and_machine(client: TestClient) -> None:
    def host(name: str) -> dict[str, Any]:
        event = {"dataset": "sigma.alert", "severity_label": "medium"}
        return _source(event=event, host={"name": name}, source={}, destination={})

    _grid(client, **{ALERT: host("ws-13"), OTHER: host("ws-14")})
    _judged(client, "AckCardAlert00000009", "true_positive", host_name="ws-13")
    question = f"Acknowledge the alerts {ALERT} and {OTHER}"
    view = _view(client, card(client, question, _ack(ALERT, OTHER)))
    assert [s["title"] for s in view["sample"]] == [
        f"{RULE}: host ws-13, verdict true positive",
        f"{RULE}: host ws-14, no verdict",
    ]
    assert view["warning"] == f"{WARNING} 1 alert has the verdict true positive."


def test_the_own_verdict_of_an_alert_stands_over_its_flow(client: TestClient) -> None:
    _grid(client, **{ALERT: _source(), OTHER: _source()})
    _judged(client, OTHER, "false_positive", **FLOW)
    _judged(client, ALERT, "true_positive", **FLOW)
    view = _view(client, card(client, f"Acknowledge the alert {OTHER}", _ack(OTHER)))
    assert view["sample"][0]["title"].endswith("verdict false positive")
    assert view["warning"] == WARNING


@pytest.mark.parametrize(
    "values",
    [
        {**FLOW, "dest_ip": "203.0.113.22"},
        {**FLOW, "rule_name": "ET SCAN Another Rule"},
        # Older than webui_inherit_window_days, so Alerts shows no verdict.
        {**FLOW, "created_at": datetime.now(UTC).replace(tzinfo=None) - timedelta(days=30)},
    ],
    ids=["another flow", "another rule", "an old verdict"],
)
def test_control_another_subject_lends_no_verdict(
    client: TestClient, values: dict[str, Any]
) -> None:
    _grid(client, **{OTHER: _source()})
    _judged(client, ALERT, "true_positive", **values)
    view = _view(client, card(client, f"Acknowledge the alert {OTHER}", _ack(OTHER)))
    assert view["sample"][0]["title"] == f"{RULE}: host 10.20.10.33, no verdict"
    assert view["warning"] == WARNING


class Inner:
    """The replays of the press. Each one answers as the acknowledge route does."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    async def __call__(self, app: Any, caller: Any, method: str, path: str, **kwargs: Any) -> Any:
        self.calls.append((path, kwargs.get("json")))
        return 200, {"acked": len(kwargs["json"]["es_ids"]), "failed": 0}


@pytest.fixture
def inner(monkeypatch: pytest.MonkeyPatch) -> Inner:
    found = Inner()
    monkeypatch.setattr("soc_ai.api.webui.routes_chat_actions.call_route", found)
    return found


NEWER = "The verdict of 1 alert is newer than this card. Ask again."
BECAME = "1 alert has the verdict true positive now. soc-ai changed nothing. Ask again."


@pytest.mark.parametrize("own", [True, False], ids=["own verdict", "verdict of the flow"])
def test_an_open_card_whose_alert_becomes_a_true_positive_takes_no_press(
    client: TestClient, inner: Inner, own: bool
) -> None:
    """The card kept "no verdict", and the press closed the alert with no undo."""
    grid = _grid(client, **{ALERT: _source()})
    ref = card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT))
    assert _view(client, ref)["sample"][0]["title"].endswith("no verdict")
    _judged(client, ALERT if own else OTHER, "true_positive", **FLOW)
    # The verdicts come from the store, so a grid that is down hides none.
    grid.down = True
    for _ in range(2):
        res = confirm(client, ref, 1)
        assert res.status_code == 409, res.text
        assert res.json()["detail"] == {"reason": "verdict_changed", "hint": BECAME}
        view = _view(client, ref)
        assert view["state"] == "open"
        assert view["sample"][0]["title"] == f"{RULE}: host 10.20.10.33, verdict true positive"
        assert view["warning"] == f"{WARNING} 1 alert has the verdict true positive. {NEWER}"
    assert inner.calls == []


def test_a_new_true_positive_beyond_the_sample_takes_no_press(
    client: TestClient, inner: Inner
) -> None:
    """The card names five alerts. One alert stops being a true positive, and the last becomes one.

    The count stays 1, so a comparison of the counts sees no change.
    """
    ids = [f"AckCardAlert0000001{n}" for n in range(7)]
    _grid(client, **{i: _source(source={"ip": f"10.20.10.4{n}"}) for n, i in enumerate(ids)})
    _judged(client, ids[0], "true_positive")
    ref = card(client, f"Acknowledge the alerts {' and '.join(ids)}", _ack(*ids))
    _judged(client, ids[0], "false_positive")
    _judged(client, ids[6], "true_positive")
    res = confirm(client, ref, 7)
    assert (res.status_code, res.json()["detail"]["hint"]) == (409, BECAME)
    assert _view(client, ref)["warning"].endswith(NEWER)
    assert inner.calls == []


def test_two_new_true_positives_are_counted(client: TestClient, inner: Inner) -> None:
    _grid(client, **{ALERT: _source(), OTHER: _source()})
    ref = card(client, f"Acknowledge the alerts {ALERT} and {OTHER}", _ack(ALERT, OTHER))
    _judged(client, ALERT, "true_positive", **FLOW)
    assert confirm(client, ref, 2).json()["detail"]["hint"] == (
        "2 alerts have the verdict true positive now. soc-ai changed nothing. Ask again."
    )
    assert _view(client, ref)["warning"].endswith(
        "The verdicts of 2 alerts are newer than this card. Ask again."
    )
    assert inner.calls == []


def test_a_person_who_sets_true_positive_after_the_card_stops_the_press(
    client: TestClient, inner: Inner
) -> None:
    _grid(client, **{ALERT: _source()})
    _judged(client, ALERT, "false_positive")
    ref = card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT))
    resolution = {
        "resolved_via": "manual",
        "resolved_by": "dana",
        "resolved_at": "2026-12-18T11:00:00+00:00",
    }
    _judged(client, ALERT, "true_positive", report={"resolution": resolution})
    assert confirm(client, ref, 1).status_code == 409
    assert inner.calls == []


@pytest.mark.parametrize("verdict", ["true_positive", None], ids=["counted", "no verdict"])
def test_control_a_card_whose_verdicts_did_not_change_takes_the_press(
    client: TestClient, inner: Inner, verdict: str | None
) -> None:
    _grid(client, **{ALERT: _source()})
    if verdict:
        _judged(client, ALERT, verdict)
    ref = card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT))
    before = _view(client, ref)
    assert "newer" not in before["warning"]
    res = confirm(client, ref, 1)
    assert (res.status_code, res.json()["state"]) == (200, "done")
    assert inner.calls == [("/api/v1/alerts/ack-events", {"es_ids": [ALERT]})]
    after = _view(client, ref)
    assert (after["sample"], after["warning"]) == (before["sample"], before["warning"])


def test_a_new_false_positive_shows_on_the_card_and_takes_the_press(
    client: TestClient, inner: Inner
) -> None:
    """A verdict that is no true positive holds no press. The pressed card keeps what it said."""
    _grid(client, **{ALERT: _source()})
    ref = card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT))
    _judged(client, ALERT, "false_positive")
    title = f"{RULE}: host 10.20.10.33, verdict false positive"
    view = _view(client, ref)
    assert (view["sample"][0]["title"], view["warning"]) == (title, WARNING)
    assert confirm(client, ref, 1).status_code == 200
    # A verdict after the press does not change the record of the press.
    _judged(client, ALERT, "true_positive")
    view = _view(client, ref)
    assert (view["state"], view["sample"][0]["title"], view["warning"]) == ("done", title, WARNING)


def test_a_card_of_an_older_server_reads_the_verdicts_at_the_press(
    client: TestClient, inner: Inner
) -> None:
    """Its row holds the ids only, and its sample names no verdict."""
    _grid(client, **{ALERT: _source()})
    ref = card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT))
    stored = {k: v for k, v in (proposal(client, ref["id"]).params or {}).items() if k != "facts"}

    async def work(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(ActionProposal).where(ActionProposal.id == ref["id"]).values(params=stored)
            )
            await db.commit()

    run(client, work)
    assert _view(client, ref)["warning"] == WARNING
    _judged(client, ALERT, "true_positive")
    assert confirm(client, ref, 1).json()["detail"]["hint"] == BECAME
    assert inner.calls == []


def test_a_store_that_does_not_answer_at_the_press_changes_nothing(
    client: TestClient, inner: Inner, monkeypatch: pytest.MonkeyPatch
) -> None:
    _grid(client, **{ALERT: _source()})
    ref = card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT))

    async def down(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the store does not answer")

    with monkeypatch.context() as patched:
        patched.setattr(inv_svc, "complete_verdicts_for_alerts", down)
        res = confirm(client, ref, 1)
    assert res.status_code == 503
    assert res.json()["detail"]["hint"] == ("soc-ai could not read the records again. Press again.")
    assert inner.calls == []
    assert confirm(client, ref, 1).status_code == 200


def test_an_inbound_alert_names_the_internal_host(client: TestClient) -> None:
    inbound = _source(source={"ip": "203.0.113.21"}, destination={"ip": "10.20.0.30"})
    _grid(client, **{ALERT: inbound})
    view = _view(client, card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT)))
    assert view["sample"][0]["title"] == f"{RULE}: host 10.20.0.30, no verdict"


def test_a_network_alert_does_not_name_its_sensor(client: TestClient) -> None:
    """The bench copy stated "host so-sensor-1": the sensor stands in ``host.name``."""
    _grid(client, **{ALERT: _source(host={"name": "so-sensor-1"})})
    view = _view(client, card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT)))
    assert view["sample"][0]["title"] == f"{RULE}: host 10.20.10.33, no verdict"


SIGMA = {"dataset": "sigma.alert", "module": "sigma", "severity_label": "medium"}
SENSOR = {"name": "so-sensor-1"}
# The flow of the bench alert: a workstation asks the domain controller.
INNER = {"source": {"ip": "10.20.0.50"}, "destination": {"ip": "10.20.0.10"}}


@pytest.mark.parametrize(
    "values",
    [
        {**INNER, "host": SENSOR, "observer": SENSOR},
        {
            "source": {"ip": "203.0.113.21"},
            "destination": {"ip": "10.20.0.50"},
            "host": SENSOR,
            "observer": SENSOR,
        },
        {**INNER, "host": {**SENSOR, "ip": ["10.20.0.2"]}},
        {
            "source": {},
            "destination": {},
            "event_data": {**INNER, "host": SENSOR, "event": {"dataset": "zeek.kerberos"}},
        },
        {
            "source": {},
            "destination": {},
            "event_data": {**INNER, "host": SENSOR, "observer": SENSOR},
        },
        {
            "source": {},
            "destination": {},
            "event_data": {
                **INNER,
                "metadata": {"input": {"beats": {"host": {"ip": "10.20.0.2"}}}},
            },
        },
    ],
    ids=[
        "observer",
        "inbound",
        "addresses of the sensor",
        "network record in the envelope",
        "observer in the envelope",
        "only the address of the shipper",
    ],
)
def test_a_sigma_alert_on_network_data_does_not_name_its_sensor(
    client: TestClient, values: dict[str, Any]
) -> None:
    """The card named so-sensor-1 as the host of a Kerberos flow between two machines."""
    _grid(client, **{ALERT: _source(event=SIGMA, **values)})
    view = _view(client, card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT)))
    assert view["sample"][0]["title"] == f"{RULE}: host 10.20.0.50, no verdict"


DC = {"name": "dc-01", "ip": ["10.20.0.10"]}


@pytest.mark.parametrize(
    "values",
    [
        {**INNER, "host": DC},
        {**INNER, "host": {"name": "dc-01"}},
        {"source": {"ip": "10.20.0.50"}, "destination": {}, "host": DC},
        {
            "source": {},
            "destination": {"ip": "10.20.0.10"},
            "host": {"name": "dc-01", "ip": ["10.20.0.9", "10.20.0.10"]},
            "observer": {"name": "dc-01"},
        },
        {"source": {"ip": "127.0.0.1"}, "destination": {"ip": "127.0.0.1"}, "host": DC},
        {"source": {}, "destination": {}, "host": DC, "observer": {"name": "dc-01"}},
        {"source": {}, "destination": {}, "event_data": {**INNER, "host": DC}},
    ],
    ids=[
        "own address at an end",
        "no sign of a sensor",
        "only the remote client",
        "the second own address",
        "loopback flow",
        "no flow",
        "record of the host in the envelope",
    ],
)
def test_control_a_sigma_alert_of_a_host_names_the_host(
    client: TestClient, values: dict[str, Any]
) -> None:
    _grid(client, **{ALERT: _source(event=SIGMA, **values)})
    view = _view(client, card(client, f"Acknowledge the alert {ALERT}", _ack(ALERT)))
    assert view["sample"][0]["title"] == f"{RULE}: host dc-01, no verdict"


@pytest.mark.parametrize(
    ("ids", "say"),
    [
        ([UNKNOWN], f"No alert has the id {UNKNOWN}."),
        ([ALERT, UNKNOWN], f"No alert has the id {UNKNOWN}."),
        ([UNKNOWN, OTHER], f"No alert has these ids: {UNKNOWN}, {OTHER}."),
    ],
)
def test_an_unknown_id_gives_no_card_and_one_sentence(
    client: TestClient, ids: list[str], say: str
) -> None:
    _grid(client, **{ALERT: _source()})
    out = turn(client, f"Acknowledge the alerts {' and '.join(ids)}", [_ack(*ids)])
    [answer] = out["answers"]
    assert (answer["recorded"], answer["reason"]) == (False, "alert_not_found")
    assert answer["say"] == say
    assert answer["hint"].startswith(say)
    assert rows(client) == []


def test_a_grid_that_does_not_answer_gives_no_card(client: TestClient) -> None:
    grid = _grid(client, **{ALERT: _source()})
    grid.down = True
    question = f"Acknowledge the alert {ALERT}"
    [answer] = turn(client, question, [_ack(ALERT)])["answers"]
    assert (answer["recorded"], answer["reason"]) == (False, "resolve_failed")
    assert rows(client) == []
    # The control: the same request on a grid that answers gives a card.
    grid.down = False
    card(client, question, _ack(ALERT))


def test_a_failed_alert_with_no_cause_gives_the_next_step() -> None:
    from soc_ai.api.webui.routes_chat_actions import _ack_line

    call: dict[str, Any] = {"status": 200, "acked": 0, "failedAlerts": 1}
    assert _ack_line([call]) == (
        "Acknowledged 0 of 1 alert. 1 alert failed. "
        "soc-ai does not know the cause. Read the state of the alert in Security Onion."
    )
    # NEGATIVE CONTROL: a known cause stands alone, and so does a full success.
    assert _ack_line([{**call, "cause": "grid"}]).endswith("Security Onion did not answer.")
    assert _ack_line([{**call, "acked": 1, "failedAlerts": 0}]) == "Acknowledged 1 alert."


# ── HHC-51 ────────────────────────────────────────────────────────────────────


def _touch(client: TestClient) -> dict[str, Any]:
    ids = seed(client, [1])
    return card(client, f"touch {ids[0]}", action_call("probe.touch", {"ids": ids}))


def test_the_refusal_of_the_audit_trail_states_the_shared_sentence(client: TestClient) -> None:
    ref = _touch(client)
    audit(client).refuse_mutating = True
    res = confirm(client, ref, 1)
    assert res.status_code == 503
    assert res.json()["detail"]["hint"] == (
        f"{AUDIT_FAILING} The press changed nothing. Press again when the audit trail works."
    )
    audit(client).refuse_mutating = False
    assert confirm(client, ref, 1).status_code == 200
    audit(client).refuse_mutating = True
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert res.status_code == 503
    # The first press changed the record, so the sentence names the Undo.
    assert res.json()["detail"]["hint"] == (
        f"{AUDIT_FAILING} The press changed nothing. Press Undo again when the audit trail works."
    )


# ── HHC-25 ────────────────────────────────────────────────────────────────────


def test_a_pressed_card_states_who_pressed_it_and_when(client: TestClient) -> None:
    ref = _touch(client)
    view = _view(client, ref)
    assert (view["claimed_by"], view["claimed_at"]) == (None, None)
    before = datetime.now(UTC)
    assert confirm(client, ref, 1).status_code == 200
    after = datetime.now(UTC)
    view = _view(client, ref)
    assert view["claimed_by"] == "admin"
    pressed = view["claimed_at"]
    assert before - timedelta(seconds=1) <= datetime.fromisoformat(pressed) <= after
    # An Undo claims the row again. The card keeps the time of the press.
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    view = _view(client, ref)
    assert (view["claimed_by"], view["claimed_at"]) == ("admin", pressed)
    undone = view["result"]["undo"]
    assert undone["by"] == "admin"
    # The time names its zone: a browser reads a time with no zone as local.
    assert datetime.fromisoformat(undone["at"]).tzinfo is not None


def test_the_undo_of_a_card_of_an_older_server_keeps_the_time_of_the_press(
    client: TestClient,
) -> None:
    """An older server stored no ``at``, so the row alone holds the time of the press."""
    ref = _touch(client)
    assert confirm(client, ref, 1).status_code == 200
    pressed = datetime.now(UTC).replace(tzinfo=None, microsecond=0) - timedelta(hours=5)
    kept = {k: v for k, v in (proposal(client, ref["id"]).result or {}).items() if k != "at"}

    async def work(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(ActionProposal)
                .where(ActionProposal.id == ref["id"])
                .values(claimed_at=pressed, result=kept)
            )
            await db.commit()

    run(client, work)

    def stated() -> datetime:
        return datetime.fromisoformat(_view(client, ref)["claimed_at"])

    want = pressed.replace(tzinfo=UTC)
    assert stated() == want
    undo = f"/api/v1/chat/actions/{ref['id']}/undo"
    audit(client).refuse_mutating = True
    assert client.post(undo, headers=ORIGIN).status_code == 503
    assert stated() == want
    audit(client).refuse_mutating = False
    assert client.post(undo, headers=ORIGIN).status_code == 200
    assert stated() == want


# ── obs-4 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("route", ["confirm", "discard"])
def test_a_press_on_a_replaced_card_names_the_newer_card(client: TestClient, route: str) -> None:
    old = _touch(client)
    new = _touch(client)
    assert proposal(client, old["id"]).state == "superseded"
    res = (
        confirm(client, old, 1)
        if route == "confirm"
        else client.post(f"/api/v1/chat/actions/{old['id']}/discard", headers=ORIGIN)
    )
    assert res.status_code == 409
    assert res.json()["detail"] == {
        "reason": "already_used",
        "hint": "A newer card replaced this card. Use the newer card.",
    }
    # NEGATIVE CONTROL: a card that was pressed keeps its own sentence.
    assert confirm(client, new, 1).status_code == 200
    assert confirm(client, new, 1).json()["detail"]["hint"].startswith("This card was pressed once")


def test_a_card_that_is_replaced_during_the_press_names_the_newer_card(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from soc_ai.store import action_proposals

    ref = _touch(client)
    real = action_proposals.claim

    async def late(db: Any, proposal_id: int, token: str, *, by: str) -> Any:
        await db.execute(
            update(ActionProposal)
            .where(ActionProposal.id == proposal_id)
            .values(state="superseded")
        )
        await db.commit()
        return await real(db, proposal_id, token, by=by)

    monkeypatch.setattr(action_proposals, "claim", late)
    res = confirm(client, ref, 1)
    assert res.status_code == 409
    assert res.json()["detail"]["hint"].startswith("A newer card replaced this card.")
