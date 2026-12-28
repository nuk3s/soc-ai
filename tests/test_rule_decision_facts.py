"""The facts that the page of a rule states (round 3, part 2: F1 to F4).

The page of a rule prepares one decision, so each fact on it must hold on the
stored data. The plants sit on the paths that a careless read would miss: an
automatic acknowledge that a rule decision allowed, a hold after the newest
acknowledge, the acknowledges of another rule. The grid and the Security Onion
write are fakes, and the data is synthetic.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.store.auth import utcnow
from soc_ai.store.models import HostDossier, HostDossierField, HostMachine, Investigation
from soc_ai.webui import rule_decisions as rd
from sqlalchemy import select, update

from tests.test_rule_decision_api import (  # noqa: F401 - the shared fixtures
    KEY,
    client,
    client_auto_ack_off,
    decide,
    grid,
    run,
    seed,
    writer,
)
from tests.test_rule_decision_selection import OTHER_RULE

ACKED = [("auto_ack", {"success": True})]


def page(client: TestClient) -> dict[str, Any]:  # noqa: F811
    answer = client.get(f"/api/v1/rule-decisions/{KEY}")
    assert answer.status_code == 200
    found: dict[str, Any] = answer.json()
    return found


# ── F1: a rule that soc-ai acknowledges by itself ──────────────────────────


def test_a_rule_that_soc_ai_acknowledges_by_itself_states_it(client: TestClient) -> None:  # noqa: F811
    """Holds from before a change of the guard, then acknowledges with no decision."""
    for alert in ("ev-old-1", "ev-old-2"):
        grid(client).add(alert)
        seed(client, alert, reason="high_stakes")
    for alert in ("ev-new-1", "ev-new-2", "ev-new-3"):
        seed(client, alert, reason=None, events=ACKED)

    facts = page(client)

    alone = facts["selfAcknowledging"]
    assert alone is not None
    assert alone["acknowledged"] == 3 and alone["before"] == 2
    day = alone["since"][:10]
    assert alone["sentence"] == (
        f"soc-ai acknowledges the false positives of this rule by itself since {day} UTC. "
        "The hold for a high-stakes alert keeps the 2 alerts here open."
    )
    # The standing choice adds nothing for the rule, and the hold reads in the past.
    assert facts["canStanding"] is False
    assert facts["canStandingWhy"].startswith("soc-ai acknowledges the false positives")
    assert facts["confident"]["reasons"] == [
        {
            "code": "high_stakes",
            "label": rd.hold_label("high_stakes", past=True),
            "count": 2,
        }
    ]
    assert rd.hold_label("high_stakes", past=True) != rd.hold_label("high_stakes")
    refused = decide(client, writer(client), decision="standing")
    assert refused.status_code == 409
    assert refused.json()["detail"]["reason"] == "rule_acknowledges_alone"


def test_the_count_of_the_hold_reads_the_hold_reason_and_compares_no_date(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: a false positive with another hold reason is not in the count (RU3b).

    The sentence read "from before that date", and the code compared no date.
    The count is the open false positives that the hold ``high_stakes`` keeps.
    """
    for alert in ("ev-old-1", "ev-weak"):
        grid(client).add(alert)
    seed(client, "ev-old-1", reason="high_stakes")
    seed(client, "ev-weak", reason="below_threshold", confidence=0.5)
    seed(client, "ev-new-1", reason=None, events=ACKED)

    alone = page(client)["selfAcknowledging"]

    assert alone["before"] == 1
    assert alone["sentence"].endswith(
        "The hold for a high-stakes alert keeps the 1 alert here open."
    )
    assert "before that date" not in alone["sentence"]


def test_an_acknowledge_under_a_rule_decision_is_no_change_of_the_guard(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the acknowledges of a standing decision rest on the analyst."""
    grid(client).add("ev-old")
    seed(client, "ev-old", reason="high_stakes")
    seed(
        client, "ev-new", reason=None, events=[("auto_ack", {"success": True, "rule_decision": 7})]
    )

    facts = page(client)

    assert facts["selfAcknowledging"] is None
    assert facts["canStanding"] is True
    assert facts["confident"]["reasons"][0]["label"] == rd.hold_label("high_stakes")


def test_a_hold_after_the_acknowledge_keeps_the_present_tense(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: the guard held the rule again after the acknowledge."""
    seed(client, "ev-new", reason=None, events=ACKED)
    grid(client).add("ev-later")
    seed(client, "ev-later", reason="high_stakes")

    facts = page(client)

    assert facts["selfAcknowledging"] is None and facts["canStanding"] is True


def test_a_failed_acknowledge_and_another_rule_state_nothing(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: a failed write and the acknowledges of another rule."""
    grid(client).add("ev-old")
    seed(client, "ev-old", reason="high_stakes")
    seed(client, "ev-fail", reason=None, events=[("auto_ack", {"success": False})])
    seed(client, "ev-other", rule=OTHER_RULE, reason=None, events=ACKED)

    facts = page(client)

    assert facts["selfAcknowledging"] is None and facts["canStanding"] is True


def test_with_auto_ack_off_soc_ai_acknowledges_nothing_by_itself(
    client_auto_ack_off: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the stored acknowledges are history once the setting is off."""
    off = client_auto_ack_off
    grid(off).add("ev-old")
    seed(off, "ev-old", reason="high_stakes")
    seed(off, "ev-new", reason=None, events=ACKED)

    facts = page(off)

    assert facts["selfAcknowledging"] is None
    assert "Automatic acknowledge is off" in facts["canStandingWhy"]


# ── F3: the window of the grid count and the plan of each choice ───────────


def _plan(facts: dict[str, Any], *, weak: bool) -> dict[str, Any]:
    (found,) = [p for p in facts["plans"] if p["includeWeak"] is weak]
    return found


def test_the_page_states_what_each_choice_writes_and_the_decision_writes_it(
    client: TestClient,  # noqa: F811
) -> None:
    g = grid(client)
    for alert in ("ev-1", "ev-2", "ev-weak", "ev-sib"):
        g.add(alert)
    seed(client, "ev-1")
    seed(client, "ev-2", reason=None)
    # The weak verdict of its own holds this alert open in the first choice.
    seed(client, "ev-weak", reason="below_threshold", confidence=0.5)

    facts = page(client)

    assert facts["openAlertsDays"] == 30 and facts["planKnown"] is True
    checked = _plan(facts, weak=False)
    assert sorted(checked.pop("countedAlerts")) == ["ev-1", "ev-2", "ev-sib"]
    assert checked == {
        "includeWeak": False,
        "investigations": 2,
        "alerts": 2,
        "inherit": 1,
        "held": 1,
        "capped": False,
        "includeTruePositivePairs": False,
        "older": 0,
        "heldFeed": 0,
        "heldFeedNote": "",
    }
    both = _plan(facts, weak=True)
    assert (both["investigations"], both["alerts"], both["inherit"], both["held"]) == (3, 3, 1, 0)
    # The decision writes what the page stated for its choice.
    write = writer(client)
    assert decide(client, write).status_code == 202
    written = sorted(call.args[1]["alert_id"] for call in write.await_args_list)
    assert written == ["ev-1", "ev-2", "ev-sib"]
    assert len(written) == checked["alerts"] + checked["inherit"]
    assert not g.acked("ev-weak")


def test_the_plan_counts_the_alerts_that_are_older_than_the_window_of_the_grid_count(
    client: TestClient,  # noqa: F811
) -> None:
    """The write can exceed the count of the grid, and the plan states by how many (RU3a).

    A decision acknowledges the alert of each selected investigation at any
    age. The count of the grid reads 30 days. Production, 2026-11-22: a rule
    wrote 34 alerts where the grid counted 32, and 2 alerts were 45 days old.
    """
    g = grid(client)
    for alert in ("ev-old", "ev-edge", "ev-new", "ev-sib"):
        g.add(alert)
    old = seed(client, "ev-old")
    edge = seed(client, "ev-edge", reason=None)
    seed(client, "ev-new", reason=None)

    async def age(maker: Any) -> None:
        now = utcnow()
        async with maker() as db:
            for run_id, days in ((old, rd.CLUSTER_DAYS + 15), (edge, rd.CLUSTER_DAYS - 1)):
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == run_id)
                    .values(event_at=now - timedelta(days=days))
                )
            await db.commit()

    run(client, age)

    checked = _plan(page(client), weak=False)

    assert (checked["alerts"], checked["inherit"]) == (3, 1)
    # NEGATIVE CONTROL: the alert of 29 days is inside the window of the count.
    assert checked["older"] == 1
    # The decision still writes every alert of the plan, the old one too.
    write = writer(client)
    assert decide(client, write).status_code == 202
    assert sorted(call.args[1]["alert_id"] for call in write.await_args_list) == [
        "ev-edge",
        "ev-new",
        "ev-old",
        "ev-sib",
    ]


def test_the_page_reads_the_plan_once_while_the_selection_stays(client: TestClient) -> None:  # noqa: F811
    g = grid(client)
    g.add("ev-1")
    seed(client, "ev-1")
    scans: list[int] = []
    search = g.search

    async def counted(index: str, query: dict[str, Any], **kw: Any) -> Any:
        if "ids" not in query and kw.get("size"):
            scans.append(1)
        return await search(index, query, **kw)

    g.search = counted  # type: ignore[method-assign]
    page(client)
    first = len(scans)
    page(client)

    assert first >= 1 and len(scans) == first


def test_with_the_grid_down_the_count_of_the_alerts_is_unknown(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: no plan from a grid that did not answer."""
    grid(client).add("ev-1")
    seed(client, "ev-1")
    grid(client).down = True

    facts = page(client)

    assert facts["planKnown"] is False and facts["plans"] == []


def test_a_scan_that_hits_its_limit_states_it(
    client: TestClient,  # noqa: F811
    monkeypatch: Any,
) -> None:
    from soc_ai.webui import alerts_query as aq

    monkeypatch.setattr(aq, "MAX_EVENTS", 2)
    monkeypatch.setattr(rd, "CLUSTER_SCAN_MAX", 2)
    g = grid(client)
    for alert in ("ev-1", "ev-a", "ev-b", "ev-c"):
        g.add(alert)
    seed(client, "ev-1")

    assert _plan(page(client), weak=False)["capped"] is True


# ── F4: the false positives on the machines of a true positive ─────────────

PAIR_SRC, PAIR_DST = "192.0.2.10", "203.0.113.5"
OTHER_SRC = "198.51.100.7"


def _seed_true_positive_rule(client: TestClient) -> dict[str, str]:  # noqa: F811
    g = grid(client)
    for alert in (
        "ev-pair",
        "ev-back",
        "ev-other",
        "ev-weak",
        "ev-sib-pair",
        "ev-sib-other",
        "ev-tp",
    ):
        g.add(alert)
    g.docs["ev-other"]["source"]["ip"] = OTHER_SRC
    g.docs["ev-sib-other"]["source"]["ip"] = OTHER_SRC
    # The same two machines in the other direction are the same pair.
    g.docs["ev-back"]["source"]["ip"], g.docs["ev-back"]["destination"]["ip"] = PAIR_DST, PAIR_SRC
    return {
        "pair": seed(client, "ev-pair"),
        "back": seed(client, "ev-back", src_ip=PAIR_DST, dest_ip=PAIR_SRC),
        "other": seed(client, "ev-other", src_ip=OTHER_SRC),
        "weak": seed(client, "ev-weak", reason="below_threshold", confidence=0.5),
        "tp": seed(client, "ev-tp", verdict="true_positive", reason=None),
    }


def test_the_default_decision_acknowledges_no_alert_on_the_machines_of_a_true_positive(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL of F4: the default body leaves the pair of a true positive open."""
    _seed_true_positive_rule(client)
    g = grid(client)
    write = writer(client)

    assert decide(client, write).status_code == 202

    written = sorted(call.args[1]["alert_id"] for call in write.await_args_list)
    assert written == ["ev-other", "ev-sib-other"]
    for alert in ("ev-pair", "ev-back", "ev-sib-pair", "ev-tp"):
        assert not g.acked(alert), alert


def test_the_third_choice_adds_the_machines_of_the_true_positive(client: TestClient) -> None:  # noqa: F811
    _seed_true_positive_rule(client)
    write = writer(client)

    answer = decide(client, write, includeTruePositivePairs=True)

    assert answer.status_code == 202
    assert answer.json()["includeTruePositivePairs"] is True
    written = sorted(call.args[1]["alert_id"] for call in write.await_args_list)
    assert written == ["ev-back", "ev-other", "ev-pair", "ev-sib-other"]
    # NEGATIVE CONTROL: the true positive keeps its own alert open whatever the
    # choice, and a sibling with no run of its own inherits that true positive.
    assert not grid(client).acked("ev-tp") and not grid(client).acked("ev-sib-pair")


def test_the_page_states_the_false_positives_on_the_machines_of_a_true_positive(
    client: TestClient,  # noqa: F811
) -> None:
    _seed_true_positive_rule(client)

    facts = page(client)

    # The weak one sits on the pair too: the seed gives it the same ends.
    assert facts["truePositivePairs"] == {"confident": 2, "weak": 1}
    marked = {m["key"]: m["truePositive"] for m in facts["machines"]}
    assert marked[PAIR_SRC] is True and marked[PAIR_DST] is True
    assert marked[OTHER_SRC] is False
    main = [p for p in facts["plans"] if not p["includeWeak"] and not p["includeTruePositivePairs"]]
    third = [p for p in facts["plans"] if not p["includeWeak"] and p["includeTruePositivePairs"]]
    assert main[0]["investigations"] == 1 and main[0]["inherit"] == 1
    assert third[0]["investigations"] == 3


def test_a_rule_with_no_true_positive_offers_no_third_choice(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: no pair of a true positive, no third choice."""
    grid(client).add("ev-1")
    seed(client, "ev-1")

    facts = page(client)

    assert facts["truePositivePairs"] == {"confident": 0, "weak": 0}
    assert all(p["includeTruePositivePairs"] is False for p in facts["plans"])
    assert all(m["truePositive"] is False for m in facts["machines"])


# ── F7: the refusal names its cause once ───────────────────────────────────


def test_the_refusal_of_a_rule_with_a_true_positive_states_its_cause_once(
    client: TestClient,  # noqa: F811
) -> None:
    """The console puts "soc-ai offers no standing decision" before the cause."""
    grid(client).add("ev-1")
    seed(client, "ev-1")
    seed(client, "ev-tp", verdict="true_positive", src_ip=OTHER_SRC)

    why = page(client)["canStandingWhy"]

    assert why == "This rule holds a true positive verdict that stands."
    assert "standing decision" not in why


# ── Pilot item 3: a true positive of another rule on a machine of the rule ──

_WS, _DC, _SHARE = "10.20.10.33", "10.20.0.5", "203.0.113.5"


def _machine(client: TestClient, address: str, name: str, role: str) -> None:  # noqa: F811
    async def work(maker: Any) -> None:
        async with maker() as db:
            machine = HostMachine(
                machine_key=f"ip:{name}",
                name=name,
                # The sweep takes the name of a machine from this list.
                names_json=[{"value": name, "source": "agent"}],
                primary_ip=address,
                address_count=1,
            )
            db.add(machine)
            await db.flush()
            dossier = HostDossier(
                host_key=address, ip=address, machine_id=machine.id, address_kind="network"
            )
            db.add(dossier)
            await db.flush()
            db.add(HostDossierField(dossier_id=dossier.id, field="role", operator_value=role))
            await db.commit()

    run(client, work)


def _threats(client: TestClient) -> list[tuple[str, str | None, str, str]]:  # noqa: F811
    facts = page(client)
    rows = facts["machineThreats"]
    assert facts["machineThreatMachines"] == len({r["machine"] for r in rows})
    return [(r["machine"], r["name"], r["ruleName"], r["investigationId"]) for r in rows]


def test_a_true_positive_of_another_rule_on_a_machine_shows(client: TestClient) -> None:  # noqa: F811
    _machine(client, _WS, "ws-fin-02", "workstation")
    grid(client).add("ev-1", src=_WS)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS, dest_ip=_SHARE)
    threat = {"rule": OTHER_RULE, "verdict": "true_positive", "reason": None}
    # The machine is the target there, and it is the source here.
    found = seed(client, "ev-tp", src_ip="198.51.100.9", dest_ip=_WS, **threat)

    facts = page(client)

    assert _threats(client) == [(_WS, "ws-fin-02", OTHER_RULE, found)]
    assert facts["machineThreats"][0]["role"] == "workstation"
    # The selection of the decision does not change.
    assert facts["confident"]["count"] == 1
    assert facts["truePositives"] == []


def test_a_host_alert_with_a_name_alone_matches_the_machine(client: TestClient) -> None:  # noqa: F811
    _machine(client, _WS, "ws-fin-02", "workstation")
    grid(client).add("ev-1", src=_WS)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS)
    found = seed(
        client,
        "ev-tp",
        rule=OTHER_RULE,
        verdict="true_positive",
        reason=None,
        src_ip=None,
        dest_ip=None,
    )
    _name_host(client, found, "ws-fin-02")
    assert _threats(client) == [(_WS, "ws-fin-02", OTHER_RULE, found)]


def _name_host(client: TestClient, run_id: str, host_name: str) -> None:  # noqa: F811
    """``seed`` takes no host name of the alert, so the store row gets it here."""

    async def work(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == run_id).values(host_name=host_name)
            )
            await db.commit()

    run(client, work)


_THREAT: dict[str, Any] = {"rule": OTHER_RULE, "verdict": "true_positive", "reason": None}


@pytest.mark.parametrize("name", ["ws-fin-02", "WS-FIN-02", "ws-fin-02.example.test"])
@pytest.mark.parametrize("dest", [None, "198.51.100.9"])
def test_a_true_positive_that_names_the_machine_by_its_host_name_matches(
    client: TestClient,  # noqa: F811
    name: str,
    dest: str | None,
) -> None:
    """A host alert has no source address, and it can hold an outside destination."""
    _machine(client, _WS, "ws-fin-02", "workstation")
    grid(client).add("ev-1", src=_WS)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS)
    found = seed(client, "ev-tp", src_ip=None, dest_ip=dest, **_THREAT)
    _name_host(client, found, name)
    assert _threats(client) == [(_WS, "ws-fin-02", OTHER_RULE, found)]


def test_an_open_false_positive_that_names_its_machine_by_host_name_matches(
    client: TestClient,  # noqa: F811
) -> None:
    _machine(client, _WS, "ws-fin-02", "workstation")
    grid(client).add("ev-1", src=_WS)
    row = seed(client, "ev-1", reason="high_stakes", src_ip=None, dest_ip=_SHARE)
    _name_host(client, row, "WS-FIN-02.example.test")
    found = seed(client, "ev-tp", src_ip=_WS, **_THREAT)
    ((_machine_shown, _name, rule, run_id),) = _threats(client)
    assert (rule, run_id) == (OTHER_RULE, found)


def test_two_host_names_match_with_no_record_in_the_hosts_data(client: TestClient) -> None:  # noqa: F811
    grid(client).add("ev-1", src=_WS)
    row = seed(client, "ev-1", reason="high_stakes", src_ip=None, dest_ip=None)
    _name_host(client, row, "ws-fin-02")
    found = seed(client, "ev-tp", src_ip=None, dest_ip=None, **_THREAT)
    _name_host(client, found, "WS-FIN-02.example.test")
    # NEGATIVE CONTROL: another machine with a longer name.
    other = seed(client, "ev-other", src_ip=None, dest_ip=None, **_THREAT)
    _name_host(client, other, "ws-fin-021")
    assert [row[3] for row in _threats(client)] == [found]


def test_an_address_matches_another_address_of_the_same_machine(client: TestClient) -> None:  # noqa: F811
    _machine(client, _WS, "ws-fin-02", "workstation")
    second = "10.20.10.34"

    async def work(maker: Any) -> None:
        async with maker() as db:
            machine = await db.scalar(select(HostMachine).where(HostMachine.name == "ws-fin-02"))
            db.add(
                HostDossier(
                    host_key=second, ip=second, machine_id=machine.id, address_kind="network"
                )
            )
            await db.commit()

    run(client, work)
    grid(client).add("ev-1", src=_WS)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS)
    found = seed(client, "ev-tp", src_ip=second, **_THREAT)
    assert _threats(client) == [(_WS, "ws-fin-02", OTHER_RULE, found)]


def test_the_sensor_of_a_network_alert_is_no_machine_of_the_rule(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. On an alert with a whole flow, ``host.name`` names the sensor.

    One sensor writes the alerts of many rules, so a match on its name would
    put the warning on most rule pages.
    """
    _machine(client, "10.20.0.9", "sensor-1", "server")
    grid(client).add("ev-1", src=_WS)
    row = seed(client, "ev-1", reason="high_stakes", src_ip=_WS)
    _name_host(client, row, "sensor-1")
    threat = seed(client, "ev-tp", src_ip="10.20.10.77", dest_ip="198.51.100.9", **_THREAT)
    _name_host(client, threat, "sensor-1")
    assert _threats(client) == []


def test_the_bound_of_the_warning_keeps_the_total(client: TestClient) -> None:  # noqa: F811
    grid(client).add("ev-1", src=_WS)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS)
    for n in range(12):
        seed(client, f"tp-{n}", src_ip=_WS, **{**_THREAT, "rule": f"ET INFO example rule {n}"})
    facts = page(client)
    assert (len(facts["machineThreats"]), facts["machineThreatTotal"]) == (10, 12)


def test_the_machines_that_give_no_warning(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROLS: another machine, an outside address, a shared server,
    an old event, a superseded verdict and a true positive of this rule."""
    _machine(client, _WS, "ws-fin-02", "workstation")
    _machine(client, _DC, "dc-01", "domain_controller")
    grid(client).add("ev-1", src=_WS, dst=_SHARE)
    grid(client).add("ev-2", src=_WS, dst=_DC)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS, dest_ip=_SHARE)
    seed(client, "ev-2", reason="high_stakes", src_ip=_WS, dest_ip=_DC)
    threat = {"rule": OTHER_RULE, "verdict": "true_positive", "reason": None}
    seed(client, "tp-other", src_ip="10.20.10.77", dest_ip="198.51.100.9", **threat)
    seed(client, "tp-outside", src_ip="10.20.10.77", dest_ip=_SHARE, **threat)
    seed(client, "tp-shared", src_ip="10.20.10.77", dest_ip=_DC, **threat)
    old = seed(client, "tp-old", src_ip=_WS, **threat)
    seed(client, "tp-superseded", src_ip=_WS, **threat)
    seed(client, "tp-superseded", src_ip=_WS, rule=OTHER_RULE, reason="high_stakes")

    async def age(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation)
                .where(Investigation.id == old)
                .values(event_at=utcnow() - timedelta(days=rd.CLUSTER_DAYS + 5))
            )
            await db.commit()

    run(client, age)
    assert _threats(client) == []


def test_each_rule_states_its_newest_true_positive_on_a_machine(client: TestClient) -> None:  # noqa: F811
    grid(client).add("ev-1", src=_WS)
    seed(client, "ev-1", reason="high_stakes", src_ip=_WS)
    threat = {"verdict": "true_positive", "reason": None, "src_ip": _WS}
    older = seed(client, "tp-1", rule=OTHER_RULE, **threat)
    newer = seed(client, "tp-2", rule=OTHER_RULE, **threat)
    third = seed(client, "tp-3", rule="ET INFO a third rule", **threat)

    async def order(maker: Any) -> None:
        async with maker() as db:
            for hours, run_id in ((3, older), (2, newer), (1, third)):
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == run_id)
                    .values(event_at=utcnow() - timedelta(hours=hours))
                )
            await db.commit()

    run(client, order)
    assert [row[3] for row in _threats(client)] == [third, newer]
