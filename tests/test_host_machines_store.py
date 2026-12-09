"""Tests for the machine store: the sweep's last step, and the membership reads.

The clustering itself is pure and tested in ``tests/test_host_machines.py``.
These tests run the I/O half against a scratch SQLite database migrated to
head: the rows the sweep writes, the address pointers, the history it keeps,
the merge it records, and the membership the joins read.
"""

from __future__ import annotations

import random
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import host_dossier as dossier_store
from soc_ai.store import host_machines
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.host_machines import (
    AgentClaim,
    ContainerSighting,
    DhcpLease,
    cluster_machines,
)
from soc_ai.store.models import HostDossier, HostDossierField, HostMachine
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

_T0 = datetime(2026, 9, 20, 8, 0, tzinfo=UTC)
_NOW = datetime(2026, 9, 21, 8, 0, tzinfo=UTC)

_DEPOT = AgentClaim(
    agent_id="a-depot",
    name="depot",
    addresses=("10.40.0.75", "172.18.0.1", "172.17.0.1"),
)


def _t(hours: int) -> datetime:
    return _T0 + timedelta(hours=hours)


async def _db(settings: Settings) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings)
    await run_migrations(engine)
    return engine, make_sessionmaker(engine)


async def _seed(maker: async_sessionmaker[AsyncSession], *ips: str, events: int = 5) -> None:
    async with maker() as db:
        for ip in ips:
            await dossier_store.upsert_host(
                db, ip, first_seen=_t(0), last_seen=_t(1), event_count=events
            )
        await db.commit()


async def _name(maker: async_sessionmaker[AsyncSession], ip: str, value: str) -> None:
    async with maker() as db:
        await dossier_store.set_override(db, ip, "hostname", value, actor="analyst")


async def _sweep(
    maker: async_sessionmaker[AsyncSession],
    *,
    agents: list[AgentClaim] | None = None,
    leases: list[DhcpLease] | None = None,
    sightings: list[ContainerSighting] | None = None,
    dns: dict[str, str] | None = None,
    now: datetime = _NOW,
) -> host_machines.PersistStats:
    async with maker() as db:
        facts = await host_machines.load_address_facts(
            db, dns_names=dns, now=now, min_confidence=0.6, staleness_hours=72
        )
        prior = await host_machines.load_prior(db)
    clustering = cluster_machines(
        facts,
        agents=agents or [],
        leases=leases or [],
        sightings=sightings or [],
        prior=prior,
    )
    async with maker() as db:
        return await host_machines.persist_clustering(db, clustering, facts, now=now)


async def _rows(maker: async_sessionmaker[AsyncSession]) -> dict[str, HostMachine]:
    async with maker() as db:
        return {r.machine_key: r for r in (await db.scalars(select(HostMachine))).all()}


async def _pointers(
    maker: async_sessionmaker[AsyncSession],
) -> dict[str, tuple[int | None, str | None]]:
    async with maker() as db:
        rows = (
            await db.execute(
                select(HostDossier.ip, HostDossier.machine_id, HostDossier.address_kind)
            )
        ).all()
    return {str(ip): (machine_id, kind) for ip, machine_id, kind in rows}


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


async def test_persist_writes_one_row_per_machine_and_points_every_address(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.40.0.75", "172.18.0.1", "172.18.0.7", "10.60.0.9")

    stats = await _sweep(
        maker,
        agents=[_DEPOT],
        sightings=[ContainerSighting(ip="172.18.0.7", agent_id="a-depot")],
    )

    rows = await _rows(maker)
    assert set(rows) == {"agent:a-depot", "ip:10.60.0.9"}
    assert stats.machines == 2
    depot = rows["agent:a-depot"]
    assert (depot.name, depot.name_source, depot.agent_name) == ("depot", "agent", "depot")
    assert (depot.address_count, depot.container_count) == (2, 1)
    assert depot.event_count == 10
    pointers = await _pointers(maker)
    assert pointers["10.40.0.75"] == (depot.id, "agent")
    assert pointers["172.18.0.1"] == (depot.id, "agent")
    assert pointers["172.18.0.7"] == (depot.id, "container")
    assert pointers["10.60.0.9"] == (rows["ip:10.60.0.9"].id, "network")
    await engine.dispose()


async def test_a_second_sweep_over_the_same_census_changes_nothing(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.40.0.75", "10.60.0.9")
    await _sweep(maker, agents=[_DEPOT])
    first = {k: r.id for k, r in (await _rows(maker)).items()}

    await _sweep(maker, agents=[_DEPOT])

    assert {k: r.id for k, r in (await _rows(maker)).items()} == first
    await engine.dispose()


async def test_an_address_that_leaves_the_census_stays_in_the_machine_history(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.40.0.75", "172.18.0.1")
    await _sweep(maker, agents=[_DEPOT])
    async with maker() as db:
        await dossier_store.delete_hosts(db, ["172.18.0.1"])

    await _sweep(maker, agents=[_DEPOT])

    depot = (await _rows(maker))["agent:a-depot"]
    assert depot.address_count == 1
    history = {entry["ip"]: entry for entry in depot.addresses_json or []}
    assert history["10.40.0.75"]["current"] is True
    assert history["172.18.0.1"]["current"] is False
    assert history["172.18.0.1"]["kind"] == "agent"
    await engine.dispose()


async def test_a_machine_the_sweep_no_longer_builds_stays_as_history(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.60.0.9")
    await _sweep(maker)
    async with maker() as db:
        await dossier_store.delete_hosts(db, ["10.60.0.9"])

    stats = await _sweep(maker)

    gone = (await _rows(maker))["ip:10.60.0.9"]
    assert gone.address_count == 0
    assert stats.retired == 1
    # Stale history goes: a machine unseen past the window is pruned.
    stats = await _sweep(maker, now=_NOW + timedelta(days=60))
    assert stats.pruned == 1
    assert "ip:10.60.0.9" not in await _rows(maker)
    await engine.dispose()


async def test_an_agent_that_appears_absorbs_the_earlier_mac_machine(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.50.1.5")
    lease = DhcpLease(ip="10.50.1.5", mac="aa:bb:cc:00:00:01", hostname="laptop", last_seen=_t(1))
    await _sweep(maker, leases=[lease])
    assert set(await _rows(maker)) == {"mac:aa:bb:cc:00:00:01"}
    agent = AgentClaim(
        agent_id="a-new", name="laptop", macs=("aa:bb:cc:00:00:01",), addresses=("10.50.1.5",)
    )

    stats = await _sweep(maker, agents=[agent], leases=[lease])

    rows = await _rows(maker)
    assert set(rows) == {"agent:a-new"}
    assert rows["agent:a-new"].merged_from_json == ["mac:aa:bb:cc:00:00:01"]
    assert stats.merged == 1
    pointers = await _pointers(maker)
    assert pointers["10.50.1.5"] == (rows["agent:a-new"].id, "agent")
    await engine.dispose()


async def test_a_declared_hostname_names_the_machine(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.40.0.75")
    await _name(maker, "10.40.0.75", "registry-01")

    await _sweep(maker, agents=[_DEPOT])

    depot = (await _rows(maker))["agent:a-depot"]
    assert (depot.name, depot.name_source) == ("registry-01", "declared")
    assert {"value": "depot", "source": "agent"} in (depot.names_json or [])
    await engine.dispose()


# ---------------------------------------------------------------------------
# Membership reads
# ---------------------------------------------------------------------------

_DB_A = AgentClaim(agent_id="a-db-a", name="db", addresses=("10.40.0.21", "10.40.0.22"))


async def _two_machines(maker: async_sessionmaker[AsyncSession]) -> None:
    """One machine with three addresses, one machine with one, one shared label."""
    await _seed(maker, "10.40.0.21", "10.40.0.22", "10.40.3.21", "10.40.0.30")
    await _sweep(
        maker,
        agents=[_DB_A, AgentClaim(agent_id="a-ws", name="ws-7", addresses=("10.40.0.30",))],
        dns={
            "10.40.3.21": "db.example.test",
            "10.40.0.30": "db.other.example.test",
        },
    )


async def test_an_address_resolves_to_its_machine(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        held = await host_machines.resolve_membership(db, "10.40.0.22")

    assert held is not None
    assert held.key == "agent:a-db-a"
    assert held.matched == "address"
    # The third address joins through its DNS name: "db" is one machine's name.
    assert set(held.addresses) == {"10.40.0.21", "10.40.0.22", "10.40.3.21"}
    await engine.dispose()


async def test_a_name_an_agent_id_and_a_key_resolve_to_their_machine(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        by_name = await host_machines.resolve_membership(db, "WS-7")
        by_agent = await host_machines.resolve_membership(db, "a-ws")
        by_key = await host_machines.resolve_membership(db, "agent:a-ws")
        by_fqdn = await host_machines.resolve_membership(db, "ws-7.example.test")
        nobody = await host_machines.resolve_membership(db, "no-such-host")

    assert by_name is not None and by_name.key == "agent:a-ws"
    assert by_name.matched == "name"
    assert by_agent is not None and (by_agent.key, by_agent.matched) == ("agent:a-ws", "agent")
    assert by_key is not None and by_key.key == "agent:a-ws"
    assert by_fqdn is not None and by_fqdn.key == "agent:a-ws"
    assert nobody is None
    await engine.dispose()


async def test_the_entity_expansion_is_every_address_and_name_of_the_machine(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        from_address = await host_machines.entity_expansion(db, "10.40.0.21")
        from_name = await host_machines.entity_expansion(db, "ws-7")
        unknown = await host_machines.entity_expansion(db, "printer-9")

    assert from_address[0] == "10.40.0.21"
    assert {"10.40.0.21", "10.40.0.22", "10.40.3.21", "db", "db.example.test"} <= set(from_address)
    # The name lane of the other machine never joins this one.
    assert "10.40.0.30" not in from_address
    assert set(from_name) >= {"ws-7", "10.40.0.30"}
    assert unknown == ["printer-9"]
    await engine.dispose()


async def test_a_label_two_machines_share_joins_neither(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL: the label "db" is the first label of names on two machines."""
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        ws = await host_machines.entity_expansion(db, "10.40.0.30")

    assert "db.other.example.test" in ws
    assert "db" not in ws
    await engine.dispose()


async def test_the_old_alias_read_answers_machine_membership(settings_kratos: Settings) -> None:
    """``entity_aliases`` keeps its name for its callers and reads the machine."""
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        aliases = await dossier_store.entity_aliases(db, "10.40.0.21")
        nobody = await dossier_store.entity_aliases(db, "printer-9")

    assert "10.40.0.21" not in aliases
    assert {"10.40.0.22", "10.40.3.21", "db"} <= set(aliases)
    assert "10.40.0.30" not in aliases
    assert nobody == []
    await engine.dispose()


# ---------------------------------------------------------------------------
# A name another machine holds
#
# t_host_summary reads host.name off documents. The store says which machine
# answers to that name. The read withholds a name only on positive evidence:
# the store puts the address on a machine that does not answer to the name,
# and a different live machine does.
# ---------------------------------------------------------------------------


async def test_a_name_another_machine_holds_is_withheld_from_an_address_on_a_different_machine(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        held = await host_machines.names_held_elsewhere(
            db, ["ws-7", "ws-7.example.test"], "10.40.0.21"
        )
        own = await host_machines.names_held_elsewhere(db, ["ws-7"], "10.40.0.30")
        # NEGATIVE CONTROL: this address joins "db" through its DNS name.
        by_dns = await host_machines.names_held_elsewhere(db, ["db"], "10.40.3.21")
        unknown_name = await host_machines.names_held_elsewhere(db, ["printer-9"], "10.40.0.21")

    assert held == {"ws-7": ("10.40.0.30",), "ws-7.example.test": ("10.40.0.30",)}
    assert own == {}
    assert by_dns == {}
    assert unknown_name == {}
    await engine.dispose()


async def test_an_address_the_store_does_not_know_keeps_the_name(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _two_machines(maker)

    async with maker() as db:
        unknown = await host_machines.names_held_elsewhere(db, ["ws-7"], "10.40.9.9")
        not_an_address = await host_machines.names_held_elsewhere(db, ["ws-7"], "not-an-address")

    assert unknown == {}
    assert not_an_address == {}
    await engine.dispose()


async def test_a_name_is_withheld_from_an_address_the_store_files_with_no_name(
    settings_kratos: Settings,
) -> None:
    """The agentless target: its own machine has no name, the agent's machine has one."""
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.40.0.75", "172.18.0.1", "10.60.0.9")
    await _sweep(maker, agents=[_DEPOT])
    rows = await _rows(maker)
    assert rows["ip:10.60.0.9"].name is None

    async with maker() as db:
        held = await host_machines.names_held_elsewhere(db, ["depot"], "10.60.0.9")

    assert held == {"depot": (rows["agent:a-depot"].primary_ip,)}
    await engine.dispose()


async def test_a_container_address_keeps_its_hosts_name(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    await _seed(maker, "10.40.0.75", "172.18.0.1", "172.18.0.7")
    await _sweep(
        maker,
        agents=[_DEPOT],
        sightings=[ContainerSighting(ip="172.18.0.7", agent_id="a-depot")],
    )

    async with maker() as db:
        held = await host_machines.names_held_elsewhere(db, ["depot"], "172.18.0.7")

    assert held == {}
    await engine.dispose()


# ---------------------------------------------------------------------------
# The label owners of one machine
#
# A host page sends twelve entity reads at once, and each one asked whether
# another machine shares a short label of this machine. The read loaded every
# machine row of the store to answer it (1866 rows on production), and twelve
# such reads in parallel took about 6 s. The read now asks the store for the
# rows whose text holds the label. The answer must not change: the reference
# below is the read as it was, kept here as the oracle.
# ---------------------------------------------------------------------------


def _reference_short_name(value: str) -> str:
    return value.strip().rstrip(".").split(".", 1)[0].casefold()


def _reference_fold(value: str) -> str:
    return value.strip().rstrip(".").casefold()


async def _reference_owners(db: AsyncSession) -> dict[str, set[str]]:
    """``label_owners`` and ``_live_names`` before 2026-11-24, verbatim."""
    rows = (await db.scalars(select(HostMachine).where(HostMachine.address_count > 0))).all()
    live: dict[int, tuple[HostMachine, set[str]]] = {}
    for row in rows:
        names = {
            _reference_fold(str(entry.get("value") or ""))
            for entry in (row.names_json or [])
            if isinstance(entry, dict) and entry.get("value")
        }
        if row.agent_name:
            names.add(_reference_fold(row.agent_name))
        live[row.id] = (row, names)
    declared = (
        await db.execute(
            select(HostDossier.machine_id, HostDossierField.operator_value)
            .join(HostDossierField, HostDossierField.dossier_id == HostDossier.id)
            .where(
                HostDossierField.field == "hostname",
                HostDossierField.operator_value.is_not(None),
                HostDossier.machine_id.is_not(None),
            )
        )
    ).all()
    for machine_id, value in declared:
        if isinstance(value, str) and value.strip() and machine_id in live:
            live[machine_id][1].add(_reference_fold(value))
    out: dict[str, set[str]] = {}
    for row, names in live.values():
        for name in names:
            out.setdefault(_reference_short_name(name), set()).add(row.machine_key)
    return out


async def _reference_expansion(
    db: AsyncSession, value: str, owners: dict[str, set[str]]
) -> list[str]:
    """``entity_expansion`` before 2026-11-24, on the reference owners."""
    text = value.strip()
    if not text:
        return []
    membership = await host_machines.resolve_membership(db, text)
    if membership is None:
        return [text]

    def unique(label: str) -> bool:
        return owners.get(label.casefold(), set()) <= {membership.key}

    out = [text]
    folded = {text.casefold()}
    for key in membership.entity_keys(label_is_unique=unique):
        if key.casefold() not in folded:
            folded.add(key.casefold())
            out.append(key)
    return out


# Labels that several machines share, in several cases and forms. "strasse"
# and "kiosk" also come from names that hold a character outside ASCII whose
# case fold is ASCII. "a_b" and "a%b" hold the LIKE wildcards.
_SHARED_LABELS = ("db", "web", "dc01", "printer", "ws-7", "strasse", "kiosk", "a_b", "a%b", "ss")
_DOMAINS = ("alpha.test", "Beta.TEST", "corp.example.test", "")
# Names that only some machines hold: the fold forms, the JSON escapes, and
# values that are not a plain host name.
_ODD_NAMES: tuple[object, ...] = (
    "STRAßE.alpha.test",
    "KIOSK.beta.test",
    "ﬁ.corp.example.test",
    "fi.alpha.test",
    '"q.alpha.test',
    "back\\slash.beta.test",
    "[x].alpha.test",
    "{a}.beta.test",
    "tab\there.alpha.test",
    "café.alpha.test",
    "CAFÉ.beta.test",
    "  ws-7.alpha.test  ",
    "dc01.alpha.test.",
    "axb.alpha.test",
    "a.b.c",
    ".",
    " ",
    "",
    42,
    True,
)


def _machine_rows(
    count: int,
) -> tuple[list[HostMachine], list[HostDossier], list[HostDossierField]]:
    """*count* machines with shared and unique labels, their dossiers and declared names."""
    rnd = random.Random(1124)
    machines: list[HostMachine] = []
    dossiers: list[HostDossier] = []
    fields: list[HostDossierField] = []

    def full(label: str) -> str:
        domain = rnd.choice(_DOMAINS)
        name = f"{label}.{domain}" if domain else label
        return rnd.choice((name, name.upper(), name.title()))

    for i in range(count):
        entries: list[object] = []
        for j in range(rnd.randint(0, 3)):
            roll = rnd.random()
            if roll < 0.35:
                entries.append({"value": full(rnd.choice(_SHARED_LABELS)), "source": "dns"})
            elif roll < 0.5:
                entries.append({"value": rnd.choice(_ODD_NAMES), "source": "other"})
            elif roll < 0.55:
                entries.append({"source": "dns"})
            elif roll < 0.58:
                entries.append("zzz.alpha.test")
            else:
                entries.append(
                    {"value": full(f"m{i:03d}" if j == 0 else f"m{i:03d}-{j}"), "source": "dhcp"}
                )
        agent = None
        if rnd.random() < 0.2:
            agent = full(rnd.choice((*_SHARED_LABELS, f"agent{i:03d}")))
        ip = f"10.{i // 200}.{i % 200}.5"
        machines.append(
            HostMachine(
                id=i + 1,
                machine_key=f"ip:{ip}",
                names_json=entries or None,  # type: ignore[arg-type]
                primary_ip=ip,
                agent_name=agent,
                address_count=0 if rnd.random() < 0.15 else 1,
            )
        )
        dossiers.append(
            HostDossier(id=i + 1, host_key=ip, ip=ip, machine_id=i + 1, address_kind="network")
        )
        if rnd.random() < 0.1:
            value = rnd.choice((full(rnd.choice(_SHARED_LABELS)), "  ", " kiosk.alpha.test "))
            fields.append(
                HostDossierField(dossier_id=i + 1, field="hostname", operator_value=value)
            )
    # A declared name on a dossier that no machine holds counts for no machine.
    dossiers.append(
        HostDossier(id=count + 1, host_key="10.99.0.1", ip="10.99.0.1", machine_id=None)
    )
    fields.append(
        HostDossierField(dossier_id=count + 1, field="hostname", operator_value="db.alpha.test")
    )
    return machines, dossiers, fields


async def _many_machines(maker: async_sessionmaker[AsyncSession], count: int) -> None:
    machines, dossiers, fields = _machine_rows(count)
    async with maker() as db:
        db.add_all(machines)
        await db.flush()
        db.add_all(dossiers)
        await db.flush()
        db.add_all(fields)
        await db.commit()


def _labels_of(membership: host_machines.Membership) -> list[str]:
    """The labels ``entity_expansion`` asks about: the rule of ``entity_keys``."""
    return [
        label for name in membership.names if (label := name.split(".", 1)[0]) and label != name
    ]


async def test_the_label_owners_of_each_machine_match_the_full_read(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    await _many_machines(maker, 360)

    async with maker() as db:
        owners = await _reference_owners(db)
        ips = (await db.scalars(select(HostDossier.ip).order_by(HostDossier.id))).all()
        compared = shared = 0
        for ip in ips:
            membership = await host_machines.resolve_membership(db, ip)
            if membership is None:
                continue
            labels = _labels_of(membership)
            wanted = {label.casefold() for label in labels}
            expected = {label: owners[label] for label in wanted if label in owners}
            assert await host_machines.label_owners(db, labels) == expected, ip
            assert await host_machines.entity_expansion(db, ip) == await _reference_expansion(
                db, ip, owners
            ), ip
            # The name path reads every machine row in resolve_membership. A third
            # of the machines keeps the test short.
            for name in membership.names[:2] if compared % 3 == 0 else ():
                assert await host_machines.entity_expansion(db, name) == await _reference_expansion(
                    db, name, owners
                ), name
            compared += 1
            shared += any(len(expected.get(label, set()) - {membership.key}) for label in wanted)
        # Each probe: a shared label, a fold form, a wildcard, a JSON escape,
        # a value that is not a host name, and a label that no machine holds.
        for probe in (
            "db",
            "DB",
            "strasse",
            "kiosk",
            "fi",
            "ss",
            "a_b",
            "a%b",
            '"q',
            "back\\slash",
            "[x]",
            "{a}",
            "tab\there",
            "café",
            "42",
            "true",
            "zzz",
            "nobody",
            " ",
            "",
        ):
            expected = (
                {probe.casefold(): owners[probe.casefold()]} if probe.casefold() in owners else {}
            )
            assert await host_machines.label_owners(db, [probe]) == expected, probe

    # The store holds both cases, or the comparison proves nothing.
    assert compared > 300
    assert shared > 50
    assert compared - shared > 50
    await engine.dispose()


def test_the_fold_characters_are_every_character_that_folds_to_ascii() -> None:
    """The SQL filter of ``label_owners`` names each of them. A new Unicode table can add one."""
    derived = {
        chr(code)
        for code in range(128, sys.maxunicode + 1)
        if all(" " <= ch <= "~" for ch in chr(code).casefold())
    }
    assert derived == set(host_machines._ASCII_FOLDS)


async def test_the_expansion_reads_only_the_machine_rows_that_hold_its_labels(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guard of the cause: the expansion of an address reads no full machine table.

    A spy keeps each statement that reads the machine table. The test runs
    each one again and counts its rows. The full read returned each live row
    of the store, 203 here.
    """
    engine, maker = await _db(settings_kratos)
    named = [(f"10.97.{n // 200}.{n % 200}", f"m{n:03d}.alpha.test") for n in range(200)]
    async with maker() as db:
        for n, (ip, name) in enumerate(
            [
                *named,
                ("10.98.0.1", "solo.alpha.test"),
                ("10.98.0.2", "pair.alpha.test"),
                ("10.98.0.3", "PAIR.beta.test"),
            ],
            start=1,
        ):
            db.add(
                HostMachine(
                    id=900 + n,
                    machine_key=f"ip:{ip}",
                    names_json=[{"value": name, "source": "dns"}],
                    primary_ip=ip,
                    address_count=1,
                )
            )
            await db.flush()
            db.add(HostDossier(host_key=ip, ip=ip, machine_id=900 + n, address_kind="network"))
        await db.commit()

    def no_full_read(db: AsyncSession) -> None:
        raise AssertionError("the expansion of an address read every machine row")

    monkeypatch.setattr(host_machines, "_live_names", no_full_read)
    statements: list[tuple[str, Any]] = []

    def spy(*args: Any) -> None:
        statement, parameters = args[2], args[3]
        if "FROM host_machine" in statement:
            statements.append((statement, parameters))

    async def rows_read(ip: str) -> tuple[list[str], int]:
        statements.clear()
        event.listen(engine.sync_engine, "after_cursor_execute", spy)
        try:
            async with maker() as db:
                keys = await host_machines.entity_expansion(db, ip)
        finally:
            event.remove(engine.sync_engine, "after_cursor_execute", spy)
        count = 0
        async with engine.connect() as conn:
            for statement, parameters in statements:
                count += len((await conn.exec_driver_sql(statement, parameters)).all())
        return keys, count

    solo, solo_rows = await rows_read("10.98.0.1")
    pair, pair_rows = await rows_read("10.98.0.2")

    # One row for the address, one for the label of the machine itself.
    assert "solo" in solo
    assert solo_rows == 2
    # NEGATIVE CONTROL: the narrow read still finds the other machine that
    # answers to the label, so the label does not join.
    assert "pair" not in pair
    assert pair_rows == 3
    await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [90, 150, 520])
async def test_the_expansion_of_a_machine_with_many_names_does_not_fail(
    settings_kratos: Settings, count: int
) -> None:
    """A machine with about 490 names made each entity read of it fail on SQLite.

    Each label adds two LIKE terms to one OR, and SQLite refuses an expression
    tree deeper than 1000 (review 2026-11-25). Above the cap the check reads
    every row, as before the candidate filter. 90 names take the filter, 150
    and 520 take the full read, and each gives the owner of a shared label.
    """
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        many = [{"value": f"h{n}.corp.test", "source": "dns"} for n in range(count)]
        db.add(
            HostMachine(
                id=1,
                machine_key="ip:192.0.2.1",
                names_json=many,
                primary_ip="192.0.2.1",
                address_count=1,
            )
        )
        db.add(
            HostMachine(
                id=2,
                machine_key="ip:192.0.2.2",
                names_json=[{"value": "H7.other.test", "source": "dns"}],
                primary_ip="192.0.2.2",
                address_count=1,
            )
        )
        await db.flush()
        db.add(
            HostDossier(host_key="192.0.2.1", ip="192.0.2.1", machine_id=1, address_kind="network")
        )
        db.add(
            HostDossier(host_key="192.0.2.2", ip="192.0.2.2", machine_id=2, address_kind="network")
        )
        await db.commit()
    async with maker() as db:
        owners = await host_machines.label_owners(db, {f"h{n}" for n in range(count)})
        keys = await host_machines.entity_expansion(db, "192.0.2.1")
    await engine.dispose()
    assert owners["h7"] == {"ip:192.0.2.1", "ip:192.0.2.2"}
    assert owners["h3"] == {"ip:192.0.2.1"}
    assert "192.0.2.1" in keys
