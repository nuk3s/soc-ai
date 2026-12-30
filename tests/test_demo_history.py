"""The generated history of the public demo, its clock, and the baselines from it.

``scripts/demo/build_history.py`` writes the records and computes the baselines.
``scripts/demo/history_file.py`` holds the clock of the records, and
``soc_ai/demo/fixtures.py`` moves the baselines. A visitor compares the three on one page,
so these tests hold them to one another.
"""

from __future__ import annotations

import asyncio
import bisect
import functools
import json
import re
import sqlite3
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import build_history as hist
from scripts.demo import (
    build_story,
    corrections,
    demo_answers,
    history_file,
    mock_es,
    story_states,
)
from scripts.demo import story as st
from soc_ai.config import Settings
from soc_ai.demo import fixtures as fx
from soc_ai.demo.catalog_trail import CATALOG_HUNT_ID

REPO = Path(__file__).resolve().parents[1]
_HOUR = timedelta(hours=1)

# Days between the build and the start of the demo. The last ones start at night, at the
# weekend, and on each side of the step to one more week.
STARTS = (0.0, 0.2, 1.5, 3.0, 4.99, 5.01, 5.9, 9.0, 40.6)

Docs = list[dict[str, Any]]


def _ms(at: datetime) -> int:
    return history_file.to_ms(at)


def _at(doc: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(doc["_source"]["@timestamp"])


@pytest.fixture(scope="module")
def docs() -> Docs:
    return hist.documents()


@pytest.fixture(scope="module")
def path(docs: Docs, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    out = tmp_path_factory.mktemp("history") / "history.db"
    hist.write_history(out, docs)
    yield out
    _stored.cache_clear()
    _moved.cache_clear()


@functools.lru_cache(maxsize=1)
def _stored(path: Path) -> tuple[int, list[tuple[int, str, str, dict[str, Any]]]]:
    """The anchor and the records of the file, in the order of the time. One read serves
    each start time, because no test writes to the file."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        (anchor,) = db.execute("SELECT value FROM meta WHERE key = 'anchor_ms'").fetchone()
        rows = db.execute("SELECT ts, idx, id, body FROM doc ORDER BY ts, rowid").fetchall()
    finally:
        db.close()
    return int(anchor), [(ts, index, doc_id, json.loads(body)) for ts, index, doc_id, body in rows]


@functools.lru_cache(maxsize=2)
def _moved(path: Path, shift: int) -> tuple[list[int], Docs]:
    """The stored times, and each record at its time after the move by whole weeks."""
    _, rows = _stored(path)
    return [ts for ts, *_ in rows], [
        {
            "_index": index,
            "_id": doc_id,
            "_source": {**source, "@timestamp": history_file.to_text(ts + shift)},
        }
        for ts, index, doc_id, source in rows
    ]


def _visible(path: Path, now: datetime, *, start: datetime | None = None) -> Docs:
    """The records that the fake grid shows at ``now`` in a process of ``start``.

    The tests share the records, so a test only reads them.
    """
    anchor, _ = _stored(path)
    shift = history_file.week_shift_ms(anchor, _ms(start or now))
    times, records = _moved(path, shift)
    return records[: bisect.bisect_right(times, _ms(now) - shift)]


# --- the records ---------------------------------------------------------------


def test_the_same_seed_gives_the_same_bytes(docs: Docs, path: Path, tmp_path: Path) -> None:
    """A second build in a new process, with no package outside the standard library.

    The image writes the file in a build stage, so the tool must need nothing else.
    """
    again = tmp_path / "again.db"
    done = subprocess.run(
        [sys.executable, "-S", "scripts/demo/build_history.py", "--out", str(again)],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert again.read_bytes() == path.read_bytes()
    assert hist.digest(hist.documents(seed=hist.SEED + 1)) != hist.digest(docs)


@pytest.mark.skipif(
    not (REPO / "scripts/build-public-mirror.sh").exists(),
    reason="mirror build script not in this tree (public clone): no leak-pattern source",
)
def test_the_history_file_passes_the_leak_gate_and_stays_small(path: Path) -> None:
    """The gate reads each value of the file. It runs in a process of its own, because the
    coverage tracer of the suite takes as long as the gate and measures no line of it."""
    code = (
        "import json, sys; from pathlib import Path; from scripts.demo import data_gate; "
        "print(json.dumps(data_gate.problems(Path(sys.argv[1]))))"
    )
    done = subprocess.run(
        [sys.executable, "-c", code, str(path)],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == []
    assert path.stat().st_size < 50 * 1024 * 1024


def test_no_address_has_two_machines(docs: Docs) -> None:
    """The records name the machines of the story, each with its own address and agent."""
    seen: dict[str, set[tuple[str, ...]]] = defaultdict(set)
    internal: set[str] = set()
    for doc in docs:
        source = doc["_source"]
        for side in ("source", "destination"):
            address = (source.get(side) or {}).get("ip")
            if address and address.startswith("10."):
                internal.add(address)
        if "agent" in source:
            host = source["host"]
            seen[host["ip"][0]].add((host["name"], *host["mac"], source["agent"]["id"]))
    assert internal <= set(st.BY_IP)
    assert {ip: len(names) for ip, names in seen.items() if len(names) != 1} == {}
    for ip, names in seen.items():
        machine = st.BY_IP[ip]
        assert names == {(machine.name, st.mac_of(machine), st.agent_id_of(machine))}
    assert set(seen) == {m.ip for m in st.MACHINES if m.agent}


def test_the_history_holds_none_of_the_story(docs: Docs) -> None:
    """The attack, the accounts and the ports that the story calls new are not ordinary."""
    text = "\n".join(str(d["_source"]) for d in docs)
    attack = (st.EMOTET_C2, st.DROPPER_HOST, st.QUASAR_C2, st.TEAM_SERVER, st.TOR_EXIT)
    for value in (
        *attack,
        st.R2_STORAGE,
        st.PYPI_MIRROR,
        st.REMOTE_TOOL_HOST,
        st.DOWNLOAD_HOST,
        "10.20.30.77",
    ):
        assert f"'{value}'" not in text, value
    assert st.KERBEROAST_ACCOUNT not in text
    served = {
        (d["_source"]["destination"]["ip"], d["_source"]["destination"]["port"])
        for d in docs
        if d["_source"]["event"]["dataset"] == "zeek.conn"
    }
    assert not {(st.ip_of("prn-02"), p) for p in (8443, 8611, 515)} & served
    assert (st.ip_of("cam-lobby"), 8000) not in served
    # jump01 logged on to fs01 for the first time in the story.
    assert not [
        d
        for d in docs
        if (d["_source"].get("source") or {}).get("ip") == st.ip_of("jump01")
        and (d["_source"].get("destination") or {}).get("ip") == st.ip_of("fs01")
    ]


# --- the clock -----------------------------------------------------------------


def _out_of_office(docs: Docs) -> int:
    """The programs that a workstation started at night or at the weekend."""
    desks = {m.name for m in st.MACHINES if m.kind == "workstation"}
    return sum(
        not (_at(d).weekday() < 5 and 7 <= _at(d).hour < 18)
        for d in docs
        if "process" in d["_source"] and d["_source"]["host"]["name"] in desks
    )


@pytest.mark.parametrize("days", STARTS)
def test_the_office_hours_stay_in_place_for_each_start(path: Path, days: float) -> None:
    now = hist.END + timedelta(days=days)
    seen = _visible(path, now)
    assert _out_of_office(seen) == 0
    first, last = _at(seen[0]), _at(seen[-1])
    assert timedelta(days=19) <= now - first <= timedelta(days=26)
    # The servers never sleep, so the newest record is young at each hour.
    assert timedelta(0) <= now - last < timedelta(minutes=30)


def test_a_move_by_the_exact_time_puts_the_office_at_work_at_night(docs: Docs) -> None:
    """The control: the check above sees the fault that the whole weeks prevent."""
    moved = [
        {
            "_source": {
                **d["_source"],
                "@timestamp": history_file.to_text(_ms(_at(d) + timedelta(hours=12))),
            }
        }
        for d in docs[:20_000]
    ]
    assert _out_of_office(moved) > 100


def test_a_demo_that_lives_for_two_days_still_gets_new_records(path: Path) -> None:
    for days in STARTS:
        start = hist.END + timedelta(days=days)
        end = start + timedelta(days=2)
        seen = _visible(path, end, start=start)
        assert end - _at(seen[-1]) < _HOUR, days
        assert sum(_at(d) > start for d in seen) > 2_000, days


def test_the_two_clocks_of_the_history_agree() -> None:
    """The fake grid runs without this package, so each side holds the rule itself."""
    anchor = hist.END.replace(tzinfo=None)
    for hours in range(-400, 1400, 7):
        now = anchor + timedelta(hours=hours, seconds=17)
        grid = history_file.week_shift_ms(_ms(anchor), _ms(now))
        assert fx.week_shift(anchor, now) == timedelta(milliseconds=grid)
        assert grid % history_file.WEEK_MS == 0


# --- the baselines -------------------------------------------------------------


@pytest.fixture(scope="module")
def facts() -> dict[str, Any]:
    return hist.load_facts()


def test_the_facts_belong_to_the_records(docs: Docs, facts: dict[str, Any]) -> None:
    """After a change of the generator, run build_history.py --facts and build_story.py."""
    assert facts["digest"] == hist.digest(docs)
    assert facts["records"] == len(docs)
    assert facts["hosts"] == hist._host_counts(docs)


def test_the_baselines_are_what_soc_ai_computes(
    docs: Docs, facts: dict[str, Any], tmp_path: Path
) -> None:
    """The profile build of the product gives the stored rows.

    Three hosts, for the speed of the test: the rows of a host read only the records that
    name it.
    """
    names = ("jump01", "build01", "ws-fin-02")
    keys = {*names, *(st.ip_of(n) for n in names)}

    def names_one(source: dict[str, Any]) -> bool:
        ends = {(source.get(side) or {}).get("ip") for side in ("source", "destination")}
        return bool((ends | {source["host"]["name"]}) & keys)

    rows = asyncio.run(hist._profiles([d for d in docs if names_one(d["_source"])], tmp_path))

    def of(found: Docs) -> Docs:
        return [row for row in found if row["entity_key"] in keys]

    assert len(of(rows)) >= 3 * 9
    assert of(rows) == of(facts["profiles"])


def test_each_machine_has_a_baseline_and_the_new_address_is_still_learning(
    facts: dict[str, Any],
) -> None:
    rates = {
        r["entity_key"]: r["coverage"]
        for r in facts["profiles"]
        if r["dimension"] == "connection_rate"
    }
    assert set(rates) == set(st.BY_IP)
    assert {ip for ip, state in rates.items() if state != "measured"} == {"10.20.30.77"}


@pytest.mark.parametrize("days", STARTS)
def test_a_baseline_states_the_records_that_the_grid_shows(path: Path, days: float) -> None:
    """Each hour of the stored series is the count of the flows on the grid, at any start."""
    now = (hist.END + timedelta(days=days)).replace(tzinfo=None)
    doc = fx.rebase_document(fx.load_fixtures(), now)
    seen = _visible(path, now)
    flows: dict[str, Counter[datetime]] = defaultdict(Counter)
    for record in seen:
        source = record["_source"]
        if source["event"]["dataset"] == "zeek.conn":
            hour = _at(record).replace(minute=0, second=0, microsecond=0)
            flows[source["source"]["ip"]][hour] += 1
    limit = (now - timedelta(hours=24)).replace(tzinfo=UTC)
    checked = 0
    for name in ("ws-fin-02", "jump01", "web01", "dc01"):
        ip = st.ip_of(name)
        (row,) = (
            r
            for r in doc["tables"]["entity_profiles"]
            if r["entity_key"] == ip and r["dimension"] == "connection_rate"
        )
        series = row["vector_json"]["hourly"]
        start = datetime.fromisoformat(series["start"])
        assert len(series["counts"]) >= 18 * 24
        for n, count in enumerate(series["counts"]):
            hour = start + n * _HOUR
            assert hour + _HOUR <= limit
            if count is not None:
                assert flows[ip][hour] == count, (name, hour)
                checked += 1
    assert checked > 1500


@pytest.mark.parametrize("days", STARTS)
def test_no_baseline_states_a_time_after_its_window(days: float) -> None:
    now = (hist.END + timedelta(days=days)).replace(tzinfo=None)
    raw = fx.load_fixtures()
    doc = fx.rebase_document(raw, now)
    weekly = set(raw["weekly_profiles"])

    def times(node: Any) -> list[datetime]:
        if isinstance(node, dict):
            return [t for value in node.values() for t in times(value)]
        if isinstance(node, str) and fx._ISO_DATETIME.match(node):
            return [fx._parse_naive_utc(node)]
        return []

    found = [
        t
        for row in doc["tables"]["entity_profiles"]
        if row["id"] in weekly
        for t in times(row["vector_json"])
    ]
    assert len(found) > 900
    assert max(found) <= now - timedelta(hours=24)


def test_a_file_with_no_history_rows_moves_as_before() -> None:
    """The rule reads ``weekly_profiles`` only. Each other row moves by the exact time."""
    raw = {
        "version": 2,
        "anchor": "2026-10-22T12:00:00+00:00",
        "tables": {
            "entity_profiles": [
                {
                    "id": 1,
                    "vector_json": {"hourly": {"start": "2026-10-20T12:00:00", "counts": [1]}},
                }
            ]
        },
    }
    doc = fx.rebase_document(raw, datetime(2026, 10, 25, 3, 0))
    (row,) = doc["tables"]["entity_profiles"]
    assert row["vector_json"] == {"hourly": {"start": "2026-10-23T03:00:00", "counts": [1]}}


# --- the story and its records ---------------------------------------------------


def test_the_host_page_and_the_history_state_one_number(facts: dict[str, Any]) -> None:
    doc = fx.load_fixtures()
    for ip, found in facts["hosts"].items():
        peers = doc["traffic"]["hosts"][ip]["peers"]
        assert [p for p in peers if "since" not in p] == found["peers"]
    dossiers = {row["ip"]: row["event_count"] for row in doc["tables"]["host_dossier"]}
    assert {ip: dossiers[ip] for ip in facts["hosts"]} == {
        ip: found["events"] for ip, found in facts["hosts"].items()
    }


def test_the_hours_of_the_host_page_are_the_hours_of_the_baseline() -> None:
    """The page draws its volume from ``traffic``, next to the baseline of the same host.

    A workstation answers nobody, so its connections are the ones that its baseline counts.
    """
    doc = fx.load_fixtures()
    series = {
        r["entity_key"]: r["vector_json"]["hourly"]
        for r in doc["tables"]["entity_profiles"]
        if r["dimension"] == "connection_rate"
    }
    for machine in st.MACHINES:
        if machine.first_days < hist.DAYS:
            continue
        hours = doc["traffic"]["hosts"][machine.ip]["hours"]
        # The volume of the page is the sum of its peers, so the model holds each peer.
        peers = [p for p in doc["traffic"]["hosts"][machine.ip]["peers"] if "since" not in p]
        assert sum(p["per_day"] for p in peers) == pytest.approx(sum(hours["weekday"]), abs=0.3)
        if machine.kind != "workstation":
            assert min(map(len, hours.values())) == 24
            continue
        start = datetime.fromisoformat(series[machine.ip]["start"])
        counts: dict[tuple[str, int], list[int]] = defaultdict(list)
        for n, count in enumerate(series[machine.ip]["counts"]):
            at = start + n * _HOUR
            counts[("weekday" if at.weekday() < 5 else "weekend", at.hour)].append(count)
        assert set(hours["weekend"]) == {0.0}, machine.name
        for (part, hour), found in counts.items():
            assert abs(sum(found) / len(found) - hours[part][hour]) < 0.5, (machine.name, hour)


@pytest.mark.parametrize(
    ("start", "name"),
    [
        (start, name)
        for start in ("2026-12-23T14:10", "2026-12-23T03:10", "2026-12-20T03:10")
        for name in ("ws-mkt-01", "jump01", "dc01")
    ],
)
def test_the_volume_of_the_host_page_is_the_volume_of_the_history(
    path: Path, start: str, name: str
) -> None:
    """The last 24 hours of the page beside the flows on the grid, on a weekday and a Sunday."""
    from soc_ai.webui.host_activity import _VOLUME_INTERVAL, _conn_aggs, _conn_query

    now = datetime.fromisoformat(start).replace(tzinfo=UTC)
    model = mock_es.load_fixture(fx.DEFAULT_FIXTURES, now=now).traffic
    ip = st.ip_of(name)
    host = model["hosts"][ip]
    # The story and the gap of the sensor come on top. This test compares the ordinary days.
    ordinary = {"hosts": {ip: {**host, "peers": [p for p in host["peers"] if "since" not in p]}}}
    body = {
        "query": _conn_query(ip, "now-24h"),
        "aggs": _conn_aggs(ip, _VOLUME_INTERVAL["24h"], "now-24h"),
        "size": 0,
    }
    found = mock_es.search_docs(body, [], traffic=ordinary, now=now)
    volume = {b["key"]: b["doc_count"] for b in found["aggregations"]["volume"]["buckets"][1:-1]}
    seen: Counter[int] = Counter()
    for doc in _visible(path, now):
        ends = [(doc["_source"].get(s) or {}).get("ip") for s in ("source", "destination")]
        if doc["_source"]["event"]["dataset"] == "zeek.conn" and ip in ends:
            hour = _at(doc).replace(minute=0, second=0, microsecond=0)
            seen[_ms(hour)] += 1
    busy = {at for at, n in seen.items() if at in volume and n > 0}
    assert {at for at, n in volume.items() if n > 0} == busy
    total = sum(n for at, n in seen.items() if at in volume)
    assert abs(sum(volume.values()) - total) <= 0.25 * total


def test_the_event_count_of_a_host_covers_the_days_that_its_page_names(
    docs: Docs, facts: dict[str, Any]
) -> None:
    """The page prints "events in the last 14 days", and a reader can count them."""
    days = Settings.model_fields["dossier_lookback_days"].default
    ip = st.ip_of("jump01")
    since = hist.END - timedelta(days=days)
    named = [
        d["_source"]
        for d in docs
        if _at(d) >= since
        and ip
        in (
            (d["_source"].get("source") or {}).get("ip"),
            (d["_source"].get("destination") or {}).get("ip"),
            *(d["_source"]["host"].get("ip") or ()),
        )
    ]
    assert facts["hosts"][ip]["events"] == len(named) > 900
    assert facts["hosts"][ip]["agent_events"] == sum(
        "agent" in s and ip in s["host"]["ip"] for s in named
    )


def test_a_departure_names_the_baseline_of_its_host_and_its_records() -> None:
    doc = fx.load_fixtures()
    grid = {d["_id"]: d["_source"] for d in [*doc["alerts"], *doc["documents"]]}
    medians = {
        r["entity_key"]: r["vector_json"]["work"]["median"]
        for r in doc["tables"]["entity_profiles"]
        if r["dimension"] == "connection_rate"
    }
    bare = []
    for row in doc["tables"]["entity_observations"]:
        ids = row["document_ids"] or []
        assert set(ids) <= set(grid), row["id"]
        if row.get("statistic") == "connections_per_hour":
            assert row["baseline_value"] == medians[row["entity_key"]], row["id"]
            assert f"baseline is {row['baseline_value']:g}." in row["summary"]
        if not ids:
            bare.append(row["kind"])
    # Only a host with no record at all, and the two chains with receipts, name no document.
    assert set(bare) == {"below_baseline", "logon_chain"}


def _joined(path: Path, now: datetime) -> list[dict[str, Any]]:
    """The records of the fixture file and of the history, as one grid at ``now``."""
    low, high = (now - (hist.END - at.replace(tzinfo=UTC)) for at in (st.GAP_START, st.GAP_END))
    ordinary = [d["_source"] for d in _visible(path, now) if not low <= _at(d) < high]
    return [
        d["_source"] for d in mock_es.load_fixture(fx.DEFAULT_FIXTURES, now=now).docs
    ] + ordinary


def _flows(
    grid: list[dict[str, Any]], src: str, dst: str, port: int, start: datetime, end: datetime
) -> int:
    return sum(
        s["event"]["dataset"] == "zeek.conn"
        and (s["source"]["ip"], s["destination"]["ip"], s["destination"]["port"])
        == (src, dst, port)
        and start <= datetime.fromisoformat(s["@timestamp"]) <= end
        for s in grid
    )


def test_no_departure_depends_on_the_hour_of_the_start() -> None:
    """The story moves by the exact time of the start, and the active hours of a host do not.

    A departure from the active hours was false for 4 to 6 of 9 hosts at each start time.
    """
    tables = fx.load_fixtures()["tables"]
    words = ("in an hour it has not used", "office hours", "at night")
    for row in tables["entity_observations"]:
        assert row["kind"] != "off_hours", row["id"]
        assert not [w for w in words if w in row["summary"]], row["id"]
    assert not [lead["id"] for lead in tables["leads"] if "off_hours" in lead["kinds_json"]]


@pytest.mark.parametrize("days", STARTS)
def test_a_search_for_a_spike_gives_its_count_beside_the_history(path: Path, days: float) -> None:
    """The ordinary flows of the host go on in the same hour, and must not change the count."""
    now = hist.END + timedelta(days=days)
    grid = _joined(path, now)
    rows = [
        r
        for r in fx.rebase_document(fx.load_fixtures(), now)["tables"]["entity_observations"]
        if r["kind"] == "above_baseline"
    ]
    assert {r["id"] for r in rows} == set(build_story.SPIKES)
    for row in rows:
        spike = build_story.SPIKES[row["id"]]
        born = fx._parse_naive_utc(row["born_at"]).replace(tzinfo=UTC)
        ends = (st.ip_of(spike.host), spike.peer_ip, spike.port)
        assert f"{spike.count} connections to {spike.peer} on tcp/{spike.port}" in row["summary"]
        assert _flows(grid, *ends, born - _HOUR, born) == spike.count == row["statistic_value"]


@pytest.mark.parametrize("days", STARTS)
def test_a_silent_agent_has_no_record_in_its_hours_beside_the_history(
    path: Path, days: float
) -> None:
    """A visitor who searches the hours of the silence finds what the observation says."""
    now = hist.END + timedelta(days=days)
    grid = _joined(path, now)
    rows = {
        r["id"]: r
        for r in fx.rebase_document(fx.load_fixtures(), now)["tables"]["entity_observations"]
        if r["kind"] == "telemetry_silence"
    }
    assert set(rows) == set(build_story.SILENCES)
    for oid, silence in build_story.SILENCES.items():
        end = fx._parse_naive_utc(rows[oid]["born_at"]).replace(tzinfo=UTC)
        start = end - silence.hours * _HOUR
        logs = [
            datetime.fromisoformat(s["@timestamp"])
            for s in grid
            if s["event"]["dataset"] == "elastic_agent" and s["host"]["name"] == silence.host
        ]
        assert not [at for at in logs if start <= at < end]
        assert sum(start - _HOUR <= at < start for at in logs) == 5
        assert sum(end <= at < end + _HOUR for at in logs) == 5
        ip = st.ip_of(silence.host)
        seen = sum(
            s["event"]["dataset"] == "zeek.conn"
            and ip in (s["source"]["ip"], s["destination"]["ip"])
            and start <= datetime.fromisoformat(s["@timestamp"]) < end
            for s in grid
        )
        assert seen > 0
    it, bkp = st.ip_of("ws-it-02"), st.ip_of("bkp01")
    end = fx._parse_naive_utc(rows[18]["born_at"]).replace(tzinfo=UTC)
    count = _flows(grid, it, bkp, 22, end - 3 * _HOUR, end)
    assert f"saw {count} connections from ws-it-02 to bkp01" in rows[18]["summary"]


def test_the_extra_logon_of_the_backup_account_is_one_more_at_each_start_hour(path: Path) -> None:
    """The story moves by the exact time of the start, and the nightly backup stays at 01 UTC.

    The hunt said "outside its backup window". The extra logon falls inside the backup hour
    for a start between 06 and 07 UTC.
    """
    [hunt] = [h for h in fx.load_fixtures()["hunts"] if h["id"] == story_states.H_SUSPICIOUS]
    [finding] = hunt["report"]["findings"]
    stated = " ".join([hunt["narrative"], finding["title"], finding["detail"]])
    assert "one time more than its backup needs" in finding["title"]
    assert not re.search(r"outside|window|office hours|at night\b|daytime", stated)
    inside = set()
    for hour in range(24):
        now = hist.END + timedelta(days=1, hours=hour - hist.END.hour, minutes=30)
        logons = [
            datetime.fromisoformat(s["@timestamp"])
            for s in _joined(path, now)
            if (s.get("user") or {}).get("name") == st.BACKUP_ACCOUNT
            and s["host"].get("name") == "fs01"
        ]
        extra = now - timedelta(hours=5)
        nightly = [at for at in logons if abs(at - extra) > timedelta(seconds=1)]
        assert len(logons) == len(nightly) + 1, hour
        assert {at.hour for at in nightly} == {1}
        assert len({at.date() for at in nightly}) == len(nightly) >= 20
        if extra.hour == 1:
            inside.add(hour)
    # The control: at this start hour the old title was false.
    assert inside == {6}


def test_the_grid_gap_of_the_story_holds_no_telemetry() -> None:
    """The story says that the sensor recorded nothing for six hours."""
    inside = [
        d["_id"]
        for d in fx.load_fixtures()["documents"]
        if st.GAP_START <= fx._parse_naive_utc(d["_source"]["@timestamp"]) < st.GAP_END
        and d["_source"]["event"]["module"] == "zeek"
    ]
    assert inside == []


def test_each_alert_context_states_which_end_is_internal() -> None:
    """A documentation address is no internal address, and the page needs the flag."""
    checked = 0
    for run in fx.load_fixtures()["investigations"]:
        contexts = [e for e in run["events"] if e["kind"] == "enriched_alert_context"]
        assert contexts, run["id"]
        for event in run["events"]:
            if event["kind"] != "enriched_alert_context":
                continue
            alert, flags = event["payload"]["alert"], event["payload"]["enrichments"]
            for ip in filter(None, (alert.get("source_ip"), alert.get("destination_ip"))):
                assert flags[ip]["internal"] is (ip in st.BY_IP), (run["id"], ip)
                checked += 1
    assert checked > 60


# --- the origin of each record ----------------------------------------------------

_RECORDED = {
    "investigations": {
        "01DEMOW495Q7GD3D8WTEJ934AY",
        "01DEMOJPTBNRKE8YPZR83GJQ1R",
        "01DEMOQ4AEYPXS2WFB1DGEAD7G",
        "01DEMOP0S0DBWC0EW342F59G08",
        "01DEMOPGZVMA2X3SZFE25S10GS",
        "01DEMOP3XD42HDDHRAK52AD0PH",
        "01DEMOMN84EQQ566EMY50AFMFS",
        "01DEMO8GD7CWRX6QSRMFWGQX8S",
    },
    "hunts": set(),
    "backtests": {"01KXCD4YXTRPFFW7HBRZWEXQ90"},
    "hunt_schedules": set(),
    "quality_snapshots": set(),
    "replays": {"9N6cTp8BwxVkvmc70vrs", "8N6cTp8BwxVkvmc70vrZ"},
}


@pytest.mark.parametrize("section", sorted(_RECORDED))
def test_each_seeded_record_states_where_it_comes_from(section: str) -> None:
    doc = fx.load_fixtures()
    key = fx._MARKED_SECTIONS[section]
    assert doc[section]
    assert {row["origin"] for row in doc[section]} <= {"recorded", "sample"}
    found = {
        row[key] for row in doc[section] if fx.record_origin(doc, section, row[key]) != "sample"
    }
    assert found == _RECORDED[section]


def test_the_origin_of_a_table_row_of_a_code_row_and_of_an_unknown_record() -> None:
    doc = fx.load_fixtures()
    assert fx.record_origin(doc, "leads", doc["tables"]["leads"][0]["id"]) == "sample"
    assert fx.record_origin(doc, "hunts", CATALOG_HUNT_ID) == "sample"
    # A record that a visitor made is neither.
    assert fx.record_origin(doc, "investigations", "01VISITOR") is None
    assert fx.record_origin(doc, "leads", 99_999) is None
    assert fx.record_origin(None, "investigations", "01VISITOR") is None
    # A row with no mark never passes as a recording.
    assert fx.record_origin({"hunts": [{"id": "h"}]}, "hunts", "h") == "sample"


# What a recording of the test grid says of a host that the grid did not know, and of a rule
# or a pair with no earlier record.
_NEW_HOST = re.compile(
    r"no (?:prior )?baseline|first-seen (?:internal )?host\b(?! pair)|\(first-seen"
    r"|no prior observations|no host(?: summary| observations)|no hostname(?:,| or)"
    r"|no other alerts or (?:prior|historical)|returned no observations|observations=false"
    r"|no endpoint(?:/| logs)|sends no process events",
    re.IGNORECASE,
)
_NEW_RULE = re.compile(r"never fired|total_fires=0|first-seen (?:rule|in 30|alert)", re.IGNORECASE)
_NEW_PAIR = re.compile(
    r"pair is first-seen|pairing is first-seen|no older traffic|no prior (?:events|activity)"
    r"|first observed interaction|novel pairing",
    re.IGNORECASE,
)
# What it says of the earlier alerts of a rule.
_ACKED = re.compile(r"acked|acknowledged as benign", re.IGNORECASE)


def _ends(source: dict[str, Any]) -> set[Any]:
    return {(source.get(end) or {}).get("ip") for end in ("source", "destination")}


def _rule(source: dict[str, Any]) -> str:
    return str((source.get("rule") or source.get("notice") or {}).get("name") or "") or str(
        (source.get("notice") or {}).get("note")
    )


def test_no_sample_investigation_states_a_history_that_the_grid_contradicts(docs: Docs) -> None:
    """The test grid of the recordings held almost no history. The demo holds four weeks.

    The test reads what an investigation states. Its steps keep the results of the test grid.
    """
    doc = fx.load_fixtures()
    alerts = {a["_id"]: a["_source"] for a in doc["alerts"]}
    grid = [d["_source"] for d in [*docs, *doc["documents"]]]
    checked = 0
    # The replay demo plays the last three for a new investigation of their alerts.
    replays = [
        {**r["investigation"], "origin": "recorded", "events": r["events"]} for r in doc["replays"]
    ]
    for inv in [*doc["investigations"], *replays]:
        alert = alerts.get(inv["alert_es_id"])
        if inv["origin"] != "recorded" or alert is None:
            continue
        stated = [inv["summary"], inv["report"]] + [
            e["payload"]
            for e in inv["events"]
            if e["kind"] in ("triage_report", "investigation_transcript", "citation_validation")
        ]
        text = json.dumps(stated, ensure_ascii=False)
        at = alert["@timestamp"]
        before = [s for s in grid if s["@timestamp"] < at]
        assert sum(inv["src_ip"] in _ends(s) for s in before) > 1000
        assert not _NEW_HOST.search(text), (inv["id"], _NEW_HOST.search(text))
        fired = [s for s in alerts.values() if _rule(s) == inv["rule_name"]]
        if any(s["@timestamp"] < at for s in fired):
            assert not _NEW_RULE.search(text), (inv["id"], _NEW_RULE.search(text))
        day = (_at({"_source": alert}) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")
        pair = {inv["src_ip"], inv["dest_ip"]}
        if any(_ends(s) == pair and s["@timestamp"] < day for s in before):
            assert not _NEW_PAIR.search(text), (inv["id"], _NEW_PAIR.search(text))
        if not any(s["event"]["acknowledged"] for s in fired):
            assert not _ACKED.search(text), (inv["id"], _ACKED.search(text))
        checked += 1
    assert checked == 11


def test_the_rules_above_find_the_recorded_sentences() -> None:
    """The control: each form is in the recordings that the build corrects."""
    recorded = (fx.DEFAULT_FIXTURES.parents[2] / "scripts/demo/recorded_runs.json").read_text()
    for form in (_NEW_HOST, _NEW_RULE, _NEW_PAIR, _ACKED):
        assert form.search(recorded), form.pattern


def test_a_corrected_citation_check_counts_what_is_left() -> None:
    doc = fx.load_fixtures()
    replays = [{**r["investigation"], **r} for r in doc["replays"]]
    for inv in [*doc["investigations"], *replays]:
        for event in inv["events"]:
            if event["kind"] != "citation_validation" or inv["origin"] != "recorded":
                continue
            check = event["payload"]
            assert check["valid_citations"] == inv["report"]["citations"], inv["id"]
            resolved = sum(row["resolved"] for row in check["per_citation"])
            assert check["total"] == len(check["per_citation"]) == len(check["valid_citations"])
            assert check["counts"]["valid"] == resolved
            assert check["counts"]["unresolved"] == check["total"] - resolved


@pytest.mark.parametrize("part", ["text", "drop", "citations"])
def test_a_correction_that_matches_nothing_stops_the_build(
    part: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    stale = {"text": (("not there", "x"),), "drop": ("not there",), "citations": ("not there",)}
    entry = corrections.Correction(**{"text": (), part: stale[part]})
    monkeypatch.setattr(corrections, "CORRECTIONS", {"one": entry})
    inv = {"id": "one", "summary": "A text.", "report": {"citations": ["a"]}, "events": []}
    with pytest.raises(SystemExit, match="not there"):
        corrections.correct([inv], [])


def _beacon_flows(grid: list[dict[str, Any]], name: str, until: str) -> list[dict[str, Any]]:
    beacon = build_story.BEACONS[name]
    pair = (st.ip_of(beacon.host), beacon.peer, beacon.port)
    return sorted(
        (
            s
            for s in grid
            if s["event"]["dataset"] == "zeek.conn"
            and (s["source"]["ip"], s["destination"]["ip"], s["destination"]["port"]) == pair
            and s["@timestamp"] <= until
        ),
        key=lambda s: s["@timestamp"],
    )


def _numbers(record: Any) -> set[tuple[int, int]]:
    """The (count, period) of each beacon result in the steps of a record."""
    return {
        (e["payload"]["result"]["connections"], e["payload"]["result"]["median_interval_s"])
        for e in record["events"]
        if e["kind"] == "tool_result" and "median_interval_s" in e["payload"]["result"]
    }


def _hold_the_beacon(
    docs: Docs, name: str, record: dict[str, Any], *, words: str
) -> list[dict[str, Any]]:
    """The connections before a record: their count and their period are what it states."""
    grid = [d["_source"] for d in [*docs, *fx.load_fixtures()["documents"]]]
    flows = _beacon_flows(grid, name, record["created_at"] + ".999Z")
    times = [datetime.fromisoformat(s["@timestamp"]) for s in flows]
    [period] = {(b - a).total_seconds() for a, b in pairwise(times)}
    assert _numbers(record) == {(len(flows), period)}
    text = json.dumps(record)
    for stated in re.findall(words, text):
        assert int(stated) in (len(flows), period), stated
    assert len(re.findall(words, text)) >= 3
    return flows


def test_the_emotet_beacon_is_one_number_in_the_grid_and_in_each_record(docs: Docs) -> None:
    """The records said 61 connections, one every 300 s. The grid held 32, 46 s apart."""
    doc = fx.load_fixtures()
    [inv] = [i for i in doc["investigations"] if i["id"] == build_story.BEACON_INV]
    [hunt] = [h for h in doc["hunts"] if h["id"] == build_story.H_BEACON]
    words = r"(\d+) (?:connections, each|times in a row|s interval|seconds)"
    flows = _hold_the_beacon(docs, "emotet", inv, words=words)
    assert _hold_the_beacon(docs, "emotet", hunt, words=words) == flows
    assert all(s["network"]["bytes"] < 2048 for s in flows)
    # The hunt counts each record of the address: the connections and the alerts before it.
    alerts = [
        a
        for a in doc["alerts"]
        if a["_source"]["destination"]["ip"] == st.EMOTET_C2
        and a["_source"]["@timestamp"] < hunt["created_at"]
    ]
    totals = [
        e["payload"]["result"]["total"]
        for e in hunt["events"]
        if e["kind"] == "tool_result" and "total" in e["payload"]["result"]
    ]
    assert totals == [len(flows) + len(alerts)]
    # The lead: its spike is one hour of the same connections.
    [row] = [r for r in doc["tables"]["entity_observations"] if r["id"] == build_story.BEACON_SPIKE]
    born = datetime.fromisoformat(row["born_at"]).replace(tzinfo=UTC)
    hour = [s for s in flows if born - _HOUR <= datetime.fromisoformat(s["@timestamp"]) <= born]
    assert f"made {len(hour)} connections" in row["summary"]
    assert row["summary"] in hunt["objective"]
    ids = {d["_id"]: d["_source"] for d in doc["documents"]}
    assert all(ids[i] in hour for i in row["document_ids"])


def test_the_cobalt_strike_requests_are_in_the_grid_as_the_record_states(docs: Docs) -> None:
    """The record said one request every 60 s, and the grid held no connection of the pair."""
    doc = fx.load_fixtures()
    [inv] = [i for i in doc["investigations"] if i["id"] == story_states.LATER_INV]
    words = r"(\d+) (?:requests at|s interval|seconds)"
    flows = _hold_the_beacon(docs, "cobalt", inv, words=words)
    pair = [s["network"]["community_id"] for s in flows]
    requests = [
        s
        for s in (d["_source"] for d in doc["documents"])
        if s["event"]["dataset"] == "zeek.http" and s["network"]["community_id"] in pair
    ]
    assert "GET requests" in inv["summary"]
    assert "The address answers each one." in inv["summary"]
    assert len(requests) == len(flows)
    for s in requests:
        assert (s["http"]["method"], s["http"]["status_code"]) == ("GET", 200)
        # The profile that the replay of the first alert of the pair names.
        assert s["http"]["uri"].startswith("/submit.php?id=")
        assert s["user_agent"]["original"].startswith("Mozilla/4.0")
    alert = next(a["_source"] for a in doc["alerts"] if a["_id"] == inv["alert_es_id"])
    assert requests[-1]["@timestamp"][:19] == alert["@timestamp"][:19]


def test_the_facts_of_the_resolve_answers_are_the_facts_of_the_grid(docs: Docs) -> None:
    doc = fx.load_fixtures()
    grid = [d["_source"] for d in [*docs, *doc["documents"]]]
    alerts = {a["_id"]: a["_source"] for a in doc["alerts"]}
    runs = {i["id"]: i for i in doc["investigations"]}
    told = {key: " ".join(text.split()) for key, text in demo_answers.RESOLVE_ANSWERS.items()}

    def programs(host: str) -> set[str]:
        return {
            s["process"]["name"] for s in grid if "process" in s and s["host"].get("name") == host
        }

    def after(inv_id: str, hours: float = 1) -> tuple[str, str]:
        at = datetime.fromisoformat(alerts[runs[inv_id]["alert_es_id"]]["@timestamp"])
        return st.es_time(at), st.es_time(at + timedelta(hours=hours))

    # No process record names an address, so none can name the end of a connection.
    starts = [s for s in grid if "process" in s]
    assert len(starts) > 4000
    assert not [s for s in starts if "source" in s or "destination" in s]
    for inv_id in ("01DEMOW495Q7GD3D8WTEJ934AY", build_story.EMOTET_INV):
        assert "name no" in told[inv_id]
    # The Emotet session: its port, and its JA3 value.
    [context] = [
        e["payload"]
        for e in runs[build_story.EMOTET_INV]["events"]
        if e["kind"] == "enriched_alert_context"
    ]
    assert f"port {context['alert']['source_port']} on" in told[build_story.EMOTET_INV]
    assert any(event.get("zeek_ssl_ja3") for event in context["community_id_events"])
    # Other hosts read the certificate list at the same address.
    readers = {
        s["source"]["ip"]
        for s in grid
        if s["event"]["dataset"] == "zeek.ssl"
        and (s.get("ssl") or {}).get("server_name") == "ctldl.windowsupdate.com"
        and s["destination"]["ip"] == st.UPDATE_CDN
    }
    assert len(readers) > 2
    assert st.BY_NAME["scan01"].declared["role"] == "security_appliance"
    # The Mac sent its query on other days.
    asked = {
        s["@timestamp"][:10]
        for s in grid
        if s["event"]["dataset"] == "zeek.dns"
        and s["source"]["ip"] == st.ip_of("mac-design-01")
        and s["dns"]["query"]["name"].startswith("lb._dns-sd")
    }
    assert len(asked) > 2
    # No program of a download started, and certutil did.
    assert not [p for p in programs("ws-sales-02") if "preview" in p]
    assert "certutil.exe" in programs("ws-fin-02")
    assert not [p for p in programs("ws-fin-02") if "tool" in p]
    # The logon of jdoe on fs01, and the calls of jump01 to fs01.
    start, end = after(build_story.BZAR_INV)
    assert [
        s
        for s in grid
        if (s.get("user") or {}).get("name") == st.KERBEROAST_ACCOUNT
        and s["host"]["name"] == "fs01"
        and start < s["@timestamp"] < end
    ]
    start, end = after("01DEMOSBZH61MSV6HB09DN93SB")
    assert [
        s
        for s in grid
        if s["event"]["dataset"] == "zeek.dce_rpc"
        and _ends(s) == {st.ip_of("jump01"), st.ip_of("fs01")}
        and start < s["@timestamp"] < end
    ]
    # The logon on bkp01 within one hour of the alert of the upload.
    start, end = after(build_story.NMI_INV)
    assert [
        s
        for s in grid
        if (s.get("user") or {}).get("name") == st.ADMIN_ACCOUNT
        and s["host"]["name"] == "bkp01"
        and start < s["@timestamp"] < end
    ]
    # The dynamic DNS alert is older than each record of the grid.
    old = alerts[runs["01DEMO7C4TTN4E7W99ZWHG3MTX"]["alert_es_id"]]["@timestamp"]
    assert old[:10] < min(s["@timestamp"] for s in grid)[:10]


# --- the peers of the host page -----------------------------------------------------

# A Wednesday and a Saturday, each at three hours.
_CLOCKS = [datetime(2026, 11, day, hour, 20, tzinfo=UTC) for day in (4, 7) for hour in (1, 9, 17)]
_Flow = tuple[str, str, int]


def _page_peers(ip: str, grid: mock_es.FixtureGrid, now: datetime) -> Counter[_Flow]:
    """The connections of the host page in the last 24 hours, by source, target and port."""
    from soc_ai.webui.host_activity import _VOLUME_INTERVAL, _conn_aggs, _conn_query

    aggs = _conn_aggs(ip, _VOLUME_INTERVAL["24h"], "now-24h")
    body = {"query": _conn_query(ip, "now-24h"), "aggs": aggs, "size": 0}
    found = mock_es.search_docs(body, grid.docs, traffic=grid.traffic, now=now)["aggregations"]
    out: Counter[_Flow] = Counter()
    for way in ("out", "in"):
        for peer in found[way]["peers"]["buckets"]:
            ends = (ip, peer["key"]) if way == "out" else (peer["key"], ip)
            for port in peer["ports"]["buckets"]:
                out[(*ends, port["key"])] += port["doc_count"]
    return out


@pytest.mark.parametrize("now", _CLOCKS, ids=lambda at: at.strftime("%a-%H"))
def test_each_peer_of_the_story_has_one_count_on_the_host_page_and_in_the_records(
    path: Path, facts: dict[str, Any], now: datetime
) -> None:
    """The page counts by a model, and a search counts the records. The two said 60 and 64.

    The model holds the ordinary traffic as the rate of a mean day, so an ordinary peer has
    no exact count for one day. The test takes each pair that the ordinary traffic does not
    hold, and its records come from the story and from the history together.
    """
    grid = mock_es.load_fixture(fx.DEFAULT_FIXTURES, now=now)
    day = (now - timedelta(days=1), now)
    records = Counter(
        (s["source"]["ip"], s["destination"]["ip"], s["destination"]["port"])
        for s in _joined(path, now)
        if s["event"]["dataset"] == "zeek.conn"
        and day[0] <= datetime.fromisoformat(s["@timestamp"]) <= day[1]
    )
    held: Counter[str] = Counter()
    for machine in st.MACHINES:
        ip = machine.ip
        model = facts["hosts"].get(ip, {"peers": []})["peers"]
        ordinary = {
            (ip, p["ip"], p["port"]) if p["direction"] == "out" else (p["ip"], ip, p["port"])
            for p in model
        }
        page = _page_peers(ip, grid, now)
        mine = {flow: n for flow, n in records.items() if ip in flow[:2] and flow not in ordinary}
        assert {flow: n for flow, n in page.items() if flow not in ordinary} == mine, ip
        held[machine.name or ip] = len(mine)
    assert sum(held.values()) >= 25
    # The peers that the page did not show, and the ones with another count.
    c2 = (st.ip_of("ws-sales-04"), st.EMOTET_C2, 443)
    assert records[c2] == _page_peers(c2[0], grid, now)[c2] == 64
    assert held["10.20.0.5"] >= 1 and held["cam-lobby"] >= 1
    for name, target, port in (
        ("ws-mkt-01", st.ip_of("prn-02"), 515),
        ("ws-mkt-01", st.REMOTE_TOOL_HOST, 5938),
        ("ws-fin-02", st.ip_of("cam-lobby"), 8000),
        ("mac-design-01", st.CLOUD_SYNC, 2022),
        ("vpn01", st.ip_of("ws-it-02"), 3389),
    ):
        flow = (st.ip_of(name), target, port)
        assert _page_peers(flow[0], grid, now)[flow] == records[flow] >= 1, flow
