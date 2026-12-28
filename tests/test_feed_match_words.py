"""A feed match says what the feed knows (panel 1.6.2, item I08).

A tester put one address on the Tor exit list. The investigation page then read
"Enrichment flagged 1 of them as malicious", with a C2 node and a beacon edge.
The Tor exit list is an anonymity list, so it does not say that. A match in a
feed file of 45 days showed no word about the age. The page of a listed address
did not name the feed.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import _entity_graph, _tool_outcome
from soc_ai.config import Settings
from soc_ai.enrichment.blocklists import FEED_PROFILES, BlocklistDB, BlocklistHit
from soc_ai.main import create_app
from soc_ai.tools.enrichment import enrich_ip

SOURCE = "10.20.10.50"
PEER = "203.0.113.77"
OTHER_PEER = "198.51.100.7"


def _stale(feed: str, *addresses: str) -> str:
    """The sentences of the graph note about the matches in one stale file."""
    return (
        f"At the lookup, a stale file of {feed} named {', '.join(addresses)}. "
        "The listing can be out of date."
    )


def _db(*feeds: str, address: str = PEER, age_days: int = 0) -> BlocklistDB:
    """A loaded database in which each feed lists ``address``."""
    stamp = datetime.now(UTC) - timedelta(days=age_days, hours=1)
    db = BlocklistDB(loaded_sources=list(feeds), file_mtimes=dict.fromkeys(feeds, stamp))
    db.ips[address] = [
        BlocklistHit(address, "ip", source=FEED_PROFILES[feed].label, tags=()) for feed in feeds
    ]
    return db


async def _record(settings: Settings, db: BlocklistDB, address: str = PEER) -> dict[str, Any]:
    result = await enrich_ip(address, settings=settings, blocklist=db)
    return result.model_dump(mode="json")


def _graph(
    enrichments: dict[str, Any], src: str = SOURCE, dst: str = PEER
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], str]:
    inv = SimpleNamespace(src_ip=src, dest_ip=dst, verdict="false_positive", kind=None)
    nodes, edges, note = _entity_graph({"source_ip": src, "destination_ip": dst}, enrichments, inv)
    assert note is not None
    return {n["id"]: n for n in nodes}, edges, note


# ---------------------------------------------------------------------------
# A match on the Tor exit list alone
# ---------------------------------------------------------------------------


def _db_with_miss(*missed: str, listed: str = "tor", age_days: int = 0) -> BlocklistDB:
    """Feed ``listed`` holds the peer, and each feed of ``missed`` does not."""
    db = _db(listed)
    db.loaded_sources += missed
    stamp = datetime.now(UTC) - timedelta(days=age_days, hours=1)
    db.file_mtimes.update(dict.fromkeys(missed, stamp))
    return db


NO_MALWARE_FEED = " soc-ai checked no indicator in this graph against a malware feed."


async def test_a_tor_only_match_is_not_called_malicious(settings_kratos: Settings) -> None:
    nodes, edges, note = _graph({PEER: await _record(settings_kratos, _db_with_miss("feodo"))})
    assert note == f"{SOURCE} contacted 1 peer. The Tor exit list names 1 of them: {PEER}."
    assert nodes[PEER]["kind"] == "host"
    assert nodes[PEER]["sub"] == "Tor exit"
    assert "flagged" not in nodes[PEER]
    assert "flagSources" not in nodes[PEER]
    assert [e["kind"] for e in edges] == ["flow"]


@pytest.mark.parametrize(
    ("missed", "cause"),
    [
        ((), "soc-ai loaded no malware feed for it."),
        (("urlhaus",), "The malware feed files are stale."),
    ],
)
async def test_a_tor_only_match_is_no_malware_check(
    settings_kratos: Settings, missed: tuple[str, ...], cause: str
) -> None:
    """The Tor exit list answered, and no malware feed did. The note says both."""
    record = await _record(settings_kratos, _db_with_miss(*missed, age_days=45))
    _, _, note = _graph({PEER: record})
    assert note == (
        f"{SOURCE} contacted 1 peer. The Tor exit list names 1 of them: {PEER}."
        f"{NO_MALWARE_FEED} {cause}"
    )
    # The unchecked source beside it does not make the exit a checked address.
    source = await _record(settings_kratos, _db_with_miss(*missed, age_days=45), SOURCE)
    _, _, note = _graph({SOURCE: source, PEER: record})
    assert NO_MALWARE_FEED in note
    assert "1 of the 2" not in note


async def test_the_tor_word_follows_the_place_of_the_address(settings_kratos: Settings) -> None:
    record = await _record(settings_kratos, _db("tor"))
    record["geoip"] = {"country_iso": "US"}
    nodes, _, _ = _graph({PEER: record})
    assert nodes[PEER]["sub"] == "US · Tor exit"


async def test_a_tor_exit_as_the_source_has_no_flag(settings_kratos: Settings) -> None:
    nodes, _, note = _graph(
        {PEER: await _record(settings_kratos, _db("tor"))}, src=PEER, dst=SOURCE
    )
    assert "flagged" not in nodes[PEER]
    assert nodes[PEER]["sub"].startswith("source")
    assert nodes[PEER]["sub"].endswith(" · Tor exit")
    assert "malicious" not in note


async def test_a_malware_match_beside_a_tor_match_stays_malicious(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: a second feed or a MISP hit names a threat."""
    both = await _record(settings_kratos, _db("tor", "feodo"))
    nodes, edges, note = _graph({PEER: both})
    assert note == f"{SOURCE} contacted 1 peer. Enrichment flagged 1 of them as malicious: {PEER}."
    assert nodes[PEER]["kind"] == "c2"
    # The flag names the feed that supports it. The Tor fact stays on the node.
    assert nodes[PEER]["flagSources"] == ["abuse.ch Feodo Tracker"]
    assert nodes[PEER]["sub"] == "Tor exit"
    assert edges[0]["kind"] == "beacon"
    misp = await _record(settings_kratos, _db("tor"))
    misp["misp_hits"] = [{"id": "1"}]
    nodes, _, _ = _graph({PEER: misp})
    assert nodes[PEER]["kind"] == "c2"
    assert nodes[PEER]["flagSources"] == ["MISP"]


async def test_a_malicious_peer_and_a_tor_peer_each_have_a_sentence(
    settings_kratos: Settings,
) -> None:
    _, _, note = _graph(
        {
            PEER: await _record(settings_kratos, _db_with_miss("feodo")),
            OTHER_PEER: await _record(
                settings_kratos, _db("feodo", address=OTHER_PEER), OTHER_PEER
            ),
        }
    )
    assert note == (
        f"{SOURCE} contacted 2 peers. Enrichment flagged 1 of them as malicious: {OTHER_PEER}. "
        f"The Tor exit list names 1 of them: {PEER}."
    )


@pytest.mark.parametrize("hit", [{"source": "a feed of an older release"}, {}, "text"])
def test_a_match_of_an_unknown_feed_stays_malicious(hit: Any) -> None:
    """NEGATIVE CONTROL: only a known anonymity feed loses the word."""
    nodes, _, note = _graph({PEER: {"blocklist_hits": [hit]}})
    assert nodes[PEER]["kind"] == "c2"
    assert "malicious" in note


def test_an_older_tor_record_gets_the_new_words() -> None:
    """The stored label is enough: an older record has no ``feeds_matched``."""
    record = {"blocklist_hits": [{"source": "Tor Project exit list", "indicator": PEER}]}
    _, _, note = _graph({PEER: record})
    assert note.endswith(f"The Tor exit list names 1 of them: {PEER}.")
    assert _tool_outcome(record) == "on the Tor exit list"


async def test_the_step_of_a_tor_match_names_the_list(settings_kratos: Settings) -> None:
    tor = await _record(settings_kratos, _db("tor"))
    assert _tool_outcome(tor) == "on the Tor exit list"
    both = await _record(settings_kratos, _db("tor", "feodo"))
    assert _tool_outcome(both) == (
        "flagged malicious by abuse.ch Feodo Tracker. The Tor exit list also names it"
    )


# ---------------------------------------------------------------------------
# A match in a stale file
# ---------------------------------------------------------------------------


async def test_a_match_in_a_stale_feed_says_so(settings_kratos: Settings) -> None:
    record = await _record(settings_kratos, _db("urlhaus", age_days=45))
    _, _, note = _graph({PEER: record})
    assert note == (
        f"{SOURCE} contacted 1 peer. Enrichment flagged 1 of them as malicious: {PEER}. "
        f"{_stale('the feed abuse.ch URLhaus', PEER)}"
    )
    assert _tool_outcome(record) == "flagged malicious by abuse.ch URLhaus. The feed file was stale"


async def test_a_match_in_a_stale_tor_file_says_so(settings_kratos: Settings) -> None:
    db = _db_with_miss("feodo")
    db.file_mtimes["tor"] = datetime.now(UTC) - timedelta(days=45)
    record = await _record(settings_kratos, db)
    _, _, note = _graph({PEER: record})
    assert note == (
        f"{SOURCE} contacted 1 peer. The Tor exit list names 1 of them: {PEER}. "
        f"{_stale('the Tor exit list', PEER)}"
    )
    assert _tool_outcome(record) == "on the Tor exit list. The feed file was stale"


@pytest.mark.parametrize(
    ("feed", "words"),
    [("urlhaus", "the feed abuse.ch URLhaus"), ("tor", "the Tor exit list")],
)
async def test_a_stale_match_of_the_source_names_the_source(
    settings_kratos: Settings, feed: str, words: str
) -> None:
    """An inbound alert has the external address as its source.

    The sentences about the peers do not name it, so the stale sentence must.
    """
    db = _db_with_miss("feodo", listed=feed)
    db.file_mtimes[feed] = datetime.now(UTC) - timedelta(days=45)
    _, _, note = _graph({PEER: await _record(settings_kratos, db)}, src=PEER, dst=SOURCE)
    assert note == f"{PEER} contacted 1 peer. {_stale(words, PEER)}"


async def test_the_stale_sentence_names_the_stale_peer_only(settings_kratos: Settings) -> None:
    stale = await _record(settings_kratos, _db("urlhaus", age_days=45))
    fresh = await _record(settings_kratos, _db("urlhaus", address=OTHER_PEER), OTHER_PEER)
    _, _, note = _graph({PEER: stale, OTHER_PEER: fresh})
    assert note == (
        f"{SOURCE} contacted 2 peers. "
        f"Enrichment flagged 2 of them as malicious: {PEER}, {OTHER_PEER}. "
        f"{_stale('the feed abuse.ch URLhaus', PEER)}"
    )


async def test_each_stale_feed_names_its_addresses(settings_kratos: Settings) -> None:
    """One sentence for each feed, with the source and the peers that it lists."""
    source = await _record(settings_kratos, _db("urlhaus", address=SOURCE, age_days=45), SOURCE)
    both = await _record(settings_kratos, _db("urlhaus", "tor", age_days=45))
    _, _, note = _graph({SOURCE: source, PEER: both})
    assert note.startswith(
        f"{SOURCE} contacted 1 peer. Enrichment flagged 1 of them as malicious: {PEER}. "
        f"{_stale('the feed abuse.ch URLhaus', SOURCE, PEER)} "
        f"{_stale('the Tor exit list', PEER)}"
    )


async def test_a_fresh_match_beside_a_stale_match_names_the_stale_feed(
    settings_kratos: Settings,
) -> None:
    db = _db("feodo", "urlhaus")
    db.file_mtimes["urlhaus"] = datetime.now(UTC) - timedelta(days=45)
    assert _tool_outcome(await _record(settings_kratos, db)) == (
        "flagged malicious by abuse.ch Feodo Tracker, abuse.ch URLhaus. "
        "The file of the feed abuse.ch URLhaus was stale"
    )


@pytest.mark.parametrize(("feed", "age_days"), [("internal_seed", 45), ("urlhaus", 0)])
async def test_a_seed_match_and_a_fresh_match_have_no_stale_word(
    settings_kratos: Settings, feed: str, age_days: int
) -> None:
    """NEGATIVE CONTROL: the operator edits the seed list, so its age says nothing."""
    record = await _record(settings_kratos, _db(feed, age_days=age_days))
    _, _, note = _graph({PEER: record})
    assert "malicious" in note
    assert "stale" not in note
    assert "stale" not in _tool_outcome(record)


async def test_a_stale_feed_that_does_not_match_adds_no_word(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL: the age of a feed counts for a match of that feed only."""
    db = _db("feodo")
    db.loaded_sources.append("urlhaus")
    db.file_mtimes["urlhaus"] = datetime.now(UTC) - timedelta(days=45)
    record = await _record(settings_kratos, db)
    assert record["feeds_stale"] == ["urlhaus"]
    _, _, note = _graph({PEER: record})
    assert "stale" not in note
    assert "stale" not in _tool_outcome(record)


# ---------------------------------------------------------------------------
# The page of a listed value
# ---------------------------------------------------------------------------


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app()) as client,
    ):
        yield client


def _feed_line(client: TestClient, db: Any, value: str = PEER, query: str = "") -> str | None:
    state = client.app.state  # type: ignore[attr-defined]
    state.enrichment = dataclasses.replace(state.enrichment, blocklist=db)
    answer = client.get(f"/api/v1/entity/{value}{query}")
    assert answer.status_code == 200
    line = answer.json()["feed_line"]
    assert line is None or isinstance(line, str)
    return line


@pytest.mark.parametrize(
    ("feeds", "age_days", "line"),
    [
        (("urlhaus",), 0, "The feed abuse.ch URLhaus lists this address now."),
        (
            ("urlhaus", "feodo"),
            0,
            "The feeds abuse.ch URLhaus and abuse.ch Feodo Tracker list this address now.",
        ),
        (("tor",), 0, "The Tor exit list names this address now."),
        (
            ("tor", "feodo"),
            0,
            "The feed abuse.ch Feodo Tracker lists this address now. "
            "The Tor exit list names this address now.",
        ),
        (
            ("urlhaus",),
            45,
            "The feed abuse.ch URLhaus lists this address now. The feed file is 45 days old.",
        ),
        (("tor",), 45, "The Tor exit list names this address now. The feed file is 45 days old."),
        (
            ("urlhaus", "feodo"),
            45,
            "The feeds abuse.ch URLhaus and abuse.ch Feodo Tracker list this address now. "
            "The file of the feed abuse.ch URLhaus is 45 days old. "
            "The file of the feed abuse.ch Feodo Tracker is 45 days old.",
        ),
        (("internal_seed",), 45, "The feed internal_seed lists this address now."),
    ],
)
def test_the_page_of_a_listed_address_names_the_feed(
    client: TestClient, feeds: tuple[str, ...], age_days: int, line: str
) -> None:
    assert _feed_line(client, _db(*feeds, age_days=age_days)) == line


def test_the_page_of_a_listed_name_names_the_feed(client: TestClient) -> None:
    db = BlocklistDB(loaded_sources=["urlhaus"])
    name = "listed.example.test"
    db.domains[name] = [BlocklistHit(name, "domain", source="abuse.ch URLhaus", tags=())]
    assert _feed_line(client, db, name) == "The feed abuse.ch URLhaus lists this name now."
    assert (
        _feed_line(client, db, name, "?type=domain")
        == "The feed abuse.ch URLhaus lists this domain now."
    )
    # NEGATIVE CONTROL: a user account is no domain.
    assert _feed_line(client, db, name, "?type=user") is None


def test_an_unlisted_value_has_no_line(client: TestClient) -> None:
    """NEGATIVE CONTROL. A miss needs the feed scope, so the page adds no text."""
    assert _feed_line(client, _db("urlhaus"), OTHER_PEER) is None
    assert _feed_line(client, _db("urlhaus"), "plain-name") is None
    assert _feed_line(client, None) is None
    # The feeds list public infrastructure, so an internal address is not looked up.
    assert _feed_line(client, _db("urlhaus", address=SOURCE), SOURCE) is None


def test_a_lookup_that_fails_keeps_the_page(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    class Broken(BlocklistDB):
        def lookup_ip(self, ip: str) -> list[BlocklistHit]:
            raise RuntimeError("no file")

    assert _feed_line(client, Broken()) is None
    assert "blocklist lookup" in caplog.text
