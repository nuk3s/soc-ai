"""Tests for soc_ai.enrichment.blocklists."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from soc_ai.enrichment.blocklists import BlocklistDB


def test_blocklistdb_loads_urlhaus_csv(tmp_path: Path) -> None:
    """BlocklistDB.from_dir loads URLhaus CSV and matches a known IP."""
    src = tmp_path / "urlhaus.csv"
    src.write_text(
        "# URLhaus sample\n"
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n'
        '"1","2026-04-01 12:00:00","http://198.51.100.5/payload.exe","online","malware_download","emotet","https://urlhaus.abuse.ch/url/1/","abuse_ch"\n'
        '"2","2026-04-01 12:00:00","http://evil.example.com/payload.exe","online","malware_download","trickbot","https://urlhaus.abuse.ch/url/2/","abuse_ch"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    hits = db.lookup_ip("198.51.100.5")
    assert len(hits) == 1
    assert hits[0].source == "abuse.ch URLhaus"
    assert "emotet" in hits[0].tags


def test_blocklistdb_lookup_ip_no_hits(tmp_path: Path) -> None:
    """Unknown IP returns empty list (not None, not raise)."""
    src = tmp_path / "urlhaus.csv"
    src.write_text(
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    assert db.lookup_ip("8.8.8.8") == []


@pytest.mark.parametrize(
    "columns",
    [
        "# id,dateadded,url,url_status,threat,tags,urlhaus_link,reporter\n",
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n',
        "",
    ],
)
def test_urlhaus_keeps_the_first_indicator_for_each_column_line(
    tmp_path: Path, columns: str
) -> None:
    """With the column line in a comment, the loader read the first indicator as the header."""
    (tmp_path / "urlhaus.csv").write_text(
        "# URLhaus sample\n" + columns + '"1","2026-04-01 12:00:00","http://198.51.100.5/a",'
        '"online","malware_download","emotet","https://urlhaus.abuse.ch/url/1/","abuse_ch"\n'
        '"2","2026-04-01 12:00:00","http://listed.example.com/b",'
        '"online","malware_download","trickbot","https://urlhaus.abuse.ch/url/2/","abuse_ch"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    assert db.entry_counts == {"urlhaus": 2}
    assert db.lookup_ip("198.51.100.5")
    assert db.lookup_domain("listed.example.com")


def test_blocklistdb_lookup_domain_from_urlhaus(tmp_path: Path) -> None:
    """URLhaus URLs resolved to the hostname for domain lookups."""
    src = tmp_path / "urlhaus.csv"
    src.write_text(
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n'
        '"1","2026-04-01 12:00:00","http://evil.example.com/x","online","malware_download","trickbot","https://urlhaus.abuse.ch/url/1/","abuse_ch"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    hits = db.lookup_domain("evil.example.com")
    assert len(hits) == 1
    assert hits[0].source == "abuse.ch URLhaus"


def test_blocklistdb_missing_source_file_skips_silently(tmp_path: Path) -> None:
    """If a configured source's file is absent, BlocklistDB skips it (fail-open)."""
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    assert db.lookup_ip("198.51.100.5") == []
    assert "urlhaus" in db.missing_sources


def test_blocklistdb_urlhaus_filters_offline_rows(tmp_path: Path) -> None:
    """URLhaus offline-status rows are not indexed (avoid FP noise)."""
    src = tmp_path / "urlhaus.csv"
    src.write_text(
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n'
        '"1","2026-04-01 12:00:00","http://198.51.100.5/x","offline","malware_download","emotet","https://urlhaus.abuse.ch/url/1/","abuse_ch"\n'
        '"2","2026-04-01 12:00:00","http://198.51.100.6/x","online","malware_download","trickbot","https://urlhaus.abuse.ch/url/2/","abuse_ch"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    assert db.lookup_ip("198.51.100.5") == []  # offline → not indexed
    assert len(db.lookup_ip("198.51.100.6")) == 1  # online → indexed


def test_blocklistdb_unknown_source_skips_silently(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Unknown source name lands in missing_sources without raising."""
    caplog.set_level("WARNING")
    db = BlocklistDB.from_dir(tmp_path, sources=["nonexistent_source"])
    assert "nonexistent_source" in db.missing_sources
    assert any("unknown blocklist source" in rec.message for rec in caplog.records)
    assert db.lookup_ip("8.8.8.8") == []


def test_blocklistdb_urlhaus_malformed_date_falls_back_to_none(tmp_path: Path) -> None:
    """Garbage in `dateadded` column doesn't crash; first_seen is None."""
    src = tmp_path / "urlhaus.csv"
    src.write_text(
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n'
        '"1","not-a-date","http://198.51.100.7/x","online","malware_download","emotet","https://urlhaus.abuse.ch/url/1/","abuse_ch"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    hits = db.lookup_ip("198.51.100.7")
    assert len(hits) == 1
    assert hits[0].first_seen is None


def test_blocklistdb_loads_threatfox_json(tmp_path: Path) -> None:
    """ThreatFox JSON dump populates ips/domains/hashes."""
    src = tmp_path / "threatfox.json"
    sample_hash = "deadbeef" + "0" * 56
    src.write_text(
        '{"1": [{"ioc_value": "203.0.113.10", "ioc_type": "ip:port", '
        '"threat_type": "botnet_cc", "malware": "trickbot", '
        '"first_seen": "2026-04-01 12:00:00", "tags": "trickbot,c2"}],'
        '"2": [{"ioc_value": "evil2.example.com", "ioc_type": "domain", '
        '"threat_type": "malware_download", "malware": "emotet", '
        '"first_seen": "2026-04-02 12:00:00", "tags": "emotet"}],'
        '"3": [{"ioc_value": "' + sample_hash + '", "ioc_type": "sha256_hash", '
        '"threat_type": "payload", "malware": "qakbot", '
        '"first_seen": "2026-04-03 12:00:00", "tags": "qakbot"}]}',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["threatfox"])
    assert len(db.lookup_ip("203.0.113.10")) == 1
    assert "trickbot" in db.lookup_ip("203.0.113.10")[0].tags
    assert len(db.lookup_domain("evil2.example.com")) == 1
    assert len(db.lookup_hash(sample_hash)) == 1


def test_blocklistdb_loads_feodo_csv(tmp_path: Path) -> None:
    """Feodo Tracker IP blocklist populates ips."""
    src = tmp_path / "feodo.csv"
    src.write_text(
        "# Feodo Tracker IP Blocklist\n"
        "# first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
        "2026-04-01 00:00:00,192.0.2.50,443,online,2026-04-30 12:00:00,Emotet\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["feodo"])
    hits = db.lookup_ip("192.0.2.50")
    assert len(hits) == 1
    assert hits[0].source == "abuse.ch Feodo Tracker"
    assert "emotet" in [t.lower() for t in hits[0].tags]


def test_blocklistdb_loads_tor_exit_list(tmp_path: Path) -> None:
    """Tor exit-node list (one IP per line, # comments) populates ips with tag=tor_exit."""
    src = tmp_path / "tor_exits.txt"
    src.write_text(
        "# Tor exit nodes (snapshot)\n198.51.100.99\n203.0.113.99\n\n# end\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["tor"])
    hits = db.lookup_ip("198.51.100.99")
    assert len(hits) == 1
    assert hits[0].source == "Tor Project exit list"
    assert "tor_exit" in hits[0].tags


def test_blocklistdb_loads_internal_seed_yaml(tmp_path: Path) -> None:
    """Operator-curated YAML seed list with mixed IOC types."""
    src = tmp_path / "internal_seed.yaml"
    src.write_text(
        "# Operator's local known-bad seed list.\n"
        "ips:\n"
        "  - indicator: 198.51.100.123\n"
        "    tags: [past_incident_2026-q1, c2]\n"
        "    note: 'Phishing C2 from incident #INC-1234'\n"
        "domains:\n"
        "  - indicator: known-bad.example.org\n"
        "    tags: [internal_blocklist]\n"
        "hashes: []\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert len(db.lookup_ip("198.51.100.123")) == 1
    assert "past_incident_2026-q1" in db.lookup_ip("198.51.100.123")[0].tags
    assert len(db.lookup_domain("known-bad.example.org")) == 1


def test_threatfox_handles_malformed_json_shape(tmp_path: Path) -> None:
    """Non-list values + non-dict entries don't crash; just get skipped."""
    src = tmp_path / "threatfox.json"
    src.write_text(
        '{"1": null, "2": [{"ioc_value": "203.0.113.99", "ioc_type": "ip", '
        '"first_seen": "2026-04-01 12:00:00", "tags": "test"}], '
        '"3": "not a list", "4": [42, {"ioc_value": "203.0.113.100", "ioc_type": "ip", '
        '"first_seen": "2026-04-01 12:00:00", "tags": "test"}]}',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["threatfox"])
    # Both valid IPs were indexed; null/non-list/non-dict were skipped silently.
    assert len(db.lookup_ip("203.0.113.99")) == 1
    assert len(db.lookup_ip("203.0.113.100")) == 1


def test_threatfox_handles_ipv6_with_port(tmp_path: Path) -> None:
    """IPv6 addresses (bracketed + bare) are correctly extracted."""
    src = tmp_path / "threatfox.json"
    src.write_text(
        '{"1": [{"ioc_value": "[2001:db8::1]:443", "ioc_type": "ip:port", '
        '"first_seen": "2026-04-01 12:00:00", "tags": "test"}], '
        '"2": [{"ioc_value": "2001:db8::2", "ioc_type": "ip", '
        '"first_seen": "2026-04-01 12:00:00", "tags": "test"}]}',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["threatfox"])
    assert len(db.lookup_ip("2001:db8::1")) == 1
    assert len(db.lookup_ip("2001:db8::2")) == 1


def test_feodo_skips_empty_ip_rows(tmp_path: Path) -> None:
    """Feodo rows with empty IP column don't get indexed under '' key."""
    src = tmp_path / "feodo.csv"
    src.write_text(
        "# header\n"
        "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
        "2026-04-01 00:00:00,,443,online,2026-04-30 12:00:00,Emotet\n"
        "2026-04-01 00:00:00,192.0.2.51,443,online,2026-04-30 12:00:00,Emotet\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["feodo"])
    assert db.lookup_ip("") == []
    assert len(db.lookup_ip("192.0.2.51")) == 1


def test_tor_skips_non_ip_lines(tmp_path: Path) -> None:
    """Tor exit list rows that aren't valid IPs are skipped (no junk keys)."""
    src = tmp_path / "tor_exits.txt"
    src.write_text(
        "# header\ngarbage-not-ip\n198.51.100.50\nanother-non-ip-line\n203.0.113.50\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["tor"])
    assert db.lookup_ip("garbage-not-ip") == []
    assert len(db.lookup_ip("198.51.100.50")) == 1
    assert len(db.lookup_ip("203.0.113.50")) == 1


def test_internal_seed_handles_scalar_tags(tmp_path: Path) -> None:
    """Operator writing `tags: foo` (scalar instead of list) gets a single-tag tuple."""
    src = tmp_path / "internal_seed.yaml"
    src.write_text(
        "ips:\n  - indicator: 198.51.100.200\n    tags: active_c2\ndomains: []\nhashes: []\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    hits = db.lookup_ip("198.51.100.200")
    assert len(hits) == 1
    assert hits[0].tags == ("active_c2",)


def test_blocklistdb_spamhaus_requires_license_ack(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Spamhaus loader refuses to load if license_acknowledged=False."""
    src = tmp_path / "spamhaus_drop.txt"
    src.write_text("# Spamhaus DROP\n192.0.2.0/24 ; SBL12345\n", encoding="utf-8")
    caplog.set_level("WARNING")
    db = BlocklistDB.from_dir(
        tmp_path, sources=["spamhaus_drop"], spamhaus_license_acknowledged=False
    )
    assert "spamhaus_drop" in db.missing_sources
    assert any("Spamhaus license" in rec.message for rec in caplog.records)
    assert db.lookup_ip("192.0.2.5") == []


def test_blocklistdb_loads_spamhaus_drop_when_acknowledged(tmp_path: Path) -> None:
    """Spamhaus DROP loader populates ips for any IP inside the listed CIDRs."""
    src = tmp_path / "spamhaus_drop.txt"
    src.write_text(
        "; Spamhaus DROP List\n192.0.2.0/24 ; SBL12345\n203.0.113.0/24 ; SBL67890\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(
        tmp_path, sources=["spamhaus_drop"], spamhaus_license_acknowledged=True
    )
    hits = db.lookup_ip("192.0.2.5")
    assert len(hits) == 1
    assert hits[0].source == "Spamhaus DROP"
    assert "SBL12345" in hits[0].tags
    # Outside the CIDR — no hit.
    assert db.lookup_ip("198.51.100.1") == []


def test_blocklistdb_spamhaus_skips_malformed_cidrs(tmp_path: Path) -> None:
    """Spamhaus DROP rows with malformed CIDRs are silently skipped (fail-open)."""
    src = tmp_path / "spamhaus_drop.txt"
    src.write_text(
        "; Spamhaus DROP List\n"
        "not-a-cidr ; SBL00000\n"
        "192.0.2.0/24 ; SBL12345\n"
        "999.999.999.0/24 ; SBL00001\n"
        "203.0.113.0/24 ; SBL67890\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(
        tmp_path, sources=["spamhaus_drop"], spamhaus_license_acknowledged=True
    )
    # Two valid CIDRs loaded, two malformed skipped.
    assert len(db.spamhaus_networks) == 2
    assert len(db.lookup_ip("192.0.2.5")) == 1
    assert len(db.lookup_ip("203.0.113.5")) == 1


# =====================================================================
# C4: IP normalisation — zero-padded octets match canonical form
# =====================================================================


def test_norm_ip_strips_leading_zeros_in_octets() -> None:
    """_norm_ip canonicalises zero-padded IPv4 octets."""
    from soc_ai.enrichment.blocklists import _norm_ip

    assert _norm_ip("192.168.001.005") == "192.168.1.5"
    assert _norm_ip("010.000.000.001") == "10.0.0.1"
    assert _norm_ip("192.168.1.5") == "192.168.1.5"  # already canonical
    assert _norm_ip("2001:db8::1") == "2001:db8::1"  # IPv6 unchanged
    assert _norm_ip("not-an-ip") is None  # non-IP returns None
    assert _norm_ip("hostname.example.com") is None  # domain returns None


def test_blocklistdb_zero_padded_source_found_by_canonical_lookup(tmp_path: Path) -> None:
    """A blocklist source using zero-padded IPs is found via canonical lookup."""
    src = tmp_path / "urlhaus.csv"
    # The source file has zero-padded octets in the URL host.
    src.write_text(
        '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n'
        '"1","2026-04-01 12:00:00","http://192.168.001.005/payload.exe","online","malware_download","emotet","https://urlhaus.abuse.ch/url/1/","abuse_ch"\n',
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["urlhaus"])
    # Canonical form must match
    hits = db.lookup_ip("192.168.1.5")
    assert len(hits) == 1
    # Zero-padded lookup must also match (lookup normalises too)
    hits2 = db.lookup_ip("192.168.001.005")
    assert len(hits2) == 1


def test_blocklistdb_canonical_source_found_by_padded_lookup(tmp_path: Path) -> None:
    """A lookup with zero-padded octets finds a canonically-stored entry."""
    src = tmp_path / "feodo.csv"
    src.write_text(
        "2026-04-01 00:00:00,198.51.100.5,443,0,0,Dridex\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["feodo"])
    # Zero-padded lookup must find the canonically stored IP
    hits = db.lookup_ip("198.051.100.005")
    assert len(hits) == 1
    assert hits[0].source == "abuse.ch Feodo Tracker"


def test_empty_blocklist_dir_warns_at_build(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """build_local_enrichment_context emits ONE high-signal warning naming the
    remediation when no blocklist source loads (e.g. the Docker volume was never
    seeded), instead of only per-source 'file missing' lines. Regression for the
    silent-degradation gap: an unseeded deploy loses local IOC reputation.
    """
    from types import SimpleNamespace

    from soc_ai.tools.enrichment import build_local_enrichment_context

    settings = SimpleNamespace(
        blocklist_data_dir=tmp_path,  # empty dir → nothing loads
        blocklist_sources=["urlhaus", "feodo"],
        spamhaus_license_acknowledged=False,
        maxmind_data_dir=tmp_path,
        cloud_prefix_data_dir=tmp_path,
    )
    caplog.set_level("WARNING")
    ctx = build_local_enrichment_context(settings)  # type: ignore[arg-type]
    assert ctx.blocklist.loaded_sources == []
    assert any(
        "local IOC reputation is DISABLED" in rec.message and "blocklists refresh" in rec.message
        for rec in caplog.records
    )


# ---------------------------------------------------------------------------
# A feed file that exists but cannot be parsed must not stop the process.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "body", "source"),
    [
        pytest.param("threatfox.json", '{"1": [{"ioc_value": "1.2.3', "threatfox", id="truncated"),
        pytest.param("threatfox.json", "", "threatfox", id="zero-byte"),
        pytest.param(
            "threatfox.json",
            '{"1": [{"ioc_value": null, "ioc_type": "ip"}]}',
            "threatfox",
            id="null-ioc-value",
        ),
        pytest.param("internal_seed.yaml", "ips:\n  - 1.2.3.4\n", "internal_seed", id="bare-seed"),
        pytest.param("internal_seed.yaml", "ips: [\n", "internal_seed", id="yaml-syntax"),
    ],
)
def test_unreadable_feed_file_is_skipped_not_fatal(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    filename: str,
    body: str,
    source: str,
) -> None:
    """A refresh interrupted mid-download, an upstream row with a null value or
    an operator's hand-edited seed file must degrade to "that feed did not
    load", not take the FastAPI lifespan down with it."""
    (tmp_path / filename).write_text(body, encoding="utf-8")
    caplog.set_level("WARNING")
    db = BlocklistDB.from_dir(tmp_path, sources=[source])
    assert source in db.missing_sources
    assert source not in db.loaded_sources
    assert any(source in rec.message and filename in rec.message for rec in caplog.records)


def test_non_utf8_feed_file_is_skipped_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "feodo.csv").write_bytes(b"\xff\xfe,not text\n")
    db = BlocklistDB.from_dir(tmp_path, sources=["feodo"])
    assert db.missing_sources == ["feodo"]
    assert db.loaded_sources == []


def test_one_corrupt_feed_does_not_take_the_others_down(tmp_path: Path) -> None:
    (tmp_path / "threatfox.json").write_text("{", encoding="utf-8")
    (tmp_path / "tor_exits.txt").write_text("198.51.100.99\n", encoding="utf-8")
    db = BlocklistDB.from_dir(tmp_path, sources=["threatfox", "tor"])
    assert db.loaded_sources == ["tor"]
    assert db.missing_sources == ["threatfox"]
    assert len(db.lookup_ip("198.51.100.99")) == 1


def test_a_feed_that_only_overlaps_another_still_counts_as_loaded(tmp_path: Path) -> None:
    """An operator seed list that repeats a public feed's indicators is not empty.

    Hits land under keys the earlier feed already created, so a key count
    would read the seed as holding nothing; the entry count sees both hits.
    """
    (tmp_path / "tor_exits.txt").write_text("198.51.100.99\n", encoding="utf-8")
    (tmp_path / "internal_seed.yaml").write_text(
        "ips:\n  - indicator: 198.51.100.99\n    tags: [known-bad]\n", encoding="utf-8"
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["tor", "internal_seed"])
    assert db.loaded_sources == ["tor", "internal_seed"]
    assert db.missing_sources == []
    assert len(db.lookup_ip("198.51.100.99")) == 2


def test_corrupt_feed_does_not_raise_at_build(tmp_path: Path) -> None:
    """build_local_enrichment_context promises to never raise; main.py's
    lifespan holds it to that."""
    from types import SimpleNamespace

    from soc_ai.tools.enrichment import build_local_enrichment_context

    (tmp_path / "threatfox.json").write_text('{"1": [{"ioc_value": "1.2.3', encoding="utf-8")
    settings = SimpleNamespace(
        blocklist_data_dir=tmp_path,
        blocklist_sources=["threatfox"],
        spamhaus_license_acknowledged=False,
        maxmind_data_dir=tmp_path,
        cloud_prefix_data_dir=tmp_path,
    )
    ctx = build_local_enrichment_context(settings)  # type: ignore[arg-type]
    assert ctx.blocklist.loaded_sources == []
    assert ctx.blocklist.missing_sources == ["threatfox"]


# ---------------------------------------------------------------------------
# A feed that parses but holds no indicators did not answer.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "body", "source"),
    [
        pytest.param(
            "urlhaus.csv", "<html><body>Unauthorized</body></html>\n", "urlhaus", id="html-page"
        ),
        pytest.param("tor_exits.txt", "", "tor", id="empty-body"),
        pytest.param("threatfox.json", "{}", "threatfox", id="empty-object"),
        pytest.param("feodo.csv", "# first_seen_utc,dst_ip,dst_port\n", "feodo", id="header-only"),
        pytest.param("internal_seed.yaml", "ips: []\ndomains: []\n", "internal_seed", id="seed"),
    ],
)
def test_feed_with_no_indicators_is_not_reported_as_loaded(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    filename: str,
    body: str,
    source: str,
) -> None:
    """``blocklist_checked`` is derived from ``loaded_sources``. A feed that
    indexed nothing would otherwise turn every miss into "checked, clean"."""
    (tmp_path / filename).write_text(body, encoding="utf-8")
    caplog.set_level("WARNING")
    db = BlocklistDB.from_dir(tmp_path, sources=[source])
    assert db.loaded_sources == []
    assert db.missing_sources == [source]
    assert any(
        source in rec.message and filename in rec.message and "no indicators" in rec.message
        for rec in caplog.records
    )


def test_all_feeds_empty_fires_the_startup_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The "local IOC reputation is DISABLED" line must fire for a directory of
    indicator-free files exactly as it does for an unseeded one."""
    from types import SimpleNamespace

    from soc_ai.tools.enrichment import build_local_enrichment_context

    (tmp_path / "urlhaus.csv").write_text("<html><body>Unauthorized</body></html>\n")
    (tmp_path / "tor_exits.txt").write_text("")
    settings = SimpleNamespace(
        blocklist_data_dir=tmp_path,
        blocklist_sources=["urlhaus", "tor"],
        spamhaus_license_acknowledged=False,
        maxmind_data_dir=tmp_path,
        cloud_prefix_data_dir=tmp_path,
    )
    caplog.set_level("WARNING")
    ctx = build_local_enrichment_context(settings)  # type: ignore[arg-type]
    assert ctx.blocklist.loaded_sources == []
    [line] = [r.message for r in caplog.records if "local IOC reputation is DISABLED" in r.message]
    # A host with no internet access cannot run the refresh (panel 1.6.2, Medium 8).
    assert "On a host with no internet access, copy the feed files to that directory." in line


def test_a_name_with_a_trailing_dot_matches_with_and_without_the_dot(tmp_path: Path) -> None:
    """A feed or a record can write the root dot of a name. Both spellings are one name."""
    rows = [
        {"ioc_value": "Dotted.example.test.", "ioc_type": "domain"},
        {"ioc_value": "plain.example.test", "ioc_type": "domain"},
    ]
    (tmp_path / "threatfox.json").write_text(json.dumps({"1": rows}), encoding="utf-8")
    (tmp_path / "urlhaus.csv").write_text(
        "id,dateadded,url,url_status,threat,tags,urlhaus_link,reporter\n"
        '"1","2026-05-01 00:00:00","http://url.example.test./x","online","t","test","l","r"\n',
        encoding="utf-8",
    )
    (tmp_path / "internal_seed.yaml").write_text(
        "domains:\n  - indicator: seed.example.test.\n", encoding="utf-8"
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["threatfox", "urlhaus", "internal_seed"])
    for name in (
        "dotted.example.test",
        "plain.example.test",
        "url.example.test",
        "seed.example.test",
    ):
        assert len(db.lookup_domain(name)) == 1
        assert len(db.lookup_domain(f"{name}.")) == 1
        assert db.lookup_domain(f"sub.{name}") == []
    assert db.lookup_domain("") == db.lookup_domain(".") == []


# ---------------------------------------------------------------------------
# An entry that soc-ai cannot use is counted.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "body", "source", "entries", "skipped"),
    [
        pytest.param(
            "tor_exits.txt",
            "# exits\n\n198.51.100.1\n198.51.100.2\n198.51.100.3\n203.0.113.0/24\nword\n",
            "tor",
            3,
            2,
            id="tor",
        ),
        pytest.param(
            "feodo.csv",
            "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
            "2026-01-01 00:00:00,203.0.113.9,443,online,2026-01-02,Example\n"
            "2026-01-01 00:00:00,203.0.113.0/24,443,online,2026-01-02,Example\n"
            "2026-01-01 00:00:00,,443,online,2026-01-02,Example\n"
            "203.0.113.10\n",
            "feodo",
            1,
            3,
            id="feodo",
        ),
        pytest.param(
            "urlhaus.csv",
            '"id","dateadded","url","url_status","threat","tags","urlhaus_link","reporter"\n'
            "\n"
            '"1","2026-01-01 00:00:00","http://198.51.100.5/a","online","x","y","z","r"\n'
            '"2","2026-01-01 00:00:00","http://198.51.100.6/a","offline","x","y","z","r"\n'
            '"3","2026-01-01 00:00:00","no-scheme","online","x","y","z","r"\n'
            "198.51.100.7\n",
            "urlhaus",
            1,
            2,
            id="urlhaus",
        ),
        pytest.param(
            "threatfox.json",
            json.dumps(
                {
                    "1": [{"ioc_value": "198.51.100.77:443", "ioc_type": "ip:port"}],
                    "2": [{"ioc_value": "http://listed.example.com/a", "ioc_type": "url"}],
                    "3": [{"ioc_value": None, "ioc_type": "domain"}],
                    "4": [{"ioc_value": "no address", "ioc_type": "ip:port"}],
                    "5": ["198.51.100.78"],
                }
            ),
            "threatfox",
            1,
            3,
            id="threatfox",
        ),
        pytest.param(
            "spamhaus_drop.txt",
            "; Spamhaus\n192.0.2.0/24 ; SBL1\nword ; SBL2\n",
            "spamhaus_drop",
            1,
            1,
            id="spamhaus",
        ),
    ],
)
def test_a_feed_counts_the_entries_that_soc_ai_cannot_use(
    tmp_path: Path, filename: str, body: str, source: str, entries: int, skipped: int
) -> None:
    """A tester wrote 7 lines, and soc-ai said "Tor 3" with no word on the others.

    A comment, a blank line, an offline URLhaus row and a ThreatFox type that
    soc-ai does not index are normal in a download, so they do not count.
    """
    (tmp_path / filename).write_text(body, encoding="utf-8")
    db = BlocklistDB.from_dir(tmp_path, sources=[source], spamhaus_license_acknowledged=True)
    assert db.entry_counts == {source: entries}
    assert db.skipped_counts == {source: skipped}


def test_a_feed_with_no_bad_entry_has_no_skipped_count(tmp_path: Path) -> None:
    (tmp_path / "tor_exits.txt").write_text("# exits\n\n198.51.100.1\n", encoding="utf-8")
    db = BlocklistDB.from_dir(tmp_path, sources=["tor"])
    assert db.skipped_counts == {}


def test_a_seed_range_is_skipped_and_not_an_entry(tmp_path: Path) -> None:
    """A lookup probes one address, so an indexed range counted and never matched."""
    (tmp_path / "internal_seed.yaml").write_text(
        "ips:\n"
        "  - indicator: 198.51.100.0/24\n"
        "  - indicator: 203.0.113.7\n"
        "  - 203.0.113.8\n"
        "  - tags: [no_indicator]\n"
        "addresses:\n"
        "  - indicator: 203.0.113.9\n"
        "note: a text belongs in a comment\n",
        encoding="utf-8",
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.entry_counts == {"internal_seed": 1}
    assert db.skipped_counts == {"internal_seed": 5}
    assert list(db.ips) == ["203.0.113.7"]


@pytest.mark.parametrize("value", ["198.51.100.1", "{indicator: 198.51.100.1}", "5"])
def test_a_seed_key_with_no_list_is_one_skipped_entry(tmp_path: Path, value: str) -> None:
    (tmp_path / "internal_seed.yaml").write_text(f"ips: {value}\n", encoding="utf-8")
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.missing_sources == ["internal_seed"]
    assert db.skipped_counts == {"internal_seed": 1}


@pytest.mark.parametrize(
    "line",
    [
        "ip: 198.51.100.1",
        "addresses: {indicator: 198.51.100.1}",
        "note: a text belongs in a comment",
    ],
)
def test_a_seed_value_under_an_unknown_key_is_one_skipped_entry(tmp_path: Path, line: str) -> None:
    """A slip in the key gave no entry, and nothing said so."""
    good = "domains:\n  - indicator: known-bad.example.org\n"
    (tmp_path / "internal_seed.yaml").write_text(f"{good}{line}\n", encoding="utf-8")
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.entry_counts == {"internal_seed": 1}
    assert db.skipped_counts == {"internal_seed": 1}


@pytest.mark.parametrize("value", ["", "[]", "{}", "''"])
def test_an_empty_unknown_seed_key_is_no_entry(tmp_path: Path, value: str) -> None:
    (tmp_path / "internal_seed.yaml").write_text(f"addresses: {value}\n", encoding="utf-8")
    assert BlocklistDB.from_dir(tmp_path, sources=["internal_seed"]).skipped_counts == {}


@pytest.mark.parametrize(
    ("key", "indicator"),
    [
        ("domains", "198.51.100.1"),
        ("domains", "198.51.100.0/24"),
        ("domains", "http://bad.example.org/x"),
        ("domains", "bad.example.org:8080"),
        ("domains", "'*.example.org'"),
        ("domains", "bad[.]example[.]org"),
        ("domains", "two words"),
        ("domains", "[bad.example.org]"),
        ("domains", "'a.example.org,b.example.org'"),
        ("domains", "'a.example.org;b.example.org'"),
        ("domains", "198.51.100.1-9"),
        ("domains", "198.51.100.1-198.51.100.9"),
        ("domains", "a..b"),
        ("hashes", "word"),
        ("hashes", "a" * 63),
        ("hashes", "g" * 64),
    ],
)
def test_a_seed_indicator_that_never_matches_is_skipped(
    tmp_path: Path, key: str, indicator: str
) -> None:
    (tmp_path / "internal_seed.yaml").write_text(
        f"{key}:\n  - indicator: {indicator}\n", encoding="utf-8"
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.missing_sources == ["internal_seed"]
    assert db.skipped_counts == {"internal_seed": 1}


@pytest.mark.parametrize("length", [32, 40, 64, 128])
def test_a_seed_hash_of_each_algorithm_still_matches(tmp_path: Path, length: int) -> None:
    """The lookup probes each hash of a file, and a match holds the acknowledge."""
    (tmp_path / "internal_seed.yaml").write_text(
        f"hashes:\n  - indicator: {'AB' * (length // 2)}\n", encoding="utf-8"
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.lookup_hash("ab" * (length // 2))
    assert db.skipped_counts == {}


@pytest.mark.parametrize(
    "name", ["host-1", "_ldap._tcp.example.org", "Bad.Example.org.", "198.51.100.1-9.example.org"]
)
def test_a_seed_name_of_each_usual_shape_still_matches(tmp_path: Path, name: str) -> None:
    (tmp_path / "internal_seed.yaml").write_text(
        f"domains:\n  - indicator: {name}\n", encoding="utf-8"
    )
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.lookup_domain(name)
    assert db.skipped_counts == {}


def test_a_feed_that_does_not_parse_has_no_skipped_count(tmp_path: Path) -> None:
    """The load stopped part of the way, so a count is no fact about the file."""
    (tmp_path / "tor_exits.txt").write_bytes(b"word\n" * 5000 + b"\xff\xfe\n")
    db = BlocklistDB.from_dir(tmp_path, sources=["tor"])
    assert "tor" in db.load_errors
    assert db.skipped_counts == {}
