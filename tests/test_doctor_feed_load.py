"""The doctor states when the app loaded the threat feeds (outside review 3, R9).

Before, the doctor read the files on disk alone. It said the feeds were fresh
while the app still used the set of its start. The row now states when the
app loaded the feeds, the entries of each feed and a failed reload.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai import doctor
from soc_ai.config import Settings
from soc_ai.doctor import CheckResult, check_blocklists
from soc_ai.enrichment import blocklists
from soc_ai.enrichment.feed_reload import (
    FeedLoad,
    FeedReloader,
    feed_signature,
    read_load_record,
    write_load_record,
)
from soc_ai.tools.enrichment import build_local_enrichment_context

from tests.conftest import _base_settings_kwargs

LOADED = datetime(2026, 12, 21, 9, 30, tzinfo=UTC)
FAILED = datetime(2026, 12, 21, 10, 15, tzinfo=UTC)


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        **_base_settings_kwargs(),
        blocklist_data_dir=tmp_path / "feeds",
        blocklist_sources=["tor"],
        maxmind_data_dir=tmp_path / "maxmind",
        cloud_prefix_data_dir=tmp_path / "cloud",
        soc_ai_data_dir=tmp_path / "data",
    )


def _write_tor(settings: Settings, *ips: str) -> None:
    settings.blocklist_data_dir.mkdir(parents=True, exist_ok=True)
    (settings.blocklist_data_dir / "tor_exits.txt").write_text(
        "".join(f"{ip}\n" for ip in ips), encoding="utf-8"
    )


def test_the_row_states_the_load_and_the_entries(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1")
    load = FeedLoad(loaded_at=LOADED, counts={"tor": 2})
    [row] = check_blocklists(settings, feed_load=load)
    assert "soc-ai loaded the feeds at 2026-12-21 09:30 UTC." in row.detail
    assert "The entries of each feed: Tor 2." in row.detail
    # The row of the files keeps its own verdict and words.
    [files] = doctor._check_blocklist_files(settings)
    assert row.status == files.status
    assert row.detail.startswith(files.detail.rstrip("."))


def test_a_failed_reload_warns(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    load = FeedLoad(
        loaded_at=LOADED,
        counts={"tor": 2},
        failed_at=FAILED,
        failure="the new file of the feed tor does not parse",
    )
    settings.blocklist_sources = ["internal_seed"]
    [files] = doctor._check_blocklist_files(settings)
    assert files.status == "INFO"
    [row] = check_blocklists(settings, feed_load=load)
    assert row.status == "WARN"
    assert (
        "The reload at 2026-12-21 10:15 UTC failed because the new file of the feed tor "
        "does not parse. soc-ai uses the feeds of the earlier load."
    ) in row.detail
    assert row.hint.startswith("Correct the feed file")
    # The refresh does not write the seed list, so the hint names a restart too.
    assert "For a downloaded feed, run `soc-ai blocklists refresh` again." in row.hint
    assert "A restart loads each feed that parses." in row.hint


def test_no_record_keeps_the_row_of_the_files(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1")
    assert check_blocklists(settings) == doctor._check_blocklist_files(settings)


def test_the_cli_reads_the_record_of_the_app(tmp_path: Path) -> None:
    """The CLI doctor runs in another process and reads the file of the app."""
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1", "198.51.100.2")
    state = SimpleNamespace(settings=settings, enrichment=build_local_enrichment_context(settings))
    reloader = FeedReloader(state, signature=feed_signature(settings))
    record = read_load_record(settings)
    assert record is not None
    assert record.counts == {"tor": 2}
    assert record.loaded_at == reloader.last.loaded_at
    [row] = check_blocklists(settings)
    assert "The entries of each feed: Tor 2." in row.detail


def test_the_record_follows_each_reload_and_each_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1")
    state = SimpleNamespace(settings=settings, enrichment=build_local_enrichment_context(settings))
    reloader = FeedReloader(state, signature=feed_signature(settings))

    _write_tor(settings, "198.51.100.1", "198.51.100.2", "198.51.100.3")
    assert asyncio.run(reloader.check()) is True
    record = read_load_record(settings)
    assert record is not None
    assert record.counts == {"tor": 3}
    assert record.failure is None

    def _boom(db: Any, data_dir: Path) -> None:
        raise ValueError("bad row")

    monkeypatch.setitem(blocklists._LOADERS, "tor", _boom)
    _write_tor(settings, "198.51.100.9")
    assert asyncio.run(reloader.check()) is False
    record = read_load_record(settings)
    assert record is not None
    assert record.counts == {"tor": 3}
    assert record.failure == "the new file of the feed tor does not parse"
    assert record.failed_at is not None


def _start(settings: Settings) -> FeedReloader:
    """The reloader of an app that starts now, as the lifespan builds it."""
    state = SimpleNamespace(settings=settings, enrichment=build_local_enrichment_context(settings))
    return FeedReloader(state, signature=feed_signature(settings))


def _three_feeds(tmp_path: Path) -> Settings:
    settings = _settings(tmp_path)
    settings.blocklist_sources = ["threatfox", "feodo", "tor", "internal_seed"]
    _write_tor(settings, "198.51.100.1")
    (settings.blocklist_data_dir / "feodo.csv").write_text(
        "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
        "2026-01-01 00:00:00,203.0.113.9,443,online,2026-01-02,Example\n",
        encoding="utf-8",
    )
    return settings


GOOD_THREATFOX = '{"1": [{"ioc_value": "198.51.100.77:443", "ioc_type": "ip:port"}]}'


@pytest.mark.parametrize(
    ("text", "cause"),
    [
        ("{broken", "because its file does not parse"),
        ("{}", "because its file holds no entry that soc-ai can use"),
    ],
)
def test_a_start_with_a_feed_that_did_not_load_warns(tmp_path: Path, text: str, cause: str) -> None:
    """A restart kept no trace of the bad file, and the row said "3 feed(s) are fresh"."""
    settings = _three_feeds(tmp_path)
    path = settings.blocklist_data_dir / "threatfox.json"
    path.write_text(GOOD_THREATFOX, encoding="utf-8")
    [good] = check_blocklists(settings, feed_load=_start(settings).last)
    assert good.status == "PASS"
    assert good.detail.startswith("3 feed(s) are fresh")

    path.write_text(text, encoding="utf-8")
    reloader = _start(settings)
    [row] = check_blocklists(settings, feed_load=reloader.last)
    assert row.status == "WARN"
    assert row.detail.startswith("2 feed(s) are fresh")
    assert f"soc-ai did not load the feed threatfox, {cause}." in row.detail
    assert row.hint.startswith("Correct the feed file")
    # The CLI reads the record on disk and gives the same row.
    assert check_blocklists(settings) == [row]


def test_a_reload_that_drops_an_empty_feed_warns(tmp_path: Path) -> None:
    settings = _three_feeds(tmp_path)
    path = settings.blocklist_data_dir / "threatfox.json"
    path.write_text(GOOD_THREATFOX, encoding="utf-8")
    reloader = _start(settings)
    path.write_text("{}", encoding="utf-8")
    assert asyncio.run(reloader.check()) is True
    [row] = check_blocklists(settings, feed_load=reloader.last)
    assert row.status == "WARN"
    assert "soc-ai did not load the feed threatfox" in row.detail

    path.write_text(GOOD_THREATFOX, encoding="utf-8")
    assert asyncio.run(reloader.check()) is True
    [row] = check_blocklists(settings, feed_load=reloader.last)
    assert row.status == "PASS"


def test_a_failed_reload_does_not_call_the_files_fresh(tmp_path: Path) -> None:
    settings = _three_feeds(tmp_path)
    path = settings.blocklist_data_dir / "threatfox.json"
    path.write_text(GOOD_THREATFOX, encoding="utf-8")
    reloader = _start(settings)
    path.write_text("{broken", encoding="utf-8")
    assert asyncio.run(reloader.check()) is False
    [row] = check_blocklists(settings, feed_load=reloader.last)
    assert row.status == "WARN"
    assert "fresh" not in row.detail
    assert "the new file of the feed threatfox does not parse" in row.detail


@pytest.mark.parametrize(
    ("error", "retries"),
    [(ValueError("bad row"), False), (PermissionError("denied"), True)],
)
def test_the_hint_states_when_soc_ai_tries_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception, retries: bool
) -> None:
    """The hint named a change of a file for a cause that soc-ai tries again by itself."""
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1")
    reloader = _start(settings)

    def _boom(db: Any, data_dir: Path) -> None:
        raise error

    monkeypatch.setitem(blocklists._LOADERS, "tor", _boom)
    _write_tor(settings, "198.51.100.1", "198.51.100.2")
    assert asyncio.run(reloader.check()) is False
    # The CLI reads the same fact from the record on disk.
    for load in (reloader.last, None):
        [row] = check_blocklists(settings, feed_load=load)
        assert ("tries the same files again after 10 minutes" in row.hint) is retries
        assert row.hint.startswith("Correct the feed file") is not retries


def test_an_unread_file_and_a_file_after_the_load_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _three_feeds(tmp_path)

    def _denied(db: Any, data_dir: Path) -> None:
        raise PermissionError("denied")

    monkeypatch.setitem(blocklists._LOADERS, "feodo", _denied)
    load = _start(settings).last
    (settings.blocklist_data_dir / "threatfox.json").write_text(GOOD_THREATFOX, encoding="utf-8")
    [row] = check_blocklists(settings, feed_load=load)
    assert row.status == "WARN"
    assert "the feed feodo, because soc-ai cannot read its file." in row.detail
    assert "the feed threatfox, because the last load did not read its file." in row.detail
    # No malware feed is in the set, so no miss is evidence.
    assert "no fresh malware feed is loaded" in row.detail


@pytest.mark.parametrize("retries", [False, True])
def test_a_failed_reload_holds_back_a_new_feed_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retries: bool
) -> None:
    """The hint said that soc-ai loads the new file within about one minute."""
    settings = _three_feeds(tmp_path)
    settings.blocklist_sources = ["threatfox", "feodo", "tor", "urlhaus"]
    broken = settings.blocklist_data_dir / "threatfox.json"
    broken.write_text(GOOD_THREATFOX, encoding="utf-8")
    reloader = _start(settings)

    if retries:

        def _denied(db: Any, data_dir: Path) -> None:
            raise PermissionError("denied")

        monkeypatch.setitem(blocklists._LOADERS, "threatfox", _denied)
    broken.write_text("{broken", encoding="utf-8")
    (settings.blocklist_data_dir / "urlhaus.csv").write_text(
        '"1","2026-01-01 00:00:00","http://203.0.113.20/a","online","x","y","z","r"\n',
        encoding="utf-8",
    )
    assert asyncio.run(reloader.check()) is False
    assert asyncio.run(reloader.check()) is False
    # The CLI reads the same facts from the record on disk.
    for load in (reloader.last, None):
        [row] = check_blocklists(settings, feed_load=load)
        assert row.status == "WARN"
        assert (
            "soc-ai did not load the feed urlhaus, because the failed reload holds it back."
        ) in row.detail
        assert "within about one minute" not in row.hint
        assert "soc-ai loads the other new feed files at the next reload that succeeds." in row.hint

    # The file that stopped the reload was the only cause.
    monkeypatch.undo()
    broken.write_text(GOOD_THREATFOX + "\n", encoding="utf-8")
    assert asyncio.run(reloader.check()) is True
    [row] = check_blocklists(settings, feed_load=reloader.last)
    assert row.status == "PASS"
    assert "urlhaus" in reloader.last.counts


def test_a_seed_list_warns_only_when_it_does_not_parse(tmp_path: Path) -> None:
    """An empty or absent seed list is a legal state."""
    settings = _three_feeds(tmp_path)
    settings.blocklist_sources = ["feodo", "tor", "internal_seed"]
    seed = settings.blocklist_data_dir / "internal_seed.yaml"
    assert check_blocklists(settings, feed_load=_start(settings).last)[0].status == "PASS"
    seed.write_text("ips: []\n", encoding="utf-8")
    assert check_blocklists(settings, feed_load=_start(settings).last)[0].status == "PASS"
    seed.write_text("ips: [\n", encoding="utf-8")
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert row.status == "WARN"
    assert "soc-ai did not load the feed internal_seed" in row.detail


def _seed_only(tmp_path: Path, body: str) -> Settings:
    settings = _three_feeds(tmp_path)
    settings.blocklist_sources = ["feodo", "tor", "internal_seed"]
    (settings.blocklist_data_dir / "internal_seed.yaml").write_text(body, encoding="utf-8")
    return settings


def test_the_row_states_the_entries_that_soc_ai_cannot_use(tmp_path: Path) -> None:
    """A download with a few bad lines gives the count and no permanent warning."""
    settings = _three_feeds(tmp_path)
    settings.blocklist_sources = ["feodo", "tor"]
    _write_tor(settings, "198.51.100.1", "203.0.113.0/24", "word")
    load = _start(settings).last
    assert load.skipped == {"tor": 2}
    [row] = check_blocklists(settings, feed_load=load)
    assert row.status == "PASS"
    assert "soc-ai cannot use 2 entries of the Tor file." in row.detail
    # The CLI reads the same count from the record on disk.
    assert check_blocklists(settings) == [row]

    _write_tor(settings, "198.51.100.1", "word")
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert "soc-ai cannot use 1 entry of the Tor file." in row.detail


def test_a_reload_counts_the_entries_that_soc_ai_cannot_use(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1")
    reloader = _start(settings)
    assert reloader.last.skipped == {}
    _write_tor(settings, "198.51.100.1", "word", "203.0.113.0/24")
    assert asyncio.run(reloader.check()) is True
    assert reloader.last.skipped == {"tor": 2}
    record = read_load_record(settings)
    assert record is not None
    assert record.skipped == {"tor": 2}


SEED_HINT = (
    "Correct internal_seed.yaml. Use only the keys ips, domains and hashes. Write one indicator "
    "in each entry, with no range and no URL. See docs/BLOCKLISTS.md."
)


def test_a_seed_list_of_bare_lines_warns(tmp_path: Path) -> None:
    """The row said nothing about a seed file that gave no entry."""
    settings = _seed_only(tmp_path, "ips:\n  - 198.51.100.1\n  - 198.51.100.2\n")
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert row.status == "WARN"
    assert (
        "soc-ai did not load the feed internal_seed, because its file holds no entry that "
        "soc-ai can use."
    ) in row.detail
    assert "soc-ai cannot use 2 entries of the internal_seed file." in row.detail
    # The refresh does not write the seed list, so the hint does not name it.
    assert row.hint == SEED_HINT


def test_a_seed_list_with_one_bad_entry_warns(tmp_path: Path) -> None:
    settings = _seed_only(
        tmp_path, "ips:\n  - indicator: 198.51.100.1\n  - indicator: 198.51.100.0/24\n"
    )
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert row.status == "WARN"
    assert "internal_seed 1." in row.detail
    assert "soc-ai cannot use 1 entry of the internal_seed file." in row.detail
    assert row.hint == SEED_HINT


@pytest.mark.parametrize(
    "body",
    [
        "ip: 198.51.100.1\n",
        "addresses: {indicator: 198.51.100.1}\n",
        "domains:\n  - indicator: http://bad.example.org/x\n",
        "hashes:\n  - indicator: word\n",
    ],
)
def test_a_seed_list_with_no_usable_content_warns(tmp_path: Path, body: str) -> None:
    settings = _seed_only(tmp_path, body)
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert row.status == "WARN"
    assert "soc-ai did not load the feed internal_seed" in row.detail
    assert row.hint == SEED_HINT


def test_a_seed_file_that_does_not_parse_gives_the_seed_hint(tmp_path: Path) -> None:
    """The refresh does not write the seed list, so the hint does not name it."""
    settings = _seed_only(tmp_path, "- 198.51.100.1\n")
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert row.status == "WARN"
    assert "its file does not parse" in row.detail
    assert row.hint == SEED_HINT


def test_a_failed_reload_of_the_seed_file_gives_the_seed_hint(tmp_path: Path) -> None:
    settings = _seed_only(tmp_path, "ips:\n  - indicator: 198.51.100.1\n")
    reloader = _start(settings)
    (settings.blocklist_data_dir / "internal_seed.yaml").write_text(
        "- 198.51.100.1\n", encoding="utf-8"
    )
    assert asyncio.run(reloader.check()) is False
    [row] = check_blocklists(settings, feed_load=reloader.last)
    assert "the new file of the feed internal_seed does not parse" in row.detail
    assert SEED_HINT in row.hint


def test_the_seed_hint_stands_beside_the_hint_of_another_feed(tmp_path: Path) -> None:
    settings = _seed_only(tmp_path, "ips:\n  - 198.51.100.1\n")
    settings.blocklist_sources = ["threatfox", "feodo", "tor", "internal_seed"]
    (settings.blocklist_data_dir / "threatfox.json").write_text("{}", encoding="utf-8")
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert SEED_HINT in row.hint
    assert "run `soc-ai blocklists refresh` for a downloaded feed" in row.hint


def test_a_record_of_an_older_version_has_no_skipped_count() -> None:
    load = FeedLoad.from_json({"loaded_at": LOADED.isoformat(), "counts": {"tor": 2}})
    assert load is not None
    assert load.skipped == {}
    full = FeedLoad(loaded_at=LOADED, counts={"tor": 2}, skipped={"tor": 4})
    assert FeedLoad.from_json(full.to_json()) == full


def test_spamhaus_with_no_license_setting_is_not_fresh(tmp_path: Path) -> None:
    settings = _three_feeds(tmp_path)
    settings.blocklist_sources = ["feodo", "spamhaus_drop"]
    (settings.blocklist_data_dir / "spamhaus_drop.txt").write_text(
        "192.0.2.0/24 ; SBL1\n", encoding="utf-8"
    )
    [row] = check_blocklists(settings, feed_load=_start(settings).last)
    assert row.status == "WARN"
    assert row.detail.startswith("1 feed(s) are fresh")
    assert "SPAMHAUS_LICENSE_ACKNOWLEDGED is not true" in row.detail


def test_a_bad_record_reads_as_none(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.soc_ai_data_dir.mkdir(parents=True)
    path = settings.soc_ai_data_dir / "feeds_loaded.json"
    for text in ("not json", "[]", '{"counts": {}}', '{"loaded_at": "x"}'):
        path.write_text(text, encoding="utf-8")
        assert read_load_record(settings) is None


def test_the_record_round_trips(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    load = FeedLoad(
        loaded_at=LOADED,
        counts={"tor": 2, "feodo": 5},
        failed_at=FAILED,
        failure="x",
        not_loaded={"threatfox": "unparsed"},
        retries=True,
    )
    write_load_record(settings, load)
    assert read_load_record(settings) == load
    # A record of an older version has no field for the feeds that did not load.
    old = {k: v for k, v in load.to_json().items() if k not in ("not_loaded", "retries")}
    record = FeedLoad.from_json(old)
    assert record is not None
    assert record.not_loaded == {}
    assert record.retries is False


def test_the_console_row_follows_a_reload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The preflight of the console runs the doctor again after a reload."""
    settings = _settings(tmp_path)
    _write_tor(settings, "198.51.100.1")
    seen: list[Any] = []

    async def _fake_run_doctor(
        settings: Settings,
        *,
        include_fitness: bool = True,
        write_health: Any = None,
        feed_load: Any = None,
    ) -> list[CheckResult]:
        seen.append(feed_load)
        return [CheckResult("blocklists", "PASS", "ok")]

    monkeypatch.setattr("soc_ai.api.webui.routes_meta.run_doctor", _fake_run_doctor)
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        from soc_ai.main import create_app

        app = create_app()
        with TestClient(app) as client:
            client.get("/api/v1/health/preflight")
            client.get("/api/v1/health/preflight")
            assert len(seen) == 1
            assert seen[0] is app.state.feed_reloader.last
            assert seen[0].counts == {"tor": 1}

            _write_tor(settings, "198.51.100.1", "198.51.100.2")
            assert client.portal.call(app.state.feed_reloader.check) is True
            client.get("/api/v1/health/preflight")
            assert len(seen) == 2
            assert seen[1].counts == {"tor": 2}
