"""The threat feeds load again with no restart (outside review 3, R9).

Before the fix the app loaded the feeds once at start. The daily refresh
wrote new files, and the app kept the old set until a restart, so a new
indicator never matched and each miss read stale after a week.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.api.deps import ctx_from_state
from soc_ai.config import Settings
from soc_ai.enrichment import blocklists, feed_reload
from soc_ai.enrichment.feed_reload import FeedReloader, feed_signature, watch_loop
from soc_ai.tools.enrichment import build_local_enrichment_context

from tests.conftest import _base_settings_kwargs

OLD_IP = "198.51.100.1"
NEW_IP = "203.0.113.9"


def _settings(data_dir: Path, sources: list[str] | None = None) -> Settings:
    return Settings(
        **_base_settings_kwargs(),
        blocklist_data_dir=data_dir,
        blocklist_sources=sources or ["tor"],
        maxmind_data_dir=data_dir / "maxmind",
        cloud_prefix_data_dir=data_dir / "cloud",
    )


def _write_tor(data_dir: Path, *ips: str, mtime: float | None = None) -> None:
    path = data_dir / "tor_exits.txt"
    path.write_text("".join(f"{ip}\n" for ip in ips), encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))


def _state(settings: Settings) -> SimpleNamespace:
    signature = feed_signature(settings)
    state = SimpleNamespace(
        settings=settings,
        enrichment=build_local_enrichment_context(settings),
        auth=None,
        elastic=None,
        misp=None,
        audit=None,
    )
    state.feed_reloader = FeedReloader(state, signature=signature)
    return state


def test_a_changed_file_swaps_the_set(tmp_path: Path) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment
    assert state.enrichment.blocklist.lookup_ip(NEW_IP) == []

    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is True

    assert state.enrichment is not before
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)
    assert state.feed_reloader.last.counts == {"tor": 2}
    # MaxMind and the cloud prefixes are the objects of the start.
    assert state.enrichment.maxmind is before.maxmind
    assert state.enrichment.cloud is before.cloud
    # A new context reads the new set.
    assert ctx_from_state(state).blocklist is state.enrichment.blocklist


def test_no_change_keeps_the_same_object(tmp_path: Path) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment
    assert asyncio.run(state.feed_reloader.check()) is False
    assert state.enrichment is before


def test_a_feed_seeded_after_start_loads(tmp_path: Path) -> None:
    """A fresh install starts the stack before the seed step."""
    state = _state(_settings(tmp_path))
    assert state.enrichment.blocklist.loaded_sources == []
    _write_tor(tmp_path, NEW_IP)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.loaded_sources == ["tor"]


def test_a_changed_setting_swaps_the_set(tmp_path: Path) -> None:
    """A live change of ``blocklist_sources`` applies at the next check."""
    _write_tor(tmp_path, OLD_IP)
    (tmp_path / "feodo.csv").write_text(
        "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
        f"2026-01-01 00:00:00,{NEW_IP},443,online,2026-01-02,Emotet\n",
        encoding="utf-8",
    )
    settings = _settings(tmp_path)
    state = _state(settings)
    assert state.enrichment.blocklist.lookup_ip(NEW_IP) == []
    settings.blocklist_sources = ["tor", "feodo"]
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.loaded_sources == ["tor", "feodo"]
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def test_a_feed_that_is_off_stays_off(tmp_path: Path) -> None:
    """A reload loads only the feeds that ``blocklist_sources`` names."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    (tmp_path / "spamhaus_drop.txt").write_text("203.0.113.0/24 ; SBL1\n", encoding="utf-8")
    state = _state(_settings(tmp_path))
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.loaded_sources == ["tor"]
    assert state.enrichment.blocklist.spamhaus_networks == []


def test_a_failed_load_keeps_the_old_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment

    def _boom(db: Any, data_dir: Path) -> None:
        raise ValueError("bad row")

    monkeypatch.setitem(blocklists._LOADERS, "tor", _boom)
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    with caplog.at_level(logging.WARNING, logger=feed_reload.__name__):
        assert asyncio.run(state.feed_reloader.check()) is False

    assert state.enrichment is before
    assert state.enrichment.blocklist.lookup_ip(OLD_IP)
    assert state.feed_reloader.last.failure is not None
    assert "tor" in state.feed_reloader.last.failure
    lines = [r for r in caplog.records if r.name == feed_reload.__name__]
    assert len(lines) == 1
    assert "keeps the feeds" in lines[0].getMessage()

    # The same files do not fail again on each check, so no second line.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=feed_reload.__name__):
        assert asyncio.run(state.feed_reloader.check()) is False
    assert [r for r in caplog.records if r.name == feed_reload.__name__] == []

    # The next change of the file tries again.
    monkeypatch.undo()
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_200)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)
    assert state.feed_reloader.last.failure is None


def test_a_raising_build_keeps_the_old_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment

    def _raise(*_a: Any, **_k: Any) -> Any:
        raise MemoryError("no room")

    monkeypatch.setattr(blocklists.BlocklistDB, "from_dir", classmethod(_raise))
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is False
    assert state.enrichment is before
    assert "MemoryError" in (state.feed_reloader.last.failure or "")


def test_a_reader_during_a_reload_sees_the_old_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While the new set is half built, a reader gets the whole old set."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    feodo_file = tmp_path / "feodo.csv"
    feodo_file.write_text(
        "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
        f"2026-01-01 00:00:00,{NEW_IP},443,online,2026-01-02,Emotet\n",
        encoding="utf-8",
    )
    state = _state(_settings(tmp_path, ["tor", "feodo"]))
    old = state.enrichment
    assert old.blocklist.loaded_sources == ["tor", "feodo"]

    half_built = threading.Event()
    release = threading.Event()
    real_feodo = blocklists._LOADERS["feodo"]

    def _slow_feodo(db: Any, data_dir: Path) -> None:
        # The tor feed of the new set is in, the feodo feed is not yet.
        half_built.set()
        assert release.wait(10)
        real_feodo(db, data_dir)

    monkeypatch.setitem(blocklists._LOADERS, "feodo", _slow_feodo)
    _write_tor(tmp_path, OLD_IP, "192.0.2.7", mtime=1_700_000_100)

    async def _scenario() -> None:
        task = asyncio.create_task(state.feed_reloader.check())
        assert await asyncio.to_thread(half_built.wait, 10)
        ctx = ctx_from_state(state)
        assert ctx.blocklist is old.blocklist
        assert ctx.blocklist.loaded_sources == ["tor", "feodo"]
        assert ctx.blocklist.lookup_ip(NEW_IP)
        assert ctx.blocklist.lookup_ip("192.0.2.7") == []
        release.set()
        assert await task is True
        new = ctx_from_state(state).blocklist
        assert new is not old.blocklist
        assert new.lookup_ip(NEW_IP)
        assert new.lookup_ip("192.0.2.7")
        # The context of the reader keeps its own whole set.
        assert ctx.blocklist.lookup_ip("192.0.2.7") == []

    asyncio.run(_scenario())


def test_readers_in_threads_see_one_whole_set(tmp_path: Path) -> None:
    """Many reloads beside many reads: each read sees the old set or a new one."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    stop = threading.Event()
    partial: list[str] = []

    def _reader() -> None:
        while not stop.is_set():
            blocklist = ctx_from_state(state).blocklist
            has_old = bool(blocklist.lookup_ip(OLD_IP))
            has_new = bool(blocklist.lookup_ip(NEW_IP))
            count = blocklist.entry_counts.get("tor", 0)
            # The old set holds 1 entry, each new set holds 2.
            if not has_old or has_new != (count == 2):
                partial.append(f"old={has_old} new={has_new} count={count}")

    readers = [threading.Thread(target=_reader) for _ in range(4)]
    for t in readers:
        t.start()
    try:
        for i in range(20):
            _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100 + i)
            assert asyncio.run(state.feed_reloader.check()) is True
    finally:
        stop.set()
        for t in readers:
            t.join(10)
    assert partial == []


def test_watch_loop_checks_on_its_interval(tmp_path: Path) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)

    async def _scenario() -> None:
        task = asyncio.create_task(watch_loop(state, interval_s=0.01))
        for _ in range(500):
            await asyncio.sleep(0.01)
            if state.enrichment.blocklist.lookup_ip(NEW_IP):
                break
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_scenario())
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def test_the_app_reloads_its_feeds(tmp_path: Path) -> None:
    """The lifespan builds the reloader, and a check swaps the set of the app."""
    from unittest.mock import AsyncMock, patch

    from fastapi.testclient import TestClient
    from soc_ai.main import create_app

    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    settings = _settings(tmp_path).model_copy(update={"soc_ai_data_dir": tmp_path / "data"})
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            state = app.state
            assert state.feed_reloader.last.counts == {"tor": 1}
            assert state.enrichment.blocklist.lookup_ip(NEW_IP) == []
            _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
            assert client.portal.call(state.feed_reloader.check) is True
            assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def _write_seed(data_dir: Path, *ips: str, mtime: float | None = None) -> None:
    path = data_dir / "internal_seed.yaml"
    if ips:
        body = "ips:\n" + "".join(f"  - indicator: {ip}\n    tags: [seed]\n" for ip in ips)
    else:
        body = "ips: []\n"
    path.write_text(body, encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))


SEED_IP = "192.0.2.50"


def test_an_emptied_seed_list_does_not_block_the_reload(tmp_path: Path) -> None:
    """An empty seed list is a legal state, and the other feeds still reload."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    _write_seed(tmp_path, SEED_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path, ["tor", "internal_seed"]))
    assert state.enrichment.blocklist.lookup_ip(SEED_IP)

    # The operator removes the one wrong entry of the seed list.
    _write_seed(tmp_path, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(SEED_IP) == []
    assert state.enrichment.blocklist.loaded_sources == ["tor"]
    assert state.feed_reloader.last.failure is None

    # The daily refresh writes a new Tor file, and the new address matches.
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_200)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def test_a_deleted_seed_list_does_not_block_the_reload(tmp_path: Path) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    _write_seed(tmp_path, SEED_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path, ["tor", "internal_seed"]))
    (tmp_path / "internal_seed.yaml").unlink()
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(SEED_IP) == []
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def test_a_seed_list_that_does_not_parse_keeps_the_old_set(tmp_path: Path) -> None:
    """A parse error of a feed of the current set still keeps the whole set."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    _write_seed(tmp_path, SEED_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path, ["tor", "internal_seed"]))
    before = state.enrichment
    seed = tmp_path / "internal_seed.yaml"
    seed.write_text("ips: [\n", encoding="utf-8")
    os.utime(seed, (1_700_000_100, 1_700_000_100))
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is False
    assert state.enrichment is before
    assert state.enrichment.blocklist.lookup_ip(SEED_IP)
    assert "internal_seed" in (state.feed_reloader.last.failure or "")


def test_a_raised_build_tries_again_after_a_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A failure outside the files tries the same files again after a wait."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment
    clock = [1000.0]
    monkeypatch.setattr(feed_reload.time, "monotonic", lambda: clock[0])
    real_from_dir = blocklists.BlocklistDB.from_dir
    calls = {"n": 0}

    def _raise_twice(cls: Any, *a: Any, **k: Any) -> Any:
        calls["n"] += 1
        if calls["n"] <= 2:
            raise MemoryError("no room")
        return real_from_dir(*a, **k)

    monkeypatch.setattr(blocklists.BlocklistDB, "from_dir", classmethod(_raise_twice))
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    with caplog.at_level(logging.DEBUG, logger=feed_reload.__name__):
        assert asyncio.run(state.feed_reloader.check()) is False
        assert state.enrichment is before
        assert "MemoryError" in (state.feed_reloader.last.failure or "")

        # Inside the wait, the same files are not tried again.
        clock[0] += feed_reload.FEED_RETRY_SECONDS - 1
        assert asyncio.run(state.feed_reloader.check()) is False
        assert calls["n"] == 1

        # After the wait, soc-ai tries again. The same reason logs no second warning.
        clock[0] += 2
        assert asyncio.run(state.feed_reloader.check()) is False
        assert calls["n"] == 2
        warnings = [
            r
            for r in caplog.records
            if r.name == feed_reload.__name__ and r.levelno >= logging.WARNING
        ]
        assert len(warnings) == 1

        clock[0] += feed_reload.FEED_RETRY_SECONDS + 1
        assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)
    assert state.feed_reloader.last.failure is None


def test_a_raised_build_tries_again_at_a_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A change of a file inside the wait tries again at once."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    real_from_dir = blocklists.BlocklistDB.from_dir
    calls = {"n": 0}

    def _raise_once(cls: Any, *a: Any, **k: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise MemoryError("no room")
        return real_from_dir(*a, **k)

    monkeypatch.setattr(blocklists.BlocklistDB, "from_dir", classmethod(_raise_once))
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is False
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_200)
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def _write_cloudflare(data_dir: Path, *cidrs: str, mtime: float) -> None:
    cloud_dir = data_dir / "cloud"
    cloud_dir.mkdir(exist_ok=True)
    path = cloud_dir / "cloudflare.json"
    path.write_text(json.dumps({"prefixes": list(cidrs)}), encoding="utf-8")
    os.utime(path, (mtime, mtime))


def test_new_cloud_prefixes_load_with_no_restart(tmp_path: Path) -> None:
    """The refresh writes the cloud prefixes too, so they load again as well."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment
    assert state.enrichment.cloud.lookup_ip("198.18.0.5") is None

    _write_cloudflare(tmp_path, "198.18.0.0/24", mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is True
    tag = state.enrichment.cloud.lookup_ip("198.18.0.5")
    assert tag is not None
    assert tag.provider == "Cloudflare"
    # The threat feeds did not change, and their object stays.
    assert state.enrichment.blocklist is before.blocklist
    assert state.enrichment.maxmind is before.maxmind


def test_the_app_starts_the_feed_watch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lifespan starts the watch, and a changed file loads with no call of check."""
    import time as _time
    from unittest.mock import AsyncMock, patch

    from fastapi.testclient import TestClient
    from soc_ai.main import create_app

    monkeypatch.setattr(feed_reload, "FEED_WATCH_SECONDS", 0.05)
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    settings = _settings(tmp_path).model_copy(update={"soc_ai_data_dir": tmp_path / "data"})
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app):
            state = app.state
            assert state.enrichment.blocklist.lookup_ip(NEW_IP) == []
            _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
            deadline = _time.monotonic() + 10
            while _time.monotonic() < deadline:
                if state.enrichment.blocklist.lookup_ip(NEW_IP):
                    break
                _time.sleep(0.05)
            assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def test_a_feed_that_cannot_be_read_tries_again_after_a_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read error of a feed file is outside the file, so the same files get a second try."""
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path))
    before = state.enrichment
    clock = [1000.0]
    monkeypatch.setattr(feed_reload.time, "monotonic", lambda: clock[0])
    real_tor = blocklists._LOADERS["tor"]

    def _unreadable(db: Any, data_dir: Path) -> None:
        raise PermissionError("denied")

    monkeypatch.setitem(blocklists._LOADERS, "tor", _unreadable)
    _write_tor(tmp_path, OLD_IP, NEW_IP, mtime=1_700_000_100)
    assert asyncio.run(state.feed_reloader.check()) is False
    assert state.enrichment is before
    assert state.feed_reloader.last.failure == ("soc-ai cannot read the new file of the feed tor")

    monkeypatch.setitem(blocklists._LOADERS, "tor", real_tor)
    assert asyncio.run(state.feed_reloader.check()) is False
    clock[0] += feed_reload.FEED_RETRY_SECONDS + 1
    assert asyncio.run(state.feed_reloader.check()) is True
    assert state.enrichment.blocklist.lookup_ip(NEW_IP)


def test_two_feeds_that_do_not_parse_name_both(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _write_tor(tmp_path, OLD_IP, mtime=1_700_000_000)
    _write_seed(tmp_path, SEED_IP, mtime=1_700_000_000)
    state = _state(_settings(tmp_path, ["tor", "internal_seed"]))
    seed = tmp_path / "internal_seed.yaml"
    seed.write_text("ips: [\n", encoding="utf-8")
    tor = tmp_path / "tor_exits.txt"
    tor.write_bytes(b"\xff\xfe\x00bad\n")
    with caplog.at_level(logging.WARNING, logger=feed_reload.__name__):
        assert asyncio.run(state.feed_reloader.check()) is False
    assert state.feed_reloader.last.failure == (
        "the new files of the feeds tor, internal_seed do not parse"
    )
    [line] = [r.getMessage() for r in caplog.records if r.name == feed_reload.__name__]
    assert line.endswith("Correct the file. soc-ai tries again at the next change of a file.")


def test_an_unread_file_names_soc_ai_as_the_actor() -> None:
    assert feed_reload._unread_reason(["tor", "feodo"]) == (
        "soc-ai cannot read the new files of the feeds tor, feodo"
    )
