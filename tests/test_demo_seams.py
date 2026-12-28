"""The seams that the copies of the interactive demo need inside the product.

Each copy is a second store in one process, with ids, counts, and times equal
to those of the first store. A module-level cache that keys on these alone gives
the facts of one visitor to another. These tests hold two such stores, or two
clients of the grid, side by side. A deployment has one store and one client.
The product tests of each cache hold the behavior of that case.
"""

from __future__ import annotations

import gc
import shutil
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_chat_actions as cards
from soc_ai.campaigns import service as campaigns
from soc_ai.config import Settings
from soc_ai.so_client import inventory
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store import action_proposals, host_dossier
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations, store_url
from soc_ai.store.identity import store_key
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from tests.chat_action_helpers import action_call, app_client, audit, card, confirm, run, seed

Maker = async_sessionmaker[AsyncSession]


def _other_dir(settings: Settings, tmp_path: Path) -> Settings:
    """The same configuration with a data directory of its own."""
    path = tmp_path / "copy"
    path.mkdir(exist_ok=True)
    return settings.model_copy(update={"soc_ai_data_dir": path})


@pytest.fixture
async def twins(settings_kratos: Settings, tmp_path: Path) -> AsyncIterator[tuple[Maker, Maker]]:
    """Two stores with equal rows: the second file is a copy of the first one."""
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    async with make_sessionmaker(engine)() as db:
        host = await host_dossier.upsert_host(
            db, "192.0.2.10", last_built_at=datetime(2026, 8, 1, 12, 0, 0)
        )
        assert host is not None
        await db.commit()
    await engine.dispose()
    copied = _other_dir(settings_kratos, tmp_path)
    shutil.copyfile(
        str(store_url(settings_kratos).database),
        str(store_url(copied).database),
    )
    engines: list[AsyncEngine] = [make_engine(settings_kratos), make_engine(copied)]
    try:
        yield make_sessionmaker(engines[0]), make_sessionmaker(engines[1])
    finally:
        for made in engines:
            await made.dispose()


async def _url(maker: Maker) -> str:
    async with maker() as db:
        return store_key(db)


# ── the environment profile ───────────────────────────────────────────────────


async def test_an_override_in_one_store_changes_no_profile_of_a_twin(
    twins: tuple[Maker, Maker],
) -> None:
    ours, theirs = twins
    async with ours() as db, theirs() as other:
        # The counts and the build stamp are equal, so only the store tells them apart.
        assert await host_dossier._profile_signature(db) == await host_dossier._profile_signature(
            other
        )
        await host_dossier.set_override(db, "192.0.2.10", "os_family", "windows")
        await db.commit()
        assert (await host_dossier.environment_profile(db)).windows_hosts == 1
        assert (await host_dossier.environment_profile(other)).windows_hosts == 0
        # Each store reads its own entry again.
        assert (await host_dossier.environment_profile(db)).windows_hosts == 1


# ── the campaign entries and forget_store ─────────────────────────────────────


async def test_forget_store_drops_the_entries_of_one_store_only(
    twins: tuple[Maker, Maker],
) -> None:
    ours, theirs = twins
    keys = [await _url(ours), await _url(theirs)]
    assert keys[0] != keys[1]
    for maker, key in zip(twins, keys, strict=True):
        async with maker() as db:
            assert await campaigns.ensure_fresh(db) is True
            await host_dossier.environment_profile(db)
        campaigns._READ_FAILED[(key, 1)] = "basis"
        campaigns._NO_END_PAIRS[(key, 1)] = datetime(2026, 8, 1)
        campaigns._ACTIVITY_CHECKED[(key, 1)] = datetime(2026, 8, 1)

    def held(key: str) -> list[int]:
        return [
            int(key in campaigns._LAST),
            *(
                sum(entry[0] == key for entry in entries)
                for entries in (
                    campaigns._READ_FAILED,
                    campaigns._NO_END_PAIRS,
                    campaigns._ACTIVITY_CHECKED,
                    host_dossier._env_profile_cache,
                )
            ),
        ]

    assert held(keys[0]) == held(keys[1]) == [1, 1, 1, 1, 1]
    async with ours() as db:
        assert db.bind is not None
        campaigns.forget_store(db.bind.engine.url)
    assert held(keys[0]) == [0, 0, 0, 0, 0]
    assert held(keys[1]) == [1, 1, 1, 1, 1]
    # A store that the process does not know, and a second call, do nothing.
    campaigns.forget_store(keys[0])
    campaigns.forget_store("sqlite+aiosqlite:////nowhere/soc-ai.db")
    assert held(keys[1]) == [1, 1, 1, 1, 1]


def test_forget_store_clears_each_module_dict_that_a_store_url_keys() -> None:
    """A new dict with a store key in one of the two modules must join ``forget_store``."""
    found = {
        f"{module.__name__}.{name}"
        for module in (campaigns, host_dossier)
        for name, value in vars(module).items()
        if type(value) is dict and not value and not name.startswith("__")
    }
    assert found == {
        "soc_ai.campaigns.service._LAST",
        "soc_ai.campaigns.service._READ_FAILED",
        "soc_ai.campaigns.service._NO_END_PAIRS",
        "soc_ai.campaigns.service._ACTIVITY_CHECKED",
        "soc_ai.store.host_dossier._env_profile_cache",
    }


def test_the_key_of_a_store_holds_no_password() -> None:
    from sqlalchemy import make_url

    url = make_url("postgresql+asyncpg://soc:changeme@db.example.com/soc")
    db: Any = SimpleNamespace(bind=SimpleNamespace(url=url))
    assert "changeme" not in store_key(db)
    assert store_key(db) == str(url)


# ── the register of the chat cards ────────────────────────────────────────────


@pytest.fixture
def two_apps(settings_kratos: Settings, tmp_path: Path) -> Iterator[tuple[TestClient, TestClient]]:
    # The first app registers the probe actions for both: one process has one registry.
    with (
        app_client(settings_kratos) as ours,
        patch("tests.chat_action_helpers.registered", nullcontext),
        app_client(_other_dir(settings_kratos, tmp_path)) as theirs,
    ):
        yield ours, theirs


def _claimed(client: TestClient) -> dict[str, Any]:
    ids = seed(client, [1])
    ref = card(client, f"touch {ids[0]}", action_call("probe.touch", {"ids": ids}))

    async def claim(maker: Any) -> str:
        async with maker() as db:
            return await action_proposals.claim(db, ref["id"], ref["token"], by="admin")

    assert run(client, claim) == "ok"
    return ref


def _state(client: TestClient, ref: dict[str, Any]) -> str:
    res = client.get(f"/api/v1/chat/actions/{ref['id']}")
    assert res.status_code == 200, res.text
    return str(res.json()["state"])


def test_a_press_in_one_store_holds_no_card_of_a_twin(
    two_apps: tuple[TestClient, TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    ours, theirs = two_apps
    # The id of a card starts at the second of the clock (soc_ai.store.ids). The
    # twins need one id, so both cards read one second.
    now = time.time()
    monkeypatch.setattr("soc_ai.store.ids.time", SimpleNamespace(time=lambda: now))
    mine, other = _claimed(ours), _claimed(theirs)
    assert mine["id"] == other["id"]
    key = (str(ours.app.state.db_engine.url), mine["id"])  # type: ignore[attr-defined]
    cards._hold(key)
    try:
        # The card of the first store works. The equal card of the other store
        # lost its press, so it ends.
        assert _state(ours, mine) == "claimed"
        assert _state(theirs, other) == "failed"
    finally:
        cards._release(key)
    assert cards._RUNNING == {}


def test_a_press_holds_its_card_under_its_store_and_lets_go(
    two_apps: tuple[TestClient, TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    ours, _theirs = two_apps
    ids = seed(ours, [1])
    ref = card(ours, f"touch {ids[0]}", action_call("probe.touch", {"ids": ids}))
    seen: list[dict[tuple[str, int], int]] = []
    real = cards.call_route

    async def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(dict(cards._RUNNING))
        return await real(*args, **kwargs)

    monkeypatch.setattr(cards, "call_route", spy)
    assert confirm(ours, ref, 1).status_code == 200
    url = str(ours.app.state.db_engine.url)  # type: ignore[attr-defined]
    assert seen == [{(url, ref["id"]): 1}]
    assert any(t.startswith("call:touch:") for t in audit(ours).timeline)
    assert cards._RUNNING == {}


# ── the inventory of the grid ─────────────────────────────────────────────────


class _Grid:
    def __init__(self, dataset: str) -> None:
        self.dataset = dataset
        self.reads = 0

    async def search(self, index: str, query: dict[str, Any], **_kw: Any) -> EsSearchResult:
        self.reads += 1
        bucket = {"key": self.dataset, "doc_count": 3, "live": {"doc_count": 3}}
        return EsSearchResult(
            total=3,
            took_ms=1,
            hits=[],
            aggregations={"datasets": {"buckets": [bucket]}, "live_events": {"doc_count": 3}},
            total_is_lower_bound=False,
        )


class _UnhashableGrid(_Grid):
    """A client that a weak dictionary refuses: it has no hash."""

    __hash__ = None  # type: ignore[assignment]


async def test_a_client_that_the_cache_cannot_hold_still_gets_its_inventory() -> None:
    settings: Any = SimpleNamespace(events_index_pattern="logs-*")
    inventory._clear_cache()
    grid: Any = _UnhashableGrid("zeek.conn")
    with pytest.raises(TypeError):
        inventory._CACHE.setdefault(grid, {})
    for _ in range(2):
        found = await inventory.discover_datasets(grid, settings)
        assert found.dataset_names() == ("zeek.conn",)
    # It reads each time, and no entry goes to another client.
    assert grid.reads == 2
    assert len(inventory._CACHE) == 0


async def test_two_clients_with_one_index_pattern_keep_two_inventories() -> None:
    settings: Any = SimpleNamespace(events_index_pattern="logs-*")
    ours: Any = _Grid("zeek.conn")
    theirs: Any = _Grid("suricata.alert")
    for _ in range(2):
        mine = await inventory.discover_datasets(ours, settings)
        other = await inventory.discover_datasets(theirs, settings)
        assert mine.dataset_names() == ("zeek.conn",)
        assert other.dataset_names() == ("suricata.alert",)
    # The cache still serves the second call of each client.
    assert (ours.reads, theirs.reads) == (1, 1)
    # A client that is gone takes its entries with it.
    assert len(inventory._CACHE) == 2
    del ours
    gc.collect()
    assert len(inventory._CACHE) == 1
