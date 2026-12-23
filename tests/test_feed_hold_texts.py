"""The texts on the threat feeds state what the feeds do (audit of the held stack).

Each test checks one behavior and the sentence of the docs that states it, so a
change of the behavior fails here until the page follows.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from soc_ai.config import Settings

import tests.test_auto_ack_ioc_hold as hold

_ROOT = Path(__file__).resolve().parents[1]


def _text(path: str) -> str:
    return " ".join((_ROOT / path).read_text(encoding="utf-8").split())


def _context(settings: Settings, blocklist: Any, **extra: Any) -> Any:
    """The enriched context of the alert, with *blocklist* as the loaded feeds."""
    from soc_ai.enrichment.cloud_tags import CloudPrefixDB
    from soc_ai.enrichment.maxmind import MaxmindReader
    from soc_ai.tools.enrichment import EnrichmentContext
    from soc_ai.tools.get_alert_context import get_enriched_alert_context

    grid = hold._flow_grid(settings, extra.pop("records", None), extra.pop("alert_extra", None))
    enrichment = EnrichmentContext(
        blocklist=blocklist, maxmind=MaxmindReader(), cloud=CloudPrefixDB()
    )
    return asyncio.run(
        get_enriched_alert_context(
            "ev-abc", elastic=grid, settings=settings, enrichment=enrichment, **extra
        )
    )


def _inherited(settings: Settings, ctx: Any) -> tuple[list[str], dict[str, int]]:
    """The acknowledged alerts of one sweep over a group with *ctx* as its source."""
    maker = asyncio.run(hold._maker(settings))
    source = asyncio.run(
        hold._source(
            maker,
            citations=hold.CITED,
            events=[hold._coverage(1.0)],
            context=ctx.model_dump(mode="json"),
        )
    )
    write, status = hold._fan_out(settings, maker, source, hold.IDS)
    return hold._acked(write), status.inherited_refused


def test_a_feed_that_is_not_loaded_holds_nothing(settings_kratos: Settings) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.enrichment.blocklists import BlocklistDB

    ctx = _context(settings_kratos, BlocklistDB(missing_sources=["urlhaus", "tor"]))
    _ev, write = hold._direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_awaited_once()
    assert _inherited(settings_kratos, ctx) == (hold.IDS, {})
    assert "A feed that is not loaded holds nothing." in _text("docs/SAFETY_MODEL.md")


def test_an_entry_before_the_error_of_a_feed_file_holds_the_write(
    tmp_path: Path, settings_kratos: Settings
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.enrichment.blocklists import BlocklistDB

    good = {"ioc_value": f"{hold.DST_IP}:443", "ioc_type": "ip:port"}
    bad = {"ioc_value": "203.0.113.250:443", "ioc_type": "ip:port", "tags": ["a"]}
    later = {"ioc_value": "203.0.113.251:443", "ioc_type": "ip:port"}
    (tmp_path / "threatfox.json").write_text(json.dumps({"1": [good, bad, later]}))
    db = BlocklistDB.from_dir(tmp_path, sources=["threatfox"])
    assert db.loaded_sources == []
    assert db.lookup_ip("203.0.113.251") == []
    indicators = _ioc_indicators(_context(settings_kratos, db))
    assert indicators == [hold.DST_IP]
    _ev, write = hold._direct(citation_coverage=1.0, ioc_indicators=indicators)
    write.assert_not_awaited()
    text = _text("docs/SAFETY_MODEL.md")
    assert "One exception exists. When an entry of a feed file stops the load" in text
    assert "A hit on one of these entries holds the write." in text


@pytest.mark.parametrize("listed", [True, False])
def test_a_stale_feed_holds_a_hit_and_no_miss(settings_kratos: Settings, listed: bool) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.enrichment.blocklists import BlocklistDB, BlocklistHit

    db = BlocklistDB(
        loaded_sources=["threatfox"],
        file_mtimes={"threatfox": datetime.now(UTC) - timedelta(days=60)},
    )
    if listed:
        db.ips[hold.DST_IP] = [
            BlocklistHit(
                indicator=hold.DST_IP, indicator_type="ip", source="abuse.ch ThreatFox", tags=()
            )
        ]
    ctx = _context(settings_kratos, db)
    assert _ioc_indicators(ctx) == ([hold.DST_IP] if listed else [])
    text = _text("docs/SAFETY_MODEL.md")
    assert "A miss on a stale feed holds nothing. A hit on a stale feed holds the write." in text


def test_the_safety_page_names_the_reload() -> None:
    """The page told the operator to restart soc-ai after a refresh.

    ``tests/test_feed_reload.py`` proves the load with no restart.
    """
    text = _text("docs/SAFETY_MODEL.md")
    assert "restart soc-ai after a refresh" not in text
    assert "A running soc-ai loads changed feed files within about one minute" in text


def test_the_blocklist_page_names_the_hold() -> None:
    text = _text("docs/BLOCKLISTS.md")
    assert "holds the automatic acknowledge and the inherited acknowledge" in text
    assert "(SAFETY_MODEL.md#auto-acknowledge)" in text


class _Misp:
    """A MISP client that answers with no hit, or that times out."""

    def __init__(self, *, down: bool) -> None:
        self.down = down
        self.asked: list[Any] = []

    async def search_ioc(self, *a: Any, **k: Any) -> list[Any]:
        self.asked.append((a, k))
        if self.down:
            raise TimeoutError
        return []


@pytest.mark.parametrize(
    "no_indicator",
    [
        {"source": {"ip": "10.0.0.4"}, "destination": {"ip": "10.0.0.5"}, "file": {}},
        # A Sigma alert that names a host only.
        {"source": {}, "destination": {}, "network": {}, "file": {}},
    ],
    ids=["internal-addresses", "host-only"],
)
def test_an_alert_with_no_external_indicator_waits_for_no_misp(
    settings_kratos: Settings, no_indicator: dict[str, Any]
) -> None:
    from soc_ai.agent.orchestrator import _ioc_indicators
    from soc_ai.enrichment.blocklists import BlocklistDB

    db = BlocklistDB(loaded_sources=["threatfox"])
    misp = _Misp(down=True)
    ctx = _context(settings_kratos, db, misp=misp, records=[], alert_extra=no_indicator)
    assert _ioc_indicators(ctx) == []
    assert misp.asked == []
    _ev, write = hold._direct(citation_coverage=1.0, ioc_indicators=_ioc_indicators(ctx))
    write.assert_awaited_once()
    # Negative control: the same failure holds an alert with an external address.
    ctx = _context(settings_kratos, db, misp=misp, records=[])
    assert _ioc_indicators(ctx) is None  # unread, which holds the write
    assert misp.asked
    text = _text("docs/SAFETY_MODEL.md")
    assert "The alert has no external address, no domain name and no file hash." in text
    assert "soc-ai then sends nothing to MISP." in text


@pytest.mark.parametrize("source_failed", [True, False])
def test_the_inherited_acknowledge_reads_the_misp_result_of_the_source(
    settings_kratos: Settings, source_failed: bool
) -> None:
    """MISP is down after a good source, and MISP answers again after a failed one."""
    from soc_ai.enrichment.blocklists import BlocklistDB

    context = hold._failed_context() if source_failed else hold._clean_pair_context()
    maker = asyncio.run(hold._maker(settings_kratos))
    source = asyncio.run(
        hold._source(maker, citations=hold.CITED, events=[hold._coverage(1.0)], context=context)
    )
    for _sweep in range(2 if source_failed else 1):
        write, status = hold._fan_out_alerts(
            settings_kratos,
            maker,
            source,
            {},
            blocklist=BlocklistDB(),
            misp=_Misp(down=not source_failed),
        )
        assert hold._acked(write) == ([] if source_failed else hold.IDS)
        assert status.inherited_refused == ({"ioc_unread": 3} if source_failed else {})
    text = _text("docs/SAFETY_MODEL.md")
    assert "Each alert that inherits from it stays open, also after MISP answers again." in text
    assert "each automatic acknowledge waits for a person" not in _text("CHANGELOG.md")


def test_a_feed_setting_needs_a_restart() -> None:
    """The page said that a running soc-ai follows a change of a feed setting.

    No feed setting is in the console, and a running process does not read .env again.
    """
    from soc_ai.store.config_overrides import WHITELIST

    feed_settings = {
        "blocklist_sources",
        "spamhaus_license_acknowledged",
        "blocklist_data_dir",
        "cloud_prefix_data_dir",
    }
    assert feed_settings.isdisjoint(spec.attr for spec in WHITELIST)
    text = _text("docs/BLOCKLISTS.md")
    assert "A change of a feed setting in `.env` needs a restart" in text
    assert "also compares the feed settings" not in text


def test_a_broken_cloud_prefix_file_drops_the_tags_of_its_provider(
    tmp_path: Path, settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    from types import SimpleNamespace

    from soc_ai.enrichment.feed_reload import FeedReloader, feed_signature
    from soc_ai.tools.enrichment import build_local_enrichment_context

    settings_kratos.cloud_prefix_data_dir = tmp_path
    settings_kratos.blocklist_data_dir = tmp_path / "feeds"
    aws = tmp_path / "aws.json"
    aws.write_text(
        '{"prefixes": [{"ip_prefix": "203.0.113.0/24", "region": "r", "service": "S"}]}',
        encoding="utf-8",
    )
    state = SimpleNamespace(
        settings=settings_kratos, enrichment=build_local_enrichment_context(settings_kratos)
    )
    reloader = FeedReloader(state, signature=feed_signature(settings_kratos))
    assert state.enrichment.cloud.lookup_ip("203.0.113.9") is not None

    aws.write_text("{broken", encoding="utf-8")
    assert asyncio.run(reloader.check()) is True
    assert state.enrichment.cloud.lookup_ip("203.0.113.9") is None
    assert reloader.last.failure is None
    assert "cloud-prefix loader for aws.json failed" in caplog.text
    text = _text("docs/BLOCKLISTS.md")
    assert "soc-ai uses the new set with no tag of that provider" in text
