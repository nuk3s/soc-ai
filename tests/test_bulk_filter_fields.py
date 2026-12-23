"""A filter field that a handler does not apply refuses the press (integrated review 2026-12-15).

The chat card states each filter of a proposal, and the engine passed the
filter to each handler. A handler that read no such field took each record
of its window: a verdict of alert groups, a rule or a severity of
investigations, a search text of hunts. The engine now refuses such a filter
with 422 ``filter_not_supported``, and the chat gets no card.

The ratchet: each registered handler states the fields that it applies, a
field that it does not state refuses, and a field that it states is read in
its module. The data is synthetic.
"""

from __future__ import annotations

import importlib
import inspect
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers.alert_group import AlertGroupHandler
from soc_ai.webui.bulk_handlers.campaign import CampaignHandler
from soc_ai.webui.bulk_handlers.hunt import HuntHandler
from soc_ai.webui.bulk_handlers.investigation import InvestigationHandler
from soc_ai.webui.bulk_handlers.lead import LeadHandler
from soc_ai.webui.bulk_handlers.notification import NotificationHandler
from soc_ai.webui.bulk_handlers.rule import RuleHandler
from sqlalchemy import select, update

from tests.chat_action_helpers import ORIGIN, app_client, bulk_call, confirm, run, turn

# One value of each field that narrows the records.
_VALUES: dict[str, Any] = {
    "reasons": ["auto_ack_failed"],
    "verdicts": ["false_positive"],
    "rules": ["ET FILTER rule"],
    "q": "dns tunnel",
    "severity": ["high"],
    "host": "192.0.2.9",
}
# The list of the console that holds each item type.
_SCOPE_OF = {
    "investigation": "investigations",
    "rule": "needs_you",
    "lead": "leads",
    "campaign": "campaigns",
    "alert_group": "alerts",
    "hunt": "hunts",
    "notification": "notifications",
}


# The handler of each item type of the product.
_REAL = (
    InvestigationHandler,
    RuleHandler,
    LeadHandler,
    CampaignHandler,
    AlertGroupHandler,
    HuntHandler,
    NotificationHandler,
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        # The helper registers a stub of the investigations, and another test
        # of the worker can leave a stub of its own. These tests need the
        # handlers of the product.
        before = bulk_verbs.registered()
        for handler_class in _REAL:
            bulk_verbs.register(handler_class())  # type: ignore[arg-type]
        try:
            yield c
        finally:
            for item_type in bulk_verbs.ITEM_TYPES:
                bulk_verbs.unregister(item_type)
            for handler in before.values():
                bulk_verbs.register(handler)


def _seed(client: TestClient, rule: str, n: int, days: float, tag: str) -> list[str]:
    async def work(maker: Any) -> list[str]:
        ids: list[str] = []
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            for i in range(n):
                inv = await inv_svc.create(
                    db, alert_es_id=f"{tag}-{i}", started_by="seed", rule_name=rule
                )
                ids.append(inv.id)
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == inv.id)
                    .values(
                        status="complete",
                        verdict="benign",
                        created_at=now - timedelta(days=days),
                        event_at=now - timedelta(days=days),
                    )
                )
            await db.commit()
        return ids

    found: list[str] = run(client, work)
    return found


def _archived(client: TestClient) -> set[str]:
    async def work(maker: Any) -> set[str]:
        async with maker() as db:
            rows = await db.scalars(
                select(Investigation.id).where(Investigation.archived_at.is_not(None))
            )
            return set(rows.all())

    found: set[str] = run(client, work)
    return found


def _preview(client: TestClient, scope: str, flt: dict[str, Any]) -> Any:
    return client.post("/api/v1/bulk/preview", json={"scope": scope, "filter": flt}, headers=ORIGIN)


def test_a_verdict_of_alert_groups_refuses(client: TestClient) -> None:
    res = _preview(client, "alerts", {"types": ["alert_group"], "verdicts": ["false_positive"]})
    assert res.status_code == 422, res.text
    detail = res.json()["detail"]
    assert detail["reason"] == "filter_not_supported"
    assert "alert group by verdict" in detail["hint"]


def test_the_chat_gets_no_card_for_a_verdict_of_alert_groups(client: TestClient) -> None:
    groups = SimpleNamespace(
        groups=[
            SimpleNamespace(
                kind="suricata", rule_name="ET POLICY fp rule", latest_ts="2026-12-15T08:00:00Z"
            ),
            SimpleNamespace(
                kind="suricata", rule_name="ET MALWARE tp rule", latest_ts="2026-12-15T08:00:00Z"
            ),
        ]
    )

    async def fetch_groups(*_a: Any, **_kw: Any) -> Any:
        return groups

    with patch("soc_ai.webui.alerts_query.fetch_groups", fetch_groups):
        answer = turn(
            client,
            "Acknowledge the false positive alert groups of the last 24 hours",
            [
                bulk_call(
                    verb="acknowledge", item_types=["alert_group"], verdicts=["false_positive"]
                )
            ],
        )
    assert answer["refs"] == []
    found = answer["answers"][0]
    assert found["recorded"] is False
    assert found["reason"] == "filter_not_supported"
    assert "page" in found["hint"]


def test_a_rule_of_investigations_narrows_the_press(client: TestClient) -> None:
    mine = _seed(client, "ET SCAN probe", 2, 45, "probe")
    other = _seed(client, "ET POLICY other", 4, 50, "other")
    answer = turn(
        client,
        'Archive the investigations of the rule "ET SCAN probe" older than 30 days',
        [
            bulk_call(
                verb="archive",
                item_types=["investigation"],
                rules=["ET SCAN probe"],
                older_than_days=30,
            )
        ],
    )
    ref = answer["refs"][0]
    card = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert card["count"] == 2
    res = confirm(client, ref, card["count"])
    assert res.status_code == 200, res.text
    assert _archived(client) == set(mine)
    assert not set(other) & _archived(client)


def test_a_severity_of_investigations_refuses(client: TestClient) -> None:
    _seed(client, "ET SCAN probe", 2, 45, "probe")
    res = _preview(client, "investigations", {"types": ["investigation"], "severity": ["high"]})
    assert res.status_code == 422, res.text
    assert res.json()["detail"]["reason"] == "filter_not_supported"


def test_an_unknown_view_of_investigations_refuses(client: TestClient) -> None:
    res = _preview(
        client, "investigations", {"types": ["investigation"], "reasons": ["below_threshold"]}
    )
    assert res.status_code == 422, res.text
    assert res.json()["detail"]["reason"] == "filter_not_supported"


def test_the_console_filters_still_freeze(client: TestClient) -> None:
    """Each filter that a page of the console sends stays a valid filter."""
    bodies = [
        (
            "investigations",
            {
                "types": ["investigation"],
                "verdicts": ["benign"],
                "reasons": ["needs_you"],
                "q": "probe",
                "archived": False,
            },
        ),
        ("needs_you", {"types": ["rule"], "reasons": ["auto_ack_failed"]}),
        ("needs_you", {"older_than_days": 30}),
        ("campaigns", {"types": ["campaign"], "archived": False}),
        ("notifications", {"types": ["notification"]}),
    ]
    for scope, flt in bodies:
        res = _preview(client, scope, flt)
        assert res.status_code == 200, (scope, flt, res.text)


def test_each_handler_states_its_filter_fields() -> None:
    handlers = {h.item_type: h() for h in _REAL}
    assert set(handlers) == set(bulk_verbs.ITEM_TYPES)
    for item_type, handler in handlers.items():
        reads = getattr(handler, "filter_fields", None)
        assert reads is not None, f"the {item_type} handler states no filter_fields"
        assert set(reads) <= set(bulk_verbs.NARROWING_FIELDS), item_type
        # A field that the handler states is read in its module.
        source = inspect.getsource(importlib.import_module(type(handler).__module__))
        for name in reads:
            assert re.search(rf"\bflt\.{name}\b", source), (item_type, name)


@pytest.mark.parametrize("item_type", bulk_verbs.ITEM_TYPES)
def test_a_field_that_the_handler_does_not_state_refuses(
    client: TestClient, item_type: str
) -> None:
    handler = bulk_verbs.handler_for(item_type)
    reads = set(getattr(handler, "filter_fields", ()))
    for name in bulk_verbs.NARROWING_FIELDS:
        if name in reads:
            continue
        res = _preview(client, _SCOPE_OF[item_type], {"types": [item_type], name: _VALUES[name]})
        assert res.status_code == 422, (item_type, name, res.text)
        assert res.json()["detail"]["reason"] == "filter_not_supported", (item_type, name)
