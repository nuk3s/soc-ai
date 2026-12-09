"""The Needs you item of a campaign states the alerts between the parties (objects-w3).

A rebuild can drop a machine from a campaign while the stored grid read keeps
its alerts. Campaign 1 held 903 alerts, and each went to 10.99.0.50, which is
no party now. The Campaigns list read "0 alerts" and "903 alerts outside the
parties". The Needs you item of the same campaign read "903 alert events." The
item now states the count between the parties, as the list does.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from soc_ai.api.webui.routes_meta import _campaign_items
from soc_ai.campaigns.service import CampaignRow, PartyBrief


def _row(alerts: int | None, party: int | None) -> CampaignRow:
    now = datetime.now(UTC).replace(tzinfo=None)
    return CampaignRow(
        id=1,
        title="Campaign 1",
        status="open",
        stage="access",
        actors=(PartyBrief("ip:10.99.0.40", address="10.99.0.40"),),
        targets=(PartyBrief("ip:10.99.0.30", address="10.99.0.30"),),
        targets_more=0,
        first_event=now - timedelta(hours=2),
        last_event=now - timedelta(hours=1),
        members=3,
        alerts=alerts,
        party_alerts=party,
    )


def test_the_item_states_the_alerts_between_the_parties() -> None:
    (item,) = _campaign_items([_row(903, 0)])
    assert "0 alert events between the parties." in item.detail
    assert "903" not in item.detail


def test_the_item_keeps_its_words_when_every_alert_is_between_the_parties() -> None:
    """NEGATIVE CONTROL: no alert outside the parties keeps the plain count."""
    (item,) = _campaign_items([_row(40, 40)])
    assert "40 alert events." in item.detail
    assert "between the parties" not in item.detail


def test_an_older_row_with_no_party_count_states_the_whole_count() -> None:
    (item,) = _campaign_items([_row(40, None)])
    assert "40 alert events." in item.detail
