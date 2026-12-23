"""The safety page names the rows of the Egress policy panel (final review F20).

The page said that the panel lists "the nine paths from the analyst model to
the release check", and its table held ten rows in that span. The sentence now
names the nine rows and the two paths with no row. The test lives in its own
file, so the cloud route fallback of the installer stays a commit that the
owner can drop alone.
"""

from __future__ import annotations

from pathlib import Path

from soc_ai.config import Settings

_ROOT = Path(__file__).resolve().parents[1]


def test_the_safety_page_names_the_rows_of_the_egress_panel(settings_kratos: Settings) -> None:
    from soc_ai.api.webui.routes_config import _egress_destinations

    rows = _egress_destinations(settings_kratos)
    assert len(rows) == 9
    text = " ".join((_ROOT / "docs" / "SAFETY_MODEL.md").read_text(encoding="utf-8").split())
    nine = (
        "Settings page lists nine of these paths. They are the analyst model, the Oracle, the "
        "webhook, the reputation lookups and the web search. They are also the page read, the "
        "runbook retrieval, MISP and the release check."
    )
    assert nine in text
    no_row = (
        "The panel has no row for the quality eval, the eval commands, the MCP client, the "
        "public certificate order and the feed refresh."
    )
    assert no_row in text
    assert "from the analyst model to the release check" not in text
