"""The safety page names the rows of the Egress policy panel (final review F20).

The page said that the panel lists "the nine paths from the analyst model to
the release check", and its table held ten rows in that span. The sentence now
names the nine rows and the five paths with no row. The test lives in its own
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


def test_the_panel_and_the_safety_page_name_the_same_paths_with_no_row() -> None:
    """L8 of the 1.6.2 panel: the panel named two paths, and the page named five."""
    names = (
        "no row for the quality eval, the eval commands, the MCP client, the public "
        "certificate order and the feed refresh."
    )
    for path in ("docs/SAFETY_MODEL.md", "frontend/src/screens/EgressPolicyPanel.tsx"):
        text = " ".join((_ROOT / path).read_text(encoding="utf-8").split())
        assert names in text, path


def test_one_oracle_review_counts_once() -> None:
    """soc-ai writes ``oracle_escalation`` before each review and
    ``oracle_adjudication`` after a good one, so the sum counted a review twice."""
    from soc_ai.api.webui.routes_config import _EGRESS_AUDIT_KINDS

    assert _EGRESS_AUDIT_KINDS["oracle"] == ["oracle_escalation"]
