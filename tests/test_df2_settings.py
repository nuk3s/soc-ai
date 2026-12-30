"""The server texts of Settings (second visual dogfood, lane settings)."""

from __future__ import annotations

from soc_ai.api.data_sources import collect_data_sources

from tests.test_data_sources import _settings, _source


def test_misp_has_its_own_type(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """SS2-11, decision E-22: the intro names this type, and MISP is no online lookup."""
    srcs = collect_data_sources(_settings(tmp_path))
    assert _source(srcs, "misp").category == "MISP server"
    assert {s.category for s in srcs} == {"Grid", "Local feed", "Online lookup", "MISP server"}


def test_the_grid_row_names_security_onion_as_status_does(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """Decision E-23: the names of an outage are the names of the Status rows."""
    grid = {"es": {"ok": True}, "so": {"ok": False}}
    row = _source(collect_data_sources(_settings(tmp_path), grid=grid), "grid")
    assert row.state == "partial"
    assert row.note.startswith(
        "The health probe cannot reach Security Onion. soc-ai reads the grid."
    )
