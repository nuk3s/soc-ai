"""The steps of the Upgrade section of release 1.6.2 can be done on 1.6.1.

Final review F2: the step for the read of the audit chain head said to read the
doctor row ``audit chain head`` before the update. That row is new in this
release, so an operator on 1.6.1 could not do the step. Final review F21: the
fetch of the secret scan stood under Deploy only, and the first mirror build of
the publisher stopped at the scan.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _upgrade_section() -> str:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    release = text.split("## [1.6.2]", 1)[1].split("\n## [", 1)[0]
    match = re.search(r"### Upgrade\n(.*?)\n### ", release, re.S)
    assert match, "release 1.6.2 has no Upgrade section"
    return match.group(1)


def _bullet(section: str, title: str) -> str:
    for bullet in re.split(r"\n(?=- \*\*)", section):
        if bullet.startswith(f"- **{title}"):
            return " ".join(bullet.split())
    raise AssertionError(f"no Upgrade bullet starts with {title!r}")


def test_the_audit_head_step_names_a_doctor_row_of_1_6_1() -> None:
    step = _bullet(_upgrade_section(), "Read of the audit chain head")
    # The row of 1.6.1 that checks the read privilege on the audit index.
    assert "`audit write grant`" in step
    assert 'name = "audit write grant"' in (REPO / "soc_ai" / "doctor.py").read_text()
    # The new row is named only as the row of the new release.
    new_row = "After the update, the doctor has the row `audit chain head`"
    assert new_row in step
    assert "`audit chain head`" not in step.partition(new_row)[0]


def test_the_upgrade_section_names_the_fetch_of_the_secret_scan() -> None:
    step = _bullet(_upgrade_section(), "Secret scan of the mirror build")
    assert "scripts/gitleaks-scan.sh --fetch" in step
    assert "before the first mirror build" in step


def test_the_audit_head_step_covers_each_result_of_the_row() -> None:
    """On 1.6.1 a FAIL of the row returns at the write privileges and never names
    ``read``. A WARN that the doctor could not query leaves ``read`` unchecked."""
    step = _bullet(_upgrade_section(), "Read of the audit chain head")
    assert "A FAIL, or a WARN that names `read`, needs the grant before the update." in step
    assert "On a WARN that soc-ai could not query the privileges" in step


def test_the_upgrade_steps_stand_in_the_order_of_the_work() -> None:
    """R21 of the final review: a reader from the top started the new release, and
    so its migrations, before the backup and before the audit read check."""
    section = _upgrade_section()
    steps = (
        "#### Before the update",
        "- **Data directory of a manual Docker install.",
        "- **Backup of the store.",
        "- **Read of the audit chain head.",
        "- **Setup file with `LLM_ROUTE=2`.",
        "#### Update",
        "- **Prebuilt image.",
        "- **Docker image from source.",
        "- **Systemd install.",
        "#### After the update",
        "- **Migrations 0078 to 0082.",
        "- **Daily audit indices.",
        "- **Secret scan of the mirror build.",
    )
    places = [section.index(f"\n{step}") for step in steps]
    assert places == sorted(places)
    assert "python -m soc_ai backup --out" in _bullet(section, "Backup of the store")
    prebuilt = _bullet(section, "Prebuilt image")
    assert prebuilt.index("`git pull`") < prebuilt.index("`SOC_AI_IMAGE_TAG`")


def test_both_changelogs_name_each_migration_of_the_upgrade() -> None:
    page = (REPO / "docs" / "project" / "changelog.md").read_text(encoding="utf-8")
    assert "The upgrade runs migrations 0078 to 0082." in " ".join(page.split())
    step = _bullet(_upgrade_section(), "Migrations 0078 to 0082")
    for number in ("0078", "0079", "0080", "0081", "0082"):
        assert f"Migration {number}" in step
