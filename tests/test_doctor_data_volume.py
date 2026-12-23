"""The doctor row for a data directory outside the volume of a container.

Measured (outside review 3, finding I3). ``.env.example`` set
``SOC_AI_DATA_DIR=data``. Compose reads the file through ``env_file``, so the
value overrides the image value ``/var/lib/soc-ai/data``. The store, the
sessions, the signing key and ``known_hosts`` then landed in
``/opt/soc-ai/data`` in the container layer. The next recreate deleted them,
and no line said so.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from soc_ai import doctor
from soc_ai.config import Settings
from soc_ai.doctor import check_data_volume

_REPO = Path(__file__).resolve().parents[1]


def _settings(settings: Settings, data_dir: Path) -> Settings:
    settings.soc_ai_data_dir = data_dir
    return settings


def test_a_container_with_the_store_in_its_layer_gets_a_warning(
    settings_kratos: Settings,
) -> None:
    rows = check_data_volume(
        _settings(settings_kratos, Path("/opt/soc-ai/data")),
        in_container=True,
        on_mount=lambda _path: False,
    )
    (row,) = rows
    assert row.name == "data volume"
    assert row.status == "WARN"
    assert "/opt/soc-ai/data" in row.detail
    assert "is not on a mounted volume" in row.detail
    assert "deletes" in row.detail
    assert "SOC_AI_DATA_DIR" in row.hint
    assert "docs/DOCKER.md" in row.hint


def test_a_container_with_the_store_on_its_volume_passes(settings_kratos: Settings) -> None:
    (row,) = check_data_volume(
        _settings(settings_kratos, Path("/var/lib/soc-ai/data")),
        in_container=True,
        on_mount=lambda _path: True,
    )
    assert row.status == "PASS"
    assert "/var/lib/soc-ai/data" in row.detail


def test_a_host_install_gets_no_row(settings_kratos: Settings, tmp_path: Path) -> None:
    """A systemd install keeps its data on the host disk. No recreate deletes it."""
    assert (
        check_data_volume(
            _settings(settings_kratos, tmp_path / "data"),
            in_container=False,
            on_mount=lambda _path: False,
        )
        == []
    )


def test_the_mount_walk_finds_a_mount_above_the_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A data directory below a mount point is on that volume. The root is no volume."""
    volume = tmp_path / "vol"
    (volume / "a").mkdir(parents=True)
    monkeypatch.setattr(doctor.os.path, "ismount", lambda p: Path(p) in (volume, Path("/")))
    assert doctor._on_mount(volume / "a" / "data") is True
    monkeypatch.setattr(doctor.os.path, "ismount", lambda p: Path(p) == Path("/"))
    assert doctor._on_mount(volume / "a" / "data") is False


def test_the_container_test_needs_the_image_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A CI job container has /.dockerenv but no soc-ai image layout. It gets no row."""
    marker = tmp_path / ".dockerenv"
    marker.touch()
    monkeypatch.setattr(doctor, "_CONTAINER_MARKERS", (marker,))
    monkeypatch.setattr(doctor, "_IMAGE_DATA_DIR", tmp_path / "absent")
    assert doctor._in_soc_ai_image() is False
    image_dir = tmp_path / "var-lib-soc-ai-data"
    image_dir.mkdir()
    monkeypatch.setattr(doctor, "_IMAGE_DATA_DIR", image_dir)
    assert doctor._in_soc_ai_image() is True


def test_env_example_leaves_the_image_data_dir_in_force() -> None:
    """No active SOC_AI_DATA_DIR line. Compose would pass it over the image value."""
    lines = (_REPO / ".env.example").read_text(encoding="utf-8").splitlines()
    assert not [ln for ln in lines if ln.strip().startswith("SOC_AI_DATA_DIR=")]
    assert "# SOC_AI_DATA_DIR=" in "\n".join(lines)


def test_docker_md_states_the_check_before_any_recreate_command() -> None:
    """A user who updates first loses the store, so the check comes first on the page.

    The test reads the shell blocks of the page in order. The block with the check
    comes before the first block that recreates the container.
    """
    text = (_REPO / "docs" / "DOCKER.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```bash\n(.*?)```", text, flags=re.DOTALL)
    recreate = ("compose up -d", "compose down", "--build", "compose pull", "compose build")
    check = next(i for i, b in enumerate(blocks) if "printenv SOC_AI_DATA_DIR" in b)
    first = next(i for i, b in enumerate(blocks) if any(c in b for c in recreate))
    assert check < first


def test_the_changelog_upgrade_section_states_the_check() -> None:
    text = (_REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    release = text.split("## [1.6.2]", 1)[1].split("\n## [", 1)[0]
    start = release.index("### Upgrade")
    upgrade = release[start : release.index("\n### ", start + 1)]
    assert "docker exec soc-ai printenv SOC_AI_DATA_DIR" in upgrade


def _docker_md() -> str:
    return " ".join((_REPO / "docs" / "DOCKER.md").read_text(encoding="utf-8").split())


def test_docker_md_flags_each_value_other_than_the_volume() -> None:
    """Review of item 5, R-12: ``./data`` has the same loss as ``data``."""
    text = _docker_md()
    assert "If the command prints `data`" not in text
    assert "a value other than `/var/lib/soc-ai/data`" in text
    assert "`docker start soc-ai`" in text


def test_docker_md_saves_the_files_of_a_postgresql_store() -> None:
    """Review of item 5, R-11: ``soc-ai backup`` refuses a PostgreSQL store with exit 2."""
    text = _docker_md()
    assert "#### Data directory of a PostgreSQL store" in (_REPO / "docs" / "DOCKER.md").read_text(
        encoding="utf-8"
    )
    assert "docker exec soc-ai cp -a -n /opt/soc-ai/data/. /var/lib/soc-ai/data/" in text
    assert "`soc-ai backup` refuses with exit 2" in text
