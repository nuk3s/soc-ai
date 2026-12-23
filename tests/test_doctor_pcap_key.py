"""The doctor row for the mode of the PCAP SSH key.

Outside review 3, finding I16e. The Docker guide gave the sensor key mode
0644. Each user of the host could then read the private key, and OpenSSH
refuses a key that the group or other users can read, so the PCAP fetch
failed. The row warns on such a mode. It is a warning only.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from soc_ai import doctor
from soc_ai.config import Settings
from soc_ai.doctor import check_pcap_key

# A plain test value. The file holds no key.
_KEY_TEXT = "not a key, a test file\n"


def _key(tmp_path: Path, mode: int) -> Path:
    key = tmp_path / "so_pcap"
    key.write_text(_KEY_TEXT)
    os.chmod(key, mode)
    return key


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o666])
def test_a_key_that_others_can_read_gets_a_warning(
    settings_kratos: Settings, tmp_path: Path, mode: int
) -> None:
    settings_kratos.so_ssh_key = _key(tmp_path, mode)
    (row,) = check_pcap_key(settings_kratos)
    assert row.name == "pcap key"
    assert row.status == "WARN"
    assert f"{mode:04o}" in row.detail
    assert "chmod 600" in row.hint
    assert "docs/DOCKER.md" in row.hint


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_negative_control_a_key_of_its_owner_alone_passes(
    settings_kratos: Settings, tmp_path: Path, mode: int
) -> None:
    settings_kratos.so_ssh_key = _key(tmp_path, mode)
    (row,) = check_pcap_key(settings_kratos)
    assert row.status == "PASS"


def test_no_key_setting_gives_no_row(settings_kratos: Settings) -> None:
    settings_kratos.so_ssh_key = None
    assert check_pcap_key(settings_kratos) == []


def test_a_missing_key_gets_a_warning(settings_kratos: Settings, tmp_path: Path) -> None:
    settings_kratos.so_ssh_key = tmp_path / "absent"
    (row,) = check_pcap_key(settings_kratos)
    assert row.status == "WARN"
    assert "cannot read the mode" in row.detail


def test_the_doctor_runs_the_row() -> None:
    source = Path(doctor.__file__).read_text(encoding="utf-8")
    assert "results.extend(check_pcap_key(settings))" in source
