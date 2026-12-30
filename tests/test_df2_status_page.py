"""Setup health: one plain text for a failed connection, one command in the
backup hint, and the name Elasticsearch (dogfood 2, SS2-14, SS-19 and WK2-03)."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from elastic_transport import ConnectionError as TransportConnectionError
from elastic_transport import ConnectionTimeout
from soc_ai import doctor
from soc_ai.so_client.elastic import GridPartialResultsError
from soc_ai.webui import probes


def _refused(inner: str) -> TransportConnectionError:
    return TransportConnectionError("Connection error", errors=(Exception(inner),))


def test_a_connection_error_names_no_class_that_the_message_repeats() -> None:
    assert probes._safe_reason(TransportConnectionError("Connection error")) == "Connection error"


def test_a_connection_error_with_an_address_gives_the_plain_sentence() -> None:
    exc = _refused("Cannot connect to host 192.0.2.10:9200 ssl:default [Connect call failed]")
    # The callers add their own full stop, or none, as for each other reason.
    assert probes._safe_reason(exc) == (
        "soc-ai cannot connect to 192.0.2.10:9200. Nothing answers on that port"
    )


@pytest.mark.parametrize(
    ("exc", "words"),
    [
        (ValueError("Value error in a field"), "ValueError: Value error in a field"),
        (PermissionError(13, "Permission denied"), "PermissionError: [Errno 13] Permission denied"),
        (httpx.ConnectError("Name not known"), "ConnectError: Name not known"),
        (ConnectionTimeout("Connection timed out"), "ConnectionTimeout: Connection timed out"),
    ],
)
def test_each_other_reason_keeps_its_class_name(exc: Exception, words: str) -> None:
    """NEGATIVE CONTROL. Only a connection error that repeats itself changes."""
    assert probes._safe_reason(exc) == words


def test_the_reason_of_a_connection_error_holds_no_credential() -> None:
    planted = "ana:" + "planted-value"
    exc = _refused(f"no route to https://{planted}@192.0.2.10:9200/")
    assert planted not in probes._safe_reason(exc)


def test_the_backup_hint_holds_one_command(tmp_path: Path) -> None:
    settings: Any = SimpleNamespace(soc_ai_data_dir=tmp_path, soc_ai_database_url=None)
    [row] = doctor.check_backups(settings)
    backups = f"{tmp_path}/backups"
    assert re.findall(r"`([^`]+)`", row.hint) == [
        f"mkdir -p {backups} && cd {backups} && soc-ai backup"
    ]
    assert "In Docker, run it in the soc-ai container." in row.hint


def _api_error(status: int) -> Exception:
    exc: Any = Exception("too many requests")
    exc.status_code = status
    return exc  # type: ignore[no-any-return]


@pytest.mark.parametrize(
    ("exc", "start"),
    [
        (GridPartialResultsError("half"), "Elasticsearch did not read the whole index."),
        (_api_error(429), "Elasticsearch is up and shedding load."),
        (TimeoutError(), "Elasticsearch took the query and did not answer in time"),
        (_refused("[Errno 104] reset"), "Elasticsearch could not be reached: "),
    ],
)
def test_a_failed_read_names_elasticsearch(exc: Exception, start: str) -> None:
    """E-23: Status has no row "grid", so the probe names the row."""
    _kind, reason = probes._grid_failure(exc)
    assert reason.startswith(start)
    assert "the grid" not in reason
