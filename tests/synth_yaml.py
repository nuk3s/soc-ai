"""Parse each scenario file of the synthetic catalogue once per worker process.

The YAML parser of the loader is pure Python and takes about a second for the
whole catalogue on an idle machine. A nightly evaluation in a test reads the
catalogue two or three times, so the parser was 85 % of the time of
``tests/test_quality_nightly_ground_truth.py``.

The loader of the product is unchanged. Only its ``yaml.safe_load`` call keeps
the result of a text that it read before. The key is the text itself, so a
changed file is parsed again. Each call gets new objects, and the loader
validates them again, so a test can change what it loaded.
"""

from __future__ import annotations

import pickle
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from soc_ai.eval import synth_loader

_parsed: dict[str, bytes] = {}


def _safe_load(text: str) -> Any:
    if text not in _parsed:
        _parsed[text] = pickle.dumps(yaml.safe_load(text))
    return pickle.loads(_parsed[text])


@pytest.fixture(autouse=True)
def scenarios_parsed_once(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Import this fixture into a test module that loads the catalogue."""
    cached = SimpleNamespace(**{**vars(yaml), "safe_load": _safe_load})
    monkeypatch.setattr(synth_loader, "yaml", cached)
    return
