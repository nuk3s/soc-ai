"""The OQL primer teaches the grammar that soc-ai's own parser accepts.

The model reads ``docs/OQL_PRIMER.md`` in every investigation, hunt and chat
that runs OQL. Raw OQL never reaches Elasticsearch: ``soc_ai.so_client.oql``
parses it, so the parser is the only authority on what is valid. The primer
once called ``field:(A OR B)`` invalid and said that no substring search
existed, long after the parser had gained value groups and ``field:~value``.
These tests parse each example of the primer, so the two cannot drift apart
again.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from soc_ai.errors import OqlValidationError
from soc_ai.so_client.oql import ContainsValue, Or, Term, parse_oql, validate_oql

_PRIMER = Path(__file__).resolve().parents[1] / "docs" / "OQL_PRIMER.md"
_FENCED = re.compile(r"```oql\n(.*?)```", re.DOTALL)
_INLINE = re.compile(r"`([^`\n]+)`")
# An inline code span that reads as a query: a field name, a colon, a value.
_QUERY_SPAN = re.compile(r"^\(?[@a-zA-Z_][@a-zA-Z0-9_.\-]*:~?\S")


def _text() -> str:
    return _PRIMER.read_text(encoding="utf-8")


def _fenced_examples() -> list[str]:
    return [" ".join(block.split()) for block in _FENCED.findall(_text())]


def _accepts(query: str) -> bool:
    try:
        validate_oql(parse_oql(query))
    except OqlValidationError:
        return False
    return True


def _sentences_with_inline_queries() -> list[tuple[str, list[str]]]:
    prose = _FENCED.sub("", _text())
    out: list[tuple[str, list[str]]] = []
    for paragraph in re.split(r"\n\s*\n|\n- ", prose):
        joined = " ".join(paragraph.split())
        for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z*`])", joined):
            spans = [s for s in _INLINE.findall(sentence) if _QUERY_SPAN.match(s)]
            if spans:
                out.append((sentence, spans))
    return out


@pytest.mark.parametrize("query", _fenced_examples())
def test_each_fenced_example_of_the_primer_parses(query: str) -> None:
    assert _accepts(query), query


def test_the_primer_calls_no_accepted_query_invalid() -> None:
    """A sentence that calls an example invalid or rejected names a query that fails."""
    wrong: list[str] = []
    for sentence, spans in _sentences_with_inline_queries():
        if not re.search(r"INVALID|REJECTED|parse error", sentence):
            continue
        wrong.extend(f"{span!r} in {sentence!r}" for span in spans if _accepts(span))
    assert not wrong, wrong


def test_the_primer_shows_a_value_group_and_a_contains_match() -> None:
    examples = [validate_oql(ast) or ast for ast in map(parse_oql, _fenced_examples())]
    groups = [a for a in examples if isinstance(a.filter_, Or) and _one_field_or(a.filter_)]
    contains = [
        a
        for a in examples
        if isinstance(a.filter_, Term) and isinstance(a.filter_.value, ContainsValue)
    ]
    phrases = [a for a in contains if a.filter_.value.phrase]  # type: ignore[union-attr]
    assert groups, "no fenced example of field:(v1 OR v2)"
    assert contains, "no fenced example of field:~value"
    assert phrases, 'no fenced example of field:~"a phrase"'
    assert "no substring match" not in _text().lower()


def _one_field_or(node: Or) -> bool:
    return all(isinstance(c, Term) for c in node.children) and (
        len({c.field for c in node.children if isinstance(c, Term)}) == 1
    )


def test_the_check_refuses_the_old_text_of_the_primer() -> None:
    """Negative control: the sentence that the primer held before fails the check."""
    old = "`source.ip:(203.0.113.10 OR 203.0.113.20)` is INVALID and returns an LPAR parse error."
    spans = [s for s in _INLINE.findall(old) if _QUERY_SPAN.match(s)]
    assert spans == ["source.ip:(203.0.113.10 OR 203.0.113.20)"]
    assert _accepts(spans[0])
