"""A true positive of an ATTACK notice counts for the rule ``zeek.notice``.

An investigation of an ATTACK notice had the name ``zeek.notice``. A new one
has the name of the notice. The true positive checks of a rule decision read
one exact name, so a decision on the old open false positives of
``zeek.notice`` did not see a new true positive on the same machines (review of
the integrated change, safety finding 1).

The negative controls: a Suricata rule whose name starts with ``ATTACK``, and
a rule with another name, get no true positive from a notice.

The data is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.fields import NOTICE_DATASET
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.webui import rule_decisions as rd

from tests.test_rule_decision_selection import OTHER_RULE, maker_for, seed_fp
from tests.test_rule_decision_standing import standing

NOTE = "ATTACK::Discovery"
PAIR = frozenset({"192.0.2.10", "203.0.113.5"})


async def _seed(maker: Any, *, name: str, kind: str) -> str:
    await seed_fp(maker, "ev-old", rule=NOTICE_DATASET, kind="notice")
    return await seed_fp(maker, "ev-tp", rule=name, kind=kind, verdict="true_positive")


@pytest.mark.parametrize("name", [NOTICE_DATASET, NOTE])
async def test_the_rule_of_the_dataset_reads_the_true_positive(
    settings_kratos: Settings, name: str
) -> None:
    maker = await maker_for(settings_kratos)
    tp = await _seed(maker, name=name, kind="notice")
    async with maker() as db:
        assert [r.id for r in await rd_store.standing_true_positives(db, NOTICE_DATASET)] == [tp]
        assert await rd.true_positive_pairs(db, NOTICE_DATASET) == {PAIR}
        assert await rd.true_positive_pairs_of(db, [NOTICE_DATASET]) == {
            NOTICE_DATASET: frozenset({PAIR})
        }


async def test_the_new_name_keeps_its_own_true_positive(settings_kratos: Settings) -> None:
    maker = await maker_for(settings_kratos)
    await _seed(maker, name=NOTE, kind="notice")
    async with maker() as db:
        assert await rd.true_positive_pairs_of(db, [NOTICE_DATASET, NOTE, OTHER_RULE]) == {
            NOTICE_DATASET: frozenset({PAIR}),
            NOTE: frozenset({PAIR}),
            OTHER_RULE: frozenset(),
        }


async def test_the_true_positive_ends_a_standing_decision_of_the_dataset(
    settings_kratos: Settings,
) -> None:
    maker = await maker_for(settings_kratos)
    await standing(maker, rule=NOTICE_DATASET)
    async with maker() as db:
        assert await rd_store.in_force(db, NOTICE_DATASET, now=utcnow()) is not None
    await _seed(maker, name=NOTE, kind="notice")
    async with maker() as db:
        assert await rd_store.in_force(db, NOTICE_DATASET, now=utcnow()) is None


@pytest.mark.parametrize(
    ("name", "kind"), [("ATTACK [test] SMB scan", "suricata"), (OTHER_RULE, "notice")]
)
async def test_another_rule_gives_no_true_positive(
    settings_kratos: Settings, name: str, kind: str
) -> None:
    """NEGATIVE CONTROL."""
    maker = await maker_for(settings_kratos)
    await _seed(maker, name=name, kind=kind)
    async with maker() as db:
        assert await rd_store.standing_true_positives(db, NOTICE_DATASET) == []
        assert await rd.true_positive_pairs(db, NOTICE_DATASET) == frozenset()
        assert await rd.true_positive_pairs_of(db, [NOTICE_DATASET]) == {
            NOTICE_DATASET: frozenset()
        }
