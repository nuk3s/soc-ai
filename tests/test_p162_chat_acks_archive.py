"""The Archive of investigations counts its true positives (visual dogfood, HHC-24).

The card and the bar read "Takes 46 items out of Needs you" and did not say
that some of them are true positives. The console holds the same lines
(frontend/src/lib/bulkWords.archiveTps.test.ts). The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_investigations
from soc_ai.config import Settings
from soc_ai.store.models import Investigation
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers.investigation import InvestigationHandler
from soc_ai.webui.chat_actions import catalog_bulk
from sqlalchemy import delete, update

from tests.chat_action_helpers import app_client, bulk_call, card, confirm, seed
from tests.test_chat_action_mixed_dismiss import _card, _Grid, _seed
from tests.test_investigation_bulk_handler import _do, _plan, _preview, _seed_nmi, client

__all__ = ["client"]


def _set(client: TestClient, inv_id: str, **values: Any) -> None:
    async def work(db: Any) -> None:
        await db.execute(update(Investigation).where(Investigation.id == inv_id).values(**values))
        await db.commit()

    _do(client, work)


def test_the_archive_plan_counts_the_true_positives_that_it_takes(client: TestClient) -> None:
    taken, plain, running = _seed_nmi(client, 3)
    _set(client, taken, verdict="true_positive")
    # A running investigation stays, so its verdict is not counted.
    _set(client, running, verdict="true_positive", status="running")
    plan = _plan(_preview(client, ids=[taken, plain, running]), "archive")
    assert plan["applies"] == 2
    assert plan["options"] == {"true_positives": 1}


def test_control_an_archive_with_no_true_positive_has_no_count(client: TestClient) -> None:
    ids = _seed_nmi(client, 2)
    assert _plan(_preview(client, ids=ids), "archive")["options"] == {}


@pytest.mark.parametrize(
    ("by_type", "tps", "words"),
    [
        (
            {"investigation": 46},
            6,
            "Takes 46 investigations out of Needs you and out of the lists, "
            "6 of them true positives.",
        ),
        (
            {"investigation": 46},
            1,
            "Takes 46 investigations out of Needs you and out of the lists, "
            "1 of them a true positive.",
        ),
        (
            {"investigation": 3},
            3,
            "Takes 3 investigations, all true positives, out of Needs you and out of the lists.",
        ),
        (
            {"investigation": 1},
            1,
            "Takes 1 investigation, a true positive, out of Needs you and out of the lists.",
        ),
        (
            {"investigation": 5, "lead": 3},
            2,
            "Takes 8 items out of Needs you and out of the lists, 2 of them true positives.",
        ),
        # NEGATIVE CONTROL: with no true positive the line stays.
        ({"investigation": 21}, 0, "Takes 21 items out of Needs you and out of the lists."),
    ],
)
def test_the_archive_line_names_the_true_positives(
    by_type: dict[str, int], tps: int, words: str
) -> None:
    n = sum(by_type.values())
    options = {"true_positives": tps} if tps else {}
    plan = {"applies": n, "alerts_known": True, "by_type": by_type, "options": options}
    line = catalog_bulk.effect_line("archive", plan, n, by_type=by_type)
    assert line == f"{words} Writes nothing to Security Onion."


# ── the samples of a bulk card (HHC-24) ───────────────────────────────────────
# Three of five samples had one rule name and one time, with no host and no
# verdict, so the operator could not tell them apart.


@pytest.fixture
def chat(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos.model_copy(update={"lead_auto_hunt": False})) as c:
        yield c


def _sample(chat: TestClient, question: str, **call: Any) -> dict[str, str]:
    ref = card(chat, question, bulk_call(**call))
    shown = chat.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return {row["id"]: row["title"] for row in shown["sample"]}


def _archive_sample(chat: TestClient) -> dict[str, str]:
    question = "Archive the investigations older than 30 days"
    return _sample(chat, question, verb="archive", item_types=["investigation"])


def test_a_sample_of_an_archive_states_the_host_and_the_verdict(chat: TestClient) -> None:
    flow, inbound, machine, promoted, bare = seed(chat, [40, 41, 42, 43, 44])
    _set(chat, flow, verdict="true_positive", src_ip="10.0.0.5", dest_ip="203.0.113.9")
    # The internal end is the host, and the sensor that saw the flow is not.
    _set(
        chat,
        inbound,
        verdict="needs_more_info",
        src_ip="203.0.113.9",
        dest_ip="10.0.0.6",
        host_name="sensor-1",
    )
    _set(chat, machine, verdict="false_positive", host_name="ws-07")
    # The anchor of a promoted hunt is no subject of the investigation.
    _set(chat, promoted, kind="hunt", src_ip="10.0.0.7", host_name="ws-08")
    assert _archive_sample(chat) == {
        flow: "ET RULE 0: host 10.0.0.5, verdict true positive",
        inbound: "ET RULE 1: host 10.0.0.6, verdict needs more info",
        machine: "ET RULE 2: host ws-07, verdict false positive",
        promoted: "ET RULE 3: no verdict",
        bare: "ET RULE 4: no verdict",
    }


def test_a_sample_of_a_promoted_finding_states_the_host_of_the_finding(
    chat: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    (inv,) = seed(chat, [40])
    _set(chat, inv, kind="hunt", src_ip="10.0.0.7", verdict="true_positive")

    async def hosts(_db: Any, runs: Any) -> dict[str, list[str]]:
        return {str(run.id): ["10.0.0.9"] for run in runs}

    monkeypatch.setattr(routes_investigations, "finding_hosts_of", hosts)
    assert _archive_sample(chat) == {inv: "ET RULE 0: host 10.0.0.9, verdict true positive"}


def test_control_the_samples_of_leads_and_campaigns_keep_their_titles(chat: TestClient) -> None:
    chat.app.state.elastic = _Grid()  # type: ignore[attr-defined]
    _seed(chat)
    _ref, shown = _card(chat)
    titles = [row["title"] for row in shown["sample"]]
    assert titles and not [t for t in titles if "verdict" in t], titles


# ── a verdict that changes while the card is open ─────────────────────────────
# The sample kept the verdict of the freeze: the card said "verdict false
# positive" for a true positive. The press compares the state of each
# investigation with the frozen one and leaves a changed one.


@pytest.fixture
def real(chat: TestClient) -> Iterator[None]:
    """The investigation handler of the app. The test app swaps in a simple one."""
    before = bulk_verbs.registered().get("investigation")
    bulk_verbs.register(InvestigationHandler())
    try:
        yield
    finally:
        bulk_verbs.unregister("investigation")
        if before is not None:
            bulk_verbs.register(before)


_CHANGED = "1 investigation changed after this card. The press leaves it. Ask again."


def _shown(chat: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    view: dict[str, Any] = chat.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return view


def _bulk(chat: TestClient, verb: str) -> dict[str, Any]:
    question = f"{verb.capitalize()} all investigations"
    return card(chat, question, bulk_call(verb=verb, item_types=["investigation"]))


def _titles(view: dict[str, Any]) -> dict[str, str]:
    return {row["id"]: row["title"] for row in view["sample"]}


@pytest.mark.usefixtures("real")
@pytest.mark.parametrize("before", ["false_positive", None])
def test_an_open_archive_card_states_the_verdict_of_now(
    chat: TestClient, before: str | None
) -> None:
    changed, same = seed(chat, [40, 41])
    _set(chat, changed, verdict=before)
    _set(chat, same, verdict="false_positive")
    ref = _bulk(chat, "archive")
    first = _shown(chat, ref)
    assert first["warning"] is None
    assert not first["note"].startswith("At the time of this card")
    _set(chat, changed, verdict="true_positive")
    now = {
        changed: "ET RULE 0: verdict true positive",
        same: "ET RULE 1: verdict false positive",
    }
    view = _shown(chat, ref)
    assert (_titles(view), view["warning"]) == (now, _CHANGED)
    # The effect holds the counts of the card, and the samples hold the verdicts of now.
    assert view["note"] == f"At the time of this card: {first['note']}"
    # The press leaves the new true positive.
    res = confirm(chat, ref, 2, reason="reviewed")
    assert res.status_code == 200, res.text
    assert (res.json()["done"], [(s["id"], s["reason"]) for s in res.json()["skipped"]]) == (
        1,
        [(changed, "changed")],
    )
    # The pressed card keeps the words of the press.
    _set(chat, changed, verdict="needs_more_info")
    view = _shown(chat, ref)
    assert (_titles(view), view["warning"]) == (now, None)


@pytest.mark.usefixtures("real")
@pytest.mark.parametrize("before", ["false_positive", None])
def test_control_the_press_leaves_a_new_true_positive(chat: TestClient, before: str | None) -> None:
    """Also when no one read the card again after the change."""
    (inv,) = seed(chat, [40])
    _set(chat, inv, verdict=before)
    ref = _bulk(chat, "archive")
    _set(chat, inv, verdict="true_positive")
    out = confirm(chat, ref, 1, reason="reviewed").json()
    assert (out["done"], [s["reason"] for s in out["skipped"]]) == (0, ["changed"])


@pytest.mark.usefixtures("real")
def test_an_open_dismiss_card_states_the_verdict_of_now(chat: TestClient) -> None:
    ids = seed(chat, [1, 2, 3])
    for each in ids:
        _set(chat, each, verdict="needs_more_info")
    ref = _bulk(chat, "dismiss")
    for each in ids[:2]:
        _set(chat, each, verdict="true_positive")
    view = _shown(chat, ref)
    assert sorted(_titles(view).values()) == [
        "ET RULE 0: verdict true positive",
        "ET RULE 1: verdict true positive",
        "ET RULE 2: verdict needs more info",
    ]
    assert view["warning"] == (
        "2 investigations changed after this card. The press leaves them. Ask again."
    )


@pytest.mark.usefixtures("real")
def test_a_change_beyond_the_sample_is_counted(chat: TestClient) -> None:
    ids = seed(chat, [40 + n for n in range(7)])
    ref = _bulk(chat, "archive")
    shown = _titles(_shown(chat, ref))
    beyond = next(i for i in ids if i not in shown)
    _set(chat, beyond, verdict="true_positive")
    view = _shown(chat, ref)
    assert (_titles(view), view["warning"]) == (shown, _CHANGED)


@pytest.mark.usefixtures("real")
def test_control_a_card_with_no_change_keeps_its_words(chat: TestClient) -> None:
    (inv,) = seed(chat, [40])
    _set(chat, inv, verdict="true_positive")
    ref = _bulk(chat, "archive")
    before = _shown(chat, ref)
    assert before["warning"] is None
    assert confirm(chat, ref, 1, reason="reviewed").json()["done"] == 1
    after = _shown(chat, ref)
    assert (after["sample"], after["warning"]) == (before["sample"], None)


@pytest.mark.usefixtures("real")
def test_an_investigation_that_is_gone_keeps_its_title(chat: TestClient) -> None:
    gone, _left = seed(chat, [40, 41])
    ref = _bulk(chat, "archive")
    before = _titles(_shown(chat, ref))

    async def work(db: Any) -> None:
        await db.execute(delete(Investigation).where(Investigation.id == gone))
        await db.commit()

    _do(chat, work)
    view = _shown(chat, ref)
    assert (_titles(view), view["warning"]) == (before, _CHANGED)
