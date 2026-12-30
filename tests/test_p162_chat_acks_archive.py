"""The Archive of investigations counts its true positives (visual dogfood, HHC-24).

The card and the bar read "Takes 46 items out of Needs you" and did not say
that some of them are true positives. The console holds the same lines
(frontend/src/lib/bulkWords.archiveTps.test.ts). The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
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

from tests.chat_action_helpers import ORIGIN, app_client, bulk_call, card, confirm, seed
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
            "Takes 46 investigations out of the lists, 6 of them true positives. "
            "Those that wait leave Needs you too.",
        ),
        (
            {"investigation": 46},
            1,
            "Takes 46 investigations out of the lists, 1 of them a true positive. "
            "Those that wait leave Needs you too.",
        ),
        (
            {"investigation": 3},
            3,
            "Takes 3 investigations, all true positives, out of the lists. "
            "Those that wait leave Needs you too.",
        ),
        (
            {"investigation": 1},
            1,
            "Takes 1 investigation, a true positive, out of the lists. "
            "If it waits, it leaves Needs you too.",
        ),
        (
            {"investigation": 5, "lead": 3},
            2,
            "Takes 8 items out of the lists, 2 of them true positives. "
            "Those that wait leave Needs you too.",
        ),
        # NEGATIVE CONTROL: with no true positive the line stays.
        (
            {"investigation": 21},
            0,
            "Takes 21 items out of the lists. Those that wait leave Needs you too.",
        ),
        (
            {"campaign": 1},
            0,
            "Takes 1 item out of the lists. If it waits, it leaves Needs you too.",
        ),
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


def _changed_line(rest: int) -> str:
    return (
        f"1 investigation changed after this card. The press leaves it and takes the other {rest}."
    )


@pytest.mark.parametrize(
    ("changed", "total", "words"),
    [
        (1, 57, _changed_line(56)),
        (
            3,
            57,
            "3 investigations changed after this card. "
            "The press leaves them and takes the other 54.",
        ),
        (
            1_200,
            2_500,
            "1,200 investigations changed after this card. "
            "The press leaves them and takes the other 1,300.",
        ),
        (57, 57, "Each investigation changed after this card. Ask again."),
        (1, 1, "The investigation changed after this card. Ask again."),
        # The card holds records that the press does not take, so the count is not known.
        (1, None, "1 investigation changed after this card. The press leaves it."),
        (3, None, "3 investigations changed after this card. The press leaves them."),
    ],
)
def test_the_line_of_a_changed_card_gives_one_instruction(
    changed: int, total: int | None, words: str
) -> None:
    """The line said that the press leaves the changed one, and then "Ask again." (HHC2-23)."""
    assert catalog_bulk.changed_words(changed, total) == words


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
    assert (_titles(view), view["warning"]) == (now, _changed_line(1))
    # The button keeps the frozen count, because the press compares it (E-10).
    assert (view["count"], view["label"]) == (2, first["label"])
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
        "2 investigations changed after this card. The press leaves them and takes the other 1."
    )


@pytest.mark.usefixtures("real")
def test_a_change_beyond_the_sample_is_counted(chat: TestClient) -> None:
    ids = seed(chat, [40 + n for n in range(7)])
    ref = _bulk(chat, "archive")
    shown = _titles(_shown(chat, ref))
    beyond = next(i for i in ids if i not in shown)
    _set(chat, beyond, verdict="true_positive")
    view = _shown(chat, ref)
    assert (_titles(view), view["warning"]) == (shown, _changed_line(6))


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
    assert (_titles(view), view["warning"]) == (before, _changed_line(1))


@pytest.mark.usefixtures("real")
def test_a_card_whose_investigations_all_changed_asks_for_a_new_card(chat: TestClient) -> None:
    ids = seed(chat, [40, 41])
    ref = _bulk(chat, "archive")
    for each in ids:
        _set(chat, each, verdict="true_positive")
    assert _shown(chat, ref)["warning"] == "Each investigation changed after this card. Ask again."


# ── a second change beside the changed verdict ────────────────────────────────
# The card compared the status and the verdict only. A colleague archived one
# investigation too, and the card said that the press takes "the other 2" where
# it took 1 (review of the lane bulk-bar, finding 1).

_EACH_CHANGED = "Each investigation changed after this card. Ask again."


def _changed_two(rest: int) -> str:
    return (
        "2 investigations changed after this card. "
        f"The press leaves them and takes the other {rest}."
    )


def _archive_now(chat: TestClient, inv_id: str) -> None:
    _set(chat, inv_id, archived_at=datetime.now(UTC).replace(tzinfo=None))


@pytest.mark.usefixtures("real")
@pytest.mark.parametrize(
    ("n", "judged", "archived", "words"),
    [
        (3, 1, 1, _changed_two(1)),
        (2, 1, 1, _EACH_CHANGED),
        (3, 0, 1, _changed_line(2)),
        (1, 0, 1, "The investigation changed after this card. Ask again."),
        # NEGATIVE CONTROL: with no change the card has no such line.
        (2, 0, 0, None),
    ],
)
def test_the_count_of_a_changed_archive_card_is_the_count_of_the_press(
    chat: TestClient, n: int, judged: int, archived: int, words: str | None
) -> None:
    ids = seed(chat, [40 + i for i in range(n)])
    ref = _bulk(chat, "archive")
    for each in ids[:judged]:
        _set(chat, each, verdict="true_positive")
    for each in ids[judged : judged + archived]:
        _archive_now(chat, each)
    view = _shown(chat, ref)
    assert (view["warning"], view["count"]) == (words, n)
    out = confirm(chat, ref, n, reason="reviewed").json()
    assert out["done"] == n - judged - archived


@pytest.mark.usefixtures("real")
def test_an_archive_and_a_changed_verdict_of_one_investigation_count_once(
    chat: TestClient,
) -> None:
    both, _same = seed(chat, [40, 41])
    ref = _bulk(chat, "archive")
    _set(chat, both, verdict="true_positive")
    _archive_now(chat, both)
    assert _shown(chat, ref)["warning"] == _changed_line(1)
    assert confirm(chat, ref, 2, reason="reviewed").json()["done"] == 1


@pytest.mark.usefixtures("real")
def test_the_count_of_a_changed_restore_card_is_the_count_of_the_press(chat: TestClient) -> None:
    ids = seed(chat, [40, 41, 42])
    for each in ids:
        _archive_now(chat, each)
    ref = _bulk(chat, "restore")
    assert _shown(chat, ref)["warning"] is None
    _set(chat, ids[0], verdict="true_positive")
    # A colleague restored the second one.
    _set(chat, ids[1], archived_at=None)
    assert _shown(chat, ref)["warning"] == _changed_two(1)
    assert confirm(chat, ref, 3).json()["done"] == 1


@pytest.mark.usefixtures("real")
@pytest.mark.parametrize("second", ["cleared", "archived"])
def test_the_count_of_a_changed_dismiss_card_is_the_count_of_the_press(
    chat: TestClient, second: str
) -> None:
    ids = seed(chat, [1, 2, 3])
    for each in ids:
        _set(chat, each, verdict="needs_more_info")
    ref = _bulk(chat, "dismiss")
    _set(chat, ids[0], verdict="false_positive")
    if second == "archived":
        _archive_now(chat, ids[1])
    else:
        # A colleague dismissed the second one. Its status and its verdict stay.
        body = {"scope": "investigations", "ids": [{"type": "investigation", "id": ids[1]}]}
        answer = chat.post("/api/v1/bulk/preview", json=body, headers=ORIGIN).json()
        sent = {"token": answer["token"], "verb": "dismiss", "expected": 1, "reason": "benign"}
        press = chat.post("/api/v1/bulk/execute", json=sent, headers=ORIGIN).json()
        assert press["done"] == 1, press
    assert _shown(chat, ref)["warning"] == _changed_two(1)
    assert confirm(chat, ref, 3, reason="benign").json()["done"] == 1


@pytest.mark.parametrize(
    ("changed", "words"),
    [
        (1, "1 investigation changed after this card. The press leaves it."),
        (2, "2 investigations changed after this card. The press leaves them."),
        (3, _EACH_CHANGED),
    ],
)
def test_a_changed_acknowledge_card_states_no_count_of_the_rest(changed: int, words: str) -> None:
    """The press reads the grid for each alert, so the card does not know the rest."""
    targets = [{"type": "investigation", "id": i, "seen": "complete|"} for i in "abc"]
    assert catalog_bulk.changed_line("acknowledge", changed, targets, 3) == words
    # NEGATIVE CONTROL: an Archive knows the rest.
    archive = catalog_bulk.changed_line("archive", 1, targets, 3)
    assert archive == _changed_line(2)


@pytest.mark.usefixtures("real")
def test_a_card_does_not_count_an_investigation_that_still_worked(chat: TestClient) -> None:
    """The running investigation is in the card and not in its count, also after its end."""
    changed, _same, running = seed(chat, [40, 41, 42])
    _set(chat, running, status="running")
    ref = _bulk(chat, "archive")
    assert _shown(chat, ref)["count"] == 2
    _set(chat, running, status="complete", verdict="false_positive")
    assert _shown(chat, ref)["warning"] is None
    _set(chat, changed, verdict="true_positive")
    assert _shown(chat, ref)["warning"] == _changed_line(1)
    out = confirm(chat, ref, 2, reason="reviewed").json()
    assert out["done"] == 1


def test_control_the_count_of_the_press_is_known_only_for_investigations() -> None:
    one = {"type": "investigation", "id": "a", "seen": "complete|"}
    two = {"type": "investigation", "id": "b", "seen": "running|"}
    lead = {"type": "lead", "id": "1", "seen": None}
    assert catalog_bulk.press_total([one, two], 1) == 1
    # The press skips one of the two, and the card does not say which.
    assert catalog_bulk.press_total([one, {**one, "id": "c"}], 1) is None
    # The card does not read whether a lead changed.
    assert catalog_bulk.press_total([one, lead], 2) is None
