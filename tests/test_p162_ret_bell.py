"""The dismissed rows and the faults of GET /notifications (visual dogfood, SS-03 and SS-04).

* Each source had its cap before the dismissed rows left. After a press on 200 of 260
  rows, the list could not load the other 60, and the preview counted no row (SS-04).
* The limit cut the list of 200 rows, so 200 threats hid a failed investigation from the
  bell. The response header ``X-Notifications-Faults`` counts the faults of all rows (SS-03).
"""

from __future__ import annotations

import random
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from soc_ai.api.webui import routes_meta
from soc_ai.store import notification_states
from soc_ai.store.models import Campaign, CampaignChange, Hunt, Investigation

from tests.scaling import LINEAR_BOUND, SCALE_STEP, cpu_seconds, scaling
from tests.test_notification_state import (
    ADMIN_PW,
    BEA_PW,
    Session,
    Sessions,
    dismiss,
    preview,
    sessions,  # noqa: F401 - the fixture of the module
)

# The dismissed rows leave in SQL, with a window function and a text concatenation,
# so the file runs on the second dialect too.
pytestmark = pytest.mark.postgres

WINDOW = {"filter": {"newer_than_minutes": 24 * 60}}


def _ago(minutes: float) -> datetime:
    return (datetime.now(UTC) - timedelta(minutes=minutes)).replace(tzinfo=None)


def _add(owner: Sessions, rows: list[Any]) -> None:
    async def work(db: Any) -> None:
        db.add_all(rows)
        await db.commit()

    owner.run(work)


def _runs(
    prefix: str, n: int, *, start: float = 60, rule: str | None = None, **over: Any
) -> list[Investigation]:
    """Finished investigations, the newest first."""
    values = {"status": "complete", "verdict": "needs_more_info", **over}
    return [
        Investigation(
            id=f"{prefix}{i:04d}",
            alert_es_id=f"es-{prefix}{i}",
            kind="suricata",
            rule_name=rule or f"ET TEST {prefix} {i}",
            created_at=_ago(start + i),
            finished_at=_ago(start + i),
            **values,
        )
        for i in range(n)
    ]


FAILED: dict[str, Any] = {"status": "error", "verdict": None}


def _hide(owner: Sessions, who: str, ids: list[str]) -> None:
    async def work(db: Any) -> None:
        await notification_states.dismiss(db, who, ids, press_id=None)

    owner.run(work)


def _read(who: Session, limit: int = 200) -> tuple[list[dict[str, Any]], Any]:
    res = who.get("/api/v1/notifications", params={"limit": limit, "events_only": "true"})
    assert res.status_code == 200, res.text
    return res.json(), res.headers


def _ids(rows: list[dict[str, Any]], prefix: str) -> list[str]:
    return [r["id"] for r in rows if r["id"].split(":", 1)[0] == prefix]


def _applies(answer: dict[str, Any]) -> int:
    return int(next(p for p in answer["plans"] if p["verb"] == "dismiss")["applies"])


# ── SS-04: the dismissed rows take no place under a cap ─────────────────────


def test_a_press_on_200_of_260_rows_leaves_the_other_60(sessions: Sessions) -> None:  # noqa: F811
    _add(sessions, _runs("NMI", 260))
    casey = sessions.login("admin", ADMIN_PW)
    assert len(_read(casey)[0]) == 200
    first = preview(casey, WINDOW)
    assert _applies(first) == 200
    assert dismiss(casey, first)["done"] == 200
    rows, headers = _read(casey)
    assert _ids(rows, "inv-done") == [f"inv-done:NMI{i:04d}" for i in range(200, 260)]
    assert headers.get("X-Notifications-More") is None
    second = preview(casey, WINDOW)
    assert _applies(second) == 60
    assert dismiss(casey, second)["done"] == 60
    assert _read(casey)[0] == []
    # NEGATIVE CONTROL: a colleague still sees each row.
    bea = sessions.login("bea", BEA_PW)
    rows, headers = _read(bea)
    assert len(rows) == 200
    assert headers.get("X-Notifications-More") == "1"
    assert _applies(preview(bea, WINDOW)) == 200


def test_the_failed_investigations_behind_the_dismissed_ones_show(
    sessions: Sessions,  # noqa: F811
) -> None:
    _add(sessions, _runs("ERR", 70, **FAILED))
    casey = sessions.login("admin", ADMIN_PW)
    shown = _ids(_read(casey)[0], "inv-failed")
    # The cap of the failures is a quarter of the list.
    assert len(shown) == 50
    _hide(sessions, "admin", shown)
    left = _ids(_read(casey)[0], "inv-failed")
    assert left == [f"inv-failed:ERR{i:04d}" for i in range(50, 70)]


@pytest.mark.parametrize("over", [FAILED, {"verdict": "inconclusive", "is_fallback": True}])
def test_a_dismissed_fold_of_failures_stays_hidden(
    sessions: Sessions,  # noqa: F811
    over: dict[str, Any],
) -> None:
    _add(sessions, _runs("SAME", 230, rule="ET TEST same", **over))
    _add(sessions, _runs("LATE", 1, start=600, **over))
    casey = sessions.login("admin", ADMIN_PW)
    (fold, *_rest) = _ids(_read(casey)[0], "inv-failed")
    assert fold == "inv-failed:SAME0000"
    _hide(sessions, "admin", [fold])
    # The older failures of the fold do not come back, and the one behind them shows.
    assert _ids(_read(casey)[0], "inv-failed") == ["inv-failed:LATE0000"]
    # NEGATIVE CONTROL: a newer failure of the group brings the fold back.
    _add(sessions, _runs("SAMENEW", 1, start=5, rule="ET TEST same", **over))
    assert "inv-failed:SAMENEW0000" in _ids(_read(casey)[0], "inv-failed")


def test_the_hunts_behind_dismissed_hunts_and_sweeps_show(sessions: Sessions) -> None:  # noqa: F811
    def hunts(prefix: str, n: int, start: float, **over: Any) -> list[Hunt]:
        return [
            Hunt(
                id=f"{prefix}{i:04d}",
                objective=f"Hunt {prefix}{i} for a decoy service",
                status="complete",
                report={"narrative": "No threat."},
                created_at=_ago(start + i / 10),
                finished_at=_ago(start + i / 10),
                findings_count=0,
                threat_findings_count=0,
                **{"started_by": "analyst", "kind": "chat", **over},
            )
            for i in range(n)
        ]

    # One sweep of 150 catalog hunts, 60 single hunts, and 30 older ones.
    _add(sessions, hunts("SW", 150, 10, started_by="hunt-catalog", kind="triggered"))
    _add(sessions, hunts("ONE", 60, 60))
    _add(sessions, hunts("OLD", 30, 300))
    casey = sessions.login("admin", ADMIN_PW)
    rows, headers = _read(casey)
    shown = _ids(rows, "hunt-sweep") + _ids(rows, "hunt-done")
    assert len(shown) == 51  # the sweep, and 50 single hunts under the cap of 200 records
    assert headers.get("X-Notifications-More") == "1"
    _hide(sessions, "admin", shown)
    rows, headers = _read(casey)
    assert len(_ids(rows, "hunt-done")) == 40
    assert _ids(rows, "hunt-sweep") == []
    assert headers.get("X-Notifications-More") is None


def test_the_campaign_changes_behind_the_dismissed_ones_show(
    sessions: Sessions,  # noqa: F811
) -> None:
    async def seed(db: Any) -> None:
        campaign = Campaign(
            title="web01 and db01",
            bottom_line="Two machines.",
            seed_run_id="seed",
            first_event=_ago(900),
            last_event=_ago(5),
            member_count=2,
            detail={},
            built_at=_ago(5),
            created_at=_ago(900),
        )
        db.add(campaign)
        await db.flush()
        db.add_all(
            CampaignChange(
                campaign_id=campaign.id, type="party", detail={}, created_at=_ago(10 + i)
            )
            for i in range(30)
        )
        await db.commit()

    sessions.run(seed)
    casey = sessions.login("admin", ADMIN_PW)
    first = _ids(_read(casey, 12)[0], "campaign")
    assert 0 < len(first) < 30
    _hide(sessions, "admin", first)
    second = _ids(_read(casey, 12)[0], "campaign")
    assert len(second) == len(first)
    assert not set(second) & set(first)


def _hunts(prefix: str, n: int, *, start: float = 60, **over: Any) -> list[Hunt]:
    """Finished single hunts, the newest first."""
    values: dict[str, Any] = {
        "objective": None,
        "status": "complete",
        "report": {"narrative": "No threat."},
        "findings_count": 0,
        "threat_findings_count": 0,
        "started_by": "analyst",
        "kind": "chat",
        **over,
    }
    name = values.pop("objective")
    return [
        Hunt(
            id=f"{prefix}{i:04d}",
            objective=name or f"Hunt {prefix}{i} for a decoy service",
            created_at=_ago(start + i),
            finished_at=_ago(start + i),
            **values,
        )
        for i in range(n)
    ]


def test_the_read_past_the_dismissed_rows_has_an_end(
    sessions: Sessions,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Only the hunts that can fold are read past the dismissed ones.
    monkeypatch.setattr(routes_meta, "_PAST_DISMISSED_HUNTS_MAX", 40)
    _add(sessions, _hunts("H", 60, status="error"))
    casey = sessions.login("admin", ADMIN_PW)
    _hide(sessions, "admin", [f"hunt-done:H{i:04d}" for i in range(45)])
    rows, headers = _read(casey, 12)
    # The list states that more rows exist, and it reads no deeper.
    assert _ids(rows, "hunt-done") == []
    assert headers.get("X-Notifications-More") == "1"


# ── The cost of the read after a large press (review 1 of ret-needs-you) ────


def _depths(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The record limits that the list asks the two stores for."""
    asked: list[int] = []
    for store in (routes_meta.inv_svc, routes_meta.hunts_svc):
        real = store.list_recent_notifications

        def read(db: Any, *, _real: Any = real, **kw: Any) -> Any:
            asked.append(kw["limit"])
            return _real(db, **kw)

        monkeypatch.setattr(store, "list_recent_notifications", read)
    return asked


@pytest.mark.parametrize("rule", [None, "ET TEST same"])
def test_the_dismissed_rows_cost_no_deeper_read(
    sessions: Sessions,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    rule: str | None,
) -> None:
    fallback = {"verdict": "inconclusive", "is_fallback": True}
    _add(sessions, _runs("NMI", 120) + _hunts("H", 120))
    _add(sessions, _runs("ERR", 120, rule=rule, **FAILED) + _runs("FB", 120, rule=rule, **fallback))
    casey = sessions.login("admin", ADMIN_PW)
    failures = 1 if rule else 120
    _hide(
        sessions,
        "admin",
        [f"inv-done:NMI{i:04d}" for i in range(120)]
        + [f"hunt-done:H{i:04d}" for i in range(120)]
        + [f"inv-failed:{p}{i:04d}" for p in ("ERR", "FB") for i in range(failures)],
    )
    asked = _depths(monkeypatch)
    rows, headers = _read(casey, 12)
    assert rows == []
    assert headers.get("X-Notifications-More") is None
    # The largest cap of a source is 20 records for a list of 12, and one more.
    assert max(asked) <= 21


def test_the_last_dismiss_all_costs_no_deeper_read(
    sessions: Sessions,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _add(sessions, _runs("NMI", 120) + _hunts("H", 120) + _runs("ERR", 120, **FAILED))
    _add(sessions, _runs("NEW", 1, start=5))
    casey = sessions.login("admin", ADMIN_PW)
    asked = _depths(monkeypatch)
    mark = _ago(30).replace(tzinfo=UTC).isoformat()
    res = casey.get(
        "/api/v1/notifications", params={"limit": 12, "events_only": "true", "after": mark}
    )
    assert [r["id"] for r in res.json()] == ["inv-done:NEW0000"]
    assert max(asked) <= 21


@pytest.mark.parametrize("seed", range(6))
def test_the_store_leaves_out_the_same_rows_as_the_fold(
    sessions: Sessions,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    seed: int,
) -> None:
    """The rule of the fold is in SQL and in Python. Both give the same list."""
    rng = random.Random(seed)
    same_time = _ago(90)
    runs: list[Investigation] = []
    for i in range(40):
        kind = rng.choice(
            [
                FAILED,
                {**FAILED, "is_fallback": True},
                {"verdict": "inconclusive", "is_fallback": True},
                {},
            ]
        )
        (run,) = _runs(f"R{i:02d}", 1, start=rng.randint(5, 600), **kind)
        run.rule_name = rng.choice(["ET TEST a", "ET TEST b", "", None])
        if rng.random() < 0.4:
            run.finished_at = same_time
        runs.append(run)
    gap = {"title": "Kerberos ticket: could not run", "category": "visibility_gap"}
    hunts = [
        hunt
        for i in range(24)
        for hunt in _hunts(
            f"H{i:02d}",
            1,
            start=rng.randint(5, 600),
            objective=rng.choice(["Hunt a", "Hunt b"]),
            **rng.choice(
                [
                    {"status": "error"},
                    {"findings_count": 1, "report": {"narrative": "", "findings": [gap]}},
                    {},
                ]
            ),
        )
    ]
    every = [f"{p}:{r.id}" for r in runs for p in ("inv-done", "inv-failed")]
    every += [f"hunt-done:{h.id}" for h in hunts]
    _add(sessions, [*runs, *hunts])
    casey = sessions.login("admin", ADMIN_PW)
    shown = [r["id"] for r in _read(casey)[0]]
    _hide(sessions, "admin", rng.sample(every, 40) + rng.sample(shown, 3))
    in_sql = _read(casey)[0]
    for store in (routes_meta.inv_svc, routes_meta.hunts_svc):
        real = store.list_recent_notifications

        def plain(db: Any, *, _real: Any = real, **kw: Any) -> Any:
            return _real(db, **{**kw, "undismissed_for": None})

        monkeypatch.setattr(store, "list_recent_notifications", plain)
    in_python = _read(casey)[0]
    assert [(r["id"], r["title"]) for r in in_sql] == [(r["id"], r["title"]) for r in in_python]
    assert in_sql


@pytest.mark.parametrize("dismissed", [False, True])
def test_a_fold_of_2000_failures_takes_little_time(dismissed: bool) -> None:
    rows = [
        routes_meta.NotificationOut(
            id=f"inv-failed:R{i}",
            tone="danger",
            title="Triage failed, no verdict: ET TEST same",
            when="",
            at=(datetime(2026, 12, 25, tzinfo=UTC) - timedelta(minutes=i)).isoformat(),
        )
        for i in range(2000)
    ]
    gone = {rows[0].id} if dismissed else set()

    def fold(some: list[Any]) -> list[Any]:
        return routes_meta._fold_same_failures(some, dismissed=gone)

    assert scaling(fold, rows[: 2000 // SCALE_STEP], rows) < LINEAR_BOUND
    assert cpu_seconds(fold, rows) < 0.5
    out = fold(rows)
    assert [r.id for r in out] == ([] if dismissed else ["inv-failed:R0"])


# ── SS-03: the count of the faults ──────────────────────────────────────────


def test_the_faults_behind_200_threats_are_counted(sessions: Sessions) -> None:  # noqa: F811
    _add(sessions, _runs("TP", 201, verdict="true_positive"))
    _add(sessions, _runs("ERR", 1, start=700, **FAILED))
    casey = sessions.login("admin", ADMIN_PW)
    rows, headers = _read(casey)
    assert _ids(rows, "inv-failed") == []
    # The cap of the verdicts was cut, and a failure can be behind it.
    assert headers["X-Notifications-Faults"] == "1+"
    # The bell reads the count with its 12 rows.
    assert _read(casey, 12)[1]["X-Notifications-Faults"] == "1+"
    _hide(sessions, "admin", ["inv-failed:ERR0000"])
    assert _read(casey)[1]["X-Notifications-Faults"] == "0+"


def test_the_count_is_exact_when_no_source_of_faults_is_cut(
    sessions: Sessions,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: a threat is no fault."""
    _add(sessions, _runs("TP", 14, verdict="true_positive"))
    _add(sessions, _runs("ERR", 2, start=700, **FAILED))
    casey = sessions.login("admin", ADMIN_PW)
    assert _read(casey, 12)[1]["X-Notifications-Faults"] == "2"


def test_the_console_and_the_server_know_the_same_rows_that_are_no_system_row() -> None:
    source = (
        Path(__file__).parents[1] / "frontend" / "src" / "lib" / "notifications.ts"
    ).read_text()
    body = source.split("export function notificationKind(", 1)[1].split("default:", 1)[0]
    assert frozenset(re.findall(r"case '([a-z-]+)':", body)) == routes_meta._NO_SYSTEM_PREFIXES
