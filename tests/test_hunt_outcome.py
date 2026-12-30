"""The one outcome of a hunt, its plain title and the bell lines (dogfood 2026-10-06).

S1: a hunt that could not run or could not answer read "No threat observed"
on the hunt page, the list and the bell. Operator 3.1 and K3: a catalog title
and a lead title read as machine text. Operator 1.2: eight bell lines said the
same thing about eight catalog runs of one sweep.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.agent.hunt import HuntReport
from soc_ai.api import hunt_runner
from soc_ai.config import Settings
from soc_ai.hunting import earlier, outcome
from soc_ai.hunting.hunt_words import hunt_title, plain_marks, window_phrase
from soc_ai.hunting.outcome import (
    bottom_line_undecided,
    outcome_headline,
    public_outcome,
    states_no_answer,
)
from soc_ai.main import create_app
from soc_ai.store import host_dossier as dossier_store
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import Hunt

# The finding the catalog composer writes when a query raised.
_RUN_FAILURE: dict[str, Any] = {
    "title": "Directory replication by a non-machine account: could not run",
    "detail": (
        "The identity-4662-dcsync-nonmachine hunt spec failed against the grid. The result is "
        "unknown. The data source did not accept a connection during the precondition query."
    ),
    "severity": "medium",
    "category": "visibility_gap",
    "hosts": [],
    "citations": [],
}
_CATALOG_OBJECTIVE = (
    "[catalog] identity-4662-dcsync-nonmachine: Directory replication by a non-machine "
    "account (now-1440m → now)"
)
_NO_ANSWER_NARRATIVE = (
    "The hunt searched for traffic to 10.99.0.30. The answer cannot be confirmed or ruled "
    "out because the data for 10.99.0.30 is 34 days old. No other host was named."
)


# ── The outcome rule ──────────────────────────────────────────────────────


def test_a_run_whose_every_finding_failed_could_not_run() -> None:
    assert public_outcome("complete", [_RUN_FAILURE]) == "could_not_run"
    headline = outcome_headline("could_not_run", "complete", [_RUN_FAILURE])
    assert headline == "The grid did not accept a connection. Hunt again when the grid is healthy."


def test_a_stopped_hunt_could_not_run_and_names_its_stop() -> None:
    for status in ("error", "cancelled", "interrupted"):
        assert public_outcome(status, [{"title": "x", "category": "threat"}]) == "could_not_run"
    assert outcome_headline("could_not_run", "cancelled", []) == (
        "A cancel request stopped this hunt before it finished."
    )
    assert outcome_headline("could_not_run", "error", [], "The model gateway refused.") == (
        "The model gateway refused."
    )


def test_a_narrative_that_cannot_confirm_or_rule_out_has_no_answer() -> None:
    assert public_outcome("complete", [], _NO_ANSWER_NARRATIVE) == "no_answer"
    headline = outcome_headline("no_answer", "complete", [], _NO_ANSWER_NARRATIVE)
    # The headline names the gap in the narrative's words, then the grid limit.
    assert headline == (
        "The answer cannot be confirmed or ruled out because the data for 10.99.0.30 is 34 "
        "days old. The grid answers 30 days back."
    )


def test_a_clean_narrative_is_no_threat() -> None:
    """Negative controls: "ruled out" and a lone "could not rule out" are not a gap."""
    assert public_outcome("complete", [], "The hunt ruled out beaconing.") == "no_threat"
    assert (
        public_outcome("complete", [], "No threat. The hunt could not rule out a slow scan.")
        == "no_threat"
    )
    assert outcome_headline("no_threat", "complete", [], "anything") is None


_COVERAGE_NARRATIVE = (
    "The 72-hour hunt found no malicious activity or new indicators of compromise. The one "
    "coverage limit is that this grid ships no SMB telemetry, so lateral movement over SMB "
    "cannot be confirmed or ruled out."
)


def test_a_coverage_sentence_beside_observations_is_no_threat() -> None:
    """N2: a hunt that looked, explained what it saw and found no threat
    states that conclusion. Its coverage sentence is a caveat."""
    observation = {"title": "web-1 DNS volume is normal", "category": "observation"}
    gap = {"title": "No SMB telemetry", "category": "visibility_gap"}
    assert public_outcome("complete", [observation, gap], _COVERAGE_NARRATIVE) == "no_threat"
    assert public_outcome("complete", [observation], _COVERAGE_NARRATIVE) == "no_threat"
    # Negative controls: with no observation the same sentence is still the
    # answer of the hunt, and a gap-only hunt stays without an answer.
    assert public_outcome("complete", [], _COVERAGE_NARRATIVE) == "no_answer"
    assert public_outcome("complete", [gap], _COVERAGE_NARRATIVE) == "no_answer"


def test_a_threat_outranks_a_failed_query_and_a_gap_sentence() -> None:
    threat = {"title": "beacon to 203.0.113.9", "category": "threat"}
    assert public_outcome("complete", [threat, _RUN_FAILURE]) == "threat_found"
    assert public_outcome("complete", [threat], _NO_ANSWER_NARRATIVE) == "threat_found"


def test_a_gap_beside_a_failed_query_has_no_answer() -> None:
    """Only a run whose EVERY finding failed could not run. A part ran."""
    gap = {"title": "No telemetry for dns", "category": "visibility_gap"}
    assert public_outcome("complete", [gap, _RUN_FAILURE]) == "no_answer"
    assert public_outcome("complete", [gap]) == "no_answer"
    headline = outcome_headline("no_answer", "complete", [gap])
    assert headline is not None and "No telemetry for dns" in headline
    assert public_outcome("running", []) == "running"


# ── The assessment "can't determine" (owner decision 2026-11-23) ─────────
#
# Range hunt O4 opened "I cannot determine whether ..." over 2 gaps and 2
# observations, and the page, the list, the bell and the lead row read "No
# threat found". The hunt prompt asks for the assessment in the first sentence
# (soc_ai.agent.hunt), so only the start of the first sentence counts.

_O4_NARRATIVE = (
    "I cannot determine whether any internal host reached or exposed a new external service "
    "this week, because the network capture plane carries no external traffic in the week. "
    "This hunt found no threat activity."
)
_OBSERVATION: dict[str, Any] = {"title": "DNS volume of web-1 is normal", "category": "observation"}
_O4_GAP: dict[str, Any] = {
    "title": "No process or endpoint network telemetry on mainsrv",
    "category": "visibility_gap",
}


def test_a_bottom_line_that_cannot_determine_has_no_answer() -> None:
    assert public_outcome("complete", [_OBSERVATION, _O4_GAP], _O4_NARRATIVE) == "no_answer"
    assert public_outcome("complete", [_OBSERVATION], _O4_NARRATIVE) == "no_answer"
    assert public_outcome("complete", [], _O4_NARRATIVE) == "no_answer"
    # The headline names the gap. The strip of the page prints the first
    # sentence, so the headline does not repeat it.
    assert outcome_headline("no_answer", "complete", [_OBSERVATION, _O4_GAP], _O4_NARRATIVE) == (
        "The hunt could not see all of the data it needs. Gap: No process or endpoint network "
        "telemetry on mainsrv."
    )
    assert outcome_headline("no_answer", "complete", [_OBSERVATION], _O4_NARRATIVE) is None


# The first sentence states the assessment "can't determine". Each one gives
# no answer beside an observation finding.
_UNDECIDED = [
    _O4_NARRATIVE,
    "I cannot determine whether 10.20.30.5 is malicious.",
    "Can't determine: the grid holds no DNS data.",
    "**I can’t determine** whether hosts beacon.",
    "## Bottom line\nThe hunt could not determine whether lateral movement occurred.",
    "It cannot be determined whether the host was compromised.",
    "Inconclusive: no flow data after 25 Oct.",
    "Assessment: can't determine.",
    "Bottom line: I could not determine if the account logged on interactively.",
    "We were unable to determine whether the transfer left the network.",
    "I can't tell whether 10.40.50.7 beaconed, because the grid holds no flow data.",
    "Unable to determine, with the data at hand, whether web-1 is compromised.",
    # A first sentence in bold markdown.
    "**I cannot determine whether web-1 is compromised.** The grid holds no process data.",
    # The assessment alone.
    "Can't determine.",
    # The word of the prompt with a dash or a bracket after it (review of
    # 2026-11-23). Each shape closed a lead as clean.
    "Can't determine \u2014 the grid holds no flow data.",
    "**Can't determine** \u2014 the grid holds no flow data.",
    "Can't determine - the grid holds no flow data.",
    "Can't determine (no flow data in the window).",
    "Bottom line: can't determine \u2013 no flow data.",
    "Bottom line \u2014 I cannot determine whether web-1 beaconed.",
    "1. Can't determine whether web-1 beaconed.",
    "It is not possible to determine whether the transfer left the network.",
    # The words of the prompt of 2026-11-25, as the replay of 72 reports wrote them.
    "The assessment is cannot determine: the grid captured almost no traffic in the last 24 h.",
    "The hunt cannot determine which internal hosts talked to 192.0.2.30 in the last 30 days.",
    "I cannot determine what started the process on web-1.",
]

# The first sentence states an answer, or the verb has no "whether", no "if"
# and no stop after it. Each one keeps "No threat found".
_DECIDED = [
    # A later sentence that cannot determine one part does not change the answer.
    "No malicious indication. I cannot determine whether SMB was used, because the grid ships "
    "no SMB telemetry.",
    "I found no sign of beaconing, but I cannot determine whether DNS tunneling occurred.",
    "I could not determine any malicious activity on the network.",
    _COVERAGE_NARRATIVE,
    "The hunt ruled out beaconing.",
    "No threat. The hunt could not rule out a slow scan.",
    "I cannot conclude that the host is compromised.",
    "I determined that no host reached a new external service.",
    "Cannot determine the exact start time, but every connection is benign.",
    "I can determine whether a host beaconed: none did.",
    # A heading is no sentence. The sentence under it decides.
    "## Inconclusive areas\nNo malicious indication on web-1.",
    "Inconclusively few events reached the grid, and none is malicious.",
    # The word names the alerts. It is no assessment of the hunt.
    "Inconclusive alerts from the earlier sweep were reviewed: no malicious indication.",
    "It is possible to determine the source: 192.0.2.7, a benign scanner.",
    "1. No malicious indication on web-1.",
    "I cannot determine the exact start time, but every connection is benign.",
]


@pytest.mark.parametrize("narrative", _UNDECIDED)
def test_the_shapes_of_the_cannot_determine_assessment(narrative: str) -> None:
    assert bottom_line_undecided(narrative)
    assert public_outcome("complete", [_OBSERVATION], narrative) == "no_answer"


@pytest.mark.parametrize("narrative", _DECIDED)
def test_only_the_start_of_the_first_sentence_counts(narrative: str) -> None:
    assert not bottom_line_undecided(narrative)
    assert public_outcome("complete", [_OBSERVATION], narrative) == "no_threat"


def test_the_window_line_does_not_hide_the_bottom_line() -> None:
    """The window gate puts its own line before the text of the model
    (soc_ai.api.hunt_runner). The first sentence of the model decides."""
    assert f"**{earlier.ALL_CLEAR_LABEL}.**" == outcome._WINDOW_LINE_MARK
    fact = earlier.Confirmed(phrase="a true positive on 10.20.30.5", hosts=("10.20.30.5",))
    line = earlier.all_clear_line([fact])
    undecided = f"{line}\n\nI cannot determine whether web-1 is compromised. The grid is blind."
    assert public_outcome("complete", [_OBSERVATION], undecided) == "no_answer"
    # Negative controls: an answer after the line keeps its outcome, and the
    # line alone states no assessment of the model.
    decided = f"{line}\n\nNo malicious indication. The grid holds every flow of the window."
    assert public_outcome("complete", [_OBSERVATION], decided) == "no_threat"
    assert public_outcome("complete", [_OBSERVATION], line) == "no_threat"


def test_a_threat_finding_outranks_a_bottom_line_that_cannot_determine() -> None:
    threat = {"title": "beacon to 203.0.113.9", "category": "threat"}
    assert public_outcome("complete", [threat, _OBSERVATION], _O4_NARRATIVE) == "threat_found"
    assert public_outcome("complete", [threat], "Can't determine.") == "threat_found"
    # A failed query and a gap keep their own outcomes.
    assert public_outcome("complete", [_RUN_FAILURE], _O4_NARRATIVE) == "could_not_run"
    assert states_no_answer([_OBSERVATION], _O4_NARRATIVE)
    assert not states_no_answer([_OBSERVATION], _COVERAGE_NARRATIVE)
    assert states_no_answer([], _COVERAGE_NARRATIVE)


# ── The plain title ───────────────────────────────────────────────────────


def test_a_catalog_title_loses_its_prefix_and_its_date_math() -> None:
    assert hunt_title(_CATALOG_OBJECTIVE) == (
        "Directory replication by a non-machine account, last 24 h"
    )
    assert window_phrase("now-60m", "now") == "last 1 h"
    assert window_phrase("now-43200m", "now") == "last 30 days"
    assert window_phrase("now-90m", "now") == "last 90 min"
    # Negative control: an analyst can type the prefix shape. Text that does
    # not parse comes back as its first line.
    assert hunt_title("[catalog] look for odd things") == "[catalog] look for odd things"
    assert hunt_title("hunt for beaconing\nsecond line") == "hunt for beaconing"


def test_a_lead_title_names_the_lead_and_the_machine() -> None:
    objective = (
        "[lead 6] Investigate domainadmin, 10.1.10.11. The lead formed from a catalog "
        "analytic match.\nObservations:\n- a"
    )
    assert hunt_title(objective, names={"10.1.10.11": "SR-DC01"}) == (
        "Lead 6 hunt: domainadmin on SR-DC01"
    )
    # Negative control: an address the dossier cannot name stays an address.
    assert hunt_title(objective) == "Lead 6 hunt: domainadmin on 10.1.10.11"
    assert hunt_title("[lead 3] Investigate 10.1.2.3. The lead formed.") == "Lead 3 hunt: 10.1.2.3"


# ── The API and the bell ──────────────────────────────────────────────────


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _seed(
    client: TestClient,
    *,
    objective: str,
    report: dict[str, Any],
    kind: str = "chat",
    started_by: str = "admin",
    narrative: str = "",
    status: str = "complete",
    finished_at: datetime | None = None,
) -> str:
    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective=objective, started_by=started_by, kind=kind)
            await hunt_svc.finalize(
                db, hunt.id, status=status, narrative=narrative or None, report=report
            )
            if finished_at is not None:
                row = await db.get(Hunt, hunt.id)
                assert row is not None
                row.finished_at = finished_at
                await db.commit()
            return hunt.id

    return asyncio.run(go())


def _catalog_failure(client: TestClient, *, finished_at: datetime | None = None) -> str:
    return _seed(
        client,
        objective=_CATALOG_OBJECTIVE,
        report={"findings": [_RUN_FAILURE], "narrative": "x"},
        kind="triggered",
        started_by="hunt-catalog",
        narrative=(
            "Directory replication by a non-machine account: the run failed. The result is "
            "unknown. The data source did not accept a connection during the precondition query."
        ),
        finished_at=finished_at,
    )


@pytest.mark.parametrize(
    ("mark", "words"),
    [
        (lambda r: hunt_runner._mark_grid_outage(r, 2), "Grid unavailable."),
        (lambda r: hunt_runner._mark_queries_rejected(r, 2), "The grid rejected every query."),
        (hunt_runner._mark_no_grid_reads, "No grid reads."),
    ],
    ids=["outage", "rejected", "no-reads"],
)
def test_the_headline_of_a_blind_hunt_holds_no_marks(mark: Any, words: str) -> None:
    """The brief, the list and the bell print the headline as text (panel 1.6.2, L3)."""
    report = mark(HuntReport(narrative="## Result\nThe index `.ds-logs-*-so-*` gave **no** row."))
    assert report.narrative.startswith("**")
    headline = outcome_headline("could_not_run", "error", [], report.narrative)
    assert headline is not None
    assert headline.startswith(words)
    assert "**" not in headline and "`" not in headline and "#" not in headline
    # The text of the model is no part of the headline (HHC-34, second pass).
    assert "gave no row" not in headline
    # NEGATIVE CONTROL: the star of an index pattern is no mark.
    crash = "The index `.ds-logs-*-so-*` gave **no** row."
    assert outcome_headline("could_not_run", "error", [], crash) == (
        "The index .ds-logs-*-so-* gave no row."
    )


def test_the_gap_sentence_of_a_no_answer_hunt_holds_no_marks() -> None:
    text = "It read `event_id`. **The answer cannot be confirmed or ruled out.** It is so."
    assert outcome_headline("no_answer", "complete", [], text) == (
        "The answer cannot be confirmed or ruled out."
    )


def test_the_gap_sentence_does_not_stop_at_an_abbreviation() -> None:
    gap = "The purpose of approx. 40 requests cannot be confirmed or ruled out."
    assert outcome_headline("no_answer", "complete", [], f"It read 3 logs. {gap} So it is.") == gap


def test_plain_marks_keeps_a_star_and_an_underscore() -> None:
    text = "# Head\n  ### Next\n.ds-logs-*-so-* and __init__ with C# and #4 of `a_b`, ***strong***"
    assert plain_marks(text) == (
        "Head\nNext\n.ds-logs-*-so-* and __init__ with C# and #4 of a_b, strong"
    )


def test_the_report_step_of_a_hunt_prints_no_marks(client: TestClient) -> None:
    narrative = "**Grid unavailable.** The pattern `.ds-logs-*-so-*` gave no row."
    hunt_id = _seed(
        client, objective="Find it", report={"findings": []}, narrative=narrative, status="error"
    )

    async def report_event() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await hunt_svc.add_event(
                db, hunt_id, "hunt_report", {"narrative": narrative, "findings": []}
            )

    asyncio.run(report_event())
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    step = next(t for t in detail["timeline"] if t["title"].startswith("Hunt report"))
    assert step["detail"] == "Grid unavailable. The pattern .ds-logs-*-so-* gave no row."
    assert detail["outcome_headline"] == step["detail"]
    # The store and the Narrative fold keep the Markdown.
    assert detail["narrative"] == narrative


def test_a_catalog_run_that_failed_reads_could_not_run_everywhere(client: TestClient) -> None:
    hunt_id = _catalog_failure(client)
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert detail["outcome"] == "could_not_run"
    assert detail["outcome_label"] == "Could not run"
    assert detail["title"] == "Directory replication by a non-machine account, last 24 h"
    assert detail["outcome_headline"].startswith("The grid did not accept a connection.")
    row = next(r for r in client.get("/api/v1/hunts").json() if r["id"] == hunt_id)
    assert (row["outcome"], row["title"], row["starter"]) == (
        "could_not_run",
        detail["title"],
        "catalog",
    )
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    notice = notices[f"hunt-done:{hunt_id}"]
    assert notice["title"] == (
        "Analytic could not run: Directory replication by a non-machine account, last 24 h. "
        "The grid did not accept a connection. Hunt again when the grid is healthy."
    )
    assert notice["tone"] == "warn"
    assert "no threat" not in notice["title"].lower()


def test_a_free_text_hunt_with_no_answer_is_not_clean(client: TestClient) -> None:
    hunt_id = _seed(
        client,
        objective="Look for traffic to 10.99.0.30 in the last 30 days",
        report={"findings": [], "confidence": 0.75},
        narrative=_NO_ANSWER_NARRATIVE,
    )
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert detail["outcome"] == "no_answer"
    assert "34 days old" in detail["outcome_headline"]
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    assert notices[f"hunt-done:{hunt_id}"]["title"] == (
        "Hunt finished: no answer. Look for traffic to 10.99.0.30 in the last 30 days"
    )
    # Negative control: a clean hunt reads no threat found.
    clean = _seed(client, objective="sweep for beacons", report={"findings": []}, narrative="ok")
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    assert notices[f"hunt-done:{clean}"]["title"] == (
        "Hunt finished: no threat found. sweep for beacons"
    )
    assert notices[f"hunt-done:{clean}"]["tone"] == "accent"


def test_a_hunt_that_cannot_determine_reads_no_answer_on_every_surface(
    client: TestClient,
) -> None:
    """O4: the page, the list, the totals and the bell read one outcome."""
    hunt_id = _seed(
        client,
        objective="New external services this week",
        report={"findings": [_OBSERVATION, _O4_GAP]},
        narrative=_O4_NARRATIVE,
    )
    # Negative control: the same findings under an answer stay clean.
    clean = _seed(
        client,
        objective="Beacons this week",
        report={"findings": [_OBSERVATION, _O4_GAP]},
        narrative="No malicious indication. I cannot determine whether SMB was used.",
    )
    rows = {r["id"]: r for r in client.get("/api/v1/hunts").json()}
    assert (rows[hunt_id]["outcome"], rows[hunt_id]["outcome_label"]) == ("no_answer", "No answer")
    assert rows[hunt_id]["findingCount"] == 2
    assert rows[clean]["outcome"] == "no_threat"
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert detail["outcome"] == "no_answer"
    assert detail["outcome_headline"] == (
        "The hunt could not see all of the data it needs. Gap: No process or endpoint network "
        "telemetry on mainsrv."
    )
    # The list cell of a hunt with no answer states its findings, as its page
    # does (review 2026-12-05, hunt-f6). The header counts what the cells
    # state: 2 findings of each hunt.
    assert client.get("/api/v1/hunts/totals").json()["findings"] == 4
    # Negative control: a hunt that could not run states no count, and the
    # header counts none of its failed queries.
    _seed(
        client, objective="Replication rights", report={"findings": [_RUN_FAILURE]}, narrative="x"
    )
    assert client.get("/api/v1/hunts/totals").json()["findings"] == 4
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    notice = notices[f"hunt-done:{hunt_id}"]
    assert notice["title"] == "Hunt finished: no answer. New external services this week"
    assert notice["tone"] == "warn"
    assert notices[f"hunt-done:{clean}"]["title"] == (
        "Hunt finished: no threat found. Beacons this week"
    )


def test_an_errored_agent_hunt_reaches_the_bell(client: TestClient) -> None:
    hunt_id = _seed(
        client,
        objective="hunt for beaconing",
        report={},
        narrative="The hunt failed: the model gateway refused the connection.",
        status="error",
    )
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    assert notices[f"hunt-done:{hunt_id}"]["title"] == (
        "Hunt could not run: hunt for beaconing. "
        "The hunt failed: the model gateway refused the connection."
    )
    assert notices[f"hunt-done:{hunt_id}"]["tone"] == "warn"


def test_one_sweep_of_catalog_runs_folds_into_one_line(client: TestClient) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    clean_report: dict[str, Any] = {"findings": []}
    sweep = [
        _seed(
            client,
            objective=f"[catalog] spec-{i}: Analytic {i} (now-1440m → now)",
            report=clean_report,
            kind="triggered",
            started_by="hunt-catalog",
            narrative="clean",
            finished_at=now - timedelta(minutes=i),
        )
        for i in range(3)
    ]
    # Negative controls: a threat from the same sweep keeps its own line, and
    # a run from an earlier sweep starts a new group.
    threat = _seed(
        client,
        objective="[catalog] spec-t: Threat analytic (now-1440m → now)",
        report={"findings": [{"title": "hit on 10.0.0.5", "category": "threat"}]},
        kind="triggered",
        started_by="hunt-catalog",
        finished_at=now - timedelta(minutes=1, seconds=30),
    )
    earlier = _seed(
        client,
        objective="[catalog] spec-e: Earlier analytic (now-1440m → now)",
        report=clean_report,
        kind="triggered",
        started_by="hunt-catalog",
        narrative="clean",
        finished_at=now - timedelta(hours=3),
    )
    notices = client.get("/api/v1/notifications").json()
    ids = [n["id"] for n in notices]
    # The three runs of one sweep read as one line, at the newest run's place.
    folded = [n for n in notices if n["id"].startswith("hunt-sweep:")]
    assert [n["title"] for n in folded] == ["3 catalog hunts finished: no threat found"]
    assert folded[0]["id"] == f"hunt-sweep:no_threat:{sweep[-1]}"
    assert not any(f"hunt-done:{hunt_id}" in ids for hunt_id in sweep)
    # The threat keeps its line and leads the bell: a threat outranks the
    # newer clean runs (production review 2026-11-12, ui-core 5). The fold
    # sits before the earlier sweep, newest first.
    assert ids.index(f"hunt-done:{threat}") < ids.index(folded[0]["id"])
    assert ids.index(folded[0]["id"]) < ids.index(f"hunt-done:{earlier}")
    assert not any("[catalog]" in n["title"] for n in notices)


def test_the_fold_keeps_the_runs_of_one_sweep_together(client: TestClient) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    first = _catalog_failure(client, finished_at=now - timedelta(minutes=3))
    _catalog_failure(client, finished_at=now - timedelta(minutes=2))
    _catalog_failure(client, finished_at=now - timedelta(minutes=1))
    notices = client.get("/api/v1/notifications").json()
    folded = [n for n in notices if n["id"].startswith("hunt-sweep:")]
    assert len(folded) == 1
    assert folded[0]["id"] == f"hunt-sweep:could_not_run:{first}"
    assert folded[0]["title"] == (
        "3 analytics could not run. The grid did not accept a connection. "
        "Hunt again when the grid is healthy."
    )
    assert folded[0]["tone"] == "warn"
    assert folded[0]["href"] == "/hunts?kind=triggered"


def test_a_lead_hunt_title_reads_the_dossier_name(client: TestClient) -> None:
    async def seed_host() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await dossier_store.upsert_host(db, "10.1.10.11")
            await dossier_store.set_override(db, "10.1.10.11", "hostname", "SR-DC01", actor="t")
            await db.commit()

    asyncio.run(seed_host())
    hunt_id = _seed(
        client,
        objective=(
            "[lead 6] Investigate domainadmin, 10.1.10.11. The lead formed from a catalog "
            "analytic match.\nObservations:\n- a write"
        ),
        report={"findings": [{"title": "attribute writes", "category": "observation"}]},
        kind="lead",
        narrative="The two events are attribute writes.",
    )
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert detail["title"] == "Lead 6 hunt: domainadmin on SR-DC01"
    row = next(r for r in client.get("/api/v1/hunts").json() if r["id"] == hunt_id)
    assert row["title"] == detail["title"]


def test_a_hunt_that_stopped_states_its_steps_on_the_list_and_the_page(
    client: TestClient,
) -> None:
    """F5: the list and the page count the steps of a hunt that stopped, so
    every surface reads "Stopped with an error after N steps"."""
    hunt_id = _seed(
        client, objective="read web-1", report={"findings": []}, status="error", narrative="x"
    )

    async def steps() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await hunt_svc.append_events(
                db,
                hunt_id,
                [
                    {"kind": "tool_call", "sequence": 1, "payload": {"tool": "t_query_events"}},
                    {"kind": "tool_result", "sequence": 2, "payload": {}},
                    {"kind": "tool_call", "sequence": 3, "payload": {"tool": "t_host_summary"}},
                ],
            )

    asyncio.run(steps())
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    rows = {r["id"]: r for r in client.get("/api/v1/hunts").json()}
    # A tool result is no step of its own: the page lists two steps.
    assert detail["steps"] == rows[hunt_id]["steps"] == 2
    # Negative control: a complete hunt carries no stop count.
    clean = _seed(client, objective="read ws-1", report={"findings": []})
    assert client.get(f"/api/v1/hunts/{clean}").json()["steps"] is None
    assert {r["id"]: r for r in client.get("/api/v1/hunts").json()}[clean]["steps"] is None


def test_the_reason_of_a_stopped_hunt_leaves_out_the_window_line() -> None:
    """HHC-02: the window line of the gate names other machines. It stood in
    the reason of a hunt that read nothing."""
    fact = earlier.Confirmed(phrase="a true positive on 10.20.30.5", hosts=("10.20.30.5",))
    line = earlier.all_clear_line([fact])
    banner = "**No grid reads. The hunt did not query the network.** No grid query ran."
    answer = "The model wrote this text.\n\nIt has two paragraphs."
    reason = outcome.could_not_run_reason("error", [], f"{banner}\n\n{line}\n\n{answer}")
    # The text of the model is no part of the reason (HHC-34, second pass).
    assert reason == banner
    headline = outcome_headline("could_not_run", "error", [], f"{banner}\n\n{line}\n\n{answer}")
    assert headline is not None
    assert "10.20.30.5" not in headline
    assert "No grid query ran." in headline
    # The line alone is no reason.
    assert outcome.could_not_run_reason("error", [], line) == (
        "The hunt ended in an error. The server recorded no reason."
    )
    # Negative controls: a text with no line stays whole, and a sentence that
    # quotes the label inside a paragraph is no line of the gate.
    assert outcome.could_not_run_reason("error", [], answer) == answer
    quoted = f"{banner} The label is {outcome._WINDOW_LINE_MARK}"
    assert outcome.could_not_run_reason("error", [], quoted) == quoted
