"""Lane verdict-text of panel 1.6.2: each reader of a lowered investigation (review 1).

The stored summary of a lowered investigation is a sentence of soc-ai (D-38). A reader
that is a model needs the text of the model, with its author and the verdict change. A
page needs an author on each text of the model.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.agent.authorized_activity import report_texts
from soc_ai.agent.budget import _ACK_REASON
from soc_ai.agent.chat_agent import build_chat_context_block
from soc_ai.agent.earlier_verdicts import event_payload, format_block
from soc_ai.agent.gates import (
    VERDICT_CHANGE_GATES,
    report_text,
    verdict_change_from_audit,
    verdict_change_line,
)
from soc_ai.agent.model_answer import MODEL_WROTE, lowered_answer
from soc_ai.agent.narrative_grounding import NO_REASON_LEFT
from soc_ai.api.webui._timeline import _build_actions, _run_text, open_question_gap
from soc_ai.api.webui.routes_investigations import _text_under_mark
from soc_ai.api.webui.routes_meta import _gap_beside
from soc_ai.api.webui.routes_threats import _what_happened
from soc_ai.config import Settings
from soc_ai.demo.chat import report_reply, suggested_questions
from soc_ai.hunting import earlier
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.authorized_activity import Mark, questions_for_mark
from soc_ai.store.models import AuthorizedActivity, Investigation
from soc_ai.webui.chat_manager import _investigation_spec
from soc_ai.webui.runbook_promotion import _investigation_lines

from tests import test_hunt_earlier as lead_tests
from tests.test_earlier_verdicts import _db
from tests.test_needs_you_count import client  # noqa: F401 - the shared fixture

GENERAL = "The evidence does not support the answer of the model"
RULE = "ET MALWARE Possible Beacon"
SRC, DST = "10.20.10.35", "203.0.113.144"
FACT = f"{SRC} sends GET requests to {DST} every 60 seconds."
TEXT = f"{FACT} The interval points to a beacon."
REASON = "The web shell reached past the target of the test."
ESCALATE = {"tool_name": "escalate_to_case", "tool_args": {}, "rationale": REASON}


def _change(gate: str = "malware_rule_name_ungrounded_downgrade") -> dict[str, Any]:
    change = verdict_change_from_audit(
        {
            gate: {
                "original_verdict": "true_positive",
                dict(VERDICT_CHANGE_GATES)[gate]: "needs_more_info",
            }
        }
    )
    assert change is not None
    return change


def _report(text: str = TEXT, *, old: bool = False, **over: Any) -> dict[str, Any]:
    """A lowered report, as this release stores it, or as an older release did."""
    change = _change()
    return {
        "verdict": "needs_more_info",
        "recommended_actions": [ESCALATE],
        "verdict_change": change,
        **({"summary": text} if old else report_text(text, change)),
        **over,
    }


def _inv(report: dict[str, Any], rationale: str | None = GENERAL, **over: Any) -> Any:
    return SimpleNamespace(
        **{
            "id": "01X",
            "rationale": rationale,
            "summary": report["summary"],
            "report": report,
            "rule_name": RULE,
            "verdict": report["verdict"],
            "confidence": 0.4,
            "created_at": None,
            "src_ip": SRC,
            "dest_ip": DST,
            **over,
        }
    )


# ── The readers that are a model ──────────────────────────────────────────────


@pytest.mark.parametrize("old", [False, True])
def test_the_answer_of_the_model_comes_with_the_verdict_change(old: bool) -> None:
    report = _report(old=old)
    answer = lowered_answer(report, rationale=GENERAL, summary=report["summary"])
    assert answer is not None
    assert (answer.summary, answer.reason) == (TEXT, REASON)
    assert answer.change == verdict_change_line(report["verdict_change"])


def test_a_report_that_no_gate_lowered_has_no_such_answer() -> None:
    """NEGATIVE CONTROLS: no change, and a refutation, which leads with its own reason."""
    refuted = {**_change(), "to_verdict": "false_positive"}
    refuted["steps"] = [{**refuted["steps"][0], "to_verdict": "false_positive"}]
    for change in (None, refuted):
        report = {"summary": TEXT, "verdict_change": change}
        assert lowered_answer(report, rationale=None, summary=TEXT) is None


async def _seed(maker: Any, report: dict[str, Any], **over: Any) -> str:
    fields: dict[str, Any] = {
        "id": "01TESTLOWERED0000000000001",
        "alert_es_id": "seed-lowered",
        "kind": "suricata",
        "rule_name": RULE,
        "verdict": report["verdict"],
        "confidence": 0.4,
        "rationale": GENERAL,
        "summary": report["summary"],
        "report": report,
        "src_ip": SRC,
        "dest_ip": DST,
        "status": "complete",
        "started_by": "auto-triage",
        "community_id": "1:abc=",
        "created_at": utcnow() - timedelta(hours=2),
        "event_at": utcnow() - timedelta(hours=2),
        "is_fallback": False,
        **over,
    }
    async with maker() as db:
        db.add(Investigation(**fields))
        await db.commit()
    return str(fields["id"])


@pytest.mark.parametrize("old", [False, True])
async def test_the_chat_seed_holds_the_text_of_the_model(
    settings_kratos: Settings, old: bool
) -> None:
    """The seed is the grounding text too, so the facts of the model must stay in it."""
    engine, maker = await _db(settings_kratos)
    try:
        inv_id = await _seed(maker, _report(old=old), rationale=REASON if old else GENERAL)
        state = SimpleNamespace(settings=settings_kratos, db_sessionmaker=maker)
        with (
            patch("soc_ai.webui.chat_manager.ctx_from_state", return_value=SimpleNamespace()),
            patch(
                "soc_ai.webui.chat_manager.get_alert_context",
                AsyncMock(side_effect=RuntimeError("no grid")),
            ),
            patch(
                "soc_ai.webui.chat_manager.host_dossier_prompt_block", AsyncMock(return_value="")
            ),
        ):
            inputs = await _investigation_spec(state, inv_id, 1).prepare()
        assert inputs is not None
        seed = inputs.seed_context
    finally:
        await engine.dispose()
    assert f"The model wrote: {TEXT}" in seed
    assert REASON in seed
    assert verdict_change_line(_change()) in seed
    assert GENERAL not in seed


def test_the_chat_seed_after_an_override_keeps_the_analyst_first() -> None:
    report = _report(resolution={"resolved_via": "manual"}, recommended_actions=[])
    line = "Verdict set by ana: a test of the owner."
    block = build_chat_context_block(
        alert_summary="A",
        verdict="false_positive",
        confidence=1.0,
        rationale=line,
        summary=report["summary"],
        lowered=lowered_answer(report, rationale=line, summary=report["summary"]),
    )
    assert block.splitlines()[2] == f"Why: {line}"
    assert "Verdict change: soc-ai changed the verdict from a true positive" in block
    assert "An analyst set the verdict after that." in block
    assert f"The model wrote: {TEXT}" in block


async def _earlier(maker: Any) -> Any:
    async with maker() as db:
        return await inv_svc.earlier_verdicts(
            db,
            rule_name=RULE,
            src_ip=SRC,
            dest_ip=DST,
            alert_es_id="other",
            alert_at=None,
            window_days=90,
            limit=3,
        )


@pytest.mark.parametrize("old", [False, True])
async def test_the_earlier_verdict_block_quotes_the_model(
    settings_kratos: Settings, old: bool
) -> None:
    engine, maker = await _db(settings_kratos)
    try:
        await _seed(maker, _report(old=old))
        found = await _earlier(maker)
    finally:
        await engine.dispose()
    block = format_block(found)
    assert f'The model wrote: "{FACT}" {verdict_change_line(_change())}' in block
    assert GENERAL not in block
    # The trace holds the text that the model read.
    assert event_payload(found)["items"][0]["change"] == verdict_change_line(_change())


async def test_the_earlier_verdict_block_of_an_unchanged_row_keeps_its_form(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL."""
    engine, maker = await _db(settings_kratos)
    try:
        await _seed(maker, {"verdict": "false_positive", "summary": TEXT}, rationale=FACT)
        found = await _earlier(maker)
    finally:
        await engine.dispose()
    assert f'false_positive 0.40: "{FACT}"' in format_block(found)
    assert "change" not in event_payload(found)["items"][0]


async def test_the_digests_of_the_prior_blocks_quote_the_model(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    line = "Verdict set by ana: a test of the owner."
    try:
        await _seed(maker, _report())
        bare = _report(NO_REASON_LEFT, recommended_actions=[])
        await _seed(maker, bare, id="01TESTLOWERED0000000000002", alert_es_id="s2")
        changed = _report(resolution={"resolved_via": "manual"}, recommended_actions=[])
        await _seed(
            maker, changed, id="01TESTLOWERED0000000000003", alert_es_id="s3", rationale=line
        )
        async with maker() as db:
            prior = await inv_svc.prior_outcomes(
                db,
                rule_name=RULE,
                src_ip=SRC,
                dest_ip=DST,
                exclude_id=None,
                window_days=90,
                limit=5,
            )
            session = await inv_svc.session_verdicts(db, community_id="1:abc=")
    finally:
        await engine.dispose()
    change = verdict_change_line(_change())
    for rows in (prior, session):
        digests = {r["id"][-1]: r["rationale_digest"] for r in rows}
        assert digests == {
            "1": f"The model wrote: {REASON} {change}",
            # No text of the model is left.
            "2": change,
            # The words of the analyst stay.
            "3": line,
        }


def test_the_runbook_prompt_quotes_the_model() -> None:
    (line,) = _investigation_lines([_inv(_report())])
    assert line.endswith(f"The model wrote: {REASON} {verdict_change_line(_change())}")
    # NEGATIVE CONTROL.
    (plain,) = _investigation_lines([_inv({"verdict": "false_positive", "summary": TEXT}, FACT)])
    assert plain.endswith(f": {FACT}")


async def test_the_lead_block_quotes_the_model(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    now = lead_tests._now()
    try:
        old = await lead_tests._lead(maker, "192.0.2.10")
        inv_id = await _seed(maker, _report())
        await lead_tests._promote(maker, old, [inv_id], at=now - timedelta(days=1))
        new = await lead_tests._lead(maker, "192.0.2.10")
        block = await earlier.earlier_for_lead(maker, new, now=now)
    finally:
        await engine.dispose()
    assert block is not None
    assert f'The model wrote: "{FACT}" soc-ai changed the verdict from' in block.text
    assert GENERAL not in block.text


# ── The scope check reads the text of the model ───────────────────────────────


def test_the_scope_check_still_reads_the_text_of_the_model() -> None:
    """A machine that only the model names can be outside an authorization."""
    assert TEXT in report_texts(_report())
    assert REASON in report_texts(_report())
    # NEGATIVE CONTROL: one text, one time.
    assert report_texts({"summary": TEXT}) == [TEXT]


# ── The campaign page ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("old", [False, True])
def test_the_campaign_page_prints_no_refused_headline(old: bool) -> None:
    # The line is the headline of the list rows, which ends its sentence (AL2-06).
    said = _what_happened(_inv(_report(old=old), REASON if old else GENERAL), {})
    assert said == f"{GENERAL}."


def test_the_campaign_page_prints_no_placeholder() -> None:
    change = {**_change(), "gate": "machine_name_downgrade"}
    report = {
        "verdict": "needs_more_info",
        "summary": NO_REASON_LEFT,
        "verdict_change": change,
    }
    first_line = "from the first line"
    with (
        patch("soc_ai.api.webui.routes_threats.first_line_svc.headline", return_value=first_line),
        patch("soc_ai.api.webui.routes_threats.first_line_svc.of_run", return_value=None),
    ):
        for rationale in ("No sentence of the reason is left", NO_REASON_LEFT, None):
            assert _what_happened(_inv(report, rationale), {}) == first_line


def test_the_campaign_page_keeps_an_unchanged_headline() -> None:
    """NEGATIVE CONTROL."""
    assert _what_happened(_inv({"verdict": "true_positive", "summary": TEXT}, FACT), {}) == FACT


# ── The reason of a recommended action ────────────────────────────────────────


def _reason(report: dict[str, Any]) -> str:
    return _build_actions([], report)[0].rationale


def test_the_reason_of_a_refused_answer_names_its_author() -> None:
    assert _reason(_report()) == f"The model wrote: {REASON}"
    # The name check left no summary (the JSP page). The verdict block prints the reason (CI2-08).
    assert _reason(_report(NO_REASON_LEFT)) == ""
    assert _reason(_report(old=True)) == f"The model wrote: {REASON}"


def test_the_reason_is_not_printed_beside_the_same_words() -> None:
    """The page prints the text of the model, and the reason is a sentence of it."""
    assert _reason(_report(f"{REASON} The upload gave code execution.")) == ""


def test_a_reason_of_another_author_gets_no_label() -> None:
    """NEGATIVE CONTROLS: no gate, an analyst, soc-ai, and the placeholder."""
    assert _reason({"verdict": "true_positive", "recommended_actions": [ESCALATE]}) == REASON
    by_analyst = _report(resolution={"resolved_via": "manual"})
    assert _reason(by_analyst) == REASON
    ack = {"tool_name": "ack_alert", "tool_args": {}, "rationale": _ACK_REASON}
    assert _reason(_report(recommended_actions=[ack])) == _ACK_REASON
    left = {**ESCALATE, "rationale": NO_REASON_LEFT}
    assert _reason(_report(recommended_actions=[left])) == ""


def test_the_demo_chat_names_the_author_of_the_reason() -> None:
    question = suggested_questions("needs_more_info")[2]
    said = report_reply("needs_more_info", _report(), question) or ""
    assert f"The model wrote: {REASON}" in said


# ── The page after an override ────────────────────────────────────────────────


@pytest.mark.parametrize("via", ["manual", "chat"])
@pytest.mark.parametrize("old", [False, True])
def test_the_text_before_an_override_holds_the_text_of_the_model(old: bool, via: str) -> None:
    """The fold "soc-ai said before the override" prints the summary, and no second text."""
    report = _report(old=old, resolution={"resolved_via": via, "resolved_by": "ana"})
    line = "Verdict set by ana: a test of the owner."
    summary, headline, model = _run_text(report, _inv(report, line))
    assert headline == line
    assert summary.startswith(f"{GENERAL}. ")
    assert summary.endswith(f"\n\nThe model wrote: {TEXT}")
    assert model is None


def test_an_override_of_an_unchanged_verdict_keeps_the_summary() -> None:
    """NEGATIVE CONTROL."""
    report = {"verdict": "true_positive", "summary": TEXT, "resolution": {"resolved_via": "manual"}}
    assert _run_text(report, _inv(report, "Verdict set by ana."))[0] == TEXT


def test_the_api_sends_the_text_of_the_model_after_an_override(
    client: TestClient,  # noqa: F811
) -> None:
    async def seed() -> str:
        return await _seed(client.app.state.db_sessionmaker, _report())  # type: ignore[attr-defined]

    inv_id = asyncio.run(seed())
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        before = client.get(f"/api/v1/investigations/{inv_id}").json()
        assert before["modelText"] == TEXT
        done = client.post(
            f"/api/v1/investigations/{inv_id}/override",
            json={"verdict": "false_positive", "rationale": "a test of the owner"},
        )
        assert done.status_code == 200, done.text
        after = client.get(f"/api/v1/investigations/{inv_id}").json()
    text = "".join(str(s.get("v") or "") for s in after["summary"])
    assert "The model wrote: " in text
    assert "every 60 seconds" in text
    assert after["modelText"] is None


# ── The text of the model under an authorization that holds ───────────────────

DENIAL = "No record shows that the scan was authorized."


def _mark(*, holds: bool = True) -> Mark:
    return Mark(
        id=7,
        label="scan of the owner",
        state="active" if holds else "revoked",
        expires_at=utcnow() + timedelta(days=1),
        by="ana",
        holds=holds,
    )


def _page_texts(report: dict[str, Any], mark: Mark | None) -> tuple[str, str | None, str]:
    """(summary, model text, reason of the first action) of the page under a mark."""
    inv = _inv(report)
    actions = _build_actions([], report)
    summary, _headline, model = _text_under_mark(report, inv, actions, mark)
    return summary, model, actions[0].rationale


@pytest.mark.parametrize("old", [False, True])
def test_the_text_of_the_model_drops_the_denial_of_an_authorization_that_holds(old: bool) -> None:
    """The summary dropped the sentence before D-38, and the quote showed it again."""
    report = _report(f"{FACT} {DENIAL}", old=old)
    assert _page_texts(report, _mark())[1] == FACT
    # NEGATIVE CONTROLS: no mark, and a mark that an analyst revoked.
    assert _page_texts(report, None)[1] == f"{FACT} {DENIAL}"
    assert _page_texts(report, _mark(holds=False))[1] == f"{FACT} {DENIAL}"


def test_a_lowered_run_with_no_text_of_the_model_has_none_under_a_mark() -> None:
    assert (
        _page_texts(
            _report(NO_REASON_LEFT, recommended_actions=[ESCALATE | {"rationale": ""}]), _mark()
        )[1]
        is None
    )


@pytest.mark.parametrize("old", [False, True])
@pytest.mark.parametrize(
    "first", [DENIAL, "No sanctioned test covers it, and the server sent the file."]
)
def test_the_text_after_a_dropped_denial_keeps_its_author(old: bool, first: str) -> None:
    """The label stood in the dropped sentence, so the rest read as a text of soc-ai."""
    kept = FACT if first == DENIAL else f"The server sent the file. {FACT}"
    report = _report(f"{first} {FACT}", old=old, resolution={"resolved_via": "manual"})
    summary, model, _reason_text = _page_texts(report, _mark())
    assert summary.endswith(f"\n\n{MODEL_WROTE} {kept}")
    assert model is None


def test_the_reason_of_an_action_keeps_its_author_under_a_mark() -> None:
    action = {**ESCALATE, "rationale": f"{DENIAL} {REASON}"}
    report = _report(recommended_actions=[action])
    assert _page_texts(report, _mark())[2] == f"{MODEL_WROTE} {REASON}"
    assert _page_texts(report, None)[2] == f"{MODEL_WROTE} {DENIAL} {REASON}"


@pytest.mark.parametrize("lowered", [True, False])
def test_a_denied_authorization_is_no_open_question_under_a_mark(lowered: bool) -> None:
    """The page said "The reasoning says: No record shows ..." below "Authorized activity"."""
    gap = "A capture would settle the question."
    for text, left in ((f"{DENIAL} {gap}", gap), (f"{FACT} {DENIAL}", None), (DENIAL, None)):
        report = _report(text) if lowered else {"verdict": "needs_more_info", "summary": text}
        inv = _inv(report, None)
        assert open_question_gap(report, inv, [], _mark()) == left
        assert _gap_beside("", inv, [], _mark()) == left
        # NEGATIVE CONTROLS: no mark, and a mark that an analyst revoked.
        for mark in (None, _mark(holds=False)):
            assert open_question_gap(report, inv, [], mark) == DENIAL
            assert _gap_beside("", inv, [], mark) == DENIAL


UNKNOWN = "It is unknown whether the server ran the command."


@pytest.mark.parametrize(
    ("headline", "summary"),
    [
        (DENIAL, f"{FACT} {UNKNOWN}"),
        # The sentence of a denial on two lines.
        (f"{FACT} No record shows\nthat the scan was authorized.", UNKNOWN),
        (None, f"{FACT}\nNo record shows\nthat the scan was authorized. {UNKNOWN}"),
    ],
)
def test_a_denied_authorization_hides_no_gap_after_it(headline: str | None, summary: str) -> None:
    """The denial came first, and the page then stated no gap (review 3)."""
    report = {"verdict": "needs_more_info", "summary": summary}
    inv = _inv(report, headline)
    assert open_question_gap(report, inv, [], _mark()) == UNKNOWN
    assert _gap_beside("", inv, [], _mark()) == UNKNOWN
    # NEGATIVE CONTROLS: no mark, and a mark that an analyst revoked.
    for mark in (None, _mark(holds=False)):
        assert "authorized" in str(open_question_gap(report, inv, [], mark))


OWNER = "Who owns the source?"
ASKED = "Did an authorized account, and not a service, open the session?"


def test_the_stored_questions_state_no_denial_under_a_mark() -> None:
    """A question stays whole: it asks, and it states nothing."""
    stored = [f"{DENIAL} {OWNER}", DENIAL, ASKED, UNKNOWN]
    assert questions_for_mark(stored, _mark()) == [OWNER, ASKED, UNKNOWN]
    for mark in (None, _mark(holds=False)):
        assert questions_for_mark(stored, mark) == stored


@pytest.mark.parametrize(
    "gap",
    [
        "No record shows which authorized account opened the SSH session.",
        "No record shows which authorized account sent the traffic.",
        "The authorized_keys file of the host was not read.",
        "The authorized_keys file was not read after the scan.",
        "No record shows a login of an authorized user.",
        "The authorization record of Kerberos is missing: no log holds it.",
        "The authorization log of the server was not read.",
        "The Authorization header of the request is not in the capture.",
        "No record shows which authorized key opened the session.",
        "No record shows that an authorized user opened the session.",
        "No record shows that the session was opened by an authorized account.",
        "No authorized user logged in to the host at that time.",
        "The authorization ticket of Kerberos is not in the capture.",
    ],
)
def test_a_gap_about_an_account_or_a_key_stays_under_a_mark(gap: str) -> None:
    """The word "authorized" was enough to drop a real gap (review 4)."""
    assert questions_for_mark([DENIAL, gap], _mark()) == [gap]


def test_a_gap_about_an_account_in_the_text_stays_under_a_mark() -> None:
    """The page takes the gap from the text when the store holds no question."""
    gap = "No record shows which authorized account opened the SSH session."
    report = {"verdict": "needs_more_info", "summary": f"{FACT} {DENIAL} {gap}"}
    assert open_question_gap(report, _inv(report, None), [], _mark()) == gap


@pytest.mark.parametrize(
    "denial",
    [
        DENIAL,
        "No authorization is on file.",
        "No record of authorized testing covers this traffic.",
        "It is not known whether the owner authorized this.",
        "No record shows that an authorized user ran the scan.",
        "No authorization record covers the source.",
        "No authorized account is on file for this activity.",
        "The authorized_keys file is present, but no record shows that the scan was authorized.",
        "No sanctioned test covers the authorized account.",
        "There is no evidence of a penetration test.",
        # Review 1 of the closing: these came back below "Authorized activity".
        "No record shows which authorized test covers this traffic.",
        "No record shows which authorized scan this is.",
        "No record shows what authorized activity this is.",
        "No record shows whose authorized assessment covers the host.",
        "No record shows that an authorized user ran nmap.",
        "No record shows that an authorized user made these connections.",
        "No record shows that an authorized user launched the exploit.",
        "No record shows that an authorized account performed the enumeration.",
        "No authorized user performed this action.",
        # The same fault in other shapes.
        "No record shows which authorized user or test covers this.",
        "No record shows which authorized user activity this is.",
        "No log shows that an authorized user is responsible.",
        "No log shows that the requests were sent by an authorized user.",
        "No authorized user of the host executed the payload in that session.",
        "No record shows an authorized user running nmap in this session.",
        "No authorized user was identified.",
        "No authorized account is on file.",
        "No authorization ticket covers this change.",
        "No authorization log covers these connections.",
        "No authorization log confirms the approval.",
    ],
)
def test_a_denied_authorization_of_the_activity_still_goes(denial: str) -> None:
    """NEGATIVE CONTROL: the authorization holds, so no line can say that it is missing."""
    left = " ".join(questions_for_mark([denial, OWNER], _mark()))
    assert left in (OWNER, f"The authorized_keys file is present. {OWNER}")
    report = {"verdict": "needs_more_info", "summary": denial}
    assert open_question_gap(report, _inv(report, None), [], _mark()) is None


@pytest.mark.parametrize("state", ["none", "holds", "revoked"])
def test_the_page_and_the_row_of_needs_you_read_the_questions_under_the_mark(
    client: TestClient,  # noqa: F811
    state: str,
) -> None:
    async def seed() -> str:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        report = {
            "verdict": "needs_more_info",
            "summary": FACT,
            "open_questions": [f"{DENIAL} {OWNER}", DENIAL],
        }
        inv_id = await _seed(maker, report, rationale=FACT)
        if state == "none":
            return inv_id
        async with maker() as db:
            now = utcnow()
            record = AuthorizedActivity(
                label="scan of the owner",
                sources=[{"address": SRC}],
                target_address=DST,
                rule_class="test",
                rule_names=[RULE],
                starts_at=now - timedelta(days=1),
                expires_at=now + timedelta(days=1),
                created_by="ana",
                revoked_at=now if state == "revoked" else None,
            )
            db.add(record)
            await db.flush()
            inv = await db.get(Investigation, inv_id)
            assert inv is not None
            inv.authorization_id = record.id
            await db.commit()
        return inv_id

    inv_id = asyncio.run(seed())
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        page = client.get(f"/api/v1/investigations/{inv_id}").json()
    items = client.get("/api/v1/needs-you/items").json()["items"]
    why = next(i["why"] for i in items if i["id"] == inv_id)
    if state == "holds":
        assert page["openQuestions"] == [OWNER]
        assert len(page["openQuestionNotes"]) == 1
        assert why.endswith(f" Open question: {OWNER}")
    else:
        assert page["openQuestions"] == [f"{DENIAL} {OWNER}", DENIAL]
        assert why.endswith(f" The first of 2 open questions: {DENIAL} {OWNER}")
