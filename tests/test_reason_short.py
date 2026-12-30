"""The one-line reason of a list row (decision P-08).

The reason of the model has no length limit, and the console cuts no text. The
row states the first sentence of the reason, else of the summary: the first of the
two with at most 160 characters. When both are longer, the first sentence of the
reason stands whole. A template of at most 72 characters took its place before, and
it counted the citations: "The verdict cites 3 lookups."
"""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.api.webui import _timeline
from soc_ai.api.webui.reason_short import (
    MAX_CHARS,
    MissingEvidence,
    ReasonShort,
    activity_sentence,
    reason_short,
)
from soc_ai.demo.fixtures import load_fixtures

_LONG = "The host sent a request to an external address that no other host of the network contacts"


def test_a_short_first_sentence_is_the_reason() -> None:
    reason = f"web01 ran a web shell for the outside host. {_LONG}."
    assert reason_short(reason, verdict="true_positive") == ReasonShort(
        "web01 ran a web shell for the outside host."
    )


@pytest.mark.parametrize("length", [73, MAX_CHARS, MAX_CHARS + 1, 400])
def test_the_whole_first_sentence_stands_at_each_length(length: int) -> None:
    """With no other text, the sentence stands at each length. No text is cut."""
    sentence = f"The host {'a' * (length - 10)}."
    assert len(sentence) == length
    report = {"citations": ["4N6cTp8BwxVkvmc70vqu"], "impact": "attempted"}
    short = reason_short(f"{sentence} It is hostile.", verdict="true_positive", report=report)
    assert short == ReasonShort(sentence)


def test_the_first_sentence_stands_up_to_160_characters() -> None:
    """The number of decision P-08. The test names it and not the constant."""
    fired = "The rule X fired on ws-1."
    fits = f"The host {'a' * 150}."
    assert len(fits) == 160
    assert reason_short(f"{fits} It is hostile.", fallback=fired).text == fits
    longer = f"The host a{fits[9:]}"
    # The sentence of code does not replace a long sentence of the report.
    assert reason_short(f"{longer} It is hostile.", fallback=fired).text == longer
    both = {"summary": f"{longer[:-1]} too. It is hostile."}
    assert reason_short(f"{longer} It is hostile.", report=both, fallback=fired).text == longer
    # With no reason, the long summary stands whole too.
    assert reason_short("", report=both, fallback=fired).text == f"{longer[:-1]} too."
    # A shorter first sentence of the summary stands. A note of a person has no limit.
    told = {"summary": "ws-1 ran a web shell. It is hostile."}
    assert reason_short(longer, report=told, fallback=fired).text == "ws-1 ran a web shell."
    person = {"resolution": {"resolved_via": "manual"}}
    assert reason_short(longer, report=person, fallback=fired).text == longer


def test_a_sentence_with_no_stop_gets_one() -> None:
    assert reason_short("web01 ran a web shell").text == "web01 ran a web shell."


@pytest.mark.parametrize(
    "reason",
    [
        None,
        "",
        "The host sent a request to...",
        "The host sent a request to\u2026",
        "The host sent these requests:",
        "The host (seen by sensor A. Then",
        "Reopened.",
        "1. The host sent a request.",
    ],
)
def test_a_text_that_is_no_whole_sentence_gives_way(reason: str | None) -> None:
    report = {"citations": ["4N6cTp8BwxVkvmc70vqu"], "impact": "attempted"}
    told = report | {"summary": "ws-1 sent a login to J. Smith on ws-2. It is hostile."}
    fired = "The rule Example fired on ws-1."

    def text(stored: dict[str, Any], fallback: str | None = None) -> str:
        return reason_short(reason, verdict="true_positive", report=stored, fallback=fallback).text

    # The first sentence of the summary, the sentence of code, then the impact.
    assert text(told, fired) == "ws-1 sent a login to J. Smith on ws-2."
    assert text(report, fired) == fired
    assert text(report) == "The attack was attempted."


def test_the_summary_does_not_stand_in_for_the_reason_of_a_person() -> None:
    """The summary of the model can contradict the verdict of the analyst."""
    report = {
        "summary": "ws-1 sent an exploit to ws-2.",
        "resolution": {"resolved_via": "manual"},
    }
    short = reason_short("", verdict="false_positive", report=report, fallback="The rule X fired.")
    assert short.text == "The rule X fired."
    # The text of a person is a whole text, so its last stop ends it.
    note = "Verdict set by ana: a mail of Example Inc."
    assert reason_short(note, verdict="false_positive", report=report).text == note


def test_the_summary_with_no_reason_left_does_not_stand_in() -> None:
    from soc_ai.agent.narrative_grounding import NO_REASON_LEFT

    short = reason_short("", report={"summary": NO_REASON_LEFT}, fallback="The rule X fired.")
    assert short.text == "The rule X fired."


@pytest.mark.parametrize(
    ("columns", "text"),
    [
        (
            {"src_ip": "10.0.0.5", "dest_ip": "192.0.2.4"},
            "The rule ET Example fired on traffic from 10.0.0.5 to 192.0.2.4.",
        ),
        ({"host_name": "ws-1"}, "The rule ET Example fired on ws-1."),
        ({"src_ip": "10.0.0.5"}, "The rule ET Example fired on 10.0.0.5."),
        ({}, "The rule ET Example fired."),
        # A finding of a hunt has a title in the place of the rule.
        (
            {"kind": "hunt", "src_ip": "10.0.0.5", "dest_ip": "192.0.2.4"},
            "The hunt found activity from 10.0.0.5 to 192.0.2.4.",
        ),
        ({"kind": "hunt", "host_name": "ws-1"}, "The hunt found activity on ws-1."),
        # With no machine, the row names the title of the finding.
        (
            {"kind": "hunt", "rule_name": "Odd use: ws-1"},
            'The hunt reported the finding "Odd use: ws-1".',
        ),
        ({"kind": "hunt", "rule_name": None}, None),
        ({"rule_name": None, "src_ip": "10.0.0.5"}, None),
    ],
)
def test_the_activity_comes_from_the_columns(columns: dict[str, Any], text: str | None) -> None:
    assert activity_sentence(SimpleNamespace(**{"rule_name": "ET Example"} | columns)) == text


@pytest.mark.parametrize(
    ("columns", "text"),
    [
        ({"src_ip": "10.0.0.5", "dest_ip": "192.0.2.4"}, " on traffic from 10.0.0.5 to 192.0.2.4"),
        ({"host_name": "ws-1"}, " on ws-1"),
        ({}, ""),
    ],
)
def test_the_activity_of_a_long_rule_name_has_at_most_160_characters(
    columns: dict[str, Any], text: str
) -> None:
    """Line 1 of the row holds the rule name."""
    room = 160 - len(f"The rule  fired{text}.")
    fits = activity_sentence(SimpleNamespace(rule_name="r" * room, **columns))
    assert fits == f"The rule {'r' * room} fired{text}."
    longer = activity_sentence(SimpleNamespace(rule_name="r" * (room + 1), **columns))
    assert longer == f"An alert fired{text}."
    finding = SimpleNamespace(kind="hunt", rule_name="r" * 160)
    assert activity_sentence(finding) == "The hunt reported a finding."


@pytest.mark.parametrize(
    ("columns", "text"),
    [
        ({"src_ip": "10.0.0.5"}, "An alert fired on 10.0.0.5."),
        ({}, "An alert fired."),
        ({"kind": "hunt", "dest_ip": "10.0.0.5"}, "The hunt found activity on 10.0.0.5."),
        ({"kind": "hunt"}, "The hunt found activity on a host."),
    ],
)
def test_a_long_host_name_gives_way_to_the_address(columns: dict[str, Any], text: str) -> None:
    run = SimpleNamespace(**{"rule_name": "r" * 200, "host_name": "h" * 253} | columns)
    assert activity_sentence(run) == text


def test_a_lowered_verdict_names_the_activity() -> None:
    """The general sentence of a gate names no machine, so it is no reason alone."""
    from soc_ai.agent.gates import _NOT_SUPPORTED, verdict_change_from_audit

    entry = {
        "original_verdict": "true_positive",
        "capped_verdict": "needs_more_info",
        "confidence": 0.4,
        "floor": 0.5,
        "n_citations": 0,
    }
    change = verdict_change_from_audit({"verdict_floor_rewrite": entry})
    model = "ws-1 ran a web shell. It is hostile."
    fired = "The rule X fired on traffic from 10.0.0.5 to 192.0.2.4."
    # The shape of this release, and the shape of an older one.
    for report in (
        {"summary": f"{_NOT_SUPPORTED} It is low.", "model_summary": model},
        {"summary": model, "verdict_change": change},
    ):
        headline = _timeline.list_headline(report, rationale=None, summary=None, mark=None)
        assert headline == _NOT_SUPPORTED

        def short(
            fallback: str | None, *asked: str, text: str = headline, stored: Any = report
        ) -> ReasonShort:
            return reason_short(
                text, verdict="needs_more_info", report=stored, questions=asked, fallback=fallback
            )

        assert short(fired) == ReasonShort(
            "The rule X fired on traffic from 10.0.0.5 to 192.0.2.4, "
            "but the evidence does not settle the verdict."
        )
        # An open question still comes first. With no stored fact, the gate sentence stands.
        assert short(fired, "Did the login succeed?").label == "open"
        assert short(None).text == _NOT_SUPPORTED


_FIRED = "The rule X fired on traffic from 10.0.0.5 to 192.0.2.4."


@pytest.mark.parametrize(
    ("gate", "entry", "said"),
    [
        ("verdict_floor_rewrite", {"n_citations": 0}, "The evidence does not support"),
        ("decoy_benign_verdict_refused", {}, "The alert comes from a decoy."),
        (
            "no_baseline_verdict_refused",
            {"spec_id": "identity-4662"},
            "The catalog spec identity-4662 states",
        ),
    ],
)
@pytest.mark.parametrize("person", [False, True])
def test_the_sentence_of_a_gate_gives_way_to_the_activity(
    gate: str, entry: dict[str, Any], said: str, person: bool
) -> None:
    """A person who sets the verdict later with no reason left the sentence of the gate."""
    from soc_ai.agent.gates import report_text, verdict_change_from_audit

    pair = {"original_verdict": "true_positive", "capped_verdict": "needs_more_info"}
    change = verdict_change_from_audit({gate: pair | entry})
    report: dict[str, Any] = {
        "verdict": "needs_more_info",
        "verdict_change": change,
        **report_text("ws-1 ran a web shell.", change),
    }
    rationale = None
    if person:
        report["resolution"] = {"resolved_via": "manual", "resolved_by": "ana"}
        rationale = "Verdict set by ana."
    headline = _timeline.list_headline(
        report, rationale=rationale, summary=report["summary"], mark=None
    )
    assert said in headline
    verdict = "false_positive" if person else "needs_more_info"
    short = reason_short(headline, verdict=verdict, report=report, fallback=_FIRED)
    end = (
        ", and ana set the verdict with no reason."
        if person
        else ", but the evidence does not settle the verdict."
    )
    assert short == ReasonShort(_FIRED.removesuffix(".") + end)


@pytest.mark.parametrize(
    ("length", "end"),
    [
        (113, ", but the evidence does not settle the verdict."),
        (114, ", but the evidence settles no verdict."),
        (122, ", but the evidence settles no verdict."),
        (123, "."),
    ],
)
def test_the_reason_of_a_lowered_verdict_has_at_most_160_characters(length: int, end: str) -> None:
    from soc_ai.agent.gates import _NOT_SUPPORTED

    activity = f"The rule {'a' * (length - 23)} fired on ws-1"
    assert len(activity) == length
    short = reason_short(_NOT_SUPPORTED, verdict="needs_more_info", fallback=f"{activity}.")
    assert short.text == f"{activity}{end}"
    assert len(short.text) <= 160


def test_control_the_sentence_of_the_model_stands_before_a_verdict_with_no_reason() -> None:
    report = {"resolution": {"resolved_via": "manual"}}
    headline = "Before ana set the verdict, soc-ai wrote: ws-1 ran a web shell."
    assert reason_short(headline, report=report, fallback=_FIRED).text == headline
    silent = "ana set the verdict and gave no reason."
    assert reason_short(silent, report=report, fallback=_FIRED).text == (
        _FIRED.removesuffix(".") + ", and ana set the verdict with no reason."
    )


@pytest.mark.parametrize("length", [100, 161, 344])
def test_the_sentence_before_a_verdict_with_no_reason_stands_at_each_length(length: int) -> None:
    said = f"The host {'b' * (length - 10)}."
    assert len(said) == length
    report = {"resolution": {"resolved_via": "manual"}, "summary": f"{said} It is odd."}
    headline = _timeline.list_headline(
        report, rationale="Verdict set by ana.", summary=report["summary"], mark=None
    )
    short = reason_short(headline, verdict="true_positive", report=report, fallback=_FIRED)
    assert short.text == f"Before ana set the verdict, soc-ai wrote: {said}"


@pytest.mark.parametrize(
    ("length", "end"),
    [
        (115, ", and ana set the verdict with no reason."),
        (119, ", and ana set the verdict with no reason."),
        (120, ", and ana set the verdict."),
        (134, ", and ana set the verdict."),
        (135, "."),
    ],
)
@pytest.mark.parametrize("before", [True, False])
def test_the_activity_after_a_person_gave_no_reason_has_at_most_160_characters(
    length: int, end: str, before: bool
) -> None:
    """``before``: the sentence of a gate stood before the verdict of the person."""
    from soc_ai.agent.gates import _NOT_SUPPORTED

    activity = f"The rule {'a' * (length - 23)} fired on ws-1"
    assert len(activity) == length
    headline = "ana set the verdict and gave no reason."
    if before:
        headline = f"Before ana set the verdict, soc-ai wrote: {_NOT_SUPPORTED}"
    report = {"resolution": {"resolved_via": "manual"}, "summary": "The host is odd."}
    short = reason_short(headline, verdict="true_positive", report=report, fallback=f"{activity}.")
    assert short.text == f"{activity}{end}"
    assert len(short.text) <= 160


_LONG_FIRST = f"Internal host 10.0.0.5 opened a session to 192.0.2.40 {'and sent more ' * 10}today."


@pytest.mark.parametrize(
    "later",
    [
        "The verdict cites 3 records.",
        "The evidence does not settle the verdict.",
        "2026-12-28 17:49 UTC: the host sent data.",
        "The analyst should isolate the host.",
        "The session sent 12.5KB and received 8.2KB.",
    ],
)
def test_no_later_sentence_of_the_report_is_the_reason(later: str) -> None:
    """No pattern on the first words can tell a fact from a word about the verdict."""
    assert len(_LONG_FIRST) == 200
    text = f"{_LONG_FIRST} {later} The host is new."
    for reason, report in (
        (text, {"summary": text}),
        (_LONG_FIRST, {"summary": text}),
        ("", {"summary": text}),
        (text, {}),
        (text, {"summary": text, "verdict_change": {"reason": "No evidence."}}),
    ):
        short = reason_short(reason, verdict="true_positive", report=report, fallback=_FIRED)
        assert short == ReasonShort(_LONG_FIRST)


def test_the_long_emotet_reason_of_the_demo_data_stands_whole() -> None:
    (run,) = [
        r
        for r in load_fixtures()["investigations"]
        if (r.get("report") or {}).get("summary", "").count("320-second HTTPS session")
    ]
    report = run["report"]
    headline = _timeline.list_headline(report, rationale=None, summary=report["summary"], mark=None)
    short = reason_short(
        headline,
        verdict="true_positive",
        report=report,
        fallback=activity_sentence(SimpleNamespace(**run)),
    )
    assert len(short.text) > 160
    assert report["summary"].startswith(short.text)


def test_the_evidence_that_a_gate_found_missing_is_no_open_question() -> None:
    missing = "A blocklist or MISP entry that matches an indicator."
    report = {"verdict_change": {"missing": [missing], "reason": "No evidence."}}
    reason = "ws-1 asked ws-2 for a page. It is odd."
    asked = "Did the login succeed?"

    def short(*questions: str, stored: dict[str, Any] = report) -> ReasonShort:
        return reason_short(
            reason, verdict="needs_more_info", report=stored, questions=questions, fallback=_FIRED
        )

    assert short(missing) == ReasonShort("ws-1 asked ws-2 for a page.")
    assert short(missing, asked, "Who started it?") == ReasonShort(asked, "open")
    # The report of an older release holds no change: the reader of the gate events marks it.
    assert short(MissingEvidence(missing), stored={}) == ReasonShort("ws-1 asked ws-2 for a page.")


@pytest.mark.parametrize(
    "reason",
    [
        "The login came from J. Smith on ws-1.",
        "The user of ws-1 last logged on on Jan. 5 before the alert.",
        "The host is St. Louis branch server ws-1.",
        "The analysis says 'the host is safe. It is not' in one line.",
        "The analysis says 'the hosts' data is safe. It is not' here.",
        "The analysis says \u2018the host is safe. It is not\u2019 here.",
        'The analysis says "the host is safe. It is not" in one line.',
        "The host (seen by sensor 4. Then by 5) sent a request.",
        "The account belongs to Dr. Smith.",
        "The account belongs to Mr. Smith.",
        "The account belongs to Lt. Smith.",
        "The account belongs to Prof. Smith.",
        "The account belongs to Ph.D. Smith.",
        "The mail names Example Corp. Ltd. Services as its sender.",
        "The office is on Main Blvd. North.",
        "The text is in Vol. 2 of the guide.",
        "The host runs Ver. 2 of the agent.",
        "The host runs ver. 2 of the agent.",
        "The scan came from the U.S. East region.",
        "The mail came from Yahoo! Mail on ws-1.",
        "The checks were: 1. The name. 2. The address.",
    ],
)
def test_a_stop_that_ends_no_sentence_cuts_no_text(reason: str) -> None:
    assert reason_short(reason).text == reason
    # In doubt, the text goes on to the next stop. No part of it stands alone.
    assert reason_short(f"{reason} {_LONG}.").text in (reason, f"{reason} {_LONG}.")
    longer = f"{reason[:-1]} and {_LONG[0].lower()}{_LONG[1:]}."
    assert reason_short(f"{longer} It is safe.").text == longer


@pytest.mark.parametrize(
    "headline",
    [
        "The login came from J",
        "The user of ws-1 last logged on on Jan",
        "The host uses an update mirror, e.g",
        "The analysis says 'the host is safe",
        "The checks were: 1",
    ],
)
def test_a_stored_headline_that_was_split_too_early_gives_way(headline: str) -> None:
    """An older release split the headline at each full stop and space."""
    summary = f"{headline}. Smith on ws-1' of a team. It is safe."
    for text in (headline, f"{headline}."):
        short = reason_short(text, report={"summary": summary}, fallback="The rule X fired.")
        assert short.text not in (headline, f"{headline}.")
        assert short.text in (summary, summary.removesuffix(" It is safe."), "The rule X fired.")


@pytest.mark.parametrize(
    "first",
    [
        "The user's host didn't answer ws-1.",
        "The rule 'web shell' fired on ws-1.",
        "The host sent its data to 192.0.2.10.",
        "The host asked for www.example.com.",
        "Did the login of J. Smith succeed?",
        "The query came from the design Macs.",
        "The scanner of the network is known!",
    ],
)
def test_a_sentence_that_surely_ends_stands_alone(first: str) -> None:
    """NEGATIVE CONTROL: the check of the stop does not join two sentences."""
    assert reason_short(f"{first} It is safe.").text == first
    # The name of a machine starts a sentence in lower case.
    assert reason_short(f"{first} ws-fin-02 is safe.").text == first


@pytest.mark.parametrize("impact", ["succeeded", "attempted", "unknown", "none", None])
@pytest.mark.parametrize("verdict", ["true_positive", "false_positive", "needs_more_info"])
def test_no_reason_counts_the_citations(verdict: str, impact: str | None) -> None:
    for citations in ([], ["alert.rule_name"], ["tool t_enrich_ip:internal=true"], ["a" * 20]):
        report = {"impact": impact, "citations": citations}
        short = reason_short(None, verdict=verdict, report=report)
        assert "cite" not in short.text and "record" not in short.text
        assert short.text.endswith(".")


def test_a_short_open_question_is_the_open_line() -> None:
    asked = ["Did the login succeed? No record shows it.", "Who started it?"]
    short = reason_short("The login page answered.", verdict="needs_more_info", questions=asked)
    assert short == ReasonShort("Did the login succeed? No record shows it.", "open")
    # NEGATIVE CONTROL: a true positive states its reason, not its open question.
    assert reason_short(
        "The login page answered.", verdict="true_positive", questions=asked
    ) == ReasonShort("The login page answered.")


def test_an_open_question_stands_up_to_the_limit() -> None:
    # The test names the number and not the constant.
    fits = f"Did {'a' * 147} succeed?"
    assert len(fits) == 160
    reason = "The login page answered."
    short = reason_short(reason, verdict="needs_more_info", questions=[fits, "Who started it?"])
    assert short == ReasonShort(fits, "open")
    longer = [f"Did a{fits[4:]}", "Who started it?"]
    assert reason_short(reason, verdict="needs_more_info", questions=longer) == ReasonShort(reason)
    # With no reason, the whole question stands.
    assert reason_short(None, verdict="needs_more_info", questions=longer) == ReasonShort(
        longer[0], "open"
    )


def test_the_fallback_stands_for_an_item_with_no_reason() -> None:
    assert reason_short("", fallback="Stage reached: Access.").text == "Stage reached: Access."
    # Code writes this text, so a name with an abbreviation is whole.
    assert reason_short(None, fallback="Mail of Example Inc.").text == "Mail of Example Inc."


# The words of a sentence about the work of soc-ai. It states no fact of the activity.
_OF_THE_WORK = re.compile(
    r"\breplay|\bverdict cites\b|settle the verdict|\bhunt (?:read|of the lead)|\bdecision\b"
    r"|^\d{4}-\d{2}-\d{2}"
)


def test_each_false_positive_reason_that_the_story_writes_names_its_machine() -> None:
    """ "A known backup client of the workstations." did not say which one (P-08)."""
    seen = 0
    for run in load_fixtures()["investigations"]:
        actions = (run.get("report") or {}).get("recommended_actions") or []
        said = str(actions[0].get("rationale") or "") if actions else ""
        # A recording of a real model keeps its own words. Its headline names the machine.
        if run["verdict"] != "false_positive" or not said or run.get("rationale"):
            continue
        address = run["src_ip"]
        assert address in said or re.search(r"\b[a-z]+(?:-[a-z]+)*-?\d\d\b", said), (
            run["id"],
            said,
        )
        assert len(reason_short(said).text) <= 160
        seen += 1
    assert seen >= 8


def test_each_stored_reason_of_the_demo_states_a_fact_of_the_activity() -> None:
    demo = load_fixtures()
    stored = [
        *demo["investigations"],
        *({"status": "complete"} | replay["investigation"] for replay in demo["replays"]),
    ]
    seen = replays = 0
    for run in stored:
        if run.get("status") != "complete":
            continue
        report = run.get("report") or {}
        # A row can show each of these texts: the recorder takes the reason of the
        # first action as the headline of a new investigation.
        actions = report.get("recommended_actions") or []
        texts = [run.get("rationale"), run.get("summary"), report.get("summary")]
        texts += [action.get("rationale") for action in actions[:1]]
        for text in filter(None, texts):
            said = reason_short(text, verdict=run.get("verdict"), report=report).text
            assert not _OF_THE_WORK.search(said), (run["id"], said)
        replays += run.get("started_by") == "backtest"
        events = [
            SimpleNamespace(kind=e.get("kind"), payload=e.get("payload"))
            for e in run.get("events") or []
        ]
        headline = _timeline.list_headline(
            report, rationale=run.get("rationale"), summary=run.get("summary"), mark=None
        )
        questions = _timeline._open_questions_out(report, events)
        short = reason_short(
            headline, verdict=run.get("verdict"), report=report, questions=questions
        )
        assert short.text[-1] in ".?!", short
        assert ".." not in short.text and "\u2026" not in short.text, short
        # The text is a whole sentence of the source, and no sentence of code.
        flat = " ".join(" ".join([headline, *questions]).split())
        assert short.text.rstrip(".") in flat, short
        assert " cites " not in short.text, short
        assert (short.label == "open") <= (run.get("verdict") == "needs_more_info"), short
        seen += 1
    assert seen > 40 and replays >= 10
