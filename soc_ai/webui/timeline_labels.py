"""Human-readable labels for the investigation activity timeline.

Deterministic mapping from an investigation event (kind + payload) to a short
title an operator can read at a glance; the raw JSON stays available behind a
per-row expander. No LLM — labels must be instant and never hallucinate. JSON is
fine for the record (the ``detail`` field), NEVER for the title: humans don't
read JSON, machines do. A title is never cut; a builder keeps it short, and
the raw record stays in the expander.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from soc_ai.agent.evidence import is_refused_call

# What each tool "checks", for "Checking X" / "Checked X" phrasing. Keys are
# bare tool names (any leading ``t_`` is stripped first). Cover every registered
# tool (soc_ai.tools) so the _humanize fallthrough is rare.
_TOOL_NOUN: dict[str, str] = {
    "get_alert_context": "alert context",
    "query_events": "events",
    "query_events_oql": "events",
    "query_zeek_logs": "Zeek logs",
    "query_cases": "past cases",
    "query_detections": "detection rules",
    "get_playbooks": "playbooks",
    "lookup_runbook": "the runbook",
    "enrich_domain": "domain reputation",
    "enrich_hash": "file-hash reputation",
    "get_pcap": "packet capture",
    "web_search": "the web",
    "crawl_page": "the web page",
    "host_summary": "host summary",
    "rule_prevalence": "rule prevalence",
    "greynoise": "GreyNoise",
    "shodan_internetdb": "Shodan InternetDB",
    "shodan_host": "Shodan host details",
    "cve_lookup": "CVE details",
    "describe_dataset": "dataset fields",
    "field_values": "field values",
    "get_event_raw": "the raw event",
    "ack_alert": "alert acknowledgement",
    "escalate_to_case": "case escalation",
    "add_case_comment": "case comment",
}

# The tools whose console label (frontend/src/lib/toolLabels.ts) already names a check,
# so "Checking" and "Checked" stay out of their titles.
_CHECK_LABEL: dict[str, str] = {
    "enrich_ip": "Address look-up",
    "prevalence": "Prevalence check",
    "suggest_rule_tuning": "Rule tuning check",
}

# Write tools read badly as "Checking case escalation" — give them real verbs.
# bare name → (in-progress title, completed title)
_WRITE_TOOL_PHRASES: dict[str, tuple[str, str]] = {
    "ack_alert": (
        "Acknowledging the alert in Security Onion",
        "Alert acknowledged in Security Onion",
    ),
    "escalate_to_case": (
        "Escalating to a Security Onion case",
        "Escalated to a Security Onion case",
    ),
    "add_case_comment": ("Adding a case comment", "Case comment added"),
}

_ICON: dict[str, str] = {
    "session_start": "▶",
    "session_end": "🏁",
    "enriched_alert_context": "📎",
    "alert_context": "📎",
    "classification": "🏷",
    "investigation_loop_entered": "🔎",
    "swarm_agent_started": "🔎",
    "swarm_agent_finished": "📝",
    "tool_call": "🔧",
    "tool_result": "📥",
    "targeted_dispatch": "🎯",
    "targeted_tool_result": "📥",
    "model_response": "🧠",
    "decision_template_match": "🧩",
    "prior_outcomes": "📚",
    "chat_memory": "💬",
    "session_prior": "🔗",
    "earlier_verdicts": "📚",
    "analyst_verdict": "👤",
    "session_verdict_conflict": "⚖️",
    "template_grounds_adopted": "🧩",
    "investigator_evidence_carried": "📝",
    "citation_validation": "✅",
    "citation_cap": "📉",
    "confidence_floor_raise": "📈",
    "evidence_gate_pivot_exemption": "✅",
    "coverage_cap": "📉",
    "template_ceiling": "📐",
    "rubric_derivation": "📐",
    "verdict_floor_rewrite": "📉",
    "evidence_gate_downgrade": "📉",
    "ungrounded_host_anchored_tp_downgrade": "📉",
    "malware_rule_name_ungrounded_downgrade": "📉",
    "decisive_value_support_cap": "📉",
    "unsupported_decisive_value_downgrade": "📉",
    "impact_evidence_downgrade": "📉",
    "machine_name_grounding": "📝",
    "machine_name_downgrade": "📉",
    "icmp_solicited_downgrade": "📉",
    "fast_path_escalation": "⚡",
    "fast_path_evidence_guard": "⚡",
    "fast_path_verdict_cap": "⚡",
    "self_consistency_vote": "🗳",
    "recommended_actions_blocked": "🚫",
    "retask": "🎯",
    "retask_skipped_no_closeable_gap": "·",
    "token_limit_retry": "↻",
    "oracle_escalation": "🔮",
    "oracle_adjudication": "🔮",
    "oracle_adjudication_failed": "🔮",
    "oracle_skipped": "🔮",
    "oracle_retry_dropped": "🔮",
    "investigation_transcript": "📝",
    "auto_ack": "☑",
    "inherited_ack": "☑",
    "inherited_ack_hold": "☑",
    "triage_report": "📋",
    "approval_request": "⏸",
    "approval_required": "⏸",
    "approval_decision": "⏯",
    "done": "🏁",
    "error": "✗",
    "usage": "·",
    "llm_request": "·",
    "llm_response": "·",
}

# Bookkeeping rows the analyst rarely needs — rendered dim.
_DIM_KINDS = frozenset({"usage", "model_response", "llm_request", "llm_response"})

_ACRONYMS = {
    "asn": "ASN",
    "sni": "SNI",
    "c2": "C2",
    "dns": "DNS",
    "ssl": "SSL",
    "http": "HTTP",
    "tls": "TLS",
    "ip": "IP",
    "smb": "SMB",
    "rdp": "RDP",
    "url": "URL",
    "icmp": "ICMP",
    "oql": "OQL",
    "cve": "CVE",
}


def _strip_t(name: str) -> str:
    return name[2:] if name.startswith("t_") else name


def _humanize(token: str | None) -> str:
    if not token:  # None or "" — e.g. a decision_template_match with no match
        return ""
    parts = token.replace("-", "_").split("_")
    return " ".join(_ACRONYMS.get(p.lower(), p) for p in parts if p)


def _tool_noun(name: str) -> str:
    bare = _strip_t(name)
    if bare in _CHECK_LABEL:
        label = _CHECK_LABEL[bare]
        return label[0].lower() + label[1:]
    return _TOOL_NOUN.get(bare, _humanize(bare))


def _tool_label(name: str) -> str:
    """A display label for the tool, for '<Label>: skipped' / '<Label> failed'."""
    noun = _tool_noun(name) or "tool"
    noun = noun.removeprefix("the ")
    return noun if noun[:1].isupper() else noun[:1].upper() + noun[1:]


def _phrase(v: Any) -> str:
    """Coerce ANY value to a single-line, human phrase — never JSON.

    The phrase is whole. A cut with an ellipsis hid the rest of the text, so
    the owner banned it (2026-10-07). The console wraps a long title.

    Dicts pick their most message-like field; lists pick their first element;
    strings are whitespace-collapsed (tracebacks become one line) and stripped
    of braces so machine payloads can never leak into a title.
    """
    if v is None:
        return ""
    if isinstance(v, str):
        return " ".join(v.replace("{", " ").replace("}", " ").split())
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, int | float):
        return str(v)
    if isinstance(v, dict):
        for key in ("message", "error", "reason", "detail", "summary", "hint"):
            if v.get(key):
                return _phrase(v[key])
        for val in v.values():
            if isinstance(val, str | int | float) and not isinstance(val, bool) and val != "":
                return _phrase(val)
        return "see details"
    if isinstance(v, list):
        return _phrase(v[0]) if v else ""
    return _phrase(str(v))


def _call_hint(args: Any) -> str:
    """A short parenthetical describing the key tool arg(s)."""
    if not isinstance(args, dict):
        return ""
    for key in ("log_types", "oql", "query", "domain", "url", "hash", "ip", "sni"):
        val = args.get(key)
        if val:
            if isinstance(val, list):
                val = ", ".join(str(x) for x in val)
            return f" ({_phrase(val)})"
    return ""


def _skip_reason(result: Any) -> str | None:
    """Why an online tool was skipped (opt-in egress off / no key), else None.

    Matches the clean not-available dicts from soc_ai.tools.online — these are
    deliberate zero-egress defaults, NOT errors, and must render as neutral,
    dim rows rather than config lectures or failures.
    """
    if isinstance(result, str) and "enrichment is off" in result:
        return "online enrichment off"
    if not isinstance(result, dict) or result.get("available") is not False:
        return None
    reason = str(result.get("reason") or "")
    if reason == "online_enrichment_disabled":
        return "online enrichment off"
    if reason == "not_configured":
        return "not configured"
    return _humanize(reason) or "unavailable"


def is_tool_error(result: Any) -> bool:
    """Whether a stored tool result is the error record of a tool.

    ``t_get_event_raw`` returns the fields of a grid document at the top level,
    so a document with its own field ``error`` read as a failed call. Each
    document holds ``@timestamp``, and no error record does. A tool that is
    off (``available`` false) is a skip.
    """
    return (
        isinstance(result, dict)
        and bool(result.get("error"))
        and "@timestamp" not in result
        and result.get("available") is not False
    )


def _error_phrase(result: Any) -> str | None:
    """A short failure phrase if the tool result is an actual error, else None."""
    if isinstance(result, dict):
        if is_tool_error(result):
            return _phrase(result["error"])
        if result.get("success") is False:
            return _phrase(result.get("message") or result.get("reason")) or "unsuccessful"
    return None


# Display units for count-ish result keys ("699 events", "0 matches", …).
_COUNT_LABELS = {
    "packets": "packets",
    "total": "matches",
    "count": "results",
    "result_count": "results",
    "hits": "hits",
    "event_count": "events",
}


def _result_hint(result: Any) -> str:
    """A short suffix summarising a tool result. NEVER raw JSON — unknown dicts
    contribute at most a couple of scalar fields, or nothing at all (the title
    stands alone; the full payload lives in the expander)."""
    if isinstance(result, dict):
        # host_summary: {ip, observations, event_count, …}
        if "observations" in result and result.get("ip"):
            ip = result["ip"]
            if not result.get("observations"):
                return f" · {ip}: no observations"
            n = result.get("event_count")
            return f" · {ip}: {n} events" if isinstance(n, int) else f" · {ip}"
        for key, unit in _COUNT_LABELS.items():
            v = result.get(key)
            if isinstance(v, int) and not isinstance(v, bool):
                return f" · {v} {unit}"
        for key in ("classification", "sni", "summary", "verdict", "status", "note"):
            v = result.get(key)
            if isinstance(v, str) and v:
                return f" · {_phrase(v)}"
        if is_tool_error(result):
            return f" · failed: {_phrase(result['error'])}"
        # Unknown dict: surface up to two scalar fields, verbatim.
        bits: list[str] = []
        for k, v in result.items():
            if isinstance(v, bool) or k in ("available", "reason", "hint"):
                continue
            if isinstance(v, int | float):
                bits.append(f"{_humanize(k)} {v}")
            elif isinstance(v, str) and 0 < len(v) <= 40 and "{" not in v:
                bits.append(f"{_humanize(k)} {_phrase(v)}")
            if len(bits) == 2:
                break
        return f" · {', '.join(bits)}" if bits else ""
    if isinstance(result, list):
        return (
            " · no results"
            if not result
            else f" · {len(result)} result{'' if len(result) == 1 else 's'}"
        )
    if isinstance(result, str) and result:
        return f" · {_phrase(result)}"
    return ""


# --------------------------------------------------------------------------
# Per-kind title builders
# --------------------------------------------------------------------------


def _tool_call_title(p: dict[str, Any]) -> str:
    name = str(p.get("tool_name") or p.get("name") or "tool")
    bare = _strip_t(name)
    if bare == "final_result":  # pydantic-ai structured-output "tool"
        return "Synthesizing verdict"
    if bare in _WRITE_TOOL_PHRASES:
        return _WRITE_TOOL_PHRASES[bare][0]
    if bare in _CHECK_LABEL:
        return f"{_CHECK_LABEL[bare]}{_call_hint(p.get('args'))}"
    return f"Checking {_tool_noun(name)}{_call_hint(p.get('args'))}"


def _tool_result_title(p: dict[str, Any]) -> str:
    name = str(p.get("tool_name") or p.get("name") or "tool")
    bare = _strip_t(name)
    result = p.get("result")
    if bare == "final_result":
        return "Verdict synthesized"
    skip = _skip_reason(result)
    if skip is not None:  # neutral, not an error: "GreyNoise: skipped (…)"
        return f"{_tool_label(name)}: skipped, {skip}"
    if is_refused_call(result):
        return f"{_tool_label(name)}: refused"
    err = _error_phrase(result)
    if err is not None:
        return f"{_tool_label(name)} failed: {err}"
    if bare in _WRITE_TOOL_PHRASES:
        return _WRITE_TOOL_PHRASES[bare][1]
    if bare in _CHECK_LABEL:
        return f"{_CHECK_LABEL[bare]}{_result_hint(result)}"
    return f"Checked {_tool_noun(name)}{_result_hint(result)}"


def _t_classification(p: dict[str, Any]) -> str:
    cls = _humanize(p.get("alert_class"))
    return f"Classified alert: {cls}" if cls else "Alert classified"


def _t_targeted_dispatch(p: dict[str, Any]) -> str:
    q = p.get("question")
    if q:
        return f"Follow-up check: {_phrase(q)}"
    tool = p.get("tool_name")
    if tool:
        return f"Follow-up check via {_tool_noun(str(tool))}"
    return "Follow-up check dispatched"


def _t_targeted_tool_result(p: dict[str, Any]) -> str:
    base = _tool_result_title(p)
    return f"Follow-up: {base[:1].lower()}{base[1:]}" if base else "Follow-up result"


def _t_retask(p: dict[str, Any]) -> str:
    q = p.get("gap_question")
    return (
        f"Re-tasked: {_phrase(q)}" if q else "soc-ai started another check to close an evidence gap"
    )


def _t_template_match(p: dict[str, Any]) -> str:
    # D2. A decision template matches an alert RULE class and a hunt has none,
    # so the step is skipped rather than unmatched. "No pattern matched" read
    # as a search that came back empty.
    if p.get("skipped") == "hunt_subject":
        return "Templates do not run on a hunt subject"
    tid = p.get("template_id")
    return f"Matched pattern: {_humanize(tid)}" if tid else "No decision-template match"


def _count(n: int, noun: str) -> str:
    """``1 finding`` / ``4 findings``. One plural rule for the titles below."""
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _t_alert_context(p: dict[str, Any]) -> str:
    """What the prefetch step loaded.

    D2. On a hunt subject it loaded the hunt: its findings and every event
    they cite. The step kept the alert words over that, and the page reading
    "Subject: hunt" said "Loaded alert context + enrichments" one row below.
    """
    if p.get("subject") != "hunt":
        return "soc-ai loaded the alert and its enrichments"
    findings = p.get("subject_findings")
    documents = p.get("subject_documents")
    return (
        f"Loaded the hunt subject: "
        f"{_count(int(findings) if isinstance(findings, int) else 0, 'finding')}, "
        f"{_count(len(documents) if isinstance(documents, list) else 0, 'event')}"
    )


def _t_prior_outcomes(p: dict[str, Any]) -> str:
    """E4.2 memory recall — count plus a compact verdict tally, never JSON."""
    n = p.get("count")
    base = (
        f"Recalled {n} prior outcome(s) for similar alerts"
        if isinstance(n, int)
        else "Recalled prior outcomes for similar alerts"
    )
    items = p.get("items")
    if isinstance(items, list) and items:
        tally: dict[str, int] = {}
        for it in items:
            v = _humanize(it.get("verdict")) if isinstance(it, dict) else ""
            if v:
                tally[v] = tally.get(v, 0) + 1
        if tally:
            chips = ", ".join(
                f"{c}x {v}" for v, c in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))
            )
            return f"{base}: {chips}"
    return base


def _t_earlier_verdicts(p: dict[str, Any]) -> str:
    """The earlier verdicts on this rule and pair: a count for each verdict."""
    n = p.get("count")
    base = (
        f"Read {n} earlier verdicts on this rule and pair"
        if isinstance(n, int) and n != 1
        else "Read 1 earlier verdict on this rule and pair"
        if n == 1
        else "Read the earlier verdicts on this rule and pair"
    )
    counts = p.get("counts")
    if isinstance(counts, dict) and counts:
        chips = ", ".join(
            f"{c}x {_humanize(str(v))}"
            for v, c in sorted(counts.items(), key=lambda kv: (-int(kv[1] or 0), str(kv[0])))
            if isinstance(c, int) and c > 0
        )
        if chips:
            return f"{base}: {chips}"
    return base


def _t_session_prior(p: dict[str, Any]) -> str:
    """The same conversation, already read. Names the ids, never tallies them.

    A prior outcome is a resemblance and a count of them is enough. This is the
    same session, and the analyst's next move is to open the other
    investigation, so the row has to carry its id.
    """
    items = p.get("items")
    ids = (
        [
            f"{_humanize(it.get('verdict'))} ({it.get('id')})"
            for it in items
            if isinstance(it, dict) and it.get("id")
        ]
        if isinstance(items, list)
        else []
    )
    if not ids:
        return "Another alert on this connection has a verdict"
    return f"Another alert on this connection has a verdict: {', '.join(ids)}"


def _t_analyst_verdict(p: dict[str, Any]) -> str:
    """An analyst set this alert's verdict on an earlier run (R2-D1)."""
    verdict = _humanize(p.get("verdict")) or "a verdict"
    return f"Read the analyst verdict on this alert: {verdict.lower()}"


def _t_session_verdict_conflict(p: dict[str, Any]) -> str:
    """A false positive refused because a true positive holds the same session."""
    prior = p.get("prior_investigation_id") or "an earlier investigation"
    return f"Held at needs more info: {prior} already reached true positive on this connection"


def _t_chat_memory(p: dict[str, Any]) -> str:
    """Chat-transcript memory recall — count plus a compact source tally.

    Mirrors :func:`_t_prior_outcomes`; the "(context only)" suffix keeps the
    operator's hard rule visible right in the timeline row: nothing recalled
    from a chat can ground the verdict.
    """
    n = p.get("count")
    base = (
        f"Recalled {n} past discussion excerpt(s)"
        if isinstance(n, int)
        else "Recalled past discussion excerpts"
    )
    items = p.get("items")
    if isinstance(items, list) and items:
        tally: dict[str, int] = {}
        for it in items:
            s = _humanize(it.get("source")) if isinstance(it, dict) else ""
            if s:
                tally[s] = tally.get(s, 0) + 1
        if tally:
            chips = ", ".join(
                f"{c}x {s}" for s, c in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))
            )
            return f"{base}: {chips}. Context only."
    return f"{base}. Context only."


def distinct_citation_check(p: dict[str, Any]) -> dict[str, Any]:
    """The payload of a citation check with each distinct citation counted once.

    The check counts a citation each time that the report repeats it. The page
    lists it once, so the step said "2 not found" on a page that
    named 1 unresolved citation (final review F9). A payload with no list, or
    with no repeat, returns as it is.
    """
    per = p.get("per_citation")
    if not isinstance(per, list):
        return p
    by_text: dict[str, dict[str, Any]] = {}
    listed = 0
    for item in per:
        if isinstance(item, dict) and item.get("citation"):
            listed += 1
            by_text[str(item["citation"])] = item
    if len(by_text) == listed or not by_text:
        return p
    valid = sum(1 for item in by_text.values() if item.get("resolved"))
    counts = {**(p.get("counts") or {}), "valid": valid, "unresolved": len(by_text) - valid}
    return {
        **p,
        "counts": counts,
        "total": len(by_text),
        "coverage_ratio": valid / len(by_text),
        "per_citation": list(by_text.values()),
    }


def _t_citation_validation(p: dict[str, Any]) -> str:
    p = distinct_citation_check(p)
    if p.get("vacuous") or p.get("total") == 0:
        return "No evidence citations were offered"
    counts = p.get("counts") or {}
    valid = counts.get("valid")
    unresolved = counts.get("unresolved")
    # The title states the citations that the check did not find beside the
    # others. "15 valid" read as all valid when 2 of 17 were missing (B1). The
    # words are those of the cited evidence on the page.
    missed = ""
    if isinstance(unresolved, int) and unresolved > 0:
        missed = f", {unresolved} not found"
    if valid is None:
        return "Validated evidence citations"
    return f"Validated evidence citations: {valid} in the evidence{missed}"


def _t_template_grounds_adopted(p: dict[str, Any]) -> str:
    n = len(p.get("citations") or [])
    return (
        f"Recorded the {p.get('template_id') or 'template'} template's own grounds "
        f"as the citations ({n})"
    )


def _t_investigator_evidence_carried(p: dict[str, Any]) -> str:
    n = p.get("count")
    if not isinstance(n, int) or n <= 0:
        n = len(p.get("citations") or [])
    noun = "finding" if n == 1 else "findings"
    return f"Recorded the investigation's own {n} {noun} as the citations"


def confidence_text(value: Any) -> str:
    """A confidence as the page prints it, with two decimals.

    A gate multiplies the confidence, and 0.92 * 0.9 is 0.8280000000000001. The
    stored number stays whole, because the thresholds read it (panel 1.6.2, L3).
    """
    if isinstance(value, int | float) and not isinstance(value, bool):
        return f"{value:.2f}"
    return str(value)


def _t_citation_cap(p: dict[str, Any]) -> str:
    return (
        "Adjusted confidence for citation coverage "
        f"({confidence_text(p.get('original_confidence'))}"
        f"→{confidence_text(p.get('capped_confidence'))})"
    )


def _t_confidence_floor_raise(p: dict[str, Any]) -> str:
    ground = _humanize(p.get("grounded_by") or "decisive evidence")
    return (
        f"Raised confidence to the escalation floor. {ground} grounds it "
        f"({confidence_text(p.get('original_confidence'))}"
        f"→{confidence_text(p.get('floored_confidence'))})"
    )


def _t_template_ceiling(p: dict[str, Any]) -> str:
    return f"Capped confidence to pattern ceiling ({confidence_text(p.get('template_confidence'))})"


def _t_coverage_cap(p: dict[str, Any]) -> str:
    o, c = p.get("original_confidence"), p.get("capped_confidence")
    span = (
        f" ({confidence_text(o)}→{confidence_text(c)})" if o is not None and c is not None else ""
    )
    return f"Confidence capped{span}: evidence coverage incomplete"


def _t_verdict_floor(p: dict[str, Any]) -> str:
    cv = _humanize(p.get("capped_verdict"))
    if cv:
        return f"Verdict adjusted to {cv}: confidence below evidence floor"
    return "Verdict adjusted: confidence below evidence floor"


def _t_fast_path_guard(p: dict[str, Any]) -> str:
    cv = _humanize(p.get("capped_verdict"))
    if cv:
        return f"Fast-path verdict held at {cv}: needs corroborating evidence"
    return "Fast-path verdict held: needs corroborating evidence"


def _t_fast_path_cap(p: dict[str, Any]) -> str:
    cv = _humanize(p.get("capped_verdict"))
    return f"Fast-path verdict capped at {cv}" if cv else "Fast-path verdict capped"


def _t_vote(p: dict[str, Any]) -> str:
    chosen = _humanize(p.get("chosen_verdict"))
    samples = p.get("samples")
    if isinstance(samples, list):
        n: int | None = len(samples)
    elif isinstance(samples, int):
        n = samples
    else:
        n = None
    suffix = f" ({n} samples)" if n else ""
    return f"Verdict vote: {chosen}{suffix}" if chosen else f"Verdict consistency vote{suffix}"


def _t_actions_blocked(p: dict[str, Any]) -> str:
    n = p.get("blocked_count")
    if p.get("reason") == "no_case_for_comment":
        # A new run opened no case, and the execute route refuses a comment
        # with no case (soc_ai.triage_models.drop_case_comments_without_a_case).
        count = n if isinstance(n, int) else 1
        noun = "action" if count == 1 else "actions"
        return f"Removed {count} case comment {noun}. This investigation opened no case"
    if isinstance(n, int):
        return f"Withheld {n} recommended action(s): confidence below floor"
    return "Recommended actions withheld: confidence below floor"


def _t_oracle_adjudication(p: dict[str, Any]) -> str:
    v = _humanize(p.get("oracle_verdict"))
    conf = p.get("oracle_confidence")
    suffix = f" ({confidence_text(conf)})" if conf is not None else ""
    if p.get("override_withheld") and v:
        return f"Oracle opinion: {v}{suffix}. No evidence resolved. The local verdict stands"
    return f"Oracle verdict: {v}{suffix}" if v else f"Oracle adjudicated{suffix}"


# What an Oracle failure class means, as the operator reads it
# (soc_ai.oracle.failures).
_ORACLE_FAILURE_PHRASE = {
    "quota": "the Oracle route hit a usage limit",
    "5xx": "the gateway answered with a server error",
    "4xx": "the gateway refused the request",
    "timeout": "the call timed out",
    "transport": "the gateway did not answer",
    "refused": "the egress guard refused the payload",
    "unparseable": "the answer held no verdict",
    "serialization": "the payload could not be serialized",
    "blocked": "demo mode blocks the Oracle",
    "paused": "Oracle calls are paused",
}


def _t_oracle_failed(p: dict[str, Any]) -> str:
    phrase = _ORACLE_FAILURE_PHRASE.get(str(p.get("error_class") or ""))
    status = p.get("http_status")
    if phrase is None:
        return "Oracle second opinion failed. The local verdict stands"
    if isinstance(status, int) and status != 200:
        phrase = f"{phrase}, HTTP {status}"
    return f"Oracle second opinion failed: {phrase}. The local verdict stands"


def _t_oracle_skipped(p: dict[str, Any]) -> str:
    until = p.get("paused_until")
    when = f" until {str(until).replace('T', ' ').replace('Z', '')} UTC" if until else ""
    return f"Oracle call skipped: Oracle calls are paused{when}. The local verdict stands"


# Why a run left the Oracle retry queue (soc_ai.oracle.retry), in words.
_RETRY_DROP_REASON: dict[str, str] = {
    "hunt_not_found": "the hunt of the finding is gone",
    "finding_not_found": "the finding is not in the report of its hunt",
    "no_promotable_evidence": "no cited document of the finding is in the grid",
    "alert_not_found": "the grid no longer holds the alert",
    "alert_closed": "the alert is acknowledged or escalated",
}


def _t_oracle_retry_dropped(p: dict[str, Any]) -> str:
    reason = str(p.get("reason") or "")
    words = _RETRY_DROP_REASON.get(reason, reason.replace("_", " ") or "no reason recorded")
    return f"No new run for the Oracle: {words}. The local verdict stands"


def _t_auto_ack(p: dict[str, Any]) -> str:
    if p.get("success") is False:
        return "Auto-acknowledge failed"
    return "Auto-acknowledged in Security Onion"


def _t_inherited_ack(p: dict[str, Any]) -> str:
    """This verdict's fan-out: sibling alerts acked off it, without a re-run.

    Written after the run finished, so it lands at the end of the timeline and
    keeps landing there. That is the point — the row is the only place an
    analyst can see that a false positive they closed weeks ago is still
    acknowledging alerts on the grid today.
    """
    n = p.get("acked")
    if not isinstance(n, int) or n <= 0:
        return "Acknowledged sibling alerts from this verdict"
    plural = "alert" if n == 1 else "alerts"
    return f"Acknowledged {n} sibling {plural} from this verdict"


def _t_inherited_ack_hold(p: dict[str, Any]) -> str:
    """The alerts that inherit this verdict and that soc-ai leaves open."""
    alerts = p.get("alerts")
    n = len(alerts) if isinstance(alerts, list) else 0
    if n == 0:
        return "Left alerts that inherit this verdict open"
    least = "at least " if p.get("more") else ""
    alerts_words = "alert that inherits" if n == 1 else "alerts that inherit"
    return f"Left {least}{n} {alerts_words} this verdict open"


def _t_triage_report(p: dict[str, Any]) -> str:
    c = p.get("confidence")
    return f"Verdict: {_humanize(p.get('verdict') or '?')}" + (
        f" ({confidence_text(c)})" if c is not None else ""
    )


def _t_awaiting_approval(p: dict[str, Any]) -> str:
    return f"Awaiting approval: {p.get('tool_name', 'action')}"


def _t_approval_decision(p: dict[str, Any]) -> str:
    approved = p.get("approved")
    if approved is True:
        return "Approval granted"
    if approved is False:
        return "Approval declined"
    decision = p.get("decision") or p.get("status")
    if decision:
        return f"Approval decision: {_phrase(decision)}"
    return "Approval decision recorded"


def _t_done(p: dict[str, Any]) -> str:
    n = p.get("recommended_count")
    return "Done" + (f": {n} recommended action(s)" if n else "")


# The stored text of a cancel before 2026-10-19 holds its mechanics. The page
# states the plain form (stepTitle of the console did, by the old "Error:" prefix).
_OLD_CANCEL = (
    "investigation cancelled before reaching a verdict "
    "(client disconnect, shutdown, or an outer wall-clock cap)"
)
_CANCEL_TITLE = (
    "The investigation stopped before it reached a verdict. "
    "A client disconnect, a shutdown or an outer time limit stopped it."
)


def _t_error(p: dict[str, Any]) -> str:
    """The recorded cause alone. The step has the name "Error" beside its title."""
    text = _phrase(p.get("message") or p.get("error"))
    if not text:
        return "soc-ai recorded no cause"
    if text.rstrip(".") == _OLD_CANCEL:
        return _CANCEL_TITLE
    # A plain word gets a capital. A name such as "httpx.ReadTimeout" keeps its letters.
    first = text.split(" ", maxsplit=1)[0]
    return text[0].upper() + text[1:] if first.isalpha() and first.islower() else text


def _swarm_agent_label(p: dict[str, Any]) -> str:
    label = str(p.get("label") or "").strip() or _humanize(str(p.get("role") or "agent"))
    return label[0].upper() + label[1:] if label else "Agent"


def _t_swarm_agent_started(p: dict[str, Any]) -> str:
    limit = p.get("tool_calls_limit")
    calls = f" with {_count(limit, 'tool call')}" if isinstance(limit, int) and limit > 0 else ""
    return f"{_swarm_agent_label(p)} started{calls}"


_SWARM_STATUS_PHRASE = {
    "complete": "finished",
    "limit": "stopped at its limit",
    "error": "failed",
}


def _t_swarm_agent_finished(p: dict[str, Any]) -> str:
    phrase = _SWARM_STATUS_PHRASE.get(str(p.get("status") or ""), "finished")
    calls = p.get("tool_calls")
    tail = f": {_count(calls, 'tool call')}" if isinstance(calls, int) else ""
    return f"{_swarm_agent_label(p)} {phrase}{tail}"


def _t_usage(p: dict[str, Any]) -> str:
    return (
        f"Model call · {p.get('phase', '?')} round {p.get('round', '?')} "
        f"· {p.get('tool_calls', 0)} tools"
    )


# Kinds whose title never depends on the payload.
_STATIC_TITLES: dict[str, str] = {
    "session_start": "Investigation started",
    "session_end": "Investigation finished",
    "investigation_loop_entered": "Started a deeper investigation",
    "synth_round1_skipped": "Skipped the first-pass synthesis: the investigation ran first",
    "context_trimmed": "Trimmed oldest related events to fit the model's context window",
    "retask_skipped_no_closeable_gap": "No re-task: no closeable evidence gap",
    "token_limit_retry": (
        "The model hit its output token limit before a response. "
        "The call ran one more time with low reasoning"
    ),
    "rubric_derivation": "Derived the evidence checklist for this alert type",
    "evidence_gate_downgrade": "Confidence lowered: verdict not evidence-backed",
    "ungrounded_host_anchored_tp_downgrade": (
        "Verdict downgraded: host-based claim lacked supporting evidence"
    ),
    "malware_rule_name_ungrounded_downgrade": (
        "Confidence lowered: malware rule name not corroborated by evidence"
    ),
    "decisive_value_support_cap": (
        "Confidence lowered: an asserted indicator was not in the retrieved evidence"
    ),
    "unsupported_decisive_value_downgrade": (
        "Verdict downgraded: the decisive indicator appears in no retrieved document"
    ),
    "machine_name_grounding": "Corrected the machine names that no record holds",
    "machine_name_downgrade": (
        "Verdict downgraded: each sentence of the summary named a machine that no record holds"
    ),
    "icmp_solicited_downgrade": "Verdict downgraded: the ICMP replies answered a normal ping",
    "impact_evidence_downgrade": (
        "Impact changed to attempted: the report cites no record that shows the effect"
    ),
    "evidence_gate_pivot_exemption": (
        "Evidence gate passed: verdict grounded in cited pivot evidence"
    ),
    "fast_path_escalation": "Fast path escalated to a full investigation",
    "oracle_escalation": "Asked the Oracle for a second opinion",
    "investigation_transcript": "Investigation notes compiled",
    "model_response": "Model reasoning",
    "llm_request": "Model prompt sent",
    "llm_response": "Model response received",
}

# Kinds whose title is built from payload fields.
_DYNAMIC_TITLES: dict[str, Callable[[dict[str, Any]], str]] = {
    "classification": _t_classification,
    "tool_call": _tool_call_title,
    "tool_result": _tool_result_title,
    "targeted_dispatch": _t_targeted_dispatch,
    "targeted_tool_result": _t_targeted_tool_result,
    "retask": _t_retask,
    "decision_template_match": _t_template_match,
    "enriched_alert_context": _t_alert_context,
    "alert_context": _t_alert_context,
    "prior_outcomes": _t_prior_outcomes,
    "chat_memory": _t_chat_memory,
    "session_prior": _t_session_prior,
    "earlier_verdicts": _t_earlier_verdicts,
    "analyst_verdict": _t_analyst_verdict,
    "session_verdict_conflict": _t_session_verdict_conflict,
    "template_grounds_adopted": _t_template_grounds_adopted,
    "investigator_evidence_carried": _t_investigator_evidence_carried,
    "citation_validation": _t_citation_validation,
    "citation_cap": _t_citation_cap,
    "confidence_floor_raise": _t_confidence_floor_raise,
    "template_ceiling": _t_template_ceiling,
    "coverage_cap": _t_coverage_cap,
    "verdict_floor_rewrite": _t_verdict_floor,
    "fast_path_evidence_guard": _t_fast_path_guard,
    "fast_path_verdict_cap": _t_fast_path_cap,
    "self_consistency_vote": _t_vote,
    "recommended_actions_blocked": _t_actions_blocked,
    "oracle_adjudication": _t_oracle_adjudication,
    "oracle_adjudication_failed": _t_oracle_failed,
    "oracle_skipped": _t_oracle_skipped,
    "oracle_retry_dropped": _t_oracle_retry_dropped,
    "auto_ack": _t_auto_ack,
    "inherited_ack": _t_inherited_ack,
    "inherited_ack_hold": _t_inherited_ack_hold,
    "triage_report": _t_triage_report,
    "approval_request": _t_awaiting_approval,
    "approval_required": _t_awaiting_approval,
    "approval_decision": _t_approval_decision,
    "done": _t_done,
    "error": _t_error,
    "usage": _t_usage,
    "swarm_agent_started": _t_swarm_agent_started,
    "swarm_agent_finished": _t_swarm_agent_finished,
}


def title_for(kind: str, p: dict[str, Any]) -> str:
    """The human title for one event. Never cut, never JSON."""
    static = _STATIC_TITLES.get(kind)
    if static is not None:
        return static
    build = _DYNAMIC_TITLES.get(kind)
    if build is not None:
        return build(p)
    return _humanize(kind)


def label_event(kind: str, payload: dict[str, Any] | None) -> dict[str, Any]:
    """Map one event to ``{icon, title, detail(json), dim}`` for the timeline.

    ``dim`` marks rows the analyst can skim past: model/token bookkeeping, and
    online tools that were deliberately skipped (zero-egress default) — those
    are neutral facts, not signal, and must not read like errors.
    """
    p = payload or {}
    dim = kind in _DIM_KINDS or (
        kind in ("tool_result", "targeted_tool_result")
        and _skip_reason(p.get("result")) is not None
    )
    return {
        "icon": _ICON.get(kind, "•"),
        "title": title_for(kind, p),
        "detail": json.dumps(p, default=str, ensure_ascii=False, indent=2),
        "dim": dim,
    }
