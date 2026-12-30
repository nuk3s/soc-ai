"""Investigation detail view-model builders (timeline / actions / oracle) shared across routes."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import quote

from pydantic import BaseModel

from soc_ai.agent.evidence import (
    is_output_tool,
    is_refused_call,
    recorded_tool_return_is_evidence,
)
from soc_ai.api.webui._campaign_link import InvestigationCampaignOut
from soc_ai.api.webui._event_timeline import EventTimelineOut
from soc_ai.campaigns import member_actions
from soc_ai.config import Settings
from soc_ai.enrichment.blocklists import FEED_PROFILES, feed_with_article, is_anonymity_label
from soc_ai.event_time import WAVE_GAP_SECONDS, as_utc, context_documents, gap_words
from soc_ai.hunting.step_words import tool_label
from soc_ai.run_meter import grid_read_failures
from soc_ai.secret_scrub import scrub_secrets
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.fields import get_dotted, names_the_shipper
from soc_ai.store import authorized_activity as authorized_svc
from soc_ai.store.investigations import FLOW_UNREAD
from soc_ai.store.models import Investigation
from soc_ai.store.relay import is_documentation
from soc_ai.webui import (
    timeline_labels,
)
from soc_ai.webui.related import RelatedOut

if TYPE_CHECKING:
    from soc_ai.agent.gates import RunText

_LOGGER = logging.getLogger(__name__)

# ── Investigation detail ───────────────────────────────────────────────────

_TL_GROUP = {
    "session_start": "Prefetch & pivots",
    "investigation_loop_entered": "Prefetch & pivots",
    "alert_context": "Indicator enrichment",
    "enriched_alert_context": "Indicator enrichment",
    "tool_call": "Tool calls",
    "tool_result": "Tool calls",
    "model_response": "Tool calls",
    # A model call that ran again with low reasoning sits beside the responses.
    "token_limit_retry": "Tool calls",
    "decision_template_match": "Decision",
    "template_ceiling": "Decision",
    "triage_report": "Decision",
    "approval_request": "Decision",
    "approval_required": "Decision",
    "template_grounds_adopted": "Validators",
    "investigator_evidence_carried": "Validators",
    "citation_validation": "Validators",
    "citation_cap": "Validators",
    "confidence_floor_raise": "Validators",
    "evidence_gate_pivot_exemption": "Validators",
    # A run that failed is not a check that passed. The error sat under
    # "Validators" with a green check, on a run that reached no verdict
    # (dogfood 2026-10-06). It has its own group, and the page draws it with
    # a warning icon.
    "error": "Error",
    # A taken action (auto-ack on a high-confidence FP) is a verdict
    # consequence, not an investigative tool call — a "no tools" heuristic run
    # must not grow a "Tool calls" timeline section from its own auto-ack.
    "auto_ack": "Decision",
    # Sibling alerts acknowledged off this verdict by auto-triage inheritance,
    # appended after the run finished. A consequence of the verdict, like the
    # auto-ack above — never an investigative tool call.
    "inherited_ack": "Decision",
    "inherited_ack_hold": "Decision",
    # Proactive context budgeting happens during prefetch assembly.
    "context_trimmed": "Prefetch & pivots",
    # E4.2 memory recall happens while assembling the round-1 prompt (before
    # any synthesis/decision), so it reads as part of the prefetch story.
    "prior_outcomes": "Prefetch & pivots",
    # Chat-transcript memory recall — same prompt-assembly moment as priors.
    "chat_memory": "Prefetch & pivots",
    # The same-session lookup runs during prompt assembly too, before any
    # synthesis, so it belongs with the rest of the prefetch story.
    "session_prior": "Prefetch & pivots",
    # The earlier verdicts on this rule and pair are read during prompt
    # assembly too.
    "earlier_verdicts": "Prefetch & pivots",
    # The analyst verdict on this alert, read while the prompt is assembled.
    "analyst_verdict": "Prefetch & pivots",
    # Holding a verdict is a decision, not a lookup.
    "session_verdict_conflict": "Decision",
    # The "Tool calls" group holds tool calls and nothing else, because the
    # page counts its rows as the run's tool calls (P10, 2026-10-01). Every
    # other kind is filed by what it is. The dossier block is prompt assembly.
    "host_dossier": "Prefetch & pivots",
    "rubric_derivation": "Prefetch & pivots",
    "retask": "Prefetch & pivots",
    "retask_skipped_no_closeable_gap": "Prefetch & pivots",
    "targeted_dispatch": "Tool calls",
    # An auto-ack that did not fire is a decision about the verdict, the same
    # as the auto-ack that did.
    "auto_ack_skipped": "Decision",
    "auto_ack_inherited": "Decision",
    "classification": "Decision",
    "investigation_transcript": "Decision",
    "self_consistency_vote": "Decision",
    "fast_path_escalation": "Decision",
    "approval_decision": "Decision",
    "session_end": "Decision",
    "verdict_floor_rewrite": "Validators",
    "coverage_cap": "Validators",
    "fast_path_evidence_guard": "Validators",
    "fast_path_verdict_cap": "Validators",
    "icmp_solicited_downgrade": "Validators",
    "evidence_gate_downgrade": "Validators",
    "ungrounded_host_anchored_tp_downgrade": "Validators",
    "malware_rule_name_ungrounded_downgrade": "Validators",
    "decisive_value_support_cap": "Validators",
    "unsupported_decisive_value_downgrade": "Validators",
    "impact_evidence_downgrade": "Validators",
    "machine_name_grounding": "Validators",
    "machine_name_downgrade": "Validators",
    "recommended_actions_blocked": "Validators",
    "egress_blocked": "Validators",
}
# Write-action tools (ack/escalate/comment): their tool_call rows belong under
# "Decision" too — they act on the verdict rather than investigate.
_WRITE_TOOLS = {
    "t_ack_alert",
    "t_escalate_to_case",
    "t_add_case_comment",
    "ack_alert",
    "escalate_to_case",
    "add_case_comment",
}
_TL_SKIP = {
    "usage",
    "done",
    "tool_result",
    "model_response",
    "synth_round1_skipped",
    # Post-run analyst bookkeeping (advisory-action execution receipts) — the
    # applied state on the action card already tells this story; a generic
    # timeline row would just be noise appended after "done".
    "action_executed",
    # An analyst dismissed a recommendation or undid the dismissal. The card
    # shows it, with the actor and the time.
    "action_dismissed",
    "action_restored",
    # The analyst acknowledged or escalated from the card "No automatic
    # action" (action_rules.SETTLED_EVENT). The parts of the true positives
    # read it.
    "analyst_settled",
    # The analyst marked the investigation as handled, or put it back in
    # Needs you: the two kinds of the mark in action_rules, which this module
    # cannot import. The page states the line of the mark.
    "analyst_handled",
    "analyst_handled_undone",
    # The Oracle rule shadow ledger. It changes nothing on the run, and
    # Detection tuning shows the tally.
    "oracle_shadow",
}
_PORT_PROTO = {21: "FTP", 22: "SSH", 53: "DNS", 80: "HTTP", 443: "TLS", 445: "SMB", 3389: "RDP"}
_ACTION_TITLE = {
    "ack_alert": "Acknowledge alert",
    "escalate_to_case": "Escalate to case",
    "add_case_comment": "Add case comment",
}
_ACTION_TAG = {"ack_alert": "ack", "escalate_to_case": "escalate", "add_case_comment": "comment"}
# The type of an action in the operator's words: the word on the button of the
# action card (ACTION_VERB in the console).
ACTION_LABEL = {"ack": "Acknowledge", "escalate": "Escalate to case", "comment": "Add comment"}


def _tl_group(kind: str) -> str:
    if kind.startswith("oracle"):
        return "Oracle"
    # An unknown kind is not a tool call. Filing it under "Tool calls" made the
    # section disagree with the tool-call count (P10).
    return _TL_GROUP.get(kind, "Decision")


def _compact(obj: Any) -> str:
    """``obj`` as one string, whole. The console wraps a long line.

    A cut with an ellipsis hid the rest of the text (owner, 2026-10-07).
    """
    return obj if isinstance(obj, str) else json.dumps(obj, default=str, ensure_ascii=False)


def _ep(ip: Any, port: Any) -> str:
    if not ip:
        return "—"
    return f"{ip}:{port}" if port not in (None, "") else str(ip)


def _proto(alert: dict[str, Any]) -> str:
    p = alert.get("destination_port") or alert.get("source_port")
    try:
        return _PORT_PROTO.get(int(p), "TCP") if p is not None else "—"
    except (TypeError, ValueError):
        return "—"


def _alert_meta(
    alert: dict[str, Any], host_profile: dict[str, int], inv: Investigation
) -> dict[str, Any] | None:
    """The triggering detection's raw facts, from the stored alert context."""
    if not alert:
        return None
    rule = alert.get("rule_name") or inv.rule_name or "—"
    return {
        "id": inv.alert_es_id or "",
        "rule": rule,
        "sid": alert.get("rule_uuid"),
        "classtype": alert.get("classtype"),
        "category": alert.get("event_category"),
        "src": _ep(alert.get("source_ip"), alert.get("source_port")),
        "dst": _ep(alert.get("destination_ip"), alert.get("destination_port")),
        "proto": _proto(alert),
        "action": alert.get("alert_action") or alert.get("event_action") or "—",
        # The alert's own @timestamp (tz-aware ISO, stored with the context) —
        # the detection's real fire time. The old shape surfaced the
        # INVESTIGATION's created_at as "last seen", which never correlated
        # with the alert (an alert triaged hours later showed the triage time).
        "time": alert.get("timestamp"),
        "count": int(host_profile.get(rule, 1) or 1),
        # The account and the machine the alert names, for the drawer's
        # four-line Alert details (dogfood 2026-10-06, first hour W4).
        "user": alert.get("user_name") or None,
        "host": alert.get("host_name") or None,
    }


def _host_signals(host_profile: dict[str, int]) -> list[dict[str, Any]]:
    """The host's other alert activity (rule -> count), ranked by volume. The
    tone reflects relative volume on the host, not absolute rule severity."""
    if not host_profile:
        return []
    items = sorted(host_profile.items(), key=lambda kv: kv[1], reverse=True)[:6]
    mx = max((c for _, c in items), default=1) or 1
    out: list[dict[str, Any]] = []
    for rule, cnt in items:
        ratio = cnt / mx
        if ratio > 0.8:
            tone = "critical"
        elif ratio > 0.5:
            tone = "high"
        elif ratio > 0.25:
            tone = "medium"
        else:
            tone = "low"
        out.append(
            {
                "time": "",
                "label": rule,
                "tone": tone,
                "w": max(6, int(100 * ratio)),
                "sev": f"{cnt}×",  # noqa: RUF001  (count multiplier badge)
            }
        )
    return out


def _peer_sub(enr: dict[str, Any]) -> str | None:
    """The most informative one-line locator enrichment offers for a graph node:
    country + ASN ("US · AS13335 Cloudflare") > cloud provider > "internal"."""
    if enr.get("internal"):
        return "internal"
    geo_raw = enr.get("geoip")
    geo: dict[str, Any] = geo_raw if isinstance(geo_raw, dict) else {}
    asn_raw = enr.get("asn")
    asn: dict[str, Any] = asn_raw if isinstance(asn_raw, dict) else {}
    parts: list[str] = []
    # Stored contexts carry the dataclass shape (country_iso / number / org);
    # tool-result payloads use country_name / asn / asn_org — accept both.
    country = geo.get("country_iso") or geo.get("country_name")
    if country:
        parts.append(str(country))
    org = asn.get("org") or asn.get("asn_org")
    num = asn.get("number") or asn.get("asn")
    if org:
        parts.append(f"AS{num} {org}" if num else str(org))
    if parts:
        return " · ".join(parts)
    if enr.get("cloud_provider"):
        return str(enr["cloud_provider"])
    return None


def _reputation_unchecked(entry: dict[str, Any]) -> bool:
    """True when a stored enrichment AFFIRMS that its miss is not evidence.

    Two stored shapes. A current record holds ``reputation_status``, and
    ``not_checked`` is the affirmation. An older record holds
    ``blocklist_checked``, and an explicit ``False`` is the affirmation. A
    record with neither field makes no claim, so it renders as it always did.
    """
    status = entry.get("reputation_status")
    if status is not None:
        # An internal address is not a gap in the feeds: the row reads
        # "internal address", as it did.
        return bool(
            status == "not_checked" and entry.get("not_checked_reason") != "internal_address"
        )
    return entry.get("blocklist_checked") is False


def _unchecked_label(entry: dict[str, Any]) -> str:
    """The timeline words for a miss that is not evidence.

    A current record can hold a loaded feed that is not a malware feed, so "no
    blocklist loaded" is true only for the older shape and for a record that
    checked no feed.
    """
    reason = entry.get("not_checked_reason")
    if reason == "stale_feed":
        return "reputation not checked. The feed file is stale"
    if reason == "lookup_failed":
        return "reputation not checked. The lookup failed"
    if entry.get("feeds_checked"):
        return "reputation not checked. No malware feed is loaded"
    return "no blocklist loaded. soc-ai checked nothing"


def _malware_feeds(entry: dict[str, Any], key: str) -> bool:
    """True when the feed list ``key`` of a record names a malware feed."""
    return any(f in FEED_PROFILES and FEED_PROFILES[f].malware for f in entry.get(key) or [])


def _only_tor_answered(entry: dict[str, Any]) -> bool:
    """True for a match on the Tor exit list alone with no fresh malware feed.

    The status of such a record is ``listed``, so the note counted the address
    as checked against a malware feed.
    """
    return bool(
        entry.get("reputation_status") == "listed"
        and not _names_malicious(entry)
        and not _malware_feeds(entry, "feeds_checked")
    )


def _gap_reason(entry: dict[str, Any]) -> str:
    """Why no malware feed answered. A match on the Tor exit list stores no reason."""
    if reason := entry.get("not_checked_reason"):
        return str(reason)
    return "stale_feed" if _malware_feeds(entry, "feeds_stale") else "no_feed"


_GAP_CAUSE = {
    "no_feed": "soc-ai loaded no malware feed for {them}.",
    "stale_feed": "The malware feed files are stale.",
    "lookup_failed": "The lookup failed.",
}


def _feed_gap(records: list[Any], total: int, place: str = "") -> str:
    """The sentences about the indicators that no malware feed answered, or an empty string.

    ``records`` holds the enrichments, ``total`` counts the indicators that
    the text around it names, and ``place`` says where they are. One unchecked
    record made the note speak for all: "Enrichment flagged 1 of them as
    malicious. soc-ai loaded no blocklist feed. It checked none of them
    against intel." A mix of checked and unchecked records states its count.
    A record that makes no claim (an older one) is not a gap, and it keeps the
    note from the word "no indicator".
    """
    claims = [e for e in records if isinstance(e, dict)]
    unchecked = [e for e in claims if _reputation_unchecked(e) or _only_tor_answered(e)]
    if not unchecked:
        return ""
    n = len(unchecked)
    reasons = {_gap_reason(e) for e in unchecked}
    # An internal address has no gap and no check, so it does not make a mix.
    whole = n == sum(1 for e in claims if e.get("not_checked_reason") != "internal_address")
    flagged = any(e.get("blocklist_hits") or e.get("misp_hits") for e in claims)
    no_feed_at_all = reasons == {"no_feed"} and not any(e.get("feeds_checked") for e in unchecked)
    if whole and not flagged and no_feed_at_all:
        return (
            f" soc-ai loaded no blocklist feed. It checked no indicator{place} "
            "against threat intel."
        )
    if whole:
        head = f" soc-ai checked no indicator{place} against a malware feed."
    else:
        head = (
            f" soc-ai could not check {n} of the {_times(total, 'indicator', 'indicators')}"
            f"{place} against a malware feed."
        )
    cause = _GAP_CAUSE.get(reasons.pop()) if len(reasons) == 1 else None
    return head + (f" {cause.format(them='it' if n == 1 else 'them')}" if cause else "")


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def reputation_unchecked(enrichments: dict[str, Any]) -> bool:
    """True when no malware feed was loaded for the addresses of an investigation.

    The page then states that soc-ai did not check their reputation, so no
    reader takes the silence for a clean result (P-10). The fact is the stored
    enrichment of each address. A record of an older release that makes no
    claim gives False. So does a stale feed or a failed lookup, because the
    graph note names its own cause. The Tor exit list is not a malware feed, so
    neither a miss nor a match on it alone is a check of the reputation.
    """
    records = [e for v, e in enrichments.items() if isinstance(e, dict) and _is_address(str(v))]
    if any(
        _names_malicious(e)
        or _malware_feeds(e, "feeds_checked")
        or _malware_feeds(e, "feeds_stale")
        for e in records
    ):
        return False
    return any(
        (_reputation_unchecked(e) or _only_tor_answered(e)) and _gap_reason(e) == "no_feed"
        for e in records
    )


def _on_tor_list(enr: dict[str, Any]) -> bool:
    """True when the Tor exit list names the indicator."""
    return any(
        isinstance(h, dict) and is_anonymity_label(h.get("source"))
        for h in enr.get("blocklist_hits") or []
    )


def _names_malicious(enr: dict[str, Any]) -> bool:
    """True when a match of the indicator names a threat.

    A match on the Tor exit list alone does not: the list holds each exit, and
    the page read "flagged as malicious" for it (panel 1.6.2, I08). A match
    with an unknown label counts, because nothing says that it is harmless.
    """
    return bool(enr.get("misp_hits")) or any(
        not (isinstance(h, dict) and is_anonymity_label(h.get("source")))
        for h in enr.get("blocklist_hits") or []
    )


def _stale_matches(enr: dict[str, Any]) -> list[str]:
    """The feeds that list the indicator from a stale file.

    The operator edits the seed list by hand, so the age of that file says
    nothing. The doctor leaves it out of the age rule for the same reason.
    """
    stale = enr.get("feeds_stale") or []
    return [f for f in enr.get("feeds_matched") or [] if f in stale and f != "internal_seed"]


def _stale_note(ids: list[str], enrichments: dict[str, Any]) -> str:
    """The sentences about the matches from a stale file, or an empty string.

    Each sentence names its addresses. The sentences of :func:`_match_note` name
    the peers only, and the source can be the listed address.
    """
    listed: dict[str, list[str]] = {}
    for ind in ids:
        for feed in _stale_matches(enrichments.get(ind) or {}):
            listed.setdefault(feed, []).append(ind)
    return "".join(
        f" At the lookup, a stale file of {feed_with_article(feed)} named {', '.join(inds)}."
        " The listing can be out of date."
        for feed, inds in listed.items()
    )


def _match_note(peers: list[str], enrichments: dict[str, Any]) -> str:
    """The sentences of the graph note about the peers that a list or MISP names."""
    records = {ip: enrichments.get(ip) or {} for ip in peers}
    flagged = [ip for ip, enr in records.items() if _names_malicious(enr)]
    tor = [ip for ip, enr in records.items() if ip not in flagged and _on_tor_list(enr)]
    note = ""
    if flagged:
        note += (
            f" Enrichment flagged {len(flagged)} of them as malicious: "
            f"{_compact(', '.join(flagged))}."
        )
    if tor:
        note += f" The Tor exit list names {len(tor)} of them: {_compact(', '.join(tor))}."
    return note


def _match_outcome(result: dict[str, Any]) -> str:
    """The timeline words for an indicator with a match."""
    tor = _on_tor_list(result)
    if _names_malicious(result):
        srcs = [
            str(h["source"])
            for h in result.get("blocklist_hits") or []
            if isinstance(h, dict) and h.get("source") and not is_anonymity_label(h["source"])
        ]
        words = "flagged malicious" + (f" by {', '.join(srcs)}" if srcs else "")
        if tor:
            words += ". The Tor exit list also names it"
    else:
        words = "on the Tor exit list"
    stale = _stale_matches(result)
    if stale and len(result.get("feeds_matched") or []) == 1:
        return f"{words}. The feed file was stale"
    return words + "".join(f". The file of {feed_with_article(f)} was stale" for f in stale)


def _flag_sources(enr: dict[str, Any]) -> list[str]:
    """Names of the intel sources that flagged the indicator (bounded for a badge)."""
    srcs: list[str] = []
    for h in enr.get("blocklist_hits") or []:
        s = h.get("source") if isinstance(h, dict) else None
        if s and not is_anonymity_label(s) and str(s) not in srcs:
            srcs.append(str(s))
    if enr.get("misp_hits") and "MISP" not in srcs:
        srcs.append("MISP")
    return srcs[:3]


def _endpoint_internal(
    ip: Any, enrichments: dict[str, Any], *, sample_data: bool = False
) -> bool | None:
    """Whether an endpoint is internal. None when nothing says.

    Enrichment's ``internal`` flag answers first: it knows the configured
    internal ranges. An address enrichment did not describe falls back to
    "not globally routable", which is internal on every network.

    ``sample_data`` is on in the demo only. Its sample data gives a documentation
    address to each external host, so the fallback reads these as external.
    """
    if not ip:
        return None
    enr = enrichments.get(str(ip))
    if isinstance(enr, dict) and isinstance(enr.get("internal"), bool):
        return bool(enr["internal"])
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if sample_data and is_documentation(address):
        return False
    return not address.is_global


def _graph_scope(
    alert: dict[str, Any],
    enrichments: dict[str, Any],
    inv: Investigation,
    *,
    sample_data: bool = False,
) -> str | None:
    """The direction of the alert's flow: lateral, inbound, outbound or external.

    The page called every true positive "lateral movement" and its source
    "compromised", an external SQL injection source too (dogfood 2026-10-19,
    R2-D10). Lateral movement is internal to internal. None when an end is
    missing or unknown.
    """
    src = alert.get("source_ip") or inv.src_ip
    dst = alert.get("destination_ip") or inv.dest_ip
    src_in = _endpoint_internal(src, enrichments, sample_data=sample_data)
    dst_in = _endpoint_internal(dst, enrichments, sample_data=sample_data)
    if src_in is None or dst_in is None or not dst or str(dst) == str(src):
        return None
    if src_in and dst_in:
        return "lateral"
    if dst_in:
        return "inbound"
    if src_in:
        return "outbound"
    return "external"


_FILE_HASH_TYPES = frozenset({"md5", "sha1", "sha256", "sha512"})


def _source_label(alert: dict[str, Any], src: str, inv: Investigation) -> str:
    """The name of the source node: the host name of the alert, or the address.

    On a Suricata or Zeek alert, ``host.name`` names the sensor that wrote the
    document. The graph labelled the source node and its note with the sensor,
    and drew the sensor as compromised on a true positive (review 2, A6). The
    host name names the source only when it does not name the shipper.
    """
    name = alert.get("host_name")
    if not isinstance(name, str) or not name.strip():
        return src
    host_ip = alert.get("host_ip")
    source = {
        "host": {"name": name, "ip": host_ip if isinstance(host_ip, list) else []},
        "event": {
            "dataset": alert.get("event_dataset"),
            # A stored alert of an older release can lack the module. The kind
            # of the investigation then names the sensor.
            "module": alert.get("event_module") or getattr(inv, "kind", None),
        },
    }
    # The flow ends stay out of the document on purpose. The flow end test of
    # names_the_shipper rejects a name when the document does not tell the
    # local end. An alert with no other sign of a sensor keeps its host name.
    return src if names_the_shipper(source, name, src) else name


def _entity_graph(
    alert: dict[str, Any],
    enrichments: dict[str, Any],
    inv: Investigation,
    *,
    sample_data: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str | None]:
    """A real (if small) blast-radius graph: the host, the peers it contacted,
    and which of those enrichment flagged as malicious. Nodes carry the facts
    enrichment already established (sub-label + intel flag sources) and edges
    carry the flow's port/proto, so the diagram answers "who, where, why
    flagged" at a glance instead of just drawing dots."""
    src = alert.get("source_ip") or inv.src_ip
    dst = alert.get("destination_ip") or inv.dest_ip
    if not src:
        return [], [], None
    label = _source_label(alert, str(src), inv)
    src_enr = enrichments.get(str(src)) or {}
    src_internal = _endpoint_internal(src, enrichments, sample_data=sample_data)
    # A true positive marks an INTERNAL source compromised. An external source
    # is the far end of an attack, and nothing here shows it was compromised.
    src_node: dict[str, Any] = {
        "id": str(src),
        "x": 20,
        "y": 50,
        "kind": "compromised" if inv.verdict == "true_positive" and src_internal else "host",
        "label": str(label or src),
        "sub": "source · internal"
        if src_internal
        else "source · external"
        if src_internal is False
        else "source",
    }
    if _on_tor_list(src_enr):
        src_node["sub"] += " · Tor exit"
    src_flags = _flag_sources(src_enr)
    if src_flags:
        src_node["flagged"] = True
        src_node["flagSources"] = src_flags
    nodes: list[dict[str, Any]] = [src_node]
    peers = [str(dst)] if dst and dst != src else []
    # A file hash is no machine, so no host contacted it.
    named = (
        str(ind)
        for ind, enr in enrichments.items()
        if not (isinstance(enr, dict) and enr.get("indicator_type") in _FILE_HASH_TYPES)
    )
    peers.extend(ind for ind in named if ind not in (str(src), str(dst)))
    peers = peers[:5]
    edges: list[dict[str, Any]] = []
    n = len(peers)
    for i, ip in enumerate(peers):
        enr = enrichments.get(ip) or {}
        bad = _names_malicious(enr)
        internal = bool(enr.get("internal"))
        y = 50 if n <= 1 else int(18 + 64 * i / (n - 1))
        # "internal" (green square), never "dc" — nothing in enrichment can know
        # a host is a domain controller, and mislabeling one erodes trust fast.
        node_kind = "c2" if bad else "internal" if internal else "host"
        node: dict[str, Any] = {"id": ip, "x": 78, "y": y, "kind": node_kind, "label": ip}
        sub = " · ".join(filter(None, (_peer_sub(enr), "Tor exit" if _on_tor_list(enr) else None)))
        if sub:
            node["sub"] = sub
        if bad:
            node["flagged"] = True
            node["flagSources"] = _flag_sources(enr)
        nodes.append(node)
        edge: dict[str, Any] = {"from": str(src), "to": ip, "kind": "beacon" if bad else "flow"}
        # The alert's primary flow carries its real port/proto (":443 TLS");
        # peers known only from enrichment carry a neutral "observed".
        if dst and ip == str(dst):
            port = alert.get("destination_port")
            if port not in (None, ""):
                proto = _proto(alert)
                edge["label"] = f":{port} {proto}" if proto != "—" else f":{port}"
        else:
            edge["label"] = "observed"
        edges.append(edge)
    note = f"{label or src} contacted {n} peer{'' if n == 1 else 's'}."
    note += _match_note(peers, enrichments)
    note += _stale_note([str(node["id"]) for node in nodes], enrichments)
    # An unflagged node is not a cleared node when no feed was loaded. The node
    # shapes carry no third state, so the graph says it in words.
    drawn = [enrichments.get(str(node["id"])) for node in nodes]
    note += _feed_gap(drawn, len(nodes), " in this graph")
    return nodes, edges, note


# The nouns of the steps that are no read tool. A read tool has the label of the
# console (soc_ai.hunting.step_words.tool_label, T-20).
_TOOL_NOUN = {
    "t_ack_alert": "Acknowledge",
    # The model can ask for a write by the name of the recommended action.
    "ack_alert": "Acknowledge",
    "escalate_to_case": "Escalate to case",
    "add_case_comment": "Case comment",
    "t_escalate_to_case": "Escalate to case",
    "t_add_case_comment": "Case comment",
    "final_result": "Verdict synthesis",
}
# Display labels for decision-template ids (don't presume the verdict in the name).
_TEMPLATE_LABELS = {"clean_internal_traffic": "internal traffic"}


def _humanize_id(s: str | None) -> str:
    return (s or "").removeprefix("t_").replace("_", " ").strip() or "tool"


def _template_label(tid: str | None) -> str:
    return _TEMPLATE_LABELS.get(tid or "", _humanize_id(tid))


# "(first 2026-06-24T11:48:12.684Z, last …)" spans in prevalence summaries.
_FIRST_LAST_PAREN_RE = re.compile(r"\s*\(first\b[^)]*\)")
# A full ISO-8601 timestamp; group 1 is the date part we keep in titles.
_ISO_TS_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")


def _trim_summary_label(s: str) -> str:
    """Title-only cleanup of a tool summary: drop "(first …, last …)" spans and
    clip any remaining ISO timestamp to its date. Raw ms-precision timestamps
    truncate mid-value in the collapsed title; the full summary stays available
    in the row expander detail."""
    s = _FIRST_LAST_PAREN_RE.sub("", s)
    return _ISO_TS_RE.sub(r"\1", s).strip()


def _no_new_read(result: Any, within: str = "") -> tuple[str, str] | None:
    """A call that soc-ai answered with no new read: the outcome and the sentence.

    The hint of such an answer is an instruction to the model: "calling again
    wastes the budget" (toolset._DUPLICATE_HINT). The analyst reads what
    happened (R2 STE 7, CI-16). None for each other result.
    """
    if not isinstance(result, dict):
        return None
    if result.get("prefetch_already_has_this"):
        return (
            "already in alert context",
            "soc-ai already loaded the Zeek events of this connection.",
        )
    if result.get("duplicate_call"):
        return "repeated call", f"soc-ai already made this call{within}. The result is the same."
    return None


def _tool_outcome(result: Any) -> str:
    """A short, tool-aware outcome — the point of the step (vs 'total: 0')."""
    if result is None:
        return "running"
    if isinstance(result, list):
        return (
            "no results" if not result else f"{len(result)} result{'' if len(result) == 1 else 's'}"
        )
    if isinstance(result, str):
        return _compact(result)
    if not isinstance(result, dict):
        return _compact(result)
    # An online tool that short-circuited (online enrichment off / no API key):
    # a neutral "skipped" outcome, NOT the multi-line config lecture the tool
    # returns for the model to read (that stays in the expander).
    if result.get("available") is False:
        reason = str(result.get("reason") or "")
        if "not_configured" in reason:
            return "skipped, not configured"
        return "skipped, online enrichment off"
    # A tool error — a short, distinct failure phrase, never a JSON/traceback dump.
    if timeline_labels.is_tool_error(result):
        msg = result.get("message") or result.get("error")
        if not isinstance(msg, str):
            return "failed: error"
        # Query errors often already read as failures ("failed to parse
        # filter…") — prefixing again would stutter "failed: failed to…".
        if msg.lstrip().lower().startswith(("failed", "error", "could not", "cannot", "unable")):
            return _compact(msg)
        return "failed: " + _compact(msg)
    # Host summary: "<ip> — 699 events", not the raw {ip, event_count} dict.
    if "event_count" in result and ("ip" in result or "host" in result):
        who = result.get("ip") or result.get("host")
        if not result.get("observations", True):
            return f"{who}, no observations"
        n = result.get("event_count")
        return f"{who}, {n} events"
    # enrichment result
    if {"blocklist_hits", "misp_hits", "indicator"} & set(result):
        bl = result.get("blocklist_hits") or []
        misp = result.get("misp_hits") or []
        if bl or misp:
            return _match_outcome(result)
        # A miss is a COVERAGE statement, not a verdict — say so precisely, and
        # only when there was coverage. `blocklist_checked is False` means a
        # lookup ran against feeds that had never been refreshed, so the miss
        # is an absence of data; `None` means the record predates the field and
        # makes no claim either way, which is the old wording. "Internal" does
        # not excuse it: the curated internal-seed feed is the one that names
        # known-bad internal hosts.
        where = "internal address" if result.get("internal") else ""
        if _reputation_unchecked(result):
            unloaded = _unchecked_label(result)
            return f"{where}, {unloaded}" if where else unloaded
        return where or "no blocklist/MISP match"
    # ES query / zeek result
    if (unread := _no_new_read(result)) is not None:
        return unread[0]
    if "total" in result or "hits" in result:
        total = _total_words(result)
        return f"{total} match" if str(total) == "1" else f"{total} matches"
    # web_search / list-shaped results carrying a count
    if "result_count" in result:
        n = result.get("result_count", 0)
        return "no results" if n == 0 else f"{n} result" if n == 1 else f"{n} results"
    for k in ("summary", "verdict", "status", "note", "hint"):
        if result.get(k):
            val = result[k]
            if k == "summary" and isinstance(val, str):
                val = _trim_summary_label(val)
            return _compact(val)
    # No known field — a bare, human outcome rather than a JSON dump of the dict
    # (machines read the full JSON in the row expander; humans read this line).
    return "done"


def _count_found(result: Mapping[str, Any]) -> tuple[int, bool] | None:
    """The records that a search found, and True when the grid stopped its count.

    ``total`` is the count of the grid. ``__total_items__`` is the length of
    the fetched page before the size cut, so it counts only for a result that
    states no total. None when the result states no count.
    """
    total = result.get("total")
    at_least = result.get("total_is_lower_bound") is True
    if isinstance(total, dict):
        at_least = total.get("relation") == "gte"
        total = total.get("value")
    if isinstance(total, int) and not isinstance(total, bool):
        return total, at_least
    items = result.get("__total_items__")
    if isinstance(items, int) and not isinstance(items, bool):
        return items, False
    return None


def _total_words(result: Mapping[str, Any]) -> Any:
    """The count of a search for the title. The row line of the step
    (``StepRows.tsx``) says "at least" for the same capped count (F3)."""
    found = _count_found(result)
    if found is not None and found[1]:
        return f"at least {found[0]:,}"
    return result.get("total_display") or result.get("total", 0)


def _dossier_outcome(result: Any) -> str | None:
    """A host dossier answer, as the facts it holds.

    The dossier carries an ``event_count`` beside the ``ip``, so the generic
    host-summary branch titled it "<ip>, 0 events". That reads as an all-clear
    on a host the dossier describes in full (RL10). The point of the step is
    what the host IS: its role and how many facts the record holds.
    """
    if not isinstance(result, dict) or result.get("error") or "found" not in result:
        return None
    who = result.get("ip") or "this host"
    if result.get("found") is False:
        return f"{who}, no record in the sweep"
    raw_fields = result.get("fields")
    fields: dict[str, Any] = raw_fields if isinstance(raw_fields, dict) else {}
    known = [f for f in fields.values() if isinstance(f, dict) and f.get("value") is not None]
    declared = [f for f in known if f.get("source") == "operator"]
    role_field = fields.get("role")
    role = role_field.get("value") if isinstance(role_field, dict) else None
    parts = [f"role {role}" if role else "role unknown"]
    parts.append(f"{len(known)} known fact{'' if len(known) == 1 else 's'}")
    if declared:
        parts.append(f"{len(declared)} declared by an operator")
    return f"{who}, " + ", ".join(parts)


def _n(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _times(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _day(iso: Any) -> str | None:
    m = _ISO_TS_RE.search(str(iso or ""))
    return m.group(1) if m else None


def _prevalence_ste(args: dict[str, Any], r: dict[str, Any]) -> str | None:
    total, days = _n(r.get("total_events")), _n(r.get("distinct_days"))
    if total is None or days is None:
        return None
    ends = [str(args[k]) for k in ("ip", "peer_ip", "domain") if args.get(k)]
    who = f"{' and '.join(ends)}: " if ends else ""
    if not r.get("observed") or total == 0:
        return f"{who}soc-ai found no event in the window. The pair is first-seen."
    out = f"{who}{_times(total, 'event', 'events')} on {_times(days, 'day', 'days')}."
    first, last = _day(r.get("first_seen")), _day(r.get("last_seen"))
    if first and last:
        out += f" The first event is on {first} UTC. The last event is on {last} UTC."
    if r.get("rarity"):
        out += f" Rarity: {r['rarity']}."
    return out


def _rule_prevalence_ste(r: dict[str, Any]) -> str | None:
    total, window = _n(r.get("total_fires")), _n(r.get("lookback_days"))
    if total is None or window is None:
        return None
    if total == 0:
        return f"The rule did not fire in the {window}-day window. The rule is first-seen."
    days = _n(r.get("active_days"))
    on_days = f" on {_times(days, 'day', 'days')}" if days else ""
    out = f"The rule fired {_times(total, 'time', 'times')}{on_days} in the {window}-day window."
    src, dst = _n(r.get("distinct_src_hosts")), _n(r.get("distinct_dest_hosts"))
    if src is not None:
        out += f" Source hosts: {src}."
    if dst is not None:
        out += f" Destination hosts: {dst}."
    rate = r.get("fires_per_day")
    if r.get("is_burst"):
        # A burst has no rate. The stored text gave one and then said so
        # (R2 STE item 10). It also called every burst "one burst", and a prod
        # rule fired in three waves on one day (change D).
        out += _burst_waves_ste(r)
    elif isinstance(rate, int | float) and not isinstance(rate, bool):
        out += f" The rate is {rate:.1f} fires a day."
    if r.get("noisiness"):
        out += f" Type: {r['noisiness']}."
    return out


# The most waves the page step names.
_STEP_WAVES = 6


def _wave_window(start: Any, end: Any) -> tuple[str, str] | None:
    """The start and the end of one wave as page words, or None."""
    first, last = as_utc(start), as_utc(end)
    if first is None:
        return None
    if last is None or last < first:
        last = first
    head = first.strftime("%Y-%m-%d %H:%M:%S")
    if last.replace(microsecond=0) == first.replace(microsecond=0):
        return head, ""
    return head, last.strftime("%H:%M:%S" if last.date() == first.date() else "%Y-%m-%d %H:%M:%S")


def _burst_waves_ste(r: dict[str, Any]) -> str:
    """The wave sentences of a burst step. A ``waves`` field from a newer tool
    names each wave. Without it, a span of one wave gap or less is one wave,
    and a longer span claims no wave count."""
    waves = [
        (w, window)
        for w in (r.get("waves") or [])
        if isinstance(w, dict) and (window := _wave_window(w.get("start"), w.get("end")))
    ]
    count = _n(r.get("wave_count")) or len(waves)
    if waves and count == 1:
        head, tail = waves[0][1]
        if not tail:
            return f" The fires form one wave, at {head} UTC."
        return f" The fires form one wave, from {head} to {tail} UTC."
    if waves:
        out = f" The fires form {count} waves."
        for i, (w, (head, tail)) in enumerate(waves[:_STEP_WAVES], 1):
            fires = _times(_n(w.get("fires")) or 0, "fire", "fires")
            out += (
                f" Wave {i}: {fires} from {head} to {tail} UTC."
                if tail
                else f" Wave {i}: {fires} at {head} UTC."
            )
        if count > _STEP_WAVES:
            out += f" The page shows the first {_STEP_WAVES} waves."
        return out
    span = r.get("observed_span_seconds")
    if isinstance(span, int | float) and not isinstance(span, bool):
        if span <= WAVE_GAP_SECONDS:
            return " The fires form one wave."
        return (
            " The rule has no daily rate. The first and the last fire are "
            f"{gap_words(span)} apart. That span can hold one wave or several waves."
        )
    return " The rule has no daily rate."


def _origin_chain_ste(r: dict[str, Any]) -> str | None:
    minutes, ip = _n(r.get("lookback_minutes")), r.get("ip")
    if minutes is None or not ip:
        return None
    if not r.get("observations"):
        return (
            f"soc-ai found no inbound remote-access session to {ip} in the {minutes} "
            "minutes before the activity."
        )
    sessions = r.get("inbound_sessions")
    n = len(sessions) if isinstance(sessions, list) else 0
    out = (
        f"{_times(n, 'inbound remote-access session', 'inbound remote-access sessions')} "
        f"reached {ip} in the {minutes} minutes before the activity."
    )
    closest = r.get("closest_preceding")
    if isinstance(closest, dict) and closest.get("source_ip"):
        secs = closest.get("seconds_before")
        when = f", {secs:.0f} seconds before" if isinstance(secs, int | float) else ""
        out += f" The closest came from {closest['source_ip']}{when}. Look at that source next."
    return out


def _rule_tuning_ste(r: dict[str, Any]) -> str | None:
    count, window = _n(r.get("alert_count")), _n(r.get("lookback_days"))
    if count is None or not r.get("recommendation"):
        return None
    span = f" in the {window}-day window" if window is not None else ""
    return (
        f"The rule raised {_times(count, 'alert', 'alerts')}{span}. "
        f"The recommendation is {r['recommendation']}."
    )


def _rule_content_ste(r: dict[str, Any]) -> str | None:
    """The rule-content answer. Its note and its miss hint are written for the
    model: "2 detections matched; returning the best-ranked one" (V1-A5)."""
    found = r.get("found")
    if found is False:
        return "no detection matches this rule id or title."
    if found is not True:
        return None
    matches = _n(r.get("matches"))
    if matches is not None and matches > 1:
        return f"{matches} detections match. soc-ai read the best-ranked one."
    return "soc-ai read the rule text."


# The tools whose STE summary also replaces the model-facing ``hint``. The
# hint of a rule-content miss names t_query_detections and carries a dash.
_STE_REPLACES_HINT = frozenset({"t_get_rule_content"})


def _ste_tool_summary(tool_name: str, args: dict[str, Any], result: Any) -> str | None:
    """An operator sentence for a tool whose summary is written for the model.

    These tools write their ``summary`` for the model, and the timeline
    printed it verbatim (dogfood 2026-10-19, R2 STE items 9 to 13). The tool
    output does not change. The timeline restates the result from its fields,
    and stored runs read the same way. None leaves the summary as it is.
    """
    if not isinstance(result, dict) or result.get("error"):
        return None
    # A stored run can carry its arguments as a string, and older runs carry
    # other result shapes. The demo fixtures do both. A summary that cannot
    # read its fields returns None, so the step keeps the stored text. It
    # must never fail the whole detail page (dogfood 2026-10-19 merge gate).
    call_args = args if isinstance(args, dict) else {}
    builders = {
        "t_prevalence": lambda: _prevalence_ste(call_args, result),
        "t_rule_prevalence": lambda: _rule_prevalence_ste(result),
        "t_origin_chain": lambda: _origin_chain_ste(result),
        "t_suggest_rule_tuning": lambda: _rule_tuning_ste(result),
        "t_get_rule_content": lambda: _rule_content_ste(result),
    }
    build = builders.get(tool_name)
    if build is None:
        return None
    try:
        return build()
    except (AttributeError, KeyError, TypeError, ValueError):
        _LOGGER.warning("timeline: no STE summary for %s. The stored text stays.", tool_name)
        return None


# The outcome of a step whose run ended with no recorded result.
NO_RESULT_RECORDED = "no result recorded"


def _tool_step(
    tool_name: str,
    args: dict[str, Any],
    result: Any,
    *,
    terminal: bool = False,
    within: str = "",
) -> tuple[str, str]:
    """Title carries the point (tool + a short outcome); detail (shown on expand)
    carries the FULL headline result first, then the query and any enrichment chips.

    The collapsed title holds a short outcome, so the expanded row is where the
    analyst reads the whole answer — never just the arguments (the old behaviour).
    ``within`` names the work that a repeated call repeats, " in this
    investigation". The hunt page reads this formatter too and passes none.
    """
    noun = _TOOL_NOUN.get(tool_name) or tool_label(tool_name)
    if result is None and terminal:
        # The run ended, so no call of it runs.
        return f"{noun}: {NO_RESULT_RECORDED}", f"query: {_compact(args)}" if args else (
            "no arguments"
        )
    # soc-ai refused the call, so no tool ran. The expander states the reason.
    refused = is_refused_call(result)
    outcome = "refused" if refused else None
    if tool_name == "t_host_dossier" and not refused:
        outcome = _dossier_outcome(result)
    ste = _ste_tool_summary(tool_name, args, result)
    title = f"{noun}: {outcome or (_compact(ste) if ste else None) or _tool_outcome(result)}"

    lines: list[str] = []
    headline_key: str | None = None
    if refused:
        headline_key = "message"
        lines.append(f"refused: {result.get('message') or 'soc-ai refused the call.'}")
    elif timeline_labels.is_tool_error(result):
        # A failed call leads with the failure and its reason. The analytic
        # tool answers could_not_run with the analytic's own ``status`` beside
        # the error, so the generic headline below read "result: live" and the
        # operator never saw why the call failed.
        code = result["error"]
        lines.append(f"failed: {_compact(code)}" if isinstance(code, str) else "failed")
        for k in ("detail", "message", "hint"):
            reason = result.get(k)
            if isinstance(reason, str) and reason.strip():
                headline_key = k
                lines.append(f"reason: {_compact(reason)}")
                break
    elif ste is not None:
        headline_key = "hint" if tool_name in _STE_REPLACES_HINT else "summary"
        lines.append(f"result: {ste}")
    elif (unread := _no_new_read(result, within)) is not None:
        headline_key = "hint"
        lines.append(f"result: {unread[1]}")
    elif isinstance(result, dict):
        # The full answer first. The title holds only the short outcome.
        for k in ("summary", "verdict", "status", "note", "hint"):
            if result.get(k):
                headline_key = k
                lines.append(f"result: {_compact(result[k])}")
                break
    lines.append(f"query: {_compact(args)}" if args else "no arguments")
    if isinstance(result, dict):
        extra = []
        geo = result.get("geoip") if isinstance(result.get("geoip"), dict) else None
        asn = result.get("asn") if isinstance(result.get("asn"), dict) else None
        if geo and geo.get("country_name"):
            extra.append(str(geo["country_name"]))
        if asn and asn.get("asn_org"):
            extra.append(str(asn["asn_org"]))
        if result.get("cloud_provider"):
            extra.append(str(result["cloud_provider"]))
        # Don't repeat the hint if it was already the headline line.
        if headline_key != "hint" and result.get("hint"):
            extra.append(_compact(result["hint"]))
        if extra:
            lines.append(" · ".join(extra))
    return title, "\n".join(lines)


# The rows of a tool result that a step sends to the page (review 1, F1). The
# store keeps the result as the model saw it, at most 12 KiB, so the rows are
# few. The bound keeps the payload of a page with many steps small.
STEP_ROWS_BOUND = 50
# The keys of a clamped result that describe the cut. They are no row data.
_CLAMP_KEYS = frozenset({"truncated", "shown", "total", "note"})


def _flat_fields(doc: Mapping[str, Any], prefix: str = "") -> dict[str, str]:
    """A document as dotted field names and whole string values.

    A value is never cut: the page wraps a long value. A list of plain values
    joins with a comma. Any other list stays JSON. A secret in a value is
    scrubbed, as the title and the detail of a step are.
    """
    out: dict[str, str] = {}
    for key, value in doc.items():
        name = f"{prefix}{key}"
        if not isinstance(key, str) or key.startswith("__"):
            continue
        if isinstance(value, Mapping):
            out.update(_flat_fields(value, f"{name}."))
            continue
        if value is None or value in ("", [], {}):
            continue
        if isinstance(value, list) and all(isinstance(v, (str, int, float, bool)) for v in value):
            text = ", ".join(str(v) for v in value)
        else:
            text = _compact(value)
        out[name] = scrub_secrets(text)
    return out


def _step_rows(
    tool_name: str, result: Any
) -> tuple[list[StepRowOut], tuple[int, bool] | None] | None:
    """The rows a tool returned to the model, and the count of :func:`_count_found`.

    A list result is a list of rows (a Zeek pivot). An envelope keeps its rows
    under ``hits``, ``items`` or ``rows`` (an event search). A raw event read
    is one row. Other results, a failed call and an empty list give None.
    """
    if tool_name in _WRITE_TOOLS or result is None:
        return None
    found: tuple[int, bool] | None = None
    docs: list[Any]
    if isinstance(result, list):
        docs = result
    elif isinstance(result, dict):
        if timeline_labels.is_tool_error(result) or result.get("prefetch_already_has_this"):
            return None
        inner = next(
            (result[k] for k in ("hits", "items", "rows") if isinstance(result.get(k), list)),
            None,
        )
        if inner is not None:
            docs = inner
            found = _count_found(result)
        elif tool_name == "t_get_event_raw":
            docs = [{k: v for k, v in result.items() if k not in _CLAMP_KEYS}]
        else:
            return None
    else:
        return None
    rows: list[StepRowOut] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        # A raw Elasticsearch hit carries its id beside its source.
        source = doc.get("_source") if isinstance(doc.get("_source"), dict) else None
        body = source if source is not None else doc
        doc_id = doc.get("_id") if isinstance(doc.get("_id"), str) else None
        fields = _flat_fields({k: v for k, v in body.items() if k not in ("_id", "_index")})
        if fields:
            rows.append(StepRowOut(id=doc_id, fields=fields))
    if not rows:
        return None
    return rows, found


def _step_evidence(tool_name: str, args: Any, result: Any, so_host: str | None) -> dict[str, Any]:
    """The outcome, the row fields and the Hunt link of a tool step (F1), as
    fields of :class:`TimelineStepOut`."""
    out: dict[str, Any] = {"huntUrl": _hunt_url(so_host, tool_name, args)}
    out["failed"], out["refused"] = _step_outcome(result)
    found_rows = _step_rows(tool_name, result)
    if found_rows is not None:
        rows, found = found_rows
        out["rows"] = rows[:STEP_ROWS_BOUND]
        out["rowsSeen"] = len(rows)
        if found is not None:
            out["rowsFound"] = found[0]
            out["rowsFoundAtLeast"] = found[1] or None
        out["rowsBound"] = STEP_ROWS_BOUND if len(rows) > STEP_ROWS_BOUND else None
    return out


def _hunt_url(so_host: str | None, tool_name: str, args: Any) -> str | None:
    """The same query on the Hunt page of Security Onion, or None.

    None when the settings name no grid address, or the tool has no query
    that Hunt can read. The link carries the query and no time range, so Hunt
    opens it on its own default range.
    """
    host = str(so_host or "").rstrip("/")
    if not host or not isinstance(args, dict):
        return None
    query: str | None = None
    if tool_name == "t_query_events_oql" and isinstance(args.get("query"), str):
        query = args["query"].strip() or None
    elif tool_name == "t_query_zeek_logs" and isinstance(args.get("community_id"), str):
        query = f'network.community_id:"{args["community_id"]}"'
    elif tool_name == "t_get_event_raw" and isinstance(args.get("event_id"), str):
        query = f'_id:"{args["event_id"]}"'
    if not query:
        return None
    return f"{host}/#/hunt?q={quote(query, safe='')}"


_VERDICT_WORDS = {
    "true_positive": "a true positive",
    "false_positive": "a false positive",
    "needs_more_info": "needs more info",
    "inconclusive": "no verdict",
}


def _verdict_words(verdict: Any) -> str:
    """A verdict code as words in a sentence: "a false positive"."""
    return _VERDICT_WORDS.get(str(verdict or ""), str(verdict or "no verdict").replace("_", " "))


# Why the investigation loop ran, as a sentence (R2 STE 5). The codes come from
# the orchestrator's loop_reason and soc_ai.agent.budget.ClassPlan.reason.
_LOOP_REASONS = {
    "deep_rerun": "An analyst asked for a deep investigation.",
    "analyst_run": "An analyst asked for this investigation.",
    "hunt_subject": "The investigation examines a hunt.",
    "fast_triage_disabled": "Fast triage is off. Every alert gets the full investigation.",
    "session_true_positive_stands": "A true positive stands on the same connection.",
    "round1_cannot_settle": "The first pass cannot settle this alert.",
    "gate_would_change": "An evidence gate can change the first-pass verdict.",
    "verdict_not_evidence_backed": "The first-pass verdict has no evidence behind it.",
    "no_dispositive_template": "No pattern settles this alert.",
    "dispositive_template": "A pattern settles this alert.",
}


# The trigger behind ``definitely_investigate``, from the loop event (V1-A1).
# The code had one sentence, "an exploit or malware signal", for three
# triggers. An NTLMv1 alert sent to the loop by a provisional template read
# as malware. A stored run without the field gets the neutral sentence.
_DI_TRIGGERS = {
    "malware_rule": "The alert has an exploit or malware signal.",
    "host_concurrent_threat": "Another alert on the same host signals a threat.",
    "provisional_template": (
        "A pattern proposed a false positive. The pattern cannot close the alert without evidence."
    ),
}
_DI_NO_TRIGGER = "A soc-ai rule sends this alert to the full investigation."


def _loop_reason(code: Any, trigger: Any = None) -> str:
    text = str(code or "").strip()
    if not text:
        return ""
    if text == "definitely_investigate":
        known = _DI_TRIGGERS.get(trigger) if isinstance(trigger, str) else None
        return known or _DI_NO_TRIGGER
    return _LOOP_REASONS.get(text, text.replace("_", " ").capitalize() + ".")


def _percent(ratio: Any) -> str:
    """A 0..1 ratio as a whole percent: "83%", never 0.8333333333333334."""
    if isinstance(ratio, bool) or not isinstance(ratio, int | float):
        return "unknown"
    return f"{round(float(ratio) * 100)}%"


_AUTO_ACK_SKIP_REASON = {
    "high_stakes": "high stakes",
    "below_threshold": "confidence below the threshold",
    "no_investigation": "the investigation retrieved nothing",
    "uncited": "no citation resolves",
    "ioc_hit": "an indicator matched a blocklist or MISP",
    "ioc_unread": "soc-ai could not read the blocklist and MISP results",
    FLOW_UNREAD: "soc-ai could not read the records of the connection",
    "promoted_finding": "a promoted finding has no alert",
    "oracle_dissent": "the Oracle disagreed without evidence",
    "oracle_other_verdict": "the Oracle gave another verdict",
    "analyst_verdict": "an analyst set a different verdict",
    "analyst_verdict_unknown": "soc-ai could not read the analyst verdict",
    "earlier_true_positive": "an earlier investigation gave a true positive",
    "earlier_runs_unread": "soc-ai could not read the earlier investigations",
}


def _auto_ack_skip_reason(p: dict[str, Any]) -> str:
    reason = str(p.get("reason") or "")
    if reason == "ioc_unread" and p.get("cause") == FLOW_UNREAD:
        reason = FLOW_UNREAD
    return _AUTO_ACK_SKIP_REASON.get(reason, reason.replace("_", " ") or "no reason recorded")


def _report_detail(p: dict[str, Any]) -> str:
    """The verdict step: the summary. The title states the verdict.

    The detail opened with the code, "false_positive (0.8)" (V1-A4).
    """
    summary = p.get("summary")
    if isinstance(summary, str) and summary.strip():
        return summary.strip()
    conf = p.get("confidence")
    at = f" at {conf:.2f}" if _is_number(conf) else ""
    return f"soc-ai reached {_verdict_words(p.get('verdict'))}{at}. The report has no summary."


def _downgrade_detail(p: dict[str, Any]) -> str | None:
    """A gate that changed the verdict, in words. The step showed its JSON.

    None on a payload without both verdicts, so the stored text stays.
    """
    before, after = p.get("original_verdict"), p.get("downgraded_verdict")
    if not (isinstance(before, str) and isinstance(after, str)):
        return None
    lines = [
        f"soc-ai changed the verdict from {_verdict_words(before)} to {_verdict_words(after)}."
    ]
    reason = p.get("reason")
    if isinstance(reason, str) and reason.strip():
        lines.append(f"Reason: {reason.strip()}")
    summary = p.get("original_summary")
    if isinstance(summary, str) and summary.strip():
        lines.append(f"The summary before the change: {summary.strip()}")
    return "\n".join(lines)


def _impact_detail(p: dict[str, Any]) -> str:
    """The impact guard, in words (H2). The verdict does not change."""
    before, after = p.get("original_impact"), p.get("settled_impact")
    lines = [
        f"soc-ai changed the impact from {before} to {after}. The verdict does not change."
        if isinstance(before, str) and isinstance(after, str)
        else "soc-ai changed the impact. The verdict does not change."
    ]
    reason = p.get("reason")
    if isinstance(reason, str) and reason.strip():
        lines.append(f"Reason: {reason.strip()}")
    return "\n".join(lines)


def _template_rationale(template_id: Any, rationale: Any) -> str:
    """The rationale of the template, as the timeline shows it.

    The model reads the internal-traffic rationale as the grounds of the
    candidate, so the template keeps its text. Its "likely benign east-west
    traffic" is a conclusion with no fact behind it, and the timeline states
    the facts only (V1-A5). Four stored wordings exist. Each states whether
    the blocklist answered.
    """
    text = rationale if isinstance(rationale, str) else ""
    if template_id != "clean_internal_traffic" or "east-west" not in text:
        return text
    if "not loaded" in text:
        return (
            "Both hosts are internal. The blocklist was not loaded. "
            "No indicator reached threat intel."
        )
    return "Both hosts are internal. The blocklist answered with no hit."


_EM_DASH = chr(0x2014)
# "- <ip> (<label>) <em dash> no dossier: ..." and "... <em dash> role: ...",
# the two head lines of the dossier block (soc_ai/dossier/prompt.py). The
# model reads the block, so the timeline maps the lines it shows (V1-A5).
_DOSSIER_NONE_RE = re.compile(rf"^- (?P<head>.+?) {_EM_DASH} no dossier:.*$")
_DOSSIER_ROLE_RE = re.compile(rf"^- (?P<head>.+?) {_EM_DASH} role: (?P<rest>.*)$")


def _dossier_line_words(line: str) -> str:
    """One host head line without the dash and the "not evidence" contrast."""
    if m := _DOSSIER_NONE_RE.match(line):
        return (
            f"- {m.group('head')}: soc-ai has no dossier for this address. "
            "The network sweep has no record of it."
        )
    if m := _DOSSIER_ROLE_RE.match(line):
        return f"- {m.group('head')}: role {m.group('rest')}"
    return line


def _dossier_event_detail(p: dict[str, Any]) -> str:
    """The prompt's dossier block, as text an analyst reads.

    The payload is the audit record: a host-to-role map and the markdown block
    the model saw. The raw JSON put a "## Host dossier" heading inside a code
    box (P11). The hosts come first, then the block without its headings.
    """
    raw_hosts = p.get("hosts")
    hosts: dict[str, Any] = raw_hosts if isinstance(raw_hosts, dict) else {}
    lines: list[str] = []
    if hosts:
        lines.append("Hosts: " + ", ".join(f"{ip} ({role})" for ip, role in hosts.items()))
    omitted = p.get("hosts_omitted")
    if isinstance(omitted, int) and omitted > 0:
        lines.append(f"{omitted} more host(s) not described.")
    block = p.get("block")
    if isinstance(block, str) and block.strip():
        text = "\n".join(_dossier_line_words(ln) for ln in _dossier_host_lines(block)).strip()
        if text:
            lines.append(_compact(text))
    return "\n".join(lines) or "The dossier block was empty."


def _dossier_host_lines(block: str) -> list[str]:
    """The host lines of the dossier block, without the model instructions.

    The block opens with a heading, an intro and the writing-style rule, all
    addressed to the model ("Do not cite these lines", "call
    `t_host_dossier`", "Write for the analyst"). The timeline showed them to
    the analyst (dogfood 2026-10-19, R2-D6). A host line starts with "- " at
    the margin, and its detail lines are indented under it. The trailing
    "omitted" line is an instruction too, and ``hosts_omitted`` states it.
    """
    out: list[str] = []
    in_host = False
    for ln in block.splitlines():
        if ln.startswith("- "):
            in_host = not ln.startswith("- (+")
            if in_host:
                out.append(ln)
        elif in_host and ln.startswith("  ") and ln.strip():
            out.append(ln)
        else:
            in_host = False
    return out


def _citation_detail(p: dict[str, Any]) -> str:
    """The citation check: the count, the coverage as a percent, each citation.

    The step used to give a count and "Coverage is 1.0." and list none
    of them (P3). A ratio printed raw read 0.8333333333333334 (RL13). A repeated
    citation counts once, as in the cited evidence of the page (final review F9).
    """
    p = timeline_labels.distinct_citation_check(p)
    c = p.get("counts") or {}
    valid, total, cov = c.get("valid", "?"), p.get("total", "?"), p.get("coverage_ratio")
    if p.get("vacuous") or total == 0:
        # Coverage over nothing is not a number. Saying "0/0 (coverage 0.0)"
        # implies the report tried to cite and failed; it did not try.
        return "the report offered no citations"
    lines = [f"{valid} of {total} citations are in the evidence. Coverage is {_percent(cov)}."]
    per = p.get("per_citation")
    for item in per if isinstance(per, list) else []:
        if isinstance(item, dict) and item.get("citation"):
            mark = "in the evidence" if item.get("resolved") else "not found"
            lines.append(f"{mark}: {_citation_words(str(item['citation']))}")
    return "\n".join(lines)


# A tool citation as the model writes it: "tool t_prevalence:result.rarity",
# "(tool t_enrich_ip)" or a bare "t_x:result.y". The step listed the tool id
# and the result key, "prefetch_already_has_this" among them (V1-A4).
_TOOL_CITATION_RE = re.compile(
    r"^\(?\s*(?:tool\s+)?(?P<tool>t_[A-Za-z0-9_]+)\s*(?::\s*(?P<path>[^)]*?))?\s*\)?$"
)
# Result keys that are an instruction to the model, as what they mean.
_CITED_RESULT_WORDS = {"prefetch_already_has_this": "the events soc-ai already loaded"}


def _citation_words(citation: str) -> str:
    """A tool citation in words: "Prevalence check: rarity".

    A field path and a document id stay as they are: the analyst opens them.
    """
    m = _TOOL_CITATION_RE.match(citation.strip())
    if m is None:
        return _compact(citation)
    tool = m.group("tool")
    noun = _TOOL_NOUN.get(tool) or tool_label(tool)
    path = (m.group("path") or "").strip()
    path = "" if path == "result" else path.removeprefix("result.")
    if not path:
        return noun
    return f"{noun}: {_CITED_RESULT_WORDS.get(path, path.replace('_', ' '))}"


def _auto_ack_detail(p: dict[str, Any]) -> str:
    """The auto-acknowledge write, in words. The step showed its raw JSON (V1-A4)."""
    es_id = p.get("es_id")
    alert = f"alert {es_id}" if isinstance(es_id, str) and es_id else "the alert"
    if p.get("success") is False:
        return f"soc-ai tried to acknowledge {alert} in Security Onion. The write failed."
    out = f"soc-ai acknowledged {alert} in Security Onion."
    conf, threshold = p.get("confidence"), p.get("threshold")
    if _is_number(conf) and _is_number(threshold):
        out += f" The confidence {conf:.2f} is at or above the threshold {threshold:.2f}."
    return out


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _special_step(kind: str, p: dict[str, Any]) -> tuple[str, str] | None:
    """Title and detail for the kinds whose payload is machine data (P11)."""
    if kind == "auto_ack":
        return timeline_labels.title_for(kind, p), _auto_ack_detail(p)
    if kind.endswith("_downgrade") and (down := _downgrade_detail(p)) is not None:
        return timeline_labels.title_for(kind, p), down
    if kind == "impact_evidence_downgrade":
        return timeline_labels.title_for(kind, p), _impact_detail(p)
    if kind == "auto_ack_skipped":
        reason = _auto_ack_skip_reason(p)
        return (
            f"Auto-acknowledge skipped: {reason}",
            f"soc-ai did not acknowledge the alert. The reason is {reason}.",
        )
    if kind == "inherited_ack_hold":
        return timeline_labels.title_for(kind, p), _inherited_hold_detail(p)
    if kind == "host_dossier":
        raw_hosts = p.get("hosts")
        n = len(raw_hosts) if isinstance(raw_hosts, dict) else 0
        return (
            f"{tool_label('t_host_dossier')}: asset context for {n} host{'' if n == 1 else 's'}",
            _dossier_event_detail(p),
        )
    if kind == "earlier_verdicts":
        return timeline_labels.title_for(kind, p), _earlier_verdicts_detail(p)
    return None


# The alerts that the step of a hold names. The title states the count.
_HELD_ALERTS_NAMED = 5


def _inherited_hold_detail(p: dict[str, Any]) -> str:
    """The cause of the hold, its indicators and the first alerts that it keeps open."""
    from soc_ai.store.investigations import HeldInheritedAlert  # noqa: PLC0415 - lazy
    from soc_ai.webui.rule_decisions import held_alerts_sentence  # noqa: PLC0415 - cycle

    entries = [e for e in p.get("alerts") or [] if isinstance(e, dict) and e.get("alert_id")]
    if not entries:
        return ""
    sentence = held_alerts_sentence(
        [
            HeldInheritedAlert(
                alert_es_id=str(e["alert_id"]),
                reason=str(p.get("reason") or ""),
                indicators=tuple(str(i) for i in e.get("indicators") or []),
                cause=_str_or_none(p.get("cause")),
                more=bool(p.get("more")),
            )
            for e in entries
        ]
    )
    named = [str(e["alert_id"]) for e in entries[:_HELD_ALERTS_NAMED]]
    rest = len(entries) - len(named)
    more = f" and {rest} more" if rest else ""
    return f"{sentence} {'Alert' if len(entries) == 1 else 'Alerts'}: {', '.join(named)}{more}."


def _earlier_verdicts_detail(p: dict[str, Any]) -> str:
    """The counts of each verdict, as the prompt states them. Context, never evidence."""
    counts = p.get("counts")
    tally = ", ".join(
        f"{n} {str(v).replace('_', ' ')}"
        for v, n in sorted(
            (counts or {}).items() if isinstance(counts, dict) else [],
            key=lambda kv: (-int(kv[1] or 0), str(kv[0])),
        )
        if isinstance(n, int) and n > 0
    )
    days = p.get("window_days")
    window = f" in the last {days} days" if isinstance(days, int) and days > 0 else ""
    return (
        f"Earlier verdicts of soc-ai on this rule and pair{window}: {tally or 'none'}. "
        "The model read them as context. They are not evidence."
    )


def _machine_names_detail(p: dict[str, Any]) -> str:
    """The name check, in words: each name that no record holds, and what took its place.

    With no address the text claims no removal. The check keeps a sentence when it is
    not sure that the word names a machine, and the event does not say which case applied.
    """
    names = p.get("names")
    return "\n".join(
        f"No record holds the machine name {n['name']}. "
        + (
            f"soc-ai wrote the address {n['address']} in its place."
            if n.get("address")
            else "soc-ai knows no address for it."
        )
        for n in (names if isinstance(names, list) else [])
        if isinstance(n, dict) and n.get("name")
    )


# The kinds whose detail one function builds.
_DETAIL_BUILDERS: dict[str, Callable[[dict[str, Any]], str]] = {
    "triage_report": _report_detail,
    "citation_validation": _citation_detail,
    "machine_name_grounding": _machine_names_detail,
}


def _detail_for(kind: str, p: dict[str, Any] | None, result: Any = None) -> str:
    """A human-readable details+outcome line per event (vs a raw JSON dump)."""
    p = p or {}
    if (build := _DETAIL_BUILDERS.get(kind)) is not None:
        return build(p)
    if kind in ("enriched_alert_context", "alert_context"):
        enr = p.get("enrichments") or {}
        prof = p.get("host_alert_profile") or {}
        n_enr = len(enr) if isinstance(enr, dict) else 0
        if p.get("subject") == "hunt":
            # D2. The step loaded the hunt and the documents its findings
            # cite. The alert profile of the one anchor document says nothing
            # about a hunt that spans several.
            docs = p.get("subject_documents")
            n_docs = len(docs) if isinstance(docs, list) else 0
            return (
                "soc-ai loaded the hunt's findings and the "
                f"{_times(n_docs, 'event', 'events')} they cite. "
                f"soc-ai enriched {_times(n_enr, 'indicator', 'indicators')}."
            )
        # "Enriched N indicators" reads as N reputation checks. Say when it was not.
        gap = _feed_gap(list(enr.values()), n_enr) if isinstance(enr, dict) else ""
        # One fact per sentence, and a count with its own plural (V1-A5).
        types = (
            f" Alerts of {_times(len(prof), 'rule name', 'rules name')} the host in the window."
            if isinstance(prof, dict) and prof
            else ""
        )
        return (
            f"soc-ai loaded the alert. soc-ai enriched "
            f"{_times(n_enr, 'indicator', 'indicators')}.{types}{gap}"
        )
    if kind == "decision_template_match":
        if p.get("skipped") == "hunt_subject":
            return "A decision template matches an alert rule class. A hunt has none."
        if p.get("matched"):
            conf = p.get("confidence")
            at = f" at {conf:.2f}" if isinstance(conf, int | float) else ""
            return (
                f"The investigation matched the {_template_label(p.get('template_id'))} pattern. "
                f"The pattern gives {_verdict_words(p.get('verdict'))}{at}. "
                f"{_template_rationale(p.get('template_id'), p.get('rationale'))}"
            ).strip()
        return "No pattern settles this alert, so soc-ai investigates it with its tools."
    if kind == "investigation_loop_entered":
        # The first pass is skipped on most alerts, so there is often no
        # round-1 verdict. Say nothing rather than "Round 1 was None at None".
        why = _loop_reason(p.get("reason"), p.get("trigger"))
        if p.get("round1_verdict") is None:
            return f"{why} soc-ai skipped the first pass.".strip()
        conf = p.get("round1_confidence")
        at = f" at {conf:.2f}" if isinstance(conf, int | float) else ""
        return (
            f"{why} The first pass reached {_verdict_words(p.get('round1_verdict'))}{at}."
        ).strip()
    if kind == "template_grounds_adopted":
        cites = p.get("citations") or []
        return f"{p.get('template_id')} grounds recorded as the citations: {', '.join(cites)}"
    if kind == "citation_cap":
        return (
            f"confidence {timeline_labels.confidence_text(p.get('original_confidence'))} → "
            f"{timeline_labels.confidence_text(p.get('capped_confidence'))} "
            "to respect citation coverage"
        )
    if kind == "investigation_transcript":
        ev = p.get("evidence") or []
        return f"{p.get('tentative_summary', '')}\nevidence gathered: {len(ev)} item(s)".strip()
    if kind == "error":
        return _compact(p.get("message") or p.get("error") or "")
    if kind == "session_start":
        # The pipeline name is an internal label (R2 STE 6). The row says
        # enough without it.
        return ""
    if kind == "context_trimmed":
        return _compact(p.get("detail") or "")
    if kind == "prior_outcomes":
        # E4.2 memory recall: compact verdict/tier chips, framed the way the
        # prompt frames them — context the model saw, never evidence.
        items = p.get("items") or []
        chips = ", ".join(
            f"{it.get('verdict')} ({it.get('matched_on')})" for it in items if isinstance(it, dict)
        )
        return (
            f"Context only. This is never evidence. The synthesizer saw "
            f"{p.get('count')} prior verdict(s) within {p.get('window_days')} days: {chips}"
        )
    if kind == "session_prior":
        # The same conversation, already read. Named rather than tallied: the
        # analyst needs the id to open the other investigation, which is the
        # whole point of telling them the two are related.
        items = p.get("items") or []
        chips = ", ".join(
            f"{_verdict_words(it.get('verdict'))} ({it.get('id')})"
            for it in items
            if isinstance(it, dict)
        )
        minutes = p.get("window_minutes")
        window = (
            f" in the last {minutes // 60} hours"
            if isinstance(minutes, int) and minutes >= 120 and minutes % 60 == 0
            else f" in the last {minutes} minutes"
            if isinstance(minutes, int) and minutes > 0
            else ""
        )
        return (
            f"An earlier investigation on another alert of this connection reached {chips}{window}."
        )
    if kind == "analyst_verdict":
        who = p.get("analyst") or "An analyst"
        return (
            f"{who} set the verdict of this alert to {_verdict_words(p.get('verdict'))} "
            f"on investigation {p.get('id')}. The investigation read this verdict as context."
        )
    if kind == "session_verdict_conflict":
        return (
            "Held at needs more info. Investigation "
            f"{p.get('prior_investigation_id') or 'of an earlier alert'} "
            "already reached a true positive on this connection. A false positive "
            "cannot stand on it."
        )
    if kind == "chat_memory":
        # Chat-transcript recall: source/role chips only — the payload carries
        # no snippet text (it lives in the prompt), and the framing repeats the
        # operator's hard rule so the timeline can't oversell a chat opinion.
        items = p.get("items") or []
        chips = ", ".join(
            f"{it.get('source')} ({it.get('role')})" for it in items if isinstance(it, dict)
        )
        return (
            f"Context only. This is never evidence. The synthesizer saw "
            f"{p.get('count')} past chat excerpt(s) within {p.get('window_days')} days: {chips}"
        )
    return _compact(p)


class RuleDecisionReceiptOut(BaseModel):
    """The rule decision that carried out an acknowledge (round 3, RS6).

    ``id`` is the id of the decision, ``at`` the ISO UTC time of the receipt,
    and ``href`` the page of the rule.
    """

    id: int
    at: str | None = None
    href: str | None = None


class RuleDecisionRefOut(BaseModel):
    """The rule decision that waits for an open false positive (round 3, RS6).

    ``href`` is the page of the rule, ``count`` the open false positives of
    the rule, and ``group`` the group of this one: ``confident`` or ``weak``.
    """

    href: str
    count: int
    group: str


class RecommendedActionOut(BaseModel):
    id: str
    title: str
    tag: str
    rationale: str
    # Always None/False since the approval gate was removed — kept because the
    # frontend still reads these fields (its removal is a separate task).
    token: str | None = None
    pending: bool = False
    # True when this action was already carried out by the system (e.g. auto-ack
    # fired on a high-confidence FP). The UI renders it as done, NOT actionable —
    # the analyst must not be offered an "Acknowledge" button for an already-acked
    # alert. Durable: derived from the persisted event stream, not client state.
    applied: bool = False
    # Short human label for WHY it reads as done ("Already acknowledged",
    # "Already on a case"). With one of these two, ``appliedBy`` is the person
    # whose press found the work done, and that press wrote nothing.
    # None keeps the UI's default auto-ack wording.
    appliedNote: str | None = None
    # Why a PENDING ack is waiting for a human when auto-ack is otherwise armed
    # (severity/exploit-class guard, confidence below the threshold, nothing
    # retrieved, or a report that cites nothing that resolves) — from the
    # persisted auto_ack_skipped event. None when auto-ack simply doesn't
    # apply. Two identical-looking ack cards behaving differently with no
    # explanation was a dogfood trust finding (2026-07-15). A pending escalate:
    # the case of an earlier escalate that got no answer from Security Onion
    # (soc_ai.webui.no_answer.claim_note).
    pendingNote: str | None = None
    # A pending escalate: the time in UTC until which soc-ai opens no case for
    # the alert, because an earlier escalate got no answer. The card offers no
    # write before it. None when nothing holds the alert.
    heldUntil: datetime | None = None
    # Who or what carried the action out, and when (dogfood 2026-10-06, S3).
    # "auto-ack" for the unattended ack, else the caller the execute route
    # recorded. ``appliedAt`` is ISO UTC. Both stay set on an ack the grid
    # no longer shows acknowledged, so the card can name the earlier write
    # while it offers the ack again.
    appliedBy: str | None = None
    appliedAt: str | None = None
    # What the write did, from the stored receipt ("Acknowledged 9 alerts of
    # this rule from the last 7 days.").
    appliedDetail: str | None = None
    # An analyst dismissed the recommendation (dogfood 2026-10-06, first hour
    # S4). Stored, so a reload and a second analyst see it. An undo clears it.
    dismissed: bool = False
    dismissedBy: str | None = None
    dismissedAt: str | None = None
    # Why the card offers no write for this action. The rule is
    # :func:`soc_ai.api.webui.action_rules.action_block`, the one the row of
    # the pending-action list, the needs-you count and the execute route read.
    # Dismiss stays on. None when the console may execute the action.
    blockedReason: str | None = None
    # The code of the rule behind ``blockedReason``, the one the execute route
    # answers with: ``no_case_for_comment``, ``no_campaign_case``, ``campaign``
    # and the others of :mod:`soc_ai.api.webui.action_rules`. The card reads it
    # for the one step that lifts the block. None with no block.
    blockedCode: str | None = None
    # The Security Onion case of the action, from the records of soc-ai. A
    # done escalate: the case that the press opened or found. A comment: the
    # case that the press writes to, or wrote to. ``caseFrom``
    # says where the case of an open comment comes from: ``escalate`` for the
    # case that this investigation opened, ``campaign`` for the case of the
    # campaign that holds it. Both are None when no case is known.
    case: CaseRefOut | None = None
    caseFrom: str | None = None
    # An open comment: the text that the press writes to the case
    # (:func:`comment_text`). None on each other action.
    commentText: str | None = None
    # A note on an action that stays executable and waits on no one
    # (:func:`soc_ai.api.webui.action_rules.action_note`). ``noteCode`` is
    # ``campaign`` for a run that a campaign holds: ``note`` reads "Part of
    # the campaign <title>. Decide on the campaign." and ``noteHref`` opens
    # the campaign. All three are None on every other action.
    noteCode: str | None = None
    note: str | None = None
    noteHref: str | None = None
    # True when the action waits for a person: the one rule of Needs you
    # (:func:`soc_ai.api.webui.action_rules.run_requests` and
    # :func:`~soc_ai.api.webui.action_rules.action_waits`). The run page
    # counts these in "N actions wait for you", so the page states only work
    # that Needs you lists. An open acknowledge of a false positive is no
    # such action: the analyst may press it, and nothing waits on it.
    waits: bool = False
    # The rule decision whose receipt carried out this acknowledge, or null
    # (round 3, RS6). The card reads "The analyst acknowledged this with the
    # rule decision of {time}." with the link.
    ruleDecisionReceipt: RuleDecisionReceiptOut | None = None


# A verdict code as the words of a sentence: "set the verdict to false positive".
_VERDICT_NAMES = {
    "true_positive": "true positive",
    "false_positive": "false positive",
    "needs_more_info": "needs more info",
    "inconclusive": "no verdict",
    "untriaged": "no verdict",
}


def _verdict_name(verdict: str | None) -> str:
    return _VERDICT_NAMES.get(verdict or "", (verdict or "no verdict").replace("_", " "))


def analyst_verdict_block(
    tag: str,
    run_verdict: str | None,
    analyst_verdict: str | None,
    analyst_by: str | None,
) -> str | None:
    """Why the console offers no write for an action, under the analyst verdict rule.

    The one rule for the action card of the run page and for the row of the
    pending-action list, so the two surfaces cannot drift. A write never acts
    against an analyst verdict. The analyst verdict stands on the alert over
    every run of it (dogfood 2026-10-19, R2-D1). The rule fires in two cases:

    * The analyst verdict differs from the verdict of this run. An override
      of this run makes the actions follow the analyst.
    * The action is an ack, and the analyst verdict is not false positive.
      soc-ai does not acknowledge an alert that an analyst set to true positive.

    ``tag`` is the tag of the action: "ack", "escalate" or "comment". None
    when no analyst verdict stands, or when the action agrees with it.
    """
    if not analyst_verdict:
        return None
    who = analyst_by or "An analyst"
    head = f"{who} set the verdict of this alert to {_verdict_name(analyst_verdict)}."
    if analyst_verdict != run_verdict:
        return (
            f"{head} This investigation reached {_verdict_name(run_verdict)}. "
            "Override the verdict of this investigation to act."
        )
    if tag == "ack" and analyst_verdict != "false_positive":
        return f"{head} soc-ai does not acknowledge an alert with that verdict."
    return None


class CaseRefOut(BaseModel):
    """One Security Onion case, and where its console shows it.

    The wire shape of ``routes_alerts.CaseLinkOut``. ``url`` is None when the
    settings name no Security Onion host.
    """

    id: str
    url: str | None = None


# ``RecommendedActionOut.case`` names the model above before it exists.
RecommendedActionOut.model_rebuild()


class WaitingActionOut(BaseModel):
    """One recommended action that waits for a person, as a list row carries it.

    The Investigations list filtered to the waiting actions offers Execute and
    Dismiss on the row (dogfood 2026-10-19, R1-I1). The analyst opened each run
    to act, and came back: two page changes per run. ``index`` is the position
    in the report, the key of the action routes. ``executable`` is False when
    the row must not offer Execute, and ``reason`` then says why. Dismiss
    writes nothing to Security Onion, and the row offers it for every action.
    """

    id: str
    index: int
    # "ack", "escalate" or "comment": the tag of the action card.
    type: str
    label: str
    # The rule of the alert for an ack or an escalate. The case id for a comment.
    target: str | None = None
    # "alert", "case", "finding" or "lead": what the action acts on. A run
    # that a promotion landed names a finding or a lead (V3-N4).
    targetType: str | None = None
    rationale: str = ""
    executable: bool = True
    reason: str | None = None
    # The escalate of a finding only: an earlier press recorded no result and
    # the finding is on no case. The scope route answers ``retry`` for the same
    # record. The row then offers no Escalate and links to the investigation,
    # whose card offers "Try again".
    retry: bool = False
    # A comment: the text that the press writes to the case, as on its card
    # (:func:`comment_text`). None on each other action.
    commentText: str | None = None


class StepRowOut(BaseModel):
    """One row that a tool returned to the model (F1)."""

    # The document id when the tool kept it. The page opens the document.
    id: str | None = None
    # Dotted field name to the whole value, in the order of the tool result.
    fields: dict[str, str]


class EarlierReceiptOut(BaseModel):
    """One act of a person that no action of the page states any more."""

    action: str
    by: str | None = None
    at: str
    # The case of an escalate or a comment, when soc-ai has it on record.
    caseId: str | None = None
    # True when the press found its work done. None when the record cannot tell.
    already: bool | None = None
    # The press opened ``caseId`` for this campaign, and the case holds the alert
    # (CI-10). No press on this investigation did it.
    campaignTitle: str | None = None


class TimelineStepOut(BaseModel):
    id: str
    group: str
    title: str
    time: str = ""
    detail: str = ""
    # The tool of a tool call step, such as ``t_prevalence``. The page scrolls
    # a tool citation of the report to this step (K1). None on other steps.
    tool: str | None = None
    # True when the tool call or the follow-up check of the step failed. The
    # title of a follow-up check never says so, and the page gave it a green
    # tick (panel 1.6.2, F4). None on other steps.
    failed: bool | None = None
    # True when soc-ai refused the call, so no tool ran. None on other steps.
    refused: bool | None = None
    # The rows that the tool returned to the model, at most STEP_ROWS_BOUND
    # (F1). None when the result holds no rows.
    rows: list[StepRowOut] | None = None
    # The count of rows that the model saw. Above len(rows) when the bound cut.
    rowsSeen: int | None = None
    # The count of records that the tool found, when the tool states it. It
    # is above rowsSeen when the tool or the size cap gave the model fewer.
    rowsFound: int | None = None
    # True when the grid stopped its count at rowsFound, so the tool found at
    # least that many records.
    rowsFoundAtLeast: bool | None = None
    # STEP_ROWS_BOUND when the bound cut the rows, else None.
    rowsBound: int | None = None
    # The same query on the Hunt page of Security Onion, when the settings
    # name the grid address.
    huntUrl: str | None = None


# Assistant-message ``meta["kind"]`` values that render as a CARD with a control
# on it (Apply this verdict / Start this hunt) rather than as prose. The registry
# lives next to the serializer that consumes it so a new proposal-producing chat
# registers its kind here and is on the wire — the first one that didn't
# (hunt_proposal, from the Dashboard chat) serialized with kind/messageId/
# proposal all None and the analyst never saw the control.
PROPOSAL_KINDS = frozenset({"verdict_proposal", "hunt_proposal"})

# The meta key of the chat action cards of an answer
# (soc_ai.webui.chat_actions.propose.apply_action_proposal_meta). It is read
# for every kind of message, beside a verdict or a hunt proposal, so a verdict
# card and an action card can share one answer.
ACTION_PROPOSALS_KEY = "action_proposals"
# The most cards one answer carries (plan decision 15).
ACTION_REFS_MAX = 3


def action_refs(meta: dict[str, Any], caller: str | None) -> list[dict[str, Any]] | None:
    """The chat action cards of one answer, for one reader.

    Each entry is ``{"id": proposal_id}``. The entry also holds ``token`` when
    ``caller`` is the operator who asked: a card is personal, and another
    reader of a shared thread gets no token. ``caller`` is the actor name of
    the request (``identify_caller``). None gives no token to anyone.
    """
    from soc_ai.store.action_proposals import owner_key  # noqa: PLC0415 - lazy

    raw = meta.get(ACTION_PROPOSALS_KEY) if isinstance(meta, dict) else None
    if not isinstance(raw, list) or not raw:
        return None
    out: list[dict[str, Any]] = []
    for entry in raw[:ACTION_REFS_MAX]:
        if not isinstance(entry, dict):
            continue
        proposal_id = entry.get("id")
        if not isinstance(proposal_id, int) or isinstance(proposal_id, bool):
            continue
        ref: dict[str, Any] = {"id": proposal_id}
        by, token = entry.get("by"), entry.get("token")
        if (
            caller is not None
            and isinstance(by, str)
            and by
            and isinstance(token, str)
            and owner_key(caller) == owner_key(by)
        ):
            ref["token"] = token
        out.append(ref)
    return out or None


class ChatMessageOut(BaseModel):
    role: str
    text: str
    tools: str | None = None
    # The tools of the answer whose read failed, from the meta key
    # ``failed_tools``: one name for each failed call. None when no read
    # failed, and on an answer stored before the key (HHC-27).
    failedTools: list[str] | None = None
    # The tools of the queries that the grid rejected and that no later query of
    # the tool repaired, from the meta key ``rejected_tools``. None as above.
    rejectedTools: list[str] | None = None
    messageId: int | None = None
    kind: str | None = None
    validation: str | None = None
    objection: str | None = None
    token: str | None = None
    applied: bool | None = None
    proposal: dict[str, Any] | None = None
    # The chat action cards of the answer: ``[{id, token?}]``. ``token`` only
    # for the operator who asked. See :func:`action_refs`.
    actions: list[dict[str, Any]] | None = None
    # The console link of the last list that the answer read, a path of the
    # console only. See :func:`console_href_of`.
    consoleHref: str | None = None
    # The verdict card (soc_ai.api.webui._verdict_card). ``warning`` holds the
    # sentences that the server built from the store before the press, and
    # ``verdictState`` the key of that read, which the press sends back. The
    # investigation chat sets both on an open card that passed the gate.
    warning: list[str] | None = None
    verdictState: str | None = None
    # The press and the Undo of an applied card. ``undoToken`` only for the
    # operator who pressed and for an admin, and only before the undo.
    appliedBy: str | None = None
    appliedAt: str | None = None
    undoToken: str | None = None
    undoneBy: str | None = None
    undoneAt: str | None = None


# The longest console link of a chat answer.
CONSOLE_HREF_MAX = 2000


def console_href_of(meta: dict[str, Any]) -> str | None:
    """The console link of a chat answer, or None. Only a path of the console passes.

    The turn engine writes it from the last list read (dogfood 2026-12-15,
    F3). A link to another host, a scheme or a backslash never reaches the
    wire.
    """
    href = meta.get("console_href") if isinstance(meta, dict) else None
    if not isinstance(href, str) or not href.startswith("/") or href.startswith("//"):
        return None
    if "\\" in href or len(href) > CONSOLE_HREF_MAX:
        return None
    return href


class VerdictChangeOut(BaseModel):
    """The verdict change of a gate, for the one labeled line on the report."""

    gate: str
    fromVerdict: str
    toVerdict: str
    # The reason, in one or two sentences. The page prints it after the label.
    reason: str = ""
    # The evidence the gate looked for and did not find. Open questions lists it.
    missing: list[str] = []
    # Each step that changed the verdict, in pipeline order: the vote and the
    # gates. ``fromVerdict`` above is the verdict of the model.
    steps: list[dict[str, str]] = []


class ImpactChangeOut(BaseModel):
    """The change of the impact guard, for one labeled line on the report (H2).

    The verdict stays a true positive. The model said ``succeeded``, the
    report cites no fetched record with content of the event, and the impact
    reads ``attempted``.
    """

    gate: str
    fromImpact: str
    toImpact: str
    # The reason, in one sentence. The page prints it after the label.
    reason: str = ""
    # The evidence the guard looked for and did not find.
    missing: list[str] = []


# Each check that held a verdict, in the words of the analyst, by the kind of
# the event that the check writes when it fires (review 1, D5). A check writes
# an event only when it changes the verdict, the confidence or the impact.
_HELD_CHECK_WORDS: dict[str, str] = {
    "evidence_gate_downgrade": "The evidence check lowered the verdict.",
    "verdict_floor_rewrite": "The citation check lowered the verdict.",
    "unsupported_decisive_value_downgrade": "The value check lowered the verdict.",
    "ungrounded_host_anchored_tp_downgrade": "The host check lowered the verdict.",
    "malware_rule_name_ungrounded_downgrade": "The rule name check lowered the verdict.",
    "icmp_solicited_downgrade": "The ICMP check lowered the verdict.",
    "machine_name_downgrade": "The machine name check lowered the verdict.",
    "decoy_benign_verdict_refused": "The decoy check refused the false positive.",
    "no_baseline_verdict_refused": "The baseline check refused the false positive.",
    "session_verdict_conflict": "The connection check held the verdict at needs more info.",
    "fast_path_evidence_guard": "The quick path check held the verdict.",
    "fast_path_verdict_cap": "The quick path check capped the verdict.",
    "citation_cap": "The citation check lowered the confidence.",
    "coverage_cap": "The coverage check lowered the confidence.",
    "template_ceiling": "The pattern check capped the confidence.",
    "impact_evidence_downgrade": "The impact check lowered the impact.",
}


# The patterns that settle an alert with no tool call: the templates of
# soc_ai.agent.decision_templates with the authority "dispositive". The stored
# event of a match holds no authority. A test compares the two lists.
_DISPOSITIVE_TEMPLATES = frozenset(
    {"stun_quic_keepalive", "dns_dnssec_housekeeping", "ntp_protocol_housekeeping"}
)


def _no_data_basis(events: list[Any], verdict: str) -> str:
    """What a settled verdict rests on when no tool call of the model returned data.

    The evidence gate has other ways to pass
    (:func:`soc_ai.agent.gates._downgrade_unevidenced_verdict`), and each one
    leaves a mark in the events. Only the tool calls of the Oracle are a pass
    of the evidence check. An older investigation can have no mark, because
    its gate counted the report of the model as a tool call (F2).
    """
    from soc_ai.agent.gates import ioc_hit_indicators  # noqa: PLC0415

    by_kind = {e.kind: (e.payload or {}) for e in events}
    oracle = by_kind.get("oracle_adjudication", {})
    calls = oracle.get("oracle_tool_calls")
    if isinstance(calls, int) and calls >= 1 and not oracle.get("override_withheld"):
        return (
            f"The verdict passed the evidence check: the Oracle made {calls} tool "
            f"{'call' if calls == 1 else 'calls'} that returned data."
        )
    if "icmp_solicited_downgrade" in by_kind:
        return (
            "No tool call returned data. The verdict rests on records that soc-ai gathered "
            "before the model started."
        )
    if "evidence_gate_pivot_exemption" in by_kind:
        return (
            "No tool call returned data. The verdict cites records that soc-ai gathered "
            "before the model started."
        )
    hits = ioc_hit_indicators(by_kind.get("enriched_alert_context"))
    if verdict == "true_positive" and hits:
        return f"No tool call returned data. The threat intel of soc-ai lists {', '.join(hits)}."
    match = by_kind.get("decision_template_match", {})
    resolved = (by_kind.get("citation_validation", {}).get("counts") or {}).get("valid")
    settles = match.get("template_id") in _DISPOSITIVE_TEMPLATES
    if settles and resolved and match.get("verdict") == verdict:
        return (
            "No tool call returned data. The pattern "
            f"{_template_label(match['template_id'])} settles this alert."
        )
    return "No tool call returned data for this verdict."


def _gate_summary_out(report: dict[str, Any], events: list[Any], verdict: str | None) -> str | None:
    """One summary of the evidence checks of the verdict, in analyst words (D5).

    The checks that held the verdict come from their events. The evidence
    check and the citation check pass with no event, so the summary states
    their basis: the tool calls that returned data and the citations that
    resolved. With no data the summary claims no pass of the evidence check
    (:func:`_no_data_basis`). None for a run with no verdict, an analyst verdict and a
    pipeline error, where no check of the model stands.
    """
    # A pipeline error stores its marker under ``resolution`` too.
    if not verdict or report.get("resolution"):
        return None
    kinds = {e.kind for e in events}
    if verdict != "true_positive":
        # Only a true positive has an impact.
        kinds.discard("impact_evidence_downgrade")
    held = [words for kind, words in _HELD_CHECK_WORDS.items() if kind in kinds]
    passed: list[str] = []
    if verdict in ("true_positive", "false_positive") and "evidence_gate_downgrade" not in kinds:
        with_data = sum(1 for e in events if recorded_tool_return_is_evidence(e.kind, e.payload))
        # After a read of the grid failed, the count names the calls that gave
        # nothing too: "4 of 16 tool calls" (panel 1.6.2, F4).
        calls = sum(1 for e in events if _is_tool_return(e)) if _failed_reads(events) else 0
        of_calls = f"{with_data} of {calls}" if calls > with_data else f"{with_data}"
        passed.append(
            f"The verdict passed the evidence check: {of_calls} tool "
            f"{'call' if max(with_data, calls) == 1 else 'calls'} returned data."
            if with_data
            else _no_data_basis(events, verdict)
        )
    validation = next((e.payload or {} for e in events if e.kind == "citation_validation"), None)
    if validation is not None and "verdict_floor_rewrite" not in kinds:
        counts = validation.get("counts") or {}
        valid, total = counts.get("valid"), validation.get("total")
        # The page lists each distinct citation once (``_citations_out``).
        # The check counted a repeated citation each time, and the summary
        # said "9 of 11" beside a list with 9 of 10 (final review F9).
        checked = [c.resolved for c in _citations_out(report, events) if c.resolved is not None]
        if checked:
            valid, total = sum(1 for r in checked if r), len(checked)
        if isinstance(valid, int) and isinstance(total, int) and total > 0:
            after_pass = bool(passed) and passed[0].startswith("The verdict passed")
            subject = "It" if after_pass else "The verdict"
            counted = f"{valid} of {total} citations are in the evidence."
            passed.append(
                f"{subject} passed the citation check: {counted}" if valid == total else counted
            )
    if not passed and not held:
        return None
    tail = held or ["No check changed the verdict or the confidence."]
    return " ".join([*passed, *tail])


def _is_tool_return(event: Any) -> bool:
    if event.kind == "targeted_tool_result":
        return True
    return event.kind == "tool_result" and not is_output_tool(
        str((event.payload or {}).get("tool_name") or "")
    )


def _failed_reads(events: list[Any]) -> int:
    """How many reads of the grid failed. An investigation from before the mark has it too."""
    return grid_read_failures((e.kind, e.payload) for e in events)


def _grid_note_out(report: dict[str, Any], events: list[Any], verdict: str | None) -> str | None:
    """The sentence on the reads of the grid that failed or left out a cluster (F4).

    It stands beside :func:`_gate_summary_out`, because that summary states
    nothing on a needs more info verdict with no check event. The failed reads
    come from the events. The incomplete reads are in the report only
    (:meth:`soc_ai.run_meter.RunMeter.grid_reads`). None on a whole read, and
    where no verdict of the model stands.
    """
    if not verdict or report.get("resolution"):
        return None
    return grid_reads_sentence(report, events, "The verdict rests on an incomplete read.")


def grid_reads_sentence(report: dict[str, Any], events: list[Any], limit: str) -> str | None:
    """What the grid left out of the reads of one record, and ``limit``. None on whole reads."""
    failed = _failed_reads(events)
    stored = report.get("grid_reads")
    partial = stored.get("partial") if isinstance(stored, dict) else None
    texts = [str(t) for t in partial if t] if isinstance(partial, list) else []
    if not failed and not texts:
        return None
    parts: list[str] = []
    if failed:
        parts.append(f"{failed} {'read' if failed == 1 else 'reads'} of the grid failed.")
    if texts:
        parts.append(f"The grid answered in part: {'; '.join(texts)}.")
    return " ".join([*parts, limit])


def _impact_change_out(report: dict[str, Any], verdict: str | None) -> ImpactChangeOut | None:
    """The stored impact change of a run, or None.

    None when an analyst verdict or a pipeline error replaced the verdict of
    the run, and when the row is no true positive now.
    """
    change = report.get("impact_change")
    if not isinstance(change, dict) or report.get("resolution") or verdict != "true_positive":
        return None
    before, after = change.get("from_impact"), change.get("to_impact")
    if not (isinstance(before, str) and isinstance(after, str)) or after != report.get("impact"):
        return None
    return ImpactChangeOut(
        gate=str(change.get("gate") or ""),
        fromImpact=before,
        toImpact=after,
        reason=scrub_secrets(str(change.get("reason") or "")),
        missing=[scrub_secrets(str(m)) for m in (change.get("missing") or []) if str(m).strip()],
    )


def _verdict_change_out(report: dict[str, Any], events: list[Any]) -> VerdictChangeOut | None:
    change = _verdict_change_of(report, events)
    if change is None:
        return None
    return VerdictChangeOut(
        gate=str(change.get("gate") or ""),
        fromVerdict=str(change.get("from_verdict") or ""),
        toVerdict=str(change.get("to_verdict") or ""),
        reason=scrub_secrets(str(change.get("reason") or "")),
        missing=[scrub_secrets(str(m)) for m in (change.get("missing") or []) if str(m).strip()],
        steps=[
            {
                "gate": str(step.get("gate") or ""),
                "fromVerdict": str(step.get("from_verdict") or ""),
                "toVerdict": str(step.get("to_verdict") or ""),
            }
            for step in (change.get("steps") or [])
            if isinstance(step, dict)
        ],
    )


def _served_model_of(
    report: dict[str, Any], events: list[Any]
) -> tuple[str | None, str | None, bool]:
    """(served model groups, asked models, fallback mark) of one run.

    The report carries the record since B4 (``served_model``). An older run
    has none, so the record is built from the ``served_backend`` of its
    ``usage`` events, by the same rule: only the gateway says what a fallback
    is (:func:`soc_ai.agent._gateway_retry.call_was_fallback`). Each name list
    is None when the run recorded none, and the page then prints "not
    recorded".
    """
    from soc_ai.agent.orchestrator import served_model_record  # noqa: PLC0415 - heavy package

    record = report.get("served_model")
    # A record with no asked models has the shape of a rule that compared the
    # model group with ``analyst_model``. It is read from the events again.
    if not (isinstance(record, dict) and isinstance(record.get("requested_models"), list)):
        record = served_model_record(
            [(e.payload or {}).get("served_backend") for e in events if e.kind == "usage"]
        )
    if not isinstance(record, dict):
        return None, None, False

    def _names(key: str) -> str | None:
        values = record.get(key)
        names = [str(v) for v in values if str(v).strip()] if isinstance(values, list) else []
        return ", ".join(names) or None

    return _names("model_groups"), _names("requested_models"), bool(record.get("fallback"))


def _low_reasoning_of(report: dict[str, Any], events: list[Any]) -> bool:
    """True when a model call of the run ran again with low reasoning (B6).

    A call that hits the output token limit before a response runs one more
    time with low reasoning effort. The report carries the mark, and a stored
    run with no key has the ``token_limit_retry`` event.
    """
    if report.get("low_reasoning_retry"):
        return True
    return any(e.kind == "token_limit_retry" for e in events)


class InvMetaOut(BaseModel):
    model: str
    # A model call of the run hit the output token limit and ran again with
    # low reasoning (B6). The page marks the model line.
    lowReasoning: bool = False
    # The gateway model groups that served the run, and the models that its
    # calls asked for (B4). Each is None when the run recorded none.
    # ``servedFallback`` marks a run that the gateway served from a fallback
    # route: its fallback count is above zero, or a model group is not the
    # model that the call asked for.
    servedModel: str | None = None
    requestedModel: str | None = None
    servedFallback: bool = False
    oracle: str | None = None
    ranBy: str
    ranAt: str
    # The time of the event that the run judges (migration 0072), ISO UTC.
    # The page states it before ``ranAt``, the time of the investigation.
    eventAt: str = ""
    toolCalls: int
    pivots: int


class OracleOut(BaseModel):
    escalated: bool = True
    reason: str | None = None
    localVerdict: str | None = None
    localConfidence: float | None = None
    oracleVerdict: str | None = None
    oracleConfidence: float | None = None
    model: str | None = None
    redacted: bool = False
    redactionNote: str | None = None
    changed: bool = False  # oracleVerdict differs from localVerdict
    # The Oracle answered another class with no evidence that resolves. Its
    # answer is an opinion on the run; the local verdict stands.
    withheld: bool = False
    # Why the Oracle gave no verdict, as one sentence, when the run recorded
    # a failed or a skipped call. None when the Oracle answered, and when the
    # run recorded no reason (K3).
    noAnswer: str | None = None


class FallbackOut(BaseModel):
    """Pipeline-failure provenance surfaced to the drawer (E1.2).

    Built from the report's ``resolution`` marker when it carries
    ``provenance == "pipeline_fallback"``. ``hint`` is the analyst-actionable
    ``_hint_for`` string (e.g. "the model hit its response-token cap …") when the
    error class produced one; ``None`` for unclassified failures.
    """

    provenance: str
    phase: str | None = None
    errorType: str | None = None
    hint: str | None = None


def _fallback_out(report: dict[str, Any]) -> FallbackOut | None:
    """Build the ``fallback`` view-model from a persisted report dict, or None.

    Reads the SAME marker as :func:`is_pipeline_fallback` (the single shared
    predicate) so the drawer's fallback state can never disagree with the row /
    badge flag. Never raises on a malformed marker — a rendering builder must not
    break the page.
    """
    from soc_ai.triage_models import is_pipeline_fallback  # noqa: PLC0415

    if not is_pipeline_fallback(report):
        return None
    marker = report.get("resolution") or {}
    return FallbackOut(
        provenance=str(marker.get("provenance") or "pipeline_fallback"),
        phase=marker.get("phase"),
        errorType=marker.get("error_type"),
        hint=marker.get("hint"),
    )


class CitationOut(BaseModel):
    """One citation of the report, with what it names.

    ``kind`` is ``id`` (a document id), ``path`` (an alert-context field),
    ``tool`` (a tool the run called) or ``unknown``. ``target`` is the id, path
    or tool name. ``resolved`` is the validator's answer, None when the run
    recorded no validation.

    A ``path`` citation carries the value the field holds in the context the
    run stored, in ``value``, and the grid document that holds the field, in
    ``documentId``. The page opens that document at the field (K1). Both are
    None when the stored context has no such field. ``documentId`` is None
    for a field of a profile or of the host coverage: no grid document holds
    it.

    ``value`` holds at most :data:`CITED_VALUE_MAX` characters. A cited
    payload can be large. ``valueTruncated`` is True when the server cut
    the value.
    """

    text: str
    kind: str
    target: str | None = None
    resolved: bool | None = None
    documentId: str | None = None
    value: str | None = None
    valueTruncated: bool = False


class FailureOut(BaseModel):
    """Why a failed run failed (RL11, RD13).

    ``permanent`` is True when a re-run cannot change the outcome: the alert is
    gone from the grid. The page then does not advise a re-run.
    """

    cause: str
    hint: str | None = None
    permanent: bool = False
    # The class of the cause, for the plain sentence the page leads with
    # (K2): ``gateway``, ``token_limit``, ``time_limit``, ``stopped``,
    # ``grid`` or ``other``. A permanent cause is ``other``: the page states it apart.
    kind: str = "other"


# The most characters of a cited value that the detail sends.
CITED_VALUE_MAX = 2000

# Markers the pipeline writes into `citations` that name no document.
_NON_DOCUMENT_CITATIONS = frozenset({"synth_first_failure"})


_ULID_RE = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")


def _citations_out(report: dict[str, Any], events: list[Any]) -> list[CitationOut]:
    """The report's citations, classified, with the validator's verdict on each.

    The detail used to send no citations at all, so the page could link none
    and the Validators step listed none of the ids it had checked (P3).
    """
    from soc_ai.agent.evidence import _classify_citation  # noqa: PLC0415

    resolved_by_text: dict[str, bool] = {}
    for e in events:
        if e.kind != "citation_validation":
            continue
        per = (e.payload or {}).get("per_citation")
        if not isinstance(per, list):
            continue
        resolved_by_text = {
            str(item.get("citation")): bool(item.get("resolved"))
            for item in per
            if isinstance(item, dict) and item.get("citation")
        }
    context: dict[str, Any] = {}
    for e in events:
        if e.kind in ("enriched_alert_context", "alert_context") and isinstance(e.payload, dict):
            context = e.payload
            break
    raw = report.get("citations")
    out: list[CitationOut] = []
    seen: set[str] = set()
    for c in raw if isinstance(raw, list) else []:
        if not isinstance(c, str) or not c.strip() or c in seen:
            continue
        seen.add(c)
        if c.strip() in _NON_DOCUMENT_CITATIONS:
            continue
        kind, target = _classify_citation(c)
        if kind == "id" and target is not None and _ULID_RE.fullmatch(target):
            # A ULID names an investigation or a hunt, never a grid document.
            # The page would open the document dialog on it and read a 404.
            kind = "run"
        document_id, value = (
            _cited_field(context, target) if kind == "path" and target else (None, None)
        )
        # The value is scrubbed before the cut, so the cut never splits a
        # secret that the scrub would have caught whole.
        truncated = value is not None and len(value) > CITED_VALUE_MAX
        if truncated and value is not None:
            value = value[:CITED_VALUE_MAX]
        out.append(
            CitationOut(
                text=c,
                kind=kind,
                target=target,
                resolved=resolved_by_text.get(c),
                documentId=document_id,
                value=value,
                valueTruncated=truncated,
            )
        )
    return out


# The lists of grid documents in a stored alert context. A path into one of
# them names a document by its index: ``community_id_events.0.zeek_http_status``.
# A list name can be a dotted path: ``target_follow_on.events.0.zeek_http_uri``.
_CONTEXT_DOCUMENT_LISTS = frozenset(
    {
        "community_id_events",
        "host_events",
        "user_events",
        "process_events",
        "file_events",
        "target_follow_on.events",
        "subject_documents",
    }
)


def _cited_field(context: Mapping[str, Any], path: str) -> tuple[str | None, str | None]:
    """(document id, value) of a cited field path, from the stored context.

    The value comes from the walk the citation validator uses
    (:func:`soc_ai.agent.evidence.context_path_value`), so the page shows the
    value that the validator resolved. ``alert.<field>`` names the alert
    document. ``<list>.<n>.<field>`` names the n-th document of a pivot list.
    Any other root, a profile or the host coverage, has a value and no
    document. A path the context does not hold returns (None, None). The
    value is scrubbed: a payload can quote a credential.
    """
    from soc_ai.agent.evidence import context_path_value  # noqa: PLC0415

    if not context:
        return None, None
    found = context_path_value(context, path)
    if found is None:
        return None, None
    if isinstance(found, dict | list):
        text = json.dumps(found, separators=(",", ":"), sort_keys=True, default=str)
    elif isinstance(found, bool):
        text = "true" if found else "false"
    else:
        text = str(found)
    parts = path.split(".")
    holder: Any = None
    if parts[0] == "alert":
        holder = context.get("alert")
    else:
        for name in _CONTEXT_DOCUMENT_LISTS:
            head = name.split(".")
            n = len(head)
            if parts[:n] == head and len(parts) > n and parts[n].isdigit():
                docs = context_documents(context, name)
                index = int(parts[n])
                if index < len(docs):
                    holder = docs[index]
                break
    doc_id = holder.get("id") if isinstance(holder, dict) else None
    return (
        doc_id if isinstance(doc_id, str) and doc_id.strip() else None,
        scrub_secrets(text),
    )


def _stored_text(report: Any, *, rationale: str | None, summary: str | None) -> RunText:
    """The text of a stored run, with the reason of the decision as its headline.

    :func:`soc_ai.agent.gates.run_text` ignores the rationale of a report
    whose verdict a gate changed, because the model can have written it. An
    override or an apply in chat replaces that rationale with the words of a
    person, or with the reason of the chat proposal that a person applied, and
    keeps the rest of the report. The sentence of the gate then took the place
    of that reason, with no author.
    """
    from soc_ai.agent.gates import (  # noqa: PLC0415 - heavy package
        run_text,
        strip_stored_gate_lead,
    )
    from soc_ai.store.investigations import ANALYST_RESOLUTIONS  # noqa: PLC0415 - lazy

    text = run_text(report, rationale=rationale, summary=summary)
    resolution = report.get("resolution") if isinstance(report, Mapping) else None
    stated = strip_stored_gate_lead(rationale)
    if (
        stated
        and isinstance(resolution, Mapping)
        and resolution.get("resolved_via") in ANALYST_RESOLUTIONS
    ):
        return replace(text, headline=stated)
    return text


def _run_text(report: dict[str, Any], inv: Investigation) -> tuple[str, str, str | None]:
    """(summary, headline, model text) of a run, as the page shows them.

    One reader for every stored shape (:func:`_stored_text`).
    The headline never contradicts the final verdict: a run whose verdict a
    gate changed leads with a sentence of soc-ai, and the text of the model
    comes back as the third value, for the label "The model wrote". A row of
    an older release is repaired where its stored data allows.

    After an analyst verdict the page states no verdict change, so it has no
    place for the third value. The summary is then the text before that
    verdict, and it holds the text of soc-ai and the text of the model, each
    with its author. The text of the model of an old ICMP report stands in the
    validator note, which the page prints there too.
    """
    from soc_ai.agent.model_answer import MODEL_WROTE  # noqa: PLC0415 - heavy package
    from soc_ai.store.investigations import ANALYST_RESOLUTIONS  # noqa: PLC0415 - lazy

    text = _stored_text(report, rationale=inv.rationale, summary=inv.summary)
    resolution = report.get("resolution")
    if (
        text.model_text
        and isinstance(resolution, Mapping)
        and resolution.get("resolved_via") in ANALYST_RESOLUTIONS
        and text.model_text not in str(report.get("validator_note") or "")
    ):
        both = "\n\n".join([text.summary, f"{MODEL_WROTE} {text.model_text}"])
        return both, text.headline, None
    return text.summary, text.headline, text.model_text


# The stored line of an override with no reason (routes_actions._override_headline).
_SET_BY_ONLY = re.compile(r"Verdict set by ([^:\n]+)\.")


def set_by_only(headline: str) -> bool:
    """Whether a stored headline is the line of an override with no reason."""
    return _SET_BY_ONLY.fullmatch(headline.strip()) is not None


def list_headline(
    report: Any,
    *,
    rationale: str | None,
    summary: str | None,
    mark: authorized_svc.Mark | None,
) -> str:
    """The headline of a run on a list row, under its mark, with no credential.

    It is the headline of :func:`_run_text`, with two exceptions. The text of
    the machine name check that says that no reason is left states nothing of
    the alert, so the row has no headline and leads with its rule name. The
    page keeps that text (panel 1.6.2, NY-01). An override
    with no reason stores "Verdict set by ana.", and the row then said nothing
    of the alert (panel 1.6.2, L17). The row states the first sentence of the
    summary, and it names soc-ai as the author. The verdict of the analyst can
    contradict that sentence, so the sentence must not read as its reason. The
    page keeps the stored line, because it prints the summary too.
    """
    from soc_ai.agent.narrative_grounding import is_no_reason_left  # noqa: PLC0415 - lazy
    from soc_ai.hunting.hunt_words import lead_sentence  # noqa: PLC0415 - light, lazy

    text = _stored_text(report, rationale=rationale, summary=summary)
    set_by = _SET_BY_ONLY.fullmatch(text.headline)
    if set_by and is_no_reason_left(text.summary):
        return scrub_secrets(f"{set_by.group(1)} set the verdict and gave no reason.")
    if is_no_reason_left(text.headline):
        return ""
    if set_by:
        said = authorized_svc.run_text_for_mark(text.summary, mark)
        first = lead_sentence(said)
        if first:
            end = "" if first.endswith((".", "!", "?")) else "."
            return scrub_secrets(
                f"Before {set_by.group(1)} set the verdict, soc-ai wrote: {first}{end}"
            )
    return scrub_secrets(_as_sentence(authorized_svc.run_text_for_mark(text.headline, mark)))


# The end of a sentence: an end mark, also in front of a closing quote. The
# ellipsis comes from its code point, because the ellipsis gate reads each
# string constant of the backend (tests/test_no_ellipsis.py). The pattern
# reads a text of the model and sends no ellipsis.
_ENDS = re.compile("[.!?" + chr(0x2026) + "][\"'\u201d\u2019]*$")


def _as_sentence(text: str) -> str:
    """``text`` with a full stop at its end, when it has no end mark.

    The headline of a run is the first sentence of its summary, and the split
    drops the stop. The row then showed "The evidence does not support the
    answer of the model" above a note with its stop (second visual dogfood,
    AL2-06). The stored headline stays, because the page and the store read it.
    """
    return text if not text.strip() or _ENDS.search(text.rstrip()) else f"{text.rstrip()}."


def _verdict_change_of(report: dict[str, Any], events: list[Any]) -> dict[str, Any] | None:
    """The verdict change that a gate made on this run, or None.

    The report carries it in ``verdict_change`` (B2, 2026-11-13). A run that an
    older release stored has no such key, so the record is built from its gate
    events with the same builder. That fallback holds only while the verdict
    of the gate still stands: an Oracle verdict on the row replaced it. An
    analyst verdict and a pipeline error replace the verdict on any row.
    """
    from soc_ai.agent.gates import (  # noqa: PLC0415 - the agent package is heavy
        VERDICT_CHANGE_GATES,
        verdict_change_from_audit,
    )

    if report.get("resolution"):
        # An analyst verdict or a pipeline error replaced the verdict.
        return None
    stored = report.get("verdict_change")
    if isinstance(stored, dict) and stored.get("to_verdict"):
        return stored
    if report.get("local_verdict"):
        return None
    kinds = {key for key, _field in VERDICT_CHANGE_GATES}
    audit = {e.kind: (e.payload or {}) for e in events if e.kind in kinds}
    change = verdict_change_from_audit(audit)
    if change is None or change.get("to_verdict") != report.get("verdict"):
        return None
    return change


# A question about who or what a machine is (B2). The model asks it when its
# own host tool found nothing, while the Hosts data of soc-ai names the machine.
_HOST_IDENTITY_Q = re.compile(
    r"\b(host ?names?|operating system|os|role|identity|identify|device type"
    r"|what (?:is|was) the (?:actual |real )?(?:host|machine|device)"
    r"|which (?:host|machine|device))\b",
    re.IGNORECASE,
)
_ADDRESS_IN_TEXT = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")


def open_question_notes(questions: Sequence[str], labels: Mapping[str, Any]) -> list[str | None]:
    """A note for each open question that the page answers, else None (B2).

    A question about the identity of an address that the Hosts data names now
    gets the name and the role. The question stays: the model asked it, and
    the note states what soc-ai knows at the time of the read. ``labels`` maps
    a value to a :class:`soc_ai.store.first_line.HostLabel`.
    """
    notes: list[str | None] = []
    for question in questions:
        note: str | None = None
        if _HOST_IDENTITY_Q.search(question):
            for address in _ADDRESS_IN_TEXT.findall(question):
                label = labels.get(address)
                name = getattr(label, "name", None)
                if not name or name == address:
                    continue
                role = getattr(label, "role", None)
                article = "an" if role and role[0].lower() in "aeiou" else "a"
                tail = f", {article} {role}" if role else ""
                note = f"soc-ai now names {address} as {name}{tail}."
                break
        notes.append(note)
    return notes


# A model sentence that says no question is open (final review F10). The demo
# DNS TXT report listed "No open questions ..." as its one open question, and
# the page offered "Investigate again with these questions" for it.
# The rule keeps a line by default. It drops a line only when the whole line is the
# statement, because the text after a clear start can name a gap in any wording: "No open
# questions about the source; the process on ws-01 could not be determined."
# The marks that a model puts around a list line: a bullet, a dash or markdown.
_LINE_MARKS = re.compile(r"^[\W_]+|[\W_]+$")
_NO_OPEN_QUESTION = (
    r"(?:(?:there (?:is|are|were) (?:currently |now )?)?"
    r"no (?:(?:open|further|remaining|outstanding|residual) )+questions?"
    r"|none|n/?a)"
)
# A short scope after the start. The nouns are a closed list, so a scope cannot hold a gap.
_QUESTION_SCOPE = (
    r"(?: (?:remains?|remaining|outstanding|identified|left))?"
    r"(?: at this (?:time|point|stage)"
    r"| (?:about|on|for|in|from) (?:this|the) "
    r"(?:alert|event|source|destination|verdict|case|investigation))?"
)
# The statements that can follow the start: each one says that the case is settled.
_SETTLED_STATEMENT = (
    r"(?:(?:the |this )?verdict is (?:settled|clear|final|well supported)"
    r"|(?:the )?(?:available )?evidence is (?:sufficient|conclusive|complete)"
    r"(?: (?:for (?:this|the|a) verdict"
    r"|to (?:support|settle|reach) (?:this|the|a) verdict"
    r"|to (?:call|close|mark) (?:this|it|the alert)(?: as)?(?: an?)?"
    r" (?:false positive|true positive|benign)))?)"
)
_SAYS_NO_QUESTION = re.compile(
    rf"{_NO_OPEN_QUESTION}{_QUESTION_SCOPE}"
    rf"(?:\s*[.;:,\u2013\u2014-]+\s*{_SETTLED_STATEMENT})*",
    re.IGNORECASE,
)


def _says_no_question(text: str) -> bool:
    """True when the whole of a model line says that no question is open."""
    line = _LINE_MARKS.sub("", text.replace("*", ""))
    return "?" not in text and _SAYS_NO_QUESTION.fullmatch(line) is not None


def _open_questions_out(report: dict[str, Any], events: list[Any]) -> list[str]:
    """The gaps the run could not close.

    ``TriageReport`` has no ``open_questions`` field. The investigator's
    transcript has it, and the run stores the transcript as an
    ``investigation_transcript`` event. The detail read the report alone, so
    every needs_more_info run on prod showed no open questions (P2). An older
    report that carries the key still wins.

    The evidence that a gate found missing comes first (B2). The card showed
    one bullet for a lowered verdict, the sentence that states the change, and
    it asked no question. The floor gate is the exception (L5 d). What it misses
    is a citation that resolves, a condition of the check and no question about
    the event. The change record still states it.

    A line that only says no question is open is dropped (:func:`_says_no_question`).
    """

    def _clean(raw: Any) -> list[str]:
        if not isinstance(raw, list):
            return []
        out = [str(q).strip() for q in raw if isinstance(q, str) and q.strip()]
        return [q for q in out if not _says_no_question(q)]

    change = _verdict_change_of(report, events) or {}
    by_floor = change.get("gate") == "verdict_floor_rewrite"
    missing = [] if by_floor else _clean(change.get("missing"))

    def _with_missing(questions: list[str]) -> list[str]:
        return missing + [q for q in questions if q not in missing]

    from_report = _clean(report.get("open_questions"))
    if from_report:
        return _with_missing(from_report)
    for e in reversed(events):
        if e.kind == "investigation_transcript":
            found = _clean((e.payload or {}).get("open_questions"))
            if found:
                return _with_missing(found)
    return missing


# The words that mark a sentence as the statement of a gap.
_GAP_WORDS = re.compile(
    r"\b(?:would|needs?|needed|missing|lacks?|lacking|without|cannot|can't|could not|couldn't"
    r"|unknown|unclear|unable|not (?:yet )?(?:confirm|known|clear|available|visible|present)"
    r"|no (?:evidence|record|data|log|logs|telemetry|visibility)|whether|if the"
    r"|to confirm|to rule out|to settle)\b",
    re.IGNORECASE,
)
_UNSETTLED = frozenset({"needs_more_info", "inconclusive"})


def gap_sentence(*texts: str | None, skip_denials: bool = False) -> str | None:
    """The first sentence of the texts that names a gap, or None.

    Only a stop before a space ends a sentence, so an address stays whole.
    ``skip_denials`` passes over a sentence that denies an authorization of the
    activity.
    """
    for text in texts:
        for sentence in re.split(r"(?<=[.!?])\s+", (text or "").strip()):
            if skip_denials and authorized_svc.denies_activity_authorization(sentence):
                continue
            if _GAP_WORDS.search(sentence):
                return sentence if sentence.endswith((".", "!", "?")) else f"{sentence}."
    return None


def open_question_gap(
    report: dict[str, Any],
    inv: Investigation,
    questions: Sequence[str],
    mark: authorized_svc.Mark | None = None,
) -> str | None:
    """The gap that the text of an unsettled verdict names, when the run stored no question.

    The investigation page and the row of Needs you read this one function. The
    console had a rule of its own, so the row said "states no open question"
    beside a page that listed one (pilot item 5). It is a guess from the words
    of the model, so both label it as its reasoning. None for a settled
    verdict, for a verdict that an analyst set, and for a pipeline error. A
    sentence that denies an authorization is no gap under a ``mark`` that holds.
    """
    from soc_ai.triage_models import is_pipeline_fallback  # noqa: PLC0415

    if questions or str(inv.verdict) not in _UNSETTLED:
        return None
    if report.get("resolution") or is_pipeline_fallback(report):
        return None
    from soc_ai.agent.gates import gate_summary  # noqa: PLC0415 - heavy package

    summary, headline, model = _run_text(report, inv)
    if model is None and gate_summary(report.get("verdict_change")) is not None:
        return None  # No text of the model is left, and a sentence of soc-ai is no question.
    texts = [model] if model is not None else [headline, summary]
    gap = gap_sentence(
        *(authorized_svc.text_left_by_mark(text, mark) for text in texts),
        skip_denials=mark is not None and mark.holds,
    )
    return scrub_secrets(gap) if gap else None


# An error type or message that no re-run can change: the alert itself is gone.
_PERMANENT_ERROR_TYPES = frozenset({"SoNotFoundError"})
_PERMANENT_ERROR_PREFIXES = ("alert not found", "hunt not found")


# The analyst sentence for a failure phase. A stored hint named the setting
# ``investigation_run_timeout_s``, which an analyst cannot act on (dogfood
# 2026-10-06). The stored rows keep their text, and the page reads this.
_FAILURE_HINTS: dict[str, str] = {
    "run_cancelled": (
        "This investigation stopped before a verdict. A sweep time limit, a restart or a "
        "closed connection stops an investigation. Investigate again to get a verdict."
    ),
    "whole_run_backstop": (
        "This investigation hit its time limit before a verdict. A slow model backend is the usual "
        "cause. The operator can check the model gateway."
    ),
}


# A hint an older run stored, as the page states it now (V1-A5). The run
# keeps its text. Both wordings name Elasticsearch, and the console calls it
# the grid.
_ALERT_ID_HINT = "The alert id can be wrong. Check that the alert is in the grid."
_STORED_HINTS: dict[str, str] = {
    "alert id may be wrong; verify it exists in ES.": _ALERT_ID_HINT,
    "The alert id can be wrong. Check that the alert exists in Elasticsearch.": _ALERT_ID_HINT,
}


def _failure_out(status: str | None, events: list[Any]) -> FailureOut | None:
    """The recorded cause of an errored run, from its last ``error`` event."""
    if status != "error":
        return None
    for e in reversed(events):
        if e.kind != "error":
            continue
        p = e.payload or {}
        message = str(p.get("message") or p.get("error") or "").strip()
        if not message:
            continue
        err_type = str(p.get("type") or "")
        permanent = err_type in _PERMANENT_ERROR_TYPES or message.lower().startswith(
            _PERMANENT_ERROR_PREFIXES
        )
        hint = _FAILURE_HINTS.get(str(p.get("phase") or ""), p.get("hint"))
        if isinstance(hint, str):
            hint = _STORED_HINTS.get(hint.strip(), hint)
        return FailureOut(
            cause=_compact(message),
            hint=hint if isinstance(hint, str) and hint.strip() else None,
            permanent=permanent,
            kind="other" if permanent else _failure_kind(p, err_type, message),
        )
    return None


def _failure_kind(payload: Mapping[str, Any], err_type: str, message: str) -> str:
    """The class of a recorded run error, for the plain sentence of the page.

    The classes of the nightly snapshot (:func:`soc_ai.eval.quality.classify_run_error`)
    plus ``grid`` and ``stopped``. The phase decides the grid: the prefetch reads only the
    grid, and its hint names the grid. The time limit of the whole run is
    its own phase.
    """
    from soc_ai.agent.orchestrator import (  # noqa: PLC0415 - the agent package is heavy
        _GRID_SLOW_HINT,
        _GRID_UNREACHABLE_HINT,
        _PHASE_DEPENDENCY,
    )
    from soc_ai.eval.quality import classify_run_error  # noqa: PLC0415

    phase = str(payload.get("phase") or "")
    if phase == "whole_run_backstop":
        return "time_limit"
    if phase == "run_cancelled":
        # A cancel that no operator asked for. The type and the message of the
        # record both read as a time limit to the classifier, and a restart
        # gives the same record (panel 1.6.2, M24).
        return "stopped"
    hint = str(payload.get("hint") or "").strip()
    if _PHASE_DEPENDENCY.get(phase) == "grid" or hint in (_GRID_UNREACHABLE_HINT, _GRID_SLOW_HINT):
        return "grid"
    return classify_run_error(err_type or None, message)


class SupersededRunOut(BaseModel):
    """The newer run of the same alert that replaced a run."""

    id: str
    # The list's status word: complete, running, error, cancelled, interrupted.
    status: str
    # The verdict and confidence of a complete run. None while it runs.
    verdict: str | None = None
    conf: float | None = None


class StandingAnalystVerdictOut(BaseModel):
    """The verdict an analyst set on an alert, and the run it is on."""

    investigationId: str
    verdict: str
    # The person, when the resolution names one.
    by: str | None = None
    # "manual" for an override, "chat" for a chat proposal the analyst applied.
    via: str
    # ISO UTC time of the resolution, when it was stored.
    at: str | None = None


class AuthorizationRefOut(BaseModel):
    """The authorized activity a run matched, as a list row and the run page read it.

    ``state`` is ``active``, ``expired`` or ``revoked``. An expired
    authorization keeps the marks of its runs. After a revoke the run gets
    normal handling again, and the page says so. ``expiresAt`` is ISO UTC.
    """

    id: int
    label: str
    state: str
    expiresAt: str
    by: str


class EntityRefOut(BaseModel):
    """One entity the investigation names, with the page that answers for it.

    The console renders each one as a link. ``type`` says what the value is:
    ``address`` (internal), ``external_address``, ``host`` (a host name),
    ``user`` or ``domain``. ``host_key`` is the machine that holds the value,
    when one does, so the link opens the machine page in one step. ``role``
    says where the investigation names it: ``source``, ``destination``,
    ``reporter`` or ``lead``.
    """

    value: str
    type: str
    role: str
    host_key: str | None = None
    href: str


class InvestigationOut(BaseModel):
    id: str
    groupId: str
    name: str
    kind: str
    # The source address and the destination address of the alert, as display
    # strings ("—" when the alert names none). ``host`` held the alert's host
    # name and ``ip`` fell back to the source address, so a host-reported alert
    # read "source <host> → destination <source address>".
    host: str
    ip: str
    # The same two ends, null when the alert names none, and the host that
    # reported the alert. The page names the reporter "on <host>" and never
    # puts it in a direction slot.
    srcIp: str | None = None
    dstIp: str | None = None
    reportedBy: str | None = None
    verdict: str
    conf: float
    rationale: str
    summary: list[dict[str, Any]]
    status: str
    elapsedLabel: str
    elapsedSec: int = 0
    actions: list[RecommendedActionOut]
    timeline: list[TimelineStepOut]
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seedChat: list[ChatMessageOut] = []
    meta: InvMetaOut | None = None
    oracle: OracleOut | None = None
    sev: str | None = None
    alert: dict[str, Any] | None = None
    hostContext: list[dict[str, Any]] = []
    graphNote: str | None = None
    # True when no malware feed was loaded, so soc-ai checked the reputation of
    # no address. The page states it beside the cited evidence (P-10).
    reputationUnchecked: bool = False
    # The direction of the alert's flow: "lateral" (internal to internal),
    # "inbound", "outbound" or "external". None when an end is unknown. The page
    # names lateral movement only on "lateral" (R2-D10).
    graphScope: str | None = None
    # The count of the alert types behind ``hostContext``, which holds the
    # first six. Each entry of ``hostContexts`` holds its own two totals (CI-37).
    hostSignalsTotal: int | None = None
    # The host context counts alerts within this many hours each side of the
    # alert (``host_risk_window_hours``). The panel states it (R2-D21).
    hostContextWindowHours: int | None = None
    # True when soc-ai could not read all alerts of the hosts: the read failed,
    # or a cluster did not answer. An empty list is then no proof of absence,
    # and the page claimed one (panel 1.6.2, F4).
    hostContextGap: bool = False
    # How many reads of the grid failed, and the sentence on them behind a
    # settled verdict (:func:`_grid_note_out`).
    gridReadsFailed: int = 0
    gridNote: str | None = None
    # The longest time of an investigation (``investigation_run_timeout_s``),
    # for the page of one that runs while the grid does not answer.
    runLimitMinutes: int | None = None
    openQuestions: list[str] = []
    # The sentence of the reasoning that names the gap, when an unsettled
    # verdict of soc-ai stores no question (:func:`open_question_gap`).
    openQuestionGap: str | None = None
    # What people did on the alert before a verdict of an analyst replaced the
    # actions, by an override or by an apply in chat
    # (:func:`_earlier_receipts`).
    earlierReceipts: list[EarlierReceiptOut] = []
    # One entry for each open question: what the page knows that answers it,
    # else None (B2). A question about the identity of a machine that the
    # Hosts data names gets the name and the role.
    openQuestionNotes: list[str | None] = []
    # The report's citations, each with what it names. The page links an `id`
    # citation to its event (P3). Built by `_citations_out`.
    citations: list[CitationOut] = []
    # Why a run that ended in `error` failed, from its last `error` event. None
    # on any other run. Built by `_failure_out`.
    failure: FailureOut | None = None
    resolution: dict[str, Any] | None = None
    validatorNote: str | None = None
    # The text of the model, when a gate changed its verdict. The headline and
    # the summary are then text of soc-ai, and the page prints this text under
    # the label "The model wrote". None on every other run.
    modelText: str | None = None
    # The verdict change of a gate (B2): the gate, the verdict before and
    # after, the reason as one line and the missing evidence. None when no
    # gate changed the verdict. Built by `_verdict_change_out`.
    verdictChange: VerdictChangeOut | None = None
    # H2. What the hostile action of a true positive did: ``succeeded``,
    # ``attempted``, ``unknown`` or ``none``. Null for every other verdict, and
    # for a true positive that an older release stored.
    impact: str | None = None
    # The change of the impact guard: the model said ``succeeded`` and the
    # report cites no record that shows the effect. None on every other run.
    impactChange: ImpactChangeOut | None = None
    # One summary of the evidence checks: which checks the verdict passed,
    # with their basis, and which checks held it (D5). None when no check of
    # the model stands.
    gateSummary: str | None = None
    # The first line of the run, built by the server: the verdict, the impact
    # of a true positive, and the source and the target with the name and the
    # role that the Hosts data holds. A row of an older release gets the line
    # at read time, and its impact reads "not stated". None for a run with no
    # verdict and for a pipeline error.
    firstLine: str | None = None
    # H3. The reasoning of the Oracle, when the Oracle wrote the report of
    # the run and its answer held a summary for the analyst. The summary is
    # then that text alone. None on a local report, and on a run of an older
    # release, whose summary still holds the reasoning.
    oracleReasoning: str | None = None
    # Pipeline-failure fallback provenance (E1.2). Present ONLY when the run's
    # report is a synth-failure fallback (`is_pipeline_fallback`) — the drawer
    # then renders "this run failed before reaching a verdict: <hint>" + a Re-run
    # button instead of treating it as a genuine needs_more_info. Distinct from
    # `resolution` (manual/chat override) so the two never conflate.
    fallback: FallbackOut | None = None
    # Operator ack of a fallback run (POST /investigations/{id}/dismiss-error) —
    # lets the drawer render the Dismiss button as already-done instead of
    # offering a redundant ack.
    errorDismissed: bool = False
    # The time (ISO, UTC) and the actor of that ack (migration 0077). The
    # dismissed line states both. Null with no ack. A row that was dismissed
    # before 0077 has the time and a null actor.
    errorDismissedAt: str | None = None
    errorDismissedBy: str | None = None
    # Ordered model reasoning traces (the <think> blocks) captured per model turn.
    # Surfaced so an analyst can see WHY a verdict was reached — the "show your
    # work" explainability the timeline (which skips model_response) drops.
    reasoning: list[str] = []
    # Live acked state of the investigation's alert in Security Onion — covers
    # acks performed OUTSIDE this run (group-ack, another run's auto-ack, the SO
    # web UI) so the UI never offers "Acknowledge" for an already-acked alert.
    # False on any ES error (resilient: the page must never break on this).
    alertAcked: bool = False
    # What the run investigated (migration 0050). None for an alert subject:
    # the alert is named by the fields above. For a hunt subject it carries
    # the hunt id, the objective, the finding ordinals and titles, the lead id,
    # the cited document ids and the observation ids, so the page can read
    # "Subject: hunt <objective>" with the findings and the lead.
    subject: dict[str, Any] | None = None
    # Promotion provenance (migration 0031) — set only when kind == "hunt".
    huntId: str | None = None
    # The source hunt's whole objective. The console shows its head line and
    # holds the whole text on a hover. None when the hunt was
    # never set OR has since been deleted — hunt_id carries no FK (a promoted
    # investigation must survive hunt deletion), so this degrades gracefully
    # rather than 404ing the whole drawer.
    huntObjective: str | None = None
    # The finding the analyst promoted, for the page to name first: "Promoted
    # finding: F2, <title>", and attacker to victim from the finding. The
    # page read "Subject: hunt" with six findings and the raw model prompt
    # (dogfood 2026-10-06 C4). None on a run that no finding promoted. When
    # the hunt is gone, the stored subject names the finding. Built by
    # routes_hunts.promoted_finding_out.
    promotedFinding: dict[str, Any] | None = None
    # Migration 0032's synthetic-evaluation marker: this run investigated
    # PLANTED synthetic attack scenarios (directly, or promoted from a marked
    # hunt). The drawer badges it so a planted attack can never be read as
    # real activity.
    isSynthEval: bool = False
    # Per-end host context (dogfood 2026-10-01 RL3). One entry per endpoint IP
    # of the alert: the IP, which end of the alert it is, and its in-window
    # alerts split by side. Empty on runs stored before the split existed;
    # the page then labels ``hostContext`` as pooled over both ends.
    hostContexts: list[dict[str, Any]] = []
    # The id of the newer primary run for the same alert, when a later run
    # superseded this one. None when this run is the primary run.
    supersededBy: str | None = None
    # What that newer run reached, so the page can say it: "A newer run on
    # this alert reached true positive (0.65)." None when no run replaced
    # this one.
    supersededRun: SupersededRunOut | None = None
    # The verdict an analyst set on the alert, on ANY run of it, by the rule
    # the store uses (``analyst_verdicts_for_alerts``). The page read only its
    # own run, so a newer model run hid the analyst verdict that stands, and
    # Re-run asked nothing (dogfood 2026-10-19, V1-A3). None when no person
    # set a verdict on the alert, and on a hunt subject.
    standingAnalystVerdict: StandingAnalystVerdictOut | None = None
    # Why no write from this page can reach Security Onion: a promotion landed
    # the run, or a promotion uses the alert of the run as its anchor. The
    # rule is :func:`soc_ai.api.webui.action_rules.action_block`. The page
    # offers no settled bar and no escalate from the chat on such a run
    # (V3-N2). None when the run has an alert to act on.
    writeBlockedReason: str | None = None
    # Why soc-ai left the alert of this run to a person: the sentence of a
    # pending acknowledge (:func:`_ack_pending_note`). A run with no
    # recommended action has no card that states it, so the bar "No automatic
    # action" reads it here. When Security Onion shows the alert as
    # acknowledged, or no guard held it, the sentence names the alerts that
    # inherit the verdict and that soc-ai leaves open. None with neither.
    ackHold: str | None = None
    # "finding" or "lead" when a promotion landed this run, else None: the
    # answer of :func:`soc_ai.api.webui.action_rules.promoted_kind`, the one
    # the action rule reads. The console read ``kind`` on its own and could
    # disagree with the server about what a finding run is.
    promotedKind: str | None = None
    # The Security Onion cases the alert of this run is on, read when an
    # escalate of the run is open or the run recommends no action: the
    # escalation ledger first, then the case links of the grid. The page names
    # and links each case, like the Alerts escalate confirm (V3-N2).
    # ``alertCasesComplete`` is False when the grid did not confirm the list.
    alertCases: list[CaseRefOut] = []
    alertCasesComplete: bool = False
    # The cases of other alerts with the rule and the machines of this one
    # (:mod:`soc_ai.webui.pair_cases`), read when the alert is on no case and
    # an escalate can open one. The page names them and blocks nothing.
    pairCases: list[CaseRefOut] = []
    # On a backtest replay only: the live run of the alert, the newest
    # complete run outside the backtest. A new run started from a replay is a
    # live run and replaces that verdict (V1-A2). None on a live run, and on a
    # replay whose alert has no live verdict.
    alertLiveRun: SupersededRunOut | None = None
    # A run in flight: what it does now, and how long runs on this grid take
    # (dogfood 2026-10-06, first hour W11). The display stayed on "Working"
    # for minutes with no estimate. Both None once the run ends.
    currentStep: str | None = None
    # {lowMin, highMin, medianMin, samples}, from the newest finished runs.
    # None while the store holds fewer than three.
    typicalRun: dict[str, Any] | None = None
    # The budget class the run ran in (migration 0058): cheap, standard, deep
    # or rule_prior. None on a run stored before the classes existed. The
    # console shows it as a chip.
    runClass: str | None = None
    # Why the run ended in its class, from the stored report. None when the
    # report does not say.
    runClassReason: str | None = None
    # Every host, address, user and domain the run names, each with the page
    # that answers for it. The console makes each one a link. Empty from an
    # older server.
    entities: list[EntityRefOut] = []
    # The documents of the run in event-time order, with the waves (change
    # D). Built by ``_event_timeline.investigation_event_timeline`` from the
    # stored documents. None while the run runs, and when fewer than two
    # documents have a stored time.
    eventTimeline: EventTimelineOut | None = None
    # The authorized activity this run matched (soc_ai.store.authorized_activity).
    # ``authorizationId`` is the stored link, and it stays after a revoke.
    # ``authorization`` holds the label, the state and the expiry. Null on a
    # run that matched none.
    authorizationId: int | None = None
    authorization: AuthorizationRefOut | None = None
    # The one line of a run that is outside an authorized scope. It names the
    # part that failed. Null when no scope has anything to say, and null after
    # a revoke of the authorization the line names.
    outsideAuthorizedScope: str | None = None
    # The active campaign that this investigation is a member of, or null.
    # It carries the time of a decision in force (OW4).
    campaign: InvestigationCampaignOut | None = None
    # The one line of a clear from Needs you (`soc-ai needs-you clear`):
    # "Cleared from Needs you on {date} by {user}: {reason}." Null when no
    # clear stands. The verdict stays the verdict of the run.
    needsYouCleared: str | None = None
    # True when the investigation waits in Needs you with a verdict that is
    # not settled, by the rule of the queue (inv_svc.waits_unsettled). The
    # page offers "Close with no verdict" by this field, and the route
    # refuses each other investigation.
    canCloseNoVerdict: bool = False
    # True when only a close with no verdict holds the investigation out of
    # Needs you, so it waits again when the close goes
    # (needs_you_clear.can_put_back). The page offers "Put back in Needs
    # you" by this field, and the route refuses each other investigation.
    canPutBack: bool = False
    # The one line of a mark of "Mark as handled" that stands
    # (needs_you_handled.handled_sentence): who marked the investigation and
    # when. Null when no mark stands.
    needsYouHandled: str | None = None
    # True when the investigation is a true positive that waits in Needs you
    # with no step that the console can write (routes_meta.handled_controls).
    # The page offers "Mark as handled" by this field.
    canMarkHandled: bool = False
    # True when only the mark holds the investigation out of Needs you, so it
    # waits again when the mark goes. The page offers "Put back in Needs you"
    # by this field.
    canUndoHandled: bool = False
    # The label of the row step of Needs you when the investigation waits
    # there with no waiting action and no "Mark as handled"
    # (routes_meta.waits_no_action_step), for example "Dismiss the
    # recommended action". Null when it does not wait that way. The page
    # keeps the blocked cards open by this field and states the wait (R2C-02).
    waitsNoActionStep: str | None = None
    # The rule decision that waits for this investigation (round 3, RS6):
    # null, or the page of its rule, the count of the open false positives of
    # the rule and the group of this one, when this investigation is an open
    # false positive (soc_ai.webui.rule_decisions).
    ruleDecision: RuleDecisionRefOut | None = None
    # The other objects of the activity of this investigation, each with an
    # exact relation, the worst verdict first (soc_ai.webui.related). Null
    # when the read failed.
    related: RelatedOut | None = None


def _host_contexts(profiles: Any) -> list[dict[str, Any]]:
    """Wire shape of the per-end host context: each end named, each side ranked."""
    if not isinstance(profiles, list):
        return []
    out: list[dict[str, Any]] = []
    for p in profiles:
        if not isinstance(p, dict) or not p.get("ip"):
            continue
        as_src = p.get("as_source")
        as_dst = p.get("as_destination")
        out.append(
            {
                "ip": str(p["ip"]),
                "end": str(p.get("end") or ""),
                "asSource": _host_signals(as_src if isinstance(as_src, dict) else {}),
                "asDestination": _host_signals(as_dst if isinstance(as_dst, dict) else {}),
                # The count of the alert types behind each list (CI-37).
                "hostSignalsTotal": {
                    "asSource": len(as_src) if isinstance(as_src, dict) else 0,
                    "asDestination": len(as_dst) if isinstance(as_dst, dict) else 0,
                },
            }
        )
    return out


def _collect_reasoning(events: list[Any]) -> list[str]:
    """Ordered reasoning traces from model_response events.

    ``_walk_message`` attaches the model's ``<think>`` trace to each
    model_response event as ``reasoning_trace``; the analyst timeline skips
    model_response, so those traces are otherwise invisible. Collect the
    non-empty ones in order for the "Model reasoning" panel.
    """
    out: list[str] = []
    for e in events:
        if e.kind != "model_response":
            continue
        trace = (e.payload or {}).get("reasoning_trace")
        if isinstance(trace, str) and trace.strip():
            # The trace quotes tool results verbatim, so it can carry a
            # credential the telemetry held. The store keeps the event as
            # evidence; the console never shows the value.
            out.append(scrub_secrets(trace.strip()))
    return out


# Share of ``webui_grid_timeout_s`` the discardable acked-state probe may spend.
# It is one optional badge on a page built mostly from the DB, and its documented
# failure mode is "return False and offer the action anyway" — so it gets a slice
# of the console budget, not all of it. Floored at 0.5 s so a small
# ``webui_grid_timeout_s`` can never round the probe down to an instant expiry.
# The slice was a quarter, 3 s at the default budget. An id lookup across the
# whole index pattern takes that long on a slow grid, and the detail page
# waited the full 3 s on every open (range smoke, 2026-10-06). The page now
# waits at most 0.75 s at the default and shows the stored state after that.
_ACKED_PROBE_BUDGET = 0.0625


def _acked_probe_timeout_s(settings: Settings) -> float:
    """Wall-clock bound for the acked-state probe, derived from the console budget."""
    return max(0.5, settings.webui_grid_timeout_s * _ACKED_PROBE_BUDGET)


async def _alert_currently_acked(
    elastic: ElasticClient,
    settings: Settings,
    alert_es_id: str | None,
    *,
    at: datetime | None = None,
) -> bool:
    """``True`` when the grid says the alert is acknowledged. See :func:`_alert_ack_state`."""
    return await _alert_ack_state(elastic, settings, alert_es_id, at=at) is True


# The answer of :func:`_alert_ack_state` for an alert that the grid no longer
# holds (range, 2026-12-21, ACK2-1).
ALERT_GONE_STATE: Literal["gone"] = "gone"


async def _alert_ack_state(
    elastic: ElasticClient,
    settings: Settings,
    alert_es_id: str | None,
    *,
    at: datetime | None = None,
) -> bool | None | Literal["gone"]:
    """Live ``event.acknowledged`` state of one alert in the SO index.

    ``True`` or ``False`` when the grid answered, ``None`` when it did not
    (no id, an error, a partial answer, the time budget). The investigation
    page needs the third answer: an ack the grid does not show must not read
    as executed, but a grid that did not answer proves nothing either way.

    :data:`ALERT_GONE_STATE` when the grid no longer holds the alert: the
    store knows the time of the alert, the read asks for a complete answer,
    and the windows around that time hold no such document. With no known
    time a miss stays ``None``. The range, 2026-12-21: the console offered an
    acknowledge for alerts that the retention of the grid had removed, and a
    press sent the write of 365 days (ACK2-1).

    Same ``ids`` lookup shape as :func:`resolve_alert_for_hunt`, reading the
    same ``event.acknowledged`` field the alerts list aggregates on
    (``soc_ai.webui.alerts_query``). Covers acks performed OUTSIDE this
    investigation (group-ack, another run's auto-ack, the SO web UI).
    Resilient by design: any ES error/miss returns False so the detail page
    falls back to current behavior (offer the action) instead of breaking.

    Bounded TIGHTER than the console-wide grid budget (see
    :data:`_ACKED_PROBE_BUDGET`): the answer is discarded on any failure, so a
    silent grid must not spend the investigation-detail page's whole budget —
    let alone the ES client's ~90 s retry budget — on a signal we are already
    willing to do without. Wrong-direction risk is nil: guessing "not acked"
    only re-offers an idempotent ack.

    ``at`` is the known event time of the alert. The lookup searches a window
    around it (:mod:`soc_ai.so_client.id_lookup`), and with no time it
    searches every shard.
    """
    if not alert_es_id:
        return None
    try:
        async with asyncio.timeout(_acked_probe_timeout_s(settings)):
            lookup = await id_lookup.find_ids(
                elastic,
                settings.events_index_pattern,
                [alert_es_id],
                times=at,
                source=["event.acknowledged"],
                # A miss says "gone" only on a complete answer.
                require_complete=at is not None,
            )
        if not lookup.hits:
            return ALERT_GONE_STATE if at is not None else None
        source = lookup.hits[0].get("_source", {})
        return bool(get_dotted(source, "event.acknowledged"))
    except Exception:  # never break the detail page on an acked-state probe
        return None


def _action_identity(action: dict[str, Any]) -> str:
    """Stable key for a recommended action, independent of its POSITION in
    ``report.recommended_actions``.

    Chat-resolve can REPLACE the whole recommended_actions list, re-indexing every
    action; a position-keyed idempotency marker would then bind to whatever action
    now occupies that slot (F04). Keying on the model-authored content (tool + args
    + rationale) keeps an "executed" marker bound to the action it actually ran, and
    lets a genuinely new recommendation stay actionable.
    """
    return json.dumps(
        {
            "tool_name": action.get("tool_name", ""),
            "tool_args": action.get("tool_args") or {},
            "rationale": action.get("rationale", ""),
        },
        sort_keys=True,
        default=str,
    )


def _executed_actions(events: list[Any]) -> dict[str, dict[str, Any]]:
    """action-identity -> payload of persisted successful advisory-action executions.

    ``POST .../actions/{index}/execute`` writes an ``action_executed`` event on
    success (FR-030); reading it back here means a reload never re-offers an
    already-executed escalate (duplicate SO cases) or ack.

    Keyed by the action's stable identity (``action_key``, see
    :func:`_action_identity`) so the marker survives a chat-resolve that REPLACES
    (and thus re-indexes) recommended_actions (F04). Legacy markers written before
    ``action_key`` existed are keyed by position as ``#idx:<n>`` so a reload still
    reads them as applied.

    A group ack that left alerts of the rule open (``rest``) is no execution
    of the action: the card stays pending, and a second press takes the next
    alerts (review 3, Q16b). :func:`_rest_receipts` reads those receipts.
    """
    return _receipts_by_action(events, rest=False)


def _rest_receipts(events: list[Any]) -> dict[str, dict[str, Any]]:
    """action-identity -> the newest receipt of a group ack that left alerts open."""
    return _receipts_by_action(events, rest=True)


def _with_rest_note(
    rest: dict[str, dict[str, Any]], action: dict[str, Any], index: int, note: str | None
) -> str | None:
    """The pending note of an ack, after the detail of an earlier press that took a part.

    The card stays pending and states what that press did (review 3, Q16b).
    """
    rest_p = rest.get(_action_identity(action)) or rest.get(f"#idx:{index}")
    if rest_p is None:
        return note
    return " ".join(x for x in (_str_or_none(rest_p.get("detail")), note) if x) or None


def _receipts_by_action(events: list[Any], *, rest: bool) -> dict[str, dict[str, Any]]:
    """The successful receipts by action identity, with or without ``rest``."""
    out: dict[str, dict[str, Any]] = {}
    for e in events:
        if e.kind != "action_executed":
            continue
        p = e.payload or {}
        if not p.get("success") or bool(p.get("rest")) != rest:
            continue
        key = p.get("action_key")
        if not isinstance(key, str) or not key:
            idx = p.get("index")
            if not isinstance(idx, int):
                continue
            key = f"#idx:{idx}"
        out[key] = p
    return out


def _ack_pending_note(
    events: list[Any],
    *,
    analyst_verdict: str | None = None,
    analyst_read: bool = False,
) -> str | None:
    """Why a pending ack waits for a person while auto-ack is armed, or None.

    ``analyst_verdict`` is the analyst verdict that stands on the alert now,
    and ``analyst_read`` says that the caller read it. The hold of reason
    ``analyst_verdict`` names the verdict that stood when the run finished.
    A later override makes that sentence stale: the page said "An analyst set
    this alert to needs more info" under a true positive set after it (review
    round 3, T10). When the caller read the present verdict and it differs
    from the verdict of the event, the sentence goes. The action rule then
    states the present verdict on the card. A caller that did not read it
    keeps the sentence.
    """
    from soc_ai.webui.rule_decisions import (  # noqa: PLC0415 - lazy: that module reads this one
        hold_label as _hold_label,
    )

    # Auto-ack armed but held back? Explain the pending ack instead of leaving
    # the analyst to guess why THIS one needs a click.
    ack_pending_note: str | None = None
    for e in events:
        if e.kind != "auto_ack_skipped":
            continue
        p = e.payload or {}
        if p.get("reason") == "high_stakes":
            # One hold, one reason: the label of every surface. The note
            # listed two guard sentences, and the event does not say which
            # arm held the alert (dogfood 2026-11-19, D8).
            ack_pending_note = f"soc-ai holds this acknowledge. {_hold_label('high_stakes')}"
        elif p.get("reason") == "analyst_verdict":
            if analyst_read and analyst_verdict != p.get("analyst_verdict"):
                break
            ack_pending_note = (
                f"An analyst set this alert to {_verdict_words(p.get('analyst_verdict'))}. "
                "soc-ai does not acknowledge it."
            )
        elif p.get("reason") == "analyst_verdict_unknown":
            ack_pending_note = (
                "soc-ai could not read the analyst verdict of this alert. "
                "A person must acknowledge it."
            )
        elif p.get("reason") == "earlier_true_positive":
            ack_pending_note = (
                "An earlier investigation of this alert gave a true positive. "
                "soc-ai does not acknowledge it without you."
            )
        elif p.get("reason") == "earlier_runs_unread":
            ack_pending_note = (
                "soc-ai could not read the earlier investigations of this alert. "
                "A person must acknowledge it."
            )
        elif p.get("reason") == "below_threshold":
            conf, thr = p.get("confidence"), p.get("threshold")
            if isinstance(conf, int | float) and isinstance(thr, int | float):
                ack_pending_note = (
                    f"The automatic acknowledge is on. Confidence {conf:.2f} is below the "
                    f"{thr:.2f} threshold of the automatic acknowledge."
                )
        elif p.get("reason") == "no_investigation":
            ack_pending_note = (
                "The automatic acknowledge is on. This investigation reached its verdict "
                "and retrieved nothing. A person must acknowledge it."
            )
        elif p.get("reason") == "oracle_dissent":
            ack_pending_note = (
                "The automatic acknowledge is on. The Oracle gave another verdict and "
                "cited no evidence that resolves. The local verdict stands. A person must "
                "acknowledge it."
            )
        elif p.get("reason") == "oracle_other_verdict":
            ack_pending_note = (
                "The automatic acknowledge is on. The Oracle gave a verdict that is not a "
                "false positive. A person must acknowledge it."
            )
        elif p.get("reason") == "uncited":
            # Both shapes read the same way to an analyst — the verdict names
            # nothing that can be checked — so they get one sentence, with the
            # count telling them which one it was.
            ack_pending_note = (
                "The automatic acknowledge is on. The report cites no evidence that "
                "resolves to anything this investigation retrieved. A person must acknowledge it."
            )
        elif p.get("reason") == "ioc_hit":
            ack_pending_note = (
                "The automatic acknowledge is on. An indicator of this alert matched a "
                "blocklist or a MISP event. Examine the hit before you acknowledge the alert."
            )
        elif p.get("reason") == "ioc_unread" and p.get("cause") == FLOW_UNREAD:
            ack_pending_note = (
                "The automatic acknowledge is on. soc-ai could not read the records of the "
                "connection of this alert. Investigate the alert again. A person can also "
                "acknowledge it."
            )
        elif p.get("reason") == "ioc_unread":
            ack_pending_note = (
                "The automatic acknowledge is on. soc-ai could not read the blocklist and "
                "MISP results of this alert. A person must acknowledge it."
            )
        break
    return ack_pending_note


# The note on every recommended action of a backtest replay. The console
# renders an action that carries a note as closed, with no Execute button.
REPLAY_ACTION_NOTE = "Not executable. This investigation is a backtest replay."


# A comment needs the case of the run. The escalate of the run is recorded as
# done, and the record names no case: the alert was already on a case that
# soc-ai could not name. The comment then has no target and no way to get one,
# so it reads as closed with this reason. It said "Escalate the alert first"
# beside an escalate that was done (review 2026-11-13, lane D, defect 8).
COMMENT_CASE_UNKNOWN = (
    "The alert is already on a Security Onion case, and soc-ai does not know the "
    "case. Add the comment in Security Onion."
)


# The tools whose done card carries the case of its receipt. The card of a
# done escalate read "soc-ai created case <id>" as plain text (range walk
# 2026-11-22, w5).
_CASE_RECEIPT_TOOLS = ("escalate_to_case", "add_case_comment")


def _escalate_done_with_no_case(executed: dict[str, dict[str, Any]]) -> bool:
    """Whether an escalate of the run is done and no receipt names its case."""
    escalates = [p for p in executed.values() if p.get("tool_name") == "escalate_to_case"]
    return bool(escalates) and not any(p.get("case_id") for p in escalates)


# Why an ack the record calls done is offered again: the grid answered and
# shows the alert unacknowledged (dogfood 2026-10-06, S3). The card and the
# record must agree, so the card does not say "Executed".
_ACK_NOT_ON_GRID_GROUP = (
    "An earlier ack covered other alerts of this rule. Security Onion shows "
    "this alert as not acknowledged."
)
_ACK_NOT_ON_GRID = "Security Onion shows this alert as not acknowledged."


def _dismissals(events: list[Any]) -> dict[str, dict[str, Any]]:
    """action-identity -> the payload of its standing dismissal.

    The newest record wins: a dismissal followed by an undo is not dismissed.
    Keyed like :func:`_executed_actions`, with the position key for a record
    that names no identity.
    """
    out: dict[str, dict[str, Any]] = {}
    ordered = sorted(
        (e for e in events if e.kind in ("action_dismissed", "action_restored")),
        key=lambda e: int(getattr(e, "sequence", 0) or 0),
    )
    for e in ordered:
        p = e.payload or {}
        key = p.get("action_key")
        if not isinstance(key, str) or not key:
            idx = p.get("index")
            if not isinstance(idx, int):
                continue
            key = f"#idx:{idx}"
        if e.kind == "action_dismissed":
            out[key] = p
        else:
            out.pop(key, None)
    return out


def standing_dismissals(events: list[Any]) -> list[dict[str, Any]]:
    """The payload of each dismissal that no undo ended, as :func:`_dismissals` keeps it."""
    return list(_dismissals(events).values())


def action_tool_names(events: Sequence[Any], report: dict[str, Any]) -> list[str]:
    """The tool name of each action :func:`_build_actions` returns, in its order.

    The action rule reads the tool, and the action card carries only its tag.
    A run from the old approval gate names its tools on the approval events.
    """
    approvals = [e for e in events if e.kind in ("approval_request", "approval_required")]
    if approvals:
        return [str((e.payload or {}).get("tool_name") or "") for e in approvals]
    recs = report.get("recommended_actions") or []
    return [str(r.get("tool_name") or "") if isinstance(r, dict) else "" for r in recs]


def comment_text(tool_args: Any) -> str | None:
    """The text of a case comment, with its credentials removed, or None.

    The card, the scope answer and the write read this one function, so the
    analyst approves the text that Security Onion gets (CI-31).
    """
    text = tool_args.get("comment") if isinstance(tool_args, Mapping) else None
    return scrub_secrets(text).strip() or None if isinstance(text, str) else None


# The most earlier presses that the page lists.
_EARLIER_RECEIPTS_MAX = 20


def analyst_decided_at(report: Mapping[str, Any]) -> datetime | None:
    """The time of the verdict of an analyst that stands on this investigation, or None."""
    from soc_ai.store.investigations import ANALYST_RESOLUTIONS  # noqa: PLC0415 - lazy

    resolution = report.get("resolution")
    if (
        not isinstance(resolution, Mapping)
        or resolution.get("resolved_via") not in ANALYST_RESOLUTIONS
    ):
        return None
    return member_actions._time(resolution.get("resolved_at"))


def _earlier_receipts(
    events: Sequence[Any], report: Mapping[str, Any]
) -> list[member_actions.MemberAction]:
    """What people did on the alert before an analyst verdict, the oldest first (panel 1.6.2, F6).

    An override and an apply in chat replace the recommended actions. The receipt of an earlier
    press then matches no action, so the page lost the person who opened the
    case and the person who acknowledged the alert. The list holds each
    successful press before the verdict that no present action states: also a
    press on a group that left alerts open, and a press on the card "No
    automatic action". Empty with no verdict of an analyst.
    """
    decided = analyst_decided_at(report)
    if decided is None:
        return []
    present = {_action_identity(a) for a in report.get("recommended_actions") or []}
    present |= {f"#idx:{i}" for i in range(len(present))}
    out: list[member_actions.MemberAction] = []
    for e in events:
        if e.kind not in ("action_executed", "analyst_settled"):
            continue
        act = member_actions._of_event(e)
        p = e.payload or {}
        key = p.get("action_key") or f"#idx:{p.get('index')}"
        if act is not None and act.at <= decided and key not in present:
            out.append(act)
    return sorted(out, key=lambda act: act.at)[-_EARLIER_RECEIPTS_MAX:]


def _action_reason(report: dict[str, Any], action: dict[str, Any]) -> str:
    """The reason of an action, with its author when a gate refused the answer of the model."""
    from soc_ai.agent.model_answer import action_reason  # noqa: PLC0415 - heavy package

    return action_reason(report, action.get("rationale", ""))


def _build_actions(
    events: list[Any],
    report: dict[str, Any],
    *,
    alert_acked: bool = False,
    alert_unacked: bool = False,
    ran_at: str | None = None,
    replay: bool = False,
    analyst_verdict: str | None = None,
    analyst_read: bool = False,
) -> list[RecommendedActionOut]:
    """Recommended actions from historical approval events or report recommendations.

    An ack action already carried out by auto-ack is flagged ``applied`` so the UI
    never offers an "Acknowledge" button for an alert the system already acked.
    ``alert_acked`` (the alert's LIVE acked state in ES) and persisted
    ``action_executed`` events extend the same applied concept to acks performed
    outside this run and to analyst-executed advisory actions (FR-030).

    ``alert_unacked`` is the other answer of the same probe: the grid answered
    and the alert is NOT acknowledged. An ack the record calls done then reads
    as pending again, with the earlier write named. ``ran_at`` is when the run
    finished, the time of an auto-ack, which records no time of its own.

    ``replay`` marks the run as a backtest replay. The page still shows what
    the model recommended, because that is part of what the backtest
    measured. Every action is closed with :data:`REPLAY_ACTION_NOTE`, so the
    console offers no Execute button, and the execute route refuses the write.

    ``analyst_verdict`` and ``analyst_read`` are the analyst verdict that
    stands on the alert now. See :func:`_ack_pending_note`.
    """
    if replay:
        return [
            action.model_copy(
                update={
                    "applied": True,
                    "appliedNote": REPLAY_ACTION_NOTE,
                    "pendingNote": None,
                    "appliedBy": None,
                    "appliedAt": None,
                    "dismissed": False,
                }
            )
            for action in _build_actions(events, report, alert_acked=alert_acked)
        ]
    # Auto-ack fired successfully? Then any ack action is already done.
    auto_acks = [
        e.payload or {} for e in events if e.kind == "auto_ack" and (e.payload or {}).get("success")
    ]
    auto_acked = bool(auto_acks)
    executed = _executed_actions(events)
    rest = _rest_receipts(events)
    dismissed = _dismissals(events)
    case_unknown = _escalate_done_with_no_case(executed)

    ack_pending_note = _ack_pending_note(
        events, analyst_verdict=analyst_verdict, analyst_read=analyst_read
    )

    def _ack_note(tn: str) -> str | None:
        # Only the NEW already-acked case gets a note; auto-ack keeps the UI's
        # default "Auto-acknowledged · system · automatic" wording.
        if tn == "ack_alert" and alert_acked and not auto_acked:
            return "Already acknowledged"
        return None

    # Historical approval-gate events (the gate was removed; old DB rows still
    # carry them). Render the recommendation, permanently non-actionable:
    # no token, never pending — there is no /approve endpoint to redeem one.
    approval_events = [e for e in events if e.kind in ("approval_request", "approval_required")]
    out: list[RecommendedActionOut] = []
    if approval_events:
        for i, ev in enumerate(approval_events):
            tok = ev.payload.get("token")
            tn = ev.payload.get("tool_name", "")
            applied = (auto_acked or alert_acked) and tn == "ack_alert"
            out.append(
                RecommendedActionOut(
                    id=tok or f"a{i}",
                    title=_ACTION_TITLE.get(tn, tn or "Action"),
                    tag=_ACTION_TAG.get(tn, "comment"),
                    rationale=ev.payload.get("rationale", ""),
                    token=None,
                    pending=False,
                    applied=applied,
                    appliedNote=_ack_note(tn) if applied else None,
                )
            )
        return out
    for i, a in enumerate(report.get("recommended_actions", []) or []):
        tn = a.get("tool_name", "")
        # Match by stable identity first (survives a chat-resolve re-index, F04),
        # falling back to the legacy position key for pre-action_key markers.
        exec_p = executed.get(_action_identity(a)) or executed.get(f"#idx:{i}")
        applied = exec_p is not None or ((auto_acked or alert_acked) and tn == "ack_alert")
        note: str | None = None
        by: str | None = None
        at: str | None = None
        detail: str | None = None
        if exec_p is not None:
            by = str(exec_p.get("by") or "analyst")
            at = _str_or_none(exec_p.get("at"))
            detail = _str_or_none(exec_p.get("detail"))
            note = _found_done(exec_p)
        elif tn == "ack_alert" and auto_acked:
            by, at = "auto-ack", ran_at
        elif applied:
            note = _ack_note(tn)
        elif tn == "add_case_comment" and case_unknown:
            # Closed with the reason, and no write button.
            applied, note = True, COMMENT_CASE_UNKNOWN
        pending_note = ack_pending_note if tn == "ack_alert" and not applied else None
        if tn == "ack_alert" and not applied:
            pending_note = _with_rest_note(rest, a, i, pending_note)
        if tn == "ack_alert" and applied and alert_unacked:
            # The record says done and the grid says not done. The card follows
            # the grid, and names the earlier write so nothing is hidden.
            applied = False
            note = None
            pending_note = (
                _ACK_NOT_ON_GRID_GROUP
                if exec_p is not None and exec_p.get("group")
                else _ACK_NOT_ON_GRID
            )
        dis = (
            None if applied else (dismissed.get(_action_identity(a)) or dismissed.get(f"#idx:{i}"))
        )
        # The case that the receipt of a done escalate or comment names. The
        # route adds the link: this builder reads no settings.
        receipt_case = _str_or_none(exec_p.get("case_id")) if exec_p is not None else None
        receipt = None
        if tn == "ack_alert" and applied:
            receipt = _rule_receipt(exec_p, at) or (
                _rule_receipt(auto_acks[-1], ran_at) if auto_acks and exec_p is None else None
            )
        out.append(
            RecommendedActionOut(
                id=f"a{i}",
                title=_ACTION_TITLE.get(tn, tn or "Action"),
                tag=_ACTION_TAG.get(tn, "comment"),
                rationale=_action_reason(report, a),
                applied=applied,
                appliedNote=note,
                pendingNote=pending_note,
                appliedBy=by,
                appliedAt=at,
                appliedDetail=detail,
                dismissed=dis is not None,
                dismissedBy=_str_or_none(dis.get("by")) if dis else None,
                dismissedAt=_str_or_none(dis.get("at")) if dis else None,
                ruleDecisionReceipt=receipt,
                commentText=(
                    comment_text(a.get("tool_args"))
                    if tn == "add_case_comment" and not applied
                    else None
                ),
                case=(
                    CaseRefOut(id=receipt_case)
                    if receipt_case and applied and tn in _CASE_RECEIPT_TOOLS
                    else None
                ),
            )
        )
    return out


def _found_done(payload: Mapping[str, Any]) -> str | None:
    """The note of an execution that found its work done, and None for one that wrote.

    It reads as such, not as if the analyst wrote anything. A group press that
    another press overtook on each alert has no ``note`` of its own.
    """
    if payload.get("note") == "already_escalated":
        return "Already on a case"
    overtaken = payload.get("acked") == 0 and payload.get("alert") == "already"
    if overtaken or payload.get("note") == "already_acknowledged":
        return "Already acknowledged"
    return None


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _rule_receipt(payload: dict[str, Any] | None, at: str | None) -> RuleDecisionReceiptOut | None:
    """The receipt of a rule decision in an ``action_executed`` or ``auto_ack`` payload, or None."""
    if not payload:
        return None
    decision = payload.get("rule_decision")
    if not isinstance(decision, int) or isinstance(decision, bool):
        return None
    key = _str_or_none(payload.get("rule_key"))
    return RuleDecisionReceiptOut(
        id=decision,
        at=_str_or_none(payload.get("at")) or at,
        href=f"/needs-you/rule/{key}" if key else None,
    )


# Sanitizer categories (soc_ai.oracle.sanitize) in the order they are read out,
# singular and plural. Anything unrecognised falls back to the raw key, because a
# new category must not be able to silence the note.
_REDACTION_NOUNS: dict[str, tuple[str, str]] = {
    "IP": ("IP address", "IP addresses"),
    "HOST": ("hostname", "hostnames"),
    "USER": ("username", "usernames"),
    "EMAIL": ("email address", "email addresses"),
    "MAC": ("MAC address", "MAC addresses"),
}


def _join_phrases(parts: list[str]) -> str:
    """``[a]`` -> "a"; ``[a, b]`` -> "a and b"; ``[a, b, c]`` -> "a, b and c"."""
    if len(parts) == 1:
        return parts[0]
    return f"{', '.join(parts[:-1])} and {parts[-1]}"


def _redaction_note(redaction: object) -> str | None:
    """One sentence describing what the egress guard replaced, or None.

    The producer records per-category COUNTS — ``{"IP": 3, "HOST": 1}``, see
    :func:`soc_ai.oracle.sanitize.redaction_summary`, which never carries the
    values themselves. This field is a string on the wire and the console renders
    it as a sentence, so the counts are phrased here.

    Passing that dict through raw is what made every investigation whose Oracle
    run actually redacted something answer 500: pydantic rejected a dict for a
    ``str`` field and took the whole detail page down with it. An empty dict is
    falsy, so the bug only ever appeared once redaction had real work to do.

    Total by construction. This renders payloads written by arbitrarily old
    versions, and a page that cannot be opened is worse than a note that cannot
    be phrased — so every unexpected shape degrades to a usable answer rather
    than raising.
    """
    if not redaction:
        return None
    if isinstance(redaction, str):
        return redaction.strip() or None
    if isinstance(redaction, Mapping):
        parts: list[str] = []
        all_counted = True
        for key, count in redaction.items():
            if not isinstance(count, int) or isinstance(count, bool):
                all_counted = False
                continue
            if count <= 0:
                continue
            singular, plural = _REDACTION_NOUNS.get(
                str(key), (str(key).lower(), f"{str(key).lower()}s")
            )
            parts.append(f"{count} {singular if count == 1 else plural}")
        if parts:
            return f"{_join_phrases(parts)} redacted before the data went to the Oracle"
        # Nothing to name. Which of the two reasons matters: a summary that
        # counted and found zero ({"IP": 0}) means nothing was replaced, and
        # saying otherwise would tell every analyst their data went off-box
        # redacted when it did not. A summary we could not read is the other
        # case, and there silence would be the lie.
        return None if all_counted else "redacted before the data went to the Oracle"
    return "redacted before the data went to the Oracle"


def _build_oracle(events: list[Any]) -> OracleOut | None:
    """Scan event stream for oracle_escalation / oracle_adjudication and build OracleOut.

    Returns None when neither event kind is present (Oracle was not consulted).
    If only oracle_escalation exists (Oracle was called but errored before returning),
    the returned OracleOut has escalated=True but oracleVerdict=None.
    """
    esc_payload: dict[str, Any] | None = None
    adj_payload: dict[str, Any] | None = None
    no_answer: str | None = None
    for e in events:
        if e.kind == "oracle_escalation":
            esc_payload = e.payload or {}
        elif e.kind == "oracle_adjudication":
            adj_payload = e.payload or {}
        elif e.kind in ("oracle_adjudication_failed", "oracle_skipped"):
            no_answer = _oracle_no_answer(e.kind, e.payload or {})
    if esc_payload is None and adj_payload is None:
        return None

    reason = (esc_payload or {}).get("reason")
    local_verdict = (esc_payload or {}).get("local_verdict")
    local_confidence = (esc_payload or {}).get("local_confidence")
    oracle_verdict = (adj_payload or {}).get("oracle_verdict")
    oracle_confidence = (adj_payload or {}).get("oracle_confidence")
    oracle_model = (adj_payload or {}).get("oracle_model")
    redaction = (adj_payload or {}).get("redaction")
    redaction_note = _redaction_note(redaction)
    redacted = redaction_note is not None
    changed = bool(oracle_verdict and local_verdict and oracle_verdict != local_verdict)
    withheld = bool((adj_payload or {}).get("override_withheld"))
    return OracleOut(
        escalated=True,
        reason=reason,
        localVerdict=local_verdict,
        localConfidence=local_confidence,
        oracleVerdict=oracle_verdict,
        oracleConfidence=oracle_confidence,
        model=oracle_model,
        redacted=redacted,
        redactionNote=redaction_note,
        changed=changed,
        withheld=withheld,
        noAnswer=None if oracle_verdict else no_answer,
    )


def _oracle_no_answer(kind: str, payload: dict[str, Any]) -> str:
    """Why the Oracle gave no verdict, as one sentence for the run page.

    The phrases are the ones the timeline step uses
    (:data:`soc_ai.webui.timeline_labels._ORACLE_FAILURE_PHRASE`), so the
    Oracle card and the step say the same thing.
    """
    if kind == "oracle_skipped":
        return "Oracle calls are paused."
    phrase = timeline_labels._ORACLE_FAILURE_PHRASE.get(str(payload.get("error_class") or ""))
    if phrase is None:
        return "The Oracle call failed."
    return f"{phrase[0].upper()}{phrase[1:]}."


def _call_failed(result: Any) -> bool:
    """Whether a stored tool result is a failure.

    A call that soc-ai refused is none, and a tool that is off is a skip.
    """
    if isinstance(result, str):
        return result.startswith("targeted dispatch error:")
    return timeline_labels.is_tool_error(result) and not is_refused_call(result)


def _step_outcome(result: Any) -> tuple[bool | None, bool | None]:
    """``(failed, refused)`` of a step. None says that the mark is not on the step."""
    return _call_failed(result) or None, is_refused_call(result) or None


def _build_timeline(
    events: list[Any], so_host: str | None = None, *, terminal: bool = False
) -> tuple[list[TimelineStepOut], int, int, bool]:
    """Build the analyst timeline (what + details + outcome per step) and the
    tool-call / pivot counts. tool_result events are merged into their tool_call.

    ``so_host`` is the grid address of the settings. A step of a query then
    links to the same query on the Hunt page of Security Onion (F1).
    ``terminal`` is True for an investigation that ended: a step with no
    result then never reads "running"."""
    result_by_call = {
        (e.payload or {}).get("tool_call_id"): (e.payload or {}).get("result")
        for e in events
        if e.kind == "tool_result"
    }
    timeline: list[TimelineStepOut] = []
    pivots = 0
    has_oracle = False
    last_dispatch: int | None = None
    for e in events:
        if e.kind in _TL_SKIP:
            continue
        p = e.payload or {}
        evidence: dict[str, Any] = {}
        if e.kind == "targeted_tool_result" and last_dispatch is not None:
            # The answer to a follow-up check belongs on the check's own row.
            # A second row counted one tool call twice (P10).
            row = timeline[last_dispatch]
            outcome = timeline_labels.title_for(e.kind, p)
            row.detail = f"{row.detail}\nresult: {outcome}".strip()
            row.failed, row.refused = _step_outcome(p.get("result"))
            last_dispatch = None
            continue
        if e.kind.startswith("oracle"):
            has_oracle = True
        group = _tl_group(e.kind)
        # Phase-D targeted dispatches run REAL tools (run_targeted_investigation)
        # but are recorded as `targeted_dispatch`, not `tool_call` — count them so a
        # synth-first run that grounded its verdict on t_get_event_raw/t_query_events
        # isn't mis-badged "heuristic · no tools" with toolCalls 0 (F06).
        if e.kind == "targeted_dispatch":
            td_tool = str(p.get("tool_name", ""))
            if "query" in td_tool or "zeek" in td_tool or "pcap" in td_tool:
                pivots += 1
        if e.kind == "tool_call":
            tn = str(p.get("tool_name", ""))
            # `final_result` is pydantic-ai's structured-output pseudo-tool, not an
            # investigative call — it never lands a tool_result (so it read
            # "…: running…" forever) and the verdict it carries is already the
            # hero. Drop it from the analyst timeline (and the tool-call count).
            if tn == "final_result":
                continue
            if "query" in tn or "zeek" in tn or "pcap" in tn:
                pivots += 1
            # Write-actions (ack/escalate/comment) act on the verdict — file
            # them under Decision, not the investigative "Tool calls" section.
            if tn in _WRITE_TOOLS:
                group = "Decision"
            result = result_by_call.get(p.get("tool_call_id"))
            title, detail = _tool_step(
                tn,
                p.get("args") or {},
                result,
                terminal=terminal,
                within=" in this investigation",
            )
            evidence = _step_evidence(tn, p.get("args"), result, so_host)
        elif e.kind == "decision_template_match" and not p.get("skipped"):
            # A skipped step falls through to the shared labeler, which says
            # which skip it was. This branch is for a template that RAN.
            title = (
                f"Matched pattern: {_template_label(p.get('template_id'))}"
                if p.get("matched")
                else "No pattern matched. A full investigation follows."
            )
            detail = _detail_for(e.kind, p)
            # A template that did not match gives no verdict. It only routes
            # the run to the full investigation, so it is no "Decision" step:
            # the page showed two verdict steps on every run (triage-9).
            if not p.get("matched"):
                group = "Routing"

        elif (special := _special_step(e.kind, p)) is not None:
            title, detail = special
        else:
            title = timeline_labels.title_for(e.kind, p)
            detail = _detail_for(e.kind, p)
        if e.kind == "targeted_dispatch":
            last_dispatch = len(timeline)
        step_tool = (
            str(p.get("tool_name") or "") or None
            if e.kind in ("tool_call", "targeted_dispatch")
            else None
        )
        timeline.append(
            TimelineStepOut(
                id=f"e{e.sequence}",
                group=group,
                title=title,
                detail=detail,
                tool=step_tool,
                **evidence,
            )
        )
    # One count from one source: the rows the "Tool calls" section shows. A
    # separate tally drifted from the section (2 against 3 rows on prod, P10).
    tool_calls = sum(1 for step in timeline if step.group == "Tool calls")
    return timeline, tool_calls, pivots, has_oracle


def failed_names(meta: Mapping[str, Any], key: str) -> list[str] | None:
    """The tool names that a chat answer stores under ``key``, or None for no name."""
    names = meta.get(key)
    return ([str(t) for t in names if t] or None) if isinstance(names, list) else None


def _chat_msg_out(m: Any, caller: str | None = None) -> ChatMessageOut:
    """Serialize one chat row for the wire, shared by every chat surface.

    The proposal fields are gated on :data:`PROPOSAL_KINDS` so an ordinary answer
    can never arrive carrying a row id and a card — an analyst offered an
    "Apply this verdict" button on prose the agent never proposed.

    ``actions`` holds the chat action cards of any kind of answer
    (:func:`action_refs`). ``caller`` is the reader: only the operator who
    asked gets the token of a card. With no caller no reader gets one.
    """
    meta = (m.meta or {}) if isinstance(m.meta, dict) else {}
    tools = ", ".join(meta.get("tools", [])) if meta.get("tools") else None
    is_prop = meta.get("kind") in PROPOSAL_KINDS
    return ChatMessageOut(
        role=m.role,
        # Scrubbed on read as well as on store: rows from before the store-side
        # scrub can still quote a credential from telemetry.
        text=scrub_secrets(m.content) if isinstance(m.content, str) else m.content,
        tools=tools,
        failedTools=failed_names(meta, "failed_tools"),
        rejectedTools=failed_names(meta, "rejected_tools"),
        messageId=m.id if is_prop else None,
        kind=meta.get("kind") if is_prop else None,
        validation=meta.get("validation") if is_prop else None,
        objection=meta.get("objection") if is_prop else None,
        token=meta.get("token") if (is_prop and meta.get("validation") == "pass") else None,
        applied=bool(meta.get("applied")) if is_prop else None,
        proposal=meta.get("proposal") if is_prop else None,
        actions=action_refs(meta, caller),
        consoleHref=console_href_of(meta),
        **_applied_fields(meta),
    )


def _applied_fields(meta: dict[str, Any]) -> dict[str, Any]:
    """Who applied a verdict card and when, and who undid it. No token: see ``undo_fields``."""
    from soc_ai.api.webui._verdict_card import (  # noqa: PLC0415 - lazy
        VERDICT_PROPOSAL,
        undo_fields,
    )

    if meta.get("kind") != VERDICT_PROPOSAL:
        return {}
    return undo_fields(meta, None, None)
