"""The recorded sample answers of the demo chat, one for each suggested question.

The demo asks no model. Before, each chat of the demo gave one fixed text for
any question, and the suggested questions of a page got the same refusal or an
answer to another question (cloud review 1, D3). The build now writes one
answer for each suggested question of each page: the general chat, each
investigation, each hunt, each host and each lead. Each answer comes from the
records of the fixture file, so it states what the page shows, and each answer
starts with :data:`SAMPLE_LEAD`.

The questions are the starter questions of ``frontend/src/components/AskPanel.tsx``.
``tests/test_demo_story.py`` reads that file and fails when the two lists drift.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from scripts.demo import story as st
from soc_ai.dossier.policy import DEFAULT_MIN_CONFIDENCE

SAMPLE_LEAD = "Recorded sample answer. The demo asks no model."

GENERAL_STARTERS = (
    "What datasets do I have?",
    "What is my noisiest rule this week?",
    "What did overnight look like?",
)
HOST_STARTERS = (
    "What is this host?",
    "Who has it talked to today?",
    "Any alerts involving it this week?",
)
LEAD_STARTERS = (
    "Why did this lead form?",
    "What else did these entities do this week?",
    "Is this pattern normal here?",
)
HUNT_STARTERS = (
    "Which host was worst?",
    "What did this hunt not check?",
    "What should I check next?",
)
INVESTIGATION_FIRST = {
    "false_positive": "Why not a true positive?",
    "true_positive": "Why not a false positive?",
}
INVESTIGATION_FIRST_OTHER = "What evidence would settle this verdict?"
INVESTIGATION_REST = ("What evidence supports this verdict?", "What should I check next?")

_VERDICT_WORDS = {
    "true_positive": "true positive",
    "false_positive": "false positive",
    "needs_more_info": "needs more info",
    "pipeline_error": "failed",
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9])")


def investigation_starters(verdict: str | None) -> tuple[str, ...]:
    """The starter questions of an investigation page, as AskPanel picks them."""
    first = INVESTIGATION_FIRST.get(str(verdict), INVESTIGATION_FIRST_OTHER)
    return (first, *INVESTIGATION_REST)


def _answer(*sentences: str) -> str:
    return " ".join([SAMPLE_LEAD, *[s.strip() for s in sentences if s and s.strip()]])


def _sentences(text: str | None) -> list[str]:
    return [s.strip() for s in _SENTENCE_END.split(str(text or "").strip()) if s.strip()]


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)


def _names() -> dict[str, str]:
    return {m.ip: m.name for m in st.MACHINES if m.name}


def _who(ip: str, names: dict[str, str]) -> str:
    return names.get(ip, ip)


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _series(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f" and {items[-1]}"


def _verb(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


_ACTION_WORDS = {
    "escalate_to_case": "Escalate to case",
    "ack_alert": "Acknowledge",
    "assign_alert": "Assign",
    "mute_rule": "Mute the rule",
}


def _action_words(tool: Any) -> str:
    name = str(tool or "")
    return _ACTION_WORDS.get(name, name.replace("_", " ").capitalize() or "an action")


def _entry(target: str, target_id: str, pairs: list[tuple[str, str]]) -> dict[str, Any]:
    messages: list[dict[str, str]] = []
    for question, answer in pairs:
        messages += [
            {"role": "user", "content": question},
            {"role": "assistant", "content": answer},
        ]
    return {"target": target, "id": target_id, "messages": messages}


# --- general -----------------------------------------------------------------


def _alerts_between(alerts: list[dict[str, Any]], start: datetime, end: datetime) -> list[dict]:
    return [a for a in alerts if start <= _parse(a["_source"]["@timestamp"]) <= end]


def _rule_of(alert: dict[str, Any]) -> str:
    """The rule of an alert document. A Zeek notice has its name in ``notice.note``."""
    source = alert["_source"]
    return str(source["notice"]["note"] if "notice" in source else source["rule"]["name"])


def general_entry(fixtures: dict[str, Any], anchor: datetime) -> dict[str, Any]:
    alerts = fixtures["alerts"]
    alert_sets = sorted({a["_source"]["event"]["dataset"] for a in alerts})
    doc_sets = sorted(
        {
            str(d["_source"].get("event", {}).get("dataset"))
            for d in fixtures["documents"]
            if d["_source"].get("event", {}).get("dataset")
        }
        - set(alert_sets)
    )
    datasets = _answer(
        f"The grid of this demo holds {len(alert_sets) + len(doc_sets)} datasets.",
        f"The alerts come from {_series(alert_sets)}.",
        f"The other records come from {_series(doc_sets)}.",
        "A live answer lists the datasets of your own grid.",
    )

    week = Counter(
        _rule_of(a) for a in _alerts_between(alerts, anchor - timedelta(days=7), anchor)
    ).most_common(2)
    noisy = _answer(
        f'The noisiest rule of the last 7 days is "{week[0][0]}", with {_plural(week[0][1], "alert")}.',
        f'The next rule is "{week[1][0]}", with {_plural(week[1][1], "alert")}.'
        if len(week) > 1
        else "",
        "The Needs you page lists the rules that wait for a decision.",
    )

    night = _alerts_between(alerts, anchor - timedelta(hours=12), anchor)
    runs = [
        i
        for i in fixtures["investigations"]
        if i.get("created_at") and anchor - timedelta(hours=12) <= _parse(i["created_at"]) <= anchor
    ]
    verdicts = Counter(_VERDICT_WORDS.get(str(i.get("verdict")), "no verdict") for i in runs)
    parts = [f"{n} {word}" for word, n in sorted(verdicts.items(), key=lambda kv: -kv[1])]
    overnight = _answer(
        f"In the 12 hours before the demo time, the grid raised {_plural(len(night), 'alert')}.",
        f"soc-ai finished {_plural(len(runs), 'investigation')} in the same hours"
        + (f": {_series(parts)}." if parts else "."),
        "The Investigations page shows each one.",
    )
    return _entry(
        "general",
        "general",
        list(zip(GENERAL_STARTERS, (datasets, noisy, overnight), strict=True)),
    )


# --- investigations ------------------------------------------------------------


def _action_line(report: dict[str, Any]) -> str:
    for action in report.get("recommended_actions") or []:
        rationale = _sentences(action.get("rationale"))
        if rationale:
            return f'The first recommended action is "{_action_words(action.get("tool_name"))}". {rationale[0]}'
    return ""


def investigation_entry(inv: dict[str, Any]) -> dict[str, Any]:
    report = inv.get("report") or {}
    verdict = str(inv.get("verdict") or report.get("verdict") or "")
    words = _VERDICT_WORDS.get(verdict, "not set")
    confidence = (
        inv.get("confidence") if inv.get("confidence") is not None else report.get("confidence")
    )
    stated = (
        f"The verdict is {words} with a confidence of {float(confidence):.2f}."
        if isinstance(confidence, int | float)
        else f"The verdict is {words}."
    )
    summary = _sentences(report.get("summary") or inv.get("summary"))
    reason = " ".join(summary[1:3]) or " ".join(summary[:1])
    cited = len(report.get("citations") or [])
    first = investigation_starters(verdict)[0]
    if verdict == "true_positive":
        why = _answer(
            stated,
            reason,
            "A false positive needs a benign cause for this activity. The evidence on this page shows none.",
        )
    elif verdict == "false_positive":
        why = _answer(
            stated,
            reason,
            "A true positive needs hostile activity. The evidence on this page shows none.",
        )
    else:
        why = _answer(
            stated,
            reason,
            _action_line(report)
            or "A record of the source host for the hour of the alert settles the verdict.",
        )
    evidence = _answer(
        stated,
        f"The report cites {_plural(cited, 'record')}." if cited else "The report cites no record.",
        " ".join(summary[:2]),
        "The Evidence section of the page lists each cited record.",
    )
    nxt = _answer(
        _action_line(report)
        or "The investigation recommends no action. Read the timeline of the source host for the same hour.",
        "The demo changes no record. A live deployment runs the action.",
    )
    return _entry(
        "investigation",
        str(inv["id"]),
        [(first, why), (INVESTIGATION_REST[0], evidence), (INVESTIGATION_REST[1], nxt)],
    )


# --- hunts ---------------------------------------------------------------------


def hunt_entry(hunt: dict[str, Any]) -> dict[str, Any]:
    report = hunt.get("report") or {}
    findings = [f for f in report.get("findings") or [] if isinstance(f, dict)]
    if not report:
        none = (
            _answer("This hunt has no report, so it names no host."),
            _answer("This hunt has no report. Its timeline shows each step that it took."),
            _answer(
                "This hunt has no report. Read its timeline to find the step where it stopped."
            ),
        )
        return _entry("hunt", str(hunt["id"]), list(zip(HUNT_STARTERS, none, strict=True)))

    hits: Counter[str] = Counter()
    worst: dict[str, dict[str, Any]] = {}
    for finding in findings:
        for host in finding.get("hosts") or []:
            hits[host] += 1
            rank = _SEVERITY_RANK.get(str(finding.get("severity")), 0)
            if host not in worst or rank > _SEVERITY_RANK.get(str(worst[host].get("severity")), 0):
                worst[host] = finding
    if hits:
        host, count = max(
            hits.items(),
            key=lambda kv: (_SEVERITY_RANK.get(str(worst[kv[0]].get("severity")), 0), kv[1], kv[0]),
        )
        top = worst[host]
        which = _answer(
            f"{host} is in {_plural(count, 'finding')} of this hunt.",
            f'Its worst finding is "{top.get("title", "a finding")}", with the severity '
            f"{top.get('severity', 'info')}.",
            " ".join(_sentences(top.get("detail"))[:1]),
        )
    else:
        which = _answer("The findings of this hunt name no host.")

    cited = sorted({c for f in findings for c in f.get("citations") or [] if isinstance(c, str)})
    hosts = [h for h in report.get("affected_hosts") or [] if isinstance(h, str)]
    gaps = _answer(
        f"The findings cite only {_series(cited)}." if cited else "The findings cite no dataset.",
        "The hunt read no other dataset.",
        f"It checked {_series(hosts)}, and no other host." if hosts else "It names no host.",
    )

    actions = [a for a in report.get("recommended_actions") or [] if isinstance(a, dict)]
    if actions:
        first = actions[0]
        nxt = _answer(
            f'The hunt recommends "{first.get("title", "an action")}".',
            " ".join(_sentences(first.get("rationale"))[:1]),
        )
    else:
        nxt = _answer(
            "The hunt recommends no action.",
            "Open the investigation of a finding to read its evidence.",
        )
    return _entry(
        "hunt", str(hunt["id"]), list(zip(HUNT_STARTERS, (which, gaps, nxt), strict=True))
    )


# --- hosts ---------------------------------------------------------------------


# The role labels of the host page: ROLE_LABELS of frontend/src/lib/hostDossier.ts.
# tests/test_demo_story.py reads that file and fails when the two lists drift.
ROLE_LABELS = {
    "domain_controller": "domain controller",
    "security_appliance": "security appliance",
    "network_device": "network device",
    "iot": "IoT device",
}


def _role_sentences(machine: dict[str, Any], fixtures: dict[str, Any]) -> tuple[str, ...]:
    """What the host page says about the role: the operator value, then the inferred one."""
    ip = str(machine["primary_ip"])
    name = machine.get("name")
    tables = fixtures["tables"]
    dossiers = {
        d["id"] for d in tables.get("host_dossier") or [] if d.get("machine_id") == machine["id"]
    }
    role, weak = "", False
    for field in tables.get("host_dossier_field") or []:
        if field["dossier_id"] in dossiers and field["field"] == "role":
            role = str(field.get("operator_value") or field.get("inferred_value") or "")
            weak = (
                not field.get("operator_value")
                and float(field.get("inferred_confidence") or 0) < DEFAULT_MIN_CONFIDENCE
            )
    if not role or role == "unknown":
        first = (
            f"{name} is a machine at {ip}." if name else f"{ip} is a machine with no known name."
        )
        return first, "soc-ai knows no role for it."
    label = ROLE_LABELS.get(role, role.replace("_", " "))
    article = "an" if label[0].lower() in "aeiou" else "a"
    first = f"{name} is {article} {label} at {ip}." if name else f"{ip} is {article} {label}."
    return first, "This role comes from weak evidence." if weak else ""


def host_entry(
    machine: dict[str, Any], fixtures: dict[str, Any], anchor: datetime, names: dict[str, str]
) -> dict[str, Any]:
    ip = str(machine["primary_ip"])
    name = machine.get("name") or ip
    # No answer states a date: the demo clock moves the dates of the page, and
    # it cannot move a date inside a sentence.
    what = _answer(
        *_role_sentences(machine, fixtures),
        f"Its operating system is {machine['os']}." if machine.get("os") else "",
    )

    peers = sorted(
        (fixtures["traffic"]["hosts"].get(ip) or {}).get("peers") or [],
        key=lambda p: -int(p.get("per_day") or 0),
    )[:3]
    if peers:
        lines = [
            f"{_who(p['ip'], names)} on port {p['port']}, about {p['per_day']} connections each day"
            for p in peers
        ]
        talk = _answer(f"The busiest peers of {name} are {_series(lines)}.")
    else:
        talk = _answer(f"The demo holds no connection record of {name}.")

    week = [
        a
        for a in _alerts_between(fixtures["alerts"], anchor - timedelta(days=7), anchor)
        if ip in (a["_source"]["source"].get("ip"), a["_source"]["destination"].get("ip"))
    ]
    rules = Counter(_rule_of(a) for a in week).most_common(2)
    alerts = _answer(
        f"{_plural(len(week), 'alert')} in the last 7 days {_verb(len(week), 'involves', 'involve')} {name}.",
        _verb(len(rules), "The rule is ", "The rules are ")
        + _series([f'"{r}" with {_plural(n, "alert")}' for r, n in rules])
        + "."
        if rules
        else "",
    )
    return _entry("host", ip, list(zip(HOST_STARTERS, (what, talk, alerts), strict=True)))


# --- leads ---------------------------------------------------------------------


def lead_entry(
    lead: dict[str, Any], fixtures: dict[str, Any], anchor: datetime, names: dict[str, str]
) -> dict[str, Any]:
    entities = [str(e[1]) for e in lead.get("entities_json") or [] if len(e) > 1]
    who = _series([_who(e, names) for e in entities]) or "no entity"
    kinds = [str(k).replace("_", " ") for k in lead.get("kinds_json") or []]
    why = _answer(
        f"The lead formed on {who} from {_plural(len(kinds), 'signal')}: {_series(kinds)}."
        if kinds
        else f"The lead formed on {who}.",
        f"Its weight at formation was {float(lead.get('weight_at_formation') or 0):.2f}.",
    )

    week = [
        a
        for a in _alerts_between(fixtures["alerts"], anchor - timedelta(days=7), anchor)
        if {a["_source"]["source"].get("ip"), a["_source"]["destination"].get("ip")} & set(entities)
    ]
    runs = [
        i for i in fixtures["investigations"] if {i.get("src_ip"), i.get("dest_ip")} & set(entities)
    ]
    other = _answer(
        f"In the last 7 days, {_plural(len(week), 'alert')} {_verb(len(week), 'involves', 'involve')} {who}.",
        f"soc-ai holds {_plural(len(runs), 'investigation')} of these addresses.",
    )

    if lead.get("status") == "dismissed":
        note = str(lead.get("dismissed_note") or "").strip()
        normal = _answer(
            f"An analyst dismissed this lead as {str(lead.get('dismissed_reason') or 'normal').replace('_', ' ')}.",
            note,
        )
    elif lead.get("single_signal"):
        normal = _answer(
            "The lead holds one signal only.",
            "A hunt of the lead compares it with the baseline of each entity.",
        )
    else:
        normal = _answer(
            "No analyst decided on this lead.",
            "A hunt of the lead compares each signal with the baseline of the entity.",
        )
    return _entry(
        "lead", str(lead["id"]), list(zip(LEAD_STARTERS, (why, other, normal), strict=True))
    )


# --- all -----------------------------------------------------------------------


def starter_chats(fixtures: dict[str, Any], anchor: datetime) -> list[dict[str, Any]]:
    """One chat entry for each page, with an answer for each suggested question."""
    names = _names()
    out = [general_entry(fixtures, anchor)]
    out += [investigation_entry(i) for i in fixtures["investigations"]]
    out += [hunt_entry(h) for h in fixtures["hunts"]]
    out += [
        host_entry(m, fixtures, anchor, names)
        for m in fixtures["tables"].get("host_machine") or []
        if m.get("primary_ip")
    ]
    out += [
        lead_entry(lead, fixtures, anchor, names) for lead in fixtures["tables"].get("leads") or []
    ]
    return out
