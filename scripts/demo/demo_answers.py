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
from datetime import UTC, datetime, timedelta
from typing import Any

from scripts.demo import build_history as hist
from scripts.demo import mock_es
from scripts.demo import story as st
from soc_ai.demo.chat import RESOLVE_QUESTION
from soc_ai.dossier.policy import DEFAULT_MIN_CONFIDENCE
from soc_ai.webui import host_activity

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


_ADDRESS_ASIDE = re.compile(r" \((?:\d{1,3}\.){3}\d{1,3}\)")


def _quoted(text: str | None, count: int, start: int = 0) -> str:
    """Whole sentences of a report, in the form of an answer.

    An address in parentheses after a name goes away, a semicolon ends a sentence, and a last
    sentence with no full stop gets one.
    """
    found = _sentences(_ADDRESS_ASIDE.sub("", str(text or "")))
    out = []
    for sentence in found[start : start + count]:
        first, *more = sentence.split("; ")
        out += [first, *(part[0].upper() + part[1:] for part in more)]
    return " ".join(part if part[-1] in ".!?" else f"{part}." for part in out)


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
    return ", ".join(items[:-1]) + f", and {items[-1]}"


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
    # The grid of the interactive demo also serves the generated history. One text answers in
    # both forms of the demo, so it states both counts.
    known = {*alert_sets, *doc_sets}
    more = sorted({d["_source"]["event"]["dataset"] for d in hist.documents(days=2)} - known)
    datasets = _answer(
        f"The sample records of this demo hold {len(known)} datasets.",
        f"The alerts come from {_series(alert_sets)}.",
        f"The other records come from {_series(doc_sets)}.",
        f"The grid of the interactive demo also holds {_series(more)}, for a total of "
        f"{len(known) + len(more)} datasets.",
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
    verdicts = Counter(_VERDICT_WORDS.get(_verdict_of(i), "no verdict") for i in runs)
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


# The page shows "Resolve in chat" for a verdict that is not settled, and for a report with an
# open question.
# The answer of each page with the button, by the id of the investigation: what the verdict
# is, what would confirm it, and what would speak against it. A person wrote each one.
# tests/test_demo_story.py holds the pages, and tests/test_demo_history.py holds the facts.
RESOLVE_ANSWERS: dict[str, str] = {
    # The address lookup of ws-mkt-01.
    "01DEMOW495Q7GD3D8WTEJ934AY": (
        "The verdict is false positive. The name of the program on ws-mkt-01 that asked for "
        "api64.ipify.org would confirm it. The process records of ws-mkt-01 name no address, so "
        "ask the user which program needs the public address. An unknown program that asks for "
        "it and then sends data outside would speak against the verdict."
    ),
    # The certificate download of ws-fin-02.
    "01DEMOJPTBNRKE8YPZR83GJQ1R": (
        "The verdict is false positive. Other hosts of the network read the same server name at "
        "the same address, and this supports it. A Windows update log of ws-fin-02 with the same "
        "time would confirm it. Connections to this address with another server name would speak "
        "against the verdict."
    ),
    # The probe of scan01.
    "01DEMOQ4AEYPXS2WFB1DGEAD7G": (
        "The verdict is false positive. The host page of scan01 gives it the role security "
        "appliance, and this supports it. The scan schedule of the IT team for the time of the "
        "alert would confirm it. A probe outside that schedule, or a page of web01 that answers "
        "the probe, would speak against the verdict."
    ),
    # The Bonjour query of mac-design-01.
    "01DEMOP0S0DBWC0EW342F59G08": (
        "The verdict is false positive. An analyst set it, and no question is open. The Mac "
        "sent the same query on other days, and this supports it. The sharing settings of the "
        "Mac would confirm it. TXT queries of the Mac with long random names, or to a DNS server "
        "outside the network, would speak against the verdict."
    ),
    # The Emotet check-in of ws-sales-04.
    "01DEMOPGZVMA2X3SZFE25S10GS": (
        "The verdict is true positive, and the open questions do not change it. The name of the "
        "program that opened port 49321 on ws-sales-04 would confirm it. The process records of "
        "ws-sales-04 name no outside address, so collect the memory of the host. A match of the "
        "JA3 value of the session with a list of Emotet clients would also confirm it. A signed "
        "business program behind the connection would speak against the verdict."
    ),
    # The download of ws-sales-02.
    "01DEMOP3XD42HDDHRAK52AD0PH": (
        "The verdict is true positive for the download. An analysis of the file preview.png "
        "would confirm it. The process records of ws-sales-02 name no program of the download, "
        "so they do not show a start. Collect the file from the host. A file that a trusted "
        "vendor signed would speak against the verdict."
    ),
    # PsExec from jump01.
    "01DEMOMN84EQQ566EMY50AFMFS": (
        "The verdict is true positive. The hash of PSEXESVC.exe and the name of the program that "
        "the service started would confirm it. The grid also holds a logon of jdoe on fs01 in "
        "the hour after the alert, so ask jdoe about it. A change ticket of the IT team for this "
        "session would speak against the verdict."
    ),
    # The upload of bkp01.
    "01DEMO8GD7CWRX6QSRMFWGQX8S": (
        "The verdict is needs more info. The owner of the storage bucket would settle it. The "
        "account it-admin-07 logged on to bkp01 around the same time, so ask its user about the "
        "upload. A bucket that no team owns would make it a true positive. An approved copy job "
        "to this provider would make it a false positive."
    ),
    # The hunt finding on the same download.
    "01DEMOQJYD4QKXZYF4QBMJ7W5V": (
        "The verdict is needs more info. A process record of preview.png on ws-sales-02 would "
        "settle it. The process records of the host name no such program. Collect the file and "
        "the list of started programs from the host. A start of the file would make it a true "
        "positive. Proof that nobody opened the file would speak against an infection."
    ),
    # The dynamic DNS lookup of ws-hr-01.
    "01DEMO7C4TTN4E7W99ZWHG3MTX": (
        "The verdict is needs more info. The name of the program on ws-hr-01 that asked for the "
        "name would settle it. The grid holds no other record of ws-hr-01 for that day, so ask "
        "the user. An unknown remote access tool would make it a true positive. A home server of "
        "the user would make it a false positive."
    ),
    # The download with certutil on ws-fin-02.
    "01DEMOJDM1BMQCEXGR30GA5FAB": (
        "The verdict is needs more info. The downloaded file and a process record of it would "
        "settle it. The grid holds the start of certutil.exe on ws-fin-02, and no start of "
        "tool.bin. A start of the file would make it a true positive. A ticket of the IT team "
        "for the download would make it a false positive."
    ),
    # The backtest replay of the Kerberos alert of jump01.
    "01DEMOSBZH61MSV6HB09DN93SB": (
        "The verdict is needs more info. The use of the ticket after the request would settle "
        "it. The grid holds remote procedure calls from jump01 to fs01 in the hour after the "
        "request, and they speak for a true positive. A service that supports no stronger cipher "
        "would explain the request and speak for a false positive."
    ),
}


def shows_resolve_in_chat(inv: dict[str, Any]) -> bool:
    """Whether the page of a sample investigation has the button, by the rule of the console."""
    if inv.get("is_fallback") or inv.get("status") != "complete":
        return False
    questions = [
        question
        for event in inv["events"]
        if event["kind"] == "investigation_transcript"
        for question in event["payload"].get("open_questions") or []
    ]
    return bool(questions) or inv.get("verdict") in ("needs_more_info", "inconclusive")


# The statements of the recordings, for the answers: the reason of the verdict, the evidence,
# and the reason of the first action. The model wrote long sentences with field paths and
# document ids. A person wrote these from the same report, and tests/test_demo_answers_truth.py
# holds each number of them to that report.
_NO_REPORT = "The model gave no valid report."
_IMAGE_NAME = "The server answered with a Windows program of 3 MB under the name of an image."
_NOT_FOUND = "The server answered with the code 404, so the page of the probe does not exist."
_SHORT = "The connection lasted 0.4 seconds and carried little data."
_PROVIDER = "The destination is a known cloud storage provider, and no blocklist names it."
RECORDED_WORDS: dict[str, tuple[str, str, str]] = {
    # The address lookup of ws-mkt-01.
    "01DEMOW495Q7GD3D8WTEJ934AY": (
        "The same rule fired for two other workstations in the same week, so the lookup is common "
        "on this network. No blocklist names an address of the answer. No earlier alert of this "
        "rule was escalated.",
        "ws-mkt-01 asked the internal DNS server for api64.ipify.org. The answer held 192.0.2.77 "
        "and 192.0.2.213. ipify.org is a public service that tells a host its own public address.",
        "The lookup service is legitimate, and the evidence shows no malicious sign.",
    ),
    # The certificate download of ws-fin-02.
    "01DEMOJPTBNRKE8YPZR83GJQ1R": (
        f"{_SHORT} No blocklist names the address or the domain. The host had no other alert in "
        "the 6 hours before.",
        "ws-fin-02 opened an HTTPS connection to 198.51.100.67. The server name was "
        "ctldl.windowsupdate.com, where Microsoft serves the certificate trust list of Windows. "
        f"{_SHORT}",
        "The evidence shows a routine update of the Windows certificate trust list.",
    ),
    # The probe of scan01.
    "01DEMOQ4AEYPXS2WFB1DGEAD7G": (
        f"{_NOT_FOUND} Both addresses are internal.",
        "scan01 sent a request with an SQL injection probe to web01. The user agent of the request "
        f"names a vulnerability scanner. {_NOT_FOUND}",
        "The source is a known vulnerability scanner, and the server has no such page.",
    ),
    # The Bonjour query of mac-design-01.
    "01DEMOP0S0DBWC0EW342F59G08": (
        "The rule matches the form of a DNS query, and it reads no malicious content. The server "
        "answered that the name does not exist. The rule fired 22 times, and nobody escalated an "
        "alert of it.",
        "mac-design-01 sent a TXT query for a Bonjour name to the internal DNS server. Macs use "
        "such queries to find local services. The rule is deprecated, and it matches the form of a "
        "DNS query.",
        "The evidence shows normal Bonjour traffic.",
    ),
    # The Emotet check-in of ws-sales-04.
    "01DEMOPGZVMA2X3SZFE25S10GS": (
        "The host sent 12.5 KB and received 8.2 KB, which fits a check-in with HTTP POST. The rule "
        "fired for the first time in 30 days less than two hours before this alert. The pair of "
        "addresses is new in the last 90 days.",
        "ws-sales-04 held an HTTPS session of 320 seconds with 203.0.113.246. The session used the "
        "server name cdn-fronted-host.example.com. A commercial rule for Emotet command traffic "
        "fired with the severity Major.",
        "A rule for Emotet command traffic fired, and the pair of addresses is new in 90 days.",
    ),
    # The download of ws-sales-02.
    "01DEMOP3XD42HDDHRAK52AD0PH": (
        f"{_IMAGE_NAME} The address is on the DROP list of urlhaus.abuse.ch for malware "
        "distribution. This rule did not fire in the 30 days before.",
        "ws-sales-02 asked 203.0.113.117 for /img/preview.png with no DNS lookup before. The user "
        f"agent of the request names an outdated browser, Internet Explorer 7. {_IMAGE_NAME}",
        "A listed address sent a disguised Windows program to an internal host.",
    ),
    # PsExec from jump01.
    "01DEMOMN84EQQ566EMY50AFMFS": (
        "jump01 wrote PSEXESVC.exe to the ADMIN$ share of fs01, and it started a service there. "
        "This is the first alert of the rule for jump01 in 30 days. The first traffic of the two "
        "hosts in 90 days came less than one day before the alert.",
        "jump01 used PsExec against fs01 over SMB. It mapped the ADMIN$ share and wrote "
        "PSEXESVC.exe there. It then created a service and started it.",
        "The Zeek records show each step of PsExec. The same host also asked for a Kerberos ticket "
        "with a weak cipher.",
    ),
    # The upload of bkp01.
    "01DEMO8GD7CWRX6QSRMFWGQX8S": (
        f"{_PROVIDER} The grid holds no HTTP record and no file record of the upload, so its "
        "content is unknown.",
        "bkp01 held one connection of 9 hours to the cloud storage address 198.51.100.42. It sent "
        f"4.2 GB and received 4.1 MB. {_PROVIDER}",
        "",
    ),
    # The failed investigation.
    "01DEMOFA11BACKSYNTHERR0000": (f"{_NO_REPORT} Investigate the alert again.", _NO_REPORT, ""),
}

# The answers to one more question of some pages: (id, question). They replace the text of the
# recorded chats, which came from a person too.
_MORE_ANSWERS: dict[tuple[str, str], str] = {
    ("01DEMOW495Q7GD3D8WTEJ934AY", "Why is this a false positive?"): (
        "The rule fires each time a host looks up a service that tells its public address. Many "
        "ordinary programs do this. ws-mkt-01 asked the internal DNS server for api64.ipify.org. "
        "No blocklist names an address of the answer. The confidence of the verdict is 0.90."
    ),
    ("01DEMOP3XD42HDDHRAK52AD0PH", "What made you escalate this one?"): (
        "Three facts support the true positive. The destination is on a public list of malware "
        "addresses. ws-sales-02 connected to the address with no DNS lookup before. The user agent "
        "of the request names an outdated browser, Internet Explorer 7. The confidence of the "
        "verdict is 0.85."
    ),
    ("01DEMOMN84EQQ566EMY50AFMFS", "Did the attacker reach any other server?"): (
        "The investigation found PSEXESVC.exe on fs01 only. jump01 opened SMB to no other server "
        "in the window. The same hour, jdoe asked dc01 for an RC4 service ticket, so reset that "
        "account."
    ),
    ("01DEMOHUNT000000000000SSH1", "Did the hunt find any lateral movement?"): (
        "The hunt found no lateral movement. It read the SSH logons on web01, bkp01, and build01. "
        "Each logon used a known service account. No host pair was new. A search for failed "
        "logons before a successful one returned no match."
    ),
}


def _rewrite_recorded_chats(chats: list[dict[str, Any]]) -> None:
    """Put the text of :data:`_MORE_ANSWERS` in the recorded chats. Each one must be there."""
    left = dict(_MORE_ANSWERS)
    for chat in chats:
        messages = chat["messages"]
        for asked, answer in zip(messages[::2], messages[1::2], strict=True):
            text = left.pop((str(chat["id"]), asked["content"]), None)
            if text is not None:
                answer["content"] = _answer(text)
    if left:
        raise ValueError(f"no recorded chat holds these questions: {sorted(left)}")


def _action_line(inv: dict[str, Any]) -> str:
    for action in (inv.get("report") or {}).get("recommended_actions") or []:
        words = RECORDED_WORDS.get(str(inv["id"]))
        rationale = words[2] if words else _quoted(action.get("rationale"), 1)
        if rationale:
            name = _action_words(action.get("tool_name"))
            return f'The first recommended action is "{name}". {rationale}'
    return ""


def _verdict_of(inv: dict[str, Any]) -> str:
    """The verdict that the page of an investigation shows, or no text when it has none.

    The record of a model failure holds "needs more info" as a stand-in. The page states that
    such an investigation has no verdict.
    """
    if inv.get("is_fallback"):
        return ""
    return str(inv.get("verdict") or (inv.get("report") or {}).get("verdict") or "")


def investigation_entry(inv: dict[str, Any], names: dict[str, str]) -> dict[str, Any]:
    report = inv.get("report") or {}
    verdict = _verdict_of(inv)
    stands = _VERDICT_WORDS.get(verdict, verdict.replace("_", " "))
    confidence = (
        inv.get("confidence") if inv.get("confidence") is not None else report.get("confidence")
    )
    stated = (
        "This investigation has no verdict."
        if not verdict
        else f"The verdict is {stands} with a confidence of {float(confidence):.2f}."
        if isinstance(confidence, int | float)
        else f"The verdict is {stands}."
    )
    summary = report.get("summary") or inv.get("summary")
    reason = _quoted(summary, 2, 1) or _quoted(summary, 1)
    facts = _quoted(summary, 2)
    if words := RECORDED_WORDS.get(str(inv["id"])):
        reason, facts, _ = words
    cited = len(report.get("citations") or [])
    # The source of a download alert is the external server, and it has no host page.
    ends = (str(inv.get("src_ip")), str(inv.get("dest_ip")))
    host = _who(next((ip for ip in ends if ip in names), ends[0]), names)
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
    elif not verdict:
        # No record can settle a verdict that does not exist.
        why = _answer(stated, reason or "It ended with an error. Investigate the alert again.")
    else:
        why = _answer(
            stated,
            reason,
            _action_line(inv)
            or f"A record of {host} for the hour of the alert can settle the verdict.",
        )
    evidence = _answer(
        stated,
        f"The report cites {_plural(cited, 'record')}."
        if cited
        else "The report cites no record."
        if report
        else "It has no report.",
        facts,
        # The page of a report with no citation has no such list.
        'The page lists each cited record under "Cited evidence".' if cited else "",
    )
    nxt = _answer(
        _action_line(inv)
        or (
            "The investigation recommends no action. "
            f'Open the host page of {host} and read its connections under "Peers".'
        ),
        "The demo changes no record. A live deployment runs the action.",
    )
    pairs = [(first, why), (INVESTIGATION_REST[0], evidence), (INVESTIGATION_REST[1], nxt)]
    if shows_resolve_in_chat(inv):
        pairs.append((RESOLVE_QUESTION, _answer(RESOLVE_ANSWERS[str(inv["id"])])))
    return _entry("investigation", str(inv["id"]), pairs)


# --- hunts ---------------------------------------------------------------------


_DATASET = re.compile(r"event\.dataset:([\w.]+)")
_SOURCE_HOST = re.compile(r"source\.ip:\d")
# The step that reads the runbooks of soc-ai. It searches no grid.
_NO_SEARCH = frozenset({"t_lookup_runbook"})


def _scope_sentences(hunt: dict[str, Any]) -> tuple[str, str]:
    """What the steps of a hunt prove about its scope: the datasets and the source hosts."""
    searches = [
        event["payload"]["args"]
        for event in hunt["events"]
        if event["kind"] == "tool_call" and event["payload"]["tool_name"] not in _NO_SEARCH
    ]
    named: set[str] = set()
    open_searches = filtered = 0
    for args in searches:
        text = str(args.get("oql") or "")
        # The log types of a Zeek search are names of Zeek datasets.
        found = {*_DATASET.findall(text), *(f"zeek.{t}" for t in args.get("log_types") or [])}
        named |= found
        open_searches += not found
        filtered += bool(args.get("src_ip") or _SOURCE_HOST.search(text))
    total = len(searches)
    of_all = "The search" if total == 1 else f"{{}} of the {total} searches"
    if not named:
        datasets = f"{'The search names' if total == 1 else 'The searches name'} no dataset."
    else:
        datasets = (
            f"{'The search names' if total == 1 else 'The searches name'} only "
            f"{_series(sorted(named))}."
        )
        if open_searches:
            datasets += (
                f" {of_all.format(open_searches)} {_verb(open_searches, 'names', 'name')} "
                "no dataset."
            )
    if filtered == total:
        hosts = f"{'The' if total == 1 else 'Each'} search reads one source host."
    elif filtered:
        hosts = (
            f"{of_all.format(filtered)} {_verb(filtered, 'reads', 'read')} one source host, "
            f"and {_verb(total - filtered, 'the other has', 'the others have')} no such filter."
        )
    else:
        hosts = (
            f"{'The search has' if total == 1 else 'The searches have'} no filter on a source host."
        )
    return datasets, hosts


def _investigated_finding(
    hunt: dict[str, Any], findings: list[dict[str, Any]], investigations: list[dict[str, Any]]
) -> str:
    """The title of the first finding with an investigation, or no text.

    The page reads two sources: the investigations that the hunt opened or reused, and the
    ones that name the hunt.
    """
    linked = {int(n) for n in hunt.get("finding_investigations") or {}}
    linked |= {int(i["finding_ordinal"]) for i in investigations if i.get("hunt_id") == hunt["id"]}
    return str(findings[min(linked)]["title"]) if linked else ""


def hunt_entry(hunt: dict[str, Any], investigations: list[dict[str, Any]]) -> dict[str, Any]:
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
            _quoted(top.get("detail"), 1),
        )
    else:
        which = _answer("The findings of this hunt name no host.")

    hosts = list(dict.fromkeys(h for f in findings for h in f.get("hosts") or []))
    gaps = _answer(
        *_scope_sentences(hunt),
        f"The findings name {_series(hosts)}." if hosts else "The findings name no host.",
        'The page shows each search under "Hunt timeline".',
    )

    actions = [a for a in report.get("recommended_actions") or [] if isinstance(a, dict)]
    if actions:
        first = actions[0]
        nxt = _answer(
            f'The hunt recommends "{first.get("title", "an action")}".',
            _quoted(first.get("rationale"), 1),
        )
    else:
        title = _investigated_finding(hunt, findings, investigations)
        nxt = _answer(
            "The hunt recommends no action.",
            f'Open the investigation of the finding "{title}" to read its evidence.'
            if title
            else 'The page shows what each finding cites under "Findings".',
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


# An ordinary peer needs this many connections on a mean working day. Each working day of the
# history then holds one, so the answer can name the peer with no count. A port with a lower
# rate is empty on some days, so the answer says "sometimes".
_ORDINARY_RATE = 10
_ORDINARY_PEERS = 3
_DAY = timedelta(hours=24)


def _modelled_count(peer: dict[str, Any], fixtures: dict[str, Any], anchor: datetime) -> int:
    """The connections that the host page counts for a peer of the story, in the last 24 hours."""
    start = max(_parse(peer["since"]), anchor - _DAY)
    end = min(_parse(peer.get("until") or st.es_time(anchor)), anchor)
    live = max(end - start, timedelta())
    for span in fixtures["traffic"]["silent"]:
        low, high = max(_parse(span["start"]), start), min(_parse(span["end"]), end)
        live -= max(high - low, timedelta())
    return int(float(peer["per_day"]) * (live / _DAY) + 0.5)


def _always_listed(
    ip: str, others: set[str], fixtures: dict[str, Any], anchor: datetime
) -> set[str]:
    """The addresses of ``others`` that the "Peers" list of the host page holds at each start.

    The page lists the busiest peers of the last 24 hours. The search and the fold here are
    the ones of the page. The story moves by the exact time of the start and the office hours
    do not, so a peer with one connection is in the list at some starts only. This reads each
    hour of a week.
    """
    traffic = {
        "hosts": {k: v for k, v in fixtures["traffic"]["hosts"].items() if k == ip},
        "silent": fixtures["traffic"]["silent"],
    }
    docs = [
        doc
        for doc in fixtures["documents"]
        if doc["_source"]["event"]["dataset"] == "zeek.conn"
        and ip in (doc["_source"]["source"]["ip"], doc["_source"]["destination"]["ip"])
    ]
    body = {
        "size": 0,
        "query": host_activity._conn_query(ip, "now-24h"),
        "aggs": host_activity._conn_aggs(ip, "hour", "now-24h"),
    }
    listed = set(others)
    for hour in range(7 * 24):
        if not listed:
            break
        moved = timedelta(hours=hour)
        found = mock_es.search_docs(
            body,
            mock_es.shift_times(docs, moved),
            traffic=mock_es.shift_times(traffic, moved),
            now=(anchor + moved).replace(tzinfo=UTC),
        )
        peers, _cut = host_activity._fold_peers(found["aggregations"], ip)
        listed &= {peer.ip for peer in peers}
    return listed


def _bursts(
    ip: str, fixtures: dict[str, Any], anchor: datetime
) -> list[tuple[str, str, int, int | None]]:
    """The connections of the story in the last 24 hours: (source, target, port, count).

    They move by the exact time of the start, so their count is the same at each start. The
    host page reads the traffic model, and a hunt reads the records. The count is None when
    the two differ. A pair that only one of them holds is not in the list.
    """
    records: Counter[tuple[str, str, int]] = Counter()
    for doc in fixtures["documents"]:
        source = doc["_source"]
        if source["event"]["dataset"] != "zeek.conn":
            continue
        ends = (source["source"]["ip"], source["destination"]["ip"])
        if ip in ends and anchor - _DAY <= _parse(source["@timestamp"]) <= anchor:
            records[(*ends, int(source["destination"]["port"]))] += 1
    model = fixtures["traffic"]["hosts"].get(ip)
    if model is None:  # the page counts the records of a host with no model
        return [(*key, count) for key, count in records.most_common()]
    shown: dict[tuple[str, str, int], int] = {}
    ordinary = set()
    for peer in model["peers"]:
        ends = (ip, peer["ip"]) if peer["direction"] == "out" else (peer["ip"], ip)
        key = (*ends, int(peer["port"]))
        if peer.get("since") is None:
            ordinary.add(key)
        elif count := _modelled_count(peer, fixtures, anchor):
            shown[key] = shown.get(key, 0) + count
    return [
        (*key, count if records[key] == count else None)
        for key, count in sorted(shown.items(), key=lambda kv: (-kv[1], kv[0]))
        if records[key] and key not in ordinary
    ]


def _ordinary_ports(ip: str, fixtures: dict[str, Any]) -> dict[str, list[int]]:
    """The ports of each peer of a working day, both directions joined, busiest peer first.

    A port with fewer connections than ``_ORDINARY_RATE`` is not here. ``_rare_ports`` has it.
    """
    rates: Counter[str] = Counter()
    ports: dict[str, set[int]] = {}
    for peer in (fixtures["traffic"]["hosts"].get(ip) or {}).get("peers") or []:
        if peer.get("since") is None and float(peer["per_day"]) >= _ORDINARY_RATE:
            rates[peer["ip"]] += peer["per_day"]
            ports.setdefault(peer["ip"], set()).add(int(peer["port"]))
    return {other: sorted(ports[other]) for other, _ in rates.most_common()}


def _rare_ports(ip: str, fixtures: dict[str, Any]) -> dict[str, list[int]]:
    """The other ports of each peer with ordinary traffic. The page adds them to its count."""
    busy = _ordinary_ports(ip, fixtures)
    ports: dict[str, set[int]] = {}
    for peer in (fixtures["traffic"]["hosts"].get(ip) or {}).get("peers") or []:
        if peer.get("since") is None and int(peer["port"]) not in busy.get(peer["ip"], ()):
            ports.setdefault(peer["ip"], set()).add(int(peer["port"]))
    return {other: sorted(found) for other, found in ports.items()}


def _on_ports(ports: list[int]) -> str:
    return f"{_verb(len(ports), 'port', 'ports')} {_series([str(p) for p in ports])}"


def _peer_sentences(
    ip: str, name: str, fixtures: dict[str, Any], anchor: datetime, names: dict[str, str]
) -> list[str]:
    """One sentence for each peer, with each port of the pair. Only a burst has a count.

    The history moves by whole weeks and the start is at any hour, so the count of an
    ordinary peer is another one at each start. The host page shows it.
    """
    bursts = _bursts(ip, fixtures, anchor)
    # The answer sends the visitor to the list of the page, so it names no peer outside it.
    ends = {target if source == ip else source for source, target, _, _ in bursts}
    listed = _always_listed(ip, ends, fixtures, anchor)
    bursts = [b for b in bursts if (b[1] if b[0] == ip else b[0]) in listed]
    ordinary = _ordinary_ports(ip, fixtures)
    rare = _rare_ports(ip, fixtures)
    out = []
    for source, target, port, count in bursts:
        when = "In the same hours" if out else "In the 24 hours before the demo time"
        what = "connections" if count is None else _plural(count, "connection")
        text = (
            f"{when}, {_who(source, names)} opened {what} to {_who(target, names)} on port {port}"
        )
        # The peer has one sentence, so its ordinary ports go there too.
        other = target if source == ip else source
        for ports, often in ((ordinary.pop(other, []), ""), (rare.get(other, []), "sometimes ")):
            if ports:
                verb = _verb(len(ports), "carries", "carry")
                text += f", and {_on_ports(ports)} {often}{verb} ordinary traffic"
        out.append(f"{text}.")
    for other, ports in list(ordinary.items())[:_ORDINARY_PEERS]:
        text = f"On a working day, {name} exchanges traffic with {_who(other, names)}"
        text += f" on {_on_ports(ports)}"
        if other in rare:
            text += f", and sometimes on {_on_ports(rare[other])}"
        out.append(f"{text}.")
    if not out:
        return [f"The demo holds no connection record of {name}."]
    return [*out, 'The host page lists the peers of the last 24 hours under "Peers".']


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

    talk = _answer(*_peer_sentences(ip, str(name), fixtures, anchor, names))

    week = [
        a
        for a in _alerts_between(fixtures["alerts"], anchor - timedelta(days=7), anchor)
        if ip in (a["_source"]["source"].get("ip"), a["_source"]["destination"].get("ip"))
    ]
    rules = Counter(_rule_of(a) for a in week).most_common(2)
    alerts = _answer(
        f"{_plural(len(week), 'alert')} in the last 7 days {_verb(len(week), 'involves', 'involve')} {name}.",
        *(f'The rule "{rule}" raised {_plural(n, "alert")}.' for rule, n in rules),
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
        reason = str(lead.get("dismissed_reason") or "normal").replace("_", " ")
        by_hunt = lead.get("dismissed_reason") == "hunt_clean"
        normal = _answer(
            "The hunt of this lead found no threat, so soc-ai closed the lead."
            if by_hunt
            else f"An analyst dismissed this lead as {reason}.",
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
    _rewrite_recorded_chats(fixtures["chats"])
    out = [general_entry(fixtures, anchor)]
    out += [investigation_entry(i, names) for i in fixtures["investigations"]]
    out += [hunt_entry(h, fixtures["investigations"]) for h in fixtures["hunts"]]
    out += [
        host_entry(m, fixtures, anchor, names)
        for m in fixtures["tables"].get("host_machine") or []
        if m.get("primary_ip")
    ]
    out += [
        lead_entry(lead, fixtures, anchor, names) for lead in fixtures["tables"].get("leads") or []
    ]
    return out
