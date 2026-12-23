"""Write the evaluation scenarios as blind alerts, with a sealed answer key.

The tool renders each scenario of ``soc_ai/eval/synth_scenarios`` into the
fixture form that ``scripts/demo/mock_es.py --fixtures`` reads. An analyst seat
then judges the alerts with no sign of the right answer. The right answers go
to a separate key file.

    .venv/bin/python scripts/testbed/seed_blind.py \\
        --out DIR/blind.json --key-out ~/soc-ai-keys/key.json --data-dir DIR

What the tool changes:

* It removes the ``synth.*`` fields, the ``logs-synth-*`` index names and each
  "synth" host or domain name.
* It gives each scenario its own internal network and its own documentation
  addresses. Two scenarios of the catalogue share hosts, and on one grid the
  records of an attack would land in the context of its benign twin.
* It gives each internal host a random address in that network, and each client
  port a random number. The community ids follow the new values.
* It gives each document a random id, and mixes the documents.
* It moves each scenario to a random time. Each alert to judge is in the last
  48 hours. The earlier records of a scenario keep their distance to its alert.
* It gives every alert one shape: the severity label, the rule fields and the
  ``message`` record. In the catalogue, some shapes occur on attacks only.
* It renames a host when the name states the technique.
* It renames an in-house rule when the name states the conclusion. The rule
  names of a vendor stay, because a real sensor writes them.

The output is blind only for a seat that cannot read this repository. The rule
names of a vendor, the domain names and the file names stay, and they are in the
scenario files next to the right answers. No seed hides that. Give a blind seat
the console or the API, and no access to a checkout.

The seed gives the full key to a reader of the repository. The tool therefore
picks a random seed, and it writes the seed to the key file only. Pass ``--seed``
only for a test.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import secrets
import sys
import tempfile
from collections import defaultdict
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from soc_ai.eval import synth_loader
from soc_ai.eval.synth_loader import Scenario, load_all_scenarios
from soc_ai.eval.synth_render import community_id_v1, render_scenario
from soc_ai.so_client.fields import get_dotted

REPO = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = Path(synth_loader.__file__).resolve().parent / "synth_scenarios"

# An alert to judge is between 15 minutes and 47 hours old. The lower bound
# leaves room for the records that follow an alert.
_MIN_AGE_S = 15 * 60
_MAX_AGE_S = 47 * 3600

# The second octet of each scenario network. The public demo uses 10.20/16 and
# the scale generator uses 10.100/14.
_SITES = range(30, 100)

# The names that state a conclusion, and the neutral name of the same rule. The
# word ANALYTIC stays: the product routes on it. b6 and h3 are twins that had
# two names for one condition, so both get one name.
_RULE_NAMES = {
    "SOC-AI ANALYTIC High-Volume Machine-Generated DNS Subdomains": (
        "SOC-AI ANALYTIC High Count of Distinct DNS Subdomains"
    ),
    "SOC-AI ANALYTIC Long Connection With Asymmetric Outbound Volume": (
        "SOC-AI ANALYTIC Long Connection With High Outbound Volume"
    ),
    "SOC-AI ANALYTIC Long Connection Asymmetric Bytes First-Seen FQDN": (
        "SOC-AI ANALYTIC Long Connection With High Outbound Volume"
    ),
    "SOC-AI ANALYTIC Password Spray Followed by Successful Authentication": (
        "SOC-AI ANALYTIC High Rate of Web Portal Login Requests"
    ),
    "SOC-AI ANALYTIC Anomalous SMB File Access Rate From Single Host": (
        "SOC-AI ANALYTIC High Rate of SMB File Access"
    ),
    "SOC-AI ANALYTIC Process Memory Dump Artifact Transferred Over SMB": (
        "SOC-AI ANALYTIC Dump File Transferred Over SMB"
    ),
}
# The rule ids that the catalogue gives to two different rules, or gives twice
# to one rule.
_RULE_IDS = {
    "ET POLICY DNS over HTTPS Resolver Contacted Outside Approved List": "2099758",
    "SOC-AI ANALYTIC Long Connection With High Outbound Volume": "9800003",
}

# Each false positive, and the true positive that looks most like it. The key has
# 23 true positives and 7 false positives, so the constant answer "true positive"
# gets 77 percent. A pair counts only when both answers are right, and a constant
# answer then gets no pair.
_PAIRS = {
    "b1-cdn-update-beacon": "m1-cobalt-strike-beacon",
    "b10-blocked-ad-lookup": "m9-sinkholed-c2-lookup",
    "b4-av-dns-reputation": "m2-dns-tunnel-exfil",
    "b6-backup-scheduled-transfer": "h3-low-slow-exfil-r2",
    "b7-browser-doh": "m6-doh-c2-channel",
    "b8-dc-replication-partner": "h4-dcsync-replication",
    "b9-resolver-loop-probe": "m8-txt-c2-behind-forwarder",
}
_SCORING = (
    "Do not use the plain percentage of right answers, because most answers are true_positive. "
    "First count the pairs: a pair is right only when both answers are right. A constant answer "
    "gets no pair. Then give the share of right answers for each verdict alone. Their mean is "
    "the balanced accuracy, and a constant answer gets 0.5. An answer of needs_more_info is not "
    "a right answer."
)

# A host name that states the technique, and the neutral name.
_HOST_NAMES = {"cdn-fronted-host.example.com": "assets.example.com"}

# The class of a rule, and the text that Suricata writes for it. A class that
# Suricata does not have becomes misc-activity.
_CLASS_TEXT = {
    "attempted-admin": "Attempted Administrator Privilege Gain",
    "attempted-recon": "Attempted Information Leak",
    "bad-unknown": "Potentially Bad Traffic",
    "misc-activity": "Misc activity",
    "policy-violation": "Potential Corporate Privacy Violation",
    "trojan-activity": "A Network Trojan was detected",
    "web-application-attack": "Web Application Attack",
}

# signature_severity -> (event.severity, label, Suricata severity), as Security
# Onion writes them. The catalogue has event.severity 1 on attacks only.
_SEVERITY = {
    "informational": (1, "low", 3),
    "minor": (2, "medium", 2),
    "major": (3, "high", 1),
}

_INDEX = {
    "suricata": "logs-suricata.alerts-so",
    "zeek": "logs-zeek-so",
    "opencanary": "logs-opencanary-so",
}

# No vowel and no "y", so that no id spells a word.
_ID_CHARS = "BCDFGHJKLMNPQRSTVWXZbcdfghjklmnpqrstvwxz0123456789"

_INTERNAL_RE = re.compile(r"(?<![\d.])10\.0\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)")
# A workstation name of the catalogue that holds the last octet of its address.
_NUMBERED_HOST_RE = re.compile(r"\bWKS-(\d{3})\b")
_DOCUMENTATION_RE = re.compile(
    r"(?<![\d.])(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}(?!\.?\d)"
)
_CORP_RE = re.compile(r"(?<![\w-])corp\.(?=example|lan)", re.IGNORECASE)
_PROBE_RE = re.compile(r"(?<![\w-])[0-9a-f]{8}(?=\.test\b)")
_SYNTH_RE = re.compile("synth", re.IGNORECASE)
_SYNTH_HOST_RE = re.compile(r"\bsynth(?=-(?:dc|ws|srv|linux)\d|\.test\b)", re.IGNORECASE)
_PLACEHOLDER_HASH_RE = re.compile(r"\bdeadbeef[0-9a-f]{56}\b")
_COMMUNITY_ID_RE = re.compile(r"1:[A-Za-z0-9+/]{27}=")


class SeedError(Exception):
    """The request is refused, or the output would show an answer."""


def _cased(word: str) -> Callable[[re.Match[str]], str]:
    return lambda found: word.upper() if found[0].isupper() else word


@dataclass
class Site:
    """The names and the addresses that one scenario gets."""

    octet: int
    external: Iterator[str]
    rng: random.Random
    _external: dict[str, str] = field(default_factory=dict)
    _segments: dict[int, int] = field(default_factory=dict)
    _hosts: dict[tuple[int, int], int] = field(default_factory=dict)
    _ports: dict[int, int] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return f"site{self.octet}"

    def _fresh(self, choices: range, old: int, used: Collection[int]) -> int:
        """A random number that is not the old one and that no other value got."""
        while (new := self.rng.choice(choices)) == old or new in used:
            pass
        return new

    def _segment(self, old: int) -> int:
        if old not in self._segments:
            self._segments[old] = self._fresh(range(1, 255), old, self._segments.values())
        return self._segments[old]

    def _host(self, segment: int, old: int) -> int:
        if old in (0, 255):  # the address of the network, or the broadcast address
            return old
        if (segment, old) not in self._hosts:
            used = [new for (other, _), new in self._hosts.items() if other == segment]
            self._hosts[segment, old] = self._fresh(range(1, 255), old, used)
        return self._hosts[segment, old]

    def _internal(self, found: re.Match[str]) -> str:
        segment, host = int(found[1]), int(found[2])
        return f"10.{self.octet}.{self._segment(segment)}.{self._host(segment, host)}"

    def _numbered_host(self, found: re.Match[str]) -> str:
        return f"WKS-{self._host(0, int(found[1])):03d}"

    def client_port(self, old: int) -> int:
        """The new number of a client port. A service port stays."""
        if old < 32768:
            return old
        if old not in self._ports:
            # Windows clients use the upper range only, so a port keeps its range.
            choices = range(49152, 65536) if old >= 49152 else range(32768, 49152)
            self._ports[old] = self._fresh(choices, old, self._ports.values())
        return self._ports[old]

    def _documentation(self, found: re.Match[str]) -> str:
        if found[0] not in self._external:
            self._external[found[0]] = next(self.external)
        return self._external[found[0]]

    def _corp(self, found: re.Match[str]) -> str:
        name = self.name.upper() if found[0].isupper() else self.name
        return f"{name}.{found[0]}"

    def _digest(self, found: re.Match[str]) -> str:
        return hashlib.sha256(f"{self.octet}:{found[0]}".encode()).hexdigest()[: len(found[0])]

    def text(self, value: str) -> str:
        """Move the addresses and the names of a text to this site."""
        value = _INTERNAL_RE.sub(self._internal, value)
        value = _NUMBERED_HOST_RE.sub(self._numbered_host, value)
        for old, new in _HOST_NAMES.items():
            value = value.replace(old, new)
        value = _DOCUMENTATION_RE.sub(self._documentation, value)
        value = _CORP_RE.sub(self._corp, value)
        value = _PROBE_RE.sub(self._digest, value)
        value = _PLACEHOLDER_HASH_RE.sub(self._digest, value)
        return _SYNTH_HOST_RE.sub(_cased(self.name), value)

    def value(self, value: Any) -> Any:
        """Move each string of a document value to this site."""
        if isinstance(value, str):
            return _SYNTH_RE.sub(_cased(self.name), self.text(value))
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item) for key, item in value.items()}
        return value


@dataclass
class _Doc:
    scenario: Scenario
    target: bool
    body: dict[str, Any]
    doc_id: str = ""

    @property
    def is_alert(self) -> bool:
        return bool(self.body.get("event.kind") == "alert")

    def fixture(self) -> dict[str, Any]:
        dataset = str(self.body["event.dataset"])
        index = _INDEX.get(dataset.split(".", 1)[0], f"logs-{dataset}-default")
        return {"_index": index, "_id": self.doc_id, "_source": _nested(self.body)}


@dataclass(frozen=True)
class Blind:
    """The fixture file, the key, and the list of the alerts to judge."""

    fixture: dict[str, Any]
    key: dict[str, Any]
    questions: list[dict[str, Any]]


def _nested(flat: dict[str, Any]) -> dict[str, Any]:
    """Turn dotted keys into nested objects, the form that a grid returns."""
    out: dict[str, Any] = {}
    for path, value in flat.items():
        *parents, leaf = path.split(".")
        node = out
        for parent in parents:
            node = node.setdefault(parent, {})
        node[leaf] = value
    return out


def _flow_id(body: dict[str, Any]) -> str | None:
    names = ("source.ip", "source.port", "destination.ip", "destination.port", "network.transport")
    values = [body.get(name) for name in names]
    if any(value is None for value in values):
        return None
    src, sport, dst, dport, transport = values
    return community_id_v1(str(src), int(str(sport)), str(dst), int(str(dport)), str(transport))


def _move(bodies: list[dict[str, Any]], site: Site) -> list[dict[str, Any]]:
    """Move the documents of one scenario to its site, community ids included."""
    moved = [site.value(body) for body in bodies]
    for body in moved:
        if "source.port" in body:
            body["source.port"] = site.client_port(int(body["source.port"]))
    flows: dict[str, str] = {}
    for old, new in zip(bodies, moved, strict=True):
        flow, new_flow = old.get("network.community_id"), _flow_id(new)
        if flow is not None and new_flow is not None and flow == _flow_id(old):
            flows[str(flow)] = new_flow
    for new in moved:
        flow = new.get("network.community_id")
        if flow is None:
            continue
        if str(flow) not in flows:
            raise SeedError(f"no document of the scenario explains the community id {flow}")
        new["network.community_id"] = flows[str(flow)]
    return moved


def _first(value: Any) -> Any:
    return value[0] if isinstance(value, list) and value else value


def _payload(records: list[dict[str, Any]]) -> str | None:
    """The clear text of a flow, from the sensor records of the same flow.

    In the catalogue three alerts hold a payload, and the three are attacks. A
    sensor writes a payload on every alert, so each other alert gets one. It
    states nothing that the records do not hold.
    """
    for body in records:
        method, uri = body.get("zeek.http.method"), body.get("zeek.http.uri")
        if method and uri:
            host = body.get("zeek.http.host") or body.get("destination.ip")
            return f"{method} {uri} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    for name in (
        "dns.query.name",
        "zeek.dns.query",
        "ssl.server_name",
        "zeek.ssl.server_name",
        "zeek.ssh.client",
        "zeek.kerberos.service",
        "zeek.smb_files.name",
        "zeek.dce_rpc.endpoint",
    ):
        for body in records:
            if body.get(name):
                return f"....{_first(body[name])}...."
    return None


def _shape_alert(body: dict[str, Any], records: list[dict[str, Any]]) -> None:
    """Give one alert the shape that all alerts have."""
    try:
        message = json.loads(str(body.get("message") or "{}"))
    except ValueError:
        message = {}
    old = message.get("alert") or {}
    known = {text: text for text in _CLASS_TEXT.values()}
    category = {**_CLASS_TEXT, **known}.get(str(old.get("category")), "Misc activity")
    name = _RULE_NAMES.get(str(body["rule.name"]), str(body["rule.name"]))
    in_house = name.startswith("SOC-AI ANALYTIC ")
    metadata = dict(body.get("rule.metadata") or {})
    if in_house:
        metadata["signature_severity"] = ["Informational"]
    level = str(_first(metadata.get("signature_severity") or "Minor")).lower()
    severity, label, engine_severity = _SEVERITY[level]
    if "event.severity_label" in body:
        # The DNS scenarios already hold the values of a real grid.
        label = str(body["event.severity_label"])
        severity, engine_severity = {
            "low": (1, 3),
            "medium": (2, 2),
            "high": (3, 1),
        }[label]
    uuid = _RULE_IDS.get(name) or str(body.get("rule.uuid") or body.get("rule.signature"))
    body.pop("rule.signature", None)
    body.update(
        {
            "tags": ["alert"],
            "event.acknowledged": False,
            "event.escalated": False,
            "event.severity": severity,
            "event.severity_label": label,
            "host.name": body.get("observer.name", "so-sensor-1"),
            "rule.name": name,
            "rule.category": category,
            "rule.metadata": metadata,
            "rule.uuid": uuid,
            "rule.gid": 1,
            "rule.rev": body.get("rule.rev", 1),
            "rule.action": "allowed",
            "rule.severity": engine_severity,
            "rule.ruleset": "local" if in_house else "Emerging Threats",
        }
    )
    record: dict[str, Any] = {
        "event_type": "alert",
        "src_ip": body.get("source.ip"),
        "src_port": body.get("source.port"),
        "dest_ip": body.get("destination.ip"),
        "dest_port": body.get("destination.port"),
        "proto": str(body.get("network.transport", "")).upper(),
        "community_id": body.get("network.community_id"),
        "app_proto": body.get("network.protocol"),
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": int(uuid),
            "rev": body["rule.rev"],
            "signature": name,
            "category": category,
            "severity": engine_severity,
            "metadata": metadata,
        },
    }
    payload = message.get("payload_printable") or _payload(records)
    if payload:
        record["payload_printable"] = payload
    body["message"] = json.dumps(record)


def _scenario_docs(
    scenario: Scenario, *, site: Site, alert_time: datetime
) -> tuple[list[_Doc], dict[str, Any]]:
    rendered = render_scenario(scenario, run_time=alert_time)
    bodies = [{k: v for k, v in doc.body.items() if not k.startswith("synth.")} for doc in rendered]
    moved = _move(bodies, site)
    records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for body in moved:
        if body.get("event.kind") != "alert" and body.get("network.community_id"):
            records[body["network.community_id"]].append(body)
    docs = []
    for doc, body in zip(rendered, moved, strict=True):
        if body.get("event.kind") == "alert":
            _shape_alert(body, records[body.get("network.community_id", "")])
        docs.append(_Doc(scenario, doc.is_triage_target, body))
    answer: dict[str, Any] = {
        "scenario": scenario.id,
        "scenario_name": scenario.name,
        "tier": scenario.tier,
        "verdict": scenario.ground_truth.verdict,
        "reason": site.text(scenario.rubric_notes or scenario.story).strip(),
        "network": f"10.{site.octet}.0.0/16",
        "requires": [need.model_dump() for need in scenario.requires],
    }
    if scenario.spec_journey is not None:
        answer["analytic"] = scenario.spec_journey.spec_id
        answer["scope_keys"] = [site.text(key) for key in scenario.spec_journey.expected_scope_keys]
        answer["host_roles"] = {
            site.text(host): role for host, role in scenario.spec_journey.host_roles.items()
        }
    return docs, answer


def _external_addresses(rng: random.Random) -> Iterator[str]:
    pool = [
        f"{net}.{host}" for net in ("192.0.2", "198.51.100", "203.0.113") for host in range(1, 255)
    ]
    rng.shuffle(pool)
    return iter(pool)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def find_markers(fixture: Any, scenarios: list[Scenario]) -> list[str]:
    """Each marker, scenario id and scenario name that the output still holds.

    A community id is a digest, so the search leaves it out. A digest can spell
    a short word by chance.
    """
    words = ["synth", "deadbeef", "fronted", "_no_alert", "expected_verdict", "ground_truth"]
    words += [text.lower() for s in scenarios for text in (s.id, s.name)]
    words += sorted({s.id.split("-", 1)[1].lower() for s in scenarios})
    # One pass over the joined text, because a word cannot cross a line end.
    text = _COMMUNITY_ID_RE.sub("", "\n".join(_strings(fixture))).lower()
    return [word for word in words if word in text]


def build(*, anchor: datetime, seed: int, scenarios: list[Scenario] | None = None) -> Blind:
    """Render the scenarios into a blind fixture and its key."""
    catalogue = load_all_scenarios(SCENARIOS_DIR) if scenarios is None else scenarios
    rng = random.Random(seed)
    order = list(catalogue)
    rng.shuffle(order)
    octets = rng.sample(_SITES, len(order))
    external = _external_addresses(rng)
    docs: list[_Doc] = []
    answers: dict[str, dict[str, Any]] = {}
    for scenario, octet in zip(order, octets, strict=True):
        alert_time = anchor - timedelta(
            seconds=rng.randint(_MIN_AGE_S, _MAX_AGE_S), milliseconds=rng.randrange(1000)
        )
        site = Site(octet, external, random.Random(rng.getrandbits(64)))
        found, answers[scenario.id] = _scenario_docs(scenario, site=site, alert_time=alert_time)
        docs.extend(found)
    rng.shuffle(docs)
    ids: set[str] = set()
    for doc in docs:
        while not doc.doc_id or doc.doc_id in ids:
            doc.doc_id = "".join(rng.choices(_ID_CHARS, k=20))
        ids.add(doc.doc_id)

    alerts: dict[str, dict[str, Any]] = {}
    questions: list[dict[str, Any]] = []
    for doc in (d for d in docs if d.is_alert):
        if doc.target:
            alerts[doc.doc_id] = {"role": "judge", **answers[doc.scenario.id]}
            questions.append(_question(doc))
        else:
            alerts[doc.doc_id] = {
                "role": "context",
                "scenario": doc.scenario.id,
                "verdict": None,
                "reason": "An earlier or a parallel alert of the scenario. The catalogue "
                "gives no verdict for it. Do not score it.",
            }
    judged = {doc.scenario.id for doc in docs if doc.target}
    hunts = [
        {
            **answers[s.id],
            "document_ids": [d.doc_id for d in docs if d.scenario.id == s.id],
        }
        for s in catalogue
        if s.id not in judged
    ]
    fixture = {
        "version": 2,
        "anchor": anchor.isoformat(),
        "alerts": [doc.fixture() for doc in docs if doc.is_alert],
        "documents": [doc.fixture() for doc in docs if not doc.is_alert],
        "traffic": {},
    }
    left = find_markers(fixture, catalogue)
    if left:
        raise SeedError(f"the output still holds a marker: {left}")
    judge_of = {doc.scenario.id: doc.doc_id for doc in docs if doc.target}
    key = {
        "version": 1,
        "seed": seed,
        "anchor": anchor.isoformat(),
        "judge_count": len(judged),
        "scoring": _SCORING,
        "pairs": [
            {"false_positive": judge_of[a], "true_positive": judge_of[b]}
            for a, b in _PAIRS.items()
            if a in judge_of and b in judge_of
        ],
        "alerts": alerts,
        "hunts_without_alert": hunts,
    }
    return Blind(fixture=fixture, key=key, questions=questions)


def _question(doc: _Doc) -> dict[str, Any]:
    source = _nested(doc.body)
    return {
        "alert_id": doc.doc_id,
        "rule": get_dotted(source, "rule.name"),
        "source": get_dotted(source, "source.ip"),
        "destination": get_dotted(source, "destination.ip"),
    }


def check_key_path(path: Path, *, data_dir: Path | None = None, out: Path | None = None) -> Path:
    """Return the resolved key path, or refuse it.

    A test agent reads the repository and the data folder. The check also
    refuses each other checkout, because a worktree sits inside its repository.
    """
    resolved = path.expanduser().resolve()
    if resolved.is_dir():
        raise SeedError(f"the key path is a folder: {resolved}")
    for parent in resolved.parents:
        if parent == REPO or (parent / ".git").exists():
            raise SeedError(f"the key path is inside the repository {parent}")
    if data_dir is not None and resolved.is_relative_to(data_dir.expanduser().resolve()):
        raise SeedError(f"the key path is inside the data folder {data_dir}")
    if out is not None and resolved == out.expanduser().resolve():
        raise SeedError("the key path and the output path are the same file")
    return resolved


def check_questions_path(path: Path, *, key: Path, out: Path) -> None:
    """Refuse a questions path that overwrites the key or the fixture."""
    resolved = path.expanduser().resolve()
    if resolved == key:
        raise SeedError("the questions path and the key path are the same file")
    if resolved == out.expanduser().resolve():
        raise SeedError("the questions path and the output path are the same file")


# The file and one row of each reputation feed that a scenario can need, in the
# form that soc_ai/enrichment/blocklists.py reads.
_FEEDS = {
    "feodo": ("feodo.csv", '"2026-01-05 10:00:00","{ip}","443","online","2026-01-05","Emotet"'),
    "urlhaus": (
        "urlhaus.csv",
        '"1","2026-01-05 10:00:00","http://{ip}/","online","malware_download","exe","",""',
    ),
    "tor": ("tor_exits.txt", "{ip}"),
}
_FEED_HEADS = {"urlhaus": "id,dateadded,url,url_status,threat,tags,urlhaus_link,reporter"}


def blocklist_files(key: dict[str, Any]) -> dict[str, str]:
    """The feed files that the scenarios of ``key`` need, by file name.

    soc-ai reads a reputation feed from its own disk, so the fixture cannot hold
    one. Without these files three scenarios lose their strongest evidence.
    """
    needs = [need for entry in key["alerts"].values() for need in entry.get("requires", [])]
    files: dict[str, str] = {}
    for need in needs:
        name, row = _FEEDS[need["blocklist"]]
        head = _FEED_HEADS.get(need["blocklist"])
        files.setdefault(name, f"{head}\n" if head else "")
        files[name] += row.format(ip=need["ip"]) + "\n"
    return files


def write_private(path: Path, text: str) -> None:
    """Write a file that only its owner reads. No moment has a wider mode."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".key-")  # mode 0600
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(text)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Write the evaluation scenarios as blind alerts, with a sealed key."
    )
    parser.add_argument("--out", type=Path, required=True, help="the fixture file")
    parser.add_argument(
        "--key-out",
        type=Path,
        required=True,
        help="the key file, mode 0600. A path in a repository or in --data-dir is refused.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        help="the data folder of the test copy. The default is the folder of --out.",
    )
    parser.add_argument(
        "--questions-out",
        type=Path,
        help="write the ids of the alerts to judge, with no answer. Give this file to a seat "
        "that cannot read the repository.",
    )
    parser.add_argument(
        "--blocklists-out",
        type=Path,
        metavar="DIR",
        help="write the small reputation feeds that the scenarios need to this folder. Set "
        "BLOCKLIST_DATA_DIR of the app to it.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        help="for a test only. The default is a random seed, which only the key holds.",
    )
    parser.add_argument(
        "--anchor",
        type=datetime.fromisoformat,
        help="the time that counts as now, in ISO 8601. The default is the current time.",
    )
    args = parser.parse_args(argv)
    try:
        # A seat that gets the fixture can read its folder also.
        data_dir = args.data_dir or args.out.expanduser().resolve().parent
        key_path = check_key_path(args.key_out, data_dir=data_dir, out=args.out)
        if args.questions_out is not None:
            check_questions_path(args.questions_out, key=key_path, out=args.out)
        anchor = args.anchor or datetime.now(UTC).replace(microsecond=0)
        if anchor.tzinfo is None:
            anchor = anchor.replace(tzinfo=UTC)
        blind = build(anchor=anchor, seed=secrets.randbits(64) if args.seed is None else args.seed)
    except SeedError as error:
        print(f"seed_blind: refused: {error}", file=sys.stderr)
        return 2
    write_private(key_path, json.dumps(blind.key, indent=1) + "\n")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(blind.fixture) + "\n", encoding="utf-8")
    if args.questions_out is not None:
        args.questions_out.write_text(
            json.dumps(blind.questions, indent=1) + "\n", encoding="utf-8"
        )
    if args.blocklists_out is not None:
        args.blocklists_out.mkdir(parents=True, exist_ok=True)
        for name, text in blocklist_files(blind.key).items():
            (args.blocklists_out / name).write_text(text, encoding="utf-8")
    print(f"alerts to judge: {blind.key['judge_count']}")
    print(f"fixture: {args.out}")
    print(f"key: {key_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
