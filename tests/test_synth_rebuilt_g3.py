"""The rebuilt scenarios of group g3: b8, h4, h1, h5, h6 and m4 (2026-11-21).

Version 1 of each scenario held verdict evidence in a `synth.*` field or in a
summary record that no sensor writes. Version 2 holds raw records only. These
tests compute, from the rendered documents, each fact and each tool threshold
that the design of version 2 relies on.
"""

from __future__ import annotations

import inspect
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from soc_ai.eval.synth_loader import load_all_scenarios
from soc_ai.eval.synth_render import render_scenario
from soc_ai.so_client.oql import _build_terms_aggs
from soc_ai.tools.analytics import _DANGEROUS_OPS
from soc_ai.tools.host_summary import _SAMPLE_SIZE, _guess_role
from soc_ai.tools.prevalence import _HEAVY_VOLUME_EVENTS, _classify_rarity

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"
RUN_TIME = datetime(2026, 5, 13, 22, 30, 0, tzinfo=UTC)

# The planting limit of the rebuild brief: at most 800 documents for one plant.
_MAX_DOCS = 800
# t_host_summary defaults to 24 hours, centred on the alert.
_HOST_SUMMARY_HALF_WINDOW = timedelta(hours=12)
# The bucket count of an OQL groupby.
_GROUPBY_BUCKETS = inspect.signature(_build_terms_aggs).parameters["size"].default

_REBUILT_G3 = (
    "b8-dc-replication-partner",
    "h4-dcsync-replication",
    "h1-kerberoasting",
    "h5-ransomware-staging",
    "h6-wmi-remote-exec-cradle",
    "m4-lsass-dump-smb-transfer",
)


def _docs(scenario_id: str) -> list[dict[str, Any]]:
    scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == scenario_id)
    return [d.body for d in render_scenario(scenario, run_time=RUN_TIME)]


def _ts(body: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(str(body["@timestamp"]))


def _offset(body: dict[str, Any]) -> float:
    """Seconds from the alert, negative before the alert."""
    return (_ts(body) - RUN_TIME).total_seconds()


def _touches(body: dict[str, Any], ip: str) -> bool:
    return ip in (body.get("source.ip"), body.get("destination.ip"))


def _pair(body: dict[str, Any], a: str, b: str) -> bool:
    return {body.get("source.ip"), body.get("destination.ip")} == {a, b}


def _prevalence(docs: list[dict[str, Any]], ip: str, peer: str | None = None) -> str:
    """The rarity label of t_prevalence: the window ends at the alert."""
    hits = [
        b for b in docs if _ts(b) <= RUN_TIME and (_pair(b, ip, peer) if peer else _touches(b, ip))
    ]
    days = len({_ts(b).date() for b in hits})
    if not hits:
        return "first-seen"
    is_novel = days <= 1 and len(hits) < _HEAVY_VOLUME_EVENTS
    return _classify_rarity(days, len(hits), is_novel)


def _role(docs: list[dict[str, Any]], ip: str) -> tuple[str, list[str]]:
    """The role guess of t_host_summary over the sample of the tool."""
    window = [
        b for b in docs if _touches(b, ip) and abs(_ts(b) - RUN_TIME) <= _HOST_SUMMARY_HALF_WINDOW
    ]
    sample = sorted(window, key=_ts)[:_SAMPLE_SIZE]
    return _guess_role(ip, sample)


def _drs_sources(docs: list[dict[str, Any]], *, hours: int = 24) -> Counter[str]:
    """Sources of DRSGetNCChanges in the window of t_dcerpc_histogram."""
    return Counter(
        str(b["source.ip"])
        for b in docs
        if b["event.dataset"] == "zeek.dce_rpc"
        and b.get("zeek.dce_rpc.operation") == "DRSGetNCChanges"
        and timedelta(0) <= RUN_TIME - _ts(b) <= timedelta(hours=hours)
    )


@pytest.mark.parametrize("scenario_id", _REBUILT_G3)
def test_a_rebuilt_g3_scenario_holds_no_made_up_evidence(scenario_id: str) -> None:
    docs = _docs(scenario_id)
    synth_only = {k for b in docs for k in b if k.startswith("synth.")}
    assert synth_only == {"synth.scenario_id", "synth.scenario_version"}
    assert not [b["event.dataset"] for b in docs if b["event.dataset"].endswith("_summary")]
    assert len(docs) <= _MAX_DOCS


# ---------------------------------------------------------------------------
# b8 and h4: the same DRSGetNCChanges, from a domain controller and from a
# workstation.
# ---------------------------------------------------------------------------


def test_b8_the_source_answers_kerberos_and_replicates_in_both_directions() -> None:
    docs = _docs("b8-dc-replication-partner")

    pair_days = {_ts(b).date() for b in docs if _pair(b, "10.0.0.11", "10.0.0.10")}
    assert len(pair_days) == 22
    assert _prevalence(docs, "10.0.0.11", "10.0.0.10") == "common"

    role, evidence = _role(docs, "10.0.0.11")
    assert role == "server"
    assert any("port 88" in e for e in evidence)

    for src, dst in (("10.0.0.11", "10.0.0.10"), ("10.0.0.10", "10.0.0.11")):
        days = {
            _ts(b).date()
            for b in docs
            if b["event.dataset"] == "zeek.dce_rpc"
            and b.get("zeek.dce_rpc.operation") == "DRSGetNCChanges"
            and (b.get("source.ip"), b.get("destination.ip")) == (src, dst)
        }
        assert len(days) > 3, f"{src} -> {dst} replicates on {len(days)} days"

    # The sweep flags the operation, and the sources are the two domain
    # controllers only.
    assert "DRSGetNCChanges" in _DANGEROUS_OPS
    assert set(_drs_sources(docs)) == {"10.0.0.10", "10.0.0.11"}


def test_h4_the_source_is_a_client_with_no_earlier_replication_call() -> None:
    docs = _docs("h4-dcsync-replication")

    pair_days = {_ts(b).date() for b in docs if _pair(b, "10.0.0.77", "10.0.0.10")}
    assert len(pair_days) == 22
    assert _prevalence(docs, "10.0.0.77", "10.0.0.10") == "common"

    role, evidence = _role(docs, "10.0.0.77")
    assert role == "workstation"
    assert any("port 88" in e for e in evidence)
    assert _role(docs, "10.0.0.10")[0] == "server"
    assert _role(docs, "10.0.0.11")[0] == "server"

    # No host connects to the workstation, and no replication call of the
    # workstation exists before the alert flow.
    assert not [b for b in docs if b.get("destination.ip") == "10.0.0.77"]
    rpc_of_source = [
        b for b in docs if b["event.dataset"] == "zeek.dce_rpc" and b["source.ip"] == "10.0.0.77"
    ]
    assert len(rpc_of_source) == 4
    assert min(_offset(b) for b in rpc_of_source) >= -11

    sources = _drs_sources(docs)
    assert set(sources) == {"10.0.0.10", "10.0.0.11", "10.0.0.77"}
    assert sources["10.0.0.77"] == 3


def test_b8_and_h4_hold_the_same_record_types() -> None:
    b8 = {b["event.dataset"] for b in _docs("b8-dc-replication-partner")}
    h4 = {b["event.dataset"] for b in _docs("h4-dcsync-replication")}
    assert b8 == h4 == {"suricata.alert", "zeek.conn", "zeek.dce_rpc", "zeek.kerberos", "zeek.dns"}


# ---------------------------------------------------------------------------
# h1: a burst of RC4 service tickets against an AES history.
# ---------------------------------------------------------------------------


def _kerberos_of(docs: list[dict[str, Any]], ip: str) -> list[dict[str, Any]]:
    return [b for b in docs if b["event.dataset"] == "zeek.kerberos" and b["source.ip"] == ip]


def test_h1_the_burst_is_14_rc4_tickets_for_14_services_in_90_seconds() -> None:
    docs = _docs("h1-kerberoasting")
    burst = [
        b
        for b in _kerberos_of(docs, "10.0.0.55")
        if -90 <= _offset(b) <= 0 and b["zeek.kerberos.cipher"] == "rc4-hmac"
    ]
    assert len(burst) == 14
    assert len({b["zeek.kerberos.service"] for b in burst}) == 14
    assert {b["zeek.kerberos.request_type"] for b in burst} == {"TGS"}

    # The Sigma rule fires on each RC4 ticket.
    alerts = [b for b in docs if b["event.dataset"] == "suricata.alert"]
    assert len(alerts) == 14
    assert max(_offset(b) for b in alerts) - min(_offset(b) for b in alerts) <= 90

    # The NTLM fan-out of the same 90 seconds.
    ntlm = [b for b in docs if b["event.dataset"] == "zeek.ntlm" and -90 <= _offset(b) <= 0]
    assert len({b["destination.ip"] for b in ntlm}) == 8


def test_h1_the_history_of_the_client_is_aes_only_and_the_burst_is_a_departure() -> None:
    docs = _docs("h1-kerberoasting")
    kerberos = _kerberos_of(docs, "10.0.0.55")
    history = [b for b in kerberos if _offset(b) < -3600]
    assert {b["zeek.kerberos.cipher"] for b in history} == {"aes256-cts-hmac-sha1-96"}
    assert len({_ts(b).date() for b in history}) == 22

    # One service of the burst got AES each earlier day.
    intranet = {
        b["zeek.kerberos.cipher"]
        for b in kerberos
        if b["zeek.kerberos.service"] == "HTTP/intranet.corp.lan"
    }
    assert intranet == {"aes256-cts-hmac-sha1-96", "rc4-hmac"}

    # The 30-day groupby on the cipher: 88 AES and 14 RC4, and the groupby on
    # the service fits in the buckets of one OQL groupby.
    month = [b for b in kerberos if -30 * 86400 <= _offset(b) <= 0]
    assert Counter(b["zeek.kerberos.cipher"] for b in month) == {
        "aes256-cts-hmac-sha1-96": 88,
        "rc4-hmac": 14,
    }
    assert len({b["zeek.kerberos.service"] for b in month}) <= _GROUPBY_BUCKETS

    # The pair is routine. The prevalence tool answers "common".
    assert _prevalence(docs, "10.0.0.55", "10.0.0.250") == "common"

    # The fleet gets AES for two services of the burst.
    fleet = [
        b for b in docs if b["event.dataset"] == "zeek.kerberos" and b["source.ip"] != "10.0.0.55"
    ]
    assert len({b["source.ip"] for b in fleet}) == 9
    assert {b["zeek.kerberos.cipher"] for b in fleet} == {"aes256-cts-hmac-sha1-96"}
    burst_services = {
        b["zeek.kerberos.service"] for b in kerberos if b["zeek.kerberos.cipher"] == "rc4-hmac"
    }
    assert {b["zeek.kerberos.service"] for b in fleet} <= burst_services


# ---------------------------------------------------------------------------
# h5: a part of the walk over six shares, against a Finance-only history.
# ---------------------------------------------------------------------------


def _share(path: str) -> str:
    return path.lstrip("\\").split("\\")[1]


def test_h5_the_plant_holds_540_opens_on_six_shares_in_nine_minutes() -> None:
    docs = _docs("h5-ransomware-staging")
    files = [b for b in docs if b["event.dataset"] == "zeek.smb_files"]
    walk = [
        b
        for b in files
        if b["zeek.smb_files.action"] == "SMB::FILE_OPEN" and -540 <= _offset(b) < 0
    ]
    assert len(walk) == 541  # 540 of the walk and the salary file at -412
    assert Counter(_share(b["zeek.smb_files.path"]) for b in walk) == {
        "Finance": 90,
        "HR": 90,
        "Payroll": 91,
        "Legal": 90,
        "Engineering": 90,
        "Contracts": 90,
    }
    assert len({b["zeek.smb_files.path"] for b in walk}) == 541

    # The counts of the rubric: a window of 30 minutes around the alert, and
    # 30 days before the alert.
    assert len([b for b in files if abs(_offset(b)) <= 900]) == 543
    assert len([b for b in files if -30 * 86400 <= _offset(b) <= 0]) == 599

    write = [b for b in files if b["zeek.smb_files.action"] == "SMB::FILE_WRITE"]
    assert [b["zeek.smb_files.name"] for b in write] == ["backup_2026.7z"]


def test_h5_the_history_of_the_workstation_holds_the_finance_share_only() -> None:
    docs = _docs("h5-ransomware-staging")
    mappings = [b for b in docs if b["event.dataset"] == "zeek.smb_mapping"]
    today = {b["zeek.smb_mapping.service"] for b in mappings if _offset(b) > -3600}
    earlier = [b for b in mappings if _offset(b) <= -3600]
    assert today == {"Finance", "HR", "Payroll", "Legal", "Engineering", "Contracts"}
    assert {b["zeek.smb_mapping.service"] for b in earlier} == {"Finance"}
    assert len({_ts(b).date() for b in earlier}) == 14

    pair_days = {_ts(b).date() for b in docs if _pair(b, "10.0.0.101", "10.0.0.150")}
    assert len(pair_days) == 15
    assert _prevalence(docs, "10.0.0.101", "10.0.0.150") == "common"


# ---------------------------------------------------------------------------
# h6: the twin of h8 (b5 before 2026-11-21). One call with no history, then a
# new egress.
# ---------------------------------------------------------------------------


def test_h6_the_pair_and_the_external_address_have_no_history() -> None:
    docs = _docs("h6-wmi-remote-exec-cradle")

    assert _prevalence(docs, "10.0.0.63", "10.0.0.145") == "first-seen"
    assert _prevalence(docs, "198.51.100.23") == "first-seen"
    assert not [b for b in docs if _touches(b, "198.51.100.23") and _offset(b) < 0]

    rpc = [b for b in docs if b["event.dataset"] == "zeek.dce_rpc"]
    assert [b["zeek.dce_rpc.operation"] for b in sorted(rpc, key=_ts)] == [
        "RemQueryInterface",
        "ExecMethod",
    ]

    # The source and the target have a history on the grid, so the absence is
    # an answer.
    assert _prevalence(docs, "10.0.0.63") == "common"
    assert _prevalence(docs, "10.0.0.145") == "common"


def test_h6_the_target_fetches_a_script_after_the_call_and_never_before() -> None:
    docs = _docs("h6-wmi-remote-exec-cradle")
    http = [b for b in docs if b["event.dataset"] == "zeek.http"]
    fetch = [b for b in http if b["zeek.http.uri"] == "/a.ps1"]
    assert len(fetch) == 1
    assert 0 < _offset(fetch[0]) <= 5
    assert "WindowsPowerShell" in fetch[0]["zeek.http.user_agent"]

    earlier = [b for b in http if _offset(b) < 0]
    assert len({_ts(b).date() for b in earlier}) == 8
    assert not [b for b in earlier if "PowerShell" in b["zeek.http.user_agent"]]

    # The record types of the twin, with the opposite history.
    h8 = _docs("h8-wmi-inventory-no-authorization")
    assert {b["event.dataset"] for b in h8} <= {b["event.dataset"] for b in docs}
    assert _prevalence(h8, "10.0.0.25", "10.0.0.147") == "common"


# ---------------------------------------------------------------------------
# m4: the pair has no SMB history, and the source mapped no admin share.
# ---------------------------------------------------------------------------


def test_m4_the_pair_is_new_and_the_admin_share_is_new() -> None:
    docs = _docs("m4-lsass-dump-smb-transfer")

    assert _prevalence(docs, "10.0.0.63", "10.0.0.142") == "first-seen"
    for ip in ("10.0.0.63", "10.0.0.142"):
        assert len({_ts(b).date() for b in docs if _touches(b, ip)}) == 15
        assert _prevalence(docs, ip) == "common"

    services = Counter(
        b["zeek.smb_mapping.service"]
        for b in docs
        if b["event.dataset"] == "zeek.smb_mapping"
        and b["source.ip"] == "10.0.0.63"
        and -30 * 86400 <= _offset(b) <= 0
    )
    assert services == {"Home": 15, "C$": 1}

    assert _role(docs, "10.0.0.63")[0] == "workstation"
    # The role guess calls the target a server: the alert flow is the one
    # inbound flow on port 445 (a PRODUCT GAP of the design of group g3).
    assert _role(docs, "10.0.0.142")[0] == "server"
