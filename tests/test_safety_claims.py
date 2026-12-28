"""Claims of the safety texts against the code (review of item 7, 2026-12-21).

Each test reads a text or a read model that states what soc-ai writes and
what leaves the network, and checks one claim that the review found false.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr
from soc_ai.agent.egress_guard import EgressGuard
from soc_ai.api.webui.routes_config import (
    _egress_destinations,
    gateway_host,
    gateway_is_local,
)
from soc_ai.config import Settings
from soc_ai.tools import cvedb, greynoise, shodan_host, shodan_internetdb

_ROOT = Path(__file__).resolve().parents[1]


def _text(path: str) -> str:
    return " ".join((_ROOT / path).read_text(encoding="utf-8").split())


# R-02: a flat claim that the data stays on the network is false on the cloud
# route of setup.sh. Each text gives the claim its condition.
_FLAT_CLAIMS = re.compile(
    r"(?<!default, )no data leaves the network\."
    r"|sends no data off the host"
    r"|the model runs on your own hardware"
    r"|does the triage on the operator's own hardware"
    r"|soc-ai runs a local model over"
    r"|write tools always go through the human approval gate",
    re.IGNORECASE,
)


@pytest.mark.parametrize(
    "path",
    ["README.md", "CONTRIBUTING.md", "mkdocs.yml", "docs/ROADMAP.md", "docs/index.md"],
)
def test_no_text_states_a_flat_privacy_claim(path: str) -> None:
    hits = [m.group(0) for m in _FLAT_CLAIMS.finditer(_text(path))]
    assert hits == [], f"{path} states {hits}"


def test_contributing_names_the_unattended_writes() -> None:
    assert "except the three unattended writes of the safety model" in _text("CONTRIBUTING.md")


# R-03: the panel and the doctor said "zero egress" while a cloud gateway got
# each investigation.
def _settings(settings: Settings, base_url: str) -> Settings:
    return settings.model_copy(update={"litellm_base_url": base_url})


@pytest.mark.parametrize(
    ("url", "local"),
    [
        ("http://localhost:4000", True),
        ("http://127.0.0.1:4000/v1", True),
        ("http://10.0.0.20:4000", True),
        ("http://litellm:4000", True),
        ("https://openrouter.ai/api", False),
        ("https://gateway.example.com/v1", False),
        ("http://203.0.113.7:4000", False),
        ("https://litellm.home.arpa", True),
        ("http://100.64.0.9:4000", True),
        # An IPv4 address in IPv6 form reads as its IPv4 address.
        ("http://[::ffff:10.1.2.3]:4000", True),
        ("http://[::ffff:203.0.113.7]:4000", False),
        # This host.
        ("http://0.0.0.0:4000", True),
        ("http://llm.lan.:4000", True),
        ("http://10.example.com:4000", False),
        ("http://3405803783:4000", False),
        # setup.sh takes this one as outside the network. See gateway_is_local.
        ("https://gw.corp", True),
    ],
)
def test_gateway_locality(settings_kratos: Settings, url: str, local: bool) -> None:
    assert gateway_is_local(_settings(settings_kratos, url)) is local


def test_a_public_gateway_is_never_zero_egress(settings_kratos: Settings) -> None:
    settings = _settings(settings_kratos, "https://openrouter.ai/api")
    rows = _egress_destinations(settings)
    analyst = next(r for r in rows if r["id"] == "analyst_cloud")
    assert analyst["enabled"] is True
    assert "openrouter.ai" in analyst["detail"]
    assert any(r["enabled"] for r in rows)
    assert gateway_host(settings) == "openrouter.ai"


def test_a_local_gateway_with_each_path_off_is_zero_egress(settings_kratos: Settings) -> None:
    rows = _egress_destinations(settings_kratos)
    assert not any(r["enabled"] for r in rows)


# F11 of the 1.6.2 panel: the redaction is a protection, so its switch says
# nothing about where the data goes.
@pytest.mark.parametrize("url", ["http://10.0.0.20:4000", "https://openrouter.ai/api"])
def test_the_redaction_switch_changes_no_destination(settings_kratos: Settings, url: str) -> None:
    off = _settings(settings_kratos, url)
    on = off.model_copy(update={"analyst_cloud_redaction": True})
    before = {r["id"]: r["enabled"] for r in _egress_destinations(off)}
    after = {r["id"]: r["enabled"] for r in _egress_destinations(on)}
    assert after == before
    assert after["analyst_cloud"] is (not gateway_is_local(on))


def test_only_the_investigation_model_is_always_in_use(settings_kratos: Settings) -> None:
    rows = _egress_destinations(settings_kratos)
    assert [r["id"] for r in rows if r.get("always_on")] == ["analyst_cloud"]
    assert {r["id"] for r in rows if r.get("via_gateway")} == {"analyst_cloud", "rag_gateway"}


def test_doctor_states_the_gateway_on_each_posture(settings_kratos: Settings) -> None:
    from soc_ai.doctor import check_egress_posture

    local = check_egress_posture(settings_kratos)
    assert local[0].detail.startswith("each optional egress destination is off.")
    assert "only if that gateway routes to a cloud provider" in local[0].detail
    model = next(r for r in local if r.name == "egress: analyst_cloud")
    assert model.detail.startswith("in use. Investigation model.")

    outside = _settings(settings_kratos, "https://openrouter.ai/api")
    public = check_egress_posture(outside)
    # The gateway is no optional destination, so the first sentence holds here too.
    assert public[0].detail.startswith("each optional egress destination is off.")
    assert "openrouter.ai, which is outside this network" in public[0].detail
    model = next(r for r in public if r.name == "egress: analyst_cloud")
    assert model.detail.startswith("leaves this network. Investigation model.")

    on = check_egress_posture(settings_kratos.model_copy(update={"oracle_enabled": True}))
    assert on[0].detail.startswith("at least one optional egress destination is on.")


# A webhook sends the summary of an investigation past the gateway. The sentence
# about the gateway must cover the data of the gateway only.
def test_the_gateway_sentences_cover_only_the_data_of_the_gateway(
    settings_kratos: Settings,
) -> None:
    from soc_ai.doctor import check_egress_posture, check_gateway_redaction

    settings = settings_kratos.model_copy(
        update={
            "notify_enabled": True,
            "notify_webhook_url": SecretStr("https://hooks.example.com/x"),
        }
    )
    rows = {r.name: r.detail for r in check_egress_posture(settings)}
    assert rows["egress: notifications"].startswith("ON.")
    limited = "Data sent to that gateway leaves the network only if that gateway routes to a cloud"
    assert limited in rows["egress"]
    assert "Investigation data leaves the network only if" not in rows["egress"]
    assert limited in check_gateway_redaction(settings)[0].detail


def test_doctor_gives_one_gateway_one_answer(settings_kratos: Settings) -> None:
    """The runbook models use the gateway of the investigation model."""
    from soc_ai.doctor import check_egress_posture

    rag = settings_kratos.model_copy(update={"rag_embed_model": "embed-x"})
    for settings, state in (
        (rag, "in use."),
        (_settings(rag, "https://openrouter.ai/api"), "leaves this network."),
    ):
        rows = {r.name: r.detail for r in check_egress_posture(settings)}
        assert rows["egress: analyst_cloud"].startswith(state)
        assert rows["egress: rag_gateway"].startswith(state)


# The doctor text once stood between the closed cloud route and its reason, so the
# reason read as the reason of the doctor rule.
def test_the_reason_for_no_cloud_route_comes_before_the_doctor_rule() -> None:
    text = _text("docs/SAFETY_MODEL.md")
    order = [
        text.index(part)
        for part in (
            "`setup.sh` offers no cloud route in this release.",
            "The installer offers no cloud route because of the record of the redaction.",
            "An operator can point soc-ai at a cloud provider by hand.",
            "The doctor checks an address that an operator sets by hand.",
        )
    ]
    assert order == sorted(order)


# R-06: paths that the egress table lacked.
def test_the_egress_table_lists_the_quality_eval_and_the_install_refresh() -> None:
    text = _text("docs/SAFETY_MODEL.md")
    assert "| Quality eval |" in text
    for name in ("eval_nightly_enabled", "CLAUDE_ORACLE_MODEL", "logs-synth-*"):
        assert name in text
    assert "`./setup.sh --auto` runs it with no question" in text
    assert "ORACLE_TOOLS_ENABLED" in text
    security = _text(".github/SECURITY.md")
    assert "the feed refresh of the install" in security
    assert "No egress path is on by default" not in security


# R-07: the table named the wrong host for the CVE lookup.
def test_the_egress_table_names_the_hosts_the_lookups_call() -> None:
    text = _text("docs/SAFETY_MODEL.md")
    assert "CIRCL" not in text
    assert "CIRCL" not in _text("docs/AGENT_TOOLS.md")
    for url in (
        cvedb._CVE_URL,
        shodan_host._HOST_URL,
        greynoise._GREYNOISE_COMMUNITY_URL,
        shodan_internetdb._BASE_URL,
    ):
        host = re.match(r"https://([^/]+)", url)
        assert host is not None
        assert f"`{host.group(1)}`" in text, host.group(1)


# R-08: console strings that stated more than the check does.
def test_the_web_search_row_states_what_the_check_refuses(settings_kratos: Settings) -> None:
    row = next(r for r in _egress_destinations(settings_kratos) if r["id"] == "web_search")
    # Finding P7 of review 3: a learned user name no longer passes, and the row
    # still names what passes.
    assert "user name that the agent learned" in row["detail"]
    assert "A public name of the alert stays." in row["detail"]
    # Final review, gates 3: the guard leaves such a name out of the removal.
    short = "short host name that only a DNS query or a text names stays"
    assert short in row["detail"]
    assert short in " ".join(_text("docs/SAFETY_MODEL.md").split())
    by_query, by_field = (EgressGuard(extra_hosts=(), extra_suffixes=()) for _ in range(2))
    by_query.sanitize_obj({"dns": {"query": {"name": "payrollsrv.internal"}}})
    by_field.sanitize_obj({"host": {"name": "payrollsrv"}})
    assert ("HOST", "payrollsrv") not in by_query.known_names()
    assert ("HOST", "payrollsrv") in by_field.known_names()
    assert "A name that no rule and no tool result named passes." in row["detail"]
    assert "A user name passes." not in row["detail"]
    assert "restores each label" not in row["detail"]
    assert "refuses internal identifiers" not in f"{row['detail']} {row['redaction']}"
    assert "privacy-guarded" not in _text("docs/AGENT_TOOLS.md")


# Finding P7 of review 3: each text states the removal and the refusal before DNS.
@pytest.mark.parametrize("path", ["docs/SAFETY_MODEL.md", "docs/AGENT_TOOLS.md"])
def test_each_text_states_the_rules_of_the_web_tools(path: str) -> None:
    text = " ".join(_text(path).split())
    assert "A user name passes." not in text
    assert "before any DNS query" in text
    assert "with the cloud redaction on and off" in text or (
        "with `ANALYST_CLOUD_REDACTION` on and off" in text
    )


# Finding P16b of review 3: each text states the credential marker.
@pytest.mark.parametrize("path", ["docs/SAFETY_MODEL.md", ".github/SECURITY.md"])
def test_each_text_states_the_removal_of_credentials(path: str) -> None:
    text = " ".join(_text(path).split())
    assert "credential of captured traffic" in text


def test_the_runbook_row_states_the_redaction_when_it_is_on(settings_kratos: Settings) -> None:
    on = settings_kratos.model_copy(update={"analyst_cloud_redaction": True})
    row = next(r for r in _egress_destinations(on) if r["id"] == "rag_gateway")
    assert row["redaction"].startswith("pseudonymized")
    off = next(r for r in _egress_destinations(settings_kratos) if r["id"] == "rag_gateway")
    assert off["redaction"].startswith("none")


# R-10: the docs home page counted two exceptions for three writes, called the
# inherited acknowledge bounded, and named two paths to a cloud model. The
# home page of the brand kit names no gateway path, so it cannot undercount
# them. The table of SAFETY_MODEL.md names each one, and the next test pins it.
def test_the_docs_home_page_counts_three_writes() -> None:
    text = _text("docs/index.md")
    assert "with two exceptions" not in text
    assert "Two writes can happen" not in text
    assert "Three writes can happen without a click" in text
    assert "bounded and audited" not in text
    assert "Two paths can reach a cloud model API" not in text


def _safety_table_rows() -> dict[str, str]:
    """The first cell and the destination cell of each row of the table of
    unattended writes and egress in SAFETY_MODEL.md."""
    rows: dict[str, str] = {}
    for line in (_ROOT / "docs" / "SAFETY_MODEL.md").read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and len(cells) == 5:
            rows[cells[0]] = cells[1]
    return rows


def _safety_table_line(path: str) -> str:
    """The whole row of one path in the same table."""
    lines = (_ROOT / "docs" / "SAFETY_MODEL.md").read_text(encoding="utf-8").splitlines()
    return next(line for line in lines if line.startswith(f"| {path} |"))


# The paths on which the model gateway gets data: the analyst model, the
# Oracle, the grade of the quality eval and the runbook retrieval models.
def test_the_safety_table_names_each_gateway_path() -> None:
    rows = _safety_table_rows()
    for path in ("Analyst model", "Oracle", "Quality eval", "Runbook retrieval"):
        assert path in rows, path
        assert "gateway" in rows[path].lower(), (path, rows[path])


# R-10: no setting caps the inherited acknowledge of one sweep.
# auto_triage_max_targets caps the investigation targets of a sweep, and the
# inherited clusters are not targets.
def test_the_safety_page_states_that_no_setting_caps_the_inherited_acknowledge() -> None:
    text = _text("docs/SAFETY_MODEL.md")
    section = text[text.index("### Inherited acknowledge") :]
    section = section[: section.index("The inherited acknowledge checks these conditions")]
    assert (
        "No setting caps the count of alerts that one sweep acknowledges by inheritance." in section
    )


# R-05 and D9: the limit of one guard for each chat turn.
def test_the_safety_page_states_the_earlier_answers_of_a_chat() -> None:
    assert "**Earlier answers of a chat.**" in _text("docs/SAFETY_MODEL.md")


# R-04: the redaction claim names the list as fixed in each text. The
# quickstart and setup.sh described the redaction of the cloud route. This
# release offers no cloud route in setup.sh, so neither text describes the
# redaction now (test_no_install_text_describes_the_redaction_of_a_removed_route).
@pytest.mark.parametrize("path", ["docs/SAFETY_MODEL.md", ".env.example"])
def test_each_text_states_that_the_field_list_is_fixed(path: str) -> None:
    text = _text(path).replace("# ", "").replace('" echo "', " ")
    assert "user and host names in alert fields" not in text
    assert "does not know" in text, path


@pytest.mark.parametrize("path", ["docs/quickstart.md", "setup.sh"])
def test_no_install_text_describes_the_redaction_of_a_removed_route(path: str) -> None:
    text = _text(path)
    for claim in ("Redacted egress replaces", "redacted egress", "Cloud egress disclosure"):
        assert claim not in text, (path, claim)
    assert "offers no cloud route" in text, path


def _env_example() -> str:
    """The text of .env.example with the comment marks removed."""
    lines = (_ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    return " ".join(" ".join(line.removeprefix("#") for line in lines).split())


# R28 of the final review: a bare name in free text that no rule finds leaves in
# clear, so no text can say that soc-ai sanitizes everything for the Oracle.
def test_no_text_promises_a_complete_oracle_redaction() -> None:
    env, guide = _env_example(), _text("docs/WEBUI_GUIDE.md")
    contributing = _text("CONTRIBUTING.md")
    assert "A name that no rule finds leaves as it is." in env
    for text in (env, guide, contributing):
        assert "sanitizes everything" not in text.lower()
        assert "replaces the internal identifiers that its rules find before it sends" in text


def test_the_oracle_pass_leaves_a_bare_name_in_free_text() -> None:
    """The code behind the claim: the rules find the address and not the two names."""
    from soc_ai.oracle.sanitize import Mapping, sanitize, unsafe_residue

    sent = sanitize("pfeifer uses the server marigold at 10.0.0.5", Mapping())
    assert sent == "pfeifer uses the server marigold at IP_01"
    assert unsafe_residue(sent) == []


# R29 of the final review: an eval command sends the redacted case of a real
# alert to the Oracle model with ORACLE_ENABLED off, and no text named the path.
def test_the_safety_table_names_the_eval_commands() -> None:
    rows = _safety_table_rows()
    assert "`CLAUDE_ORACLE_MODEL`" in rows["Eval commands"]
    text = _text("docs/SAFETY_MODEL.md")
    for part in (
        "`soc-ai validate`, `soc-ai validate-batch` and `soc-ai eval-nightly --graded` send",
        "The commands send this data with `ORACLE_ENABLED` off too.",
        "`--local` of `validate-batch` skips the grade and the data of the report step.",
    ):
        assert part in text, part


def test_the_env_example_limits_the_oracle_switch_to_investigations() -> None:
    env = _env_example()
    assert "Leave it off, and no case goes to the Oracle model" not in env
    assert "With the switch off, no investigation sends a case to the Oracle model." in env
    assert "`soc-ai validate-batch` without `--local`" in env


async def test_the_grade_of_an_eval_command_does_not_read_the_oracle_switch(
    settings_kratos: Settings, tmp_path: Path
) -> None:
    """The code behind the claim: the grade calls the model with the switch off."""
    from soc_ai.eval.harness import _grade_with_oracle
    from soc_ai.eval.oracle_client import OracleResponse
    from soc_ai.oracle.sanitize import Mapping

    settings = settings_kratos.model_copy(
        update={"oracle_enabled": False, "litellm_api_key": SecretStr("test-value")}
    )
    calls: list[str] = []

    def caller(**kwargs: Any) -> OracleResponse:
        calls.append(kwargs["model"])
        return OracleResponse(text="", model="m", usage={}, elapsed_ms=0)

    await _grade_with_oracle(
        alert_id="alert-1",
        settings=settings,
        out_dir=tmp_path,
        oracle_caller=caller,
        expected_verdict=None,
        sanitized_events=[],
        sanitized_report=None,
        mapping=Mapping(),
    )
    assert calls == [settings.claude_oracle_model]


# R30 of the final review: the embeddings tier sends the runbooks to the gateway
# (soc_ai/rag/runbook_embeddings.py, embed_texts and rerank_scores).
def test_the_console_guide_states_the_egress_of_the_runbook_search() -> None:
    text = _text("docs/WEBUI_GUIDE.md")
    assert "Everything stays on the soc-ai host" not in text
    assert "The default ranking runs on the soc-ai host." in text
    assert (
        "sends the runbook text and each search query to the embeddings model on the gateway."
        in text
    )


def test_the_tool_guide_states_the_egress_of_the_runbook_search() -> None:
    text = _text("docs/AGENT_TOOLS.md")
    row = text[text.index("| `lookup_runbook` |") :]
    row = row[: row.index("| `enrich_ip` |")]
    assert "nothing leaves the network" not in row
    assert "With that tier on, soc-ai sends the runbook text and each search query" in row


# R31 of the final review: no control keeps the data on the network when the
# gateway routes the analyst model to a cloud provider.
def test_the_security_page_gives_the_privacy_claim_its_condition() -> None:
    text = _text("docs/project/security.md")
    assert "on the premises" not in text
    assert (
        "With a local model and the default settings, the alert data stays on the network of "
        "the operator." in text
    )


# R32 of the final review: single sentences that stated more than the code does.
def test_the_single_sentences_on_egress_hold_their_condition() -> None:
    architecture = _text("docs/ARCHITECTURE.md")
    assert "covers that second case" not in architecture
    assert "applies to that second case. The setting is off by default." in architecture
    assert "no alert data leaves the network." in _text("docs/ROADMAP.md")
    assert "The installer now offers no cloud route." in _text("docs/project/changelog.md")
    blog = _text("docs/blog/2026-07-getting-an-llm-to-show-its-work.md")
    assert "the guard in this picture covers the Oracle path only" in blog
    assert "covers the whole pipeline" not in blog
    assert "By default nothing leaves your network" not in blog
    assert (
        "The egress guard covers the Oracle path. With a local model and the default settings, "
        "no alert data leaves your network." in blog
    )
    assert "Each demo, the hosted one and the local one, logs the socket peer" in _text(
        "CHANGELOG.md"
    )


# R33 of the final review: paths and writes that the table lacked.
def test_the_safety_table_names_the_mcp_client_and_the_certificate_order() -> None:
    rows = _safety_table_rows()
    assert "MCP client" in rows["MCP client"]
    assert "Let's Encrypt" in rows["Public certificate order"]
    text = _text("docs/SAFETY_MODEL.md")
    for part in (
        "The Oracle retry queue also starts an investigation again",
        "the index template `soc-ai-audit-template` and the monthly index",
        "on each read or change of a campaign that rebuilds the campaigns",
    ):
        assert part in text, part


def test_the_oracle_row_names_the_setting_of_the_retry_queue() -> None:
    """Only start_config_sweep reads the queue, and only the schedule calls it."""
    row = _safety_table_line("Oracle")
    assert "Each scheduled sweep of auto-triage reads the queue." in row
    assert "`auto_triage_schedule_enabled`, off." in row
    assert Settings.model_fields["auto_triage_schedule_enabled"].default is False


# The text above the table says that a setting in capitals is an .env name.
def test_the_certificate_row_names_the_env_settings() -> None:
    row = _safety_table_line("Public certificate order")
    for key in ("SOC_AI_DOMAIN", "SOC_AI_CADDY_TLS"):
        assert f"`{key}`" in row, key
        assert f"# {key}=" in (_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "`HTTPS_DOMAIN` and `HTTPS_CA` are keys of `setup.conf`." in row
    script = (_ROOT / "scripts" / "tls-proxy.sh").read_text(encoding="utf-8")
    assert 'auto)     tls_value="" ;;' in script


def test_the_defaults_behind_the_new_rows() -> None:
    setup = (_ROOT / "setup.sh").read_text(encoding="utf-8")
    assert 'internal (Caddy CA)" "${_ca_default:-internal}"' in setup
    assert "0) src=auto ;;" in (_ROOT / "scripts" / "tls-proxy.sh").read_text(encoding="utf-8")
    assert Settings.model_fields["audit_index_alias"].default == "soc-ai-audit"


# R34 of the final review: three statements that the code contradicts.
def test_the_safety_page_states_the_one_write_of_a_chat_tool() -> None:
    text = _text("docs/SAFETY_MODEL.md")
    assert "No chat tool writes a record" not in text
    assert "A chat tool writes no record to the soc-ai store except the proposal row." in text


@pytest.mark.parametrize("form", ["0011.2233.4455", "10-0-0-5", "10%2e0%2e0%2e5"])
def test_the_safety_page_lists_each_address_form_that_leaves_in_clear(form: str) -> None:
    from soc_ai.agent.egress_guard import EgressGuard

    text = _text("docs/SAFETY_MODEL.md")
    clear = text[text.index("the items below still leave the network in clear") :]
    clear = clear[: clear.index("The doctor checks an address")]
    guard = EgressGuard(extra_hosts=(), extra_suffixes=())
    # When the guard replaces the form, delete its line from the page and from here.
    assert guard.sanitize_text(f"seen at {form} today") == f"seen at {form} today"
    assert f"`{form}`" in clear


@pytest.mark.parametrize("url", ["http://0x0a000004:4000", "http://167772164:4000"])
def test_the_url_type_reads_a_numeric_gateway_as_its_address(
    settings_kratos: Settings, url: str
) -> None:
    fields = settings_kratos.model_dump() | {"litellm_base_url": url}
    settings = Settings.model_validate(fields)
    assert gateway_host(settings) == "10.0.0.4"
    assert gateway_is_local(settings) is True


@pytest.mark.parametrize("path", ["docs/SAFETY_MODEL.md", "CHANGELOG.md"])
def test_each_text_states_how_the_app_reads_a_numeric_gateway(path: str) -> None:
    text = _text(path)
    assert "soc-ai reads a numeric host as its IPv4 address." in text
    assert "`setup.sh` takes each numeric host as outside the network." in text
