"""The statements of the brand kit against the code (2026-12-22).

The brand kit brings the README, the docs home page, a brand page and a hero
template. The kit decides the wording. A check of each statement of kit V2
against the code found some false or partly true. Each test pins one statement
of the kit or one correction.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_KIT_TEXTS = [
    "README.md",
    "docs/index.md",
    "mkdocs.yml",
    "docs/project/brand.md",
    "docs/overrides/home.html",
    "docs/overrides/main.html",
]


def _text(path: str) -> str:
    return " ".join((_ROOT / path).read_text(encoding="utf-8").split())


# A gateway that the operator runs can route the model calls to a cloud
# provider by hand, so the model does not always run on hardware that the
# operator hosts.
_HOSTED_ONLY = re.compile(r"runs where you host it|you host the model", re.IGNORECASE)


@pytest.mark.parametrize("path", _KIT_TEXTS)
def test_no_kit_text_states_that_the_operator_hosts_the_model(path: str) -> None:
    hits = [m.group(0) for m in _HOSTED_ONLY.finditer(_text(path))]
    assert hits == [], f"{path} states {hits}"


def test_the_hosted_only_check_finds_the_old_forms() -> None:
    """Negative control: the check finds both forms of the kit."""
    assert _HOSTED_ONLY.search("The language model runs where you host it.")
    assert _HOSTED_ONLY.search("You host the model, and its tools can only read.")
    assert not _HOSTED_ONLY.search("The model runs where you choose.")


# The redaction is opt-in in the code (analyst_cloud_redaction=False). This
# release of setup.sh offers no cloud route: three outside reviews found names
# and credentials that the redaction leaves in clear (docs/SAFETY_MODEL.md,
# Cloud route of the installer). The front pages state that, and that a gateway
# that routes the model calls to a cloud provider sends the alert data there.
@pytest.mark.parametrize(
    ("path", "installer"),
    [
        (
            "README.md",
            "`setup.sh` offers no cloud route in this release, and it turns on no redaction.",
        ),
        (
            "docs/index.md",
            "The installer offers no cloud route in this release, and it turns on no redaction.",
        ),
    ],
)
def test_the_cloud_sentence_states_that_the_installer_offers_no_cloud_route(
    path: str, installer: str
) -> None:
    text = _text(path)
    assert installer in text
    # Final review F3: setup.sh asks for an address. It sets up no gateway.
    assert "sets up a gateway" not in text
    assert (
        "A gateway that sends the model calls to a cloud provider "
        "sends the alert data to that provider." in text
    )
    assert "SAFETY_MODEL.md#egress-redaction-for-a-cloud-model) states why" in text
    # The sentences of the kit on the removed route.
    assert "With a cloud API key" not in text
    assert "With an API key" not in text
    assert "turns on redaction for that route" not in text
    assert "or at a provider with an API key" not in text


def test_the_readme_states_that_the_redaction_leaves_data_in_clear() -> None:
    text = _text("README.md")
    assert "what still leaves in clear with the redaction on" in text
    assert "Test the redaction on your own data before you rely on it." in text


# The roadmap describes the installer of release 1.2.9, which had a cloud route.
def test_the_roadmap_states_that_the_installer_offers_no_cloud_route_now() -> None:
    text = _text("docs/ROADMAP.md")
    assert "A cloud key gets redacted egress" not in text
    assert "The installer now offers no cloud route." in text


def test_the_brand_page_states_the_question_of_the_installer() -> None:
    text = _text("docs/project/brand.md")
    assert "The installer asks for the address of a gateway that you run." in text
    assert "The installer also offers a provider" not in text
    assert "Do not write that the model always runs on your hardware." in text


# The local route keeps the data on the network only with the egress settings
# at their defaults (SAFETY_MODEL.md, Unattended writes and egress).
@pytest.mark.parametrize(
    ("path", "condition"),
    [
        ("README.md", "With a local model and the default settings"),
        ("docs/index.md", "On your own hardware and with the default settings"),
    ],
)
def test_the_local_sentence_names_the_default_settings(path: str, condition: str) -> None:
    text = _text(path)
    assert f"{condition}, the alert data stays on your network." in text
    assert "With a local model, the alert data stays" not in text
    assert "On your own hardware, the alert data stays" not in text


# Five kinds of write run with no press: two acknowledges, the case comment of
# a campaign, the audit records and the synthetic alerts of the nightly check.
@pytest.mark.parametrize(
    ("path", "records"),
    [
        (
            "README.md",
            "**soc-ai also keeps its own records in the grid.** It writes its audit log there. "
            "The nightly quality check writes a few test documents and removes them, "
            "and it is off by default.",
        ),
        (
            "docs/index.md",
            "soc-ai also writes its own audit records to the grid. The nightly quality check, "
            "off by default, writes a few test documents there and removes them.",
        ),
    ],
)
def test_the_front_page_names_the_audit_records_and_the_nightly_check(
    path: str, records: str
) -> None:
    assert records in _text(path)


# The kit names the case comment of a campaign first, before the acknowledges.
# The safety model holds the exact trigger and states that it has no setting.
@pytest.mark.parametrize("path", ["README.md", "docs/index.md"])
def test_the_front_page_names_the_case_comment_and_the_acknowledges(path: str) -> None:
    text = _text(path)
    comment = "soc-ai comments on a campaign case that you opened, when that campaign grows."
    acknowledges = "acknowledges a confident false positive, and the similar alerts that share its"
    assert comment in text
    assert text.index(comment) < text.index("If you turn on automatic acknowledge, ")
    assert acknowledges in text


def test_the_safety_model_states_that_no_setting_stops_the_case_comment() -> None:
    row = next(
        line
        for line in (_ROOT / "docs/SAFETY_MODEL.md").read_text(encoding="utf-8").splitlines()
        if line.startswith("| Case comment of a campaign |")
    )
    assert "One comment on the case for each higher stage and each new party" in row
    assert "No setting." in row


# The synthetic alerts of the nightly check get no audit record, so the claim
# names the writes that the audit log holds: each write to an alert or a case
# goes through execute_write_tool with the audit logger of the app.
@pytest.mark.parametrize(
    ("path", "claim"),
    [
        ("README.md", "Each write to an alert or a case is audited"),
        ("docs/index.md", "Each write to an alert or a case goes into the audit log."),
    ],
)
def test_the_audit_claim_names_the_alert_and_case_writes(path: str, claim: str) -> None:
    text = _text(path)
    assert claim in text
    assert "Each write is audited" not in text


def test_the_brand_page_counts_the_writes_and_links_the_table() -> None:
    text = _text("docs/project/brand.md")
    assert "in two cases without a click" not in text
    assert "soc-ai itself can write to an alert or a case in three cases without a click." in text
    assert "The [safety model](../SAFETY_MODEL.md) describes them." in text
    # The optional network model fits a clustering model on the soc-ai host.
    assert "It does not train a model on your data." not in text
    assert "It does not train the language model on your data." in text
    assert "`estate_model_enabled`, fits a small statistical model each day." in text


# The schedule triages the untriaged backlog at high severity and up, and
# setup.sh writes it on unless the operator answers no. The README install
# path is ./setup.sh, so the default cell states that path first.
@pytest.mark.parametrize("path", ["README.md", "docs/index.md"])
def test_the_table_states_what_the_schedule_triages(path: str) -> None:
    text = _text(path)
    assert "| Scheduled triage of new alerts, high severity and up | Ready |" in text
    assert "Scheduled triage of new alerts |" not in text
    assert "The installer asks, and suggests yes. Off in a manual install" in text
    assert "Off. Set `auto_triage_schedule_enabled`" not in text


def test_the_installer_turns_the_schedule_on_by_default() -> None:
    """The facts behind the default cell: setup.sh answers yes by default, and
    the setting is off in a manual install."""
    from soc_ai.config import Settings

    setup = (_ROOT / "setup.sh").read_text(encoding="utf-8")
    assert re.search(r'yesno AUTO_TRIAGE ".*" "\$\{AUTO_TRIAGE:-y\}"', setup)
    assert 'echo "AUTO_TRIAGE_SCHEDULE_ENABLED=true"' in setup
    assert Settings.model_fields["auto_triage_schedule_enabled"].default is False


def test_the_readme_states_when_soc_ai_investigates() -> None:
    text = _text("README.md")
    assert "It investigates each alert and tells you what it found." not in text
    assert "It investigates your alerts and tells you what it found." in text
    assert "With one setting on, it learns what is normal for each machine" in text
    # The triage card describes one alert, and the schedule covers part of them.
    assert "For each alert, soc-ai pulls" not in text
    assert "soc-ai pulls the related events and checks the indicators" in text
    brand = _text("docs/project/brand.md")
    assert "investigates each alert" not in brand
    assert "soc-ai investigates the alerts on your Security Onion grid." in brand


# entity_profiles_enabled is off by default, so the site description and the
# front matter of the docs home page state learning as an option.
@pytest.mark.parametrize("path", ["mkdocs.yml", "docs/index.md"])
def test_the_site_description_states_learning_as_an_option(path: str) -> None:
    text = _text(path)
    assert "learns what is normal for each machine and hunts" not in text
    assert "soc-ai investigates your alerts and hunts for attacks that raised no alert." in text
    assert "With one setting on, it learns what is normal for each machine." in text
    assert "You choose the model." in text


def test_the_brand_page_states_learning_as_an_option() -> None:
    text = _text("docs/project/brand.md")
    assert "With one setting on, it learns what is normal for each machine and hunts" in text


# The agent needs a model that calls tools (docs/LESSER_MODELS.md).
def test_the_model_question_states_that_the_model_calls_tools() -> None:
    text = _text("docs/index.md")
    assert (
        "any OpenAI-compatible endpoint, such as LiteLLM, vLLM or Ollama, "
        "if the model can call tools." in text
    )


# The hard evidence gate exempts a dispositive template that agrees with the
# verdict and cites its grounds (docs/ARCHITECTURE.md).
@pytest.mark.parametrize("path", ["README.md", "docs/index.md"])
def test_the_evidence_claim_states_the_exception_of_a_fixed_rule(path: str) -> None:
    assert (
        "A verdict with no retrieved evidence becomes `needs_more_info`, "
        "unless a fixed rule marks the alert as routine traffic." in _text(path)
    )
    assert "no dispositive template that cites the grounds of the template" in _text(
        "docs/ARCHITECTURE.md"
    )


# HuntChatIn has an objective and a range, and the hunt form has no host field.
def test_the_docs_home_page_has_no_host_picker() -> None:
    text = _text("docs/index.md")
    assert "pick the hosts" not in text
    assert "type an objective in plain English and pick the time range" in text


# Every profile analytic reads blind while entity_profiles_enabled is off, so
# the shadow week starts with the setting on. The default stays off.
def test_the_shadow_week_starts_with_the_baselines_on() -> None:
    text = (_ROOT / "docs/HUNTING.md").read_text(encoding="utf-8")
    section = text[text.index("## The shadow week") : text.index("## Automatic status changes")]
    steps = re.findall(r"^(\d+)\. \*\*(.+?)\*\*", section, re.MULTILINE)
    assert steps[0] == ("1", "Turn on the baselines.")
    assert [int(n) for n, _ in steps] == list(range(1, len(steps) + 1))
    assert "`entity_profiles_enabled` on before the shadow week starts" in section
    assert steps[-1][1] == "Turn the loop on last."


def test_the_baselines_stay_off_by_default() -> None:
    from soc_ai.config import Settings

    assert Settings.model_fields["entity_profiles_enabled"].default is False


# The palette names the red of a confirmed threat, and the console draws it.
def test_the_brand_red_is_the_red_of_the_console() -> None:
    css = (_ROOT / "frontend/src/index.css").read_text(encoding="utf-8")
    assert "--verdict-tp: 240 68 56; /* #f04438 */" in css
    brand = (_ROOT / "docs/project/brand.md").read_text(encoding="utf-8")
    assert "| Red | `#f04438` | `#cf222e` | A confirmed threat |" in brand
    # The sources of the brand pictures hold the same two reds.
    tokens = (_ROOT / "docs/img/brand/source/tokens.css").read_text(encoding="utf-8")
    assert re.search(r"^\.dark\{[^}]*--rd:#f04438;", tokens, re.MULTILINE)
    assert re.search(r"^\.light\{[^}]*--rd:#cf222e;", tokens, re.MULTILINE)


# A hunt investigates a threat finding only when the finding names an entity
# and no campaign holds it, and at most hunt_findings_investigate_max of them
# (docs/HUNTING.md). The kit diagram said "Each threat finding". The entity can
# also be an address, a user or a domain. The box has room for the short form,
# and it does not say that a machine is the only case.
def test_the_diagram_does_not_promise_an_investigation_of_each_finding() -> None:
    from soc_ai.config import Settings

    text = (_ROOT / "docs/img/brand/source/how-it-works.html").read_text(encoding="utf-8")
    assert "Each threat finding" not in text
    assert "<p>Threat findings that name a machine, on their own evidence.</p>" in text
    assert Settings.model_fields["hunt_findings_investigate_max"].default > 0


# The owner set the status to beta on 2026-12-21. The badge of the README is the
# one of the kit: the current release, in green. The table "What is ready, and
# what is early" keeps the words of the kit, "Ready" and "Early".
def test_the_classifier_states_beta() -> None:
    import tomllib

    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    status = [c for c in project["classifiers"] if c.startswith("Development Status")]
    assert status == ["Development Status :: 4 - Beta"]


@pytest.mark.parametrize("path", ["README.md", "docs/index.md"])
def test_the_front_page_states_beta_above_the_table(path: str) -> None:
    text = (_ROOT / path).read_text(encoding="utf-8")
    section = text[text.index("## What is ready, and what is early") :]
    assert section[: section.index("| Part |")].count("soc-ai is in beta.") == 1


def test_the_readme_badge_states_the_release() -> None:
    text = (_ROOT / "README.md").read_text(encoding="utf-8")
    badge = re.search(
        r'docs/releases/([\d.]+)\.md"><img src="https://img\.shields\.io/badge/'
        r'status-([\d.]+)-3fb950\?[^"]*" alt="Current release ([\d.]+)"',
        text,
    )
    assert badge is not None
    assert len(set(badge.groups())) == 1


_EARLY_PARTS = (
    "Baselines for each machine",
    "Hunts that start from a lead",
    "Written detections, such as Kerberoasting",
    "Campaigns",
)


@pytest.mark.parametrize("path", ["README.md", "docs/index.md"])
def test_the_table_keeps_the_words_of_the_kit(path: str) -> None:
    text = (_ROOT / path).read_text(encoding="utf-8")
    rows = {
        cells[0]: cells[1]
        for line in text.splitlines()
        if line.startswith("| ") and (cells := [c.strip() for c in line.strip("|").split("|")])
    }
    for part in _EARLY_PARTS:
        assert rows[part].startswith("Early."), (path, part, rows[part])
    ready = [part for part, state in rows.items() if state.startswith("Ready")]
    assert len(ready) == 3, (path, ready)


# The commit hook check-added-large-files refuses a file above --maxkb. Each
# picture of kit V2 is under the limit.
def _max_kb() -> int:
    config = (_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    found = re.search(r"--maxkb=(\d+)", config)
    assert found is not None
    return int(found.group(1))


@pytest.mark.parametrize(
    "path",
    sorted(str(p.relative_to(_ROOT)) for p in (_ROOT / "docs/img").rglob("*.png")),
)
def test_each_doc_picture_fits_the_size_limit_of_the_commit_hook(path: str) -> None:
    assert (_ROOT / path).stat().st_size <= _max_kb() * 1024, path


# OFL clause 2 asks for the copyright notice with each copy. The kit ships
# IBM Plex Sans and IBM Plex Mono.
def test_the_font_license_names_both_families() -> None:
    text = (_ROOT / "docs/assets/fonts/OFL.txt").read_text(encoding="utf-8")
    fonts = sorted(p.name for p in (_ROOT / "docs/assets/fonts").glob("*.woff2"))
    assert any(name.startswith("ibm-plex-sans-") for name in fonts)
    assert any(name.startswith("ibm-plex-mono-") for name in fonts)
    assert "Copyright 2019 IBM Corp. All rights reserved. IBMPlexSans" in text
    assert "Copyright 2017 IBM Corp. All rights reserved. IBMPlexMono" in text
    assert "SIL Open Font License, Version 1.1" in text


# Material gives each header cell a minimum width of 5rem, so a table of four
# columns was wider than a phone screen of 390 px and its last column was cut.
def test_the_phone_rule_lets_a_table_fit() -> None:
    css = (_ROOT / "docs/assets/brand.css").read_text(encoding="utf-8")
    phone = css[css.index("@media screen and (max-width: 44.9375em)") :]
    phone = phone[: phone.index("\n}\n")]
    assert ".md-typeset table:not([class]) th { min-width: 0; }" in phone
    assert ".md-typeset table:not([class]) td { overflow-wrap: break-word; }" in phone
    assert ":has(th:nth-child(5)) :is(th, td) { overflow-wrap: anywhere; }" in phone
