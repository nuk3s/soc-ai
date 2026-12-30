"""Docs-vs-code accuracy gate (review Tier-0 rec #2).

The 2026-07-03 full review found user-facing doc claims that had silently gone
stale. This module is a lightweight regression gate that fails when the
highest-drift surfaces diverge from the code:

1. ``docs/AGENT_TOOLS.md`` "Read tools" table  ==  the read tools actually
   registered on the agents (orchestrator / hunt / chat ``t_*`` functions,
   plus the ``@tool`` registry).
2. Every audit-event kind emitted in code is a member of the ``AuditKind``
   Literal in ``soc_ai/audit/schemas.py`` — a kind that is emitted but not
   declared fails ``AuditEvent`` validation at runtime and is *silently
   dropped* from the audit trail (the exact ``auto_ack`` bug class this
   review found; see the comment above ``"auto_ack"`` in schemas.py).
3. ``docs/AGENT_TOOLS.md`` "Proposal tools" table  ==  the ``propose_*`` tools
   registered on the chat agents. These are the third capability class, and
   the one a reader is most likely to mis-model: they are neither read tools
   (they change what the UI offers) nor write tools (they touch nothing
   upstream). A proposal tool that ships undocumented leaves the doc claiming
   a "complete capability surface" that omits the only way the agent can put a
   verdict or a hunt in front of an analyst.

Hermetic by design: parses the doc + source files with regex relative to the
repo root and imports only ``soc_ai`` modules already imported elsewhere in
the suite. No network, no app startup, no new dependencies.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from pathlib import Path
from typing import get_args

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
AGENT_TOOLS_DOC = REPO_ROOT / "docs" / "AGENT_TOOLS.md"

# The modules that register tools on a pydantic-ai agent as `t_*` functions.
# Since the toolset unification every read tool is defined once in
# soc_ai/agent/toolset.py; the three agent modules are kept in the scan so a
# future inline registration is still caught. A new agent module that
# registers tools must be added here (the sanity test below keeps the scan
# honest).
AGENT_TOOL_SOURCES = (
    REPO_ROOT / "soc_ai" / "agent" / "toolset.py",
    REPO_ROOT / "soc_ai" / "agent" / "orchestrator.py",
    REPO_ROOT / "soc_ai" / "agent" / "hunt.py",
    REPO_ROOT / "soc_ai" / "agent" / "chat_agent.py",
)

# ---------------------------------------------------------------------------
# Gate 1 — AGENT_TOOLS.md read-tools table == registered read-tool surface
# ---------------------------------------------------------------------------

# Doc display name -> registered function name. `query_events` is the
# analyst-facing/MCP name (soc_ai/mcp_server/server.py registers the MCP tool
# as `query_events`); the agent-registered function is `query_events_oql`
# (soc_ai/tools/query_events.py, exposed to agents as `t_query_events_oql`).
DOC_NAME_ALIASES: dict[str, str] = {"query_events": "query_events_oql"}

# Registered in the @tool registry but deliberately NOT in the read-tools
# table: the doc's "Not a callable tool" note explains that get_alert_context
# runs deterministically in prefetch and is never handed to the agent. The
# test below asserts the note is still present so this skip stays honest.
REGISTERED_BUT_NOT_AGENT_CALLABLE = {"get_alert_context"}


def _read_tools_section() -> str:
    text = AGENT_TOOLS_DOC.read_text(encoding="utf-8")
    assert "## Read tools" in text, f"'## Read tools' heading missing from {AGENT_TOOLS_DOC}"
    section = text.split("## Read tools", 1)[1]
    # Section ends at the next H2 heading.
    return re.split(r"\n## ", section, maxsplit=1)[0]


def _documented_read_tools() -> set[str]:
    """Tool names from the first column of the read-tools markdown table.

    Cells look like ``` `query_events` ``` or ``` `get_pcap` / `t_get_pcap` ```;
    every backtick span that looks like an identifier counts. Names are
    normalized: the ``t_`` agent-registration prefix is stripped and the
    doc-name aliases applied, so both spellings map to the registered name.
    """
    names: set[str] = set()
    for line in _read_tools_section().splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = line.split("|")
        if len(cells) < 2:
            continue
        first_cell = cells[1]
        if set(first_cell.strip()) <= {"-", ":", " "} or first_cell.strip() == "Tool":
            continue  # header / separator row
        for span in re.findall(r"`([^`]+)`", first_cell):
            if re.fullmatch(r"[a-z][a-z0-9_]*", span):
                names.add(span)
    normalized = {n.removeprefix("t_") for n in names}
    return {DOC_NAME_ALIASES.get(n, n) for n in normalized}


def _agent_registered_read_tools() -> set[str]:
    """The read tools the agents can actually call.

    Union of (a) every ``async def t_<name>`` registered on the triage/hunt/
    chat agents (source scan — hermetic, catches conditionally-registered
    tools like t_get_pcap/t_web_search) and (b) every read-only ``@tool`` in
    the registry (catches a tool that is registered but not yet wired to an
    agent), minus the documented not-agent-callable skip set.
    """
    t_names: set[str] = set()
    for src in AGENT_TOOL_SOURCES:
        t_names |= set(re.findall(r"async def (t_[a-z0-9_]+)\(", src.read_text(encoding="utf-8")))
    surface = {n.removeprefix("t_") for n in t_names}

    # Importing the agents force-registers every @tool module (same trick as
    # tests/test_agent_tools.py), then the registry lists the read-only ones.
    import soc_ai.agent.chat_agent
    import soc_ai.agent.orchestrator  # noqa: F401
    from soc_ai.tools._registry import list_tools

    registry_read = {s.name for s in list_tools(only_read_only=True)}
    surface |= registry_read - REGISTERED_BUT_NOT_AGENT_CALLABLE
    return surface


def test_read_tools_doc_table_parses() -> None:
    """Parsing sanity: a doc reformat must fail loudly, not as an empty set."""
    documented = _documented_read_tools()
    assert len(documented) >= 15, (
        f"only parsed {sorted(documented)} from the '## Read tools' table in "
        f"{AGENT_TOOLS_DOC} — did the table format change? Update the parser "
        "in tests/test_docs_accuracy.py."
    )


def test_agent_tool_scan_parses() -> None:
    """Parsing sanity for the code side of the comparison."""
    surface = _agent_registered_read_tools()
    assert len(surface) >= 15, (
        f"only found {sorted(surface)} registered read tools — did tool "
        "registration move out of soc_ai/agent/{orchestrator,hunt,chat_agent}.py "
        "or the @tool registry? Update AGENT_TOOL_SOURCES in this test."
    )


def test_every_registered_read_tool_is_documented() -> None:
    """A newly added agent read tool MUST be added to docs/AGENT_TOOLS.md."""
    undocumented = _agent_registered_read_tools() - _documented_read_tools()
    assert not undocumented, (
        f"read tools registered in code but MISSING from the '## Read tools' "
        f"table in {AGENT_TOOLS_DOC}: {sorted(undocumented)}. Add a row for "
        "each (or, if one is intentionally not agent-callable, add it to "
        "REGISTERED_BUT_NOT_AGENT_CALLABLE in tests/test_docs_accuracy.py "
        "AND to the doc's 'Not a callable tool' note)."
    )


def test_every_documented_read_tool_exists() -> None:
    """A documented tool that no longer exists in code is stale-doc drift."""
    ghosts = _documented_read_tools() - _agent_registered_read_tools()
    assert not ghosts, (
        f"tools documented in the '## Read tools' table of {AGENT_TOOLS_DOC} "
        f"but NOT registered anywhere in code: {sorted(ghosts)}. Remove the "
        "stale row(s) or fix the tool name (aliases: DOC_NAME_ALIASES in "
        "tests/test_docs_accuracy.py)."
    )


def test_not_callable_note_still_documents_skip_set() -> None:
    """Keep REGISTERED_BUT_NOT_AGENT_CALLABLE honest: each skipped name must
    still be explicitly called out in the doc's 'Not a callable tool' note."""
    section = _read_tools_section()
    assert "Not a callable tool" in section, (
        f"the 'Not a callable tool' note disappeared from {AGENT_TOOLS_DOC}; "
        "REGISTERED_BUT_NOT_AGENT_CALLABLE in tests/test_docs_accuracy.py "
        "relies on it — re-add the note or empty the skip set."
    )
    for name in REGISTERED_BUT_NOT_AGENT_CALLABLE:
        assert name in section, (
            f"{name!r} is skipped by REGISTERED_BUT_NOT_AGENT_CALLABLE but no "
            f"longer mentioned in the read-tools section of {AGENT_TOOLS_DOC}."
        )


# ---------------------------------------------------------------------------
# Gate 3 — AGENT_TOOLS.md "Proposal tools" table == registered propose_* tools
# ---------------------------------------------------------------------------
#
# Proposal tools are registered inline in soc_ai/agent/chat_agent.py rather
# than in the shared toolset, because each one closes over the sink its caller
# passes; they carry no `t_` prefix, so Gate 1's scan cannot see them at all.
# They are also opt-in per surface (no sink -> tool absent from the schema),
# which is exactly why the doc has to name them: whether the agent in front of
# you can propose a verdict, a hunt, or neither is a product fact, not an
# implementation detail.

PROPOSAL_TOOL_SOURCE = REPO_ROOT / "soc_ai" / "agent" / "chat_agent.py"
PROPOSAL_SECTION_HEADING = "## Proposal tools"


def _proposal_section() -> str:
    text = AGENT_TOOLS_DOC.read_text(encoding="utf-8")
    assert PROPOSAL_SECTION_HEADING in text, (
        f"{PROPOSAL_SECTION_HEADING!r} heading missing from {AGENT_TOOLS_DOC} — "
        "the doc must carry a section for the propose_* tools registered in "
        f"{PROPOSAL_TOOL_SOURCE.name}."
    )
    section = text.split(PROPOSAL_SECTION_HEADING, 1)[1]
    return re.split(r"\n## ", section, maxsplit=1)[0]


def _documented_proposal_tools() -> set[str]:
    """Tool names from the first column of the proposal-tools markdown table."""
    names: set[str] = set()
    for line in _proposal_section().splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = line.split("|")
        if len(cells) < 2:
            continue
        first_cell = cells[1]
        if set(first_cell.strip()) <= {"-", ":", " "} or first_cell.strip() == "Tool":
            continue  # header / separator row
        names |= {
            span for span in re.findall(r"`([^`]+)`", first_cell) if span.startswith("propose_")
        }
    return names


def _registered_proposal_tools() -> set[str]:
    """Every ``propose_*`` tool the chat agent builder can register."""
    src = PROPOSAL_TOOL_SOURCE.read_text(encoding="utf-8")
    return set(re.findall(r"async def (propose_[a-z0-9_]+)\(", src))


def test_proposal_tool_scan_parses() -> None:
    """Parsing sanity: a rename or a move out of chat_agent.py must fail loudly
    here, not silently empty the comparison on both sides."""
    registered = _registered_proposal_tools()
    assert registered, (
        f"no `async def propose_*` found in {PROPOSAL_TOOL_SOURCE} — did proposal "
        "tools move to another module? Update PROPOSAL_TOOL_SOURCE in "
        "tests/test_docs_accuracy.py."
    )


def test_every_proposal_tool_is_documented() -> None:
    """A new propose_* tool MUST get a row in the doc's proposal-tools table."""
    undocumented = _registered_proposal_tools() - _documented_proposal_tools()
    assert not undocumented, (
        f"proposal tools registered in {PROPOSAL_TOOL_SOURCE.name} but MISSING "
        f"from the {PROPOSAL_SECTION_HEADING!r} table in {AGENT_TOOLS_DOC}: "
        f"{sorted(undocumented)}. Add a row saying which surface offers it and "
        "what the analyst has to confirm."
    )


def test_every_documented_proposal_tool_exists() -> None:
    """A documented proposal tool that no longer exists is stale-doc drift."""
    ghosts = _documented_proposal_tools() - _registered_proposal_tools()
    assert not ghosts, (
        f"proposal tools documented in {AGENT_TOOLS_DOC} but NOT registered in "
        f"{PROPOSAL_TOOL_SOURCE.name}: {sorted(ghosts)}. Remove the stale row(s)."
    )


# ---------------------------------------------------------------------------
# Gate 2 — every emitted audit-event kind is declared in AuditKind
# ---------------------------------------------------------------------------
#
# Emission scan scope (why these patterns / files):
#   * `_ev("<kind>"` and `emit_ev("<kind>"` in soc_ai/agent/orchestrator.py —
#     every such StepEvent is fed to `_audit()` -> `audit.log_kind()` ->
#     `AuditEvent(kind=...)`, where a kind outside AuditKind raises a
#     ValidationError that is caught and the event silently DROPPED from the
#     audit trail. soc_ai/api/hunt_runner.py also has an `_ev()` helper, but
#     its StepEvents (hunt_started/hunt_report/...) are SSE-only and never
#     written to the audit log, so it is deliberately out of scope — if hunts
#     ever start auditing, add the file here and the kinds to AuditKind.
#   * `.log_kind(<session>, "<kind>"` anywhere — direct audit writes
#     (e.g. soc_ai/tools/write_exec.py).
#   * `StepEvent(kind="<kind>"` anywhere — direct literal constructions.
#   * `record_event("<kind>"` anywhere — Prometheus metrics. Metric kinds are
#     plain counter labels (MetricsRecorder.record_event takes `kind: str`),
#     NOT audit events, so they may legitimately live outside AuditKind; they
#     get their own explicit allowlist so a NEW metric-only kind is a
#     conscious decision, not silent drift.

METRICS_ONLY_KINDS = {
    # Reliability counters emitted straight to Prometheus in orchestrator.py;
    # never written to the audit trail.
    "fallback_verdict",
    "zero_tool_verdict_blocked",
}

_AUDIT_EMISSION_PATTERNS = (
    # \w*_ev( matches both the `_ev(` helpers and `emit_ev(`; \s* spans the
    # newline in multi-line calls like `_ev(\n    "targeted_dispatch", ...`.
    (
        r'\w*_ev\(\s*"([a-z0-9_]+)"',
        (
            REPO_ROOT / "soc_ai" / "agent" / "orchestrator.py",
            # The swarm strategies build their events with the pipeline's
            # factory (``make_ev``), and the pipeline audits every one.
            *sorted((REPO_ROOT / "soc_ai" / "agent" / "swarm").glob("*.py")),
        ),
    ),
    (r'\.log_kind\(\s*[\w.\[\]]+,\s*"([a-z0-9_]+)"', None),  # None => all of soc_ai/
    (r'StepEvent\(\s*kind="([a-z0-9_]+)"', None),
)
_METRIC_EMISSION_PATTERN = r'record_event\(\s*"([a-z0-9_]+)"'


def _soc_ai_sources() -> list[Path]:
    return [p for p in (REPO_ROOT / "soc_ai").rglob("*.py") if "__pycache__" not in p.parts]


def _scan(pattern: str, files: list[Path] | tuple[Path, ...]) -> dict[str, list[str]]:
    """kind -> ['relative/path:line', ...] for every match of pattern."""
    found: dict[str, list[str]] = {}
    for path in files:
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(pattern, text):
            line = text.count("\n", 0, m.start()) + 1
            found.setdefault(m.group(1), []).append(f"{path.relative_to(REPO_ROOT)}:{line}")
    return found


def _emitted_audit_kinds() -> dict[str, list[str]]:
    all_sources = _soc_ai_sources()
    emitted: dict[str, list[str]] = {}
    for pattern, files in _AUDIT_EMISSION_PATTERNS:
        for kind, locs in _scan(pattern, files if files is not None else all_sources).items():
            emitted.setdefault(kind, []).extend(locs)
    return emitted


def _declared_audit_kinds() -> set[str]:
    from soc_ai.audit.schemas import AuditKind

    return set(get_args(AuditKind))


def test_audit_kind_scan_parses() -> None:
    """Parsing sanity: the emission scan must keep finding real emissions."""
    emitted = _emitted_audit_kinds()
    assert len(emitted) >= 10, (
        f"audit-emission scan only found kinds {sorted(emitted)} — did the "
        "_ev/log_kind emission helpers get renamed? Update the patterns in "
        "tests/test_docs_accuracy.py."
    )
    assert "session_start" in emitted and "triage_report" in emitted


def test_every_emitted_audit_kind_is_declared() -> None:
    """THE hard gate: emitted ⊆ AuditKind.

    A kind emitted here but absent from the AuditKind Literal makes
    AuditEvent validation raise inside `_audit`/`log_kind`; the exception is
    swallowed and the event never reaches the audit trail — the auto_ack bug
    class. Fix = add the kind to AuditKind in soc_ai/audit/schemas.py.
    """
    declared = _declared_audit_kinds()
    undeclared = {
        kind: locs for kind, locs in _emitted_audit_kinds().items() if kind not in declared
    }
    assert not undeclared, (
        "audit-event kinds emitted in code but MISSING from the AuditKind "
        "Literal in soc_ai/audit/schemas.py (these events fail AuditEvent "
        "validation and are silently dropped from the audit trail):\n"
        + "\n".join(
            f"  {kind!r} emitted at {', '.join(locs)}" for kind, locs in sorted(undeclared.items())
        )
    )


def test_metric_only_kinds_are_allowlisted() -> None:
    """A new `record_event("<kind>")` must be either a declared AuditKind or a
    consciously allowlisted metrics-only counter."""
    declared = _declared_audit_kinds() | METRICS_ONLY_KINDS
    unknown = {
        kind: locs
        for kind, locs in _scan(_METRIC_EMISSION_PATTERN, _soc_ai_sources()).items()
        if kind not in declared
    }
    assert not unknown, (
        "metric kinds emitted via record_event() that are neither AuditKind "
        "members nor in METRICS_ONLY_KINDS (tests/test_docs_accuracy.py):\n"
        + "\n".join(f"  {kind!r} at {', '.join(locs)}" for kind, locs in sorted(unknown.items()))
    )


# Reverse check (nice-to-have, deliberately lenient): every declared kind
# should still be *referenced* somewhere in soc_ai/ source. Kinds produced
# only via dynamic values today (no string literal outside schemas.py) are
# allowlisted rather than deleted — revisit when touching the audit schema.
DECLARED_KINDS_WITHOUT_LITERAL_EMISSION = {
    "llm_request",
    "llm_response",
    "approval_decision",
    "session_end",
}


def test_every_declared_audit_kind_is_referenced_somewhere() -> None:
    schemas = REPO_ROOT / "soc_ai" / "audit" / "schemas.py"
    sources = [p for p in _soc_ai_sources() if p != schemas]
    corpus = "\n".join(p.read_text(encoding="utf-8") for p in sources)
    unreferenced = {
        kind
        for kind in _declared_audit_kinds() - DECLARED_KINDS_WITHOUT_LITERAL_EMISSION
        if f'"{kind}"' not in corpus and f"'{kind}'" not in corpus
    }
    assert not unreferenced, (
        f"AuditKind members never referenced anywhere in soc_ai/ outside "
        f"schemas.py: {sorted(unreferenced)}. Either the kind is dead (remove "
        "it) or it is emitted dynamically (add it to "
        "DECLARED_KINDS_WITHOUT_LITERAL_EMISSION in tests/test_docs_accuracy.py)."
    )


# ---------------------------------------------------------------------------
# Gate 4 — quickstart.md / README.md drift (onboarding-wedge review)
# ---------------------------------------------------------------------------
#
# docs/quickstart.md is now the one page that owns clone-to-verdict, and the
# README status badge is the first version number a visitor sees. Both rot
# silently: nobody edits a hand-written badge on every release, and a
# relative markdown link has no compiler to catch a typo'd target. The badge
# sat at 1.2.6 for two releases before this gate was added; that's the
# regression class these pin.

DOCS_DIR = REPO_ROOT / "docs"
QUICKSTART_DOC = DOCS_DIR / "quickstart.md"
README_DOC = REPO_ROOT / "README.md"


def test_readme_version_badge_matches_pyproject() -> None:
    """Pins the README status badge to pyproject's version — the badge sat at
    1.2.6 while the repo shipped 1.2.8; hand-edited badges rot."""
    version = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["version"]
    readme = README_DOC.read_text()
    m = re.search(r"badge/status-(\d+\.\d+\.\d+)-", readme)
    assert m is not None, "README status badge not found"
    assert m.group(1) == version, f"README badge {m.group(1)} != pyproject {version}"


def test_readme_prebuilt_note_not_pre_release() -> None:
    """The prebuilt-image callout must not describe the image as unpublished.

    The note still said no image existed before the first release tag and
    that ``--prebuilt`` answers ``denied``, four minor versions after
    release.yml started publishing ghcr.io/nuk3s/soc-ai on every tag. A
    reader picking an install route was told the faster one does not work.
    """
    version = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["version"]
    readme = README_DOC.read_text()
    if int(version.split(".")[0]) >= 1:
        assert "No image is published before the first release" not in readme
        assert "for the first tag" not in readme


def test_docs_site_changelog_mentions_current_version() -> None:
    """The docs-site changelog page carries a highlight for the shipped version.

    mkdocs publishes docs/project/changelog.md as Project → Changelog and the
    roadmap calls it the version-by-version record; its highlights stopped at
    1.2.6 while 1.5.0 shipped. Same regression class as the README badge: a
    hand-edited version string nobody touches on release.
    """
    version = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["version"]
    page = (DOCS_DIR / "project" / "changelog.md").read_text()
    assert f"**{version}**" in page, f"docs/project/changelog.md has no highlight for {version}"


def test_quickstart_internal_links_resolve() -> None:
    """Every relative .md link in the quickstart must exist — the page owns
    clone-to-verdict and a dangling link strands a first-run user."""
    text = QUICKSTART_DOC.read_text()
    for target in re.findall(r"\]\(([A-Za-z0-9_\-./]+\.md)(?:#[^)]*)?\)", text):
        assert (DOCS_DIR / target).exists() or (REPO_ROOT / target).exists(), (
            f"broken quickstart link: {target}"
        )


def test_quickstart_leads_with_the_demo() -> None:
    """Step 0 must stay the risk-free local demo (docker-compose.demo.yml was
    undocumented for months while fully working)."""
    text = QUICKSTART_DOC.read_text()
    first_section = re.split(r"(?m)^## ", text)[1]
    assert "docker-compose.demo.yml" in first_section


def test_quickstart_standing_one_up_anchor_matches_heading_slug() -> None:
    """Pins the anchor half of the quickstart's cross-doc link.

    quickstart.md links ``LESSER_MODELS.md#standing-one-up``. mkdocs' default
    toc-extension slugifier lowercases and hyphenates heading text, so
    ``## Standing one up`` -> ``standing-one-up`` (checked against a live
    ``markdown`` toc conversion while writing this test, not assumed blind;
    also confirmed by ``mkdocs build --strict`` + grepping the built site).
    The heading side of this pin — that docs/LESSER_MODELS.md still carries
    that exact ``## Standing one up`` heading — already lives in
    tests/test_setup_script.py::test_lesser_models_doc_has_standing_one_up_heading;
    this test only pins quickstart.md's href string so the two sides can't
    drift apart silently.
    """
    text = QUICKSTART_DOC.read_text()
    assert "LESSER_MODELS.md#standing-one-up" in text, (
        "quickstart.md no longer links LESSER_MODELS.md#standing-one-up — if "
        "the LESSER_MODELS.md heading text changed, update the anchor here to "
        "match its new slug (and re-verify with mkdocs build --strict)."
    )


# ---------------------------------------------------------------------------
# Gate 5 — the audit-grant ssh one-liner stays identical across its 4 homes
# (final-review batch, M5)
# ---------------------------------------------------------------------------
#
# An operator meets this command in four independent places depending on
# which doc/output led them there: the doctor's own FAIL hint, setup.sh's
# post-start warning, the quickstart's "one command" step, and the full SO
# prerequisites doc. A hand-edit to any one of them (a typo fix, a rewording)
# silently forks the recipe the other three still advertise. Extract the
# command from each file with the SAME pattern and compare the matches
# against each other, rather than hardcoding the golden string four times —
# a divergence fails on its own merits, not against a possibly-stale copy
# pinned here.
#
# The pattern is deliberately NOT fully literal: `\S+@\S+` and `\S*` let the
# placeholder (`<admin>@<so-manager>`) and the path ahead of the script name
# vary across matches, while the script name itself and the surrounding
# shell shape stay fixed. A fully literal pattern would make the distinct-
# set comparison below dead code: if every home has to match one exact fixed
# string to be found at all, the four extracted matches can never disagree
# with each other, so only the earlier "not found" assert could ever fire —
# the comparison would never be the thing that fails. With this looser
# shape, a home that rewords the placeholder or moves the script still
# MATCHES (the "not found" assert doesn't mask the drift) but extracts a
# genuinely different string, so the set comparison is what catches it.
_AUDIT_GRANT_SSH_PATTERN = re.compile(r"ssh \S+@\S+ 'sudo bash -s' < \S*setup-audit-index\.sh")
_AUDIT_GRANT_SSH_HOMES: dict[str, Path] = {
    "soc_ai/doctor.py": REPO_ROOT / "soc_ai" / "doctor.py",
    "setup.sh": REPO_ROOT / "setup.sh",
    "docs/quickstart.md": QUICKSTART_DOC,
    "docs/SECURITY-ONION-SETUP.md": DOCS_DIR / "SECURITY-ONION-SETUP.md",
}


def test_audit_grant_ssh_oneliner_identical_across_homes() -> None:
    """The audit-grant ssh one-liner must read byte-identical wherever an
    operator meets it — a fork here means someone followed a rewritten copy
    while the other three still point at whatever it drifted from."""
    found: dict[str, str] = {}
    for label, path in _AUDIT_GRANT_SSH_HOMES.items():
        m = _AUDIT_GRANT_SSH_PATTERN.search(path.read_text())
        assert m is not None, f"audit-grant ssh one-liner not found in {label}"
        found[label] = m.group(0)
    distinct = set(found.values())
    assert len(distinct) == 1, (
        f"the audit-grant ssh one-liner diverges across its homes: {found}. "
        "Make all four read byte-identical."
    )


# ---------------------------------------------------------------------------
# Gate 6 — advertised auto-triage caps == Settings defaults (final-review
# batch, M7)
# ---------------------------------------------------------------------------
#
# setup.sh's day-1 prompt and quickstart.md's install-step prose both quote
# the scheduler's caps (interval / per-sweep target cap / severity floor) as
# plain numbers so a first-run analyst knows what "on" means before opting
# in. Nothing re-derives those numbers from soc_ai.config.Settings, so a
# future default change (e.g. auto_triage_max_targets 25 -> 50) would leave
# both surfaces quietly advertising the old cap forever. Each assertion below
# derives its expected text FROM the live Settings default, so the direction
# of drift that matters — code changed, docs didn't — is what fails.
#
# Both files are read through _normalized_whitespace() before the substring
# check: quickstart.md's prose wraps at ~80 columns in the markdown source
# (rendering as one continuous sentence), so a cap phrase can straddle a
# source line break — e.g. "...capped at 25\ntargets a sweep..." — even
# though the rendered page reads it as one run of text. A raw substring check
# would false-fail on that wrap instead of on real drift.


def _normalized_whitespace(text: str) -> str:
    return " ".join(text.split())


def test_auto_triage_interval_matches_advertised_cap() -> None:
    """Pins the "every N min" cadence in setup.sh's prompt and quickstart's
    install-step prose to ``auto_triage_schedule_interval_minutes``."""
    from soc_ai.config import Settings

    minutes = Settings.model_fields["auto_triage_schedule_interval_minutes"].default
    needle = f"every {minutes} min"
    assert needle in _normalized_whitespace((REPO_ROOT / "setup.sh").read_text()), (
        f"setup.sh's auto-triage prompt no longer says {needle!r} — it must match "
        "Settings.auto_triage_schedule_interval_minutes."
    )
    assert needle in _normalized_whitespace(QUICKSTART_DOC.read_text()), (
        f"quickstart.md's install-step prose no longer says {needle!r} — it must "
        "match Settings.auto_triage_schedule_interval_minutes."
    )


def test_auto_triage_max_targets_matches_advertised_cap() -> None:
    """Pins the per-sweep target cap to ``auto_triage_max_targets`` — setup.sh
    and quickstart.md phrase the cap with different connector words
    ("targets/sweep" vs. "targets a sweep"), so each gets its own needle."""
    from soc_ai.config import Settings

    max_targets = Settings.model_fields["auto_triage_max_targets"].default
    assert f"≤{max_targets} targets/sweep" in _normalized_whitespace(
        (REPO_ROOT / "setup.sh").read_text()
    ), (
        f"setup.sh's auto-triage prompt no longer says '≤{max_targets} targets/sweep' "
        "— it must match Settings.auto_triage_max_targets."
    )
    assert f"{max_targets} targets a sweep" in _normalized_whitespace(QUICKSTART_DOC.read_text()), (
        f"quickstart.md's install-step prose no longer says "
        f"'{max_targets} targets a sweep' — it must match Settings.auto_triage_max_targets."
    )


def test_auto_triage_min_severity_matches_advertised_cap() -> None:
    """Pins the severity floor to ``auto_triage_min_severity``."""
    from soc_ai.config import Settings

    min_severity = Settings.model_fields["auto_triage_min_severity"].default
    needle = f"{min_severity}-severity"
    assert needle in _normalized_whitespace((REPO_ROOT / "setup.sh").read_text()), (
        f"setup.sh's auto-triage prompt no longer says {needle!r} — it must match "
        "Settings.auto_triage_min_severity."
    )
    assert needle in _normalized_whitespace(QUICKSTART_DOC.read_text()), (
        f"quickstart.md's install-step prose no longer says {needle!r} — it must "
        "match Settings.auto_triage_min_severity."
    )


# ---------------------------------------------------------------------------
# Gate 7 — CHANGELOG's "Config opens on N decisions" claim == the day1
# curation (Wave-2 progressive-disclosure review)
# ---------------------------------------------------------------------------
#
# The Config console's day-1 tier is a curated, tested set (see
# tests/test_config_day1_tier.py), and the Wave-2 CHANGELOG entry names the
# count in prose ("Config opens on seven decisions, not 109"). Nothing ties
# those two together: a future re-curation that adds or removes a day1 flag
# has no reason to touch CHANGELOG.md, so the shipped claim would keep
# reading "seven" after the real count moved. This gate derives the expected
# word straight from the live curation, so the direction of drift that
# matters — code changed, the shipped claim didn't — is what fails.

_NUMBER_WORDS = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
]


def test_changelog_day1_claim_matches_curation() -> None:
    """The changelog's 'Config opens on N decisions' line must track the real
    day1 curation — a re-curation that forgets the prose ships a false claim."""
    from soc_ai.store import config_overrides as cfg

    day1 = sum(1 for s in cfg.WHITELIST if s.day1)
    root = Path(__file__).resolve().parent.parent
    # The claim shipped in 1.2.9. Review 1, C5 moved that section into the
    # archive, so the gate reads the changelog and the archive together.
    text = "\n".join(
        (root / name).read_text().lower()
        for name in ("CHANGELOG.md", "docs/project/changelog-archive.md")
    )
    assert f"config opens on {_NUMBER_WORDS[day1]} decisions" in text, (
        f"CHANGELOG's day-1 claim doesn't match the curated count ({day1})"
    )


# ---------------------------------------------------------------------------
# Gate 8 — the deployment pages vs the code they describe (DOCKER.md,
# DEPLOYMENT.md, HUNTING.md, .env.example, docker-compose*.yml)
# ---------------------------------------------------------------------------
#
# These are the pages an operator follows with a terminal open, so a stale
# claim costs an afternoon rather than a raised eyebrow: a refresh command
# credited with a GeoIP download it never performs (and a troubleshooting
# entry that sends the operator back to it), a demo URL the app answers with
# a 404, a loopback recipe that fails Settings validation in the container it
# was meant to lock down, a TLS section that sends a private-CA site to
# ES_VERIFY_SSL=false while ES_CA_BUNDLE exists, an audit section that calls a
# fail-closed abort "not fatal", a first-login recipe that greps a log the
# password is no longer written to, and a CLI table that omits a required
# flag. Each pin reads the claim out of the doc and checks it against the
# code that decides what actually happens.

DOCKER_DOC = DOCS_DIR / "DOCKER.md"
DEPLOYMENT_DOC = DOCS_DIR / "DEPLOYMENT.md"
HUNTING_DOC = DOCS_DIR / "HUNTING.md"
BLOCKLISTS_DOC = DOCS_DIR / "BLOCKLISTS.md"
ARCHITECTURE_DOC = DOCS_DIR / "ARCHITECTURE.md"
SAFETY_MODEL_DOC = DOCS_DIR / "SAFETY_MODEL.md"
ENV_EXAMPLE = REPO_ROOT / ".env.example"
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
DEMO_COMPOSE_FILE = REPO_ROOT / "docker-compose.demo.yml"
BLOCKLIST_REFRESH_SOURCE = REPO_ROOT / "soc_ai" / "enrichment" / "blocklist_refresh.py"

# The five settings without a default; enough for create_app() and a request
# that never reaches the grid.
_REQUIRED_ENV = {
    "SO_HOST": "https://so.example.com",
    "SO_USERNAME": "analyst",
    "SO_PASSWORD": "password123",
    "ES_HOSTS": "https://so.example.com:9200",
    "LITELLM_BASE_URL": "http://localhost:4000",
}


def _section(text: str, heading: str) -> str:
    """Body of the first markdown heading whose text starts with ``heading``,
    up to the next heading of the same or a higher level."""
    m = re.search(rf"(?m)^(#+) {re.escape(heading)}", text)
    assert m is not None, f"no heading starting with {heading!r}"
    rest = text[m.end() :]
    end = re.search(rf"(?m)^#{{1,{len(m.group(1))}}} ", rest)
    return rest[: end.start()] if end else rest


def _paragraphs(text: str) -> list[str]:
    return [p for p in re.split(r"\n[ \t]*\n", text) if p.strip()]


def test_docs_do_not_claim_cli_downloads_maxmind(tmp_path: Path) -> None:
    """``blocklists refresh`` fetches the blocklists and the cloud prefixes and
    nothing else; the GeoLite2 databases are a manual download.

    DOCKER.md, .env.example, docker-compose.yml, ARCHITECTURE.md and the Data
    sources note all credited the refresh with the GeoIP download once
    MAXMIND_LICENSE_KEY was set, and BLOCKLISTS.md deferred the real procedure
    to a page that never mentioned MaxMind. The premise is pinned first, so
    whoever adds the download to the CLI is told to put the claim back.
    """
    code = "\n".join(
        line
        for line in BLOCKLIST_REFRESH_SOURCE.read_text().splitlines()
        if not line.lstrip().startswith("#")
    )
    assert "maxmind" not in code.lower(), (
        "blocklist_refresh.py now handles MaxMind; the docs this gate pins say it "
        "does not. Update them and retire the gate."
    )
    geo = ("maxmind", "geoip", "geolite")
    for path in (DOCKER_DOC, ENV_EXAMPLE, COMPOSE_FILE, ARCHITECTURE_DOC):
        for para in _paragraphs(path.read_text()):
            low = para.lower()
            if "blocklists refresh" in low:
                assert not any(g in low for g in geo), (
                    f"{path.name} still pairs `blocklists refresh` with the GeoIP data:\n{para}"
                )
    section = _section(BLOCKLISTS_DOC.read_text(), "MaxMind GeoIP")
    for name in ("GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"):
        assert name in section, f"BLOCKLISTS.md's MaxMind section does not name {name}"
    for target in re.findall(r"docs/([A-Za-z_\-]+\.md)", section):
        assert "maxmind" in (DOCS_DIR / target).read_text().lower(), (
            f"BLOCKLISTS.md points at docs/{target} for MaxMind, which never mentions it"
        )

    from types import SimpleNamespace

    from soc_ai.api.data_sources import collect_data_sources

    stub = SimpleNamespace(
        blocklist_data_dir=tmp_path,
        maxmind_data_dir=tmp_path,
        cloud_prefix_data_dir=tmp_path,
        maxmind_license_key=None,
        misp_url="",
        misp_api_key=None,
        allow_online_enrichment=False,
        greynoise_api_key=None,
        shodan_api_key=None,
        blocklist_sources=["urlhaus", "threatfox", "feodo", "tor"],
        blocklist_stale_threshold_days=7,
        cloud_prefix_stale_threshold_days=45,
    )
    rows = {row.id: row for row in collect_data_sources(stub)}
    assert "refresh" not in rows["maxmind"].note.lower(), rows["maxmind"].note


def test_quickstart_demo_url_path_is_served(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first URL a new user pastes must be one the app answers.

    Step 0 of the quickstart and the usage header of docker-compose.demo.yml
    printed ``/ui/alerts`` long after the server-rendered ``/ui`` console was
    retired; the SPA lives under ``/app`` and bare ``/`` redirects there. The
    documented path is compared against that redirect rather than fetched,
    because the CI checkout carries no frontend build and ``/app`` 404s there.
    """
    for key, value in _REQUIRED_ENV.items():
        monkeypatch.setenv(key, value)
    from fastapi.testclient import TestClient
    from soc_ai.main import create_app

    app = create_app()
    client = TestClient(app)
    landing = client.get("/", follow_redirects=False)
    assert landing.status_code == 307
    front_door = landing.headers["location"]

    step0 = re.split(r"(?m)^## ", QUICKSTART_DOC.read_text())[1]
    header = DEMO_COMPOSE_FILE.read_text().split("\nservices:")[0]
    for name, text in (("quickstart.md", step0), ("docker-compose.demo.yml", header)):
        m = re.search(r"http://127\.0\.0\.1:8080(/\S*)", text)
        assert m is not None, f"{name} no longer prints the demo URL"
        assert m.group(1) == front_door, (
            f"{name} sends the reader to {m.group(1)}; the app's front door is {front_door}"
        )
    if app.state.spa_mounted:
        assert client.get(front_door).status_code == 200


def test_docker_doc_loopback_recipe_uses_soc_ai_bind() -> None:
    """The loopback recipe sets SOC_AI_BIND, never an IP:PORT in SOC_AI_PORT.

    compose publishes ``${SOC_AI_BIND:-0.0.0.0}:${SOC_AI_PORT:-8443}:8443`` and
    feeds the same .env to the container, where ``soc_ai_port`` is an int
    (tests/test_config.py pins that it rejects ``127.0.0.1:8443``). The old
    recipe therefore produced an invalid publish spec and a container that
    failed validation, for the operator who was trying to reduce exposure.
    """
    text = DOCKER_DOC.read_text()
    assert "SOC_AI_BIND=127.0.0.1" in text, "DOCKER.md's loopback recipe no longer sets SOC_AI_BIND"
    assert re.search(r"SOC_AI_PORT=\d+\.\d+\.\d+\.\d+", text) is None, (
        "DOCKER.md puts a host IP into SOC_AI_PORT; the interface knob is SOC_AI_BIND"
    )
    mapping = re.search(r'(?m)^\s*-\s*"([^"]+:8443)"\s*$', COMPOSE_FILE.read_text())
    assert mapping is not None, "docker-compose.yml no longer publishes 8443"
    assert mapping.group(1) in text, "DOCKER.md quotes a port mapping compose does not use"


def test_docker_doc_tls_section_names_every_ca_bundle_setting() -> None:
    """Every ``*_ca_bundle`` setting is offered before ``*_VERIFY_SSL=false``.

    The TLS-trust section said Elasticsearch had no CA-bundle option and sent
    a private-CA site to ES_VERIFY_SSL=false, on the connection that carries
    the ES credential and the audit chain, while ES_CA_BUNDLE was wired all
    along. Importing Settings does not instantiate it, so no env is needed.
    """
    from soc_ai.config import Settings

    text = DOCKER_DOC.read_text()
    bundles = [name for name in Settings.model_fields if name.endswith("_ca_bundle")]
    assert bundles, "no *_ca_bundle settings left to document"
    for name in bundles:
        assert name.upper() in text, f"DOCKER.md never mentions {name.upper()}"
    assert "has no CA-bundle option" not in text


def test_deployment_doc_audit_section_states_fail_closed() -> None:
    """§7 of the bare-metal guide must say what the shipped default does.

    With ``audit_fail_closed=True`` every acknowledge, escalate and comment is
    aborted until the ``soc-ai-audit-*`` grant exists; only a read-only
    investigation completes without its trail. §7 called the failure "not
    fatal", contradicting the code, SECURITY-ONION-SETUP.md and the same
    document's own §12, and the §10 symptom row said only that the event was
    dropped. The default is asserted first, so flipping it flags this text.
    """
    from soc_ai.config import Settings

    assert Settings.model_fields["audit_fail_closed"].default is True, (
        "audit_fail_closed no longer defaults to True; rewrite §7 and the §10 "
        "audit row of DEPLOYMENT.md to match before changing this pin"
    )
    text = DEPLOYMENT_DOC.read_text()
    section = _section(text, "7. Audit-index role grant")
    assert "AUDIT_FAIL_CLOSED" in section
    assert "not fatal" not in section
    # The symptom is the warning of a write that waits, in the words of the logger.
    # The source is read too, so a new wording of the warning fails here until
    # the row follows it (review 2026-12-13).
    symptom = "An audit write failed, so soc-ai keeps the record and writes it later."
    row = next(
        (line for line in text.splitlines() if line.startswith(f"| `{symptom}")),
        None,
    )
    assert row is not None, "DEPLOYMENT.md §10 lost its audit-write symptom row"
    assert "AUDIT_FAIL_CLOSED" in row, "the §10 audit row does not say the write is aborted"
    logger_source = (REPO_ROOT / "soc_ai" / "audit" / "logger.py").read_text()
    assert symptom in logger_source, "the logger no longer writes the warning of the §10 row"


def test_bootstrap_password_docs_name_the_sidecar() -> None:
    """The first-login recipe points at the sidecar file, not the log.

    The generated admin password is written to
    ``<data_dir>/bootstrap-admin-password.txt`` (mode 0600) and the log carries
    a pointer; the plaintext reaches the log only when the data dir is not
    writable. DOCKER.md told the manual-install operator to grep the log, and
    .env.example gave the credential a character count that was already wrong.
    """
    from soc_ai.bootstrap_credential import _FILENAME

    docker = DOCKER_DOC.read_text()
    assert _FILENAME in docker, f"DOCKER.md never names {_FILENAME}"
    assert "grep -i password" not in _section(docker, "4. Open the web UI")

    env_text = ENV_EXAMPLE.read_text()
    lines = env_text.splitlines()
    idx = next(i for i, line in enumerate(lines) if line.startswith("BOOTSTRAP_ADMIN_PASSWORD="))
    comment: list[str] = []
    while idx > 0 and lines[idx - 1].startswith("#"):
        idx -= 1
        comment.insert(0, lines[idx])
    assert _FILENAME in "\n".join(comment), (
        f".env.example's BOOTSTRAP_ADMIN_PASSWORD comment never names {_FILENAME}"
    )
    assert "12-character" not in env_text


# The hunting CLI commands HUNTING.md's table documents, by the module-level
# helper that registers each subparser; the parser can be built from these
# without running main().
_HUNTING_CLI_REGISTRARS = {
    "spec-run": "_register_spec_run",
    "spec-sweep": "_register_spec_sweep",
    "priors": "_register_priors",
    "leads": "_register_leads",
    # `store` registers `estate-model` beside itself (main() is at its budget).
    "estate-model": "_register_store",
}


def test_hunting_doc_cli_rows_name_required_flags() -> None:
    """Every required option of a documented hunting command is in its row.

    ``soc-ai spec-run`` makes ``--since`` required, and the table listed the
    command bare, so the reference row exited with an argparse error as
    typed. The neighbouring ``spec-sweep`` row was right (its ``--since``
    defaults to None), which is what made the omission easy to trust.
    """
    import argparse

    from soc_ai import cli

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    for registrar in _HUNTING_CLI_REGISTRARS.values():
        getattr(cli, registrar)(sub)
    required = {
        cmd: [a.option_strings[0] for a in sub.choices[cmd]._actions if a.required]
        for cmd in _HUNTING_CLI_REGISTRARS
    }

    table = _section(HUNTING_DOC.read_text(), "The command line")
    rows = re.findall(r"(?m)^\| `soc-ai ([^\s`]+)([^`]*)`(.*)$", table)
    documented = {cmd for cmd, _, _ in rows}
    missing = set(_HUNTING_CLI_REGISTRARS) - documented
    assert not missing, f"HUNTING.md's command table lost {sorted(missing)}"
    for cmd, cell, rest in rows:
        for flag in required.get(cmd, []):
            assert flag in cell + rest, f"HUNTING.md's `soc-ai {cmd}` row omits the required {flag}"


def test_docker_doc_describes_both_tls_paths() -> None:
    text = DOCKER_DOC.read_text(encoding="utf-8")
    assert "scripts/tls-proxy.sh" in text
    assert "COMPOSE_PROFILES" in text
    assert "SOC_AI_CADDY_TLS" in text
    assert "PROXY_TRUSTED_IPS" in text
    assert "docker-compose.proxy.yml" not in text
    assert "/config/tls" in text or "TLS panel" in text
    assert "no reverse proxy" not in text.lower()


def test_safety_model_write_pause_states_the_confirm_rule() -> None:
    """The write pause text states when a grid failure opens the pause.

    Review 2026-12-12: the repair 2ad9e9b4 made a grid failure open the pause
    only when the write of the next alert fails too. A failed test write is
    followed by the write of the next alert, and an answer to that write ends
    the pause. The safety model still said that the sweep tries no other alert
    and that one acknowledge runs as a test. The module note of
    autotriage_health and the WritePause docstring said the same.
    tests/test_autotriage_write_pause.py pins the behaviour of the code.
    """
    from soc_ai.webui import autotriage_health

    section = _section(SAFETY_MODEL_DOC.read_text(encoding="utf-8"), "Auto-acknowledge")
    para = next((p for p in _paragraphs(section) if "write pause" in p or "pauses" in p), None)
    assert para is not None, "SAFETY_MODEL.md lost the paragraph of the write pause"
    texts = {
        "SAFETY_MODEL.md": para,
        "the module note of autotriage_health": autotriage_health.__doc__ or "",
        "the WritePause docstring": autotriage_health.WritePause.__doc__ or "",
    }
    for where, text in texts.items():
        flat = " ".join(text.split())
        for stale in ("tries no other alert", "one acknowledge runs as a test", "ONE write"):
            assert stale not in flat, f"{where} still says {stale!r}"
        assert "at once" in flat, f"{where} does not say that an audit abort pauses at once"
        assert "the write of the next alert fails too" in flat, (
            f"{where} does not say that a grid failure needs a second failed write"
        )
        assert "an answer to that write" in flat.lower(), (
            f"{where} does not say that an answer after a failed test ends the pause"
        )


_PULL_ONLY_TAG = re.compile(
    r"SOC_AI_IMAGE_TAG=\S+\s+docker compose pull soc-ai\s*&&\s*docker compose up -d"
)


@pytest.mark.parametrize(
    "rel",
    [
        "docker-compose.yml",
        "docs/releases/1.7.0-rc2.md",
        "docs/releases/1.7.0-rc1.md",
        "docs/releases/1.6.3.md",
        "docs/releases/1.6.2.md",
        "docs/releases/1.6.1.md",
        "docs/releases/1.6.0.md",
        "docs/releases/1.5.3.md",
    ],
)
def test_no_update_step_scopes_the_image_tag_to_the_pull_alone(rel: str) -> None:
    """Cloud review 3, I8: ``SOC_AI_IMAGE_TAG=1.6.1 docker compose pull soc-ai &&
    docker compose up -d`` sets the tag for the pull only. The start after ``&&``
    reads the pin in .env and starts the old release again.
    """
    text = (REPO_ROOT / rel).read_text(encoding="utf-8")
    assert not _PULL_ONLY_TAG.search(text)


@pytest.mark.parametrize(
    "release", ["1.7.0-rc2", "1.7.0-rc1", "1.6.3", "1.6.2", "1.6.1", "1.6.0", "1.5.3", "1.5.2"]
)
def test_a_release_page_checks_the_data_directory_before_the_update(release: str) -> None:
    """R22 of the final review: ``.env.example`` of these releases held
    ``SOC_AI_DATA_DIR=data``, and the recreate of the update deletes such a store.
    The page also has to copy the backup out of the container.
    """
    text = (REPO_ROOT / "docs" / "releases" / f"{release}.md").read_text(encoding="utf-8")
    upgrade = _section(text, "Upgrade")
    check = upgrade.index("docker exec soc-ai printenv SOC_AI_DATA_DIR")
    backup = upgrade.index("python -m soc_ai backup --out /var/lib/soc-ai/data/backup.tar.gz")
    copy = upgrade.index("docker cp soc-ai:/var/lib/soc-ai/data/backup.tar.gz")
    update = upgrade.index("docker compose")
    assert check < backup < copy < update
    assert "(../DOCKER.md#data-directory)" in upgrade
    assert "Keep the backup from step 2." in upgrade or release in ("1.5.3", "1.5.2")


def test_docker_md_has_the_section_that_setup_names() -> None:
    """setup.sh --prebuilt prints a pointer to this section of docs/DOCKER.md."""
    lines = (REPO_ROOT / "docs" / "DOCKER.md").read_text(encoding="utf-8").splitlines()
    assert "### Update of a prebuilt install" in lines
    assert 'section \\"Update of a prebuilt install\\"' in (REPO_ROOT / "setup.sh").read_text()


def test_quickstart_says_how_to_update() -> None:
    """Panel 1.6.2, I02: neither entry page named an update. The steps stay in one
    place, so the section links them and copies no command."""
    section = _section(QUICKSTART_DOC.read_text(encoding="utf-8"), "7. Update")
    for page, anchor, heading in (
        ("DOCKER.md", "update", "## Update"),
        (
            "DOCKER.md",
            "update-of-a-prebuilt-install",
            "### Update of a prebuilt install",
        ),
        ("DEPLOYMENT.md", "11-update", "## 11. Update"),
    ):
        assert f"({page}#{anchor})" in section
        assert heading in (DOCS_DIR / page).read_text(encoding="utf-8").splitlines()
    assert "SOC_AI_IMAGE_TAG" in section
    assert "```" not in section


def test_docker_guide_gives_an_offline_install() -> None:
    """Panel 1.6.2, I06: each install route started on the internet."""
    section = _between("DOCKER.md", "## Install on a host with no internet", "## Update")
    steps = [
        "docker pull --platform",
        "docker save -o",
        "> SHA256SUMS",
        "sha256sum -c SHA256SUMS",
        "docker load -i",
        "./setup.sh --prebuilt",
    ]
    commands = section.split("### Files from the connected machine", 1)[1]
    places = [commands.index(step) for step in steps]
    assert places == sorted(places)
    for host in ("github.com", "ghcr.io", "pkg-containers.githubusercontent.com"):
        assert f"`{host}`" in section
    # setup.sh of these releases always pulls, so the steps do not work with them.
    assert "later than 1.6.3" in section
    assert "DOCKER.md#install-on-a-host-with-no-internet" in QUICKSTART_DOC.read_text()


def test_the_seed_example_of_the_blocklists_page_loads(tmp_path: Path) -> None:
    """Panel 1.6.2, Medium 10: no page gave the format of internal_seed.yaml."""
    from soc_ai.enrichment.blocklists import BlocklistDB

    section = _between("BLOCKLISTS.md", "## Operator seed list", "## Systemd timer cadence")
    example = section.split("```yaml\n", 1)[1].split("```", 1)[0]
    (tmp_path / "internal_seed.yaml").write_text(example, encoding="utf-8")
    db = BlocklistDB.from_dir(tmp_path, sources=["internal_seed"])
    assert db.load_errors == {}
    assert db.skipped_counts == {}
    assert db.lookup_ip("198.51.100.123")[0].tags == ("past_incident",)
    assert db.lookup_domain("known-bad.example.org")
    assert "SHA-256" in section
    assert "no range" in section
    assert "Write a note as a comment" in section
    page = (DOCS_DIR / "BLOCKLISTS.md").read_text(encoding="utf-8")
    assert "**Settings** does not show the number of entries" in " ".join(page.split())


def test_the_blocklists_page_gives_the_copy_steps_for_a_closed_host() -> None:
    """Panel 1.6.2, Medium 8: a copied feed file loads, and no page said so."""
    from soc_ai.enrichment.blocklist_refresh import BLOCKLIST_FEEDS

    section = _between("BLOCKLISTS.md", "## Host with no internet access", "## Operator seed list")
    for feed in BLOCKLIST_FEEDS.values():
        assert feed.url in section
        assert f"-o {feed.filename}" in section
    assert "docker cp" in section
    assert "BLOCKLISTS.md#host-with-no-internet-access" in (DOCS_DIR / "DOCKER.md").read_text(
        encoding="utf-8"
    )


def test_the_install_docs_name_the_time_zone() -> None:
    """Panel 1.6.2: only HUNTING.md named the zone that goes with each acknowledge."""
    from soc_ai.config import Settings

    line = f"SO_TIMEZONE={Settings.model_fields['so_timezone'].default}"
    assert line in (REPO_ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    assert line in (DOCS_DIR / "DOCKER.md").read_text(encoding="utf-8").splitlines()


def test_the_setup_page_names_the_index_template_privilege() -> None:
    """Panel 1.6.2: soc-ai sends the template, and the privilege list did not say so."""
    from soc_ai.config import Settings

    text = " ".join((DOCS_DIR / "SECURITY-ONION-SETUP.md").read_text(encoding="utf-8").split())
    assert f"`{Settings.model_fields['audit_index_alias'].default}-template`" in text
    assert "the cluster privilege `manage_index_templates`" in text
    # The page says that the script does not grant it. Hold the script to that.
    script = (REPO_ROOT / "scripts" / "setup-audit-index.sh").read_text(encoding="utf-8")
    assert "manage_index_templates" not in script


def _between(page: str, start: str, end: str) -> str:
    """The text of a docs page from the heading *start* to the heading *end*."""
    text = (DOCS_DIR / page).read_text(encoding="utf-8")
    return text.split(f"\n{start}\n", 1)[1].split(f"\n{end}\n", 1)[0]


def test_the_backup_docs_say_that_env_is_not_in_the_archive() -> None:
    """Panel 1.6.2, I05: the pages promised "the config" and the audit history. The
    archive holds the settings saved in the console, and no `.env`. The audit
    records are on the grid.
    """
    sections = {
        "quickstart": _section(QUICKSTART_DOC.read_text(encoding="utf-8"), "6. Backup"),
        # The comments of the code blocks start with #, so _section stops at the first one.
        "docker": _between("DOCKER.md", "### Backup and restore", "### Rollback"),
        "uninstall": _section((DOCS_DIR / "UNINSTALL.md").read_text(encoding="utf-8"), "Backup"),
    }
    for page, section in sections.items():
        assert "does not hold `.env`" in _normalized_whitespace(section), page
    quickstart = _normalized_whitespace(sections["quickstart"])
    assert "the config" not in quickstart
    assert "audit history" not in quickstart
    assert "the config." not in (DOCS_DIR / "UNINSTALL.md").read_text(encoding="utf-8")
    # The restore needs the key of the saved `.env` before it starts.
    docker = _normalized_whitespace(sections["docker"])
    assert docker.index("put the saved `.env` and `certs/` in place first") < docker.index(
        "python -m soc_ai restore"
    )
    for page in ("DOCKER.md", "DEPLOYMENT.md"):
        dump = _section((DOCS_DIR / page).read_text(encoding="utf-8"), "PostgreSQL store backup")
        assert "Keep a copy of `.env`" in _normalized_whitespace(dump), page


def test_the_backup_recipes_write_where_status_reads() -> None:
    """Panel 1.6.2, I03: each recipe wrote `<data>/backup.tar.gz` and removed it, so
    Status and the doctor said that no archive exists. Both read `<data>/backups`.
    """
    recipes = {
        "update": _between("DOCKER.md", "## Update", "### Update of a prebuilt install"),
        "by hand": _between(
            "DOCKER.md", "### Backup and restore", "#### Backup schedule and retention"
        ),
        "nightly": _between("DOCKER.md", "#### Backup schedule and retention", "### Rollback"),
    }
    for name, text in recipes.items():
        values = dict(re.findall(r"^([A-Z]+)=(\S+(?: -u \S+)?)", text, flags=re.MULTILINE))
        outs = re.findall(r"soc_ai backup --out (\S+)", text)
        assert outs, name
        for out in outs:
            path = out.strip('"')
            path = values[path[1:]] if path.startswith("$") else path
            folder, _, archive = path.rpartition("/")
            assert folder == "/var/lib/soc-ai/data/backups", (name, path)
            # The pattern of check_backups and of GET /maintenance.
            assert fnmatch.fnmatch(archive, "soc-ai-backup-*.tar.gz"), (name, path)
            # A second backup on the same day keeps the first one.
            assert "$STAMP" in archive or "$(date -u" in archive, (name, path)
        copy = re.search(r'^docker (?:cp|compose -f "\$COMPOSE" cp) ', text, flags=re.MULTILINE)
        assert copy and copy.start() > text.index("soc_ai backup --out"), name
        # Only the prune of the nightly script removes an archive from the volume.
        assert "soc-ai rm " not in text.split("# Restore.", 1)[0], name


def test_the_nightly_backup_script_prunes_the_volume_before_the_copy() -> None:
    """Panel 1.6.2, I03: the archives stay in the data volume, so the script limits them.

    The script stops at a failed copy. A prune after the copy then never ran, and
    the volume grew by one archive each night.
    """
    text = _between("DOCKER.md", "#### Backup schedule and retention", "### Rollback")
    prune = text.index("find /var/lib/soc-ai/data/backups")
    assert text.index("soc_ai backup --out") < prune < text.index(" cp ")
    assert "-name 'soc-ai-backup-*.tar.gz' -type f -mtime +1 -delete" in text[prune:]
    prose = _normalized_whitespace(_between("DOCKER.md", "### Backup and restore", "### Rollback"))
    assert "Status and Settings read the archives in `/var/lib/soc-ai/data/backups`." in prose


def test_docker_md_sends_a_prebuilt_install_to_its_section_before_the_build() -> None:
    """Review of item 6, R-12: the source update command came with no pointer."""
    text = (REPO_ROOT / "docs" / "DOCKER.md").read_text(encoding="utf-8")
    build = text.index("git pull && docker compose up -d --build")
    pointer = text.rfind("[Update of a prebuilt install](#update-of-a-prebuilt-install)", 0, build)
    assert pointer != -1
    assert build - pointer < 300


def test_the_changelog_upgrade_section_states_the_prebuilt_order() -> None:
    text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index("### Upgrade")
    upgrade = text[start : text.index("\n### ", start + 1)]
    assert "**Prebuilt image.**" in upgrade
    assert "`/healthz` reports the new" in upgrade


# ---------------------------------------------------------------------------
# Install and operations docs (cloud review 3, I14 and I16)
# ---------------------------------------------------------------------------


def _unquote(text: str) -> str:
    """The text with the `> ` of each blockquote line removed, and the lines joined."""
    return " ".join(re.sub(r"^\s*>\s?", "", line) for line in text.splitlines())


def test_so_setup_env_edits_name_the_command_that_reads_env_again() -> None:
    """Pins cloud review 3, I16d: SECURITY-ONION-SETUP.md said "restart" after a
    change in `.env`. A container created from an env file keeps the old values
    after `docker compose restart`, so the change did not apply and no error said
    why. Each such sentence now names `docker compose up -d` and the systemd
    restart.
    """
    text = _unquote((DOCS_DIR / "SECURITY-ONION-SETUP.md").read_text())
    assert "applies at the next restart" not in text
    assert "and restart." not in text
    for setting in ("`SO_LOGIN_FLOW=browser` in `.env`", "`EVENTS_INDEX_PATTERN=logs-*` in `.env`"):
        start = text.index(setting)
        window = text[start : start + 300]
        assert "`docker compose up -d`" in window, setting
        assert "`sudo systemctl restart soc-ai`" in window, setting
    flow = text[text.index("A change of `SO_LOGIN_FLOW` in `.env`") :][:400]
    assert "`docker compose up -d`" in flow
    assert "`sudo systemctl restart soc-ai`" in flow


def test_docker_doc_gives_the_pcap_key_to_the_container_user_alone() -> None:
    """Pins cloud review 3, I16e: DOCKER.md said `chmod 644 ./certs/so_pcap`. Each
    host user could then read the sensor key, and OpenSSH refuses a 0644 key
    that its own user owns, which is the case on a host user of uid 1000. The
    doc now gives the key to uid 1000 with mode 0600.
    """
    text = (DOCS_DIR / "DOCKER.md").read_text()
    section = text[text.index("### PCAP key mount") :]
    section = section[: section.index("\n### ", 1)]
    assert "chmod 644 ./certs/so_pcap" not in section
    assert "sudo chown 1000:1000 ./certs/so_pcap" in section
    assert "sudo chmod 600 ./certs/so_pcap" in section


def test_no_cron_block_in_the_docs_continues_a_line() -> None:
    """Pins cloud review 3, I16f: BLOCKLISTS.md split its cron entry over two lines
    with a trailing backslash. cron has no line continuation, and
    `crontab -T` reports "bad minute" on the second line, so the refresh never
    ran. Each line of a cron block must stand alone.
    """
    blocks: list[tuple[str, str]] = []
    for path in sorted(DOCS_DIR.rglob("*.md")):
        for block in re.findall(r"```cron\n(.*?)```", path.read_text(), flags=re.S):
            blocks.append((path.name, block))
    assert any(name == "BLOCKLISTS.md" for name, _ in blocks), "the scan found no cron block"
    for name, block in blocks:
        for line in block.splitlines():
            assert not line.rstrip().endswith("\\"), f"{name}: {line}"


def test_quickstart_clones_the_repository_before_the_steps_that_need_it() -> None:
    """Pins cloud review 3, I16h: the only `git clone` of the quickstart was in the
    optional demo. A reader who skipped the demo reached the audit grant, which
    reads `scripts/setup-audit-index.sh`, and `./setup.sh` with no clone. The demo
    also ran `docker compose` before the page named Docker.
    """
    text = QUICKSTART_DOC.read_text()
    sections = re.split(r"(?m)^(?=## )", text)
    demo = next(s for s in sections if s.startswith("## 0. Demo"))
    assert "Docker" in demo.split("```", 1)[0], "the demo names Docker before its command"
    rest = text[text.index(demo) + len(demo) :]
    clone = rest.index("git clone https://github.com/nuk3s/soc-ai.git")
    assert clone < rest.index("scripts/setup-audit-index.sh")
    assert clone < rest.index("./setup.sh")
    numbers = [int(n) for n in re.findall(r"(?m)^## (\d+)\. ", text)]
    assert numbers == list(range(len(numbers))), numbers


DEPLOYMENT_DOC = DOCS_DIR / "DEPLOYMENT.md"


def _fenced_blocks(text: str, lang: str) -> list[str]:
    return re.findall(rf"```{lang}\n(.*?)```", text, flags=re.S)


def test_bare_metal_guide_builds_the_console() -> None:
    """Pins cloud review 3, I14 (1): `frontend/dist` is gitignored and soc-ai mounts
    the console only when the directory exists. The bare-metal guide had no Node
    and no build step, so a clone had no console and `/app` answered 404.
    """
    assert re.search(r"(?m)^dist/$", (REPO_ROOT / ".gitignore").read_text())
    text = DEPLOYMENT_DOC.read_text()
    systemd = text.index("## 5. systemd service")
    assert -1 < text.index("npm ci") < systemd
    assert -1 < text.index("npm run build") < systemd
    assert "nodejs" in text[:systemd]


def test_bare_metal_env_holds_no_variable_reference() -> None:
    """Pins cloud review 3, I14 (2): the unit reads `.env` as an EnvironmentFile,
    and systemd passes `ES_USERNAME=${SO_USERNAME}` as that literal text. The
    environment wins over the `.env` file in Settings, so each ES call failed.
    """
    unit = (REPO_ROOT / "scripts" / "systemd" / "soc-ai.service").read_text()
    assert "EnvironmentFile=/opt/soc-ai/.env" in unit
    for block in _fenced_blocks(DEPLOYMENT_DOC.read_text(), "ini"):
        for line in block.splitlines():
            if not line.lstrip().startswith("#"):
                assert "${" not in line, line


def test_bare_metal_rsync_keeps_the_data_directory_of_the_vm() -> None:
    """Pins cloud review 3, I14 (4): both rsync blocks of the guide excluded
    `evals/` but not `data/`. A dev tree holds `data/soc-ai.db` and the signing
    key, so the documented command overwrote the store and the key of the VM.
    `scripts/deploy.sh` already excludes `/data/`.
    """
    assert "--exclude='/data/'" in (REPO_ROOT / "scripts" / "deploy.sh").read_text()
    blocks = [b for b in _fenced_blocks(DEPLOYMENT_DOC.read_text(), "bash") if "rsync -av" in b]
    assert len(blocks) == 2, "the guide has a first-install rsync and an update rsync"
    for block in blocks:
        assert "--exclude='/data/'" in block


def test_bare_metal_proxy_path_replaces_the_command_of_the_unit() -> None:
    """Pins cloud review 3, I14 (3): the shipped unit hard-codes `--host 0.0.0.0`
    and the TLS files, so `SOC_AI_HOST=127.0.0.1` and blank TLS in `.env` had no
    effect behind Caddy. The guide now gives a drop-in that starts `soc-ai serve`,
    which reads the bind and the TLS settings from the settings.
    """
    unit = (REPO_ROOT / "scripts" / "systemd" / "soc-ai.service").read_text()
    assert "--host 0.0.0.0" in unit
    cli = (REPO_ROOT / "soc_ai" / "cli.py").read_text()
    assert "host=settings.soc_ai_host" in cli
    assert "ssl_certfile=str(settings.soc_ai_tls_cert) if settings.soc_ai_tls_cert" in cli
    text = DEPLOYMENT_DOC.read_text()
    caddy = text[text.index("For a browser-trusted certificate") :]
    caddy = caddy[: caddy.index("\n---")]
    assert "(#proxy-path-unit)" in caddy
    section = text[text.index("### Proxy path unit") :]
    section = section[: section.index("\n---")]
    assert "ExecStart=\\nExecStart=/opt/soc-ai/.venv/bin/soc-ai serve" in section
    assert "/etc/systemd/system/soc-ai.service.d/" in section
    assert "sudo systemctl daemon-reload" in section


_MIRROR_EXCLUDE = REPO_ROOT / "scripts" / "public-mirror-exclude.txt"


def _mirror_excludes() -> list[str]:
    lines = _MIRROR_EXCLUDE.read_text().splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def _contributing_mirror_section() -> tuple[str, str]:
    """The section on the public mirror, and the rest of CONTRIBUTING.md."""
    text = (REPO_ROOT / "CONTRIBUTING.md").read_text()
    start = text.index("## Public mirror")
    end = text.index("\n## ", start + 1)
    return text[start:end], text[:start] + text[end:]


def test_contributing_states_the_public_mirror() -> None:
    """Pins cloud review 3, I16k: CONTRIBUTING.md did not say that GitHub is a
    mirror of a private repository. The guide now has a section on the mirror.
    """
    section, _ = _contributing_mirror_section()
    for path in (
        "scripts/build-public-mirror.sh",
        "scripts/public-mirror-exclude.txt",
        "docs/dev/",
    ):
        assert path in section, path
    assert "A contributor works on the public tree." in section
    # Owner default of I16k: a pull request on GitHub is accepted and ported.
    assert "The maintainer applies an accepted pull request to the canonical repository." in section


@pytest.mark.skipif(
    not _MIRROR_EXCLUDE.is_file(), reason="the public mirror leaves out the exclude list"
)
def test_contributing_names_no_path_that_the_mirror_leaves_out() -> None:
    """Pins cloud review 3, I16k: CONTRIBUTING.md told a contributor to edit
    `scripts/build-public-mirror.sh`, which the mirror leaves out. Outside the
    section on the mirror, the guide names no path that the mirror leaves out,
    because a contributor on GitHub cannot see one.
    """
    _, rest = _contributing_mirror_section()
    excludes = _mirror_excludes()
    assert "scripts/build-public-mirror.sh" in excludes, "the exclude list moved"
    for path in excludes:
        assert path.rstrip("/") not in rest, path


def test_sizing_page_numbers_match_their_sources() -> None:
    """Pins the sizing page of cloud review 3, I16j. Each number on the page names
    a file of the repository. This test reads each such file, so a change of a
    default or a limit fails here until the page follows.
    """
    import yaml
    from soc_ai.audit.logger import _AUDIT_INDEX_SETTINGS
    from soc_ai.config import Settings
    from soc_ai.doctor import _DISK_MIN_FREE_BYTES, _DISK_MIN_FREE_FRACTION

    page = re.sub(r"\s+", " ", (DOCS_DIR / "SIZING.md").read_text())
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text())
    app = compose["services"]["soc-ai"]
    assert app["deploy"]["resources"]["limits"]["memory"] == "3G"
    assert "| Memory limit of the container | 3 GB |" in page
    assert app["deploy"]["resources"]["reservations"]["memory"] == "256M"
    assert "| Memory reservation of the container | 256 MB |" in page
    assert "cpus" not in app["deploy"]["resources"]["limits"]
    assert app["logging"]["options"] == {"max-size": "50m", "max-file": "5"}
    assert "5 files of 50 MB, so 250 MB at most" in page
    for name in ("caddy", "postgres"):
        assert compose["services"][name]["logging"]["options"] == {
            "max-size": "20m",
            "max-file": "3",
        }
    assert "3 files of 20 MB each" in page
    unit = (REPO_ROOT / "scripts" / "systemd" / "soc-ai.service").read_text()
    assert not re.search(r"(?m)^(MemoryMax|MemoryHigh|CPUQuota)=", unit)
    compose_text = re.sub(r"\n\s*#\s*", " ", (REPO_ROOT / "docker-compose.yml").read_text())
    assert "6,631 times in nine days" in compose_text
    assert "6,631 times in nine days" in page
    assert "4 vCPU, 8 GB RAM and 20 GB disk" in DEPLOYMENT_DOC.read_text()

    defaults = {name: field.default for name, field in Settings.model_fields.items()}
    rows = {
        "auto_triage_schedule_interval_minutes": 5,
        "auto_triage_max_targets": 25,
        "lead_auto_hunt_concurrency": 2,
        "agent_tool_calls_limit": 25,
        "agent_request_limit": 18,
    }
    for name, value in rows.items():
        assert defaults[name] == value, name
        assert f"| `{name}` | {value} |" in page, name
    assert defaults["auto_triage_schedule_enabled"] is False
    assert defaults["soc_ai_database_pool_size"] == 10
    assert "keeps 10 connections by default" in page
    assert defaults["model_context_window_tokens"] == 0
    assert "`MODEL_CONTEXT_WINDOW_TOKENS` is 0 by default" in page

    assert _AUDIT_INDEX_SETTINGS["index"]["number_of_shards"] == 1
    assert _AUDIT_INDEX_SETTINGS["index"]["number_of_replicas"] == 0
    assert "one shard and no replica" in page
    assert _DISK_MIN_FREE_BYTES == 2 * 1024**3
    assert _DISK_MIN_FREE_FRACTION == 0.15
    assert "less than 15% or less than 2 GiB" in page


def test_uninstall_page_names_what_the_install_leaves() -> None:
    """Pins the uninstall page of cloud review 3, I16j. The page must name each
    named volume of the compose files, each unit file, the cron file, the Caddy
    trust file and the audit template that the install creates.
    """
    import yaml
    from soc_ai.config import Settings

    page = (DOCS_DIR / "UNINSTALL.md").read_text()
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text())
    for volume in compose["volumes"]:
        assert f"`{volume}`" in page, volume
    llm = yaml.safe_load((REPO_ROOT / "docker-compose.llm.yml").read_text())
    assert llm["networks"]["default"]["external"] is True
    assert page.index("docker-compose.llm.yml down") < page.index("--profile postgres down")
    for unit in ("soc-ai.service", "soc-ai-blocklists.service", "soc-ai-blocklists.timer"):
        assert (REPO_ROOT / "scripts" / "systemd" / unit).exists(), unit
        assert f"/etc/systemd/system/{unit}" in page, unit
    assert "/etc/systemd/system/soc-ai.service.d" in page
    assert "/etc/cron.d/soc-ai-blocklists" in (REPO_ROOT / "setup.sh").read_text()
    assert "/etc/cron.d/soc-ai-blocklists" in page
    proxy = (REPO_ROOT / "scripts" / "tls-proxy.sh").read_text()
    for anchor in (
        "/etc/pki/ca-trust/source/anchors/soc-ai-caddy.crt",
        "/usr/local/share/ca-certificates/soc-ai-caddy.crt",
    ):
        assert anchor in proxy and anchor in page, anchor
    alias = Settings.model_fields["audit_index_alias"].default
    assert f"'_index_template/{alias}-template'" in page
    logger = (REPO_ROOT / "soc_ai" / "audit" / "logger.py").read_text()
    assert 'name=f"{alias}-template"' in logger
    assert "includehost|removehost" in (DOCS_DIR / "SECURITY-ONION-SETUP.md").read_text()
    assert "so-firewall removehost" in page


# R36 of the final review: four statements that the code contradicts.
@pytest.mark.parametrize(
    "path", ["docs/DOCKER.md", "docs/quickstart.md", "docs/SECURITY-ONION-SETUP.md"]
)
def test_each_guide_states_what_a_stopped_write_shows(path: str) -> None:
    from soc_ai.tools.write_exec import audit_stopped_text

    text = " ".join((REPO_ROOT / path).read_text(encoding="utf-8").replace("\n>", " ").split())
    shown = "soc-ai could not write the audit record of this action, so it stopped the action."
    assert audit_stopped_text("denied").startswith(shown)
    assert shown in text
    assert "do nothing" not in text
    assert "the failure shows no error" not in text


def test_the_quickstart_states_the_default_of_the_packet_fetch() -> None:
    from soc_ai.config import Settings

    text = " ".join((REPO_ROOT / "docs/quickstart.md").read_text(encoding="utf-8").split())
    assert Settings.model_fields["pcap_enabled"].default is False
    assert "Zeek and PCAP context" not in text
    assert "Packet fetch is off by default." in text


@pytest.mark.parametrize("path", ["docs/DOCKER.md", "docs/DEPLOYMENT.md"])
def test_no_health_example_names_an_old_release(path: str) -> None:
    text = (REPO_ROOT / path).read_text(encoding="utf-8")
    assert '"version":"<version>"' in text
    assert re.search(r'"version":"\d', text) is None
    assert "This release adds a fifth named volume" not in text


def test_docker_guide_claims_no_zero_egress_for_the_nightly_eval() -> None:
    """The local mode still sends the alert data to the analyst model on the gateway.
    The help of `soc-ai eval-nightly` sends the reader to this page."""
    guide = _normalized_whitespace((REPO_ROOT / "docs" / "DOCKER.md").read_text())
    assert "Otherwise soc-ai uses the local mode, with no Oracle call." in guide
    assert "zero-egress" not in guide


def test_the_safety_model_names_each_read_that_can_send_the_case_comment() -> None:
    """ensure_fresh posts the case comment after a rebuild, and four reads call it.
    The page named the read of the campaign list only."""
    source = (REPO_ROOT / "soc_ai/api/webui/routes_campaigns.py").read_text(encoding="utf-8")
    handlers = re.split(r"(?m)^(?=@router\.)", source)[1:]
    reads = [h for h in handlers if h.startswith("@router.get(") and "ensure_fresh(" in h]
    assert len(reads) > 1
    text = " ".join((REPO_ROOT / "docs/SAFETY_MODEL.md").read_text(encoding="utf-8").split())
    assert "on each read or change of a campaign that rebuilds the campaigns" in text
    assert "a read of one campaign and a change of a campaign can run it" in text


def test_the_security_policy_does_not_claim_a_complete_oracle_redaction() -> None:
    """soc_ai/oracle/sanitize.py replaces the forms that its rules know. A bare
    codename and other forms leave in clear, as the same page states."""
    text = " ".join((REPO_ROOT / ".github/SECURITY.md").read_text(encoding="utf-8").split())
    assert "redacts everything" not in text
    assert "soc-ai replaces the internal identifiers that its rules find before it sends" in text


def test_the_guide_names_the_time_limit_of_an_investigation() -> None:
    """soc_ai/main.py waits for investigation_run_timeout_s and the margin. The
    changelog names the setting the time limit, so the guide does too."""
    from soc_ai.main import INVESTIGATION_REAP_MARGIN_MIN

    text = " ".join((REPO_ROOT / "docs/WEBUI_GUIDE.md").read_text(encoding="utf-8").split())
    assert "run limit" not in text
    assert (
        "When the time limit `investigation_run_timeout_s` is longer, the check waits for the "
        f"time limit and {INVESTIGATION_REAP_MARGIN_MIN} more minutes."
    ) in text


def test_the_env_example_names_the_time_limits_of_an_investigation_and_a_hunt() -> None:
    """Settings.investigation_run_timeout_s bounds all turns of one investigation, and
    Settings.hunt_run_timeout_s bounds one hunt. The guide and
    the changelog name the first one the time limit."""
    from soc_ai.config import Settings

    text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "whole-run" not in text.lower()
    for comment, field in (
        (
            "# Time limit of an interactive investigation, for all turns together.",
            "investigation_run_timeout_s",
        ),
        (
            "# Time limit of a background hunt. It is larger, because a hunt sweeps"
            "\n# many alerts.",
            "hunt_run_timeout_s",
        ),
    ):
        default = Settings.model_fields[field].default
        assert f"{comment}\n# {field.upper()}={default}\n" in text


def _testbed_fault_row(state: str) -> str:
    """The row of one fault state of the grid in the guide of the test harness."""
    page = (REPO_ROOT / "scripts" / "testbed" / "README.md").read_text(encoding="utf-8")
    [row] = [line for line in page.splitlines() if line.startswith(f"| `{state}` |")]
    return row


def test_the_testbed_guide_states_one_case_for_two_presses_with_no_answer() -> None:
    """The row said that a second press opens a second case. A test agent then read the
    hold of the alert as a defect."""
    from soc_ai.store.escalations import SETTLING

    row = _testbed_fault_row("write-lost")
    assert "opens a second case" not in row
    assert "A second case is a defect." in row
    assert f"For {int(SETTLING.total_seconds() // 60)} minutes, a second press opens no case" in row


def test_the_testbed_guide_states_the_time_of_the_header_status() -> None:
    """The row said about 30 seconds. The header polls each 60 seconds, and the server
    keeps a result for 15 seconds."""
    from soc_ai.api.webui.routes_meta import _HEALTH_PROBE_TTL_S

    src = REPO_ROOT / "frontend" / "src"
    # The header reads the shared state, so the pace is in the reader of that state.
    assert "useSystemState()" in (src / "shell" / "Topbar.tsx").read_text(encoding="utf-8")
    reader = (src / "lib" / "systemState.tsx").read_text(encoding="utf-8")
    found = re.search(r"^export const HEALTH_POLL_MS = ([\d_]+);", reader, re.MULTILINE)
    assert found
    longest = int(found.group(1)) // 1000 + int(_HEALTH_PROBE_TTL_S)
    assert f"after at most about {longest} seconds" in _testbed_fault_row("remote-skipped")


# ---------------------------------------------------------------------------
# The times of the public demo == soc_ai/demo/limits.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("page", ["quickstart.md", "SAFETY_MODEL.md"])
def test_the_docs_state_each_end_of_a_demo_copy(page: str) -> None:
    from soc_ai.demo import limits

    text = " ".join((REPO_ROOT / "docs" / page).read_text(encoding="utf-8").split())
    assert (
        f"copy ends after {limits.COPY_IDLE_SECONDS // 60} minutes with no action, "
        f"after {limits.COPY_LIFE_SECONDS // 3600} hours, or when the demo restarts or sleeps. "
        f"A full demo can end a copy after {limits.COPY_EVICT_IDLE_SECONDS // 60} minutes "
        "with no action."
    ) in text


_LOAD_PAGE = REPO_ROOT / "docs" / "dev" / "demo-load.md"
_needs_the_load_page = pytest.mark.skipif(
    not _LOAD_PAGE.exists(), reason="docs/dev is not part of the public tree"
)


@_needs_the_load_page
def test_the_load_page_states_each_limit_of_a_demo_client() -> None:
    from soc_ai.demo import limits

    page = _LOAD_PAGE.read_text(encoding="utf-8")
    none = "no limit of its own"
    in_gate = limits.REQUESTS_AT_WORK + limits.REQUESTS_WAITING
    rows: dict[str, tuple[object, object, object]] = {
        "New copies in one minute": (
            limits.NEW_COPIES_PER_MINUTE_PER_COOKIE,
            limits.NEW_COPIES_PER_MINUTE_PER_ADDRESS,
            limits.NEW_COPIES_PER_MINUTE,
        ),
        "Open copies": (
            1,
            limits.COPIES_PER_ADDRESS,
            f"`SOC_AI_DEMO_COPIES`, {limits.HOSTED_COPIES} in this file",
        ),
        "Investigations at one time": (
            limits.INVESTIGATIONS_AT_ONCE_PER_COPY,
            limits.INVESTIGATIONS_AT_ONCE_PER_ADDRESS,
            limits.INVESTIGATIONS_AT_ONCE,
        ),
        "Requests at work": (
            limits.REQUESTS_AT_WORK_PER_COOKIE,
            limits.REQUESTS_AT_WORK_PER_ADDRESS,
            limits.REQUESTS_AT_WORK,
        ),
        "Requests at work and waiting": (
            limits.REQUESTS_IN_GATE_PER_COOKIE,
            limits.REQUESTS_IN_GATE_PER_ADDRESS,
            in_gate,
        ),
        "Requests in the app": (none, limits.REQUESTS_HELD_PER_ADDRESS, limits.REQUESTS_HELD),
        "Requests that wait for a body": (
            none,
            none,
            f"{limits.BODIES_AWAITED}, for {limits.BODY_SECONDS:g} s",
        ),
        "Refused first actions that cost no new copy, in one minute": (
            limits.REFUSED_FIRST_WRITES_PER_MINUTE,
            limits.REFUSED_FIRST_WRITES_PER_MINUTE_PER_ADDRESS,
            none,
        ),
    }
    for name, (cookie, address, total) in rows.items():
        assert f"| {name} | {cookie} | {address} | {total} |" in page
    text = " ".join(page.split())
    held_by_all = -(-limits.FREE_PLAN_COPIES // limits.COPIES_PER_ADDRESS)
    assert f"With {limits.FREE_PLAN_COPIES} copies, {held_by_all} addresses can hold all" in text
    assert f"in use for {limits.ADDRESS_IN_USE_SECONDS // 60} minutes after its last" in text
    assert f"had no action for {limits.COPY_EVICT_IDLE_SECONDS // 60} minutes" in text
    assert (
        f"{limits.WRITES_PER_COPY} writes, {limits.INVESTIGATIONS_PER_COPY} investigations, "
        f"{limits.CASES_PER_COPY} cases, and {limits.WRITES_PER_MINUTE} writes in one minute. "
        f"They end {limits.COPY_LIFE_SECONDS // 3600} hours after the first copy"
    ) in text


@_needs_the_load_page
def test_the_load_page_states_each_limit_of_a_connection() -> None:
    from scripts.demo import load_check
    from soc_ai.demo import guard, limits

    page = _LOAD_PAGE.read_text(encoding="utf-8")
    speed = limits.FILE_BYTES_PER_SECOND // 1024
    most = limits.HEAD_SECONDS
    for row in (
        f"| A connection with no request | {most:g} s |",
        f"| A slow body, with or without a stated size | {limits.BODY_SECONDS:g} s from",
        f"| A body that no route reads | {limits.BODY_STOP_SECONDS:g} s |",
        f"| A file that waits for its place | {limits.FILE_WAIT_SECONDS:g} s |",
        f"| A request with no answer yet | {limits.WORK_SECONDS:g} s |",
        f"| A client that takes an answer slowly | {limits.TAKE_SECONDS:g} s, and 1 s more",
        f"| {limits.FILE_FREE_SECONDS:g} s, and then {speed} KB in one second |",
        f"| All parts of one request | {limits.REQUEST_SECONDS:g} s |",
        f"| Open connections of the process | {limits.CONNECTIONS} |",
        # The bounds of the load check.
        f"| The longest connection with a slow body | {load_check.MAX_BODY_SECONDS:g} s |",
        f"| The longest connection with a slow reader | {load_check.MAX_ANSWER_SECONDS:g} s |",
        f"gives their places back in {load_check.GONE_CLIENT_SECONDS:g} s |",
        f"has the console in {load_check.VISITOR_CONSOLE_SECONDS:g} s and gets no refusal |",
        f"loses its place after {load_check.Holder(0).may_keep():g} s, and 1 s more for each",
    ):
        assert row in page
    text = " ".join(page.split())
    waits = guard.REFUSE_OVERLOAD.retry_after, guard.REFUSE_SHARE.retry_after
    assert f"The time is {waits[0]} s with status 503, and {waits[1]} s with status 429." in text


@pytest.mark.parametrize("page", ["CHANGELOG.md", "docs/releases/1.6.3.md"])
def test_the_release_texts_state_the_rule_for_a_slow_download(page: str) -> None:
    """The numbers of 1.6.3. A later release that changes a limit removes this test."""
    from soc_ai.demo import limits

    text = " ".join((REPO_ROOT / page).read_text(encoding="utf-8").split())
    assert limits.FILE_PATIENCE_SECONDS == limits.FILE_FREE_SECONDS_CROWDED == 1
    assert (
        "The rule starts when a file waits for more than 1 second. Each download then has "
        f"{limits.FILE_FREE_SECONDS:g} seconds with no demand, or 1 second when more than "
        f"{limits.FILES_HELD} files wait. After that time, it needs a mean speed of "
        f"{limits.FILE_BYTES_PER_SECOND // 1024} KB in one second."
    ) in text
    assert f"at most {limits.CONNECTIONS} open connections" in text
    assert f"in its first {limits.YOUNG_SECONDS:g} seconds does not end first" in text


def test_the_guide_states_the_parts_of_needs_you_in_the_order_of_the_page() -> None:
    """The numbered list of the guide kept the sentence about the sweeps after the
    header lost it, and it did not name the counts line (plan 1.7.0-rc2, P-01)."""
    guide = (REPO_ROOT / "docs/WEBUI_GUIDE.md").read_text(encoding="utf-8")
    section = guide.split("\n## Needs you\n", 1)[1].split("\n## ", 1)[0]
    order = section.split("\n### ", 1)[0]
    page = (REPO_ROOT / "frontend/src/screens/NeedsYou.tsx").read_text(encoding="utf-8")
    page = page[page.index('title="Needs you"') :]
    parts = {
        "The header": 'tour="queue-header"',
        "The counts line": "<NeedsYouCounts",
        "The fault line": "<SystemFaultLine",
        "The type filters": "<FilterChips",
    }
    named = re.findall(r"^\d+\. \*\*(.+?)\.\*\*", order, flags=re.MULTILINE)
    assert named[: len(parts)] == list(parts)
    places = [page.index(mark) for mark in parts.values()]
    assert places == sorted(places)
    assert "sweeps of Alerts added" not in " ".join(section.split())
