"""Dependency-surface health checks behind ``soc-ai doctor``.

One command an installer/operator runs right after setup — or when something is
wrong — that probes every external dependency the app needs (config, the local
store + migration head, the Security Onion API, Elasticsearch, the audit write
grant, the read of the audit chain head, whether an audit record can land,
index-pattern dataset coverage, the LiteLLM gateway, and the analyst model's
actual fitness) and returns structured pass/fail results. Pure logic lives
here; ``soc_ai.cli`` owns argparse and the table/JSON printing.

One check looks inward instead of upstream: ``check_prompt_assets`` grades the
files this deployment's own system prompts are built from. It is here because
a doctor that only ever probes upstreams cannot see a packaging fault, and one
of those shipped an image whose prompts told the model the query language was
unavailable while every other row passed.

Design rules (mirrors ``soc_ai.webui.probes``):

- Every check is ISOLATED — it never raises, and one failing upstream never
  blocks the other checks (the network checks run concurrently).
- Every check is BOUNDED by a short timeout so a hung upstream degrades to a
  clear FAIL line, never a hang.
- Every failing line carries a ``hint`` naming what to do about it.
- No detail string may carry a secret — the reused probe helpers
  (:func:`soc_ai.webui.probes._safe_reason` / ``_scrub``) strip
  credential-shaped substrings.
- A check that reaches past ``ElasticClient`` into the raw ``_client``
  namespace (``check_audit_write_privileges`` does, for ``security``) owns
  the partial-read guard ``ElasticClient.search`` would otherwise have
  applied — go through ``elastic.search(...)`` instead whenever the call has
  a search-shaped equivalent, so a half-read grid can't be misread as a real
  answer (see ``GridPartialResultsError``).

Exit-code contract (:func:`exit_code`): 0 iff no check FAILed. WARN and INFO
never fail the doctor — they flag things that degrade gracefully.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import shutil
import socket
import ssl
import struct
import time
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from alembic.script import ScriptDirectory
from elastic_transport import ConnectionTimeout as EsConnectionTimeout
from elasticsearch import ApiError, AuthenticationException
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncConnection

from soc_ai.audit.write_health import AUDIT_STOPS
from soc_ai.config import DEFAULT_ALERTS_QUERY, Settings, url_without_credentials
from soc_ai.enrichment.blocklists import FEED_PROFILES
from soc_ai.errors import OqlValidationError, SoAuthError
from soc_ai.so_client.auth import make_auth
from soc_ai.so_client.elastic import ElasticClient, GridPartialResultsError
from soc_ai.store.audit_outbox import MAX_WAITING
from soc_ai.store.db import (
    SQLITE_FILENAME,
    _migration_config,
    describe_store,
    is_postgres_url,
    make_engine,
    make_sessionmaker,
    store_url,
)
from soc_ai.webui import alerts_query as aq
from soc_ai.webui.probes import (
    PROBE_BUDGET_S,
    _safe_reason,
    _scrub,
    list_gateway_models,
    probe_model_fitness,
    unmeasured_failed_legs,
)

if TYPE_CHECKING:
    from soc_ai.audit.write_health import Outlook

CheckStatus = Literal["PASS", "WARN", "FAIL", "INFO"]


@dataclass
class CheckResult:
    """One doctor check outcome.

    ``hint`` is the actionable half of a non-PASS line — what the operator
    should DO about it (empty when nothing needs doing).
    """

    name: str
    status: CheckStatus
    detail: str
    hint: str = ""

    def as_dict(self) -> dict[str, str]:
        """JSON-friendly shape for ``soc-ai doctor --json``."""
        return {"name": self.name, "status": self.status, "detail": self.detail, "hint": self.hint}


def exit_code(results: list[CheckResult], *, strict: bool = False) -> int:
    """Process exit code: 0 iff no REQUIRED check failed (WARN/INFO pass).

    ``strict`` additionally fails on WARN. It is opt-in and stays that way: a
    monitor keyed on this exit status has been reading 0-with-warnings as
    success for the life of the tool, and silently starting to page it would be
    a worse defect than the one it fixes. But the reverse — a deployment warning
    that thirty-three alerts a day never reach the queue, on a doctor that exits
    0 — is exactly how a WARN band becomes decorative. So the strict answer is
    available to anyone who wants their automation to see it, without changing
    what anyone's existing automation sees.
    """
    if any(r.status == "FAIL" for r in results):
        return 1
    return 1 if strict and any(r.status == "WARN" for r in results) else 0


# What failing audit writes cost with audit_fail_closed off. The doctor states
# the limit of the queue, because a missing grant lasts until someone adds it.
_AUDIT_WAITS = (
    f"soc-ai keeps up to {MAX_WAITING:,} audit records until an audit write succeeds, "
    "and it loses each record after that."
)

# Per-check wall-clock bounds (seconds). Each check is wrapped in
# ``asyncio.wait_for`` so a hung upstream becomes a FAIL line quickly; a DOWN
# service (connection refused) fails near-instantly regardless. The fitness
# probe self-bounds at probes._FITNESS_TOTAL_TIMEOUT_S — the wrapper here must
# sit ABOVE that bound, or doctor cancels a healthy probe mid-leg and reports
# its own impatience as a model failure (this happened: the wrapper sat at 40s
# while the probe's own budget had grown to 100s, then 130s).
# getaddrinfo has no timeout parameter, so a slow resolver alone can burn ~5s;
# add ~5s for connect plus the TLS handshake, per target. The three targets
# run CONCURRENTLY (see check_upstream_reachability), so 15s bounds the
# slowest SINGLE target with headroom rather than the sum of three — without
# that headroom, one slow probe collapses all three named rows into one
# generic "check timed out" FAIL instead of naming which target is slow.
_REACH_TIMEOUT_S = 15.0
_STORE_TIMEOUT_S = 10.0
_SO_TIMEOUT_S = 8.0
_ES_TIMEOUT_S = 8.0
_AUDIT_TIMEOUT_S = 8.0  # one _has_privileges call — same cost profile as the ES check
# One existence read, then a health report and an index listing at the same
# time: two round trips of the probe budget, and headroom.
_AUDIT_WRITES_TIMEOUT_S = 2 * PROBE_BUDGET_S + 2.0
# 3 CONCURRENT searches, and one more attempt after a timeout: the worst case
# is two 5 s round trips.
_COVERAGE_TIMEOUT_S = 12.0
_ALERT_FILTER_TIMEOUT_S = 8.0  # same shape: 4 CONCURRENT size=0 counts, one round trip
_GATEWAY_TIMEOUT_S = 12.0  # list_gateway_models carries its own 10s HTTP timeout
_ORACLE_ROUTE_TIMEOUT_S = 10.0  # one indexed read of the store, newest first
_FITNESS_TIMEOUT_S = 150.0  # probes._FITNESS_TOTAL_TIMEOUT_S (130s) + headroom
# The audit chain row verifies the last 24 h under its own short bound and
# reports INFO "not checked" when the grid is slow. The _isolated wrapper sits
# above that bound, so a slow grid never reads as a FAIL of the chain.
_AUDIT_CHAIN_TIMEOUT_S = 15.0
_AUDIT_CHAIN_WRAP_S = _AUDIT_CHAIN_TIMEOUT_S + 5.0
# A day of a busy deployment is about 25 000 records; the bound keeps the row
# cheap on a grid that writes far more.
_AUDIT_CHAIN_MAX_RECORDS = 100_000

# Client-side per-request timeout for the doctor's ES calls — deliberately
# tighter than the app's es_request_timeout_s (30s) so a slow/wedged cluster
# fails fast here, and with retries off (one honest attempt, not 3). It is the
# shared probe budget, the same one the header pill and Test ES wait for.
_ES_REQUEST_TIMEOUT_S = int(PROBE_BUDGET_S)


def _probe_client(settings: Settings) -> ElasticClient:
    """A narrowed-timeout, no-retry :class:`ElasticClient` for doctor probes.

    Mirrors ``check_elasticsearch``'s own narrowing below: tight client-side
    timeout and retries off, so a slow/wedged cluster fails fast here (one
    honest attempt) instead of riding the app's normal ``es_request_timeout_s``
    x ``es_max_retries`` retry budget.
    """
    return ElasticClient(
        settings.model_copy(
            update={"es_request_timeout_s": _ES_REQUEST_TIMEOUT_S, "es_max_retries": 0}
        )
    )


# ── Check 1: config ──────────────────────────────────────────────────────────


def check_config() -> tuple[Settings | None, CheckResult]:
    """Settings parse from env/.env — names the offending field(s) on failure."""
    try:
        settings = Settings()  # type: ignore[call-arg]  # required fields come from env/.env
    except ValidationError as exc:
        problems = ". ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'settings'}: {err['msg']}"
            for err in exc.errors()
        )
        return None, CheckResult(
            "config",
            "FAIL",
            _scrub(f"the settings failed validation. {problems}"),
            hint="Fix the named fields in .env. See .env.example for the full surface.",
        )
    except Exception as exc:  # unreadable .env, bad encoding, … — still a graded FAIL
        return None, CheckResult(
            "config",
            "FAIL",
            _safe_reason(exc),
            hint="Check that .env exists and is readable. Every line must parse as KEY=value.",
        )
    return settings, CheckResult("config", "PASS", "settings loaded from env/.env.")


async def apply_persisted_overrides(settings: Settings) -> list[str]:
    """Lay the config console's saved overrides onto *settings*. Returns the keys applied.

    The doctor's whole value is grading what the app is actually running, and
    until this ran it graded the environment file alone. The two diverge in
    normal use: on a deployed instance ``ORACLE_MODEL`` was one model in the
    file and another in ``config_overrides``, and the running app used the
    second. Without this the doctor probes the gateway for a model nothing
    asks for, and keeps warning about an alerts filter the operator has already
    fixed in the console, which is the one place its own hint sends them.

    Same order the app uses at startup (``soc_ai.main._init_store``): the
    environment builds the singleton, saved overrides are set over it.

    Fail-soft in every direction. A fresh install has no store yet, and
    ``check_store`` is the row that reports a missing or broken one; a read
    failure here must not take the doctor down or turn a config PASS into a
    FAIL. Secrets are skipped (no ``secret_box``), leaving the environment
    value standing, which is what ``apply_to_settings`` already does.
    """
    # Local imports: the store layer pulls in the whole ORM, and `soc-ai doctor`
    # should not pay for it before check 1 has established there is a config.
    from soc_ai.store.config_overrides import (  # noqa: PLC0415
        apply_to_settings,
        load_overrides,
    )
    from soc_ai.store.db import make_sessionmaker  # noqa: PLC0415

    # A SQLite store that does not exist yet has no overrides. A PostgreSQL
    # store has no file to ask, so the read below answers, and fails soft.
    engine = None
    try:
        if (
            not is_postgres_url(store_url(settings))
            and not (settings.soc_ai_data_dir / SQLITE_FILENAME).exists()
        ):
            return []
        engine = make_engine(settings)
        async with make_sessionmaker(engine)() as db:
            overrides = await load_overrides(db)
        return apply_to_settings(settings, overrides, secret_box=None)
    except Exception:
        return []
    finally:
        if engine is not None:
            with contextlib.suppress(Exception):
                await engine.dispose()


# ── Check 1b: upstream reachability (DNS vs TCP/firewall vs TLS trust) ───────

# check_so_api / check_elasticsearch / check_gateway below each report a dead
# upstream as one undifferentiated "unreachable" — accurate, but it leaves the
# operator guessing which of three unrelated fixes applies. The two documented
# onboarding traps are hostname resolution failing INSIDE the container's
# bridge network (a host that resolves fine from the operator's own shell may
# not resolve from inside Docker) and a private/self-signed CA the container
# doesn't trust — both today only ever surface as a failed first hunt. This
# check classifies the LAYER (DNS / TCP-reach-or-firewall / TLS-trust) so each
# FAIL line names its one fix instead of sending the operator down the wrong
# troubleshooting path.

# "dns" is one shared string (one resolver, inside one container, regardless
# of which upstream). "reach" and "tls" are NOT shared: SO/ES sit behind the
# SO firewall and have a *_CA_BUNDLE knob, but the gateway (LiteLLM) is a
# different service entirely — telling an operator to pinhole the SO firewall
# for a dead LiteLLM box, or to set a LITELLM_CA_BUNDLE that doesn't exist in
# Settings, would send them nowhere. Keyed by (target slug, failure kind) so
# each FAIL line's hint names the fix that actually applies to that target.
_REACH_DNS_HINT = (
    "This container cannot resolve the hostname. Use an IP address in .env. You can "
    "also add an extra_hosts entry for it in docker-compose.yml."
)
# A refusal means nothing listens on the port: the SO firewall drops a packet,
# it does not refuse it. So a refusal names the setting that holds the
# address, and only a timeout or a missing route gets the firewall advice
# (dogfood 2026-10-19, H1-D20: "Connection refused" got the pinhole hint, and
# the SO row named the Elasticsearch port).
_REACH_REFUSED_HINT = "Nothing listens on the address. Check {setting} and that {service} runs."
_REACH_SO_FIREWALL_HINT = (
    "The connection timed out or has no route. Allow this host through the SO firewall "
    "to the SO API port. See docs/SECURITY-ONION-SETUP.md, section 0."
)
_REACH_ES_FIREWALL_HINT = (
    "The connection timed out or has no route. Allow this host through the SO firewall "
    "to the Elasticsearch port. That port is TCP 9200 by default. See "
    "docs/SECURITY-ONION-SETUP.md, section 0."
)
_REACH_TLS_FALLBACK_NOTE = "If the endpoint does not serve TLS on this port, use http://."
_REACH_HINTS: dict[tuple[str, str], str] = {
    ("so", "dns"): _REACH_DNS_HINT,
    ("so", "tls"): (
        "Private CA or self-signed certificate. Point SO_CA_BUNDLE at the CA, "
        "or set SO_VERIFY_SSL=false if you accept unverified TLS. " + _REACH_TLS_FALLBACK_NOTE
    ),
    ("so", "reach"): _REACH_SO_FIREWALL_HINT,
    ("so", "refused"): _REACH_REFUSED_HINT.format(
        setting="SO_HOST", service="the Security Onion API"
    ),
    ("es", "dns"): _REACH_DNS_HINT,
    ("es", "tls"): (
        "Private CA or self-signed certificate. Point ES_CA_BUNDLE at the CA, "
        "or set ES_VERIFY_SSL=false if you accept unverified TLS. " + _REACH_TLS_FALLBACK_NOTE
    ),
    ("es", "reach"): _REACH_ES_FIREWALL_HINT,
    ("es", "refused"): _REACH_REFUSED_HINT.format(setting="ES_HOSTS", service="Elasticsearch"),
    ("gateway", "dns"): _REACH_DNS_HINT,
    ("gateway", "tls"): (
        "Self-signed or private-CA gateway cert. Set LITELLM_VERIFY_SSL=false if you "
        "accept unverified TLS to the gateway. " + _REACH_TLS_FALLBACK_NOTE
    ),
    ("gateway", "reach"): (
        "The connection timed out or has no route. Check LITELLM_BASE_URL and the "
        "network path to the model gateway. On a Docker install, the address must "
        "answer from inside the soc-ai container."
    ),
    ("gateway", "refused"): _REACH_REFUSED_HINT.format(
        setting="LITELLM_BASE_URL", service="the model gateway"
    ),
}


def _tls_handshake(sock: socket.socket, host: str) -> None:
    """Isolated so tests can stub the handshake without a real TLS peer."""
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(sock, server_hostname=host):
        pass


def _classify_endpoint(url: str, *, verify_tls: bool, timeout_s: float = 5.0) -> tuple[str, str]:
    """Return ("", detail) when reachable, else (failure_kind, detail).

    Synchronous — call through ``asyncio.to_thread``.
    """
    first = url.split(",", maxsplit=1)[0].strip()
    parsed = urlparse(first if "//" in first else f"//{first}")
    host = parsed.hostname or first
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    # This call exists PURELY to classify a DNS failure as its own layer —
    # its result is otherwise discarded (see the hostname-connect comment
    # below). NOTE: getaddrinfo has no timeout parameter (a stdlib gap, no
    # fix available); a blackholed resolver stalls THIS worker thread past
    # timeout_s. _isolated still caps the ROW at _REACH_TIMEOUT_S via
    # asyncio.wait_for, so the doctor's output is never late — but the
    # underlying thread keeps blocking until the resolver eventually answers
    # or errors, which process shutdown may have to wait on.
    try:
        socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        # UnicodeError: getaddrinfo raises it for a >63-char DNS label, which
        # pydantic's AnyHttpUrl accepts without complaint — without this arm,
        # one such URL falls through to the generic OSError arm below and
        # collapses all three rows into a single undifferentiated FAIL
        # instead of naming it a DNS problem.
        return "dns", f"{host}: DNS resolution failed inside the container: {exc}"
    try:
        # Connect by HOSTNAME, not a resolved address pinned to whichever
        # entry getaddrinfo happened to sort first: create_connection does
        # its own resolution and tries every returned address in turn (AAAA
        # then A), so a dual-stack host on a v4-only network connects the
        # same way the app's own HTTP client would, instead of hard-failing
        # on an address the app itself would have skipped past.
        with socket.create_connection((host, port), timeout=timeout_s) as sock:
            if parsed.scheme == "https" and verify_tls:
                _tls_handshake(sock, host)
    except ssl.SSLCertVerificationError as exc:
        return "tls", f"{host}:{port}: TLS verification failed: {exc}"
    except ssl.SSLError as exc:
        # Broader than a cert-trust failure: the TCP connection succeeded but
        # the peer didn't speak TLS at all (e.g. an http-only service sitting
        # behind an https:// URL). Order matters — SSLCertVerificationError
        # is an SSLError subclass, so this arm MUST come after it, and both
        # MUST come before the OSError arm (SSLError is also an OSError).
        return "tls", f"{host}:{port}: TLS handshake failed: {exc}"
    except TimeoutError:  # socket.timeout is TimeoutError as of Python 3.10
        return "reach", f"{host}:{port}: connection timed out"
    except ConnectionRefusedError as exc:
        return "refused", f"{host}:{port}: {exc.strerror or exc}"
    except OSError as exc:
        return "reach", f"{host}:{port}: {exc.strerror or exc}"
    return "", f"{host}:{port} resolves and connects"


async def check_upstream_reachability(settings: Settings) -> list[CheckResult]:
    """Layer-classified reachability for the three upstreams, each failure with its one fix.

    Runs all three probes CONCURRENTLY via ``asyncio.to_thread`` (``socket``
    has no asyncio-native API) — worst case is ~one 5s probe inside the outer
    ``_REACH_TIMEOUT_S`` bound, not three run in series.
    """
    targets: list[tuple[str, str, str, bool]] = [
        ("SO reachability", "so", str(settings.so_host), bool(settings.so_verify_ssl)),
        (
            "ES reachability",
            "es",
            ",".join(str(host) for host in settings.es_hosts),
            bool(settings.es_verify_ssl),
        ),
        (
            "gateway reachability",
            "gateway",
            str(settings.litellm_base_url),
            bool(settings.litellm_verify_ssl),
        ),
    ]
    outcomes = await asyncio.gather(
        *(
            asyncio.to_thread(_classify_endpoint, url, verify_tls=verify)
            for _, _, url, verify in targets
        )
    )
    es_host_count = len(settings.es_hosts)
    results: list[CheckResult] = []
    for (name, slug, url, verify), (kind, detail) in zip(targets, outcomes, strict=True):
        # A multi-node grid's ES row only ever probes the FIRST configured
        # host (see the comma-join above) — say so on both PASS and FAIL, so
        # a green row doesn't read as "the whole cluster is reachable" when
        # it only ever checked one member of it.
        es_note = ""
        if slug == "es" and es_host_count > 1:
            es_note = f". This is the first of {es_host_count} es_hosts"
        if kind:
            results.append(
                CheckResult(name, "FAIL", f"{detail}{es_note}", hint=_REACH_HINTS[(slug, kind)])
            )
            continue
        first = url.split(",", maxsplit=1)[0].strip()
        scheme = urlparse(first if "//" in first else f"//{first}").scheme
        tls_note = ". TLS verifies" if verify and scheme == "https" else ""
        results.append(CheckResult(name, "PASS", f"{detail}{tls_note}{es_note}"))
    return results


# ── Check 2: local store (DB + migration head + FTS5) ────────────────────────

# The FTS5 tables migrations 0017 / 0018 create, and what the app does without
# each one. Both revisions skip the CREATE VIRTUAL TABLE on a SQLite without
# FTS5 and are stamped applied anyway, so a store first migrated on such a
# Python keeps its head but never gets the index, and nothing retries it later.
_FTS_TABLES: dict[str, str] = {
    "runbook_fts": "runbook search uses the legacy keyword ranker",
    "chat_memory_fts": "chat memory retrieval returns nothing",
}


async def _missing_fts_tables(conn: AsyncConnection) -> list[str]:
    rows = await conn.execute(
        text("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (:a, :b)"),
        {"a": "runbook_fts", "b": "chat_memory_fts"},
    )
    found = {str(row[0]) for row in rows}
    return [name for name in _FTS_TABLES if name not in found]


async def check_store(settings: Settings) -> list[CheckResult]:
    """DB reachable/creatable; Alembic head matches code head; FTS5 available.

    Head derivation mirrors ``tests/test_hunts_store.py::
    test_migration_at_head_is_current``: the DB side is ``alembic_version.
    version_num``, the code side is the migration ScriptDirectory's current
    head. FTS5 absence is a WARN, never a FAIL — runbook/chat retrieval falls
    back to the legacy keyword ranker (see ``soc_ai.store.runbooks``). So is a
    store at head whose FTS tables are missing: SQLite having the module says
    nothing about a store that was migrated before it did.

    A PostgreSQL store (``SOC_AI_DATABASE_URL``) is named by its URL without
    the password, and its search row is INFO: FTS5 is a SQLite module.
    """
    # The SQLite path, or the PostgreSQL URL without its password.
    db_path = describe_store(settings)
    postgres = settings.soc_ai_database_url is not None and bool(
        settings.soc_ai_database_url.get_secret_value().strip()
    )
    code_head = ScriptDirectory.from_config(_migration_config()).get_current_head() or "?"
    try:
        engine = make_engine(settings)
    except Exception as exc:
        return [
            CheckResult(
                "store",
                "FAIL",
                f"soc-ai cannot open the store at {db_path}. {_safe_reason(exc)}",
                hint=(
                    "Check SOC_AI_DATABASE_URL. soc-ai supports postgresql+asyncpg URLs."
                    if postgres
                    else "Check that SOC_AI_DATA_DIR exists. This user must be able to write to it."
                ),
            )
        ]
    results: list[CheckResult] = []
    try:
        async with engine.connect() as conn:
            try:
                row = await conn.execute(text("SELECT version_num FROM alembic_version"))
                db_head = row.scalar_one_or_none()
            except (OperationalError, ProgrammingError):
                # fresh store — no alembic_version table yet. PostgreSQL raises
                # ProgrammingError and aborts the transaction, so roll it back.
                await conn.rollback()
                db_head = None
            if db_head is None:
                results.append(
                    CheckResult(
                        "store",
                        "PASS",
                        f"the store is creatable at {db_path} and is fresh. No migration "
                        f"is applied yet. The code head is {code_head}.",
                        hint="Migrations run at `soc-ai serve` startup.",
                    )
                )
            elif str(db_head) == code_head:
                results.append(
                    CheckResult("store", "PASS", f"{db_path} at migration head {db_head}")
                )
            else:
                results.append(
                    CheckResult(
                        "store",
                        "FAIL",
                        f"migration head mismatch. The DB is at {db_head}. The code "
                        f"expects {code_head}.",
                        hint="Restart the server. `soc-ai serve` migrates to head at startup. "
                        "A DB ahead of the code means this checkout is older than the store.",
                    )
                )
            if conn.dialect.name != "sqlite":
                results.append(
                    CheckResult(
                        "store fts5",
                        "INFO",
                        "The store is PostgreSQL. FTS5 is a SQLite module. Runbook search "
                        "uses the keyword ranker. Chat memory uses PostgreSQL text search.",
                    )
                )
                return results
            # FTS5 availability — informational: the app falls back without it.
            has_fts5: bool | None
            try:
                fts_row = await conn.execute(
                    text("SELECT count(*) FROM pragma_module_list WHERE name = 'fts5'")
                )
                has_fts5 = bool(fts_row.scalar_one())
            except Exception:  # ancient SQLite without pragma_module_list
                has_fts5 = None
            at_head = db_head is not None and str(db_head) == code_head
            missing = await _missing_fts_tables(conn) if has_fts5 and at_head else []
            if missing:
                results.append(
                    CheckResult(
                        "store fts5",
                        "WARN",
                        f"The store has no {' or '.join(missing)}. SQLite has FTS5 now. "
                        "A Python without FTS5 migrated the store. The migration skipped "
                        f"the index. Effect: {'; '.join(_FTS_TABLES[name] for name in missing)}.",
                        hint="The app still works. Migrations 0017 and 0018 create the index "
                        "only when SQLite has FTS5 at migration time. They do not retry later. "
                        "Back up the store. Then re-create the missing tables and their "
                        "triggers with the DDL in those two revisions.",
                    )
                )
            elif has_fts5:
                results.append(
                    CheckResult(
                        "store fts5",
                        "INFO",
                        "SQLite FTS5 is available. BM25 runbook and chat retrieval is on.",
                    )
                )
            else:
                detail = (
                    "SQLite has no FTS5. Runbook and chat retrieval falls back to the "
                    "legacy keyword ranker."
                    if has_fts5 is False
                    else "soc-ai could not read whether SQLite has FTS5."
                )
                results.append(
                    CheckResult(
                        "store fts5",
                        "WARN",
                        detail,
                        hint="The app still works. Use a Python whose SQLite is built with "
                        "FTS5 to get BM25 retrieval.",
                    )
                )
    except Exception as exc:
        results.append(
            CheckResult(
                "store",
                "FAIL",
                _safe_reason(exc),
                hint=(
                    f"Check that the PostgreSQL server at {db_path} is up, and that "
                    "the role in SOC_AI_DATABASE_URL can log in."
                    if postgres
                    else f"Check the permissions on the store DB file at {db_path}. The file "
                    "can also be corrupt."
                ),
            )
        )
    finally:
        await engine.dispose()
    return results


# ── Check 3a: Security Onion API auth ────────────────────────────────────────

# The remedy when the login works and SOC then refuses the session. The old
# hint sent the operator to the user's role grants, which were correct.
_SOC_REFUSED_HINT = (
    "SOC refused the session. Check the SO version and the login flow. "
    "soc-ai logs in with the Kratos browser flow and sends the session cookie. "
    "See docs/SECURITY-ONION-SETUP.md."
)


async def check_so_api(settings: Settings) -> list[CheckResult]:
    """Authenticate to the SO web API (Kratos session / Connect OAuth) and hit
    the read-only ``/api/info`` — the same first call the app itself makes."""
    name = "security onion"
    mode = "Connect OAuth" if settings.use_connect_api else "Kratos session"
    try:
        auth = make_auth(settings)
    except Exception as exc:
        return [
            CheckResult(name, "FAIL", _safe_reason(exc), hint="Check the SO_* settings in .env.")
        ]
    try:
        resp = await auth.request("GET", "/api/info")
        if resp.status_code == 200:
            # Name the flow that worked. An SO upgrade can take one flow away,
            # and the operator needs to read which one is carrying the writes.
            flow = getattr(auth, "login_flow", None)
            how = f"{mode} ({flow} flow)" if flow else mode
            return [
                CheckResult(name, "PASS", f"soc-ai authenticated to {settings.so_host} with {how}.")
            ]
        if resp.status_code == 401:
            # The login worked and SOC then refused the session it issued.
            # That is an auth-mechanism mismatch, not a missing role grant.
            # SO 3.3 stopped accepting the Kratos API-flow session token and
            # takes the browser session cookie or an API key instead.
            return [
                CheckResult(
                    name,
                    "FAIL",
                    f"the login to {settings.so_host} worked. GET /api/info answered HTTP 401.",
                    hint=_SOC_REFUSED_HINT,
                )
            ]
        return [
            CheckResult(
                name,
                "FAIL",
                f"soc-ai authenticated. GET /api/info answered HTTP {resp.status_code}.",
                hint="The SO web API is up and it refused the call. Check the SO user's "
                "role grants. See docs/SECURITY-ONION-SETUP.md.",
            )
        ]
    except SoAuthError as exc:
        msg = _scrub(str(exc))
        if "rejected credentials" in msg:
            return [
                CheckResult(
                    name,
                    "FAIL",
                    f"authentication failed: {msg}",
                    hint="Check SO_USERNAME and SO_PASSWORD. Check also that the account "
                    "is not locked.",
                )
            ]
        if "SOC refused" in msg or "set no session cookie" in msg:
            return [CheckResult(name, "FAIL", msg, hint=_SOC_REFUSED_HINT)]
        if "throttled the login" in msg:
            return [
                CheckResult(
                    name,
                    "FAIL",
                    msg,
                    hint="SO limits repeated logins from one client. Wait, then run the "
                    "check again. A login loop in soc-ai can cause this.",
                )
            ]
        return [
            CheckResult(
                name,
                "FAIL",
                f"unreachable: {msg}",
                hint="Check SO_HOST and DNS. Check TLS with SO_VERIFY_SSL and "
                "SO_CA_BUNDLE. Check the SO firewall pinhole for this host. See "
                "docs/SECURITY-ONION-SETUP.md.",
            )
        ]
    except Exception as exc:
        return [
            CheckResult(
                name,
                "FAIL",
                f"unreachable: {_safe_reason(exc)}",
                hint="Check SO_HOST and the network route. Check TLS with SO_VERIFY_SSL "
                "and SO_CA_BUNDLE.",
            )
        ]
    finally:
        await auth.aclose()


# ── Check 3b: Elasticsearch (auth + trivial search) ──────────────────────────


async def check_elasticsearch(settings: Settings) -> list[CheckResult]:
    """ES auth + a trivial search against the events index pattern.

    Distinguishes UNREACHABLE (transport error) from AUTH FAILED (401) from a
    HALF-READ grid (FAIL, and not the pattern's fault) from a pattern that
    matches nothing (WARN: the console would render empty).

    The read is ``require_complete=True``. ``es_fail_on_partial_results`` is an
    opt-out for the operator's queries; it used to reach this check too, and a
    half-read grid then arrived here as a zero count and was diagnosed as a
    narrowed ``EVENTS_INDEX_PATTERN``. That is a config remedy for a shard
    fault, which is the wrong building.
    """
    name = "elasticsearch"
    pattern = settings.events_index_pattern
    elastic = _probe_client(settings)
    ping_s: float | None = None
    try:
        started = time.monotonic()
        info = await elastic.ping()
        ping_s = time.monotonic() - started
        cluster = str(info.get("cluster") or "") or "(unknown cluster)"
        version = str(info.get("version") or "") or "?"
        result = await elastic.search(
            pattern, {"match_all": {}}, size=0, track_total_hits=True, require_complete=True
        )
        if result.total == 0:
            return [
                CheckResult(
                    name,
                    "WARN",
                    f"the ES identity authenticated to {cluster} on ES {version}. The "
                    f"events pattern {pattern!r} matched no documents.",
                    hint="Check EVENTS_INDEX_PATTERN. A distributed grid needs the "
                    "cross-cluster prefix `*:logs-*`. setup.sh detects the right shape.",
                )
            ]
        return [
            CheckResult(
                name,
                "PASS",
                f"{cluster} on ES {version}. {result.total_display} docs match {pattern!r}.",
            )
        ]
    except AuthenticationException as exc:
        msg = _scrub(str(getattr(exc, "message", "") or ""))
        return [
            CheckResult(
                name,
                "FAIL",
                f"authentication failed with HTTP 401{': ' + msg if msg else ''}",
                hint="Check ES_USERNAME and ES_PASSWORD. See docs/SECURITY-ONION-SETUP.md "
                "for the SO role grant.",
            )
        ]
    except GridPartialResultsError as exc:
        # Must precede the ApiError/Exception arms: this grid ANSWERED, so
        # "unreachable" and the connectivity remedy below are both false of it.
        return [
            CheckResult(
                name,
                "FAIL",
                f"the grid answered with a partial read: {_safe_reason(exc)}",
                hint="Shards failed, or the search stopped part-way. Check Elasticsearch "
                "shard health. The index pattern is not the problem.",
            )
        ]
    except ApiError as exc:
        status = getattr(getattr(exc, "meta", None), "status", "?")
        msg = _scrub(str(getattr(exc, "message", "") or ""))
        return [
            CheckResult(
                name,
                "FAIL",
                f"ES refused the request with HTTP {status}: {msg}",
                hint="ES is up and it rejected the call. Check the role and the privileges "
                "of the ES user.",
            )
        ]
    except Exception as exc:
        if ping_s is not None:
            # The base URL answered. A connectivity remedy here sent the
            # operator to ES_HOSTS, TLS and the firewall while `/` answered
            # in 0.02 s (fleet 2026-10-01, RA16).
            timed_out = isinstance(exc, (TimeoutError, EsConnectionTimeout))
            what = (
                f"a search timed out after {_ES_REQUEST_TIMEOUT_S} s"
                if timed_out
                else f"a search failed: {_safe_reason(exc)}"
            )
            return [
                CheckResult(
                    name,
                    "FAIL",
                    f"the ping answered in {ping_s:.2f} s, but {what}",
                    hint=(
                        "The grid is overloaded. Check the Elasticsearch load and the "
                        "shard health. The address and the network route work."
                        if timed_out
                        else "Elasticsearch answers on the base URL. Check the Elasticsearch "
                        "load and the shard health."
                    ),
                )
            ]
        return [
            CheckResult(
                name,
                "FAIL",
                f"unreachable, no answer on the base URL: {_safe_reason(exc)}",
                hint="Check ES_HOSTS and the network route. Check TLS with ES_VERIFY_SSL. "
                "Check the SO firewall pinhole for this host.",
            )
        ]
    finally:
        with contextlib.suppress(Exception):  # best-effort cleanup on a probe path
            await elastic.aclose()


# ── Check 3c: audit write grant (ES _has_privileges, no canary write) ────────

# The exact grant scripts/setup-audit-index.sh applies to the analyst-class
# role, in its order. Split into what breaks WRITES (fail-closed abort — a
# FAIL) vs. what only breaks reading the chain back (verify / chain-head
# recovery — a WARN, since ack/escalate/comment still work).
_AUDIT_PRIVILEGES = (
    "auto_configure",
    "create_index",
    "index",
    "read",
    "view_index_metadata",
    "write",
)
_AUDIT_WRITE_CRITICAL = frozenset({"auto_configure", "create_index", "index", "write"})
_AUDIT_READ_ONLY = frozenset({"read", "view_index_metadata"})


async def check_audit_write_privileges(settings: Settings) -> CheckResult:
    """Preflight the SO-manager-side audit grant (``scripts/setup-audit-index.sh``).

    Requests all six privileges the setup script grants and grades them in two
    tiers: missing ``write``/``index``/``create_index``/``auto_configure`` is a
    FAIL (fail-closed: soc-ai stops every ack/escalate/comment, and the card of
    the action shows the reason. With ``audit_fail_closed=false``, the forensic
    trail silently drops instead). Missing only ``read``/``view_index_metadata`` is a WARN (writes
    still land, but chain verification and the startup chain-head-recovery
    read both fail).

    Checked with ``_has_privileges`` rather than a real write: a canary
    document would enter the tamper-evident audit hash chain
    (``soc_ai.audit.logger``).

    Reaches past the ``ElasticClient`` wrapper into the raw
    ``_client.security`` namespace (which ``ElasticClient`` doesn't expose),
    using the same module-level ``ElasticClient`` import ``check_elasticsearch``
    uses above — so the existing ``patch("soc_ai.doctor.ElasticClient", ...)``
    test idiom covers this check too, with no separate patch target.
    """
    name = "audit write grant"
    fix = (
        "Run this on the SO manager: "
        "ssh <admin>@<so-manager> 'sudo bash -s' < scripts/setup-audit-index.sh . "
        "See docs/SECURITY-ONION-SETUP.md, section 3."
    )
    # The index the logger writes to now: one per UTC month.
    from soc_ai.audit.logger import audit_index_name  # noqa: PLC0415 - lazy

    index_name = audit_index_name(settings.audit_index_alias, datetime.now(tz=UTC))
    elastic = _probe_client(settings)
    try:
        resp = await elastic._client.security.has_privileges(
            index=[{"names": [index_name], "privileges": list(_AUDIT_PRIVILEGES)}]
        )
    except Exception as exc:
        return CheckResult(
            name,
            "WARN",
            f"soc-ai could not query _has_privileges: {_safe_reason(exc)}",
            hint=(
                "Fix the grid connection first. Then run the doctor again. "
                "Without the audit grant, soc-ai stops each acknowledge, escalation and "
                f"comment while the audit is fail-closed. {fix}"
            ),
        )
    finally:
        with contextlib.suppress(Exception):  # best-effort cleanup on a probe path
            await elastic.aclose()

    # elasticsearch-py answers an ObjectApiResponse, not a dict — unwrap
    # explicitly rather than lean on its __getattr__ proxy (the same trap
    # soc_ai/audit/logger.py's _top_source documents and guards against).
    resp_any: Any = resp  # load-bearing: mypy --strict would flag isinstance below as unreachable
    if isinstance(resp_any, dict):
        body: dict[str, Any] = resp_any
    else:
        maybe_body = getattr(resp_any, "body", None)
        body = maybe_body if isinstance(maybe_body, dict) else {}

    if "has_all_requested" not in body:
        return CheckResult(
            name,
            "WARN",
            "the _has_privileges response has an unexpected shape. soc-ai cannot tell "
            "whether the audit grant is present.",
            hint="This is not a confirmed problem. Without the audit grant, soc-ai stops each "
            "acknowledge, escalation and comment while the audit is fail-closed. Check the "
            "grant by hand. See docs/SECURITY-ONION-SETUP.md, section 3.",
        )
    if bool(body["has_all_requested"]):
        return CheckResult(
            name, "PASS", f"the ES identity can write to {settings.audit_index_alias}-*."
        )

    index_block = body.get("index")
    granted: dict[str, Any] = {}
    if isinstance(index_block, dict):
        candidate = index_block.get(index_name)
        if isinstance(candidate, dict):
            granted = candidate
    missing = [priv for priv in _AUDIT_PRIVILEGES if not granted.get(priv)]
    write_missing = [p for p in missing if p in _AUDIT_WRITE_CRITICAL]
    read_missing = [p for p in missing if p in _AUDIT_READ_ONLY]

    if write_missing:
        # The effect in the sentence of the bell and the console. The row
        # said "The UI shows no error.", and the card of the action now
        # shows why the write stopped (merge of 2026-12-12).
        consequence = (
            f"{AUDIT_STOPS} The audit is fail-closed."
            if settings.audit_fail_closed
            else f"{_AUDIT_WAITS} audit_fail_closed is false, so the actions still succeed."
        )
        return CheckResult(
            name,
            "FAIL",
            f"the ES identity is missing {', '.join(write_missing)} on {index_name}. {consequence}",
            hint=fix,
        )
    if read_missing:
        return CheckResult(
            name,
            "WARN",
            f"the ES identity is missing {', '.join(read_missing)} on {index_name}. "
            "Audit chain verification and chain-head recovery fail.",
            hint=fix,
        )
    return CheckResult(
        name,
        "WARN",
        f"_has_privileges reported {index_name} as not fully granted. It named no "
        "missing privilege. The response shape is unexpected.",
        hint=fix,
    )


# ── Check 3c1: the read of the audit chain head (review 3, R16b) ─────────────

# The fix of an identity that cannot read the audit index. The grant script
# gives "read" on the index pattern.
_AUDIT_READ_FIX = (
    "Give the ES identity the read privilege on {pattern}. Run this on the SO manager: "
    "ssh <admin>@<so-manager> 'sudo bash -s' < scripts/setup-audit-index.sh . "
    "See docs/SECURITY-ONION-SETUP.md, section 3."
)


def _no_read_row(name: str, pattern: str, cause: str, consequence: str) -> CheckResult:
    return CheckResult(
        name,
        "FAIL",
        f"the ES identity has no read privilege on {pattern}. {cause} {consequence}",
        hint=_AUDIT_READ_FIX.format(pattern=pattern),
    )


async def _read_granted(elastic: ElasticClient, index_name: str) -> bool | None:
    """Whether the ES identity holds ``read`` on ``index_name``, or None when unknown."""
    try:
        resp = await elastic._client.security.has_privileges(
            index=[{"names": [index_name], "privileges": ["read"]}]
        )
    except Exception:  # the audit write grant row states this failure
        return None
    index_block = _body_of(resp).get("index")
    granted = index_block.get(index_name) if isinstance(index_block, dict) else None
    if not isinstance(granted, dict) or "read" not in granted:
        return None
    return bool(granted["read"])


async def check_audit_chain_head(settings: Settings) -> CheckResult:
    """Read the audit chain head with the call of the logger, and grade the answer.

    Before the first audit record after a start, the logger reads the head of
    the chain (:func:`soc_ai.audit.logger.read_chain_head`). Since review 3,
    R16b, a failed read with no head held is no empty log: only a 404 starts
    the chain at genesis. Any other error defers the record, so a 403 for an
    identity with no read privilege on the audit index stops each action
    under ``audit_fail_closed``. Before, the logger started at genesis.

    FAIL on a 403, with the missing privilege and the fix. A search on an
    index pattern can also leave out each index that the identity cannot
    read and answer no hit. So an answer with no record asks
    ``_has_privileges`` for ``read`` too, and a refused ``read`` is the same
    FAIL. PASS on a head or a 404. WARN on any other error: a grid that does
    not answer is the fact of the elasticsearch row.
    """
    from soc_ai.audit.logger import (  # noqa: PLC0415 - lazy
        _no_audit_index,
        audit_index_name,
        read_chain_head,
    )

    name = "audit chain head"
    pattern = f"{settings.audit_index_alias}-*"
    elastic = _probe_client(settings)
    try:
        try:
            src = await read_chain_head(elastic._client, settings.audit_index_alias)
        except GridPartialResultsError:
            return CheckResult(
                name,
                "WARN",
                f"the grid read only part of {pattern}. soc-ai writes no audit record until "
                "the grid reads each shard of the audit index.",
                hint="Run the doctor again when the grid reads each shard of the audit index.",
            )
        except Exception as exc:
            if _no_audit_index(exc):
                return CheckResult(
                    name,
                    "PASS",
                    f"no index matches {pattern} yet. The first audit record starts the chain.",
                )
            if _api_status(exc) == 403:
                stops = (
                    f"{AUDIT_STOPS} The audit is fail-closed."
                    if settings.audit_fail_closed
                    else f"{_AUDIT_WAITS} audit_fail_closed is false, so the actions still succeed."
                )
                return _no_read_row(
                    name,
                    pattern,
                    "The grid refused the read of the audit chain head with 403.",
                    stops,
                )
            return CheckResult(
                name,
                "WARN",
                f"soc-ai could not read the audit chain head: {_safe_reason(exc)}. "
                "soc-ai writes no audit record until the grid answers this read.",
                hint="Fix the grid connection first. Then run the doctor again.",
            )
        seq = src.get("seq")
        if isinstance(seq, int):
            return CheckResult(
                name, "PASS", f"the ES identity can read the audit chain head: seq {seq}."
            )
        index_name = audit_index_name(settings.audit_index_alias, datetime.now(tz=UTC))
        if await _read_granted(elastic, index_name) is False:
            return _no_read_row(
                name,
                pattern,
                "The read of the audit chain head found no record.",
                "After each start, soc-ai starts the chain again at genesis, with no link to "
                "the records before it.",
            )
        return CheckResult(
            name,
            "PASS",
            f"the ES identity can read {pattern}. No audit record exists yet, so the first "
            "record starts the chain.",
        )
    finally:
        with contextlib.suppress(Exception):  # best-effort cleanup on a probe path
            await elastic.aclose()


# ── Check 3c2: audit writes (can a record land? read-only, no canary) ────────
#
# The grant above passed on production while every audit write failed: the
# grid stood at 1000 of 1000 shards and refused to create the audit index, and
# a privilege says nothing about that (2026-12-12). This row reads the facts a
# write depends on, with no write: a canary record would enter the hash chain
# from a second writer. Inside the server it also reads the server's own write
# record (soc_ai.audit.write_health), which no read of the grid can replace.

_SHARD_DOC = "See docs/SECURITY-ONION-SETUP.md, section Shard limit."
# The CLI doctor runs in another process and cannot read the write record of
# the server. A row that cannot tell whether the audit writes fail names the
# surface that can. State C of the review of 2026-12-12, round 3: the CLI
# doctor had no failing audit row while each acknowledge stopped.
_STATUS_ROW = (
    "Read the Audit trail row on the Status page. It states whether the audit writes fail."
)
# An audit index stays: the chain check reads each one, and a missing index
# breaks the chain (docs/SECURITY-ONION-SETUP.md, section Shard limit).
_FREE_SHARDS = (
    "Delete or close the indices that you no longer need, or raise "
    "cluster.max_shards_per_node. Keep each audit index."
)


def _shard_fix(daily: int | None) -> str:
    """The fix of a grid with no free shard, by the daily audit indices that exist.

    The merge script frees one shard for each daily audit index. With no
    daily index it frees none, so the fix then names the steps that do
    (review 2026-12-12: the row said that no audit index exists, and the
    fix said to run the merge script). ``daily`` is None when soc-ai could
    not list the audit indices.
    """
    if daily is None:
        return (
            "Free shards on the grid. When daily audit indices exist, run "
            f"scripts/consolidate-audit-indices.sh on the SO manager. {_FREE_SHARDS} "
            f"{_SHARD_DOC}"
        )
    if daily == 0:
        return f"Free shards on the grid. {_FREE_SHARDS} {_SHARD_DOC}"
    # The merge frees a shard only when the index of the month exists, or
    # when it merges more daily indices than the month indices it creates.
    # With 1 daily index and no month index, the script prints "The merge
    # frees 0 shards" (review 2026-12-12, round 3, state B).
    moved = (
        "the 1 daily audit index into the index of its month"
        if daily == 1
        else f"each of the {daily} daily audit indices into the index of its month"
    )
    # The script refuses --raise-limit with no number and with no --apply.
    # Its dry run prints no value for N. The run with --apply prints N when it
    # stops on a full grid (review 2026-12-12, round 4).
    return (
        f"Run scripts/consolidate-audit-indices.sh on the SO manager. It moves {moved}. "
        "Each merged daily index frees one shard. Each month index that the merge creates "
        "takes one shard. On a full grid, the script with --apply stops and prints a value "
        f"for N. Then run the script with --apply --raise-limit N. {_SHARD_DOC}"
    )


def _body_of(resp: Any) -> dict[str, Any]:
    """The JSON body of an elasticsearch-py answer, or {} for any other shape."""
    if isinstance(resp, dict):
        return resp
    body = getattr(resp, "body", None)
    return body if isinstance(body, dict) else {}


def _api_status(exc: BaseException) -> int | None:
    status = getattr(getattr(exc, "meta", None), "status", None)
    if isinstance(status, int):
        return status
    status = getattr(exc, "status_code", None)
    return status if isinstance(status, int) else None


async def _shard_room(elastic: ElasticClient) -> tuple[int | None, int] | str:
    """``(used, limit)`` of the normal shards of the cluster, or why it is unknown.

    Reads the ``shards_capacity`` indicator of the health report. It counts
    the same thing as the refusal "maximum normal shards open": the shards of
    the open indices against ``cluster.max_shards_per_node`` times the data
    nodes. The call needs the ``monitor`` cluster privilege. The audit grant
    does not give it, so a 403 is a normal answer here.

    ``used`` is None when the report names no used count. Elasticsearch 8.17
    names ``current_used_shards`` only for a yellow or red indicator, that is
    below 20 free shards. A green indicator holds the limit alone (review
    2026-12-12, measured on a scratch 8.17.4).
    """
    try:
        resp = await elastic._client.health_report(feature="shards_capacity")
    except Exception as exc:
        if _api_status(exc) == 403:
            return (
                "the ES identity holds no right to read the cluster health report. The "
                "report needs the monitor cluster privilege."
            )
        return f"soc-ai could not read the cluster health report: {_safe_reason(exc)}"
    indicators = _body_of(resp).get("indicators")
    indicator = indicators.get("shards_capacity") if isinstance(indicators, dict) else None
    details = indicator.get("details") if isinstance(indicator, dict) else None
    data = details.get("data") if isinstance(details, dict) else None
    if not isinstance(data, dict) or not isinstance(data.get("max_shards_in_cluster"), int):
        return "the cluster health report holds no shard count."
    used = data.get("current_used_shards")
    return (used if isinstance(used, int) else None), int(data["max_shards_in_cluster"])


async def _audit_trail(elastic: ElasticClient, alias: str) -> tuple[str | None, int | None]:
    """The newest audit index of this trail, and the count of its open daily indices.

    ``(None, None)`` when the listing fails. A closed index holds no open
    shard, and the merge script leaves it alone, so it does not count.
    """
    from soc_ai.audit.logger import (  # noqa: PLC0415 - lazy
        _audit_index_key,
        _newest_audit_index,
        _resolved_indices,
    )

    try:
        resp = await elastic._client.indices.resolve_index(name=f"{alias}-*")
    except Exception:
        return None, None
    entries = _resolved_indices(resp)
    daily = 0
    for entry in entries:
        if not isinstance(entry, dict) or "open" not in (entry.get("attributes") or []):
            continue
        key = _audit_index_key(alias, str(entry.get("name") or ""))
        if key is not None and key[2] != 32:  # day 32 is the monthly name
            daily += 1
    return _newest_audit_index(alias, entries), daily


@dataclass(frozen=True)
class AuditWriteFacts:
    """What the grid says of the next audit write. Read with no write.

    ``exists`` is None when soc-ai could not read whether the monthly index
    exists, and ``exists_error`` says why. ``limit`` is None when the shard
    count is unread, and ``room_unread`` says why. ``used`` is None for a
    green indicator, which names the limit alone (20 or more shards free).
    ``older`` is the newest older audit index, the fallback of the logger.
    ``daily`` counts the open daily audit indices, which the merge script
    can merge. It is None when soc-ai did not list the audit indices.
    """

    monthly: str
    exists: bool | None = None
    exists_error: str = ""
    used: int | None = None
    limit: int | None = None
    room_unread: str = ""
    older: str | None = None
    daily: int | None = None

    @property
    def full(self) -> bool:
        return self.used is not None and self.limit is not None and self.used >= self.limit

    def shard_count(self) -> str:
        """The sentence of the shard count, or '' when it is unknown."""
        if self.used is None or self.limit is None:
            return ""
        return f"The cluster holds {self.used} of {self.limit} shards."

    def room_sentence(self) -> str:
        """Whether the grid has a free shard for the monthly index, in one sentence."""
        if self.limit is None:
            return (
                f"soc-ai cannot read the shard count of the grid, because {self.room_unread}"
                if self.room_unread
                else ""
            )
        if self.used is None:
            return "The grid has free shards."
        if self.used < self.limit:
            free = self.limit - self.used
            return f"The grid has {free} free {'shard' if free == 1 else 'shards'}."
        return f"The grid has no free shard to create the audit index {self.monthly}."

    def outlook(self) -> tuple[Outlook, str]:
        """What these facts say of the next audit write, and the sentences that say it.

        For the state of the audit leg before the first write of the server
        (:meth:`~soc_ai.audit.write_health.AuditWriteHealth.note_outlook`).
        "blocked" only when the facts show that no index can take the next
        record, and "unknown" when soc-ai cannot tell.
        """
        from soc_ai.audit.write_health import fallback_sentence  # noqa: PLC0415 - lazy

        monthly = self.monthly
        if self.exists is None:
            return "unknown", f"soc-ai could not read whether the audit index {monthly} exists."
        if self.exists:
            return "lands", f"The audit index {monthly} exists, so the next record goes there."
        absent = f"The audit index {monthly} does not exist yet."
        if self.limit is None:
            if self.older is not None:
                return "lands", (
                    f"{absent} The next record goes to it, or to the older index "
                    f"{self.older} when the grid has no free shard."
                )
            return "unknown", f"{absent} {_sentences(self.room_sentence())}"
        if not self.full:
            return "lands", f"{absent} {self.room_sentence()[:-1]}, so the next write creates it."
        if self.older is not None:
            return "fallback", fallback_sentence(monthly, self.older)
        return "blocked", (
            f"The grid has no free shard to create the audit index {monthly}. No older audit "
            "index exists, so the next audit write fails."
        )


async def read_audit_write_facts(settings: Settings) -> AuditWriteFacts:
    """Read whether the monthly audit index exists, and when it does not, the room for it.

    Read-only. The doctor row and the server at its start (see
    :func:`soc_ai.main._read_audit_outlook`) read the same facts.
    """
    from soc_ai.audit.logger import audit_index_name  # noqa: PLC0415 - lazy

    alias = settings.audit_index_alias
    monthly = audit_index_name(alias, datetime.now(tz=UTC))
    elastic = _probe_client(settings)
    try:
        try:
            exists = bool(await elastic._client.indices.exists(index=monthly))
        except Exception as exc:
            return AuditWriteFacts(monthly, exists_error=_safe_reason(exc))
        if exists:
            return AuditWriteFacts(monthly, exists=True)
        room, (older, daily) = await asyncio.gather(
            _shard_room(elastic), _audit_trail(elastic, alias)
        )
    finally:
        with contextlib.suppress(Exception):  # best-effort cleanup on a probe path
            await elastic.aclose()
    if isinstance(room, str):
        return AuditWriteFacts(monthly, exists=False, room_unread=room, older=older, daily=daily)
    used, limit = room
    return AuditWriteFacts(monthly, exists=False, used=used, limit=limit, older=older, daily=daily)


def _sentences(*parts: str) -> str:
    """Whole sentences from parts: each part after the first starts upper case.

    A doctor row begins with a lower-case word after the name of the row.
    A part that follows another part starts a new sentence, so its first
    letter is upper case. The name soc-ai stays lower case. Review of
    2026-12-12: a merged row read "... failed. the grid has ...".
    """
    out: list[str] = []
    for raw in parts:
        part = raw.strip()
        if not part:
            continue
        if out and part[0].islower() and not part.startswith("soc-ai"):
            part = part[0].upper() + part[1:]
        if part[-1] not in ".!?":
            part += "."
        out.append(part)
    return " ".join(out)


def _grid_row(facts: AuditWriteFacts, settings: Settings) -> CheckResult:
    """The row from the grid facts alone: the row of the CLI doctor."""
    name = "audit writes"
    monthly = facts.monthly
    if facts.exists is None:
        return CheckResult(
            name,
            "WARN",
            f"soc-ai could not read whether the audit index {monthly} exists: {facts.exists_error}",
            hint="The grant script gives view_index_metadata on the audit indices. "
            "Run the audit write grant check above.",
        )
    if facts.exists:
        return CheckResult(
            name, "PASS", f"the audit index {monthly} exists. The next record goes there."
        )
    if facts.limit is None:
        return CheckResult(
            name,
            "WARN",
            f"the audit index {monthly} does not exist yet. soc-ai cannot tell whether the "
            f"grid has a free shard to create it, because {facts.room_unread}",
            hint=f"{_STATUS_ROW} On the SO manager, run sudo so-elasticsearch-query "
            "_health_report/shards_capacity to read the shard count. If the count is at "
            f"the limit, free shards. {_SHARD_DOC}",
        )
    if not facts.full:
        return CheckResult(
            name,
            "PASS",
            f"the audit index {monthly} does not exist yet. "
            f"{facts.room_sentence()[:-1]}, so the next audit write creates it.",
        )
    if facts.older is not None:
        # The next record lands in the older index (soc_ai.audit.logger,
        # _enter_fallback). A WARN with the words of the health leg, as in
        # the server (review 2026-12-12): FAIL is for a write that cannot land.
        from soc_ai.audit.write_health import fallback_sentence  # noqa: PLC0415 - lazy

        detail = _sentences(
            fallback_sentence(monthly, facts.older),
            facts.shard_count(),
            "The grid also refuses each other new index.",
        )
        return CheckResult(
            name, "WARN", detail[0].lower() + detail[1:], hint=_shard_fix(facts.daily)
        )
    # The effect in the sentence of the bell and the console, then the reason.
    effect = "No older audit index exists, so each audit write fails. " + (
        f"{AUDIT_STOPS} The audit is fail-closed."
        if settings.audit_fail_closed
        else f"{_AUDIT_WAITS} audit_fail_closed is false."
    )
    return CheckResult(
        name,
        "FAIL",
        f"the grid has no free shard to create the audit index {monthly}. "
        f"{facts.shard_count()} {effect}",
        hint=_shard_fix(facts.daily),
    )


# The fix of a failing record, by its failure class. The hint of the grid
# row is about the grid read, and the record knows more: the walk of
# 2026-12-12 saw a grant hint beside "soc-ai cannot connect to the grid".
_FAILURE_HINT = {
    "unreachable": "Fix the connection from soc-ai to the grid. Then run the doctor again.",
    "timeout": "Read the load of the grid and the soc-ai log. Then run the doctor again.",
    "auth": "Check the ES identity of soc-ai and the audit grant. See "
    "docs/SECURITY-ONION-SETUP.md, section 3.",
}


def _failing_facts(facts: AuditWriteFacts, failure: str) -> list[str]:
    """The grid facts that add to a failing record, and none that it contradicts.

    The record of the server knows more than the grid read: a write failed,
    and its class names the cause. So the row gives the grid facts that tell
    the operator more, and never "soc-ai cannot tell whether a shard is
    free" beside a record that says none is free (review 2026-12-12).
    """
    if facts.exists is None:
        return []
    if facts.exists:
        return [f"The audit index {facts.monthly} exists."]
    shard_limit = failure == "shard_limit"
    out: list[str] = []
    if facts.full:
        if not shard_limit:
            out.append(facts.room_sentence())
        out.append(facts.shard_count())
    elif facts.limit is not None or not shard_limit:
        # Free shards, so the shard limit is not the cause. Or an unread
        # count beside a record that names another cause: the count can
        # still matter. An unread count beside a shard-limit record adds
        # nothing, because the record knows more.
        out += [f"The audit index {facts.monthly} does not exist yet.", facts.room_sentence()]
    if facts.older is None:
        out.append("No older audit index exists, so soc-ai has no index to write to.")
    return out


def _audit_writes_row(
    facts: AuditWriteFacts, settings: Settings, write_health: Any = None
) -> CheckResult:
    """The row from the grid facts and, in the server, its own write record.

    One fact in whole sentences, and one severity for one state:

    - No write since the start: the grid row, and the record says so.
    - The latest write failed: FAIL. The record comes first, then the grid
      facts that add to it (:func:`_failing_facts`).
    - The writes land in the fallback index: WARN with the words of the
      health leg, whatever the privilege of the ES identity, then the shard
      count when the grid gives it.
    - A recent failure with a landed write after it: WARN, or FAIL when the
      grid says that the next write cannot land.
    - Else the grid row, and the record after it.
    """
    from soc_ai.audit.write_health import NO_WRITE_YET, AuditWriteHealth  # noqa: PLC0415

    row = _grid_row(facts, settings)
    if not isinstance(write_health, AuditWriteHealth):
        return row
    if not write_health.tried():
        # The record holds the grid facts of the start, and this row reads
        # newer ones. So it adds only that no write was tried.
        return CheckResult(
            row.name, row.status, _sentences(row.detail, NO_WRITE_YET), hint=row.hint
        )
    record = write_health.describe()
    state = write_health.state()
    if state == "failing":
        failure = write_health.last_failure
        # The record states the cause of the last write, in the past. The
        # grid read of now can show room for the next record: the index
        # exists, or the grid has a free shard. The row then says so, and its
        # fix does not ask to free shards (review 2026-12-12, round 3).
        can_land = facts.exists is True or (
            facts.exists is False and facts.limit is not None and not facts.full
        )
        if failure == "shard_limit" and can_land:
            # The next write creates the monthly index or writes to it, so no
            # older index is needed.
            now_facts = [
                p for p in _failing_facts(facts, failure) if not p.startswith("No older audit")
            ]
            return CheckResult(
                row.name,
                "FAIL",
                _sentences(record, *now_facts, "The next audit write can land."),
                hint="The grid has room for the next audit record now. The next audit write "
                "shows whether the grid takes it. Then run the doctor again.",
            )
        hint = (
            _shard_fix(facts.daily)
            if failure == "shard_limit" or facts.full
            else _FAILURE_HINT.get(
                failure,
                "Read the soc-ai log for the audit write errors. Then fix the cause that "
                "this row names.",
            )
        )
        return CheckResult(
            row.name, "FAIL", _sentences(record, *_failing_facts(facts, failure)), hint=hint
        )
    if state == "degraded" and write_health.fallback_index is not None:
        unread = facts.room_sentence() if facts.limit is None else ""
        return CheckResult(
            row.name,
            "WARN",
            _sentences(
                record,
                facts.shard_count(),
                unread,
                "The grid also refuses each other new index.",
            ),
            hint=_shard_fix(facts.daily),
        )
    if state == "degraded":
        status: CheckStatus = "FAIL" if row.status == "FAIL" else "WARN"
        return CheckResult(row.name, status, _sentences(record, row.detail), hint=row.hint)
    return CheckResult(row.name, row.status, _sentences(row.detail, record), hint=row.hint)


async def check_audit_writes(settings: Settings, *, write_health: Any = None) -> CheckResult:
    """Can the next audit record land? FAIL when it cannot.

    Read-only. Three facts, in order (:func:`read_audit_write_facts`):

    1. Does the index of this month, ``{alias}-YYYY.MM``, exist? Then the
       next record goes there, and PASS.
    2. If it does not exist, does the cluster have a free shard to create it?
       With none free the grid refuses the index, and also every other new
       index. soc-ai then writes to the newest older audit index, and the row
       is WARN. With no such index every audit write fails, and the row is
       FAIL.
    3. When the identity cannot read the shard count, a WARN says so.

    ``write_health`` is the server's own record. It is passed by the in-app
    preflight only: the CLI doctor runs in another process. See
    :func:`_audit_writes_row` for how the record joins the grid facts.
    """
    facts = await read_audit_write_facts(settings)
    return _audit_writes_row(facts, settings, write_health)


# ── Check 3d: index-pattern dataset coverage (the .ds-* narrowing trap) ──────

# The three datasets a narrowed EVENTS_INDEX_PATTERN can silently split apart
# (see the warning block in .env.example): SO's own integrations (suricata
# alerts) live under one Elastic Agent namespace, Elastic's stock integrations
# (system.auth, system.syslog — the login + syslog evidence) live under
# another. A pattern narrowed to list `.ds-*` backing indices instead of the
# `logs-*` data-stream name can keep matching the first namespace while
# dropping the second entirely, with zero errors anywhere — a 2026-08-05
# production install did exactly this and got an investigation wrong. Order
# matters here: it drives both the per-dataset ES calls below and the WARN
# detail string.
_COVERAGE_DATASETS = ("suricata.alert", "system.auth", "system.syslog")


async def check_index_pattern_coverage(settings: Settings) -> CheckResult:
    """Count suricata.alert / system.auth / system.syslog under EVENTS_INDEX_PATTERN.

    ``check_elasticsearch`` above only confirms the pattern matches
    *something*; a narrowed pattern can still pass that check while quietly
    dropping an entire Elastic Agent namespace. This check counts each
    dataset independently — concurrently, through ``ElasticClient.search``
    rather than the raw ``_client`` — and WARNs when alerts are present but
    the login/syslog evidence is entirely absent: the specific shape of the
    ``.ds-*`` foot-gun.

    Going through ``search`` (not a raw ``_client.count()``) is deliberate:
    it inherits ``_check_complete``'s partial-read guard, so a half-read grid
    (failed/unassigned shards) raises :class:`GridPartialResultsError`
    instead of quietly answering with an undercount that this check would
    otherwise misdiagnose as a narrowed pattern.

    ``require_complete=True`` is what makes that true unconditionally. Without
    it the guard was subject to ``es_fail_on_partial_results``, so an operator
    who had opted into partial QUERY results also made the arm below dead code
    and got "matches no suricata/auth/syslog events" for a shard fault.
    """
    name = "index pattern coverage"
    pattern = settings.events_index_pattern
    hint_connectivity = "Fix the grid connection first. Then run the doctor again."
    elastic = _probe_client(settings)

    async def count_datasets() -> list[Any]:
        return await asyncio.gather(
            *(
                elastic.search(
                    pattern,
                    {"term": {"event.dataset": dataset}},
                    size=0,
                    track_total_hits=True,
                    require_complete=True,
                )
                for dataset in _COVERAGE_DATASETS
            )
        )

    try:
        try:
            results = await count_datasets()
        except EsConnectionTimeout:
            # One more attempt. On production the first count of a dataset
            # took 7.3 s and the same count then took 0.03 s (2026-11-19). A
            # warning on the first attempt was a false alarm on a grid that
            # answers.
            results = await count_datasets()
    except GridPartialResultsError as exc:
        return CheckResult(
            name,
            "WARN",
            f"the grid returned partial results for the datasets under {pattern!r}. "
            f"Some shards failed. The counts are unreliable: {_safe_reason(exc)}",
            hint="Check Elasticsearch shard health. Then run the doctor again. The counts "
            "above are undercounts. Do not narrow or widen the pattern on them.",
        )
    except EsConnectionTimeout:
        # Two attempts passed the probe budget. This check runs beside the
        # reachability rows and reads no result of those rows, so the text states
        # only what this check measured. The text of 2026-10-05 said that the
        # grid answered the reachability rows and that the connection works,
        # and this check knew neither fact. The hint sends the operator to the
        # row that holds the fact. A connectivity remedy here sent the operator
        # to the wrong system on a grid that was slow (2026-10-05).
        from soc_ai.webui.probes import probe_budget_s  # noqa: PLC0415 - lazy

        return CheckResult(
            name,
            "WARN",
            f"the count of the datasets under {pattern!r} did not end in "
            f"{probe_budget_s(settings):g} s, in two attempts. The coverage of the "
            "pattern is unknown.",
            hint='Read the row "elasticsearch" of this doctor run. If that row passes, '
            "the grid answers and the count is slow: read the Elasticsearch node load, "
            "which is CPU, heap and the search thread pool queue. If that row fails, "
            "correct that row first.",
        )
    except Exception as exc:
        return CheckResult(
            name,
            "WARN",
            f"soc-ai could not count the datasets under {pattern!r}: {_safe_reason(exc)}",
            hint=hint_connectivity,
        )
    finally:
        with contextlib.suppress(Exception):  # best-effort cleanup on a probe path
            await elastic.aclose()

    counts: dict[str, int] = dict(zip(_COVERAGE_DATASETS, (r.total for r in results), strict=True))
    alerts = counts["suricata.alert"]
    auth = counts["system.auth"]
    syslog = counts["system.syslog"]
    detail_counts = f"suricata.alert={alerts}, system.auth={auth}, system.syslog={syslog}"

    if alerts > 0 and auth == 0 and syslog == 0:
        return CheckResult(
            name,
            "WARN",
            f"{pattern!r} sees alerts and zero auth/syslog events. The counts are "
            f"{detail_counts}. The pattern is probably narrowed to backing indices.",
            hint="Set EVENTS_INDEX_PATTERN=logs-*. A multi-node grid uses *:logs-*. Never "
            "list .ds-* backing indices. See the warning block in .env.example.",
        )
    if alerts == 0 and auth == 0 and syslog == 0:
        return CheckResult(
            name,
            "WARN",
            f"{pattern!r} matches no suricata/auth/syslog events",
            hint="The pattern is wrong, or the grid is idle. A single-node grid uses "
            "logs-*. A multi-node grid uses *:logs-*.",
        )
    if alerts == 0:
        # auth and/or syslog are present, so the pattern itself is fine — just
        # a quiet alert stream (idle grid, or Suricata not yet firing).
        return CheckResult(
            name,
            "PASS",
            f"{pattern!r}: {detail_counts}. There are no suricata.alert events. "
            "The triage queue will be empty.",
        )
    return CheckResult(name, "PASS", f"{pattern!r}: {detail_counts}")


# ── Check 3e: the alerts-feed filter against how the grid labels alerts ──────
#
# ``WEBUI_ALERTS_QUERY`` decides what the triage queue contains, and until this
# check nothing compared it with the grid. On a Security Onion grid measured on
# 2026-09-05 the default ``tags:alert`` matched 2 documents in 24 hours while
# ``event.kind:alert`` matched 25: 22 Elastic Defend endpoint alerts, naming
# hosts and accounts nobody had reviewed, were invisible to the console and to
# every hunt that consults the alert plane. The filter being wrong for one
# deployment is a tuning problem and it is documented as tunable. The defect is
# that an empty queue caused by a filter that does not match how the grid labels
# an alert is indistinguishable from a quiet network: a false all-clear, which
# this project ranks above any 500.

# An alternative label has to beat the configured filter by BOTH of these before
# the check calls it a mismatch rather than ordinary spread between labels. The
# measured mismatch was 2 against 25.
_ALERT_FILTER_RATIO = 5
_ALERT_FILTER_MARGIN = 10


def _alert_filter_hint(recommended: str) -> str:
    """Name one exact filter to paste, say why it is a widening, and where it goes.

    ``recommended`` is always a superset of what the operator has configured
    (see :func:`~soc_ai.webui.alerts_query.widen_alert_filter`), so the
    sentence can promise that following it costs them nothing. It says so out
    loud: the version that just named the better label read as an instruction
    to swap, and on the measured grid swapping would have dropped the two
    DCSync detections that only the configured label found.

    It names both places the value can live, and which one wins, because on the
    deployed instance the value is set in an environment file and the sentence
    sends the operator to the console. That is sound, because the console writes a
    ``config_overrides`` row and ``apply_to_settings`` sets those over the
    environment-loaded singleton at startup and again on save. It is only sound
    because of that precedence, so the precedence is stated rather than relied
    on. An operator who edits the file while an override exists changes nothing,
    and would have no way to know it from a sentence that offered two
    equal-looking options.
    """
    return (
        f"Set WEBUI_ALERTS_QUERY={recommended}. In Settings it is Queries, "
        "then Alerts query of the console. Select Apply changes to save it. The saved "
        "value applies at once and overrides the value in the environment file. This "
        "filter keeps every alert the current one finds and adds the ones it misses. A "
        "replacement filter can hide alerts that only the current one matches. One "
        "filter feeds the alerts console, auto-triage and every hunt that reads the "
        "alert plane."
    )


def _class_name(dataset: str) -> str:
    """How to say one ``event.dataset`` in a sentence.

    The aggregation's missing-value bucket is a placeholder, not a value, so it
    must not be printed as though the operator could search for it.
    """
    return "alerts carrying no event.dataset" if dataset == aq.UNKNOWN_DATASET else dataset


def _invisible_classes(
    configured: aq.AlertLabelCount, alternatives: dict[str, aq.AlertLabelCount]
) -> dict[str, tuple[str, int]]:
    """Alert classes an alternative label finds and the configured filter finds NONE of.

    Returns ``{event.dataset: (label that finds it, how many it finds)}``, best
    label per class (most documents; ties go to the earliest candidate, which is
    the order :data:`~soc_ai.webui.alerts_query.ALERT_LABEL_CANDIDATES` declares).

    Zero coverage of a class is a different failure from a filter that is merely
    narrower, and no ratio between two totals can express it: on the deployed
    instance the configured filter matched 1,441 documents against an
    alternative's 1,442 and matched none at all of that grid's Sigma engine
    output. A ratio reads that as a rounding difference.

    A truncated class list on the configured side proves nothing, because a class
    missing from a list the grid cut short may simply have fallen off the end, so
    the comparison stands down rather than raising a false alarm.
    """
    if configured.classes_truncated:
        return {}
    found: dict[str, tuple[str, int]] = {}
    for label, count in alternatives.items():
        for dataset, n in count.classes.items():
            if n <= 0 or configured.classes.get(dataset, 0) > 0:
                continue
            best = found.get(dataset)
            if best is None or n > best[1]:
                found[dataset] = (label, n)
    return found


async def check_alerts_feed_filter(settings: Settings) -> CheckResult:
    """Compare ``WEBUI_ALERTS_QUERY`` with the other ways the grid labels alerts.

    Counts what the configured filter matches over the last 24 hours and what
    each of :data:`~soc_ai.webui.alerts_query.ALERT_LABEL_CANDIDATES` would have
    matched over the same window, through the feed's own query builder so the
    numbers are the feed's numbers. WARNs when the configured filter finds
    nothing an alternative finds, or finds far less than one, and hands back
    the configured filter WIDENED with the alternative that would find more,
    never the alternative on its own.

    It also WARNs, whatever the totals say, when an alternative finds a whole
    class of alert (:func:`_invisible_classes`) the configured filter finds none
    of. That is a different failure and the totals cannot express it: the
    deployed instance's filter matched 1,441 documents against 1,442, passing
    every ratio, while matching zero of the grid's Sigma detections.

    When whole classes are invisible, EVERY label needed to cover them is added
    at once rather than the best one — a hint that has to be followed twice is
    a warning that comes back after you did what it said. It never recommends a
    label this grid has no alerts under, so the pasted filter only ever names
    labels that recover something real.

    The totals branch still adds a single alternative: there the complaint is
    about volume rather than a class nobody can see, and one label is the whole
    of the recommendation.

    A grid where no label finds anything WARNs, and the row says the filter is
    not the cause. It used to PASS as a quiet grid. On the range a sensor sent
    no data for four days and this row stayed green over an empty queue
    (dogfood 2026-10-19, R5-D6). A quiet grid and a blind sensor read the same
    from here, so the hint names both.
    """
    name = "alerts feed filter"
    hint_connectivity = "Fix the grid connection first. Then run the doctor again."
    elastic = _probe_client(settings)
    try:
        counts = await aq.count_alert_labels(elastic, settings)
    except OqlValidationError as exc:
        return CheckResult(
            name,
            "WARN",
            f"the configured alerts filter is not valid OQL: {_safe_reason(exc)}. The "
            "alerts console rejects every request. The queue stays empty.",
            # Nothing to widen: a filter the builder rejects matches nothing
            # anywhere, and ORing the broken text in would hand back something
            # that still does not parse. Recommend the shipped default.
            hint=_alert_filter_hint(DEFAULT_ALERTS_QUERY),
        )
    except GridPartialResultsError as exc:
        return CheckResult(
            name,
            "WARN",
            "the grid returned partial results for the alert labels. Some shards "
            f"failed. The counts are unreliable: {_safe_reason(exc)}",
            hint=hint_connectivity,
        )
    except Exception as exc:
        return CheckResult(
            name,
            "WARN",
            f"soc-ai could not count the alert labels: {_safe_reason(exc)}",
            hint=hint_connectivity,
        )
    finally:
        with contextlib.suppress(Exception):  # best-effort cleanup on a probe path
            await elastic.aclose()

    detail_counts = ", ".join(f"{label}={count.total}" for label, count in counts.items())
    configured, configured_count_row = next(iter(counts.items()))
    configured_count = configured_count_row.total
    alternatives = {k: v for k, v in counts.items() if k != configured}
    # Ties go to the earliest candidate, which is the order ALERT_LABEL_CANDIDATES
    # declares, SO's own convention before ECS's. ``default`` covers the state
    # where the configured filter IS every candidate: there is then nothing to
    # compare against, and a zero best falls into the quiet branch below rather
    # than taking out the row with a ValueError.
    better, better_count = max(
        ((label, c.total) for label, c in alternatives.items()),
        key=lambda kv: kv[1],
        default=("", 0),
    )

    window = f"in the last {aq.DEFAULT_RANGE}"
    if configured_count == 0 and better_count == 0:
        return CheckResult(
            name,
            "WARN",
            f"{detail_counts}. No label found an alert {window}. The triage queue is empty. "
            "The filter is not the cause.",
            hint="A quiet grid gives this result. A sensor that sends no data gives it too. "
            "Check the sensor status in Security Onion.",
        )
    if configured_count == 0:
        return CheckResult(
            name,
            "WARN",
            f"{configured!r} matched nothing {window}. {better!r} matched "
            f"{better_count}. The counts are {detail_counts}. The filter empties the "
            "queue. The grid is not quiet.",
            hint=_alert_filter_hint(aq.widen_alert_filter(configured, better)),
        )
    # Zero coverage of a class, before the ratio: the two can hold at once, and
    # naming the class the queue has never seen is the more useful of the two
    # sentences. This branch is the whole reason the check reads the per-class
    # breakdown: the ratio below passed on the deployed instance at 1,441 against
    # 1,442 while an entire alert class was invisible.
    invisible = _invisible_classes(configured_count_row, alternatives)
    if invisible:
        # Every label needed to cover every blind class, in one recommendation.
        #
        # This used to hand back only the label covering the most documents, on
        # the argument that a second run would catch the rest and the thing
        # converges. It does converge — and from the operator's seat it is a
        # warning that comes back after you did exactly what it said. The home
        # deployment followed this hint on 2026-09-07 and the warning returned
        # naming the next label. The check already holds every label it needs
        # here, so making the reader discover them one per day buys nothing and
        # costs the credibility of the row.
        by_label: dict[str, int] = {}
        for label, n in invisible.values():
            by_label[label] = by_label.get(label, 0) + n
        # Widest first, so the pasted filter reads in order of what it recovers.
        needed = [label for label, _ in sorted(by_label.items(), key=lambda kv: (-kv[1], kv[0]))]
        best_label = " OR ".join(needed)
        named = ", ".join(
            f"{_class_name(ds)} at {n} under {label!r}"
            for ds, (label, n) in sorted(invisible.items(), key=lambda kv: -kv[1][1])
        )
        return CheckResult(
            name,
            "WARN",
            f"{configured!r} matches none of these alert classes {window}: {named}. "
            f"The counts are {detail_counts}. A class with zero coverage never reaches "
            "the queue. The totals can still look close.",
            hint=_alert_filter_hint(aq.widen_alert_filter(configured, best_label)),
        )
    if (
        better_count >= configured_count + _ALERT_FILTER_MARGIN
        and better_count >= configured_count * _ALERT_FILTER_RATIO
    ):
        return CheckResult(
            name,
            "WARN",
            f"{configured!r} matched {configured_count} {window}. {better!r} matched "
            f"{better_count}. The counts are {detail_counts}. Most of what this grid "
            "labels an alert never reaches the queue.",
            hint=_alert_filter_hint(aq.widen_alert_filter(configured, better)),
        )
    return CheckResult(name, "PASS", detail_counts)


# ── Check 4: gateway (/v1/models + configured model ids) ─────────────────────


async def check_gateway(settings: Settings) -> list[CheckResult]:
    """Gateway ``/v1/models`` with the configured key; analyst + RAG model ids.

    A missing analyst/RAG id is a WARN, not a FAIL — it may still resolve via
    a gateway-side alias (and the RAG tiers are fail-soft by design).
    """
    ids, err = await list_gateway_models(settings)
    if err is not None:
        return [
            CheckResult(
                "gateway",
                "FAIL",
                f"soc-ai cannot list the models: {err}",
                hint="Check LITELLM_BASE_URL and LITELLM_API_KEY. For a self-signed "
                "gateway, check LITELLM_VERIFY_SSL.",
            )
        ]
    results = [
        CheckResult(
            "gateway",
            "PASS",
            f"{url_without_credentials(settings.litellm_base_url)} serves {len(ids)} models",
        )
    ]
    analyst = settings.analyst_model
    if analyst in ids:
        results.append(
            CheckResult("analyst model", "PASS", f"{analyst!r} is served by the gateway")
        )
    else:
        results.append(
            CheckResult(
                "analyst model",
                "WARN",
                f"{analyst!r} is not in the gateway's /v1/models list",
                hint="The id can still resolve through a gateway alias. If completions "
                "answer HTTP 400, set ANALYST_MODEL to a listed id.",
            )
        )
    for label, model_id in (
        ("rag embed model", settings.rag_embed_model),
        ("rag rerank model", settings.rag_rerank_model),
    ):
        configured = model_id.strip()
        if not configured:
            continue  # tier off — nothing to check
        if configured in ids:
            results.append(CheckResult(label, "PASS", f"{configured!r} is served by the gateway"))
        else:
            results.append(
                CheckResult(
                    label,
                    "WARN",
                    f"{configured!r} is not in the gateway's /v1/models list",
                    hint="The RAG tier is fail-soft. Retrieval degrades to local FTS5. "
                    "Fix the model id, or clear it to silence this row.",
                )
            )
    # The Oracle, when it is on. It grades every nightly batch, and its verdict
    # is what the quality alarm is computed from — so an Oracle that stopped
    # resolving would show up as the ANALYST model's agreement collapsing, on a
    # doctor reporting all-PASS. The one model whose failure is attributed to a
    # different component had no row here at all.
    if settings.oracle_enabled:
        oracle = settings.oracle_model.strip()
        if oracle in ids:
            results.append(
                CheckResult("oracle model", "PASS", f"{oracle!r} is served by the gateway")
            )
        else:
            results.append(
                CheckResult(
                    "oracle model",
                    "WARN",
                    f"{oracle!r} is not in the gateway's /v1/models list. This model "
                    "grades the nightly quality batch.",
                    hint="The id can still resolve through a gateway alias. If grading "
                    "answers HTTP 400, the nightly agreement_rate reads as an analyst "
                    "regression. The grader is the missing part. Set ORACLE_MODEL to a "
                    "listed id.",
                )
            )
    return results


# ── Check 4b: the Oracle route ───────────────────────────────────────────────

# How each failure class reads on the doctor row (soc_ai.oracle.failures).
_ORACLE_CLASS_PHRASE = {
    "quota": "a usage limit",
    "5xx": "a server error",
    "4xx": "a client error",
    "timeout": "a timeout",
    "transport": "no answer",
    "paused": "the pause",
}


def _oracle_pause_row(pause_reason: str, until: str | None, message: str) -> CheckResult:
    when = f"{until.replace('T', ' ').replace('Z', '')} UTC" if until else "the reset time"
    if pause_reason == "quota":
        detail = (
            f"the Oracle route answered with a usage limit. soc-ai makes no Oracle call "
            f"until {when}."
        )
        hint = (
            "The pause ends at the reset time. Check the quota of the account behind the "
            "Oracle route, or set ORACLE_MODEL to a route with quota."
        )
    else:
        detail = (
            f"the Oracle route answered with three server errors in a row. soc-ai makes no "
            f"Oracle call until {when}."
        )
        hint = "Check the gateway and the provider behind the Oracle route."
    if message:
        detail += f" The gateway said: {message}"
    return CheckResult("oracle route", "WARN", detail, hint=hint)


async def check_oracle_route(
    settings: Settings, *, now: datetime | None = None
) -> list[CheckResult]:
    """The Oracle route: PASS when the last call answered, WARN while it is paused.

    INFO when the Oracle is off. The pause of THIS process comes from the
    route breaker (:mod:`soc_ai.oracle.breaker`). The CLI doctor runs in
    another process, so the row also reads the newest stored Oracle event: a
    pause recorded there with a reset time still ahead is a WARN too.
    """
    if not settings.oracle_enabled:
        return [
            CheckResult("oracle route", "INFO", "the Oracle is off. soc-ai makes no Oracle call.")
        ]
    from soc_ai.oracle import breaker  # noqa: PLC0415 - lazy, the doctor stays light
    from soc_ai.store import oracle_ledger  # noqa: PLC0415

    now = now or breaker._now()
    route = breaker.route_key(settings)
    until = breaker.BREAKER.open_until(route, now=now)
    if until is not None:
        state = breaker.BREAKER.state(route)
        return [_oracle_pause_row(state.reason, breaker.iso(until), state.message)]

    try:
        engine = make_engine(settings)
        try:
            async with make_sessionmaker(engine)() as db:
                outcome = await oracle_ledger.latest_route_outcome(db)
        finally:
            await engine.dispose()
    except Exception as exc:
        return [
            CheckResult(
                "oracle route",
                "WARN",
                f"soc-ai cannot read the Oracle record in the store. {_safe_reason(exc)}",
                hint="Run the store check above. The Oracle route state is unknown.",
            )
        ]
    if outcome is None:
        return [CheckResult("oracle route", "INFO", "no Oracle call is on record yet.")]
    p = outcome.payload
    paused_until = p.get("paused_until")
    if isinstance(paused_until, str) and paused_until:
        try:
            end = datetime.fromisoformat(paused_until.replace("Z", "+00:00"))
        except ValueError:
            end = None
        if end is not None and end > now:
            pause_reason = str(p.get("pause_reason") or p.get("error_class") or "quota")
            return [_oracle_pause_row(pause_reason, paused_until, str(p.get("message") or ""))]
        if outcome.kind == "oracle_skipped" or p.get("error_class") in ("quota", "5xx"):
            ended = paused_until.replace("T", " ").replace("Z", "")
            return [
                CheckResult(
                    "oracle route",
                    "INFO",
                    f"the last Oracle pause ended at {ended} UTC. The next escalation calls "
                    "the Oracle.",
                )
            ]
    if outcome.kind == "oracle_adjudication":
        return [CheckResult("oracle route", "PASS", "the last Oracle call answered.")]
    error_class = str(p.get("error_class") or "")
    if error_class == "unparseable":
        return [
            CheckResult(
                "oracle route",
                "PASS",
                "the last Oracle call answered. The answer held no verdict.",
            )
        ]
    status = p.get("http_status")
    if error_class:
        phrase = _ORACLE_CLASS_PHRASE.get(error_class, error_class)
        detail = f"the last Oracle call failed with {phrase}"
        if isinstance(status, int):
            detail += f", HTTP {status}"
        detail += "."
        message = str(p.get("message") or "")
        if message:
            detail += f" The gateway said: {message}"
    else:
        detail = (
            f"the last Oracle call failed: {p.get('reason') or 'unknown'}. The event holds no "
            "HTTP status. soc-ai recorded it before the failure class existed."
        )
    return [
        CheckResult(
            "oracle route",
            "WARN",
            detail,
            hint="Check the gateway and the Oracle model. The next escalation tries again.",
        )
    ]


# ── Check 5: model fitness (the E1.1 probe) ──────────────────────────────────


# One rule for the doctor and the console route: see probes.unmeasured_failed_legs.
_unmeasured_legs = unmeasured_failed_legs


async def check_model_fitness(settings: Settings) -> list[CheckResult]:
    """Grade the analyst model via :func:`probe_model_fitness` — UNFIT = FAIL.

    This is the "silent all-fallback verdicts" trap: a model that lists on the
    gateway but can't hold structured output degrades EVERY investigation to a
    fallback needs_more_info verdict, and nothing else surfaces it.

    Only a capability failure reads FAIL. A leg that timed out or could not
    reach the model measured nothing, so it reads WARN "could not measure",
    with the cause and no advice to replace the model. On the range the doctor
    told the operator to replace a model after a 30 s gateway timeout, while
    the same model landed 10 of 10 eval verdicts in the same minute.
    """
    fitness = await probe_model_fitness(settings)
    grade = str(fitness.get("grade", "fail"))
    detail = str(fitness.get("detail", ""))
    if grade == "pass":
        return [CheckResult("model fitness", "PASS", detail)]
    unmeasured = _unmeasured_legs(fitness) if grade == "fail" else None
    if unmeasured:
        model = str(fitness.get("model") or "") or "the investigation model"
        causes = " ".join(str(leg.get("detail") or leg.get("name") or "") for leg in unmeasured)
        return [
            CheckResult(
                "model fitness",
                "WARN",
                f"could not measure {model}. {causes}",
                hint="The call to the model did not finish. This is not a model capability "
                "result. Read the gateway row, then run the doctor again when the load drops.",
            )
        ]
    if grade == "degraded":
        return [
            CheckResult(
                "model fitness",
                "WARN",
                detail,
                hint="The model is usable and degraded. The config console's fitness "
                "probe shows the detail for each leg.",
            )
        ]
    return [
        CheckResult(
            "model fitness",
            "FAIL",
            detail,
            hint="An unfit investigation model returns only fallback Needs more info "
            "verdicts. Set ANALYST_MODEL to a model that passes structured output.",
        )
    ]


# ── Check 5c: audit chain (last 24 h) ────────────────────────────────────────


async def _audited_work_since(settings: Settings, since: datetime) -> int | None:
    """Investigations the store holds from *since* on, or None when unreadable.

    Each investigation writes audit records while it runs: its start, each
    tool call and its verdict. A rule-prior investigation copies an earlier
    verdict with no model call and writes none, so it is not counted. Nor is
    an eval investigation: the journey eval runs with no audit logger.
    """
    from sqlalchemy import func, or_, select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy
    from soc_ai.store.rule_prior import RULE_PRIOR_CLASS  # noqa: PLC0415 - lazy

    naive = since.astimezone(UTC).replace(tzinfo=None)
    try:
        engine = make_engine(settings)
        try:
            async with make_sessionmaker(engine)() as db:
                count = await db.scalar(
                    select(func.count())
                    .select_from(Investigation)
                    .where(
                        Investigation.created_at >= naive,
                        or_(
                            Investigation.run_class.is_(None),
                            Investigation.run_class != RULE_PRIOR_CLASS,
                        ),
                        Investigation.is_synth_eval.is_(False),
                    )
                )
        finally:
            await engine.dispose()
    except Exception:
        return None
    return int(count or 0)


def _naive_utc(value: Any) -> datetime | None:
    """An ISO time of a stored payload as a naive UTC datetime, or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo else at


async def _audit_stopped_since(settings: Settings, since: datetime) -> int | None:
    """Stored actions from *since* on that the audit trail stopped, or None when unreadable.

    Two rows record such an action with the cause "audit"
    (:data:`soc_ai.tools.write_exec.SYSTEMIC_AUDIT`): the ``auto_ack`` event
    of an investigation, and the failed ``action_executed`` receipt of a
    finding case. An automatic acknowledge belongs to the run of its
    investigation, so its time is the start of that investigation. A receipt
    carries its own time in ``at``.

    The window is in the SQL (review 2026-12-12, round 3, finding 7). The
    query read every stopped action of the store and filtered by time here.
    A row passes the SQL when its investigation started in the window, or when
    it is a receipt whose ``at`` text is not before the window. soc-ai writes
    ``at`` as ISO UTC, so the text compares in the order of time from the
    second on. The loop below keeps the exact rule, so the SQL only drops rows
    that the rule drops too.
    """
    from sqlalchemy import and_, or_, select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import Investigation, InvestigationEvent  # noqa: PLC0415 - lazy
    from soc_ai.tools.write_exec import SYSTEMIC_AUDIT  # noqa: PLC0415 - lazy

    naive = since.astimezone(UTC).replace(tzinfo=None)
    # The start of the window to the second, as the head of an ISO time.
    since_text = naive.replace(microsecond=0).isoformat()
    receipt_at = InvestigationEvent.payload["at"].as_string()
    try:
        engine = make_engine(settings)
        try:
            async with make_sessionmaker(engine)() as db:
                rows = (
                    await db.execute(
                        select(
                            InvestigationEvent.kind,
                            InvestigationEvent.payload,
                            Investigation.created_at,
                        )
                        .join(
                            Investigation, Investigation.id == InvestigationEvent.investigation_id
                        )
                        .where(
                            InvestigationEvent.kind.in_(("auto_ack", "action_executed")),
                            InvestigationEvent.payload["cause"].as_string() == SYSTEMIC_AUDIT,
                            or_(
                                Investigation.created_at >= naive,
                                and_(
                                    InvestigationEvent.kind == "action_executed",
                                    receipt_at >= since_text,
                                ),
                            ),
                        )
                    )
                ).all()
        finally:
            await engine.dispose()
    except Exception:
        return None
    stopped = 0
    for kind, payload, created_at in rows:
        at = created_at
        if kind == "action_executed" and isinstance(payload, dict):
            at = _naive_utc(payload.get("at")) or created_at
        if at is not None and at >= naive:
            stopped += 1
    return stopped


async def _empty_day_row(
    settings: Settings, *, write_health: Any = None, now: datetime | None = None
) -> CheckResult:
    """The row for a day that holds no audit record.

    A quiet day holds none, and that is an INFO. On production the grid
    refused every audit write for five days, and this row said INFO "a quiet
    day has none" while the store held the investigations of each of those
    days (2026-12-12).

    The row is a FAIL on the evidence of a failed write: the record of the
    server, or a stored action that the audit trail stopped
    (:func:`_audit_stopped_since`). Investigations in the store with no such
    evidence give a WARN that says what is known and what to check. A store
    restored from a backup, or a store older than the audit index, holds
    investigations with no audit record, and no write failed (hermetic walk,
    2026-12-12: the row said "The audit writes fail." beside an Audit trail
    row that read Up).
    """
    from soc_ai.audit.write_health import AuditWriteHealth  # noqa: PLC0415 - lazy

    name = "audit chain"
    now = now or datetime.now(tz=UTC)
    since = now - timedelta(days=1)
    hint_fail = (
        "Run the audit writes check above, and read the soc-ai log for the audit write "
        "errors. Fix the cause. Then run soc-ai audit verify --days 1."
    )
    if isinstance(write_health, AuditWriteHealth) and write_health.failed_since(since):
        # The audit writes row states the record. This row repeated 4 to 5 of
        # its sentences (review 2026-12-12, round 3), so it keeps its own fact
        # and points there.
        return CheckResult(
            name,
            "FAIL",
            "the last 24 h hold no audit record, and the audit writes of soc-ai failed in "
            "that time. See the audit writes check.",
            hint=hint_fail,
        )
    stopped = await _audit_stopped_since(settings, since)
    if stopped:
        return CheckResult(
            name,
            "FAIL",
            f"the last 24 h hold no audit record. The store records {stopped} "
            f"{'action' if stopped == 1 else 'actions'} from the same 24 h that soc-ai "
            "stopped, because the audit record failed.",
            hint=hint_fail,
        )
    work = await _audited_work_since(settings, since)
    if work:
        known = "No stored action shows a failed audit write."
        if isinstance(write_health, AuditWriteHealth):
            started = write_health.started_at.astimezone(UTC)
            known += (
                " soc-ai has no record of a failed audit write since it started at "
                f"{started:%Y-%m-%d %H:%M} UTC."
            )
        return CheckResult(
            name,
            "WARN",
            "the last 24 h hold no audit record. The store holds "
            f"{work} {'investigation' if work == 1 else 'investigations'} from the same 24 h, "
            f"and each investigation writes audit records. {known}",
            hint=f"{_STATUS_ROW} Run the audit writes check above. Read the soc-ai log for "
            "audit write errors. A restored store, or a store older than the audit index, "
            "also gives this row.",
        )
    return CheckResult(
        name,
        "INFO",
        "the last 24 h hold no audit record. Nothing to verify.",
        hint="soc-ai writes an audit record for each verdict and each write. "
        + (
            "The store holds no investigation from the same 24 h."
            if work == 0
            else "soc-ai could not read the store, so it cannot tell a quiet day from "
            "failed audit writes."
        ),
    )


async def check_audit_chain(
    settings: Settings,
    *,
    timeout_s: float = _AUDIT_CHAIN_TIMEOUT_S,
    write_health: Any = None,
) -> CheckResult:
    """Verify the audit hash chain over the last 24 h, with a bounded read.

    The doctor and the preflight said green while the verify-chain endpoint
    said the chain was broken: neither looked at the chain. This row closes
    that gap with the same streamed verifier the CLI and the endpoint use.

    PASS intact. WARN duplicate sequence numbers only: two writers appended at
    once, and no record was altered. FAIL any other break: a record was
    altered, deleted or reordered. INFO when the check could not run: a slow
    grid is not a verdict about the chain. A day with no record is INFO when
    soc-ai did no work that day, and WARN or FAIL by the evidence of failed
    writes otherwise (see :func:`_empty_day_row`).
    """
    from soc_ai.audit import verify as audit_verify  # noqa: PLC0415 - lazy

    name = "audit chain"
    hint_run = "Run soc-ai audit verify --days 1 to check the chain."
    elastic = _probe_client(settings)
    try:
        result = await asyncio.wait_for(
            audit_verify.verify_audit_chain(
                elastic,
                settings.audit_index_alias,
                days=1,
                max_records=_AUDIT_CHAIN_MAX_RECORDS,
            ),
            timeout=timeout_s,
        )
    except TimeoutError:
        return CheckResult(
            name,
            "INFO",
            f"not checked: the grid did not answer in {timeout_s:.0f} s.",
            hint=hint_run,
        )
    except GridPartialResultsError:
        return CheckResult(
            name,
            "INFO",
            "not checked: the grid read only part of the audit index.",
            hint=hint_run,
        )
    except Exception as exc:
        return CheckResult(name, "INFO", f"not checked: {_safe_reason(exc)}", hint=hint_run)
    finally:
        with contextlib.suppress(Exception):
            await elastic.aclose()

    if result.ok:
        if result.records_verified == 0:
            # A PASS over zero records verified nothing (dogfood 2026-10-19, R5-D27).
            # And an INFO over zero records hid five days of failed writes.
            return await _empty_day_row(settings, write_health=write_health)
        detail = (
            f"intact: {result.records_verified} records in the last 24 h, "
            f"seq {result.first_seq}..{result.last_seq}."
        )
        if result.capped:
            detail += " The check read the newest records only."
        return CheckResult(name, "PASS", detail)
    blast = audit_verify.describe_blast_radius(result)
    if audit_verify.is_duplicates_only(result):
        return CheckResult(
            name,
            "WARN",
            f"duplicate sequence numbers in the last 24 h: {result.duplicate_seqs}. "
            "No record was altered.",
            hint="Two writers appended at once. Run soc-ai audit verify for the detail.",
        )
    what = "a record was altered" if result.altered_records else "the chain does not verify"
    return CheckResult(
        name,
        "FAIL",
        f"{what} in the last 24 h. {blast}".strip(),
        hint="Run soc-ai audit verify --days 1 for the detail. Treat an altered record as "
        "an incident.",
    )


# ── Check 5d: the admin password (dogfood 2026-10-19, H1-D5) ─────────────────


async def check_admin_password(settings: Settings) -> list[CheckResult]:
    """WARN while the bootstrap admin still signs in with a generated password.

    The first start writes the generated password to a sidecar file, and
    ``setup.sh`` writes one into ``.env``. A reader of either file can sign in
    as admin until the password changes. Only a service-log line said so. No
    row when the store holds no ``admin`` account. INFO with authentication
    off: every visitor has admin access then, and the row is a fact.
    """
    from soc_ai.bootstrap_credential import (  # noqa: PLC0415 - lazy
        BOOTSTRAP_ADMIN_USERNAME,
        SOURCE_SIDECAR,
        bootstrap_credential_path,
        generated_password_source,
    )
    from soc_ai.store.auth import list_users  # noqa: PLC0415 - lazy

    name = "admin password"
    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            users = await list_users(db)
    except (OperationalError, ProgrammingError):
        # A store with no schema yet. The store row names that, once.
        return []
    finally:
        await engine.dispose()
    admin = next((u for u in users if u.username == BOOTSTRAP_ADMIN_USERNAME), None)
    if admin is None:
        return []
    source = await generated_password_source(settings, admin.username, admin.password_hash)
    if source is None:
        return [CheckResult(name, "PASS", "the admin account does not use a generated password.")]
    where = (
        str(bootstrap_credential_path(settings))
        if source == SOURCE_SIDECAR
        else "BOOTSTRAP_ADMIN_PASSWORD in .env"
    )
    detail = (
        f"the admin account still uses the generated password. The password is in {where}. "
        "A reader of that file can sign in as admin."
    )
    hint = "Sign in as admin. Open the account menu and select Change password."
    if not settings.api_auth_required:
        return [CheckResult(name, "INFO", detail, hint=hint)]
    return [CheckResult(name, "WARN", detail, hint=hint)]


# ── Check: live analytics that read no data (lab round 2026-11-22, AN2) ───────

# The titles the line names. The count names the rest.
_BLIND_TITLES_SHOWN = 3
_LEVEL_ORDER = ("critical", "high", "medium", "low", "informational")


async def check_blind_analytics(settings: Settings) -> list[CheckResult]:
    """WARN while one or more live query analytics were blind on the last sweep.

    Blind: the precondition query of the analytic found no document. The grid
    holds no event of the type that the analytic reads, and the analytic
    cannot fire. Status showed seven such analytics, four of them critical,
    and no row of Setup health named the gap. A query that the grid refused
    is a failed run and no blind run, so it does not count here.

    The newest trail row of each analytic decides, the row Status reads. No
    row when no live query analytic has a sweep on record. The check reads the
    store only: no grid query.
    """
    from soc_ai.hunting.catalog_tiers import effective_catalog  # noqa: PLC0415 - lazy
    from soc_ai.store import hunt_spec_sweeps as sweeps_svc  # noqa: PLC0415 - lazy

    name = "blind analytics"
    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            cat = await effective_catalog(db)
            status = await sweeps_svc.catalog_status(db, now=datetime.now(UTC).replace(tzinfo=None))
    except (OperationalError, ProgrammingError):
        # A store with no schema yet. The store row names that, once.
        return []
    finally:
        await engine.dispose()
    swept = [
        spec
        for spec_id, spec in cat.listed.items()
        if spec.evaluator == "match" and cat.status_of(spec_id)[1] == "live" and spec_id in status
    ]
    if not swept:
        return []
    blind = sorted(
        (spec for spec in swept if status[spec.id].blind),
        key=lambda spec: (
            _LEVEL_ORDER.index(spec.level) if spec.level in _LEVEL_ORDER else len(_LEVEL_ORDER),
            spec.title,
        ),
    )
    if not blind:
        return [
            CheckResult(
                name,
                "PASS",
                f"every live analytic read data on its last sweep. {len(swept)} "
                f"analytic{'' if len(swept) == 1 else 's'} checked.",
            )
        ]
    # In quotes: a title holds colons and commas of its own.
    titles = ", ".join(f'"{spec.title}"' for spec in blind[:_BLIND_TITLES_SHOWN])
    rest = len(blind) - _BLIND_TITLES_SHOWN
    named = f"{titles} and {rest} more" if rest > 0 else titles
    one = len(blind) == 1
    detail = (
        f"{len(blind)} live analytic{'' if one else 's'} "
        f"{'was' if one else 'were'} blind on {'its' if one else 'their'} last sweep: {named}. "
        f"The grid holds no event of the type that {'it reads' if one else 'they read'}."
    )
    hint = (
        "Add the telemetry that each blind analytic reads, or retire the analytic. "
        "Status lists the blind analytics."
    )
    return [CheckResult(name, "WARN", detail, hint=hint)]


# ── Check 5e: backups (dogfood 2026-10-19, R5-D14) ────────────────────────────

# The nightly job runs once a day. Two days leaves room for one late run.
_BACKUP_STALE_AFTER = timedelta(hours=48)


def check_backups(settings: Settings, *, now: datetime | None = None) -> list[CheckResult]:
    """The newest ``soc-ai backup`` archive in ``<data dir>/backups``.

    Settings > Scheduled maintenance read this directory and said the backup
    job did not run, while every doctor row stayed green. Same directory, same
    rule, one answer. A PostgreSQL store is INFO: ``soc-ai backup`` does not
    cover it.
    """
    name = "backups"
    if is_postgres_url(store_url(settings)):
        return [
            CheckResult(
                name,
                "INFO",
                "the store is PostgreSQL. soc-ai backup does not cover it. Back it up "
                "with pg_dump.",
            )
        ]
    backups_dir = Path(settings.soc_ai_data_dir) / "backups"
    # The command writes a dated archive into the directory this check reads.
    # The Diagnostics pane offers it with a Copy button: the review of
    # 2026-11-12 found the warning with no command on any page.
    command = f"mkdir -p {backups_dir} && cd {backups_dir} && soc-ai backup"
    hint = (
        f"Run `{command}` from a nightly host cron job. In Docker, run "
        f"`docker compose exec -T soc-ai sh -c '{command}'`. See docs/DOCKER.md, "
        "Backup schedule and retention. soc-ai reads this directory only. A job that "
        "writes to another directory does not show here."
    )
    try:
        archives = [p for p in backups_dir.glob("soc-ai-backup-*.tar.gz") if p.is_file()]
        newest = max((p.stat().st_mtime for p in archives), default=None)
    except OSError:
        newest = None
    if newest is None:
        return [CheckResult(name, "WARN", f"no backup archive in {backups_dir}.", hint=hint)]
    now = now or datetime.now(UTC)
    age = now - datetime.fromtimestamp(newest, tz=UTC)
    if age > _BACKUP_STALE_AFTER:
        days = int(age.total_seconds() // 86400)
        return [
            CheckResult(
                name,
                "WARN",
                f"the newest backup archive in {backups_dir} is {days} days old.",
                hint=hint,
            )
        ]
    return [
        CheckResult(
            name,
            "PASS",
            f"the newest backup archive in {backups_dir} is {_backup_age(age)} old.",
        )
    ]


def _backup_age(age: timedelta) -> str:
    """'less than 1 min', 'N min' under one hour, else 'N h', each rounded down.

    The row said "1 h old" for an archive of one minute ago: the count of
    hours had a minimum of 1 (review 2026-12-13). A modification time in the
    future, from a skewed clock, also reads as less than 1 min.
    """
    seconds = age.total_seconds()
    if seconds < 60:
        return "less than 1 min"
    if seconds < 3600:
        return f"{int(seconds // 60)} min"
    return f"{int(seconds // 3600)} h"


# ── Check: free space on the data volume (WARN) ──────────────────────────────

# The two limits of the row. Either one is enough for a WARN.
_DISK_MIN_FREE_FRACTION = 0.15
_DISK_MIN_FREE_BYTES = 2 * 1024**3
_GIB = 1024**3


def _disk_usage(path: Path) -> tuple[int, int]:
    """Total and free bytes of the volume that holds ``path``."""
    usage = shutil.disk_usage(path)
    return int(usage.total), int(usage.free)


def _existing_dir(path: Path) -> Path:
    """``path``, or its nearest parent that exists.

    A data directory that no start has made yet is on the volume of its
    parent, and the row still has a volume to measure.
    """
    current = path.resolve()
    while not current.exists() and current != current.parent:
        current = current.parent
    return current


def check_disk(settings: Settings) -> list[CheckResult]:
    """Free space on the volume that holds the data directory.

    A full volume stops every write to the store, and triage and hunts stop
    with it. A production host ran with 1.9 G free on a volume where one
    backup needs 770 MB and one deploy needs up to 1.4 G, and no doctor row
    said so. WARN below 15% free or below 2 G free. The hint names the fix.
    """
    name = "disk space"
    data_dir = Path(settings.soc_ai_data_dir)
    hint = (
        "Make the volume larger, or remove files from it. Old backup archives, unused "
        "container images and the Docker build cache use the most space. "
        "`docker image prune` and `docker builder prune` remove the last two. "
        "A full volume stops every write to the store, and triage and hunts stop."
    )
    try:
        total, free = _disk_usage(_existing_dir(data_dir))
    except OSError as exc:
        return [
            CheckResult(
                name,
                "WARN",
                f"soc-ai cannot read the free space of the volume of {data_dir}: "
                f"{_safe_reason(exc)}.",
                hint="Check that the data directory exists and that soc-ai can read it.",
            )
        ]
    if total <= 0:
        return [
            CheckResult(name, "INFO", f"the volume of {data_dir} reports no size. No check ran.")
        ]
    percent = 100.0 * free / total
    detail = (
        f"{free / _GIB:.1f} G of {total / _GIB:.1f} G is free on the volume of "
        f"{data_dir}. That is {percent:.0f}%."
    )
    if free < _DISK_MIN_FREE_BYTES or free / total < _DISK_MIN_FREE_FRACTION:
        return [
            CheckResult(
                name,
                "WARN",
                f"{detail} The limits are 2 G and {_DISK_MIN_FREE_FRACTION * 100:.0f}%.",
                hint=hint,
            )
        ]
    return [CheckResult(name, "PASS", detail)]


# ── Check: the data directory on a volume of the container (WARN) ─────────────

# The image declares this directory, and compose mounts the soc_ai_data volume
# on it. A CI job container has /.dockerenv too, but not this directory.
_IMAGE_DATA_DIR = Path("/var/lib/soc-ai/data")
# Docker writes the first file and podman the second.
_CONTAINER_MARKERS = (Path("/.dockerenv"), Path("/run/.containerenv"))


def _in_soc_ai_image() -> bool:
    """True inside a container of the soc-ai image."""
    return any(m.exists() for m in _CONTAINER_MARKERS) and _IMAGE_DATA_DIR.is_dir()


def _on_mount(path: Path) -> bool:
    """True when ``path`` or a parent below the root is a mount point."""
    current = _existing_dir(path)
    while current != current.parent:
        if os.path.ismount(current):
            return True
        current = current.parent
    return False


def check_data_volume(
    settings: Settings,
    *,
    in_container: bool | None = None,
    on_mount: Callable[[Path], bool] | None = None,
) -> list[CheckResult]:
    """In a container, the data directory must be on a mounted volume.

    ``.env.example`` set ``SOC_AI_DATA_DIR=data``, and compose passed it over
    the image value (outside review 3, I3). The store, the sessions and the
    signing key went into the container layer, and the next recreate deleted
    them with no error. A host install gets no row.
    """
    container = _in_soc_ai_image() if in_container is None else in_container
    if not container:
        return []
    name = "data volume"
    data_dir = Path(settings.soc_ai_data_dir)
    try:
        shown = data_dir.resolve()
        mounted = (on_mount or _on_mount)(data_dir)
    except OSError as exc:
        return [
            CheckResult(
                name,
                "WARN",
                f"soc-ai cannot read the mounts of the data directory {data_dir}: "
                f"{_safe_reason(exc)}.",
                hint="Check that the data directory exists and that soc-ai can read it.",
            )
        ]
    if mounted:
        return [CheckResult(name, "PASS", f"the data directory {shown} is on a mounted volume.")]
    return [
        CheckResult(
            name,
            "WARN",
            f"soc-ai runs in a container, and the data directory {shown} is not on a "
            "mounted volume. The next recreate of the container deletes the store, the "
            "sessions and the signing key.",
            hint=(
                "Copy the data directory out of the container first. Then remove the "
                "SOC_AI_DATA_DIR line from .env, or set SOC_AI_DATA_DIR=/var/lib/soc-ai/data. "
                "See docs/DOCKER.md, Data directory."
            ),
        )
    ]


def check_pcap_key(settings: Settings) -> list[CheckResult]:
    """The PCAP SSH key must be readable by its owner alone.

    The Docker guide gave the key mode 0644 (outside review 3, I16e). Each
    user of the host could then read the private key, and OpenSSH refuses a
    key that the group or other users can read, so the PCAP fetch failed. A
    setup with no ``so_ssh_key`` gets no row.
    """
    key = settings.so_ssh_key
    if key is None:
        return []
    name = "pcap key"
    try:
        mode = key.stat().st_mode & 0o777
    except OSError as exc:
        return [
            CheckResult(
                name,
                "WARN",
                f"soc-ai cannot read the mode of the PCAP key {key}: {_safe_reason(exc)}.",
                hint=(
                    "Check SO_SSH_KEY and the mount of the key. See docs/DOCKER.md, PCAP key mount."
                ),
            )
        ]
    if mode & 0o077:
        return [
            CheckResult(
                name,
                "WARN",
                f"the group or other users can read or write the PCAP key {key}. Its mode is "
                f"{mode:04o}. OpenSSH refuses such a key, so the PCAP fetch fails.",
                hint=(
                    "Give the key to the user of soc-ai and set mode 0600. In Docker, run "
                    "sudo chown 1000:1000 ./certs/so_pcap and sudo chmod 600 ./certs/so_pcap. "
                    "See docs/DOCKER.md, PCAP key mount."
                ),
            )
        ]
    return [CheckResult(name, "PASS", f"only the owner can read the PCAP key {key}.")]


# ── Check 6: egress posture (INFO only) ──────────────────────────────────────

# The doctor lines mirror the config console's egress-policy read-model
# (soc_ai.api.webui.routes_config.api_egress_policy) — same row builder, same
# wording, and the SAME ROWS. It used to list six of the nine, and the three it
# left out (web search, page fetch, online enrichment) were the ones switched
# on. INFO only: posture is a fact to surface, never a pass/fail judgement.


def check_egress_posture(settings: Settings) -> list[CheckResult]:
    """One INFO line per egress destination, worded like the egress-policy page."""
    # Heavy (FastAPI) import, only needed when the doctor runs — and importing
    # the REAL row builder is what keeps the wording consistent by construction.
    from soc_ai.api.webui.routes_config import (  # noqa: PLC0415
        _egress_destinations,
        gateway_host,
        gateway_is_local,
    )

    try:
        rows = _egress_destinations(settings)
        host = gateway_host(settings)
        local = gateway_is_local(settings)
    except Exception as exc:
        return [
            CheckResult("egress", "INFO", f"the egress posture is unavailable: {_safe_reason(exc)}")
        ]
    # The investigation model has no switch, so it is no optional destination.
    optional_on = any(row["enabled"] for row in rows if not row.get("always_on"))
    results = [
        CheckResult(
            "egress",
            "INFO",
            (
                "at least one optional egress destination is on. "
                if optional_on
                else "each optional egress destination is off. "
            )
            + f"The investigation model gets each investigation at the gateway {host}, "
            + (
                "which is on this network. Data sent to that gateway leaves the network "
                "only if that gateway routes to a cloud provider."
                if local
                else "which is outside this network. Each investigation leaves the network."
            ),
        )
    ]
    for row in rows:
        if row.get("via_gateway") and (row["enabled"] or row.get("always_on")):
            state = "in use" if local else "leaves this network"
        else:
            state = "ON" if row["enabled"] else "off"
        label = str(row["label"]).rstrip(".")
        redaction = str(row["redaction"]).rstrip(".")
        results.append(
            CheckResult(
                f"egress: {row['id']}",
                "INFO",
                f"{state}. {label}. Redaction: {redaction}.",
            )
        )
    return results


# ── Check 6b: a gateway outside the network with the redaction off ───────────


def check_gateway_redaction(settings: Settings) -> list[CheckResult]:
    """WARN when the model gateway is outside the network and the redaction is off.

    setup.sh stops an install in that state. A provider address set by hand in
    .env never passes through setup.sh, and the egress rows are INFO only, so no
    row warned. The rule is ``gateway_is_local``, the rule of the Egress policy
    panel. It reads the address text only: no DNS lookup and no connection.
    """
    from soc_ai.api.webui.routes_config import gateway_host, gateway_is_local  # noqa: PLC0415
    from soc_ai.store.config_overrides import WHITELIST_BY_KEY  # noqa: PLC0415

    name = "gateway redaction"
    try:
        host = gateway_host(settings)
        local = gateway_is_local(settings)
    except Exception as exc:
        return [CheckResult(name, "INFO", f"not checked: {_safe_reason(exc)}")]
    if host == "unset":
        return [
            CheckResult(
                name,
                "INFO",
                "no model gateway is set, so soc-ai sends no data to a model.",
                hint="Set LITELLM_BASE_URL.",
            )
        ]
    if local:
        return [
            CheckResult(
                name,
                "PASS",
                f"the gateway {host} is internal. Data sent to that gateway leaves the "
                "network only if that gateway routes to a cloud provider.",
            )
        ]
    if settings.analyst_cloud_redaction:
        return [
            CheckResult(
                name,
                "PASS",
                f"the gateway {host} is outside the network, and ANALYST_CLOUD_REDACTION is "
                "on. Some data still leaves in clear. docs/SAFETY_MODEL.md lists that data.",
            )
        ]
    # A saved console value wins over .env, so the hint names both places and the
    # order. An edit of .env alone changes nothing while a saved value exists.
    spec = WHITELIST_BY_KEY["analyst_cloud_redaction"]
    return [
        CheckResult(
            name,
            "WARN",
            f"the gateway {host} is outside the network, and ANALYST_CLOUD_REDACTION is off. "
            "The alert data, the prompts and the tool results of each investigation, hunt and "
            "chat leave the network with no redaction.",
            hint=f'Turn on "{spec.label}" in Settings > {spec.section} of the config console, '
            "or set ANALYST_CLOUD_REDACTION=true in .env. As an alternative, set "
            "LITELLM_BASE_URL to an internal gateway. A value saved in the console overrides "
            ".env. If the name is internal, add its suffix to ORACLE_INTERNAL_SUFFIXES. "
            "If the address is internal, add its range to INTERNAL_CIDRS. "
            "See docs/SAFETY_MODEL.md, Cloud route of the installer.",
        )
    ]


# ── Check 7: blocklist feed freshness (WARN, never FAIL) ─────────────────────

# Source → on-disk filename, mirroring the loaders in
# soc_ai.enrichment.blocklists (each loader reads exactly this file and records
# its mtime into BlocklistDB.file_mtimes). internal_seed is EXCLUDED on
# purpose: it is operator-curated, not a refreshed feed, so mtime age says
# nothing about its health.
_BLOCKLIST_FEED_FILES: dict[str, str] = {
    "urlhaus": "urlhaus.csv",
    "threatfox": "threatfox.json",
    "feodo": "feodo.csv",
    "tor": "tor_exits.txt",
    "spamhaus_drop": "spamhaus_drop.txt",
}

# The feeds abuse.ch gates behind a free Auth-Key (2024 policy). Without the key
# `blocklists refresh` skips them, so these three can never become fresh and the
# warning about them can never clear — see _blocklist_hint.
_ABUSE_CH_FEEDS = frozenset({"urlhaus", "threatfox", "feodo"})


_RESTART_AFTER_SWAP = "soc-ai loads the files at start. After a swap, restart soc-ai."


def _open_proxy_blocks(proxies: list[str]) -> list[str]:
    """The entries in ``proxy_trusted_ips`` that trust every address: a /0 block."""
    found: list[str] = []
    for entry in proxies:
        text = str(entry).strip()
        if "/" not in text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if network.prefixlen == 0:
            found.append(text)
    return found


# ── Authentication and the listening sockets ────────────────────────────────

# The kernel's TCP socket tables. Column 2 is the local address, column 4 the
# state, and 0A is LISTEN. Each address word is the hex of a native-order u32.
_PROC_NET_TCP: tuple[str, ...] = ("/proc/net/tcp", "/proc/net/tcp6")
_TCP_LISTEN = "0A"


def _read_proc_net(path: str) -> str:
    """One socket table. A seam for the tests: they hand the doctor a fake table."""
    with open(path, encoding="ascii") as fh:
        return fh.read()


def _decode_proc_address(hex_addr: str) -> str:
    """``0100007F`` to ``127.0.0.1``, and the 32-digit IPv6 form to its text."""
    words = [int(hex_addr[i : i + 8], 16) for i in range(0, len(hex_addr), 8)]
    packed = struct.pack("=" + "I" * len(words), *words)
    family = socket.AF_INET if len(words) == 1 else socket.AF_INET6
    return socket.inet_ntop(family, packed)


def listening_addresses(
    port: int, *, read: Callable[[str], str] | None = None
) -> tuple[list[str], list[str]]:
    """The local addresses with a LISTEN socket on *port*, and the read errors.

    Reads ``/proc/net/tcp`` and ``/proc/net/tcp6``. A host with IPv6 off has no
    tcp6 table, so one missing table is not an error. Both unreadable gives no
    address and two errors, and the caller says it could not read them.
    """
    reader = read or _read_proc_net
    found: list[str] = []
    errors: list[str] = []
    for path in _PROC_NET_TCP:
        try:
            text = reader(path)
        except OSError as exc:
            errors.append(f"{path}: {exc.strerror or type(exc).__name__}")
            continue
        for line in text.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 4 or cols[3] != _TCP_LISTEN or ":" not in cols[1]:
                continue
            addr_hex, port_hex = cols[1].rsplit(":", 1)
            try:
                if int(port_hex, 16) != port:
                    continue
                addr = _decode_proc_address(addr_hex)
            except (ValueError, OSError, struct.error):
                continue
            shown = f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
            if shown not in found:
                found.append(shown)
    if len(errors) < len(_PROC_NET_TCP):
        errors = []
    return found, errors


def _is_loopback_listener(shown: str) -> bool:
    host = shown.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(ip.is_loopback or (mapped is not None and mapped.is_loopback))


def check_authentication(
    settings: Settings,
    *,
    read: Callable[[str], str] | None = None,
    in_container: bool | None = None,
) -> list[CheckResult]:
    """Authentication on or off, and when off, the addresses that carry the port.

    The app cannot see uvicorn's bind. The start warning read ``SOC_AI_HOST``
    and said "loopback bind 127.0.0.1" on a range where the systemd unit bound
    0.0.0.0 and a remote browser used the API with no login. The doctor reads
    the kernel's socket tables, which hold the real bind, and fails soft when
    it cannot read them.
    """
    name = "authentication"
    if settings.api_auth_required:
        return [CheckResult(name, "PASS", "on. Each API call needs a session or a token.")]
    port = int(settings.soc_ai_port)
    addresses, errors = listening_addresses(port, read=read)
    container = Path("/.dockerenv").exists() if in_container is None else in_container
    note = (
        " soc-ai runs in a container. The port that the host publishes sets the reach. "
        "See SOC_AI_BIND."
        if container
        else ""
    )
    fix = "Set API_AUTH_REQUIRED=true for a shared deployment."
    if errors:
        return [
            CheckResult(
                name,
                "WARN",
                f"off. soc-ai could not read the listening sockets: {'; '.join(errors)}.{note}",
                hint=f"Run `ss -ltn` to list them. {fix}",
            )
        ]
    if not addresses:
        return [
            CheckResult(
                name,
                "WARN",
                f"off. No socket on this host listens on port {port}. soc-ai cannot tell "
                f"which addresses the server binds.{note}",
                hint=f"Start the server, or check SOC_AI_PORT. {fix}",
            )
        ]
    listed = ", ".join(addresses)
    if all(_is_loopback_listener(a) for a in addresses):
        return [
            CheckResult(
                name,
                "INFO",
                f"off. Port {port} listens on {listed} only. Only this host can call the API."
                f"{note}",
            )
        ]
    return [
        CheckResult(
            name,
            "WARN",
            f"off. Port {port} listens on {listed}. Another host that reaches this host can "
            f"call the API with no login.{note}",
            hint=f"{fix} Or bind the server to 127.0.0.1.",
        )
    ]


def check_tls(settings: Settings, *, now: datetime | None = None) -> list[CheckResult]:
    """The certificate soc-ai serves with, or the reason it serves plain HTTP."""
    proxies = [str(p) for p in (getattr(settings, "proxy_trusted_ips", None) or [])]
    rows = [_tls_mode_row(settings, proxies, now=now)]
    if _open_proxy_blocks(proxies):
        rows.append(
            CheckResult(
                "tls",
                "WARN",
                "PROXY_TRUSTED_IPS trusts every address. "
                "Any client can forge the forwarded headers.",
                hint=(
                    "List the proxy address or the Docker address pool, for example "
                    "172.16.0.0/12. Do not list 0.0.0.0/0 or ::/0."
                ),
            )
        )
    return rows


def _tls_mode_row(settings: Settings, proxies: list[str], *, now: datetime | None) -> CheckResult:
    """The one row that states the TLS mode and the state of the served certificate."""
    from soc_ai.tls_status import describe, inspect_tls  # noqa: PLC0415 - lazy

    status = inspect_tls(settings.soc_ai_tls_cert, settings.soc_ai_tls_key, now=now)
    if status.mode == "off":
        if proxies:
            return CheckResult(
                "tls",
                "INFO",
                "TLS terminates at the proxy. soc-ai serves plain HTTP and trusts "
                f"forwarded headers from {', '.join(proxies)}. "
                "Confirm SOC_AI_BIND=127.0.0.1 so port 8443 stays on the host loopback.",
            )
        # The real listeners, not the configured host: the systemd unit and
        # the container pass their own bind to the server, and the setting
        # keeps its loopback default there.
        addresses, _errors = listening_addresses(int(settings.soc_ai_port))
        # With no listener on the port, for example from the CLI while the
        # service is down, the configured host is the only fact there is.
        if addresses:
            on_loopback = all(_is_loopback_listener(a) for a in addresses)
            host = ", ".join(sorted(addresses))
        else:
            host = str(settings.soc_ai_host)
            on_loopback = host in {"127.0.0.1", "::1", "localhost"}
        if on_loopback:
            return CheckResult("tls", "INFO", "TLS is off. soc-ai serves plain HTTP on loopback.")
        return CheckResult(
            "tls",
            "WARN",
            f"TLS is off. soc-ai serves plain HTTP on {host}, and no proxy is trusted.",
            hint=(
                "Set SOC_AI_TLS_CERT and SOC_AI_TLS_KEY for the direct path. Behind a proxy, "
                "set PROXY_TRUSTED_IPS to the proxy address. See docs/DOCKER.md, TLS."
            ),
        )
    detail = describe(status)
    if status.errors:
        return CheckResult(
            "tls",
            "FAIL",
            detail,
            hint=(
                "Install a valid certificate and key at the configured paths. "
                f"{_RESTART_AFTER_SWAP}"
            ),
        )
    proxy_hint = (
        "For a browser-trusted certificate with automatic renewal, use the proxy path: "
        "scripts/tls-proxy.sh enable <domain>. See docs/DOCKER.md, TLS."
    )
    # describe() already states the expiry. Repeat only the other warnings.
    extra = [w for w in status.warnings if not w.startswith("The certificate expires in")]
    only_self_signed = status.self_signed and status.expiry_band is None and status.chain_ok
    if only_self_signed:
        return CheckResult(
            "tls",
            "INFO",
            f"{detail} {' '.join(extra)} The proxy path gives a trusted certificate.",
            hint=proxy_hint,
        )
    if status.warnings:
        return CheckResult(
            "tls",
            "WARN",
            " ".join([detail, *extra]),
            hint=f"{proxy_hint} {_RESTART_AFTER_SWAP}",
        )
    sans = ", ".join(status.sans) if status.sans else "no SAN"
    return CheckResult("tls", "PASS", f"{detail} Names: {sans}. Chain of {status.chain_length}.")


def check_time_zone(settings: Settings) -> CheckResult:
    """The zone of each acknowledge and of the work hours of a host.

    An unknown name reads as UTC in every reader of this setting, so it is a WARN. A check in
    the settings would stop the start of a deployment that works today.
    """
    zone = settings.so_timezone
    try:
        ZoneInfo(zone)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return CheckResult(
            "time zone",
            "WARN",
            f"The time zone {zone} is not known, so soc-ai uses UTC."
            if zone
            else "SO_TIMEZONE is empty, so soc-ai uses UTC.",
            hint="Set SO_TIMEZONE in .env to an IANA name, for example Europe/Berlin. "
            "Then restart soc-ai.",
        )
    return CheckResult("time zone", "PASS", f"soc-ai uses the time zone {zone}.")


# The name of each refreshable feed in operator prose.
_BLOCKLIST_FEED_NAMES: dict[str, str] = {
    "urlhaus": "URLhaus",
    "threatfox": "ThreatFox",
    "feodo": "Feodo",
    "tor": "Tor",
    "spamhaus_drop": "Spamhaus DROP",
}


def _and_join(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return f"{', '.join(items[:-1])} and {items[-1]}"


def _feeds_phrase(sources: list[str]) -> str:
    """The phrase for the feeds: "the Tor feed", "the Feodo, ThreatFox and URLhaus feeds"."""
    names = _and_join([_BLOCKLIST_FEED_NAMES.get(s, s) for s in sources])
    return f"the {names} feed" if len(sources) == 1 else f"the {names} feeds"


def _offline_feed_step(settings: Settings) -> str:
    """The step for a host that cannot run the refresh (panel 1.6.2, Medium 8)."""
    return (
        "On a host with no internet access, copy the feed files to "
        f"`{settings.blocklist_data_dir}`. A running soc-ai loads them within about one minute."
    )


def _blocklist_hint(settings: Settings, missing: list[str], stale: list[str]) -> str:
    """What would actually clear this warning, in THIS configuration.

    The hint used to say "run `soc-ai blocklists refresh`" unconditionally. On a
    deployment with no Auth-Key that command cannot fix the three abuse.ch feeds
    — it skips them by design — so the warning returned every day with the same
    unusable advice, and the only two things that would clear it (get a key, or
    stop asking for those feeds) went unmentioned. A warning nobody can act on
    teaches its reader to stop reading the doctor, which costs more than the
    feeds do.
    """
    # `stale` entries carry an age suffix; the source is the first token.
    sources = set(missing) | {s.split(" ", 1)[0] for s in stale}
    keyless = settings.abuse_ch_auth_key is None
    unrefreshable = sorted(_ABUSE_CH_FEEDS & sources) if keyless else []
    refreshable = sorted(sources - set(unrefreshable))
    sentences: list[str] = []
    # The feeds read by their names: "the Tor feed", "the Feodo, ThreatFox and
    # URLhaus feeds". The hint read "to fetch tor. feodo, threatfox, urlhaus
    # need ...", a sentence that started lowercase (dogfood round 2, V2-3).
    if refreshable:
        # Tor needs no key. The range doctor listed it as never refreshed, and
        # the hint gave no step for it (dogfood 2026-10-19, R1-D21).
        sentences.append(f"Run `soc-ai blocklists refresh` to fetch {_feeds_phrase(refreshable)}.")
    if unrefreshable:
        one = len(unrefreshable) == 1
        ids = _and_join([f"`{s}`" for s in unrefreshable])
        phrase = _feeds_phrase(unrefreshable)
        sentences += [
            f"{phrase[0].upper()}{phrase[1:]} {'needs' if one else 'need'} an abuse.ch Auth-Key. "
            "The key is free.",
            "ABUSE_CH_AUTH_KEY is not set, so `soc-ai blocklists refresh` skips "
            f"{'this feed' if one else 'these feeds'}.",
            "To clear the warning, register at https://auth.abuse.ch/ and set ABUSE_CH_AUTH_KEY.",
            f"Or remove {ids} from `blocklist_sources`.",
        ]
    sentences.append(_offline_feed_step(settings))
    sentences.append("Triage continues with stale or absent feeds. See docs/BLOCKLISTS.md.")
    return " ".join(sentences)


def _feed_load_facts(load: Any) -> str:
    """When the app loaded the feeds, and the entries of each feed."""
    when = load.loaded_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if load.counts:
        entries = ", ".join(
            f"{_BLOCKLIST_FEED_NAMES.get(source, source)} {n}" for source, n in load.counts.items()
        )
        facts = f"soc-ai loaded the feeds at {when}. The entries of each feed: {entries}."
    else:
        facts = f"soc-ai loaded the feeds at {when}. No feed loaded."
    for source, n in load.skipped.items():
        facts += (
            f" soc-ai cannot use {n} {'entry' if n == 1 else 'entries'} of the "
            f"{_BLOCKLIST_FEED_NAMES.get(source, source)} file."
        )
    if load.failed_at is not None and load.failure:
        failed = load.failed_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        facts += (
            f" The reload at {failed} failed because {load.failure}. "
            "soc-ai uses the feeds of the earlier load."
        )
    return facts


_SEED_HINT = (
    "Correct internal_seed.yaml. Use only the keys ips, domains and hashes. Write one indicator "
    "in each entry, with no range and no URL. See docs/BLOCKLISTS.md."
)


def _not_loaded_hint(causes: set[str]) -> str:
    """The step for each cause of a feed that is not loaded."""
    from soc_ai.enrichment import feed_reload  # noqa: PLC0415

    steps: list[str] = []
    if causes & {feed_reload.UNPARSED, feed_reload.EMPTY}:
        steps.append(
            "Correct the feed file, or run `soc-ai blocklists refresh` for a downloaded feed. "
            "soc-ai loads the feeds again at the next change of a file."
        )
    if feed_reload.UNREAD in causes:
        steps.append("Correct the access to the feed file. Then restart soc-ai.")
    if feed_reload.PENDING in causes:
        steps.append(
            "A running soc-ai loads a new file within about one minute. A change of a feed "
            "setting in .env needs a restart."
        )
    if feed_reload.HELD in causes:
        # soc-ai does not load the new file within a minute here: the reload
        # that failed keeps each new file out of the set.
        steps.append(
            "soc-ai loads the other new feed files at the next reload that succeeds. A change of "
            "a feed setting in .env needs a restart."
        )
    if feed_reload.NO_LICENSE in causes:
        steps.append(
            "Read the Spamhaus terms, set SPAMHAUS_LICENSE_ACKNOWLEDGED=true and restart "
            "soc-ai. Or remove `spamhaus_drop` from `blocklist_sources`."
        )
    return " ".join(steps)


def check_blocklists(settings: Settings, *, feed_load: Any = None) -> list[CheckResult]:
    """The feed files, and the last load of the app.

    ``feed_load`` is the :class:`soc_ai.enrichment.feed_reload.FeedLoad` of the
    server. The in-app preflight passes it. The CLI runs in another process,
    so it reads the record that the app writes in ``soc_ai_data_dir``. With
    no record the row states the files alone.
    """
    from soc_ai.enrichment.feed_reload import (  # noqa: PLC0415
        EMPTY,
        FEED_RETRY_SECONDS,
        UNPARSED,
        feeds_not_loaded,
        not_loaded_sentence,
        read_load_record,
    )

    load = feed_load if feed_load is not None else read_load_record(settings)
    if load is None:
        return _check_blocklist_files(settings)
    not_loaded = feeds_not_loaded(settings, load)
    [row] = _check_blocklist_files(settings, not_loaded=set(not_loaded))
    detail = _feed_load_facts(load)
    if not (row.status == "PASS" and load.failure):
        # After a failed reload, soc-ai does not use the new files, so the row
        # does not call them fresh.
        detail = f"{row.detail.rstrip('.')}. {detail}"
    status = row.status
    hint = row.hint
    if not_loaded:
        # A fresh file says nothing about a feed that is not in the set. The
        # row said "4 feed(s) are fresh" after a restart with a broken file.
        if status in ("PASS", "INFO"):
            status = "WARN"
        sentences = [not_loaded_sentence(s, cause) for s, cause in not_loaded.items()]
        detail = " ".join([detail, *sentences])
        # The seed hint below names the step for a seed list with no usable
        # entry and for one that does not parse.
        causes = {
            cause
            for source, cause in not_loaded.items()
            if not (source == "internal_seed" and cause in (EMPTY, UNPARSED))
        }
        hint = f"{_not_loaded_hint(causes)} {hint}".strip()
    seed_unparsed = not_loaded.get("internal_seed") == UNPARSED or (
        # A failed reload keeps the old seed list, so only the reason names it.
        not load.retries and "internal_seed" in (load.failure or "")
    )
    if load.skipped.get("internal_seed") or seed_unparsed:
        # The operator writes the seed list, so the operator can correct it. A
        # bad entry of a download is outside the control of the operator, so it
        # gives no warning.
        if status in ("PASS", "INFO"):
            status = "WARN"
        hint = f"{_SEED_HINT} {hint}".strip()
    if load.failed_at is not None and load.failure:
        if status in ("PASS", "INFO"):
            status = "WARN"
        retry = (
            "Correct the feed file. For a downloaded feed, run `soc-ai blocklists refresh` "
            "again. soc-ai loads the feeds again at the next change of a file. A restart "
            "loads each feed that parses."
        )
        if load.retries:
            # The cause is outside the files: the access, the memory or the load.
            retry = (
                "Correct the cause of the failure. soc-ai tries the same files again after "
                f"{FEED_RETRY_SECONDS // 60} minutes, or at the next change of a file."
            )
        hint = f"{retry} {hint}".strip()
    return [CheckResult(row.name, status, detail, hint=hint)]


def _check_blocklist_files(
    settings: Settings, *, not_loaded: Collection[str] = ()
) -> list[CheckResult]:
    """Blocklist feed freshness — file mtime vs ``blocklist_stale_threshold_days``
    (the existing freshness notion the audit warning uses). WARN only: triage is
    fail-open with stale or absent feeds. ``not_loaded`` names the feeds whose
    file is on disk and that the app did not load. The row does not count them."""
    name = "blocklists"
    configured = [s for s in settings.blocklist_sources if s in _BLOCKLIST_FEED_FILES]
    if not configured:
        return [
            CheckResult(
                name,
                "INFO",
                "no refreshable blocklist feed is configured. No malware feed is on disk, "
                "so each reputation result reads not_checked.",
            )
        ]
    threshold_days = settings.blocklist_stale_threshold_days
    now = datetime.now(UTC)
    missing: list[str] = []
    stale: list[str] = []
    fresh = 0
    for source in configured:
        path = settings.blocklist_data_dir / _BLOCKLIST_FEED_FILES[source]
        try:
            mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        except OSError:
            missing.append(source)
            continue
        if source in not_loaded:
            continue
        age_days = (now - mtime).total_seconds() / 86400.0
        if age_days > threshold_days:
            stale.append(f"{source} at {age_days:.0f} days old")
        else:
            fresh += 1
    # A miss is evidence only for a fresh malware feed. A host with the Tor
    # exit list alone has none, and each reputation result then reads
    # not_checked (production review 2026-11-12). The row says so for each
    # way to get there: a feed that is missing, a feed that is stale, and a
    # store whose configured feeds are all fresh and hold no malware feed.
    stale_names = {entry.split(" ", 1)[0] for entry in stale}
    usable = [
        s for s in configured if s not in missing and s not in stale_names and s not in not_loaded
    ]
    no_malware_feed = not any(FEED_PROFILES[s].malware for s in usable if s in FEED_PROFILES)
    if not missing and not stale and not no_malware_feed:
        return [
            CheckResult(
                name,
                "PASS",
                f"{fresh} feed(s) are fresh in {settings.blocklist_data_dir}. soc-ai "
                f"refreshed each one within {threshold_days} days.",
            )
        ]
    parts = []
    if missing:
        parts.append("never refreshed: " + ", ".join(missing))
    if stale:
        parts.append(f"stale after {threshold_days} days: " + ", ".join(stale))
    hint = _blocklist_hint(settings, missing, stale) if missing or stale else ""
    if no_malware_feed:
        on_disk = [s for s in configured if s not in missing]
        if any(FEED_PROFILES[s].malware for s in on_disk if s in FEED_PROFILES):
            # The malware feeds are on disk, and each one is stale or not loaded.
            where = "loaded" if not_loaded else "on disk"
            parts.append(
                f"no fresh malware feed is {where}, so each reputation result reads not_checked"
            )
        else:
            parts.append("no malware feed is on disk, so each reputation result reads not_checked")
        if not any(FEED_PROFILES[s].malware for s in configured if s in FEED_PROFILES):
            # No malware feed is configured, so a refresh cannot bring one.
            hint = (
                "Add a malware feed. Put `urlhaus`, `threatfox` or `feodo` in "
                "`blocklist_sources`, set ABUSE_CH_AUTH_KEY and run `soc-ai blocklists "
                "refresh`. The key is free at https://auth.abuse.ch/. "
                + (hint or f"{_offline_feed_step(settings)} See docs/BLOCKLISTS.md.")
            ).strip()
    return [CheckResult(name, "WARN", ". ".join(parts), hint=hint)]


# ── Check 8: prompt assets (FAIL: absence is invisible in the output) ────────


def check_prompt_assets() -> list[CheckResult]:
    """Prompt assets present on disk, per ``soc_ai.agent.prompts.PROMPT_ASSETS``.

    The one doctor row about this deployment's own files rather than an
    upstream. It exists because the doctor reported fifteen passed and zero
    failures on an image whose agent prompts had carried a stub saying the
    query language was unavailable since the day it was built: nothing here
    looked at what the prompts are assembled from, so nothing could say so.

    FAIL, not WARN. The WARN band is for things that degrade gracefully, and a
    missing prompt asset does the opposite: the verdicts keep coming and keep
    looking like verdicts. The app also refuses to start on this condition
    (``soc_ai.main._require_prompt_assets``), so on a normally started instance
    the row is a PASS by construction; it earns its place on the installs that
    reach the doctor another way, which is the CLI inside a container that is
    crash-looping for exactly this reason.
    """
    name = "prompt assets"
    # Deferred: importing the prompts module builds every system prompt (and
    # reads these files) as a side effect of import, and the doctor should pay
    # that only when this check runs. Same pattern as check_egress_posture.
    try:
        from soc_ai.agent.prompts import PROMPT_ASSETS, missing_prompt_assets  # noqa: PLC0415
    except Exception as exc:
        return [
            CheckResult(
                name,
                "FAIL",
                f"the prompt module did not import: {_safe_reason(exc)}",
                hint="The install is broken beyond a missing asset. Run the doctor again "
                "with --json and report it.",
            )
        ]

    missing = missing_prompt_assets()
    present = [asset.name for asset in PROMPT_ASSETS if asset not in missing]
    if not missing:
        root = PROMPT_ASSETS[0].path.parent if PROMPT_ASSETS else "(none declared)"
        return [
            CheckResult(
                name,
                "PASS",
                f"{len(present)} assets are present in {root}: " + ", ".join(present),
            )
        ]
    parts = ["missing: " + ". ".join(f"{a.name} at {a.path} costs: {a.cost}" for a in missing)]
    if present:
        parts.append("present: " + ", ".join(present))
    return [
        CheckResult(
            name,
            "FAIL",
            ". ".join(parts),
            hint="The deployment is incomplete. Redeploy from a build that ships the "
            "docs/ directory. The image copies that directory whole. Until then the "
            "prompts carry a stub. The model writes queries that return nothing.",
        )
    ]


# ── Check 9: the estate model (tier 3, in shadow) ────────────────────────────

# A fit older than this, with the model on, reads as stale. The loop fits once
# a day, so two missed fits in a row.
_ESTATE_STALE_AFTER = timedelta(hours=48)


def _fit_day(at: datetime) -> str:
    return at.strftime("%Y-%m-%d %H:%M UTC")


async def _latest_estate_fit(settings: Settings) -> Any:
    """The newest estate model fit in the store, or None. Raises on a read error."""
    from soc_ai.store import estate_model as estate_store  # noqa: PLC0415

    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            return await estate_store.latest_fit(db)
    finally:
        await engine.dispose()


async def _last_fit_when_off(settings: Settings) -> Any:
    """The newest fit for the "off" row, or None. Never raises and never creates a store.

    A setting turned off does not erase the fit it made. The row used to drop
    it: on the range a learning fit ran at 01:50, the setting went back off,
    and the row read "off" with no trace of the fit.
    """
    try:
        if (
            not is_postgres_url(store_url(settings))
            and not (settings.soc_ai_data_dir / SQLITE_FILENAME).exists()
        ):
            return None
        return await _latest_estate_fit(settings)
    except Exception:
        return None


# The doctor row named "the ml extra", a packaging word no operator reads. The
# row names the fact: an extra package, and whether this deployment has it.
_ESTATE_EXTRA_PRESENT = "The extra package that the network model needs is installed."


async def check_estate_model(
    settings: Settings, *, now: datetime | None = None
) -> list[CheckResult]:
    """The estate model: unavailable, off, learning, measured, drifted or held.

    The row never imports the extra. An import of scikit-learn costs memory
    for the life of the process, and the in-app preflight runs the doctor.
    ``ml_installed`` asks the import system whether the packages exist.
    """
    from soc_ai.hunting.estate_model import ml_installed  # noqa: PLC0415 - lazy, no numpy
    from soc_ai.store import estate_model as estate_store  # noqa: PLC0415

    name = "network model"
    enabled = bool(getattr(settings, "estate_model_enabled", False))
    if not ml_installed():
        if not enabled:
            return [
                CheckResult(
                    name,
                    "INFO",
                    "unavailable. The network model needs an extra package, and this "
                    "deployment has not installed it. The network model is off.",
                )
            ]
        return [
            CheckResult(
                name,
                "WARN",
                "unavailable. The network model is on. It needs an extra package, and "
                "this deployment has not installed it. soc-ai fits no network model.",
                hint="Install the extra with `uv sync --extra ml`, or run the container "
                "image. The image includes it.",
            )
        ]
    if not enabled:
        last = await _last_fit_when_off(settings)
        if last is None:
            return [CheckResult(name, "INFO", f"off. {_ESTATE_EXTRA_PRESENT}")]
        return [
            CheckResult(
                name,
                "INFO",
                f"off. {_ESTATE_EXTRA_PRESENT} The last fit ran on "
                f"{_fit_day(last.fitted_at)}, in state {last.state}.",
            )
        ]
    try:
        fit = await _latest_estate_fit(settings)
    except Exception as exc:
        return [
            CheckResult(
                name,
                "WARN",
                f"soc-ai cannot read the network model record in the store. {_safe_reason(exc)}",
                hint="Run the store check above. The network model state is unknown.",
            )
        ]
    if fit is None:
        return [
            CheckResult(
                name, "INFO", "learning. No fit is on record yet. The first fit runs within a day."
            )
        ]
    at = (now or datetime.now(UTC)).astimezone(UTC).replace(tzinfo=None)
    day = _fit_day(fit.fitted_at)
    if at - fit.fitted_at > _ESTATE_STALE_AFTER:
        return [
            CheckResult(
                name,
                "WARN",
                f"stale. The last fit ran on {day}, in state {fit.state}.",
                hint="Read the app log for lines that start with `network model:`.",
            )
        ]
    if fit.state == estate_store.STATE_MEASURED:
        return [
            CheckResult(
                name,
                "PASS",
                f"measured. The last fit ran on {day}. It read {fit.hosts} hosts in "
                f"{fit.groups} groups and wrote {fit.observations} shadow observations.",
            )
        ]
    reason = f" {fit.reason}" if fit.reason else ""
    return [CheckResult(name, "INFO", f"{fit.state}. The last fit ran on {day}.{reason}")]


# ── Runner ───────────────────────────────────────────────────────────────────


def check_grid_tls(settings: Settings) -> list[CheckResult]:
    """One line when TLS verification to the grid is off, else no row.

    The CLI hides the elasticsearch SecurityWarning about ``verify_certs=False``,
    because the operator chose the setting and the warning headed every
    command. This row keeps the fact in view, once, under the grid row.
    """
    off = [
        name
        for name, verify in (
            ("ES_VERIFY_SSL", settings.es_verify_ssl),
            ("SO_VERIFY_SSL", settings.so_verify_ssl),
        )
        if not verify
    ]
    if not off:
        return []
    names = " and ".join(off)
    verb = "is" if len(off) == 1 else "are"
    return [
        CheckResult(
            "grid tls",
            "INFO",
            f"TLS verification to the grid is off. {names} {verb} false. soc-ai accepts "
            "any certificate from the grid.",
        )
    ]


def _insert_after(results: list[CheckResult], name: str, rows: list[CheckResult]) -> None:
    """Put *rows* after the last row named *name*, or at the end when there is none."""
    if not rows:
        return
    at = max((i for i, r in enumerate(results) if r.name == name), default=len(results) - 1)
    results[at + 1 : at + 1] = rows


async def _solo(coro: Awaitable[CheckResult]) -> list[CheckResult]:
    """Adapt a single-``CheckResult`` check coroutine into ``_isolated``'s list contract."""
    return [await coro]


async def _isolated(
    name: str, coro: Awaitable[list[CheckResult]], timeout_s: float
) -> list[CheckResult]:
    """Bound one check: a hung upstream or an unexpected bug becomes a FAIL
    line — one check can never block, hang, or crash the others."""
    try:
        return await asyncio.wait_for(coro, timeout=timeout_s)
    except TimeoutError:
        return [
            CheckResult(
                name,
                "FAIL",
                f"the check timed out after {timeout_s:.0f} s",
                hint="The service accepted the connection and then stopped answering. "
                "Check its health and the network path.",
            )
        ]
    except Exception as exc:
        return [
            CheckResult(
                name,
                "FAIL",
                _safe_reason(exc),
                hint="The doctor met an unexpected error. Run it again with --json and report it.",
            )
        ]


async def run_doctor(
    settings: Settings | None = None,
    *,
    include_fitness: bool = True,
    write_health: Any = None,
    feed_load: Any = None,
) -> list[CheckResult]:
    """Run every doctor check; return the results in display order.

    ``settings=None`` (the CLI path) loads Settings from env/.env as check 1;
    when that fails the dependent checks are skipped (nothing can run without
    a config) and the single FAIL comes back. Passing a ``Settings`` (tests /
    embedding) skips the env load but still records config as PASS.

    ``include_fitness`` (default True, unchanged CLI behavior) gates the model
    fitness check — the one expensive probe (worst-case ~130s,
    ``_FITNESS_TIMEOUT_S``). The cached preflight API (routes_meta.py) passes
    ``include_fitness=False`` so a dashboard poll never pays that cost; the
    fitness card in the config console still runs it directly.

    ``write_health`` is the audit write record of the server
    (:class:`soc_ai.audit.write_health.AuditWriteHealth`). The in-app
    preflight passes it. The CLI runs in another process and has none, so its
    audit rows read the grid and the store only.

    ``feed_load`` is the last feed load of the server. The in-app preflight
    passes it. The CLI reads the record that the app writes on disk.
    """
    results: list[CheckResult] = []
    if settings is None:
        settings, cfg = check_config()
        results.append(cfg)
        if settings is None:
            results.append(
                CheckResult(
                    "checks",
                    "INFO",
                    "the settings did not load. soc-ai skipped the store, Security "
                    "Onion, Elasticsearch, gateway and model checks.",
                )
            )
            return results
        # Grade what the app runs, not just what the file says. A caller that
        # passed its own Settings (the in-app preflight) already holds the live
        # singleton with these applied.
        applied = await apply_persisted_overrides(settings)
        if applied:
            cfg.detail += (
                f" The config console holds {len(applied)} saved non-secret "
                f"setting{'' if len(applied) == 1 else 's'}: "
                f"{', '.join(sorted(applied))}. Saved secrets also apply. This list does not "
                "show them."
            )
    else:
        results.append(CheckResult("config", "PASS", "settings loaded"))

    # Independent upstreams — run concurrently so a slow one doesn't serialize
    # the rest; each is individually bounded and never raises.
    checks: list[Awaitable[list[CheckResult]]] = [
        _isolated(
            "upstream reachability",
            check_upstream_reachability(settings),
            _REACH_TIMEOUT_S,
        ),
        _isolated("store", check_store(settings), _STORE_TIMEOUT_S),
        _isolated("security onion", check_so_api(settings), _SO_TIMEOUT_S),
        _isolated("elasticsearch", check_elasticsearch(settings), _ES_TIMEOUT_S),
        _isolated(
            "audit write grant",
            _solo(check_audit_write_privileges(settings)),
            _AUDIT_TIMEOUT_S,
        ),
        _isolated(
            "audit chain head",
            _solo(check_audit_chain_head(settings)),
            # A search, then at most one _has_privileges call.
            _AUDIT_WRITES_TIMEOUT_S,
        ),
        _isolated(
            "audit writes",
            _solo(check_audit_writes(settings, write_health=write_health)),
            _AUDIT_WRITES_TIMEOUT_S,
        ),
        _isolated(
            "index pattern coverage",
            _solo(check_index_pattern_coverage(settings)),
            _COVERAGE_TIMEOUT_S,
        ),
        _isolated(
            "alerts feed filter",
            _solo(check_alerts_feed_filter(settings)),
            _ALERT_FILTER_TIMEOUT_S,
        ),
        _isolated(
            "audit chain",
            _solo(check_audit_chain(settings, write_health=write_health)),
            _AUDIT_CHAIN_WRAP_S,
        ),
        _isolated("gateway", check_gateway(settings), _GATEWAY_TIMEOUT_S),
        _isolated("oracle route", check_oracle_route(settings), _ORACLE_ROUTE_TIMEOUT_S),
        _isolated("network model", check_estate_model(settings), _STORE_TIMEOUT_S),
        _isolated("admin password", check_admin_password(settings), _STORE_TIMEOUT_S),
        _isolated("blind analytics", check_blind_analytics(settings), _STORE_TIMEOUT_S),
    ]
    if include_fitness:
        checks.append(_isolated("model fitness", check_model_fitness(settings), _FITNESS_TIMEOUT_S))
    batches = await asyncio.gather(*checks)
    for batch in batches:
        results.extend(batch)
    _insert_after(results, "elasticsearch", check_grid_tls(settings))
    results.extend(check_egress_posture(settings))
    results.extend(check_gateway_redaction(settings))
    results.extend(check_authentication(settings))
    results.extend(check_tls(settings))
    results.append(check_time_zone(settings))
    results.extend(check_blocklists(settings, feed_load=feed_load))
    results.extend(check_backups(settings))
    results.extend(check_disk(settings))
    results.extend(check_data_volume(settings))
    results.extend(check_pcap_key(settings))
    results.extend(check_prompt_assets())
    return results
