"""Admin config console: settings, danger zone, API keys, agent tools, connection tests."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.api import agent_tools as agent_tools_svc
from soc_ai.api.deps import get_settings_dep
from soc_ai.api.webui._admin_audit import (
    SETTINGS_AUDIT_SESSION,
    Actor,
    actor_of,
    request_actor,
    write_admin_record,
)
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import (
    _ago,
    require_admin_api,
    router,
)
from soc_ai.config import Settings
from soc_ai.secret_scrub import scrub_secrets
from soc_ai.store import config_overrides as cfg_svc
from soc_ai.store.models import ApiToken, ConfigOverride
from soc_ai.webui import (
    probes,
)
from soc_ai.webui.deps import current_user

_LOGGER = logging.getLogger(__name__)

# ── Config (admin) ─────────────────────────────────────────────────────────

_SETTING_TYPE = {
    "bool": "toggle",
    "int": "number",
    "float": "number",
    "str": "text",
    "csv": "text",
    "select": "select",
}


class SettingOut(BaseModel):
    key: str
    # Human label (what the console shows as the field title); the raw key is kept
    # as a secondary mono hint. Without this the UI fell back to the snake_case key.
    label: str
    help: str
    source: str
    apply: str
    type: str
    value: bool | float | str
    bounds: str | None = None
    options: list[str] | None = None
    day1: bool = False
    # The origin under a DB override, and its value. "env" is a value the
    # process read from the environment or .env; "default" is the code default.
    # The badge read ENV for both (dogfood 2026-10-19, R5-D7).
    base_source: str | None = None
    base_value: bool | float | str | None = None
    # The code default of the setting.
    default: bool | float | str | None = None
    # A restart setting whose saved value is not the running value yet.
    pending_restart: bool = False


class SettingGroupOut(BaseModel):
    title: str
    # Top-level Config-page header this group nests under (SECTION_PARENTS —
    # server-owned so the frontend nav never hardcodes a divergent grouping).
    parent: str
    items: list[SettingOut]


class ApiTokenOut(BaseModel):
    id: int
    name: str
    prefix: str
    created: str
    used: str


class ConfigOut(BaseModel):
    groups: list[SettingGroupOut]
    tokens: list[ApiTokenOut]
    dangerHost: str


# ── Danger-zone models ────────────────────────────────────────────────────────


class DangerSettingOut(BaseModel):
    key: str
    label: str
    type: str  # "secret" | "text" | "bool" | "csv"
    isSet: bool  # whether a non-empty value is configured
    source: str  # "env" | "db" | "unset"
    hot: bool  # True = hot-apply, False = restart-required
    # The current value of a non-secret connection setting. A secret never has
    # one. The rows showed only "env" and an empty Edit field, so the operator
    # had to remember the old value (dogfood 2026-10-19, H1-D15).
    value: str | None = None
    # soc-ai cannot run without it. An unset optional secret is no fault.
    required: bool = False
    # The saved value waits for a restart.
    pending_restart: bool = False


class SaveDangerIn(BaseModel):
    key: str
    value: str
    confirm: str  # must equal key (typed confirmation)


class ConnTestOut(BaseModel):
    ok: bool
    detail: str


# Danger-zone keys that Settings requires non-empty. A blank value for one of
# these still passes coerce (str -> "", csv -> []) and, for the credentials and
# es_hosts, even validate_assignment — so it would be stored as a real override
# and applied on the next restart: an empty SO username/password silently
# replaces the env credentials, and es_hosts=[] makes ElasticClient raise before
# the app is up. The optional connection fields (ES credentials, LiteLLM key,
# the PCAP SSH settings) are deliberately NOT listed: blank is a legitimate
# value for them.
_DANGER_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"so_host", "so_username", "so_password", "es_hosts", "litellm_base_url"}
)


def _setting_value(spec: cfg_svc.SettingSpec, settings: Settings) -> bool | float | str:
    val = getattr(settings, spec.attr, None)
    if spec.type == "csv":
        return ", ".join(str(x) for x in (val or []))
    if spec.type == "bool":
        return bool(val)
    if spec.type in ("int", "float"):
        return val if val is not None else 0
    return "" if val is None else str(val)


def _override_display(spec: cfg_svc.SettingSpec, raw: Any) -> bool | float | str:
    """Format a stored (non-secret) override value the same way _setting_value
    formats a live one. Used for a hot=False setting whose DB override is not
    applied to the live Settings until restart — rendering the live attribute
    there would show the OLD value while the source badge already reads "db", so
    a just-saved value appears to vanish. Rendering the staged override keeps the
    field consistent with its source badge.
    """
    if spec.type == "csv":
        return ", ".join(str(x) for x in (raw or []))
    if spec.type == "bool":
        return bool(raw)
    if spec.type in ("int", "float"):
        return raw if raw is not None else 0
    return "" if raw is None else str(raw)


def _code_default(spec: cfg_svc.SettingSpec) -> bool | float | str | None:
    """The code default of a setting, formatted like a live value."""
    field = Settings.model_fields.get(spec.attr)
    if field is None:
        return None
    try:
        raw = field.get_default(call_default_factory=True)
    except Exception:  # a default factory that needs context: show none
        return None
    if spec.type == "csv":
        return ", ".join(str(x) for x in (raw or []))
    if spec.type == "bool":
        return bool(raw)
    if spec.type in ("int", "float"):
        return raw if isinstance(raw, (int, float)) and not isinstance(raw, bool) else None
    return "" if raw is None else str(raw)


def _baseline(request: Request, settings: Settings) -> Settings:
    """The settings before any console override; the live object when unknown."""
    base = getattr(request.app.state, "settings_baseline", None)
    return base if isinstance(base, Settings) else settings


def _base_source(spec: cfg_svc.SettingSpec, baseline: Settings) -> str:
    """'env' for a value the process read from the environment, else 'default'."""
    return "env" if spec.attr in baseline.model_fields_set else "default"


def _pending_restart(
    spec: cfg_svc.SettingSpec, overrides: dict[str, Any], settings: Settings, baseline: Settings
) -> bool:
    """A restart setting whose intended value differs from the running one."""
    if spec.hot:
        return False
    intended = (
        _override_display(spec, overrides[spec.key])
        if spec.key in overrides
        else _setting_value(spec, baseline)
    )
    return intended != _setting_value(spec, settings)


def _intended(
    spec: cfg_svc.SettingSpec, overrides: dict[str, Any], baseline: Settings
) -> tuple[bool | float | str, str]:
    """The value a setting holds by intent, and its source: the override, else the baseline.

    Never call it for a secret spec. The override of a secret is ciphertext.
    """
    if spec.key in overrides:
        return _override_display(spec, overrides[spec.key]), "db"
    return _setting_value(spec, baseline), _base_source(spec, baseline)


def _audit_text(value: bool | float | str) -> str:
    """A setting value as text for an audit record: ``true``, ``12`` or the string.

    Every record writes ``payload.old`` and ``payload.new`` as text, so each
    field has one type in the audit index. The index maps ``payload`` as
    ``flattened`` only when the audit credential may install the index
    template. Without that privilege the first record of a day fixes the type
    of the field, and a later value of another type is rejected and dropped.
    A text that starts like a date has the same risk from date detection, so
    :func:`~soc_ai.api.webui._admin_audit.write_admin_record` writes it in
    quotes as JSON text.

    A setting such as ``es_hosts`` or ``litellm_base_url`` is not secret, but
    its URL can hold a user and a password. :func:`scrub_secrets` masks the
    password here, so the record holds none with ``AUDIT_REDACT`` off too
    (review 2026-12-12). Each SO analyst can read the audit indices.
    """
    return scrub_secrets(value) if isinstance(value, str) else json.dumps(value)


async def _record_setting(
    request: Request,
    kind: str,
    spec: cfg_svc.SettingSpec,
    *,
    actor: Actor,
    restart_required: bool,
    old: tuple[bool | float | str, str] | None = None,
    new: tuple[bool | float | str, str] | None = None,
) -> None:
    """One audit record for a setting change. Fails open.

    A setting that the console treats as secret (``spec.secret``) records only
    the key and that it changed. Its old and new values never go into the
    record, even when a caller passes them. Each value travels with its
    source: ``db`` for a console override, ``env`` or ``default`` otherwise.
    Each value is text (see :func:`_audit_text`).
    """
    payload: dict[str, Any] = {
        "key": spec.key,
        "secret": spec.secret,
        "restart_required": restart_required,
    }
    if not spec.secret:
        if old is not None:
            payload["old"], payload["old_source"] = _audit_text(old[0]), old[1]
        if new is not None:
            payload["new"], payload["new_source"] = _audit_text(new[0]), new[1]
    await write_admin_record(request, SETTINGS_AUDIT_SESSION, kind, payload, actor=actor)


def _bounds(spec: cfg_svc.SettingSpec) -> str | None:
    lo, hi = spec.min_value, spec.max_value
    if lo is None and hi is None:
        return None

    def fmt(x: float | None) -> str:
        if x is None:
            return "∞"
        return str(int(x)) if spec.type == "int" and x == int(x) else str(x)

    return f"{fmt(lo)} to {fmt(hi)}"


@router.get("/config", response_model=ConfigOut, dependencies=[Depends(require_admin_api)])
async def get_config(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> ConfigOut:
    async with request.app.state.db_sessionmaker() as db:
        overrides = await cfg_svc.load_overrides(db)
        tokens = (
            (await db.execute(select(ApiToken).order_by(ApiToken.created_at.desc())))
            .scalars()
            .all()
        )

    baseline = _baseline(request, settings)
    groups: list[SettingGroupOut] = []
    for section in cfg_svc.SECTION_ORDER:
        items = [
            SettingOut(
                key=spec.key,
                label=spec.label,
                help=spec.help,
                source="db" if spec.key in overrides else _base_source(spec, baseline),
                base_source=_base_source(spec, baseline),
                base_value=_setting_value(spec, baseline),
                default=_code_default(spec),
                pending_restart=_pending_restart(spec, overrides, settings, baseline),
                apply="hot-apply" if spec.hot else "restart",
                type=_SETTING_TYPE.get(spec.type, "text"),
                # Fixed-choice settings: the frontend's select branch keys on
                # type=='select' + options (that branch predates any server
                # emitting it — notify_format was special-cased by key instead).
                options=list(spec.options) if spec.options else None,
                # For a hot=False setting the DB override is not applied to the
                # live Settings until restart, so the live attribute still holds
                # the OLD value. Render the staged override instead so the field
                # matches its "db" source badge rather than silently reverting.
                value=(
                    _override_display(spec, overrides[spec.key])
                    if not spec.hot and spec.key in overrides
                    else _setting_value(spec, settings)
                ),
                bounds=_bounds(spec),
                day1=spec.day1,
            )
            for spec in cfg_svc.WHITELIST
            if spec.section == section and not spec.danger and not spec.secret
        ]
        if items:
            groups.append(
                SettingGroupOut(
                    title=section,
                    # Fail-soft: an unmapped section becomes its own top-level
                    # bucket rather than 500ing the whole config page.
                    parent=cfg_svc.SECTION_PARENTS.get(section, section),
                    items=items,
                )
            )

    token_views = [
        ApiTokenOut(
            id=t.id,
            name=t.name,
            prefix="scai_••••",
            created=_ago(t.created_at.isoformat()),
            used=_ago(t.last_used_at.isoformat()) if t.last_used_at else "never",
        )
        for t in tokens
        if not t.revoked
    ]
    return ConfigOut(
        groups=groups, tokens=token_views, dangerHost=str(settings.so_host or "soc-ai")
    )


class GatewayModelsOut(BaseModel):
    ok: bool
    models: list[str] = []
    detail: str | None = None


@router.get(
    "/config/models",
    response_model=GatewayModelsOut,
    dependencies=[Depends(require_admin_api)],
)
async def api_gateway_models(
    settings: Settings = Depends(get_settings_dep),
) -> GatewayModelsOut:
    """Model ids the LiteLLM gateway serves.

    Feeds the analyst-model dropdown in the config console (fetched separately
    from GET /config so a slow/down gateway never delays the page — the UI
    falls back to a free-text field when this returns ok=false)."""
    ids, err = await probes.list_gateway_models(settings)
    return GatewayModelsOut(ok=err is None, models=ids, detail=err)


class ModelFitnessLegOut(BaseModel):
    name: str
    ok: bool
    grade: str  # "pass" | "degraded" | "fail"
    detail: str
    # How slow, and on which backend (2026-08-07). Every recorded FAIL in the
    # first 50 checks was a timeout reported as an unfalsifiable "timed out";
    # these two make the same event arguable. Null on a leg that never ran far
    # enough to measure, and on results cached before this shipped.
    elapsed_s: float | None = None
    backend: str | None = None
    # "timeout" or "transport" when the leg could not measure the model. Null
    # on a measured leg and on results cached before the field existed.
    cause: str | None = None


class ModelFitnessOut(BaseModel):
    grade: str  # "pass" | "degraded" | "fail" | "unknown"
    model: str
    legs: list[ModelFitnessLegOut] = []
    detail: str
    # Cache metadata (migration 0023): the Config page auto-runs this check on
    # every load, and a fitness verdict only changes when the backend behind the
    # route does — so within the TTL the route answers from the stored result.
    cached: bool = False
    checked_at: str | None = None
    # Which gateway backend served the probe (LiteLLM attribution headers). An
    # alias can be re-routed without the client seeing it, so "model X is unfit"
    # otherwise names what we asked for, not what ran.
    served_backend: dict[str, str] | None = None
    # Was a measurement actually taken for this response? False when a plain
    # GET served a stale cache or found none, in which case ``note`` says why
    # and the verdict is the cached one (or "unknown").
    measured: bool = True
    note: str | None = None
    # n-of-m history from the audit store. ``alarm`` is the ONE boolean the chip
    # should key its red state on; the rest is the sentence under it ("unfit —
    # 2 of last 5 checks failed, last pass 3h ago"). All null when the audit
    # store could not be read, where ``alarm`` degrades to the single sample.
    alarm: bool = False
    recent_checks: int | None = None
    recent_fails: int | None = None
    consecutive_fails: int | None = None
    last_pass_at: str | None = None
    # The cached verdict is older than the cache TTL. A plain GET serves it
    # as it is and runs no probe; ``?force=true`` measures again.
    stale: bool = False


# One day: the operator's "maybe once a day" (dogfood 2026-08-05). The manual
# "Check fitness" button always bypasses via ?force=true.
_FITNESS_CACHE_TTL_S = 24 * 3600

# How many checks the n-of-m window holds, and how many consecutive fails it
# takes to call the model unfit. WHY 2: of the 50 recorded checks for the live
# analyst model, 25 graded FAIL and every one was a timeout — several of them
# while soc-ai's own eval was saturating the same gateway. One adverse sample is
# a measurement; two in a row is a verdict.
_FITNESS_HISTORY_N = 5
_FITNESS_ALARM_CONSECUTIVE = 2
# How many docs to pull per window slot, since the model match is applied after
# the fetch (see _recent_fitness_checks). Covers an operator A/B-ing two models
# without a second round trip.
_HISTORY_OVERFETCH = 4
# The grades a measurement can give. An audit record outside this set is a
# check that measured nothing.
_GRADED = frozenset({"pass", "degraded", "fail"})


def _unmeasured_note(model: str, legs: list[dict[str, Any]]) -> str:
    """One sentence for a check that could not reach the model, with its cause."""
    causes: list[str] = []
    for leg in legs:
        text = str(leg.get("detail") or "").strip()
        if text and text not in causes:
            causes.append(text)
    cause = " ".join(causes) or "The call to the model did not finish."
    return f"soc-ai could not measure {model or 'the model'}. {cause} The check measured nothing."


def _fitness_history_summary(window: list[dict[str, str]]) -> dict[str, Any]:
    """Fold the last-N checks (newest first) into the chip's n-of-m summary.

    ``window`` entries are ``{"grade": ..., "at": <iso>}``. ``alarm`` is True
    only on :data:`_FITNESS_ALARM_CONSECUTIVE` consecutive fails ending at the
    newest check, so a single slow measurement reports honestly without
    condemning the model.
    """
    consecutive = 0
    for entry in window:
        if entry["grade"] != "fail":
            break
        consecutive += 1
    return {
        "alarm": consecutive >= _FITNESS_ALARM_CONSECUTIVE,
        "recent_checks": len(window),
        "recent_fails": sum(1 for e in window if e["grade"] == "fail"),
        "consecutive_fails": consecutive,
        "last_pass_at": next((e["at"] for e in window if e["grade"] == "pass"), None),
    }


async def _recent_fitness_checks(
    request: Request, settings: Settings, *, model: str, limit: int
) -> list[dict[str, str]] | None:
    """The last *limit* stored ``model_fitness`` checks for *model*, newest first.

    The audit index already holds every check ever run — the history the chip
    needs exists without a schema change. Returns None (NOT an empty list) when
    the audit store can't be read, so the caller degrades to single-sample
    behaviour instead of claiming a clean history off a failed query. Never
    raises: an unreadable audit index must not break the Config page.

    Only ``kind`` is filtered server-side; the model match happens here, on the
    returned payloads. ``payload`` is mapped ``flattened`` only on indices created
    after that template landed, so a term query on ``payload.model`` would match
    NOTHING on an older daily index — and a silently empty history means the
    alarm can never fire again. Over-fetching a handful of docs is the cheaper
    failure mode.
    """
    elastic = getattr(request.app.state, "elastic", None)
    if elastic is None:
        return None
    query = {"bool": {"filter": [{"term": {"kind": "model_fitness"}}]}}
    try:
        # Same bound as the egress counts below: a silent grid must cost the chip
        # its history, not cost the operator ninety seconds of frozen Config page.
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            result = await elastic.search(
                f"{settings.audit_index_alias}-*",
                query,
                size=limit * _HISTORY_OVERFETCH,
                sort=[{"timestamp": {"order": "desc"}}],
            )
        hits = result.hits
    except Exception:
        _LOGGER.info("model_fitness history unavailable (chip falls back to one sample)")
        return None
    if not isinstance(hits, list):
        return None
    checks: list[dict[str, str]] = []
    for hit in hits:
        src = hit.get("_source") if isinstance(hit, dict) else None
        if not isinstance(src, dict):
            continue
        payload = src.get("payload")
        if not isinstance(payload, dict) or str(payload.get("model", "")) != model:
            continue  # another model's checks must not colour this one's history
        grade = str(payload.get("grade", ""))
        # A check that could not reach the model is no verdict. Older records
        # wrote it as "fail", and it fed the two-in-a-row alarm (dogfood
        # 2026-10-19, H1-D6). Newer records write "unmeasured".
        if grade not in _GRADED or probes.unmeasured_failed_legs(payload) is not None:
            continue
        at = str(src.get("timestamp", ""))
        if grade and at:
            checks.append({"grade": grade, "at": at})
        if len(checks) >= limit:
            break
    return checks


async def _fitness_out(
    request: Request,
    settings: Settings,
    *,
    result: dict[str, Any],
    model_id: str,
    cached: bool = False,
    checked_at: str | None = None,
    measured: bool = True,
    note: str | None = None,
) -> ModelFitnessOut:
    """Compose the chip payload: this verdict plus its n-of-m history.

    Every return path goes through here so the cached verdict — which is what
    the Config page actually renders most of the time — carries the same
    history summary as a fresh measurement.

    A freshly measured verdict is not in the audit index yet, so it is prepended
    to the window; a cached or not-measured one already is, so the window is the
    stored history alone (prepending would double-count it).
    """
    history = await _recent_fitness_checks(
        request, settings, model=model_id, limit=_FITNESS_HISTORY_N
    )
    grade = str(result.get("grade", "unknown"))
    if measured and not cached:
        window = [{"grade": grade, "at": checked_at or ""}, *(history or [])][:_FITNESS_HISTORY_N]
    else:
        window = list(history or [])[:_FITNESS_HISTORY_N]

    if history is None or not window:
        # No readable history: keep today's behaviour (one sample decides) rather
        # than claim a clean record we never read.
        summary: dict[str, Any] = {
            "alarm": grade == "fail",
            "recent_checks": None,
            "recent_fails": None,
            "consecutive_fails": None,
            "last_pass_at": None,
        }
    else:
        summary = _fitness_history_summary(window)

    return ModelFitnessOut(
        grade=grade,
        model=str(result.get("model", model_id)),
        legs=[ModelFitnessLegOut(**leg) for leg in result.get("legs", [])],
        detail=str(result.get("detail", "")),
        cached=cached,
        checked_at=checked_at,
        served_backend=result.get("served_backend"),
        measured=measured,
        note=note,
        **summary,
    )


async def _unmeasured_fitness_out(
    request: Request, settings: Settings, model_id: str, unmeasured: list[dict[str, Any]]
) -> ModelFitnessOut:
    """The answer for a forced check that could not reach the model.

    The cache keeps the last real verdict, and the chip shows it as the old
    one. With no real verdict cached, the grade is "unknown". Never an alarm.
    """
    from soc_ai.store import model_battery as mb_svc  # noqa: PLC0415

    note = _unmeasured_note(model_id, unmeasured)
    async with request.app.state.db_sessionmaker() as db:
        previous = await mb_svc.get_fitness(db, model=model_id)
    if previous is not None and probes.unmeasured_failed_legs(previous["result"]) is None:
        out = await _fitness_out(
            request,
            settings,
            result=previous["result"],
            model_id=model_id,
            cached=True,
            checked_at=previous["checked_at"],
            measured=False,
            note=note,
        )
    else:
        out = await _fitness_out(
            request,
            settings,
            result={"grade": "unknown", "model": model_id, "legs": [], "detail": note},
            model_id=model_id,
            measured=False,
            note=note,
        )
    return out.model_copy(update={"alarm": False})


@router.get(
    "/config/model-fitness",
    response_model=ModelFitnessOut,
    dependencies=[Depends(require_admin_api)],
)
async def api_model_fitness(
    request: Request,
    force: bool = False,
    settings: Settings = Depends(get_settings_dep),
) -> ModelFitnessOut:
    """Grade whether ``analyst_model`` can actually do the pipeline's job.

    Runs the three-leg fitness probe (structured output, tool loop, reasoning
    budget) against the real gateway and returns the grade. Feeds the
    "Check fitness" chip next to the analyst-model dropdown in the config console
    — a model that lists on /config/models can still be UNFIT (all-fallback
    verdicts), which this catches. Bounded + fail-soft in probes.py; never issues
    a Security-Onion write.

    Emits a ``model_fitness`` audit event with the grade so an operator switching
    to an unfit model leaves a trail of the warning that was shown. The audit
    write is best-effort: config routes are otherwise audit-free, and a failed
    audit index must never turn a read-only diagnostic into a 500 — so it is
    wrapped and logged, never raised.

    The red state is n-of-m, from the 2026-08-07 audit of all 50 stored checks:
    the response carries the last checks read back out of the audit index, and
    ``alarm`` needs two consecutive fails.

    A plain GET never probes. It serves the cached verdict, with ``stale`` set
    when the cache is past its TTL, or grade "unknown" when there is no cache.
    A stale cache used to start a live probe of three model legs: a GET that
    took 26 s and wrote a cache row, an audit event and possibly a webhook
    (fleet 2026-10-01, A12). Only ``?force=true`` measures, and the console's
    Check fitness button sends it.
    """
    from soc_ai.store import model_battery as mb_svc  # noqa: PLC0415

    model_id = str(settings.analyst_model or "")
    cached: dict[str, Any] | None = None
    if not force:
        # Serve the cached verdict inside the TTL — page loads must not cost a
        # gateway probe (dogfood 2026-08-05: "Checking fitness…" every visit).
        async with request.app.state.db_sessionmaker() as db:
            cached = await mb_svc.get_fitness(db, model=model_id)
        cached_unmeasured = (
            probes.unmeasured_failed_legs(cached["result"]) if cached is not None else None
        )
        if cached is not None and cached_unmeasured is not None:
            # A fail cached before the console read transport failures right:
            # it measured nothing, so it shows as no verdict (R5-D29).
            note = (
                _unmeasured_note(model_id, cached_unmeasured)
                + " Select Check fitness to measure again."
            )
            return await _fitness_out(
                request,
                settings,
                result={"grade": "unknown", "model": model_id, "legs": [], "detail": note},
                model_id=model_id,
                measured=False,
                note=note,
            )
        if cached is not None:
            try:
                checked = datetime.fromisoformat(cached["checked_at"])
                age_s = (datetime.now(UTC).replace(tzinfo=None) - checked).total_seconds()
            except ValueError:
                age_s = _FITNESS_CACHE_TTL_S + 1
            stale = age_s >= _FITNESS_CACHE_TTL_S
            out = await _fitness_out(
                request,
                settings,
                result=cached["result"],
                model_id=model_id,
                cached=True,
                checked_at=cached["checked_at"],
                measured=not stale,
                note=(
                    "This verdict is older than one day. Select Check fitness to measure again."
                    if stale
                    else None
                ),
            )
            return out.model_copy(update={"stale": stale})
        note = "soc-ai has no fitness check for this model. Select Check fitness to measure it."
        return await _fitness_out(
            request,
            settings,
            result={"grade": "unknown", "model": model_id, "legs": [], "detail": note},
            model_id=model_id,
            measured=False,
            note=note,
        )

    # A forced check measures even while soc-ai's own eval or auto-triage
    # loads the gateway: the operator asked for it.

    result = await probes.probe_model_fitness(settings)
    checked_at_now = datetime.now(UTC).replace(tzinfo=None).isoformat()
    # A probe whose every failed leg could not reach the model measured
    # nothing. The doctor reads that as "could not measure"; the console read
    # it as UNFIT with the alarm raised (dogfood 2026-10-19, H1-D6, R5-D29).
    unmeasured = probes.unmeasured_failed_legs(result)
    if unmeasured is None:
        try:
            async with request.app.state.db_sessionmaker() as db:
                await mb_svc.upsert_fitness(db, model=model_id, result=result)
        except Exception:  # cache write is best-effort — never fail the diagnostic
            _LOGGER.warning("model_fitness cache write failed (continuing)", exc_info=True)

    if unmeasured is not None:
        out = await _unmeasured_fitness_out(request, settings, model_id, unmeasured)
    else:
        # Compose (and read the history) BEFORE the audit write: this run's own
        # record must not land in its own n-of-m window.
        out = await _fitness_out(
            request, settings, result=result, model_id=model_id, checked_at=checked_at_now
        )

    # Best-effort audit. request.app.state.audit is the shared AuditLogger; its
    # own log() swallows ES write errors for non-mutating events, but we still
    # guard defensively (a missing/None audit on a test double, etc.) so the
    # diagnostic itself can never fail on the audit side.
    try:
        user = await current_user(request)
        audit = getattr(request.app.state, "audit", None)
        if audit is not None:
            await audit.log_kind(
                session_id=f"model-fitness:{result.get('model', '')}",
                kind="model_fitness",
                payload={
                    "model": result.get("model", ""),
                    "grade": "unmeasured" if unmeasured is not None else result.get("grade", ""),
                    "detail": result.get("detail", ""),
                    "legs": result.get("legs", []),
                },
                user=user.username if user else "unknown",
            )
    except Exception:  # audit is best-effort — a diagnostic must never 500 on it
        _LOGGER.warning("model_fitness audit write failed (continuing)", exc_info=True)

    # E2.4 notification trigger — a FAIL grade pings on-call (an unfit analyst
    # model silently ruins triage). THIN + fail-soft: build the event iff the probe
    # graded FAIL + notify_on_model_fitness_fail is on, and fire it (a hard no-op
    # unless notifications are enabled + a webhook is configured). Wrapped so a
    # webhook can never turn this read-only diagnostic into a 500.
    #
    # Gated on the SAME n-of-m alarm as the chip: paging on every transient
    # measurement is what taught on-call to ignore the unfit-model alert (25 of
    # the first 50 checks graded FAIL, all of them timeouts).
    try:
        if out.alarm:
            from soc_ai import notify  # noqa: PLC0415

            event = notify.event_for_model_fitness(result=result, settings=settings)
            if event is not None:
                await notify.fire_safe(event, settings, getattr(request.app.state, "audit", None))
    except Exception:  # a notification must never break the diagnostic
        _LOGGER.warning("model_fitness notify trigger failed (continuing)", exc_info=True)

    return out


# ── Audit chain verification (admin) ───────────────────────────────────────
# The audit trail carries a tamper-evident hash chain (soc_ai.audit.chain). This
# endpoint lets an operator actually RUN that verification against the live audit
# index — the whole point of tamper-evidence is being able to check it. Shares the
# ES-fetch + verify_chain path with the `soc-ai audit verify` CLI
# (soc_ai.audit.verify.verify_audit_chain).


@dataclass
class _AuditVerifyStatus:
    """State of the SCHEDULED chain verification, held on ``app.state``.

    ``last_run`` is the in-memory stamp the due-check compares against, so a
    restart re-verifies rather than waiting out an interval it cannot
    remember — cheap, and erring toward checking. ``alarm`` holds the last
    NON-ok outcome so the notification bell can carry it without re-scanning
    the index on a 15-second poll; it is cleared the moment a verification
    comes back clean, which is what makes the bell entry disappear on its own
    once the trail is sound again.
    """

    last_run: str | None = None
    alarm: dict[str, Any] | None = None
    # What the last run found: "intact", "broken", or "not_checked" when it
    # could not read the audit index. "writes_failing" when the window held no
    # record and the audit writes of this process failed in it: an empty
    # window is then no proof of an intact trail. "empty" when the window
    # held no record and no write failed: no proof either way. None before
    # the first run.
    # The Status page read a check that could not read the index as a clean one.
    last_outcome: str | None = None
    # The standing alarm while the audit writes keep failing (see
    # soc_ai.main._watch_audit_writes). Set once for each series of failures
    # and cleared by the first write that lands. None while the writes work.
    write_alarm: dict[str, Any] | None = None


def _get_audit_verify_status(state: Any) -> _AuditVerifyStatus:
    """The per-process scheduled-verification status slot (created on first use)."""
    status = getattr(state, "_audit_verify_status", None)
    if status is None:
        status = _AuditVerifyStatus()
        state._audit_verify_status = status
    return status


class AuditChainVerifyOut(BaseModel):
    ok: bool  # True iff every epoch (see soc_ai.audit.verify) is internally intact
    records_verified: int  # number of chained records checked
    first_broken_seq: int | None = None  # seq of the first break, LOCAL to its epoch
    first_seq: int | None = None  # seq span actually covered (null on empty)
    last_seq: int | None = None
    capped: bool = False  # True iff the scan hit the record cap (prefix only)
    # Epoch count (0 empty, 1 ordinary/unbroken, >1 spans a restart boundary —
    # see soc_ai/audit/verify.py's module docstring for the chain-head recovery
    # bug that made this a real prod shape, not a hypothetical) and, when
    # !ok, the ISO timestamp of the OLDEST broken epoch's own genesis —
    # first_broken_seq alone is ambiguous once more than one epoch exists (it
    # resets to 0 at every genesis), so this is what actually locates a break
    # (kept for compat with the single-break era; see the fields below for the
    # rest of the picture once more than one epoch can be broken).
    epochs: int = 1
    first_broken_epoch_start: str | None = None  # set iff ok is False
    # Blast-radius fields: every epoch is checked, not just the first broken
    # one (soc_ai/audit/verify.py's module docstring has the prod finding that
    # made this necessary — a real, separate tamper artifact from the historic
    # pre-1.2.8 write-side stale-head seq-reuse bug, found mid-epoch, on top of
    # the chain-head-recovery-bug fragmentation). `epochs_broken` counts every
    # broken epoch found; `newest_broken_epoch_start` names the MOST RECENT
    # one (distinct from `first_broken_epoch_start`, the oldest) — that is
    # what answers "is anything current broken", not the oldest scar.
    # `latest_epoch_broken` is True iff the temporally last epoch fetched was
    # itself among the broken ones — computed from what was scanned only; a
    # capped scan cannot vouch for epochs past its own prefix (the cap always
    # truncates the NEWEST end), so consumers must not treat either of these
    # as a claim about anything beyond the capped prefix.
    epochs_broken: int = 0
    newest_broken_epoch_start: str | None = None  # set iff epochs_broken > 0
    latest_epoch_broken: bool = False
    # WHAT broke, for the oldest and the newest broken epoch (null iff ok).
    # "The chain is broken" covers a position claimed twice by two concurrent
    # writers and a record whose content was edited after the fact; those call
    # for different responses, so the kind travels with the verdict. `*_detail`
    # is one printable sentence and names no record content. See
    # soc_ai.audit.chain.BreakKind for the values.
    first_break_kind: str | None = None
    first_break_detail: str | None = None
    newest_break_kind: str | None = None
    newest_break_detail: str | None = None
    # The population behind the break, not just its first instance. Without
    # these the Config screen read "2 records claim sequence 503" off
    # first_break_detail while the CLI and the notification bell — fed by the
    # same ChainVerifyResult — reported six sequences and six extra records.
    # Two surfaces describing one break at different sizes is worse than
    # either number alone, so the census travels here too. `blast_radius` is
    # the same printable sentence those two already render; empty iff ok.
    duplicate_seqs: int = 0
    extra_records: int = 0
    max_claimants: int = 0
    altered_records: int = 0
    missing_seqs: int = 0
    oldest_break_at: str | None = None
    newest_break_at: str | None = None
    break_kinds: list[str] = Field(default_factory=list)
    blast_radius: str = ""
    # The window this scan covered: the newest `window_days` days (null: the
    # whole index). first_seq..last_seq is the seq range verified inside it,
    # and `capped` says the record bound stopped the scan before the OLDEST end
    # of the window (the walk is newest first, so the present is always read).
    window_days: int | None = None
    # One sentence when a recorded duplicate is older than the window, so an
    # intact window does not hide a known older scar. Null otherwise.
    older_finding: str | None = None
    checked_at: str  # ISO-8601 UTC timestamp of this verification


@router.get(
    "/config/audit/verify-chain",
    response_model=AuditChainVerifyOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_audit_verify_chain(
    request: Request,
    days: int = Query(7, ge=1, le=3650),
    settings: Settings = Depends(get_settings_dep),
) -> AuditChainVerifyOut:
    """Verify the tamper-evident audit hash chain against the live ES audit index.

    Pulls every audit record (optionally the last ``?days=N`` days), partitions
    it into epochs at each restart boundary, and recomputes EVERY epoch's chain
    independently (see :mod:`soc_ai.audit.verify`, :mod:`soc_ai.audit.chain`) —
    never stopping at the first broken one. ``ok`` is True iff every epoch is
    internally intact — no record was edited, reordered, inserted, or deleted
    within any of them since it was written; ``first_broken_seq``/
    ``first_broken_epoch_start`` name the OLDEST break, and ``epochs_broken``/
    ``newest_broken_epoch_start``/``latest_epoch_broken`` give the rest of the
    blast radius — see :mod:`soc_ai.audit.verify`'s module docstring for the
    live prod finding (2026-08-21) that made "keep checking past the first
    break" a real requirement: a genuine, separate tamper artifact from the
    historic pre-1.2.8 write-side stale-head seq-reuse bug, found mid-epoch, on
    top of the already-known chain-head-recovery-bug fragmentation. An empty
    index is intact by definition, with ``epochs=0``. ``epochs > 1`` is not
    itself a fault — but it IS a weaker claim than one unbroken chain
    (cross-epoch linkage is unprovable by construction), which is why callers
    must render ``ok=True, epochs>1`` distinctly from a single-epoch clean scan
    rather than with the same full-success livery.

    Unlike the other config diagnostics this is NOT fail-soft: a verification
    against an unreachable audit index is "could not run", never a clean chain —
    so an ES error propagates to a 5xx rather than being reported as ``ok``. A
    windowed (``days``) scan verifies contiguity within the window but cannot
    verify linkage across the window boundary.

    The scan covers the newest ``days`` days (default 7), newest epoch first,
    one page at a time, with the hash work in a worker thread. The old
    whole-index, oldest-first read took 32 to 77 s, stopped at its cap on
    August data, and stalled every other request while it ran.
    """
    from datetime import UTC, datetime  # noqa: PLC0415

    from soc_ai.audit.verify import (  # noqa: PLC0415
        describe_blast_radius,
        recorded_older_duplicate,
        verify_audit_chain,
    )
    from soc_ai.so_client.elastic import GridPartialResultsError  # noqa: PLC0415

    elastic = getattr(request.app.state, "elastic", None)
    if elastic is None:
        raise HTTPException(
            status_code=503,
            detail={"reason": "audit_verify_unavailable", "message": "no ES client"},
        )

    try:
        result = await verify_audit_chain(elastic, settings.audit_index_alias, days=days)
    except GridPartialResultsError as exc:
        # ES answered 200 but read only part of the audit index. The same refusal
        # as any other read failure — unverifiable, never a verdict either way —
        # but with the full shard story in the message: the operator must be able
        # to tell "could not read the whole index" apart from "the chain broke",
        # and the generic arm below deliberately reports only an exception type.
        _LOGGER.warning("audit chain verification read only part of the index: %s", exc)
        raise HTTPException(
            status_code=502,
            detail={"reason": "audit_verify_failed", "message": str(exc)},
        ) from exc
    except Exception as exc:
        # A verification is meaningless if we couldn't read the records — surface
        # it as "could not run", never as an intact chain.
        _LOGGER.warning("audit chain verification failed to run", exc_info=True)
        raise HTTPException(
            status_code=502,
            detail={"reason": "audit_verify_failed", "message": f"{type(exc).__name__}"},
        ) from exc

    older_finding: str | None = None
    try:
        # One size-1 read, bounded: the note is extra, the verdict above stands alone.
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            older_finding = await recorded_older_duplicate(
                elastic, settings.audit_index_alias, days=days
            )
    except TimeoutError:
        older_finding = None

    return AuditChainVerifyOut(
        ok=result.ok,
        records_verified=result.records_verified,
        first_broken_seq=result.first_broken_seq,
        first_seq=result.first_seq,
        last_seq=result.last_seq,
        capped=result.capped,
        epochs=result.epochs,
        first_broken_epoch_start=result.first_broken_epoch_start,
        epochs_broken=result.epochs_broken,
        newest_broken_epoch_start=result.newest_broken_epoch_start,
        latest_epoch_broken=result.latest_epoch_broken,
        first_break_kind=result.first_break_kind,
        first_break_detail=result.first_break_detail,
        newest_break_kind=result.newest_break_kind,
        newest_break_detail=result.newest_break_detail,
        duplicate_seqs=result.duplicate_seqs,
        extra_records=result.extra_records,
        max_claimants=result.max_claimants,
        altered_records=result.altered_records,
        missing_seqs=result.missing_seqs,
        oldest_break_at=result.oldest_break_at,
        newest_break_at=result.newest_break_at,
        break_kinds=list(result.break_kinds),
        blast_radius=describe_blast_radius(result),
        window_days=days,
        older_finding=older_finding,
        checked_at=datetime.now(UTC).isoformat(),
    )


# ── Egress policy (admin, read-model) — E5.3 ───────────────────────────────
# ONE page listing every possible egress destination, its enable state, its
# redaction posture, and a best-effort 7-day audit count — so "zero egress" is
# INSPECTABLE, not asserted. Pure read over Settings (+ the audit index for the
# counters); no writes, no new audit kind, no migration. The counters are
# best-effort: a down/unreachable audit index yields null counts and the policy
# table still renders (the table — enable state + posture — is the deliverable).


class EgressDestinationOut(BaseModel):
    id: str
    label: str
    enabled: bool
    redaction: str  # short posture string
    detail: str  # one-line human description
    count_7d: int | None = None  # best-effort 7-day audit count; null = unknown
    # Why count_7d is null, or what a numeric count leaves out. Null when the
    # count is complete. Every null count carries one: a blank cell with no
    # reason is what the panel showed on all nine rows.
    count_reason: str | None = None
    # True for a path with no switch. The investigation model gets each
    # investigation at the gateway, so "off" is never true for it.
    always_on: bool = False
    # True for a path that ends at the model gateway of ``gateway_host``. The
    # locality of that host tells if the data leaves the network.
    via_gateway: bool = False


class EgressPolicyOut(BaseModel):
    destinations: list[EgressDestinationOut]
    zero_egress: bool  # True iff EVERY destination is disabled
    # The host of the model gateway, and whether it is on this network: a
    # loopback or private address, a single-label name or a name on an
    # internal suffix. The investigation model gets each investigation there.
    gateway_host: str = "unset"
    gateway_local: bool = True


def gateway_host(settings: Settings) -> str:
    """The host of ``LITELLM_BASE_URL``, or ``unset``."""
    return urlsplit(str(settings.litellm_base_url)).hostname or "unset"


# The gateway hosts that are in the network on each install. This is the rule of
# ``internal_host`` in setup.sh, and tests/test_doctor.py runs both on one list.
# ``ipaddress.is_private`` is wider: it holds the documentation and benchmark
# ranges, which are not addresses of the network of an operator.
_GATEWAY_LOCAL_NETS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
_GATEWAY_LOCAL_SUFFIXES = (".localhost", ".local", ".lan", ".internal", ".home.arpa")
_NUMERIC_HOST = re.compile(r"[0-9]+|0x[0-9a-f]*")


def gateway_is_local(settings: Settings) -> bool:
    """True when the model gateway is on this network, by its address alone.

    A loopback, private, shared (100.64.0.0/10) or link-local address, a
    single-label name such as a Docker service, and a name on a special-use or
    local suffix count as local. Every other name counts as outside the network.
    soc-ai does not resolve the name, so the check sends nothing. A local gateway
    can still route a model to a cloud provider. The console states that too.

    setup.sh has the same rule in ``internal_host``. Two settings that setup.sh
    does not read extend the rule here: a name on ``ORACLE_INTERNAL_SUFFIXES``
    (``.corp`` is in its default) and an address in ``INTERNAL_CIDRS`` are local
    too, because the operator declared them internal. The parse differs in three
    ways. An IPv4 address in IPv6 form reads as its IPv4 address here. 0.0.0.0
    reads as this host. A numeric host reads as its IPv4 address, because the
    URL type of the setting converts it, so ``http://0x0a000004`` is the
    internal address 10.0.0.4. setup.sh takes all three as outside the network.
    """
    host = urlsplit(str(settings.litellm_base_url)).hostname
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        name = host.lower().rstrip(".")
        if "." not in name:
            return bool(name) and _NUMERIC_HOST.fullmatch(name) is None
        declared = tuple(
            f".{s.strip().lower().lstrip('.')}"
            for s in settings.oracle_internal_suffixes
            if s.strip(" .")
        )
        return name.endswith(_GATEWAY_LOCAL_SUFFIXES + declared)
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return (
        addr.is_unspecified
        or any(addr in net for net in _GATEWAY_LOCAL_NETS)
        or settings.network_is_internal(str(addr))
    )


def _secret_is_set(value: object) -> bool:
    """True when a (possibly SecretStr) value holds a non-empty string."""
    if value is None:
        return False
    raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
    return bool(raw.strip())


async def _secret_held(db: AsyncSession, spec: cfg_svc.SettingSpec, settings: Settings) -> bool:
    """True when a secret setting holds a value: a stored override or a live value.

    The same test as the ``isSet`` flag of the GET routes. A clear route
    writes an audit record only when this is True before the clear.
    """
    in_db = (
        await db.scalars(select(ConfigOverride.key).where(ConfigOverride.key == spec.key))
    ).first() is not None
    return in_db or _secret_is_set(getattr(settings, spec.attr, None))


# Egress destination → the audit kind(s) whose 7-day count reflects "this
# destination actually fired". Web search / page fetch have no dedicated kind
# (they're generic ``tool_call``s, indistinguishable at the index level without
# a payload filter), so they map to no kind → count stays null (honest "unknown",
# not a misleading 0). Oracle counts ``oracle_escalation`` only: soc-ai writes it
# once before each review. ``oracle_adjudication`` is the answer of the same review.
_EGRESS_AUDIT_KINDS: dict[str, list[str]] = {
    "oracle": ["oracle_escalation"],
    "web_search": [],
    "crawl": [],
    "online_enrichment": [],
    "analyst_cloud": [],
    "notifications": ["notification"],
    "rag_gateway": [],
    "misp": [],
    "update_check": [],
}


def _egress_destinations(settings: Settings) -> list[dict[str, Any]]:
    """Build the egress destination rows from live Settings (no counts yet).

    "enabled" is derived TRUTHFULLY per destination: a toggle alone for Oracle /
    online enrichment / the release check; the locality of the gateway for the
    analyst model, which has no switch (``always_on``); a toggle AND a
    reachable URL for web search / page fetch; a toggle AND a configured webhook
    for notifications; a configured URL alone for MISP (that is the only thing
    gating the client at startup).

    "redaction" is HONEST about posture. In particular, the analyst-model
    destination reads ``analyst_cloud_redaction``: with it OFF, the analyst model
    egresses with NO redaction — so the posture says exactly that (and names the
    fail-closed upgrade when redaction IS on).
    """
    # Analyst redaction posture: off = no redaction; on = best-effort, unless
    # fail-closed is also on (independent residue sweep, E5.1).
    # Each posture names a setting by its console label and its section, so the
    # console can link it (dogfood 2026-10-19, R5 STE items 34 and 35).
    redact_label = cfg_svc.WHITELIST_BY_KEY["analyst_cloud_redaction"].label
    if not settings.analyst_cloud_redaction:
        analyst_redaction = (
            "none. The model gateway gets the real identifiers. If the gateway "
            f'routes to a cloud model, turn on "{redact_label}" in Settings > Agent.'
        )
    elif settings.analyst_redaction_fail_closed:
        analyst_redaction = (
            "pseudonymized. soc-ai blocks a payload in which the residue check finds "
            "an internal identifier. A name that no rule finds still goes out."
        )
    else:
        analyst_redaction = "pseudonymized. An identifier that the redaction misses still goes out."

    # The MISP client exists iff misp_url is set — nothing else gates it, so the
    # URL alone is the enable state. A runtime override stores the raw string
    # rather than a validated URL, so derive the display host defensively.
    misp_host = (
        urlsplit(str(settings.misp_url)).hostname or "unset"
        if settings.misp_url is not None
        else "unset"
    )

    return [
        {
            "id": "oracle",
            "label": "The Oracle",
            "enabled": bool(settings.oracle_enabled),
            "redaction": (
                "pseudonymized. A residue check blocks a payload that still holds an "
                "internal identifier."
            ),
            "detail": (
                f"The Oracle model {settings.oracle_model} runs through the "
                "gateway. soc-ai pseudonymizes internal identifiers before egress. "
                "A residue gate checks the result."
            ),
        },
        {
            "id": "web_search",
            "label": "Web search (SearXNG)",
            # A toggle alone isn't reachable — the tool also needs a SearXNG URL.
            "enabled": bool(settings.web_search_enabled) and bool(settings.searxng_url.strip()),
            "redaction": (
                "removes each internal address, name and learned user from the query. A query "
                "with nothing external left is refused."
            ),
            # Review of item 7, R-08: the row states what the check does and no
            # more. Finding P7 of review 3: soc-ai removes the internal parts
            # (soc_ai.tools.egress_scrub), with the redaction on and off.
            "detail": (
                "Web search of the investigation, hunt and chat agents. soc-ai removes each "
                "internal address, each name on an internal suffix and each listed host. It "
                "also removes each host or user name that the agent learned. A short host "
                "name that only a DNS query or a text names stays. A public name of "
                "the alert stays. A query with nothing external left is refused. A name that "
                "no rule and no tool result named passes."
            ),
        },
        {
            "id": "crawl",
            "label": "Page fetch (crawl4ai)",
            "enabled": bool(settings.crawl4ai_enabled) and bool(settings.crawl4ai_url.strip()),
            "redaction": "refuses internal hosts, removes internal query parameters",
            "detail": (
                "Deep page read of a URL. soc-ai refuses an internal host before any DNS "
                "query and removes each query parameter with an internal name or address. "
                "The first request goes to the checked address."
            ),
        },
        {
            "id": "online_enrichment",
            "label": "Online enrichment (Shodan / GreyNoise / CVE)",
            "enabled": bool(settings.allow_online_enrichment),
            "redaction": "external indicators only",
            "detail": (
                "Third-party reputation and asset lookups. soc-ai sends external indicators only."
            ),
        },
        {
            "id": "analyst_cloud",
            "label": "Investigation model",
            # The analyst model ALWAYS receives payloads, so the row has no "off"
            # (always_on). It is a real egress when the gateway host is outside
            # the network (review of item 7, R-03). soc-ai cannot see where an
            # internal gateway routes. The redaction switch is a protection, and
            # it says nothing about the destination (panel of 1.6.2, F11).
            "enabled": not gateway_is_local(settings),
            "always_on": True,
            "via_gateway": True,
            "redaction": analyst_redaction,
            "detail": (
                f"soc-ai sends every investigation to the model {settings.analyst_model} "
                f"at the gateway {gateway_host(settings)}. That is a real egress if the "
                "gateway is outside this network or routes the model to a cloud provider."
            ),
        },
        {
            "id": "notifications",
            "label": "Notifications (webhook)",
            # Needs BOTH the master toggle AND a configured webhook URL.
            "enabled": bool(settings.notify_enabled)
            and _secret_is_set(settings.notify_webhook_url),
            # Review 3 S13i: only the test send is synthetic. A true positive
            # notice carries the report summary and a hunt notice the title of a
            # threat finding (soc_ai/notify.py), and neither is redacted.
            "redaction": (
                "none. A true positive notice holds the summary of the investigation. "
                "A hunt notice holds the title of a threat finding."
            ),
            "detail": (
                "Outbound webhook for true positives, hunt threats and soc-ai faults. "
                "soc-ai does not redact the body. Only the test notice is synthetic."
            ),
        },
        {
            "id": "rag_gateway",
            "label": "Runbook retrieval (embeddings / rerank)",
            # Either model id makes retrieval call the gateway. Same host as the
            # analyst model (litellm_base_url) — like analyst_cloud, a REAL
            # egress only if that gateway routes off-box; the posture is honest
            # about what leaves the process either way.
            "enabled": bool(settings.rag_embed_model.strip())
            or bool(settings.rag_rerank_model.strip()),
            "via_gateway": True,
            # The runbook retrieval uses a guard of its own when the cloud
            # redaction is on (soc_ai.rag.runbook_embeddings). R-08: the row said
            # "none" in that state.
            "redaction": (
                "pseudonymized with the cloud redaction. soc-ai sends runbook text and "
                "agent search queries."
                if settings.analyst_cloud_redaction
                else "none. soc-ai sends runbook text and agent search queries."
            ),
            "detail": (
                "The opt-in semantic tier of lookup_runbook. Runbooks and search queries "
                "go to the embeddings model and the rerank model on the model gateway. "
                f"The embeddings model is {settings.rag_embed_model or 'not set'}. "
                f"The rerank model is {settings.rag_rerank_model or 'not set'}. With "
                "both empty, runbook search stays local."
            ),
        },
        {
            "id": "misp",
            "label": "MISP (threat-intel lookup)",
            # Not covered by allow_online_enrichment: the client is built at
            # startup on the URL alone and queried for every non-internal
            # indicator. Like rag_gateway, a REAL egress only if that URL
            # points off-box — most MISP instances are operator-run.
            "enabled": settings.misp_url is not None,
            "redaction": (
                "external indicators only. The lookup skips internal IPs. It sends the "
                "MISP API key."
            ),
            "detail": (
                (
                    f"Indicator lookups go to MISP at {misp_host}. This is a real "
                    "egress only if that host is outside your network."
                )
                if settings.misp_url is not None
                else (
                    "MISP is not configured. When it is, indicator lookups go to the "
                    "MISP host. That is a real egress only if the host is outside your "
                    "network."
                )
            ),
        },
        {
            "id": "update_check",
            "label": "Release check (GitHub)",
            "enabled": bool(settings.update_check_enabled),
            "redaction": (
                "none. soc-ai sends nothing about the deployment. It fetches the "
                "latest release tag from api.github.com."
            ),
            "detail": (
                "An opt-in version check behind the Check for updates button in "
                "Settings > About. soc-ai fetches the release metadata from "
                "api.github.com. No data about this deployment leaves."
            ),
        },
    ]


@router.get(
    "/config/egress-policy",
    response_model=EgressPolicyOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_egress_policy(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> EgressPolicyOut:
    """One page: every egress destination, its enable state, redaction posture,
    and a best-effort 7-day audit count. Makes "zero egress" inspectable.

    Pure read-model. ``zero_egress`` is True iff EVERY destination is disabled.
    The counters are BEST-EFFORT: the 7-day audit aggregation is wrapped so ANY
    ES error yields null counts and the table still renders — a down audit index
    must never break the page. Destinations with no dedicated audit kind (web
    search, page fetch, online enrichment, analyst model — generic ``tool_call``s
    at the index level) return null counts by design (honest "unknown", not 0).
    """
    from soc_ai.audit import counts as audit_counts  # noqa: PLC0415

    rows = _egress_destinations(settings)
    zero_egress = not any(row["enabled"] for row in rows)

    # Best-effort counts. Aggregate ONCE over the union of mapped kinds, then fan
    # the results back to each destination. Wrapped defensively so even an
    # unexpected failure in the helper (which is itself fail-soft) can never turn
    # this read-only diagnostic into a 500 — null counts, table still returned.
    all_kinds = sorted({k for kinds in _EGRESS_AUDIT_KINDS.values() for k in kinds})
    counts_by_kind: dict[str, int | None] = {}
    counts_reason: str | None = None
    if all_kinds:
        try:
            elastic = getattr(request.app.state, "elastic", None)
            # Bounded at the console's grid budget rather than the ES client's
            # retry budget (~90 s at shipped defaults). A grid that accepts the
            # connection and never answers raises nothing, so the fail-soft
            # handler below never ran and the page simply hung — and the one page
            # an operator opens to check "is anything leaving this box" is the
            # worst place in the product to look frozen. A timeout lands in that
            # handler like any other failure: unknown counts, table still drawn.
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                counted = await audit_counts.audit_counts_with_reason(
                    elastic, settings.audit_index_alias, all_kinds, days=7
                )
            counts_by_kind = counted.counts
            counts_reason = counted.reason
        except TimeoutError:
            _LOGGER.warning("egress-policy audit counts timed out (continuing null)")
            counts_by_kind = {}
            counts_reason = (
                f"The grid did not answer the audit count in {settings.webui_grid_timeout_s:g} s."
            )
        except Exception as exc:  # the helper is fail-soft, but never trust it to a 500
            _LOGGER.warning("egress-policy audit counts failed (continuing null)", exc_info=True)
            counts_by_kind = {}
            counts_reason = f"The audit count failed: {type(exc).__name__}."

    destinations: list[EgressDestinationOut] = []
    for row in rows:
        kinds = _EGRESS_AUDIT_KINDS.get(row["id"], [])
        # Sum the per-kind counts for this destination. Null when the destination
        # has no mapped kind, OR when any of its kinds' counts is unknown (a
        # partial sum would understate — better an honest null).
        count_7d: int | None
        count_reason: str | None
        if not kinds:
            # No reason in the row: the console states one time under the table
            # that soc-ai does not count these rows. A reason marks a failure.
            count_7d = None
            count_reason = None
        else:
            per = [counts_by_kind.get(k) for k in kinds]
            count_7d = None if any(c is None for c in per) else sum(c or 0 for c in per)
            count_reason = counts_reason
            if count_7d is None and count_reason is None:
                count_reason = "The audit count is not available."
        destinations.append(
            EgressDestinationOut(
                id=row["id"],
                label=row["label"],
                enabled=row["enabled"],
                redaction=row["redaction"],
                detail=row["detail"],
                count_7d=count_7d,
                count_reason=count_reason,
                always_on=row.get("always_on", False),
                via_gateway=row.get("via_gateway", False),
            )
        )

    return EgressPolicyOut(
        destinations=destinations,
        zero_egress=zero_egress,
        gateway_host=gateway_host(settings),
        gateway_local=gateway_is_local(settings),
    )


class TlsStatusOut(BaseModel):
    mode: str
    cert_path: str | None = None
    key_path: str | None = None
    subject: str | None = None
    issuer: str | None = None
    sans: list[str] = []
    not_before: str | None = None
    not_after: str | None = None
    days_left: int | None = None
    expired: bool = False
    expiry_band: int | None = None
    self_signed: bool = False
    chain_length: int = 0
    chain_ok: bool = True
    key_matches: bool | None = None
    fingerprint_sha256: str | None = None
    warnings: list[str] = []
    errors: list[str] = []
    loaded_at: str | None = None
    restart_required: bool = False
    proxy_trusted_ips: list[str] = []


@router.get(
    "/config/tls",
    response_model=TlsStatusOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_tls_status(
    request: Request, settings: Settings = Depends(get_settings_dep)
) -> TlsStatusOut:
    """The certificate on disk now, and whether it differs from the one loaded at start.

    soc-ai reads the certificate and the key once at start. An operator who
    swaps the files sees the new certificate here and a restart flag.
    """
    from soc_ai.tls_status import inspect_tls  # noqa: PLC0415 - lazy

    now_status = inspect_tls(settings.soc_ai_tls_cert, settings.soc_ai_tls_key)
    at_start = getattr(request.app.state, "tls_at_start", None)
    loaded_fp = getattr(at_start, "fingerprint_sha256", None)
    restart = bool(
        now_status.mode == "direct"
        and now_status.fingerprint_sha256
        and loaded_fp
        and now_status.fingerprint_sha256 != loaded_fp
    )
    return TlsStatusOut.model_validate(
        {
            **now_status.as_dict(),
            "loaded_at": getattr(request.app.state, "tls_loaded_at", None),
            "restart_required": restart,
            "proxy_trusted_ips": [str(x) for x in (settings.proxy_trusted_ips or [])],
        }
    )


# ── Runbook retrieval (RAG) admin: re-embed (E4.1) ─────────────────────────
# The semantic tier embeds runbooks at write time (fail-soft), so vectors go
# MISSING when the gateway was down during a save, and STALE when the operator
# switches rag_embed_model. This endpoint is the catch-up: one pass embedding
# every missing/stale runbook, returning honest counts (a gateway failure is
# counted, never raised — the button shows "N failed", not a 500).


class RagReembedOut(BaseModel):
    ok: bool  # True iff nothing failed
    total: int  # runbooks in the store
    embedded: int  # vectors written this pass
    skipped: int  # already embedded by the current model
    failed: int  # gateway failures (vectors NOT written)


@router.post(
    "/config/rag/reembed",
    response_model=RagReembedOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_rag_reembed(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> RagReembedOut:
    """Embed every runbook whose vector is missing or stale (wrong model).

    Requires ``rag_embed_model`` to be configured (400 otherwise — the button
    is pointless with the tier off). Purely local except the one batched
    gateway embeddings call; never writes to Security Onion.
    """
    if not settings.rag_embed_model.strip():
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "rag_disabled",
                "hint": "Set rag_embed_model in Retrieval settings before you re-embed.",
            },
        )
    from soc_ai.rag import runbook_embeddings as rag_svc  # noqa: PLC0415

    async with request.app.state.db_sessionmaker() as db:
        counts = await rag_svc.reembed_missing(db, settings=settings)
    return RagReembedOut(ok=counts["failed"] == 0, **counts)


# ── Config mutations (admin) ───────────────────────────────────────────────


class SettingIn(BaseModel):
    key: str
    value: str  # stringified; coerced to the spec's declared type server-side


@router.post("/config/setting", dependencies=[Depends(require_admin_api)])
async def set_setting(request: Request, body: SettingIn) -> dict[str, Any]:
    """Persist + (if hot) hot-apply one whitelisted, non-Danger setting.

    Danger-Zone (connection/secret) settings are deliberately NOT editable here —
    they use the typed-confirm + Fernet path on POST /api/v1/config/danger/setting.
    """
    settings = request.app.state.settings
    if not cfg_svc.is_editable(body.key):
        raise api_error(
            400,
            "unknown_setting",
            "soc-ai has no editable setting with this key. "
            "Read GET /api/v1/config for the list of keys.",
        )
    spec = cfg_svc.WHITELIST_BY_KEY[body.key]
    if spec.danger:
        raise api_error(
            400,
            "danger_zone",
            "This setting is in Settings > Connections. Use POST /api/v1/config/danger/setting.",
        )
    if spec.secret:
        # Secrets never go through the plaintext (secret_box=None) path — that
        # would raise deep in set_override (500). Route them to the dedicated
        # write-only endpoint instead.
        raise api_error(
            400,
            "secret_setting",
            "This setting is a secret. Use POST /api/v1/config/api-keys.",
        )
    try:
        typed = cfg_svc.coerce(body.key, body.value)
    except ValueError as exc:
        raise api_error(400, getattr(exc, "reason", "invalid_value"), str(exc)) from exc
    user = await current_user(request)
    actor = actor_of(user) if user is not None else await request_actor(request)
    # Validate the live assignment BEFORE persisting: coerce() accepts a
    # type-correct value that a Settings field validator / cross-field constraint
    # can still reject at assignment time. Dry-run it against a COPY of the live
    # settings so a rejected value is refused up front — rather than being
    # committed over the operator's previously-saved override and then "rolled
    # back" by DELETING the row, which would discard that prior value and silently
    # revert the setting to its env/default on the next restart.
    if spec.hot:
        try:
            setattr(settings.model_copy(), spec.attr, typed)
        except (ValueError, TypeError, ValidationError) as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "invalid_value",
                    "hint": f"{body.key} failed validation on apply. soc-ai did not save it.",
                },
            ) from exc
    async with request.app.state.db_sessionmaker() as db:
        # Read before the write and the live apply, for the audit record.
        old = _intended(spec, await cfg_svc.load_overrides(db), _baseline(request, settings))
        await cfg_svc.set_override(
            db, body.key, typed, updated_by=user.id if user else None, secret_box=None
        )
        if spec.hot:
            # The dry-run above proved this assignment succeeds, so it applies now.
            cfg_svc.apply_to_settings(settings, {body.key: typed}, secret_box=None)
    await _record_setting(
        request,
        "setting_changed",
        spec,
        actor=actor,
        restart_required=not spec.hot,
        old=old,
        new=(_override_display(spec, typed), "db"),
    )
    return {"ok": True, "restart_required": not spec.hot}


@router.delete("/config/setting/{key}", dependencies=[Depends(require_admin_api)])
async def clear_setting(key: str, request: Request) -> dict[str, Any]:
    """Remove the console override of one setting: "Use the default".

    The setting returns to the value under the override: the .env value or the
    code default. A hot setting takes it at once. A restart setting takes it at
    the next start, and ``restart_required`` says if the running value differs.
    The console had no way back to the .env value (dogfood 2026-10-19, R5-D8).
    Danger Zone settings and secrets keep their own DELETE routes.
    """
    if not cfg_svc.is_editable(key):
        raise api_error(
            400,
            "unknown_setting",
            "soc-ai has no editable setting with this key. "
            "Read GET /api/v1/config for the list of keys.",
        )
    spec = cfg_svc.WHITELIST_BY_KEY[key]
    if spec.danger:
        raise api_error(
            400,
            "danger_zone",
            "This setting is in Settings > Connections. "
            "Use DELETE /api/v1/config/danger/setting/<key>.",
        )
    if spec.secret:
        raise api_error(
            400,
            "secret_setting",
            "This setting is a secret. Use DELETE /api/v1/config/api-keys/<key>.",
        )
    settings: Settings = request.app.state.settings
    baseline = _baseline(request, settings)
    user = await current_user(request)
    actor = actor_of(user) if user is not None else await request_actor(request)
    async with request.app.state.db_sessionmaker() as db:
        before = await cfg_svc.load_overrides(db)
        held = key in before
        if held:
            await cfg_svc.delete_override(db, key)
    restart_required = False
    if held and spec.hot:
        value = getattr(baseline, spec.attr)
        try:
            # Proved on a copy first, the pattern every config write uses.
            setattr(settings.model_copy(), spec.attr, value)
            setattr(settings, spec.attr, value)
        except (ValueError, TypeError, ValidationError):
            _LOGGER.warning("could not restore %s live; the next start applies it", key)
            restart_required = True
    elif held:
        restart_required = _setting_value(spec, settings) != _setting_value(spec, baseline)
    if held:
        _LOGGER.info(
            "config override %s removed by %s", key, user.username if user else "anonymous"
        )
        await _record_setting(
            request,
            "setting_cleared",
            spec,
            actor=actor,
            restart_required=restart_required,
            old=_intended(spec, before, baseline),
            new=(_setting_value(spec, baseline), _base_source(spec, baseline)),
        )
    return {"ok": True, "restart_required": restart_required, "removed": held}


@router.get(
    "/config/danger",
    response_model=list[DangerSettingOut],
    response_model_exclude_unset=True,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_get_danger_settings(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> list[DangerSettingOut]:
    """List all danger-zone settings. Secret values are NEVER returned — only isSet status.

    A non-secret row carries its current value: the saved override when one
    exists, else the running value.
    """
    # Fetch all DB override keys in one query to avoid N+1.
    async with request.app.state.db_sessionmaker() as db:
        db_row_keys: set[str] = set(
            (
                await db.scalars(
                    select(ConfigOverride.key).where(
                        ConfigOverride.key.in_(
                            [spec.key for spec in cfg_svc.WHITELIST_BY_KEY.values() if spec.danger]
                        )
                    )
                )
            ).all()
        )
        overrides = await cfg_svc.load_overrides(db) if db_row_keys else {}
    baseline = _baseline(request, settings)
    secret_box = getattr(request.app.state, "secret_box", None)

    rows: list[DangerSettingOut] = []
    for spec in cfg_svc.WHITELIST_BY_KEY.values():
        if not spec.danger:
            continue

        # Determine source and isSet: DB takes precedence over env.
        if spec.key in db_row_keys:
            source = "db"
            is_set = True
        else:
            # Check the live Settings attribute (populated from env / .env at startup).
            attr_val = getattr(settings, spec.attr, None)
            is_set = _secret_is_set(attr_val)
            source = "env" if is_set else "unset"

        # Map internal SettingType to the frontend type label.
        if spec.secret:
            field_type = "secret"
        elif spec.type == "bool":
            field_type = "bool"
        elif spec.type == "csv":
            field_type = "csv"
        else:
            field_type = "text"

        value: str | None = None
        pending = False
        if not spec.secret:
            shown = (
                _override_display(spec, overrides[spec.key])
                if spec.key in overrides
                else _setting_value(spec, settings)
            )
            value = str(shown).lower() if isinstance(shown, bool) else str(shown)
            pending = _pending_restart(spec, overrides, settings, baseline)
        elif spec.key in overrides and not spec.hot and secret_box is not None:
            # Compared on the server only. The plaintext never leaves it.
            try:
                intended = str(secret_box.decrypt(str(overrides[spec.key])))
                live = getattr(settings, spec.attr, None)
                live_plain = live.get_secret_value() if live is not None else ""
                pending = intended != live_plain
            except Exception:
                pending = False

        row = DangerSettingOut(
            key=spec.key,
            label=spec.label,
            type=field_type,
            isSet=is_set,
            source=source,
            hot=spec.hot,
            required=spec.key in _DANGER_REQUIRED_KEYS,
            pending_restart=pending,
        )
        if not spec.secret:
            # Set only on a non-secret row. The route excludes unset fields, so
            # a secret row has no value key at all, not even a null.
            row.value = value
        rows.append(row)
    return rows


@router.post(
    "/config/danger/setting",
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_save_danger_setting(
    body: SaveDangerIn,
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, object]:
    """Save a danger-zone setting. Requires typed confirmation (confirm must equal key).

    Secret-typed settings are Fernet-encrypted before DB storage.
    Never returns the plaintext value. A hot=True danger spec (PCAP SSH, the
    crawl4ai token, internal_cidrs — all read fresh per tool-call) is applied
    live; the SO/ES/LiteLLM connection settings feed startup clients and still
    need a restart.
    """
    # 1. Typed confirmation guard
    if body.confirm.strip() != body.key:
        raise HTTPException(
            status_code=400,
            detail={"reason": "confirm_mismatch", "hint": "Type the setting key in confirm."},
        )

    # 2. Validate key is a known danger spec
    spec = cfg_svc.WHITELIST_BY_KEY.get(body.key)
    if spec is None or not spec.danger:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_danger_key",
                "hint": "The key is not a known setting of Settings > Connections.",
            },
        )

    # 3. Coerce the string value to the spec's declared type
    try:
        typed = cfg_svc.coerce(body.key, body.value)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail={"reason": "invalid_value", "hint": str(exc)}
        ) from exc

    # A blank value for a required connection setting is never a valid override
    # (see _DANGER_REQUIRED_KEYS). Refuse it here, before the secret handling
    # and the persist, so it is a 400 regardless of CONFIG_SECRET_KEY.
    if body.key in _DANGER_REQUIRED_KEYS and (
        (isinstance(typed, str) and not typed.strip()) or (isinstance(typed, list) and not typed)
    ):
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "empty_value",
                "hint": f"{body.key} cannot be blank. Send a value, or delete the override "
                "to revert to the environment value.",
            },
        )

    # 4. Determine actor for audit trail (id is int | None)
    user = await current_user(request)
    updated_by: int | None = user.id if user else None
    actor = actor_of(user) if user is not None else await request_actor(request)

    # 5. Persist — set_override Fernet-encrypts secret-typed values when secret_box is set.
    #    A secret-typed key with no CONFIG_SECRET_KEY makes set_override raise
    #    ValueError; surface that as a 400 (operator must set the key) rather than
    #    an uncaught 500. No plaintext is written on this path.
    secret_box = request.app.state.secret_box

    # Validate the assignment BEFORE persisting: a value that fails validation (a
    # field or cross-field constraint, e.g. PCAP_ENABLED requiring a non-empty
    # SO_SSH_HOST, a malformed internal_cidrs entry, or a URL with no host that
    # got past the scheme check in coerce) must be refused up front rather than
    # committed over the operator's prior override and then "rolled back" by
    # DELETING the row — which would discard that prior value and revert to the
    # env value on the next restart. For a restart-required spec the same dry-run
    # is what apply_to_settings will do at boot: a value it refuses now would
    # otherwise be stored as an override that fails on every restart. Dry-run
    # against a COPY of the live settings; secret specs are validated from the
    # plaintext (validate_assignment coerces str -> SecretStr) and the copy is
    # discarded, so nothing is written or applied here.
    try:
        setattr(settings.model_copy(), spec.attr, typed)
    except (ValueError, TypeError, ValidationError) as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "invalid_value",
                "hint": f"{body.key} failed validation on apply. soc-ai did not save it.",
            },
        ) from exc

    try:
        async with request.app.state.db_sessionmaker() as db:
            # Read before the write and the live apply, for the audit record.
            # A secret has no old value in the record: its override is ciphertext.
            old = (
                None
                if spec.secret
                else _intended(spec, await cfg_svc.load_overrides(db), _baseline(request, settings))
            )
            await cfg_svc.set_override(
                db,
                body.key,
                typed,
                updated_by=updated_by,
                secret_box=secret_box if spec.secret else None,
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "no_config_secret_key",
                "hint": "Set CONFIG_SECRET_KEY to edit secret values via the UI.",
            },
        ) from exc

    # Hot specs are read fresh per tool-call → apply live via setattr on the
    # Settings singleton (validate_assignment coerces str→SecretStr, csv→typed).
    # The dry-run above proved this assignment succeeds, so it applies now.
    if spec.hot:
        setattr(settings, spec.attr, typed)
        restart_required = False
    else:
        restart_required = True

    # A secret records only that it changed. _record_setting drops the values.
    await _record_setting(
        request,
        "setting_changed",
        spec,
        actor=actor,
        restart_required=restart_required,
        old=old,
        new=None if spec.secret else (_override_display(spec, typed), "db"),
    )
    return {"ok": True, "restart_required": restart_required}


@router.delete(
    "/config/danger/setting/{key}",
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_clear_danger_setting(key: str, request: Request) -> dict[str, object]:
    """Drop the stored override for a danger-zone setting.

    This is the recovery path when a saved connection setting turns out to be
    wrong: the next restart falls back to the environment value. The live value
    is deliberately left alone (the env value is not re-read here and the SO/ES/
    LiteLLM clients are built at startup anyway), so a restart is always
    required. No-op when no override exists.
    """
    spec = cfg_svc.WHITELIST_BY_KEY.get(key)
    if spec is None or not spec.danger:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_danger_key",
                "hint": "The key is not a known setting of Settings > Connections.",
            },
        )
    actor = await request_actor(request)
    async with request.app.state.db_sessionmaker() as db:
        before = await cfg_svc.load_overrides(db)
        held = key in before
        if held:
            await cfg_svc.delete_override(db, key)
    if held:
        baseline = _baseline(request, request.app.state.settings)
        await _record_setting(
            request,
            "setting_cleared",
            spec,
            actor=actor,
            restart_required=True,
            old=None if spec.secret else _intended(spec, before, baseline),
            new=None
            if spec.secret
            else (_setting_value(spec, baseline), _base_source(spec, baseline)),
        )
    # Nothing was dropped, so nothing changes at the next start: a restart
    # prompt on a no-op sends the operator to bounce a service for no reason.
    return {"ok": True, "restart_required": held}


# ── API keys (hot, write-only enrichment provider secrets) ────────────────────
# Distinct from the Danger-Zone secrets (SO/ES/LiteLLM, restart-required): these
# enrichment keys are read per tool-call, so a save hot-applies live (no restart)
# and no typed confirm is required. Values are Fernet-encrypted at rest and never
# returned to the client.


class ApiKeyOut(BaseModel):
    key: str
    label: str
    help: str
    isSet: bool
    source: str  # "db" | "env" | "unset"
    # Whether a save can store a key: the server holds CONFIG_SECRET_KEY. The
    # panel offered Set and a Save that answered 400 (dogfood round 2, V2-4).
    can_store: bool = True
    store_hint: str | None = None


# Why a save cannot store an API key, for the panel and the 400.
_API_KEY_STORE_HINT = (
    "Set CONFIG_SECRET_KEY on the server and restart soc-ai. "
    "soc-ai then stores the API keys encrypted."
)


class SaveApiKeyIn(BaseModel):
    key: str
    value: str


@router.get(
    "/config/api-keys",
    response_model=list[ApiKeyOut],
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_get_api_keys(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> list[ApiKeyOut]:
    """List the enrichment API-key fields. Values are NEVER returned — only isSet."""
    specs = cfg_svc.api_key_specs()
    async with request.app.state.db_sessionmaker() as db:
        db_keys: set[str] = set(
            (
                await db.scalars(
                    select(ConfigOverride.key).where(ConfigOverride.key.in_([s.key for s in specs]))
                )
            ).all()
        )
    can_store = getattr(request.app.state, "secret_box", None) is not None
    out: list[ApiKeyOut] = []
    for spec in specs:
        if spec.key in db_keys:
            source, is_set = "db", True
        else:
            attr_val = getattr(settings, spec.attr, None)
            is_set = _secret_is_set(attr_val)
            source = "env" if is_set else "unset"
        out.append(
            ApiKeyOut(
                key=spec.key,
                label=spec.label,
                help=spec.help,
                isSet=is_set,
                source=source,
                can_store=can_store,
                store_hint=None if can_store else _API_KEY_STORE_HINT,
            )
        )
    return out


@router.post(
    "/config/api-keys",
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_save_api_key(
    body: SaveApiKeyIn,
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, object]:
    """Save an enrichment API key (Fernet-encrypted, write-only) and hot-apply it."""
    spec = cfg_svc.WHITELIST_BY_KEY.get(body.key)
    if spec is None or not spec.secret or spec.danger:
        raise HTTPException(
            status_code=400,
            detail={"reason": "unknown_api_key", "hint": "The key is not a known API key setting."},
        )
    value = body.value.strip()
    if not value:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "empty_value",
                "hint": "Send a value, or use DELETE to clear the key.",
            },
        )
    user = await current_user(request)
    updated_by: int | None = user.id if user else None
    actor = actor_of(user) if user is not None else await request_actor(request)
    secret_box = request.app.state.secret_box
    try:
        async with request.app.state.db_sessionmaker() as db:
            await cfg_svc.set_override(
                db, body.key, value, updated_by=updated_by, secret_box=secret_box
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"reason": "no_config_secret_key", "hint": _API_KEY_STORE_HINT},
        ) from exc
    # Persist the plaintext onto the live Settings singleton (validate_assignment
    # coerces str → SecretStr). NOT apply_to_settings — that decrypts a stored
    # token. Most enrichment keys are read fresh per tool-call so this applies
    # live; the one exception is misp_api_key (hot=False), which is baked into the
    # MISP client built at startup and only takes effect on restart — the field's
    # help text (surfaced by GET /config/api-keys) carries that restart warning.
    setattr(settings, spec.attr, value)
    await _record_setting(
        request,
        "setting_changed",
        spec,
        actor=actor,
        restart_required=not spec.hot,
    )
    return {"ok": True, "isSet": True}


@router.delete(
    "/config/api-keys/{key}",
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_clear_api_key(
    key: str,
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, object]:
    """Clear an enrichment API key: drop the DB override and unset the live value."""
    spec = cfg_svc.WHITELIST_BY_KEY.get(key)
    if spec is None or not spec.secret or spec.danger:
        raise HTTPException(
            status_code=400,
            detail={"reason": "unknown_api_key", "hint": "The key is not a known API key setting."},
        )
    actor = await request_actor(request)
    async with request.app.state.db_sessionmaker() as db:
        held = await _secret_held(db, spec, settings)
        await cfg_svc.delete_override(db, key)
    # Hot-clear the live value (reverts to None until a restart re-applies env).
    setattr(settings, spec.attr, None)
    # A clear with nothing to clear changes nothing, so it writes no record.
    if held:
        await _record_setting(
            request,
            "setting_cleared",
            spec,
            actor=actor,
            restart_required=not spec.hot,
        )
    return {"ok": True, "isSet": False}


class AgentToolsOut(BaseModel):
    tools: list[agent_tools_svc.AgentToolOut]


@router.get(
    "/config/agent-tools",
    response_model=AgentToolsOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_get_agent_tools(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> AgentToolsOut:
    """List every tool available to the agent, with its description + dependencies.

    Availability reads the same cached probe the header pill reads, so a tool
    that needs a grid the pill calls down is unavailable here too.
    """
    from soc_ai.api.webui import routes_meta  # noqa: PLC0415 - avoid an import cycle

    try:
        probed = await routes_meta._cached_health_probes(request.app.state, settings)
        live: dict[str, bool] | None = routes_meta.health_ok_by_dependency(probed)
    except Exception:  # the panel still lists the tools on config alone
        _LOGGER.warning("agent tools: live health read failed", exc_info=True)
        live = None
    feed_load = getattr(getattr(request.app.state, "feed_reloader", None), "last", None)
    return AgentToolsOut(
        tools=agent_tools_svc.collect_agent_tools(settings, live, feed_load=feed_load)
    )


# ── Notifications (E2.4): the webhook secret + a "Send test" validation ────────
# The master toggle / per-trigger toggles / format / threshold are ordinary
# non-secret settings in the "Notifications" group (rendered by GET /config like
# any other section). The webhook URL is a secret handled here on its OWN
# endpoints (Fernet-encrypted, write-only) so it stays in the Notifications
# section rather than the shared API-keys panel. The Test button posts a canned,
# synthetic event — it requires a configured webhook URL but NOT the master
# toggle, so an operator can validate the destination BEFORE enabling routing.


class NotifyWebhookOut(BaseModel):
    isSet: bool
    source: str  # "db" | "env" | "unset"
    # Whether a save can store the URL. A save needs CONFIG_SECRET_KEY, and the
    # panel learned that only from the 400 after the operator typed the URL
    # (fleet 2026-10-01, RC8). The panel disables Set and shows the hint.
    can_store: bool = True
    store_hint: str | None = None


_WEBHOOK_STORE_HINT = (
    "Set CONFIG_SECRET_KEY on the server and restart soc-ai. "
    "soc-ai then stores the webhook URL encrypted."
)


class SaveNotifyWebhookIn(BaseModel):
    value: str


@router.get(
    "/config/notify/webhook",
    response_model=NotifyWebhookOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_get_notify_webhook(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> NotifyWebhookOut:
    """Report whether the notification webhook URL is set (never returns the value)."""
    spec = cfg_svc.notify_webhook_spec()
    can_store = getattr(request.app.state, "secret_box", None) is not None
    store_hint = None if can_store else _WEBHOOK_STORE_HINT
    async with request.app.state.db_sessionmaker() as db:
        in_db = (
            await db.scalars(select(ConfigOverride.key).where(ConfigOverride.key == spec.key))
        ).first() is not None
    if in_db:
        return NotifyWebhookOut(isSet=True, source="db", can_store=can_store, store_hint=store_hint)
    attr_val = getattr(settings, spec.attr, None)
    is_set = _secret_is_set(attr_val)
    return NotifyWebhookOut(
        isSet=is_set,
        source="env" if is_set else "unset",
        can_store=can_store,
        store_hint=store_hint,
    )


@router.post(
    "/config/notify/webhook",
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_save_notify_webhook(
    body: SaveNotifyWebhookIn,
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, object]:
    """Save the webhook URL (Fernet-encrypted, write-only) and hot-apply it.

    Mirrors the API-key save path: an http(s) URL is required; it is encrypted at
    rest and never returned. Requires CONFIG_SECRET_KEY (else a 400 telling the
    operator to set it, not a 500).
    """
    spec = cfg_svc.notify_webhook_spec()
    value = body.value.strip()
    if not value:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "empty_value",
                "hint": "Send a URL, or use DELETE to clear the webhook.",
            },
        )
    # Reject a non-http(s) scheme up front (SSRF hygiene, same as the URL settings).
    from urllib.parse import urlparse  # noqa: PLC0415

    scheme = urlparse(value).scheme.lower()
    if scheme not in ("http", "https"):
        raise HTTPException(
            status_code=400,
            detail={"reason": "invalid_value", "hint": "The webhook URL must use http or https."},
        )
    user = await current_user(request)
    updated_by: int | None = user.id if user else None
    actor = actor_of(user) if user is not None else await request_actor(request)
    secret_box = request.app.state.secret_box
    try:
        async with request.app.state.db_sessionmaker() as db:
            await cfg_svc.set_override(
                db, spec.key, value, updated_by=updated_by, secret_box=secret_box
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"reason": "no_config_secret_key", "hint": _WEBHOOK_STORE_HINT},
        ) from exc
    # Hot-apply: notify.fire reads the URL fresh per send. setattr the plaintext
    # onto the live Settings singleton (validate_assignment coerces str→SecretStr).
    setattr(settings, spec.attr, value)
    await _record_setting(
        request,
        "setting_changed",
        spec,
        actor=actor,
        restart_required=False,
    )
    return {"ok": True, "isSet": True}


@router.delete(
    "/config/notify/webhook",
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_clear_notify_webhook(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, object]:
    """Clear the webhook URL: drop the DB override and unset the live value."""
    spec = cfg_svc.notify_webhook_spec()
    actor = await request_actor(request)
    async with request.app.state.db_sessionmaker() as db:
        held = await _secret_held(db, spec, settings)
        await cfg_svc.delete_override(db, spec.key)
    setattr(settings, spec.attr, None)
    # A clear with nothing to clear changes nothing, so it writes no record.
    if held:
        await _record_setting(
            request,
            "setting_cleared",
            spec,
            actor=actor,
            restart_required=False,
        )
    return {"ok": True, "isSet": False}


@router.post(
    "/config/notify/test",
    response_model=ConnTestOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_notify_test(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> ConnTestOut:
    """Send a canned, synthetic test notification to the configured webhook.

    Requires a webhook URL to be configured; does NOT require ``notify_enabled``
    (this is an explicit operator validation — send the test, THEN enable routing).
    The canned event contains NO internal identifier (a fixed "soc-ai notification
    test" body), so validating the destination never leaks a real alert/hunt/host.
    Returns ``{ok, detail}`` (scrubbed — never the webhook URL).
    """
    from soc_ai import notify  # noqa: PLC0415

    if not notify.webhook_configured(settings):
        return ConnTestOut(
            ok=False,
            detail="No webhook URL is configured. Set the Notifications webhook URL first.",
        )

    audit = getattr(request.app.state, "audit", None)
    ok, detail = await notify.send_test(settings, audit)
    return ConnTestOut(ok=ok, detail=detail)


_DANGER_TEST_TARGETS: frozenset[str] = frozenset({"es", "llm"})
# The connection settings each test can try before a save (H1-I2).
_DANGER_TEST_KEYS: dict[str, frozenset[str]] = {
    "llm": frozenset({"litellm_base_url", "litellm_api_key", "litellm_verify_ssl"}),
    "es": frozenset({"es_hosts", "es_username", "es_password", "es_verify_ssl"}),
}


class ConnTestIn(BaseModel):
    """An edited connection value to test before a save."""

    key: str
    value: str = Field(max_length=4096)


@router.post(
    "/config/danger/test/{target}",
    response_model=ConnTestOut,
    dependencies=[Depends(require_admin_api)],
    tags=["config"],
)
async def api_danger_test_connection(
    target: str,
    request: Request,
    body: ConnTestIn | None = None,
    settings: Settings = Depends(get_settings_dep),
) -> ConnTestOut:
    """Run a connectivity probe for target ∈ {es, llm}.
    Returns {ok, detail}. Detail is secret-free — probes.py scrubs credentials internally.

    The ES leg is bounded by ``webui_grid_timeout_s``. ``probe_es`` never raises,
    so against a grid that accepts the connection and never answers it simply did
    not come back: the probe sat on the ES client's retry budget (~90 s at shipped
    defaults) and the BROWSER produced the verdict when it gave up at 20 s. The one
    control on this page whose entire job is diagnosing the grid was the one control
    that could not state a diagnosis. On expiry it states one — definitive, from the
    server, naming the budget it waited out. The LLM leg needs no wrapper: it is an
    HTTP call to the gateway under its own per-request timeout, not an ES read.
    """
    if target not in _DANGER_TEST_TARGETS:
        valid = sorted(_DANGER_TEST_TARGETS)
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_target",
                "hint": f"target accepts one of these values: {', '.join(valid)}.",
            },
        )

    trial: Settings | None = None
    if body is not None:
        # Test the edited value before a save. The test used the saved value
        # only, so a fix cost a save, a restart and a test, and a wrong value a
        # second restart (dogfood 2026-10-19, H1-I2). The trial copy is
        # discarded: nothing is saved or applied here.
        if body.key not in _DANGER_TEST_KEYS[target]:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "key_not_for_target",
                    "hint": f"The {target} test cannot try {body.key}.",
                },
            )
        spec = cfg_svc.WHITELIST_BY_KEY[body.key]
        try:
            typed = cfg_svc.coerce(body.key, body.value)
            trial = settings.model_copy()
            setattr(trial, spec.attr, typed)
        except ValidationError:
            return ConnTestOut(ok=False, detail=f"The value is not valid for {spec.label}.")
        except ValueError as exc:
            return ConnTestOut(ok=False, detail=str(exc))

    if target == "es":
        # The shared probe budget: the header pill and the doctor wait the same
        # time, so Test ES cannot pass in a minute when the pill says down.
        budget = probes.probe_budget_s(settings)
        if trial is not None:
            return await _probe_trial_es(trial, budget)
        try:
            async with asyncio.timeout(budget):
                result = await probes.probe_es(request.app.state.elastic)
        except TimeoutError:
            return ConnTestOut(
                ok=False,
                detail=(
                    f"Elasticsearch did not answer within {budget:g} s. soc-ai treats the "
                    "grid as down. Check the Elasticsearch load and the shard health."
                ),
            )
    else:
        result = await probes.probe_llm(trial if trial is not None else settings)

    return ConnTestOut(ok=result["ok"], detail=result["detail"])


async def _probe_trial_es(trial: Settings, budget: float) -> ConnTestOut:
    """Probe Elasticsearch with a client built from the trial settings, then close it."""
    from soc_ai.so_client.elastic import ElasticClient  # noqa: PLC0415 - lazy

    try:
        client = ElasticClient(trial)
    except Exception as exc:
        return ConnTestOut(ok=False, detail=probes._safe_reason(exc))
    try:
        async with asyncio.timeout(budget):
            result = await probes.probe_es(client, trial)
    except TimeoutError:
        return ConnTestOut(
            ok=False,
            detail=f"Elasticsearch did not answer within {budget:g} s with the edited value.",
        )
    finally:
        with contextlib.suppress(Exception):
            await client.aclose()
    return ConnTestOut(ok=result["ok"], detail=result["detail"])


# ── Model fitness battery (design spec 2026-08-05) ───────────────────────────
#
# The on-demand second tier of the fitness feature: probe the analyst model
# under every structured-output configuration and recommend the winner. Slow
# (minutes on a CPU tier), so it runs as a background task with a polling GET —
# the auto-triage status pattern — never as a long HTTP request.


@dataclass
class _BatteryStatus:
    """Single-flight battery state on ``app.state`` (mirrors AutoTriageStatus)."""

    running: bool = False
    model: str = ""
    current_config: str | None = None
    completed: int = 0
    total: int = 4
    error: str | None = None
    _task: Any = None


def _battery_status(state: Any) -> _BatteryStatus:
    status = getattr(state, "model_battery_status", None)
    if status is None:
        status = _BatteryStatus()
        state.model_battery_status = status
    return status


class BatteryStartIn(BaseModel):
    # The LiteLLM route to probe; empty/absent = the configured analyst model.
    # Probing the STAGED dropdown selection before save is the point.
    model: str = ""


async def _run_battery_task(
    state: Any, settings: Settings, model: str, status: _BatteryStatus
) -> None:
    """Background battery run: probe → persist → audit. Never raises."""
    from soc_ai import model_probe  # noqa: PLC0415 - patch point for tests
    from soc_ai.store import model_battery as mb_svc  # noqa: PLC0415

    def _progress(label: str, i: int, total: int) -> None:
        status.current_config = label
        status.completed = i - 1
        status.total = total

    try:
        result = await model_probe.run_battery(settings, model=model or None, on_progress=_progress)
        async with state.db_sessionmaker() as db:
            await mb_svc.upsert(db, model=result["model"], result=result)
        status.completed = status.total
        # Audit the measurement like model_fitness does — best-effort: a failed
        # audit index must never fail the battery that already completed.
        try:
            audit = getattr(state, "audit", None)
            if audit is not None:
                rec = result.get("recommendation")
                await audit.log_kind(
                    session_id=f"model-battery:{result['model']}",
                    kind="model_battery",
                    payload={
                        "model": result["model"],
                        "recommendation": rec,
                        "configs": [
                            {
                                "output_mode": c.get("output_mode"),
                                "tool_choice_required": c.get("tool_choice_required"),
                                "ok": c.get("ok"),
                                "n": c.get("n"),
                                "elapsed_s": c.get("elapsed_s"),
                            }
                            for c in result.get("configs", [])
                        ],
                    },
                )
        except Exception:
            _LOGGER.exception("model-battery audit write failed (result persisted)")
    except Exception as exc:
        _LOGGER.exception("model battery failed for model=%s", model)
        status.error = " ".join(str(exc).split())
    finally:
        status.running = False
        status.current_config = None


@router.post(
    "/config/model-battery",
    status_code=202,
    dependencies=[Depends(require_admin_api)],
)
async def api_start_model_battery(
    body: BatteryStartIn,
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Start a fitness battery in the background (409 if one is running).

    Single-flight across models on purpose: probes run sequentially so timing
    stays attributable, and two concurrent batteries against one gateway would
    queue against each other and corrupt both measurements.
    """
    status = _battery_status(request.app.state)
    if status.running:
        raise HTTPException(
            status_code=409, detail="A model battery is already running. Wait for it to finish."
        )
    # Preflight: eight model calls against a dead gateway cost 50 s and said
    # nothing (dogfood 2026-10-19, H1-D7). Refuse with the reason.
    unreachable = await probes.gateway_unreachable(settings)
    if unreachable is not None:
        raise HTTPException(
            status_code=503,
            detail={"reason": "gateway_unreachable", "hint": unreachable},
        )
    if status.running:  # another start won the race during the preflight
        raise HTTPException(
            status_code=409, detail="A model battery is already running. Wait for it to finish."
        )
    status.running = True
    status.model = body.model or settings.analyst_model
    status.completed = 0
    status.error = None
    status._task = asyncio.create_task(
        _run_battery_task(request.app.state, settings, body.model, status)
    )
    return {"started": True, "model": status.model}


@router.get(
    "/config/model-battery",
    dependencies=[Depends(require_admin_api)],
)
async def api_model_battery_status(
    request: Request,
    model: str = "",
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Live battery progress, or the persisted last result for *model*.

    While a battery runs, every poll returns its progress (regardless of the
    ``model`` param — single-flight means there is exactly one to report).
    Idle, the stored result for the requested model is served with its
    timestamp so the UI can render measurement age.
    """
    status = _battery_status(request.app.state)
    if status.running:
        return {
            "running": True,
            "model": status.model,
            "current_config": status.current_config,
            "completed": status.completed,
            "total": status.total,
            "result": None,
            "stored_at": None,
        }
    from soc_ai.store import model_battery as mb_svc  # noqa: PLC0415

    target = model or settings.analyst_model
    async with request.app.state.db_sessionmaker() as db:
        stored = await mb_svc.get(db, model=target)
    # A fitness-only row carries an empty-dict result marker: a quick fitness
    # check ran (the one that fires on Config mount) but no full battery. A real
    # battery report always has a ``configs`` key; the marker has none. Serve the
    # marker as absent — a truthy ``{}`` on the wire has no configs array, and the
    # UI's table render did ``result.configs.map`` on it, taking down the whole
    # Config page (P0). Null in, honest wire shape out.
    result = stored["result"] if stored else None
    has_battery = isinstance(result, dict) and "configs" in result
    return {
        "running": False,
        "model": target,
        "current_config": None,
        "completed": 0,
        "total": 4,
        "error": status.error,
        "result": result if has_battery else None,
        "stored_at": stored["created_at"] if (stored and has_battery) else None,
    }
