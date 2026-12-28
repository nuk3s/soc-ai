"""Harness for setup.sh: runs the real script under bash with a stubbed PATH.

Each test's docstring names the regression it pins, not just the behavior it
asserts (house style adopted during the doctor preflight work).

Lesson learned twice now — once on .env content, once on stdout: a substring
assertion over a WHOLE blob is only as strong as how unique that substring is.
A generic word ("disclosure") can be satisfied by an unrelated teaser line even
after the block it was meant to pin is deleted outright. Positive assertions
must target text unique to the code path under test; every .env assertion goes
through env_values() (the effective-value parser below) rather than a raw
substring over env_text, for the same reason.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

import pytest
from pydantic import AnyHttpUrl, TypeAdapter, ValidationError
from soc_ai.config import Settings

REPO = Path(__file__).resolve().parent.parent

# ANALYST_MODEL is set to a value that does NOT match .env.example's shipped
# default (soc-ai-analyst) — see env_values() below for why a matching value
# would let a broken override go undetected.
BASE_CONF = """
SO_HOST=https://so.test.lan
SO_VERIFY_SSL=false
SO_USERNAME=analyst
SO_PASSWORD=hunter2
ES_HOSTS=https://so.test.lan:9200
LITELLM_BASE_URL=http://llm.test.lan:4000
ANALYST_MODEL=soc-ai-analyst-test
EVENTS_INDEX_PATTERN=logs-*
API_AUTH_REQUIRED=true
"""

STUBS = {
    "curl": "#!/bin/sh\necho 000\nexit 0\n",
    "docker": "#!/bin/sh\nexit 0\n",
    "openssl": "#!/bin/sh\necho stubsecret\nexit 0\n",
}

# Stubs for the whole flow (no --env-only). curl answers "000" to everything,
# which is a non-empty body, so the health poll reports healthy on its first
# try and never sleeps; it logs its argv when CURL_LOG is set so a test can see
# which URL each call went to. `openssl req` must leave the -keyout/-out files
# behind (the chmod that follows fails under set -e otherwise) and `openssl
# rand` still feeds genpw().
FULL_STUBS = {
    "curl": """#!/bin/sh
[ -n "${CURL_LOG:-}" ] && printf '%s\\n' "$*" >> "$CURL_LOG"
echo 000
exit 0
""",
    "docker": """#!/bin/sh
[ -n "${DOCKER_LOG:-}" ] && printf '%s\\n' "$*" >> "$DOCKER_LOG"
exit 0
""",
    "openssl": """#!/bin/sh
prev=""
for a in "$@"; do
  case "$prev" in
    -keyout) : > "$a"; chmod 600 "$a" ;;
    -out) : > "$a" ;;
  esac
  prev=$a
done
echo stubsecret
exit 0
""",
}

# The proxy script, stubbed: setup.sh hands the start of the stack to it when
# an HTTPS domain is set. It logs its argv and prints one line the summary
# test can look for.
TLS_PROXY_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "$TLS_PROXY_LOG"
echo "stub: soc-ai is behind Caddy."
exit 0
"""

_KV_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


class SetupRun(NamedTuple):
    proc: subprocess.CompletedProcess[str]
    env_text: str
    workdir: Path


def env_values(text: str) -> dict[str, str]:
    """Effective .env: the appended setup.sh overrides win over the .env.example base
    (the generated file INTENTIONALLY contains duplicate keys; last wins for dotenv).

    One matching pair of surrounding quotes is stripped, the way compose's env_file
    parser and python-dotenv read a quoted value — the managed block writes its
    free-text values single-quoted so `$` and ` #` inside a secret survive.
    """
    out: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            out[k.strip()] = v
    return out


def _hermetic_env(tmp_path: Path) -> dict[str, str]:
    """Minimal PATH-only env pointed at the stub bin dir — not a full os.environ
    inheritance. setup.sh's load_conf() only sets a var if it ISN'T already in the
    environment (ambient env beats setup.conf), so inheriting the dev's shell would
    let an exported ANALYST_MODEL/SO_HOST/etc. leak in and silently mask what the
    conf file actually produced.
    """
    return {"PATH": f"{tmp_path / 'stubbin'}:{os.environ['PATH']}", "HOME": str(tmp_path)}


def run_setup(tmp_path: Path, conf: str, *, stubs: dict[str, str] | None = None) -> SetupRun:
    """Copy the script + its inputs into a scratch dir and run it non-interactively.

    `stubs` replaces single entries of STUBS.
    """
    workdir = tmp_path / "repo"
    workdir.mkdir()
    for name in ("setup.sh", ".env.example", "pyproject.toml"):
        (workdir / name).write_text((REPO / name).read_text())
    (workdir / "setup.sh").chmod(0o755)
    (workdir / "setup.conf").write_text(conf)
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    for tool, body in {**STUBS, **(stubs or {})}.items():
        p = stubbin / tool
        p.write_text(body)
        p.chmod(0o755)
    proc = subprocess.run(
        ["bash", "setup.sh", "--auto", "--env-only"],
        cwd=workdir,
        env=_hermetic_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    env_text = (workdir / ".env").read_text() if (workdir / ".env").exists() else ""
    return SetupRun(proc, env_text, workdir)


def run_setup_full(
    tmp_path: Path,
    conf: str,
    *,
    existing_env: str | None = None,
    existing_key_mode: int | None = None,
    tls_proxy_stub: bool = False,
    extra_args: tuple[str, ...] = (),
    stubs: dict[str, str] | None = None,
) -> SetupRun:
    """Like run_setup() but drives the whole flow (no --env-only): cert
    generation, the stubbed build/start, the health poll, the doctor exec, the
    starter pack and the printed summary. `existing_env` pre-seeds workdir/.env,
    which --auto then keeps (RECFG defaults to n); `existing_key_mode` pre-seeds
    certs/ with a key at that mode so the reuse branch runs instead of
    generation. curl's argv log lands in tmp_path / "curl.log", docker's in
    tmp_path / "docker.log". `tls_proxy_stub` puts a stubbed
    scripts/tls-proxy.sh in the workdir; its argv log is tmp_path / "tls-proxy.log".
    `extra_args` follow --auto, for example ("--prebuilt",). `stubs` replaces
    single entries of FULL_STUBS.
    """
    workdir = tmp_path / "repo"
    workdir.mkdir()
    for name in ("setup.sh", ".env.example", "pyproject.toml"):
        (workdir / name).write_text((REPO / name).read_text())
    (workdir / "setup.sh").chmod(0o755)
    if tls_proxy_stub:
        (workdir / "scripts").mkdir()
        stub = workdir / "scripts" / "tls-proxy.sh"
        stub.write_text(TLS_PROXY_STUB)
        stub.chmod(0o755)
    (workdir / "setup.conf").write_text(conf)
    if existing_env is not None:
        (workdir / ".env").write_text(existing_env)
    if existing_key_mode is not None:
        certs = workdir / "certs"
        certs.mkdir()
        (certs / "cert.pem").write_text("cert")
        (certs / "key.pem").write_text("key")
        (certs / "key.pem").chmod(existing_key_mode)
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    for tool, body in {**FULL_STUBS, **(stubs or {})}.items():
        p = stubbin / tool
        p.write_text(body)
        p.chmod(0o755)
    env = {
        **_hermetic_env(tmp_path),
        "CURL_LOG": str(tmp_path / "curl.log"),
        "DOCKER_LOG": str(tmp_path / "docker.log"),
        "TLS_PROXY_LOG": str(tmp_path / "tls-proxy.log"),
    }
    proc = subprocess.run(
        ["bash", "setup.sh", "--auto", *extra_args],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    env_text = (workdir / ".env").read_text() if (workdir / ".env").exists() else ""
    return SetupRun(proc, env_text, workdir)


def test_env_only_writes_env_and_stops_before_docker(tmp_path: Path) -> None:
    """Pins: --env-only must produce a complete .env yet never reach the Docker/build path

    (the regression would be the flag silently falling through to `docker compose up`).
    Also pins the effective values (not raw substrings — .env.example's own defaults
    can otherwise satisfy a naive substring check even when the override is broken).
    """
    run = run_setup(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert values["SO_HOST"] == "https://so.test.lan"
    assert values["ANALYST_MODEL"] == "soc-ai-analyst-test"
    assert "env-only" in run.proc.stdout
    assert "Building and starting" not in run.proc.stdout
    # Cheap guard against a future quoting/heredoc mistake in the .env writer block:
    # every live line must still be a plain KEY=value pair.
    for raw_line in run.env_text.splitlines():
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#"):
            assert _KV_LINE.match(stripped), f"not KEY=value shaped: {stripped!r}"


def test_env_only_rejects_unknown_option(tmp_path: Path) -> None:
    """Pins: arg parsing still rejects unrecognized flags (the `*)` catch-all in the
    while loop) once --env-only is added — a copy/paste of the new case arm landing
    in the wrong spot could otherwise swallow bad flags silently instead of exit 2.
    """
    workdir = tmp_path / "repo"
    workdir.mkdir()
    (workdir / "setup.sh").write_text((REPO / "setup.sh").read_text())
    (workdir / "setup.sh").chmod(0o755)
    proc = subprocess.run(
        ["bash", "setup.sh", "--not-a-real-flag"],
        cwd=workdir,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 2
    assert "unknown option" in proc.stderr


def test_env_only_second_run_keeps_existing_env_on_recfg_no(tmp_path: Path) -> None:
    """Pins: on a re-run against a host that already has a .env, answering "no" to
    reconfigure (the --auto default) must still hit the new env-only exit cleanly
    instead of falling through into cert/build/start — the RECFG=n branch skips the
    whole `if [[ $RECFG == y ]]; then … fi` block, so the env-only gate right after
    it must not assume RECFG was ever set to y.
    """
    first = run_setup(tmp_path, BASE_CONF)
    assert first.proc.returncode == 0, first.proc.stderr + first.proc.stdout
    assert env_values(first.env_text)["SO_HOST"] == "https://so.test.lan"

    # Second run, same workdir: setup.conf still present, .env now exists too, so
    # RECFG defaults to n in --auto mode — setup.sh has
    # `yesno RECFG ".env already exists — reconfigure it?" n`.
    proc2 = subprocess.run(
        ["bash", "setup.sh", "--auto", "--env-only"],
        cwd=first.workdir,
        env=_hermetic_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr + proc2.stdout
    assert "Keeping the existing .env." in proc2.stdout
    assert "env-only" in proc2.stdout
    assert "Building and starting" not in proc2.stdout
    # Unchanged from the first run — reconfigure was declined.
    assert (first.workdir / ".env").read_text() == first.env_text


# This release of setup.sh offers no cloud route. Three outside reviews found
# names and credentials that the redaction leaves in clear, and the owner brief
# said to remove the route when it cannot be made safe (docs/SAFETY_MODEL.md,
# Cloud route of the installer). The redaction code and its settings stay.
_NO_CLOUD_ROUTE = "This release of setup.sh offers no cloud route."


def test_setup_offers_no_cloud_route() -> None:
    """Static pin: no question, no menu line and no shortlist of the cloud route."""
    script = (REPO / "setup.sh").read_text()
    for gone in (
        "Cloud API key",
        "CLOUD_MODELS",
        "openrouter",
        "Provider API key",
        "Provider base URL",
        "ask LLM_ROUTE",
        "Cloud egress disclosure",
        "ANALYST_CLOUD_REDACTION=true\n",
    ):
        assert gone not in script, gone
    # setup.sh never turns the redaction on by itself.
    assert not re.search(r"(?m)^\s*ANALYST_CLOUD_REDACTION=true\s*$", script)


def test_a_setup_run_asks_no_route_and_writes_no_redaction(tmp_path: Path) -> None:
    run = run_setup(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Route" not in run.proc.stdout
    assert "Cloud" not in run.proc.stdout
    assert "gateway that you run" in run.proc.stdout
    assert "ANALYST_CLOUD_REDACTION" not in env_values(run.env_text)


def test_route_2_in_a_setup_file_stops_before_writing_env(tmp_path: Path) -> None:
    """A setup.conf of an earlier release can hold LLM_ROUTE=2. The run stops: the
    local route would send each prompt to the provider with no redaction."""
    conf = (
        BASE_CONF.replace(
            "LITELLM_BASE_URL=http://llm.test.lan:4000",
            "LITELLM_BASE_URL=https://provider.example/api",
        )
        + "LLM_ROUTE=2\n"
    )
    run = run_setup(tmp_path, conf)
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode != 0
    assert _NO_CLOUD_ROUTE in out
    assert "docs/SAFETY_MODEL.md" in out
    # Final review F3: the message names the redaction setting. "Remove the
    # line" led to an install that sent the alert data to the provider in clear.
    assert "ANALYST_CLOUD_REDACTION=true" in out
    assert "remove the line" not in out.lower()
    assert not (run.workdir / ".env").exists()


def test_the_steps_of_the_route_2_message_lead_to_an_install(tmp_path: Path) -> None:
    """The message left the LLM_ROUTE line out. An operator who added the redaction
    and kept LLM_ROUTE=2 got the same stop and the same text. The two steps that the
    message names now give an install with the redaction in .env."""
    conf = _conf_with_gateway("https://provider.example/api")
    (tmp_path / "first").mkdir()
    stopped = run_setup(tmp_path / "first", conf + "LLM_ROUTE=2\n")
    out = stopped.proc.stderr + stopped.proc.stdout
    assert stopped.proc.returncode != 0, out
    named = dict(re.findall(r"set ([A-Z_]+)=(\w+)", out))
    assert named == {"ANALYST_CLOUD_REDACTION": "true", "LLM_ROUTE": "1"}, out
    (tmp_path / "second").mkdir()
    followed = run_setup(
        tmp_path / "second", conf + "".join(f"{k}={v}\n" for k, v in named.items())
    )
    assert followed.proc.returncode == 0, followed.proc.stderr + followed.proc.stdout
    assert env_values(followed.env_text).get("ANALYST_CLOUD_REDACTION") == "true"


def test_a_setup_value_true_for_the_redaction_still_lands_in_env(tmp_path: Path) -> None:
    """The setting stays. An operator who sets it in setup.conf gets it in .env."""
    run = run_setup(tmp_path, BASE_CONF + "ANALYST_CLOUD_REDACTION=true\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("ANALYST_CLOUD_REDACTION") == "true"
    # NEGATIVE CONTROL: false writes no line.
    (tmp_path / "off").mkdir()
    run2 = run_setup(tmp_path / "off", BASE_CONF + "ANALYST_CLOUD_REDACTION=false\n")
    assert "ANALYST_CLOUD_REDACTION" not in env_values(run2.env_text)


def test_local_route_never_writes_redaction_flag(tmp_path: Path) -> None:
    """Pins: explicit route 1 (the fork's `else` arm sets `ANALYST_CLOUD_REDACTION=""`)
    must never write ANALYST_CLOUD_REDACTION to .env — the writer's
    `[[ -n ${ANALYST_CLOUD_REDACTION:-} ]] && echo ...` guard must actually suppress
    the line, not emit an empty-valued one — and must not print the cloud egress
    disclosure block ("NOT SENT:" is unique to it), which only applies to route 2.
    """
    run = run_setup(tmp_path, BASE_CONF + "LLM_ROUTE=1\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "ANALYST_CLOUD_REDACTION" not in env_values(run.env_text)
    assert "NOT SENT:" not in run.proc.stdout


def test_route_default_is_local(tmp_path: Path) -> None:
    """Pins: `ask LLM_ROUTE "  Route" "${LLM_ROUTE:-1}"` defaults to "1" (local) when
    a conf file carries no LLM_ROUTE at all — BASE_CONF has none. The regression this
    guards against is the default silently flipping to the cloud route, which would
    start sending redacted-but-real triage traffic to a cloud provider nobody chose.
    Same assertions as the explicit-route-1 case: no redaction flag, no disclosure.
    """
    run = run_setup(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "ANALYST_CLOUD_REDACTION" not in env_values(run.env_text)
    assert "NOT SENT:" not in run.proc.stdout


def test_invalid_llm_route_dies_before_writing_env(tmp_path: Path) -> None:
    """Pins: junk in LLM_ROUTE (anything but "1"; "2" stops with its own message,
    see test_route_2_in_a_setup_file_stops_before_writing_env) must hard-fail via
    the `case ${LLM_ROUTE:-1} in` guard, not silently fall through.
    Before this guard, `LLM_ROUTE=cloud` skipped the `[[ $LLM_ROUTE == 2 ]]` branch
    (string "cloud" != "2") and landed in the `else` (local) arm's logic while a conf
    file could still carry a cloud-shaped LITELLM_BASE_URL through untouched — a
    cloud-bound endpoint with ANALYST_CLOUD_REDACTION left unset, at exit 0.

    The case/esac sits immediately after `ask LLM_ROUTE`, well before
    `[[ -f .env ]] || cp .env.example .env` — so a rejected run never creates .env
    at all in a fresh workdir (run_setup's scratch workdir starts with only
    .env.example, never .env, until the script itself copies one). That makes
    "no .env write" checkable two ways here: the file plain doesn't exist, and
    env_values() of the empty text is trivially empty.
    """
    run = run_setup(tmp_path, BASE_CONF + "LLM_ROUTE=cloud\n")
    assert run.proc.returncode != 0
    assert "LLM_ROUTE must be 1, the local route." in (run.proc.stderr + run.proc.stdout)
    assert not (run.workdir / ".env").exists()
    assert "ANALYST_CLOUD_REDACTION" not in env_values(run.env_text)


def test_llm_route_in_saved_conf_key_list(tmp_path: Path) -> None:
    """Pins: LLM_ROUTE stays in the SAVE block's `for k in ...; do` key list (setup.sh,
    `for k in SO_HOST ... LLM_ROUTE LITELLM_BASE_URL ...`) — a future reflow of that
    list could drop it silently, since nothing in this suite exercises the
    interactive, no-`--config` SAVE prompt the list feeds (the harness only ever runs
    `--auto`, which skips the `if [[ $AUTO -eq 0 && -z $CONF ]]` SAVE gate entirely).

    This is a static text pin over setup.sh's source, not a runtime check of a
    written setup.conf's contents — the runtime half (LLM_ROUTE actually lands
    correctly in a saved conf file) was verified by hand, not by this suite.
    """
    text = (REPO / "setup.sh").read_text()
    match = re.search(r"for k in (.*?); do", text, re.DOTALL)
    assert match, "couldn't find the saved-conf `for k in ...; do` key list in setup.sh"
    assert "LLM_ROUTE" in match.group(1)


def test_auto_triage_opt_in_written(tmp_path: Path) -> None:
    """Pins: accepting the day-1 prompt (`yesno AUTO_TRIAGE "  Auto-triage the alert
    backlog on a schedule?..." "${AUTO_TRIAGE:-y}"`) must reach `.env` as
    `AUTO_TRIAGE_SCHEDULE_ENABLED=true` via the write block's
    `[[ ${AUTO_TRIAGE:-n} == y ]] && echo "AUTO_TRIAGE_SCHEDULE_ENABLED=true"` —
    the flag `soc_ai/config.py`'s `auto_triage_schedule_enabled` reads to turn the
    background sweep on.
    """
    run = run_setup(tmp_path, BASE_CONF + "AUTO_TRIAGE=y\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("AUTO_TRIAGE_SCHEDULE_ENABLED") == "true"


def test_auto_triage_decline_leaves_default_off(tmp_path: Path) -> None:
    """Pins: declining (`AUTO_TRIAGE=n`) must leave `AUTO_TRIAGE_SCHEDULE_ENABLED`
    out of `.env` entirely — the write block's `== y` guard fires only on an exact
    "y" — so `soc_ai/config.py`'s `auto_triage_schedule_enabled: bool = False`
    default rules and the scheduler stays off.
    """
    run = run_setup(tmp_path, BASE_CONF + "AUTO_TRIAGE=n\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "AUTO_TRIAGE_SCHEDULE_ENABLED" not in env_values(run.env_text)


def test_auto_triage_defaults_to_on(tmp_path: Path) -> None:
    """Pins the day-1 default: with no AUTO_TRIAGE at all in the conf, `yesno
    AUTO_TRIAGE ... "${AUTO_TRIAGE:-y}"` falls back to "y", so a fresh install
    still writes `AUTO_TRIAGE_SCHEDULE_ENABLED=true`. The regression this guards
    against is the default silently flipping to off, which would leave every
    fresh install's alert backlog undrained until an analyst finds the toggle.
    """
    run = run_setup(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("AUTO_TRIAGE_SCHEDULE_ENABLED") == "true"


def test_auto_triage_junk_degrades_to_off(tmp_path: Path) -> None:
    """Pins: junk in AUTO_TRIAGE (anything but a literal "y") must degrade to "off",
    never silently enable the scheduler. Unlike LLM_ROUTE — validated by a hard
    `case $LLM_ROUTE in 1|2) ;; *) die ... ;; esac` gate right after `ask LLM_ROUTE`
    — AUTO_TRIAGE has no such validation; it relies on `yesno`'s own coercion plus
    the write block's exact-match guard instead.

    `yesno`'s default is now coerced exactly ONCE, up front, through
    `[[ $__d =~ ^([Yy]|[Tt][Rr][Uu][Ee]$|1$|[Oo][Nn]$) ]]` (hardened as part of
    Task 6 — it previously assigned the raw default string verbatim in --auto
    mode, so AUTO_TRIAGE would end up literally "absolutely" instead of being
    coerced to "n" — then widened in Task 7 past a bare `^[Yy]` to also accept
    true/1/on spellings; see test_auto_triage_yes_word_enables_schedule et al.
    below). "absolutely" matches none of those alternatives (its first
    character isn't y/Y, t/T, "1", or o/O), so it still degrades to "n" either
    way. Either way, the write block's exact `[[ ${AUTO_TRIAGE:-n} == y ]]`
    comparison was already safe against junk (only a literal "y" matches), so
    this test's observable outcome — nothing written — holds across both
    hardening passes. The fix closes the gap for any FUTURE consumer of the raw
    AUTO_TRIAGE/STARTER_PACK variables that doesn't use an exact `== y`
    comparison (e.g. Task 7's STARTER_PACK consumption).
    """
    run = run_setup(tmp_path, BASE_CONF + "AUTO_TRIAGE=absolutely\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "AUTO_TRIAGE_SCHEDULE_ENABLED" not in env_values(run.env_text)


def test_auto_triage_yes_word_enables_schedule(tmp_path: Path) -> None:
    """Pins: yesno()'s widened default-coercion (Task 7) accepts "yes" as
    truthy for a conf-driven default, not just a bare "y". Before the widening,
    --auto's default coercion and the interactive branch's typed-answer check
    used the identical `^[Yy]` test — "yes" already passed THAT (it starts with
    "y"), so this specific case was not itself broken. What Task 7 actually
    changes is documented by the sibling true/off tests below; this test pins
    that the widening didn't regress the pre-existing "yes" behavior.
    """
    run = run_setup(tmp_path, BASE_CONF + "AUTO_TRIAGE=yes\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("AUTO_TRIAGE_SCHEDULE_ENABLED") == "true"


def test_auto_triage_true_word_enables_schedule(tmp_path: Path) -> None:
    """Pins: "true" (and, via the same per-letter `[Tt][Rr][Uu][Ee]` character
    classes, "True"/"TRUE") is accepted as a truthy AUTO_TRIAGE default —
    NEW in Task 7. Before the widening this would have failed `^[Yy]` (its
    first character is "t", not "y") and silently degraded to "n", the same
    junk-collapse behavior as "absolutely" above — a plausible trap for anyone
    hand-editing setup.conf who thinks of the flag as a boolean.
    """
    run = run_setup(tmp_path, BASE_CONF + "AUTO_TRIAGE=true\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("AUTO_TRIAGE_SCHEDULE_ENABLED") == "true"


def test_auto_triage_off_word_stays_disabled(tmp_path: Path) -> None:
    """Pins: "off" stays falsy after the widened-truthy-forms change — the
    widening only ADDED true/1/on as truthy spellings; it must not have also
    widened the falsy side via an under-anchored pattern (e.g. an `[Oo]n`
    without a trailing `$` would incorrectly match the "o"+"n"-shaped prefix
    trap words share, though "off" itself doesn't collide — the real regression
    this guards is a future edit loosening the anchors).
    """
    run = run_setup(tmp_path, BASE_CONF + "AUTO_TRIAGE=off\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "AUTO_TRIAGE_SCHEDULE_ENABLED" not in env_values(run.env_text)


def test_store_postgres_writes_the_url_the_password_and_the_profile(tmp_path: Path) -> None:
    """Pins the store question: yes on a fresh install puts the store in the
    compose "postgres" service. The URL must carry the same password the server
    starts with, or soc-ai cannot log in. The profile goes in COMPOSE_PROFILES
    outside the managed block, where scripts/tls-proxy.sh can add "proxy" to it.
    """
    run = run_setup(tmp_path, BASE_CONF + "STORE_POSTGRES=y\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    password = values["SOC_AI_POSTGRES_PASSWORD"]
    assert password == "stubsecret"
    assert values["SOC_AI_DATABASE_URL"] == (
        f"postgresql+asyncpg://soc_ai:{password}@postgres:5432/soc_ai"
    )
    assert values["COMPOSE_PROFILES"] == "postgres"
    block_end = run.env_text.index("# <<< soc-ai setup.sh <<<")
    lines = [m.start() for m in re.finditer(r"^COMPOSE_PROFILES=", run.env_text, re.M)]
    assert len(lines) == 1 and lines[0] > block_end


def test_store_defaults_to_sqlite(tmp_path: Path) -> None:
    run = run_setup(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert "SOC_AI_DATABASE_URL" not in values or values["SOC_AI_DATABASE_URL"] == ""
    assert "SOC_AI_POSTGRES_PASSWORD" not in values
    assert "COMPOSE_PROFILES" not in values


def test_store_postgres_refuses_a_password_the_url_cannot_carry(tmp_path: Path) -> None:
    run = run_setup(tmp_path, BASE_CONF + "STORE_POSTGRES=y\nSOC_AI_POSTGRES_PASSWORD=a@b:c\n")
    assert run.proc.returncode != 0
    assert "SOC_AI_POSTGRES_PASSWORD may hold" in run.proc.stderr


def test_maxmind_key_written_when_provided(tmp_path: Path) -> None:
    """Pins: a MaxMind key in the conf (`ask MAXMIND_LICENSE_KEY "  MaxMind GeoLite2
    license key..." "${MAXMIND_LICENSE_KEY:-}"`) reaches `.env` verbatim via the
    write block's `[[ -n ${MAXMIND_LICENSE_KEY:-} ]] && echo
    "MAXMIND_LICENSE_KEY=${MAXMIND_LICENSE_KEY}"`.
    """
    run = run_setup(tmp_path, BASE_CONF + "MAXMIND_LICENSE_KEY=abc123\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("MAXMIND_LICENSE_KEY") == "abc123"


def test_maxmind_blank_stays_empty(tmp_path: Path) -> None:
    """Pins: with no MAXMIND_LICENSE_KEY in the conf, the effective value stays
    empty — GeoIP/ASN enrichment silently no-ops rather than picking up a stray
    value.

    NOTE: `.env.example` ships a bare `MAXMIND_LICENSE_KEY=` line (added
    alongside this prompt), so the key is ALWAYS present in `env_values()` of a
    generated `.env` — the negative assertion here has to check the value is
    empty, not that the key is absent (`"MAXMIND_LICENSE_KEY" not in values`
    would be wrong here and would never fail, since .env.example's own blank
    line satisfies membership).
    """
    run = run_setup(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("MAXMIND_LICENSE_KEY", "") == ""


def test_env_example_documents_maxmind_and_redaction() -> None:
    """Pins: `.env.example` documents both gaps closed by this task — MaxMind (only
    documented in docs/DOCKER.md before this, absent from the file analysts
    actually copy to build `.env`) and `ANALYST_CLOUD_REDACTION` (Task 5 added the
    code path and the setup.sh prompt but never an `.env.example` entry).

    Reads the repo's real `.env.example` directly rather than a generated `.env`,
    since setup.sh only ever COPIES this file verbatim as the base of a fresh one
    (`[[ -f .env ]] || cp .env.example .env`) — the documentation gap lives in the
    source file itself, not in anything setup.sh writes.
    """
    lines = (REPO / ".env.example").read_text().splitlines()
    assert any(line.startswith("MAXMIND_LICENSE_KEY=") for line in lines)
    assert any("ANALYST_CLOUD_REDACTION" in line for line in lines)


def test_env_example_ships_no_gateway_on_localhost() -> None:
    """R18 of the final review: the manual Docker install copies .env.example, and in
    the container localhost is the container itself. The comment on the redaction
    also said that setup.sh never sets it."""
    text = (REPO / ".env.example").read_text(encoding="utf-8")
    urls = [line for line in text.splitlines() if line.startswith("LITELLM_BASE_URL=")]
    conf = (REPO / "setup.conf.example").read_text(encoding="utf-8")
    assert urls == ["LITELLM_BASE_URL=http://your-litellm-gateway:4000"]
    assert urls[0] in conf.splitlines()
    prose = " ".join(text.replace("\n#", " ").split())
    assert "section 'A gateway on the soc-ai host'" in prose
    assert "### A gateway on the soc-ai host" in (REPO / "docs" / "DOCKER.md").read_text(
        encoding="utf-8"
    )
    assert "does not set this" not in prose
    assert "It writes a true value of ANALYST_CLOUD_REDACTION from setup.conf to .env." in prose


# ── setup.conf parsing ────────────────────────────────────────────────────────


def _conf_example_filled() -> str:
    """The shipped setup.conf.example with only the three REQUIRED blanks filled
    in, each value inserted right after its `=` so whatever follows on the line
    (an annotation, today or in an older copy) stays exactly as shipped. This is
    the file an operator is told to `cp` and edit.
    """
    text = (REPO / "setup.conf.example").read_text()
    text = text.replace("https://your-so-grid", "https://so.example.com", 1)
    text = re.sub(r"^(SO_PASSWORD=)", r"\1hunter2", text, count=1, flags=re.M)
    return re.sub(r"^(ANALYST_MODEL=)", r"\1soc-ai-analyst-test", text, count=1, flags=re.M)


def test_conf_example_as_shipped_yields_documented_values(tmp_path: Path) -> None:
    """Pins: setup.conf.example, copied and edited the way its header says,
    produces the .env its own annotations promise. Before load_conf dropped an
    unquoted trailing ` # ...`, every annotated line leaked its comment into the
    value: API_AUTH_REQUIRED=true read as `true   # require login...`, which
    b2yn() maps to n, so a LAN-exposed install came up with auth OFF and cloud
    TLS verification off, while ES_HOSTS, CONFIG_SECRET_KEY and
    BOOTSTRAP_ADMIN_PASSWORD became the comment text (dotenv and compose both
    take a leading `#` literally, so the container really received it).
    """
    run = run_setup(tmp_path, _conf_example_filled())
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert values["SO_HOST"] == "https://so.example.com"
    assert values["ES_HOSTS"] == "https://so.example.com:9200"
    assert values["API_AUTH_REQUIRED"] == "true"
    assert values["LITELLM_VERIFY_SSL"] == "true"
    assert values["SO_VERIFY_SSL"] == "false"
    assert values["LITELLM_BASE_URL"] == "http://your-litellm-gateway:4000"
    assert values["LITELLM_API_KEY"] == ""
    assert values["ANALYST_MODEL"] == "soc-ai-analyst-test"
    assert values["WEBUI_ALERTS_QUERY"] == "tags:alert OR event.kind:alert"
    assert values["EVENTS_INDEX_PATTERN"] == "logs-*"
    assert values["BOOTSTRAP_ADMIN_PASSWORD"] == "stubsecret"
    assert not values["CONFIG_SECRET_KEY"].startswith("#")


def test_conf_example_holds_no_cloud_route(tmp_path: Path) -> None:
    """Pins cloud review 3, I16a, in the state of this release. The example named
    LLM_ROUTE=1 and a route 2 that turned on the redaction. setup.sh offers no
    cloud route now, so the example holds no route line and no cloud provider.
    Its comment states that setup.sh turns on no redaction.
    """
    example = (REPO / "setup.conf.example").read_text()
    assert not re.search(r"(?m)^LLM_ROUTE=", example)
    for gone in ("OpenRouter", "Route 2", "cloud provider"):
        assert gone not in example, gone
    assert "setup.sh turns on no" in " ".join(example.replace("# ", "").split())

    run = run_setup(tmp_path, _conf_example_filled())
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("ANALYST_CLOUD_REDACTION", "") == ""


def test_conf_example_states_the_stop_and_offers_the_redaction_key() -> None:
    """The example is the file that the --auto operator copies. It said that setup.sh
    warns on a gateway outside the network, but --auto stops on one. The stop message
    names ANALYST_CLOUD_REDACTION, so the example holds that key, commented out."""
    example = (REPO / "setup.conf.example").read_text()
    prose = " ".join(example.replace("# ", "").split())
    assert "setup.sh warns on such a gateway" not in prose
    assert "./setup.sh --auto stops on a gateway outside the network" in prose
    assert re.search(r"(?m)^# ANALYST_CLOUD_REDACTION=true$", example)
    assert "docs/SAFETY_MODEL.md" in prose


def test_conf_example_ships_no_loopback_gateway() -> None:
    """Pins cloud review 3, I16c: the example shipped
    LITELLM_BASE_URL=http://localhost:4000. setup.sh fetches the model list from
    the host, where that URL works, but in the soc-ai container localhost is the
    container. The install then reported success and each model call failed. The
    example now ships a placeholder, and its comment names the DOCKER.md section.
    """
    example = (REPO / "setup.conf.example").read_text()
    line = re.search(r"(?m)^LITELLM_BASE_URL=(.*)$", example)
    assert line
    assert not re.search(r"localhost|127\.0\.0\.1|\[::1\]", line.group(1))
    assert "A gateway on the soc-ai host" in example
    docker_doc = (REPO / "docs" / "DOCKER.md").read_text()
    assert "### A gateway on the soc-ai host" in docker_doc
    assert '"host.docker.internal:host-gateway"' in docker_doc


# Cloud review 3, I16a and I16c. setup.sh warns on a gateway that the
# container cannot reach and on a gateway outside the network while the local
# route is chosen. A loopback gateway gets a warning only, and the value still
# lands in .env. A gateway outside the network with the redaction off stops the
# install (final review F3).
_CONTAINER_WARNING = "is the container itself"
_CLEAR_WARNING = "is not an internal address. setup.sh turns on no redaction."


def _conf_with_gateway(url: str) -> str:
    return BASE_CONF.replace("LITELLM_BASE_URL=http://llm.test.lan:4000", f"LITELLM_BASE_URL={url}")


@pytest.mark.parametrize(
    "url", ["http://localhost:4000", "http://127.0.0.1:4000", "http://[::1]:4000"]
)
def test_a_loopback_gateway_gets_the_container_warning(tmp_path: Path, url: str) -> None:
    run = run_setup(tmp_path, _conf_with_gateway(url) + "LLM_ROUTE=1\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _CONTAINER_WARNING in run.proc.stdout
    assert "A gateway on the soc-ai host" in run.proc.stdout
    assert _CLEAR_WARNING not in run.proc.stdout
    # A warning only: the value of the operator stays.
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == url


_PUBLIC_GATEWAYS = ["https://api.example.com", "http://203.0.113.7:4000"]
_REDACTION_STOP = "setup.sh stops before it writes .env."


@pytest.mark.parametrize("url", _PUBLIC_GATEWAYS)
def test_a_public_gateway_with_no_redaction_stops_the_automatic_install(
    tmp_path: Path, url: str
) -> None:
    """Final review F3. A gateway outside the network with the redaction off sent
    each prompt to that host in clear, and the install ended with exit 0 and three
    warning lines. Now --auto stops before .env, and the message names the setting.
    """
    run = run_setup(tmp_path, _conf_with_gateway(url) + "LLM_ROUTE=1\n")
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode != 0, out
    assert _CLEAR_WARNING in out
    assert _REDACTION_STOP in out
    assert "ANALYST_CLOUD_REDACTION=true" in out
    assert "docs/SAFETY_MODEL.md" in out
    assert not (run.workdir / ".env").exists()


# Hosts outside the network that a match of the text took as internal or as a
# loopback address. The two numbers are forms of 203.0.113.7.
_LOOKALIKE_GATEWAYS = [
    "https://10.example.com",
    "https://192.168.example.com",
    "https://172.16.example.com",
    "https://169.254.example.com",
    "https://100.64.example.com",
    "https://127.example.com",
    "https://fd.example.com",
    "http://3405803783:4000",
    "http://0xcb007107",
    "https://api.example.com?x=.lan",
    "https://api.example.com#.lan",
    "https://api.example.com./v2",
    "http://010.1.2.3:4000",
]


@pytest.mark.parametrize("url", _LOOKALIKE_GATEWAYS)
def test_a_public_host_that_looks_internal_stops_the_automatic_install(
    tmp_path: Path, url: str
) -> None:
    run = run_setup(tmp_path, _conf_with_gateway(url))
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode != 0, out
    assert _REDACTION_STOP in out
    assert not (run.workdir / ".env").exists()


def test_the_stop_on_a_name_states_the_ways_to_name_an_internal_gateway(tmp_path: Path) -> None:
    """A gateway in the network can have a name on a public domain. The message told
    that operator to use a gateway in the network, which was already true."""
    (tmp_path / "name").mkdir()
    run = run_setup(tmp_path / "name", _conf_with_gateway("http://litellm.corp.example.com:4000"))
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode != 0, out
    assert "does not resolve it" in out
    assert "For a gateway in the network, use its private IP address." in out
    assert "A name that ends in .lan, .local, .internal or .home.arpa also passes." in out
    # NEGATIVE CONTROL: an address has no name to resolve.
    (tmp_path / "address").mkdir()
    run = run_setup(tmp_path / "address", _conf_with_gateway("http://203.0.113.7:4000"))
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode != 0, out
    assert "does not resolve it" not in out


@pytest.mark.parametrize("url", _PUBLIC_GATEWAYS)
def test_a_public_gateway_with_the_redaction_on_installs_with_a_warning(
    tmp_path: Path, url: str
) -> None:
    run = run_setup(tmp_path, _conf_with_gateway(url) + "ANALYST_CLOUD_REDACTION=true\n")
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode == 0, out
    assert _REDACTION_STOP not in out
    assert "The redaction is on." in out
    assert "docs/SAFETY_MODEL.md" in out
    values = env_values(run.env_text)
    assert values["LITELLM_BASE_URL"] == url
    assert values["ANALYST_CLOUD_REDACTION"] == "true"


def test_an_interactive_install_asks_for_an_explicit_yes_on_a_public_gateway(
    tmp_path: Path,
) -> None:
    """The interactive run asks before it sends the alert data in clear. An empty
    answer, the default of each other question, stops the install."""
    workdir = tmp_path / "repo"
    workdir.mkdir()
    for name in ("setup.sh", ".env.example", "pyproject.toml"):
        (workdir / name).write_text((REPO / name).read_text())
    (workdir / "setup.conf").write_text(_conf_with_gateway(_PUBLIC_GATEWAYS[0]))
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    for tool, body in STUBS.items():
        (stubbin / tool).write_text(body)
        (stubbin / tool).chmod(0o755)
    proc = subprocess.run(
        ["bash", "setup.sh", "--config", "setup.conf", "--env-only"],
        cwd=workdir,
        env=_hermetic_env(tmp_path),
        input="\n" * 200,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    out = proc.stderr + proc.stdout
    assert proc.returncode != 0, out
    assert "You did not type yes." in out
    assert not (workdir / ".env").exists()


def _interactive_save(
    tmp_path: Path, env: dict[str, str], answers: str
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """An interactive install with no setup.conf that saves its answers.

    The environment gives each default. The copy of the script answers the save
    question with yes by default, so *answers* holds only the lines before it.
    """
    workdir = tmp_path / "repo"
    workdir.mkdir()
    for name in (".env.example", "pyproject.toml"):
        (workdir / name).write_text((REPO / name).read_text())
    script = (REPO / "setup.sh").read_text()
    question = 'for reuse (./setup.sh --auto)?" n'
    assert script.count(question) == 1
    (workdir / "setup.sh").write_text(script.replace(question, question[:-1] + "y"))
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    for tool, body in STUBS.items():
        (stubbin / tool).write_text(body)
        (stubbin / tool).chmod(0o755)
    proc = subprocess.run(
        ["bash", "setup.sh", "--env-only"],
        cwd=workdir,
        env={**_hermetic_env(tmp_path), **env},
        input=answers + "\n" * 200,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return proc, workdir


_PUBLIC_GATEWAY_ENV = {
    "SO_HOST": "https://so.example.com",
    "SO_USERNAME": "analyst@example.com",
    "SO_PASSWORD": "hunter2",
    "LITELLM_BASE_URL": "https://api.example.com",
    "LITELLM_API_KEY": "sk-test",
    "ANALYST_MODEL": "soc-ai-analyst-test",
}


def test_a_saved_setup_file_keeps_the_redaction_and_installs_again(tmp_path: Path) -> None:
    """The save step left ANALYST_CLOUD_REDACTION out, so --auto stopped on the file
    that the script told the operator to reuse."""
    (tmp_path / "a").mkdir()
    proc, workdir = _interactive_save(
        tmp_path / "a", {**_PUBLIC_GATEWAY_ENV, "ANALYST_CLOUD_REDACTION": "True"}, ""
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    saved = (workdir / "setup.conf").read_text()
    assert "ANALYST_CLOUD_REDACTION='true'" in saved
    assert "Reuse it on another host" in proc.stdout
    (tmp_path / "b").mkdir()
    again = run_setup(tmp_path / "b", saved)
    assert again.proc.returncode == 0, again.proc.stderr + again.proc.stdout
    assert env_values(again.env_text).get("ANALYST_CLOUD_REDACTION") == "true"


def test_a_saved_setup_file_after_a_typed_yes_states_that_auto_stops(tmp_path: Path) -> None:
    """A typed yes covers one install. The save line names what --auto needs."""
    # Six questions come before the yes: the URL, its TLS check, the user name, the
    # Elasticsearch URL, the gateway URL and its TLS check.
    proc, workdir = _interactive_save(tmp_path, _PUBLIC_GATEWAY_ENV, "\n" * 6 + "yes\n")
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "ANALYST_CLOUD_REDACTION=''" in (workdir / "setup.conf").read_text()
    assert "Reuse it on another host" not in proc.stdout
    assert "./setup.sh --auto stops on this file" in proc.stdout


@pytest.mark.parametrize("value", ["true", "True", "TRUE", "1", "yes", "on", "t", "y"])
def test_each_true_form_of_pydantic_writes_the_redaction(tmp_path: Path, value: str) -> None:
    """Final review F3. The writer took only the exact text true, so True or 1 in
    setup.conf wrote nothing, although soc-ai reads each of these forms as true."""
    run = run_setup(tmp_path, BASE_CONF + f"ANALYST_CLOUD_REDACTION={value}\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("ANALYST_CLOUD_REDACTION") == "true"


@pytest.mark.parametrize("value", ["false", "0", "no", "off"])
def test_negative_control_a_false_form_writes_no_redaction(tmp_path: Path, value: str) -> None:
    run = run_setup(tmp_path, BASE_CONF + f"ANALYST_CLOUD_REDACTION={value}\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "ANALYST_CLOUD_REDACTION" not in env_values(run.env_text)


@pytest.mark.parametrize(
    "url",
    [
        "http://llm.test.lan:4000",
        "http://10.1.2.3:4000",
        "http://172.20.0.5:4000",
        "http://192.168.1.9:4000",
        "http://gateway:4000",
        "http://litellm.internal:4000",
        "http://[fd00::1]:4000",
        "http://litellm.lan.:4000",
        "http://100.64.0.9:4000",
        "http://169.254.3.4:4000",
        "http://user@10.1.2.3:4000/api?x=1",
    ],
)
def test_negative_control_an_internal_gateway_gets_no_warning(tmp_path: Path, url: str) -> None:
    run = run_setup(tmp_path, _conf_with_gateway(url) + "LLM_ROUTE=1\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _CONTAINER_WARNING not in run.proc.stdout
    assert _CLEAR_WARNING not in run.proc.stdout


def test_a_blank_gateway_gets_a_warning_and_no_loopback_default(tmp_path: Path) -> None:
    conf = BASE_CONF.replace("LITELLM_BASE_URL=http://llm.test.lan:4000\n", "")
    run = run_setup(tmp_path, conf + "LLM_ROUTE=1\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "No gateway URL." in run.proc.stdout
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == ""


def test_the_gateway_question_offers_no_loopback_default() -> None:
    script = (REPO / "setup.sh").read_text()
    question = re.search(r'(?m)^\s*ask LITELLM_BASE_URL "  Gateway URL[^\n]*$', script)
    assert question, "the gateway question of the local route is gone"
    assert not re.search(r"localhost|127\.0\.0\.1|\[::1\]", question.group(0))
    assert question.group(0).rstrip().endswith('"${LITELLM_BASE_URL:-}"')


# A curl stub for a multi-node grid: only the cross-cluster search `*:logs-*`
# finds alerts. Each other call gets "000", as in STUBS.
_CROSS_CLUSTER_CURL = """#!/bin/sh
case "$*" in
  *"/*:logs-*/_search"*) echo '{"hits":{"total":{"value":7,"relation":"eq"}}}' ;;
  *) echo 000 ;;
esac
exit 0
"""


def test_conf_example_lets_setup_detect_a_multi_node_grid(tmp_path: Path) -> None:
    """Pins cloud review 3, I16b: setup.conf.example shipped
    EVENTS_INDEX_PATTERN=logs-*, and setup.sh detects the pattern only when the
    value is blank. A multi-node grid installed with --auto got logs-* and no
    detection line. The example now ships the value blank.
    """
    run = run_setup(tmp_path, _conf_example_filled(), stubs={"curl": _CROSS_CLUSTER_CURL})
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Detecting the events index pattern" in run.proc.stdout
    assert env_values(run.env_text)["EVENTS_INDEX_PATTERN"] == "*:logs-*"


def test_conf_inline_comment_is_stripped_from_unquoted_value(tmp_path: Path) -> None:
    """Pins the parser itself, independent of what setup.conf.example ships
    today: an unquoted value ends at the first whitespace-then-`#`, the way
    python-dotenv and compose read an env file, and a line whose value is
    nothing but an annotation (`ES_HOSTS=      # blank = ...`) reads as blank so
    the `${ES_HOSTS:-...}` default still applies.
    """
    conf = """
SO_HOST=https://so.test.lan           # Security Onion URL
SO_USERNAME=analyst                   # SO login
SO_PASSWORD=hunter2
ES_HOSTS=                             # blank = <SO_HOST>:9200
LITELLM_BASE_URL=http://llm.test.lan:4000
ANALYST_MODEL=soc-ai-analyst-test
API_AUTH_REQUIRED=true                # require login (recommended)
LITELLM_VERIFY_SSL=true               # false behind a self-signed gateway
BOOTSTRAP_ADMIN_PASSWORD=             # auto-generated if blank
"""
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert values["SO_HOST"] == "https://so.test.lan"
    assert values["SO_USERNAME"] == "analyst"
    assert values["ES_HOSTS"] == "https://so.test.lan:9200"
    assert values["API_AUTH_REQUIRED"] == "true"
    assert values["LITELLM_VERIFY_SSL"] == "true"
    assert values["BOOTSTRAP_ADMIN_PASSWORD"] == "stubsecret"


@pytest.mark.parametrize(
    ("line", "key"),
    [("export EXTRA=1", "export EXTRA"), ("SO-HOST=x", "SO-HOST"), ("MY KEY=a", "MY KEY")],
)
def test_bad_conf_key_dies_with_message(tmp_path: Path, line: str, key: str) -> None:
    """Pins: a malformed setup.conf key (`export KEY=...`, a hyphen, a space)
    dies with the file name and the offending key, not bash's raw `invalid
    variable name` abort. load_conf() fed the key straight into `${!k+x}`, so
    the indirect expansion blew up first with a one-line bash error naming
    neither the file nor the line; an --auto run in CI reported only
    "setup.sh failed". It dies rather than skipping the line: a silently
    dropped setting is worse than a stopped install.
    """
    run = run_setup(tmp_path, BASE_CONF + line + "\n")
    assert run.proc.returncode != 0
    assert f"setup.conf: invalid key '{key}'" in run.proc.stderr
    assert "invalid variable name" not in run.proc.stderr
    assert run.env_text == ""


def test_conf_hash_inside_value_survives(tmp_path: Path) -> None:
    """Guards the two shapes the comment strip must leave alone: a `#` with no
    whitespace before it is part of the value (`pa#ss`), and a quoted value is
    taken whole, so a value can carry ` #` when it is written in quotes. Same
    rules dotenv and compose apply to the .env this feeds.
    """
    conf = BASE_CONF.replace("SO_PASSWORD=hunter2", "SO_PASSWORD=pa#ss") + (
        "WEBUI_ALERTS_QUERY='tags:alert #keep'\n"
    )
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert values["SO_PASSWORD"] == "pa#ss"
    assert values["WEBUI_ALERTS_QUERY"] == "tags:alert #keep"


def test_secret_with_dollar_and_hash_round_trips(tmp_path: Path) -> None:
    """Pins: a secret is written to .env in the one shape compose's env_file parser
    and python-dotenv (what pydantic-settings reads) both take literally —
    single-quoted. Unquoted, `$name` expands and ` #` starts a comment, so a
    password like `pa$sw #x` reached the container as `pa` right after setup.sh
    had validated the real value against Elasticsearch and printed
    "credentials OK". Parsed back with dotenv_values, the same parser the app
    uses, not the harness's own env_values().
    """
    from dotenv import dotenv_values

    conf = BASE_CONF.replace("SO_PASSWORD=hunter2", "SO_PASSWORD='pa$sw #x'") + (
        "LITELLM_API_KEY='k$HOMEy'\n"
    )
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = dotenv_values(run.workdir / ".env")
    assert values["SO_PASSWORD"] == "pa$sw #x"
    assert values["ES_PASSWORD"] == "pa$sw #x"
    assert values["LITELLM_API_KEY"] == "k$HOMEy"


@pytest.mark.parametrize(
    ("key", "value"),
    [("SO_PASSWORD", "it's"), ("LITELLM_API_KEY", "abc\\"), ("BOOTSTRAP_ADMIN_PASSWORD", "a'b")],
)
def test_secret_with_unquotable_character_is_refused(tmp_path: Path, key: str, value: str) -> None:
    """Pins: a value no .env parser can carry inside single quotes — a single quote
    (compose has no portable escape for it) or a backslash (compose rejects the
    whole file on a trailing one; dotenv unescapes it) — makes setup.sh die with
    the key named, before anything is written. Silently writing it would leave
    the container with a different secret from the one that just passed the
    grid check.
    """
    conf = BASE_CONF.replace("SO_PASSWORD=hunter2", "SO_PASSWORD=hunter2\n" + f"{key}={value}")
    if key == "SO_PASSWORD":
        conf = BASE_CONF.replace("SO_PASSWORD=hunter2", f"SO_PASSWORD={value}")
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode != 0
    assert f"{key} contains" in run.proc.stderr
    assert not (run.workdir / ".env").exists()


# ── TLS key ownership ─────────────────────────────────────────────────────────

_container_uid_is_ours = pytest.mark.skipif(
    os.getuid() == 1000 or os.getgid() == 1000,
    reason="a key owned by uid/gid 1000 is readable by the container either way",
)


def _key_readable_by_uid_1000(path: Path) -> bool:
    st = path.stat()
    return bool(st.st_mode & 0o004) or (st.st_gid == 1000 and bool(st.st_mode & 0o040))


@_container_uid_is_ours
def test_generated_key_is_readable_by_container_uid(tmp_path: Path) -> None:
    """Pins: certs/key.pem, generated as whoever runs setup.sh, ends up readable
    by uid 1000 — the in-container soc-ai user that opens it through a
    read-only bind mount carrying no ACLs. It used to be chmod 640 owned by the
    invoking user, so `sudo ./setup.sh` (or any account but the first Linux
    user) left a key uvicorn could not open: the container restart-looped and
    setup.sh reported only "Liveness check timed out". Either the group is
    handed to gid 1000 with the key still group-only, or it is relaxed to 0644
    with a warning — both satisfy this check; a 0640 key in the runner's own
    group does not.
    """
    run = run_setup_full(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    key = run.workdir / "certs" / "key.pem"
    st = key.stat()
    assert _key_readable_by_uid_1000(key), f"key mode {oct(st.st_mode)} gid {st.st_gid}"


@_container_uid_is_ours
def test_reused_key_is_made_readable_by_container_uid(tmp_path: Path) -> None:
    """Pins the reuse branch: an existing certs/ (a previous `sudo ./setup.sh`,
    or a hand-copied CA-signed key at 0640) gets the same treatment, since
    "Reusing existing certs/." followed by a crash loop is the same dead end.
    """
    run = run_setup_full(tmp_path, BASE_CONF, existing_key_mode=0o640)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Reusing existing certs/" in run.proc.stdout
    assert _key_readable_by_uid_1000(run.workdir / "certs" / "key.pem")


# ── the names of the self-signed certificate ──────────────────────────────────


def _real_openssl() -> str:
    """A stub that calls the real openssl. The plain stub takes every argument, so
    it hid each certificate fault."""
    path = shutil.which("openssl")
    assert path, "these tests need the openssl command"
    return f'#!/bin/sh\nexec "{path}" "$@"\n'


_HOST_IP = "192.0.2.77"
_CERT_TICK = "Generated self-signed certs/"
_NO_NAME = "certs/cert.pem holds no host name."


def _cert_stubs() -> dict[str, str]:
    return {"openssl": _real_openssl(), "hostname": f"#!/bin/sh\necho '{_HOST_IP} '\n"}


def _cert_names(cert: Path) -> set[str]:
    """The entries of subjectAltName, as openssl prints them."""
    out = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return {part.strip() for part in " ".join(out.splitlines()[1:]).split(",") if part.strip()}


@pytest.mark.parametrize(
    ("answer", "names"),
    [
        ("soc.example.lan", {"DNS:soc.example.lan", f"IP Address:{_HOST_IP}"}),
        # Controls: an address was written in before.
        ("192.0.2.5", {"IP Address:192.0.2.5"}),
        ("2001:db8::5", {"IP Address:2001:DB8:0:0:0:0:0:5"}),
        ("", {f"IP Address:{_HOST_IP}"}),
    ],
)
def test_the_certificate_holds_the_name_of_the_answer(
    tmp_path: Path, answer: str, names: set[str]
) -> None:
    """A DNS name gave a certificate with no name, with a green tick. setup.sh
    wrote each answer as an IP entry, and a second openssl call hid the error."""
    conf = BASE_CONF + f"CERT_HOST={answer}\n"
    run = run_setup_full(tmp_path, conf, stubs=_cert_stubs())
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _CERT_TICK in run.proc.stdout
    assert _cert_names(run.workdir / "certs" / "cert.pem") == {*names, "DNS:soc-ai.local"}
    assert sorted(p.name for p in (run.workdir / "certs").iterdir()) == ["cert.pem", "key.pem"]


_BAD_CERT_HOSTS = ["https://a.lan", "192.0.2.5:8443", "999.1.1.1", "a,DNS:b"]
_BAD_CERT_HOST = (
    "CERT_HOST must be an IP address or a DNS name with no scheme and no port. The value is '{}'."
)


@pytest.mark.parametrize("value", _BAD_CERT_HOSTS)
def test_a_bad_certificate_name_stops_the_automatic_install(tmp_path: Path, value: str) -> None:
    run = run_setup_full(tmp_path, BASE_CONF + f"CERT_HOST={value}\n", stubs=_cert_stubs())
    assert run.proc.returncode != 0
    assert _BAD_CERT_HOST.format(value) in run.proc.stderr
    assert not (run.workdir / ".env").exists()
    assert not (run.workdir / "certs").exists()


def test_a_bad_certificate_name_has_no_effect_on_a_kept_certificate(tmp_path: Path) -> None:
    """Negative control: setup.sh keeps the pair and does not read CERT_HOST, so
    the value of an old setup.conf does not stop a second --auto."""
    conf = BASE_CONF + "CERT_HOST=192.0.2.5:8443\n"
    run = run_setup_full(tmp_path, conf, existing_key_mode=0o644)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout


def test_an_interactive_install_asks_again_for_the_certificate_name(tmp_path: Path) -> None:
    """The refused value comes from the environment, so it is the first default.
    The next Enter takes the address of the host."""
    env = {**_RECONFIGURE_ENV, "CERT_HOST": "https://a.lan:8443/x"}
    run = run_interactive(tmp_path, "", env=env, args=(), stubs=_cert_stubs())
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    refusal = (
        "Type an IP address or a DNS name with no scheme and no port. "
        "The value is 'https://a.lan:8443/x'."
    )
    assert out.count(refusal) == 1
    names = _cert_names(run.workdir / "certs" / "cert.pem")
    assert names == {f"IP Address:{_HOST_IP}", "DNS:soc-ai.local"}


def test_an_openssl_failure_stops_the_install_with_its_error(tmp_path: Path) -> None:
    """The error went to /dev/null, and the second call made a certificate with no
    name."""
    fail = """#!/bin/sh
if [ "$1" = req ]; then echo "req: Unknown option: -addext" >&2; exit 1; fi
echo stubsecret
"""
    run = run_setup_full(tmp_path, BASE_CONF, stubs={"openssl": fail})
    assert run.proc.returncode != 0
    assert "req: Unknown option: -addext" in run.proc.stderr
    assert "openssl did not make the certificate. The error is above." in run.proc.stderr
    assert _CERT_TICK not in run.proc.stdout
    assert list((run.workdir / "certs").iterdir()) == []
    assert "compose up" not in (tmp_path / "docker.log").read_text()


@pytest.mark.parametrize(
    ("named", "old_env", "domain", "warns"),
    [
        pytest.param(False, None, "", True, id="no name"),
        pytest.param(True, None, "", False, id="named"),
        # The proxy profile is on in .env and no domain is given. This call turns
        # the proxy path off, so soc-ai serves the pair itself.
        pytest.param(False, "COMPOSE_PROFILES=proxy\n", "", True, id="proxy turned off"),
        # On the proxy path no client reads the pair.
        pytest.param(False, None, "soc-ai.example.test", False, id="proxy on"),
    ],
)
def test_a_reused_certificate_with_no_name_gets_a_warning(
    tmp_path: Path, named: bool, old_env: str | None, domain: str, warns: bool
) -> None:
    """The next start printed a green "Reusing existing certs/." for the pair with
    no name. setup.sh replaces nothing, because the pair can be the operator's."""
    pair = tmp_path / "pair"
    pair.mkdir()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"]
        + ["-subj", "/CN=soc-ai", "-keyout", str(pair / "key.pem"), "-out", str(pair / "cert.pem")]
        + (["-addext", "subjectAltName=DNS:soc.example.lan"] if named else []),
        check=True,
        capture_output=True,
    )
    cert, key = (pair / "cert.pem").read_text(), (pair / "key.pem").read_text()
    # The docker stub puts the pair in place at the first call, before setup.sh
    # looks for it.
    head, _, body = FULL_STUBS["docker"].partition("\n")
    place = f'[ -d certs ] || {{ mkdir certs; cp "{pair}"/*.pem certs/; }}'
    stubs = {"docker": f"{head}\n{place}\n{body}", "openssl": _real_openssl()}
    run = run_setup_full(
        tmp_path,
        BASE_CONF + (f"HTTPS_DOMAIN={domain}\n" if domain else ""),
        existing_env=old_env,
        tls_proxy_stub=True,
        stubs=stubs,
    )
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "Reusing existing certs/." in out
    assert ("✓ Reusing existing certs/." in out) is named
    assert (_NO_NAME in out) is warns
    assert _CERT_TICK not in out
    assert (run.workdir / "certs" / "cert.pem").read_text() == cert
    assert (run.workdir / "certs" / "key.pem").read_text() == key


# ── published port ────────────────────────────────────────────────────────────


def test_health_poll_and_summary_use_the_env_port(tmp_path: Path) -> None:
    """Pins: on a keep-existing-.env run, the liveness poll and the printed
    "Open:" URL use SOC_AI_PORT from .env — the host port docker-compose.yml
    publishes as `${SOC_AI_PORT:-8443}:8443` — not a hardcoded 8443. The
    starter-pack calls already read the port back last-wins; the poll and the
    summary did not, so a .env carrying SOC_AI_PORT=9443 spun the poll for
    three minutes against the wrong port, printed "the server never
    answered", and ended with a URL nobody could open.
    """
    existing = (REPO / ".env.example").read_text() + "\nSOC_AI_PORT=9443\n"
    run = run_setup_full(tmp_path, BASE_CONF, existing_env=existing)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Keeping the existing .env." in run.proc.stdout
    calls = (tmp_path / "curl.log").read_text()
    assert "https://localhost:9443/healthz" in calls
    assert "localhost:8443/healthz" not in calls
    assert ":9443/app" in run.proc.stdout
    assert ":8443/app" not in run.proc.stdout


# ── the HTTPS domain question: the proxy path through scripts/tls-proxy.sh ────


def test_https_domain_hands_the_start_to_the_proxy_script(tmp_path: Path) -> None:
    """Pins: a conf with HTTPS_DOMAIN and HTTPS_CA makes setup.sh build the
    image, then call scripts/tls-proxy.sh enable <domain> <source> in place of
    its own `up -d --build`. The health poll and the starter-pack calls go
    through Caddy on the domain, and the summary prints the https URL and the
    trust steps for the internal CA.
    """
    conf = BASE_CONF + "HTTPS_DOMAIN=soc-ai.example.test\nHTTPS_CA=internal\n"
    run = run_setup_full(tmp_path, conf, tls_proxy_stub=True)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert (tmp_path / "tls-proxy.log").read_text().splitlines() == [
        "enable soc-ai.example.test internal"
    ]
    docker_calls = (tmp_path / "docker.log").read_text().splitlines()
    assert "compose build" in docker_calls
    assert not any(c.startswith("compose up") for c in docker_calls), docker_calls
    curl_calls = (tmp_path / "curl.log").read_text()
    assert "--resolve soc-ai.example.test:443:127.0.0.1" in curl_calls
    assert "https://soc-ai.example.test/healthz" in curl_calls
    assert "localhost:8443" not in curl_calls
    assert "https://soc-ai.example.test/app" in run.proc.stdout
    assert "update-ca-trust" in run.proc.stdout
    assert "stub: soc-ai is behind Caddy." in run.proc.stdout


def test_https_domain_blank_keeps_the_direct_path(tmp_path: Path) -> None:
    """Pins: with no HTTPS_DOMAIN the flow is the one from 1.5.2: `up -d --build`,
    the poll on localhost, and no call to the proxy script."""
    run = run_setup_full(tmp_path, BASE_CONF, tls_proxy_stub=True)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert not (tmp_path / "tls-proxy.log").exists()
    assert "compose up -d --build" in (tmp_path / "docker.log").read_text().splitlines()
    assert "https://localhost:8443/healthz" in (tmp_path / "curl.log").read_text()
    assert ":8443/app" in run.proc.stdout


def test_https_ca_must_be_auto_or_internal(tmp_path: Path) -> None:
    conf = BASE_CONF + "HTTPS_DOMAIN=soc-ai.example.test\nHTTPS_CA=letsencrypt\n"
    run = run_setup_full(tmp_path, conf, tls_proxy_stub=True)
    assert run.proc.returncode != 0
    assert "HTTPS_CA must be auto or internal" in run.proc.stderr
    assert not (tmp_path / "tls-proxy.log").exists()
    # The stop came after .env and the certificate (panel 1.6.2, I09).
    assert not (run.workdir / ".env").exists()
    assert not (run.workdir / "certs").exists()


_BAD_DOMAIN = (
    "The HTTPS domain may hold letters, digits, dots and hyphens, with at least one dot. "
    "The value is '{}'."
)


@pytest.mark.parametrize("domain", ["localhost", "https://soc-ai.example.test"])
def test_a_bad_https_domain_stops_the_automatic_install(tmp_path: Path, domain: str) -> None:
    """scripts/tls-proxy.sh refused it, after the build of the image."""
    conf = BASE_CONF + f"HTTPS_DOMAIN={domain}\n"
    run = run_setup_full(tmp_path, conf, tls_proxy_stub=True)
    assert run.proc.returncode != 0
    assert _BAD_DOMAIN.format(domain) in run.proc.stderr
    assert not (run.workdir / ".env").exists()
    assert not (tmp_path / "tls-proxy.log").exists()


def test_a_certificate_source_with_no_domain_is_not_read(tmp_path: Path) -> None:
    """Negative control: the direct path does not use HTTPS_CA."""
    run = run_setup_full(tmp_path, BASE_CONF + "HTTPS_CA=letsencrypt\n", tls_proxy_stub=True)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout


@pytest.mark.parametrize(
    ("domain", "source", "refusal"),
    [
        (
            "soc-ai.example.test",
            "letsencrypt",
            "The certificate source must be auto or internal. The value is 'letsencrypt'.",
        ),
        ("localhost", "internal", _BAD_DOMAIN.format("localhost")),
    ],
)
def test_an_interactive_install_asks_again_for_a_refused_https_answer(
    tmp_path: Path, domain: str, source: str, refusal: str
) -> None:
    """One refused answer stopped the install after .env was written. Each refused
    value here is the first default, and the next Enter takes the next one."""
    env = {**_RECONFIGURE_ENV, "HTTPS_DOMAIN": domain, "HTTPS_CA": source}
    run = run_interactive(tmp_path, "", env=env, args=(), tls_proxy_stub=True)
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert out.count(refusal) == 1
    log = tmp_path / "tls-proxy.log"
    if domain == "localhost":
        assert not log.exists()
    else:
        assert log.read_text() == f"enable {domain} internal\n"


_PROXY_ENV = """SOC_AI_DOMAIN=soc-ai.example.test
COMPOSE_PROFILES=proxy
SOC_AI_CADDY_TLS={tls}
"""
_ACME_URL = "https://ca.example.test/acme/local/directory"
_OWN_SOURCES = [
    (
        f"import acme_ca {_ACME_URL} /certs/acme-ca-root.pem",
        ("acme-ca-root.pem",),
        f"acme {_ACME_URL} certs/acme-ca-root.pem",
    ),
    (
        "tls /certs/proxy-cert.pem /certs/proxy-key.pem",
        ("proxy-cert.pem", "proxy-key.pem"),
        "certs/proxy-cert.pem certs/proxy-key.pem",
    ),
]


def _own_source_files(tmp_path: Path, names: tuple[str, ...]) -> dict[str, str]:
    """A docker stub that writes the files of the earlier enable into certs/ first."""
    lines = "".join(f"[ -f certs/{n} ] || echo old > certs/{n}\n" for n in names)
    head, _, body = FULL_STUBS["docker"].partition("\n")
    return {"docker": f"{head}\nmkdir -p certs\n{lines}{body}"}


@pytest.mark.parametrize(("tls", "files", "source"), _OWN_SOURCES, ids=["acme", "files"])
@pytest.mark.parametrize("saved", ["", "HTTPS_DOMAIN=soc-ai.example.test\nHTTPS_CA=internal\n"])
def test_a_second_install_keeps_the_own_certificate_source(
    tmp_path: Path, tls: str, files: tuple[str, ...], source: str, saved: str
) -> None:
    """The second run changed the source to the CA of Caddy, so each client lost its trust."""
    run = run_setup_full(
        tmp_path,
        BASE_CONF + saved,
        existing_env=_PROXY_ENV.format(tls=tls),
        tls_proxy_stub=True,
        stubs=_own_source_files(tmp_path, files),
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    log = (tmp_path / "tls-proxy.log").read_text()
    assert log == f"enable soc-ai.example.test {source}\n"
    assert "soc-ai keeps the certificate source of .env" in run.proc.stdout
    assert "caddy-root.crt" not in run.proc.stdout


@pytest.mark.parametrize(
    ("env", "conf", "names"),
    [
        # Another domain: the certificate of the earlier domain does not fit it.
        (_OWN_SOURCES[0][0], "HTTPS_DOMAIN=other.example.test\n", _OWN_SOURCES[0][1]),
        # The file of the source is gone.
        (_OWN_SOURCES[0][0], "", ()),
        # The CA of Caddy is no own source.
        ("tls internal", "", ()),
    ],
)
def test_negative_control_an_install_with_no_own_source_uses_the_default(
    tmp_path: Path, env: str, conf: str, names: tuple[str, ...]
) -> None:
    run = run_setup_full(
        tmp_path,
        BASE_CONF + conf,
        existing_env=_PROXY_ENV.format(tls=env),
        tls_proxy_stub=True,
        stubs=_own_source_files(tmp_path, names),
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert (tmp_path / "tls-proxy.log").read_text().endswith(" internal\n")


@pytest.mark.parametrize(("answer", "source"), [("", _OWN_SOURCES[0][2]), ("n", "internal")])
def test_an_interactive_second_install_asks_about_the_source_of_env(
    tmp_path: Path, answer: str, source: str
) -> None:
    tls, files, _source = _OWN_SOURCES[0]
    # The first three questions: the new .env, the certificate name, the domain.
    run = run_interactive(
        tmp_path,
        f"\n\n\n{answer}\n",
        env={**_RECONFIGURE_ENV, "HTTPS_DOMAIN": "soc-ai.example.test"},
        existing_env=_PROXY_ENV.format(tls=tls),
        args=(),
        tls_proxy_stub=True,
        stubs=_own_source_files(tmp_path, files),
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    log = (tmp_path / "tls-proxy.log").read_text()
    assert log == f"enable soc-ai.example.test {source}\n"


def test_https_keys_in_saved_conf_key_list_and_conf_example() -> None:
    text = (REPO / "setup.sh").read_text()
    match = re.search(r"for k in (.*?); do", text, re.DOTALL)
    assert match
    assert "HTTPS_DOMAIN" in match.group(1) and "HTTPS_CA" in match.group(1)
    example = (REPO / "setup.conf.example").read_text()
    assert re.search(r"^HTTPS_DOMAIN=", example, re.M)
    assert re.search(r"^HTTPS_CA=internal", example, re.M)


# ── post-start glue (Task 7): doctor preflight, starter pack, summary ──────────
#
# The post-start path (doctor exec, starter-pack curl calls, the printed
# summary) all run AFTER `$DC up -d [--build]` — a code path --env-only
# deliberately never reaches (it exits at `[[ $ENVONLY -eq 1 ]]`, well before
# section 3's cert generation, let alone section 4's build+start). This
# harness only ever drives `--auto --env-only`, so the three tests below are
# static source pins, not runtime exercises of the real Docker/curl calls —
# those were verified by hand against a hermetic instance (see the review
# notes for this task) rather than by this suite.


def test_setup_runs_doctor_after_start(tmp_path: Path) -> None:
    """Pins: setup.sh ALWAYS runs the extended doctor inside the container after
    the health poll — regardless of whether /healthz reported healthy — so
    every install path (source build or --prebuilt, healthy or not) ends in
    the same live fitness probe (doctor includes check_model_fitness plus the
    audit-grant / index-pattern / layered-reachability checks from Tasks 1-3).

    Pins the CONSISTENT compose-exec form: `$DC exec -T soc-ai ...` (`-T` —
    no TTY, since setup.sh's own stdout may be piped/captured). The
    failed-health-check hint a few lines above no longer prints its own
    copy-paste `${DC/ compose/} exec soc-ai ...` suggestion — a review pass on
    this task found that stale once the doctor started running unconditionally
    right after it, so it was reworded to just point forward at this run.

    Regex rather than a plain substring so incidental reflow of the
    surrounding bash (spacing, line wrap) doesn't false-fail the pin — the
    semantics being pinned are the exact invocation form, not the byte-exact
    line.
    """
    text = (REPO / "setup.sh").read_text()
    assert re.search(r"\$DC exec -T soc-ai python -m soc_ai doctor", text)
    # The old copy-paste hint is gone, not just reworded around — a stale
    # ${DC/ compose/} suggestion left behind would tell an operator to run the
    # doctor a SECOND time by hand right after setup.sh already ran it once.
    # Scoped to the specific stale invocation, not the bare `${DC/ compose/}`
    # idiom file-wide — that idiom is legitimate wherever setup.sh needs a
    # plain (non-compose) command name, e.g. deriving `docker` from `$DC`.
    assert "${DC/ compose/} exec soc-ai python -m soc_ai doctor" not in text


def test_setup_installs_starter_pack_via_api(tmp_path: Path) -> None:
    """Pins: the post-start path installs the runbook starter pack through the
    admin API, gated on the STARTER_PACK day-1 prompt from Task 6 — both the
    endpoint path and the opt-out gate must survive future refactors.

    Static source pin only (see module note above): the real call needs a
    live container plus a real admin login/session cookie, exercised instead
    by a hand-run verification against the hermetic `verify` harness for this
    task, not by this suite.

    The endpoint path is pinned via `re.search` (not `in`) for consistency
    with the other two source pins in this group, even though a bare path
    string has no internal whitespace for a reflow to disturb. The
    STARTER_PACK gate condition stays a plain substring check deliberately —
    it's bash conditional syntax (`${STARTER_PACK:-y}`) full of regex
    metacharacters that would need `re.escape` to search safely, and its
    spacing is bash-syntax-significant so it isn't at realistic reflow risk.
    """
    text = (REPO / "setup.sh").read_text()
    assert "if [[ ${STARTER_PACK:-y} == y ]]; then" in text
    assert re.search(r"/api/v1/runbooks/starter-pack", text)


def test_summary_mentions_auto_triage_when_enabled(tmp_path: Path) -> None:
    """Pins: the final summary makes auto-triage's enabled state visible
    (carryover Important from Task 6's review — accepting the day-1 opt-in
    left no confirmation anywhere in the printed summary, so an analyst had no
    way to learn a background sweep was now running short of reading .env).

    Static text pin ONLY — see the module note above for why a runtime
    exercise isn't possible through this harness (the summary block is well
    past --env-only's exit point). Also pins the specific Settings-page
    section label (verified against `soc_ai/store/config_overrides.py`'s
    SECTION_ORDER/SECTION_PARENTS: the auto-triage settings live in the
    "Triage automation" section, nested under the "Triage & Workflow" parent
    header) — a generic "in Settings" pointer would send an analyst hunting
    across six parent headers instead of straight to the right one.

    The console page is Settings. The line said Config, a name that the console
    does not show.
    """
    text = (REPO / "setup.sh").read_text()
    assert re.search(r"Auto-triage is ON", text)
    assert "Turn it off in Settings, Triage automation," in text
    assert "Config → Triage automation" not in text


# ── optional local-LLM profile (Task 8): docker-compose.llm.yml + litellm.llm.yaml ──


def test_llm_compose_profile_is_wellformed() -> None:
    """Pins the optional local-LLM profile: both services pinned (never :latest),
    the litellm config carries the soc-ai-analyst alias the app expects, and the
    profile joins the main stack's network by its real derived name."""
    import yaml

    compose = yaml.safe_load((REPO / "docker-compose.llm.yml").read_text())
    assert set(compose["services"]) == {"ollama", "litellm"}
    for svc in compose["services"].values():
        assert ":latest" not in svc["image"]
        # rpartition, not a bare count(":") == 1 — a lab-registry re-pin
        # (registry.lan:5000/ollama/ollama:0.32.14) puts a second colon in
        # the host:port before the tag separator, which count() can't tell
        # apart from a missing tag.
        _, sep, tag = svc["image"].rpartition(":")
        assert sep and tag and "/" not in tag, f"no pinned tag: {svc['image']!r}"
    assert compose["networks"]["default"]["name"] == "soc-ai_default"
    assert compose["networks"]["default"]["external"] is True
    proxy_cfg = yaml.safe_load((REPO / "litellm.llm.yaml").read_text())
    names = [m["model_name"] for m in proxy_cfg["model_list"]]
    assert "soc-ai-analyst" in names


def test_lesser_models_doc_has_standing_one_up_heading() -> None:
    """Pins the setup.sh pointer's target heading: setup.sh's LLM-gateway prompt
    reads 'no backend yet? see docs/LESSER_MODELS.md → "Standing one up"'
    verbatim, so docs/LESSER_MODELS.md must carry that exact H2 heading or the
    pointer sends an operator to a page with nothing to find.
    """
    lines = (REPO / "docs" / "LESSER_MODELS.md").read_text().splitlines()
    assert any(line.strip() == "## Standing one up" for line in lines)


@pytest.mark.parametrize(
    ("route", "conf_base", "written", "fetched"),
    [
        # The cloud route of this case is gone (SAFETY_MODEL.md, Cloud route of
        # the installer). The local route keeps the same rule for the base.
        (
            "1",
            "https://gw.example.com/api/v1",
            "https://gw.example.com/api",
            "https://gw.example.com/api/v1/models",
        ),
        (
            "1",
            "https://gw.example.com/api/v1/",
            "https://gw.example.com/api",
            "https://gw.example.com/api/v1/models",
        ),
        (
            "1",
            "https://gw.example.com/api",
            "https://gw.example.com/api",
            "https://gw.example.com/api/v1/models",
        ),
        (
            "1",
            "http://llm.test.lan:4000/v1",
            "http://llm.test.lan:4000",
            "http://llm.test.lan:4000/v1/models",
        ),
        (
            "1",
            "http://llm.test.lan:4000/",
            "http://llm.test.lan:4000",
            "http://llm.test.lan:4000/v1/models",
        ),
        (
            "1",
            "https://gw.example.com/v1/tenant",
            "https://gw.example.com/v1/tenant",
            "https://gw.example.com/v1/tenant/v1/models",
        ),
    ],
)
def test_the_model_list_fetch_asks_for_one_v1(
    tmp_path: Path, route: str, conf_base: str | None, written: str, fetched: str
) -> None:
    """Pins cloud review 3, I2: the cloud default https://openrouter.ai/api/v1 got
    /v1 a second time in fetch_gateway_models, so the fetch asked for
    /api/v1/v1/models and the app called /api/v1/v1/chat/completions. setup.sh
    now drops one trailing /v1 and a trailing slash. A /v1 segment inside the
    path stays.
    """
    conf = BASE_CONF.replace(
        "LITELLM_BASE_URL=http://llm.test.lan:4000\n",
        "" if conf_base is None else f"LITELLM_BASE_URL={conf_base}\n",
    )
    conf += f"LLM_ROUTE={route}\nLITELLM_API_KEY=placeholder\n"
    if conf_base and "example.com" in conf_base:
        # A gateway outside the network stops the install with the redaction
        # off (final review F3). This test reads the base URL only.
        conf += "ANALYST_CLOUD_REDACTION=true\n"
    run = run_setup_full(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == written
    fetches = [
        line.rsplit(" ", 1)[-1]
        for line in (tmp_path / "curl.log").read_text().splitlines()
        if line.endswith("/models")
    ]
    assert fetches
    assert set(fetches) == {fetched}, fetches


@pytest.mark.parametrize(
    ("typed", "used"),
    [
        ("http://gw.lan", "http://gw.lan"),
        ("http://gw.lan/v1/", "http://gw.lan"),
        ("http://gw.lan/v1/v1", "http://gw.lan/v1"),
        ("http://gw.lan/v1/v1/", "http://gw.lan/v1"),
        ("http://gw.lan/api/v1/v1", "http://gw.lan/api/v1"),
        ("http://gw.lan/v1/v1/v1", "http://gw.lan/v1/v1"),
        ("http://v1/v1", "http://v1"),
    ],
)
def test_the_app_uses_the_gateway_base_of_the_model_list(
    tmp_path: Path, typed: str, used: str
) -> None:
    """setup.sh dropped one /v1 and the settings dropped the next one. The base of
    a gateway under a root path of /v1 then lost that path in the app."""
    conf = _conf_with("LITELLM_BASE_URL", typed) + "LITELLM_API_KEY=placeholder\n"
    run = run_setup_full(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    written = env_values(run.env_text)["LITELLM_BASE_URL"]
    settings = Settings(
        so_host="https://so.test.lan",
        so_username="analyst",
        so_password="changeme",
        es_hosts="https://so.test.lan:9200",
        litellm_base_url=written,
    )
    assert str(settings.litellm_base_url).rstrip("/") == used
    fetches = {
        line.rsplit(" ", 1)[-1]
        for line in (tmp_path / "curl.log").read_text().splitlines()
        if line.endswith("/models")
    }
    assert fetches == {f"{used}/v1/models"}
    # A reconfigure offers the value of .env as the default, so a second pass
    # over that value keeps the address of the app.
    again = tmp_path / "again"
    again.mkdir()
    second = run_setup(again, _conf_with("LITELLM_BASE_URL", written))
    assert env_values(second.env_text)["LITELLM_BASE_URL"] == written


def test_the_prebuilt_update_line_moves_the_pin_in_env_before_the_pull(tmp_path: Path) -> None:
    """Pins cloud review 3, I8: the prebuilt summary printed
    `git pull && docker compose pull soc-ai && docker compose up -d`. setup.sh pins
    SOC_AI_IMAGE_TAG in .env, and nothing in that line moves the pin, so the pull
    and the start used the old release again. The update line now tells the
    operator to set the tag in .env first, then pull and start, then check the
    version, and it names the section of docs/DOCKER.md.
    """
    run = run_setup_full(tmp_path, BASE_CONF, extra_args=("--prebuilt",))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text).get("SOC_AI_IMAGE_TAG")
    out = run.proc.stdout
    assert "Update: git pull && docker compose pull soc-ai" not in out
    start = out.index("    Update:")
    block = out[start : out.index("\n\n", start)]
    edit = block.index("set SOC_AI_IMAGE_TAG in .env")
    pull = block.index("docker compose pull soc-ai")
    up = block.index("docker compose up -d")
    version = block.index("/healthz")
    assert edit < pull < up < version, block
    assert 'docs/DOCKER.md, section "Update of a prebuilt install"' in block


def test_the_source_update_line_rebuilds(tmp_path: Path) -> None:
    """A source install builds its own image, so its update line keeps --build."""
    run = run_setup_full(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Update: git pull && docker compose up -d --build" in run.proc.stdout


# ── prebuilt pull failure ─────────────────────────────────────────────────────


def _docker_with_failing_pull(error: str) -> str:
    """A docker stub whose `compose pull` prints `error` on stderr and fails.

    The host holds no image, so `image inspect` fails too. Every other
    docker call succeeds, so the build-from-source fallback runs.
    """
    return f"""#!/bin/sh
[ -n "${{DOCKER_LOG:-}}" ] && printf '%s\\n' "$*" >> "$DOCKER_LOG"
[ "$1 $2" = "image inspect" ] && exit 1
if [ "$1 $2" = "compose pull" ]; then
  echo '{error}' >&2
  exit 1
fi
exit 0
"""


def _prebuilt_run_with_pull_error(tmp_path: Path, error: str) -> str:
    run = run_setup_full(
        tmp_path,
        BASE_CONF,
        extra_args=("--prebuilt",),
        stubs={"docker": _docker_with_failing_pull(error)},
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    return run.proc.stdout + run.proc.stderr


def test_a_failed_prebuilt_pull_shows_the_error_of_the_pull(tmp_path: Path) -> None:
    """Pins cloud review 3, I16g: each failed pull printed "No tagged release is
    published yet ... this is expected right now". Releases are published, so a
    DNS, proxy or disk fault read as a missing release. The warning now shows the
    last lines of the pull output, and the build from source still follows.
    """
    error = "Get https://ghcr.io/v2/: dial tcp: lookup ghcr.io: no such host"
    out = _prebuilt_run_with_pull_error(tmp_path, error)
    assert "No tagged release is published yet" not in out
    assert "expected right now" not in out
    assert "The registry refused this tag" not in out
    tail = out.split("The last lines of the pull output follow:", 1)[1]
    assert "    " + error in tail
    assert "Building and starting the stack" in tail
    docker_log = (tmp_path / "docker.log").read_text()
    assert "compose up -d --build" in docker_log


def test_a_prebuilt_pull_of_a_missing_tag_names_the_tag(tmp_path: Path) -> None:
    out = _prebuilt_run_with_pull_error(tmp_path, "Error response from daemon: manifest unknown")
    assert "The registry refused this tag or holds no image for it." in out
    assert "The last lines of the pull output follow:" not in out
    assert "Building and starting the stack" in out


def _image_ref(run: SetupRun) -> str:
    return "ghcr.io/nuk3s/soc-ai:" + env_values(run.env_text)["SOC_AI_IMAGE_TAG"]


def test_prebuilt_uses_an_image_that_is_on_the_host(tmp_path: Path) -> None:
    """Panel 1.6.2, I06: --prebuilt always pulled. On a host with no internet the
    pull failed, also after `docker load`, and --auto then built from source."""
    # The plain stub answers `image inspect` with 0: the image is on the host.
    run = run_setup_full(tmp_path, BASE_CONF, extra_args=("--prebuilt",))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    calls = (tmp_path / "docker.log").read_text().splitlines()
    ref = _image_ref(run)
    assert any(c.startswith("image inspect") and c.endswith(ref) for c in calls), calls
    assert not any(c.startswith("compose pull") or "--build" in c for c in calls), calls
    assert "compose up -d" in [c.strip() for c in calls]
    assert f"The image {ref} is on this host. setup.sh does not pull it." in run.proc.stdout


_NO_IMAGE = """#!/bin/sh
printf '%s\\n' "$*" >> "$DOCKER_LOG"
[ "$1 $2" = "image inspect" ] && exit 1
exit 0
"""


@pytest.mark.parametrize(
    ("tag", "stubs"),
    [
        # The host holds no image of the pin.
        ("", {"docker": _NO_IMAGE}),
        # A copy of the moving tag says nothing about its age.
        ("latest", {}),
    ],
)
def test_negative_control_prebuilt_pulls_an_image_that_it_cannot_use(
    tmp_path: Path, tag: str, stubs: dict[str, str]
) -> None:
    conf = BASE_CONF + (f"SOC_AI_IMAGE_TAG={tag}\n" if tag else "")
    run = run_setup_full(tmp_path, conf, extra_args=("--prebuilt",), stubs=stubs)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    calls = (tmp_path / "docker.log").read_text().splitlines()
    assert "compose pull soc-ai" in calls
    assert "setup.sh does not pull it" not in run.proc.stdout


def test_a_failed_pull_names_the_tag_of_a_kept_env(tmp_path: Path) -> None:
    """With a kept .env the warning read `<unpinned>`, and .env held the pin."""
    error = "Error response from daemon: manifest unknown"
    run = run_setup_full(
        tmp_path,
        BASE_CONF,
        existing_env="SOC_AI_IMAGE_TAG=1.6.1\n",
        extra_args=("--prebuilt",),
        stubs={"docker": _docker_with_failing_pull(error)},
    )
    assert "pull the prebuilt image ghcr.io/nuk3s/soc-ai:1.6.1." in run.proc.stdout


def test_a_denied_socket_is_not_read_as_a_missing_tag(tmp_path: Path) -> None:
    """Negative control for the registry match: "permission denied" on the
    Docker socket is a local fault, so the warning shows the error itself."""
    error = (
        "permission denied while trying to connect to the Docker daemon socket "
        "at unix:///var/run/docker.sock"
    )
    out = _prebuilt_run_with_pull_error(tmp_path, error)
    assert "The registry refused this tag" not in out
    assert "The last lines of the pull output follow:" in out
    assert "connect to the Docker daemon socket" in out


# ── an unreachable grid ───────────────────────────────────────────────────────

# curl on a failed connection: it prints the -w value 000 and exits 7. STUBS
# exits 0, which hid the doubled 000.
_CURL_NO_ANSWER = """#!/bin/sh
case "$*" in *http_code*) printf 000 ;; esac
exit 7
"""


def test_an_unreachable_grid_gets_a_warning_and_no_reachable_line(tmp_path: Path) -> None:
    """The value was 000000, so the test for 000 never matched, and an unreachable
    grid printed "Security Onion reachable (HTTP 000000)."."""
    conf = BASE_CONF.replace("EVENTS_INDEX_PATTERN=logs-*\n", "")
    run = run_setup(tmp_path, conf, stubs={"curl": _CURL_NO_ANSWER})
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "Can't reach SO at https://so.test.lan" in out
    assert "Can't reach Elasticsearch at https://so.test.lan:9200" in out
    assert "reachable (HTTP" not in out
    # No grid type for a grid that gave no answer. The default still lands.
    assert "Single-node grid" not in out
    assert "did not detect the pattern" in out
    assert env_values(run.env_text)["EVENTS_INDEX_PATTERN"] == "logs-*"


def test_negative_control_a_reachable_grid_with_no_alert_is_single_node(tmp_path: Path) -> None:
    curl = """#!/bin/sh
case "$*" in
  *_search*) echo '{"hits":{"total":{"value":0,"relation":"eq"}}}' ;;
  *http_code*) printf 200 ;;
esac
exit 0
"""
    conf = BASE_CONF.replace("EVENTS_INDEX_PATTERN=logs-*\n", "")
    run = run_setup(tmp_path, conf, stubs={"curl": curl})
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "Security Onion reachable (HTTP 200)." in out
    assert "Elasticsearch credentials OK." in out
    assert "Single-node grid" in out


# A grid whose first Elasticsearch address answers, with alerts in the
# cross-cluster indices only. curl gets one URL. A list as one URL gets no answer.
_CURL_FIRST_ADDRESS = """#!/bin/sh
for url; do case "$url" in http*://*) break ;; esac; done
case "$url" in
  "@FIRST@/*:logs-*/_search"*) echo '{"hits":{"total":{"value":1,"relation":"gte"}}}' ;;
  "@FIRST@/logs-*/_search"*) echo '{"hits":{"total":{"value":0,"relation":"eq"}}}' ;;
  "@FIRST@") printf 200 ;;
  *) case "$*" in *http_code*) printf 000 ;; esac; exit 7 ;;
esac
"""


@pytest.mark.parametrize(
    ("value", "first"),
    [
        ("https://a.test.lan:9200", "https://a.test.lan:9200"),
        ("https://a.test.lan:9200, https://b.test.lan:9200", "https://a.test.lan:9200"),
        ('["https://a.test.lan:9200", "https://b.test.lan:9200"]', "https://a.test.lan:9200"),
        ('["https://[2001:db8::1]:9200"]', "https://[2001:db8::1]:9200"),
    ],
)
def test_the_grid_check_reads_the_first_address_of_a_list(
    tmp_path: Path, value: str, first: str
) -> None:
    """The check and the pattern detection gave the whole list to curl as one URL,
    so a multi-node grid got the pattern logs-*."""
    conf = _conf_with("ES_HOSTS", value).replace("EVENTS_INDEX_PATTERN=logs-*\n", "")
    curl = _CURL_FIRST_ADDRESS.replace("@FIRST@", first)
    run = run_setup(tmp_path, conf, stubs={"curl": curl})
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "Elasticsearch credentials OK." in out
    values = env_values(run.env_text)
    assert values["EVENTS_INDEX_PATTERN"] == "*:logs-*"
    assert values["ES_HOSTS"] == value


def test_the_warning_of_an_unreachable_list_names_the_first_address(tmp_path: Path) -> None:
    conf = _conf_with("ES_HOSTS", "https://a.test.lan:9200,https://b.test.lan:9200")
    run = run_setup(tmp_path, conf, stubs={"curl": _CURL_NO_ANSWER})
    assert "Can't reach Elasticsearch at https://a.test.lan:9200 " in run.proc.stdout


# ── true and false forms ──────────────────────────────────────────────────────

_BOOL_KEYS = ("SO_VERIFY_SSL", "LITELLM_VERIFY_SSL", "API_AUTH_REQUIRED")


def _bool_conf(value: str) -> str:
    base = "".join(
        line + "\n" for line in BASE_CONF.splitlines() if line.split("=")[0] not in _BOOL_KEYS
    )
    return base + "".join(f"{k}={value}\n" for k in _BOOL_KEYS)


@pytest.mark.parametrize("value", ["true", "True", "TRUE", "t", "1", "on", "y", "Yes"])
def test_each_true_form_turns_the_three_settings_on(tmp_path: Path, value: str) -> None:
    """LITELLM_VERIFY_SSL=True and API_AUTH_REQUIRED=1 read as false, so --auto
    turned off the TLS check of the gateway and the API login."""
    run = run_setup(tmp_path, _bool_conf(value))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert {k: values[k] for k in _BOOL_KEYS} == dict.fromkeys(_BOOL_KEYS, "true")


@pytest.mark.parametrize("value", ["false", "False", "f", "0", "off", "N", "no"])
def test_each_false_form_turns_the_three_settings_off(tmp_path: Path, value: str) -> None:
    run = run_setup(tmp_path, _bool_conf(value))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert {k: values[k] for k in _BOOL_KEYS} == dict.fromkeys(_BOOL_KEYS, "false")


@pytest.mark.parametrize("key", _BOOL_KEYS)
def test_a_value_that_is_no_boolean_stops_before_env(tmp_path: Path, key: str) -> None:
    conf = re.sub(rf"(?m)^{key}=.*\n", "", BASE_CONF) + f"{key}=enabled\n"
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode != 0
    assert f"{key} must be true or false. The value is 'enabled'." in run.proc.stderr
    assert not (run.workdir / ".env").exists()


def test_a_redaction_value_that_is_no_boolean_stops_before_env(tmp_path: Path) -> None:
    """A mistyped value read as off with no message. A gateway in the network that
    routes to a cloud provider then got the prompts in clear."""
    run = run_setup(tmp_path, BASE_CONF + "ANALYST_CLOUD_REDACTION=ture\n")
    assert run.proc.returncode != 0
    assert "ANALYST_CLOUD_REDACTION must be true or false. The value is 'ture'." in run.proc.stderr
    assert not (run.workdir / ".env").exists()


def test_a_redaction_value_of_env_that_is_no_boolean_stops_before_the_first_question(
    tmp_path: Path,
) -> None:
    run = run_interactive(tmp_path, "y\n", existing_env="ANALYST_CLOUD_REDACTION=ture\n")
    assert run.proc.returncode != 0
    assert "ANALYST_CLOUD_REDACTION must be true or false. The value is 'ture'." in run.proc.stderr
    assert "Security Onion connection:" not in run.proc.stdout
    assert run.env_text.endswith("\nANALYST_CLOUD_REDACTION=ture\n")


def test_a_blank_boolean_takes_the_documented_default(tmp_path: Path) -> None:
    run = run_setup(tmp_path, _bool_conf(""))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert [values[k] for k in _BOOL_KEYS] == ["false", "true", "true"]


# ── a reconfigure of an existing install ──────────────────────────────────────

# The environment of an interactive install with no setup.conf. It gives each
# connection answer, so Enter accepts each question.
_RECONFIGURE_ENV = {
    "SO_HOST": "https://so.test.lan",
    "SO_USERNAME": "analyst",
    "SO_PASSWORD": "hunter2",
    "LITELLM_BASE_URL": "http://llm.test.lan:4000",
    "LITELLM_API_KEY": "placeholder",
    "ANALYST_MODEL": "soc-ai-analyst-test",
}
_OLD_KEY = "a" * 43 + "="
_OLD_PASSWORD = "old-admin-value"
_OLD_SECRETS = f"CONFIG_SECRET_KEY='{_OLD_KEY}'\nBOOTSTRAP_ADMIN_PASSWORD='{_OLD_PASSWORD}'\n"


def run_interactive(
    tmp_path: Path,
    answers: str,
    *,
    env: dict[str, str] | None = None,
    existing_env: str | None = None,
    conf: str | None = None,
    args: tuple[str, ...] = ("--env-only",),
    stubs: dict[str, str] | None = None,
    tls_proxy_stub: bool = False,
) -> SetupRun:
    """An interactive install. *answers* holds the first lines of the input, and
    Enter answers each question after them."""
    workdir = tmp_path / "repo"
    workdir.mkdir()
    for name in ("setup.sh", ".env.example", "pyproject.toml"):
        (workdir / name).write_text((REPO / name).read_text())
    if existing_env is not None:
        base = (REPO / ".env.example").read_text()
        (workdir / ".env").write_text(base + "\n" + existing_env)
    if conf is not None:
        (workdir / "setup.conf").write_text(conf)
    if tls_proxy_stub:
        (workdir / "scripts").mkdir()
        proxy = workdir / "scripts" / "tls-proxy.sh"
        proxy.write_text(TLS_PROXY_STUB)
        proxy.chmod(0o755)
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    for tool, body in {**FULL_STUBS, **(stubs or {})}.items():
        (stubbin / tool).write_text(body)
        (stubbin / tool).chmod(0o755)
    proc = subprocess.run(
        ["bash", "setup.sh", *args],
        cwd=workdir,
        env={
            **_hermetic_env(tmp_path),
            "DOCKER_LOG": str(tmp_path / "docker.log"),
            "TLS_PROXY_LOG": str(tmp_path / "tls-proxy.log"),
            **(_RECONFIGURE_ENV if env is None else env),
        },
        input=answers + "\n" * 200,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    env_file = workdir / ".env"
    return SetupRun(proc, env_file.read_text() if env_file.exists() else "", workdir)


def _active_keys(text: str) -> list[str]:
    return [m.group(1) for m in re.finditer(r"(?m)^([A-Z][A-Z0-9_]*)=", text)]


def test_a_fresh_env_assigns_each_key_one_time(tmp_path: Path) -> None:
    """Panel 1.6.2, I09: .env held a placeholder at the top and the real value 350
    lines below it."""
    run = run_setup(tmp_path, BASE_CONF + "MAXMIND_LICENSE_KEY=placeholder\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    keys = _active_keys(run.env_text)
    assert sorted(k for k in set(keys) if keys.count(k) > 1) == []
    assert "# SO_HOST: see the setup.sh block at the end of this file.\n" in run.env_text
    values = env_values(run.env_text)
    assert values["SO_HOST"] == "https://so.test.lan"
    assert values["MAXMIND_LICENSE_KEY"] == "placeholder"
    # A key that the block does not set keeps its line of the template.
    template = env_values((REPO / ".env.example").read_text())
    assert values["SESSION_TTL_HOURS"] == template["SESSION_TTL_HOURS"]
    assert set(template) <= set(values)


def test_negative_control_a_reconfigure_keeps_a_line_that_was_set_by_hand(tmp_path: Path) -> None:
    line = "MAXMIND_LICENSE_KEY=set-by-hand"
    run = run_interactive(tmp_path, "y\n", existing_env=f"SO_HOST=https://old.test.lan\n{line}\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    lines = run.env_text.splitlines()
    assert "SO_HOST=https://old.test.lan" in lines
    assert line in lines
    assert env_values(run.env_text)["MAXMIND_LICENSE_KEY"] == "set-by-hand"


@pytest.mark.parametrize(
    ("url", "asked"),
    [
        ("http://10.1.1.1:4000", False),
        ("", False),
        ("https://10.1.1.1:4000", True),
        ("HTTPS://10.1.1.1:4000", True),
    ],
)
def test_only_an_https_gateway_gets_the_tls_question(tmp_path: Path, url: str, asked: bool) -> None:
    """Panel 1.6.2, I09: an http:// gateway has no certificate. `read` prints a
    question to a terminal only, so an answer of n shows whether it was asked."""
    env = {**_RECONFIGURE_ENV, "LITELLM_BASE_URL": url}
    # Five questions come before the TLS question of the gateway: the grid URL, its
    # TLS check, the user name, the Elasticsearch URL and the gateway URL.
    run = run_interactive(tmp_path, "\n" * 5 + "n\n", env=env)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert values["LITELLM_VERIFY_SSL"] == ("false" if asked else "true")
    # The answer went to the next question when setup.sh did not ask.
    assert (values["ANALYST_MODEL"] == "n") is not asked


def test_enter_after_a_failed_pull_does_not_build(tmp_path: Path) -> None:
    """Panel 1.6.2, I09: Enter started a build of 3 minutes. The controls are the
    --auto tests above, which still build."""
    run = run_interactive(
        tmp_path,
        "",
        args=("--prebuilt",),
        stubs={"docker": _docker_with_failing_pull("Error response from daemon: manifest unknown")},
    )
    assert run.proc.returncode != 0
    assert "no image to run yet." in run.proc.stderr
    log = (tmp_path / "docker.log").read_text()
    assert "compose pull soc-ai" in log
    assert "--build" not in log


def test_a_reconfigure_keeps_the_key_and_the_admin_password(tmp_path: Path) -> None:
    """A reconfigure with no setup.conf created a new CONFIG_SECRET_KEY, so the
    secrets saved in the console did not decrypt. It printed a new admin password,
    which did not apply."""
    run = run_interactive(tmp_path, "y\n", existing_env=_OLD_SECRETS, args=())
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "Wrote .env" in out
    values = env_values(run.env_text)
    assert values["CONFIG_SECRET_KEY"] == _OLD_KEY
    assert values["BOOTSTRAP_ADMIN_PASSWORD"] == _OLD_PASSWORD
    assert "    Password: unchanged.\n" in out
    assert "save this now" not in out
    assert _OLD_PASSWORD not in out
    assert _OLD_KEY not in out


def test_two_reconfigures_keep_the_values_of_the_managed_block(tmp_path: Path) -> None:
    """The values of an install come from the managed block, which each
    reconfigure removes and writes again."""
    (tmp_path / "a").mkdir()
    first = run_interactive(tmp_path / "a", "")
    assert first.proc.returncode == 0, first.proc.stderr + first.proc.stdout
    old = env_values(first.env_text)
    assert old["CONFIG_SECRET_KEY"]
    assert old["BOOTSTRAP_ADMIN_PASSWORD"]
    (tmp_path / "b").mkdir()
    second = run_interactive(tmp_path / "b", "y\n", existing_env=first.env_text)
    assert second.proc.returncode == 0, second.proc.stderr + second.proc.stdout
    assert "Wrote .env" in second.proc.stdout
    new = env_values(second.env_text)
    for key in ("CONFIG_SECRET_KEY", "BOOTSTRAP_ADMIN_PASSWORD"):
        assert new[key] == old[key], key


@pytest.mark.parametrize(
    "line",
    [
        "CONFIG_SECRET_KEY={key}",
        "CONFIG_SECRET_KEY={key}   # the key of the console",
        'CONFIG_SECRET_KEY="{key}"  # the key of the console',
        "  CONFIG_SECRET_KEY = {key}",
        "export CONFIG_SECRET_KEY='{key}'",
    ],
)
def test_a_reconfigure_reads_a_hand_set_key_line(tmp_path: Path, line: str) -> None:
    run = run_interactive(tmp_path, "y\n", existing_env=line.format(key=_OLD_KEY) + "\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)["CONFIG_SECRET_KEY"] == _OLD_KEY


def test_a_reconfigure_creates_a_key_and_a_password_when_env_holds_none(tmp_path: Path) -> None:
    run = run_interactive(tmp_path, "y\n", existing_env="SO_HOST=x\n", args=())
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    values = env_values(run.env_text)
    assert len(values["CONFIG_SECRET_KEY"]) == 44
    assert values["BOOTSTRAP_ADMIN_PASSWORD"]
    assert "Password: unchanged." not in out
    assert "An admin account that exists keeps its old password." in out


def test_a_key_of_setup_conf_replaces_the_old_key_with_a_warning(tmp_path: Path) -> None:
    new_key = "b" * 43 + "="
    run = run_interactive(
        tmp_path,
        "y\n",
        existing_env=_OLD_SECRETS,
        conf=f"CONFIG_SECRET_KEY={new_key}\nBOOTSTRAP_ADMIN_PASSWORD=\n",
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    values = env_values(run.env_text)
    assert values["CONFIG_SECRET_KEY"] == new_key
    assert values["BOOTSTRAP_ADMIN_PASSWORD"] == _OLD_PASSWORD
    assert "The given CONFIG_SECRET_KEY replaces the key of .env." in run.proc.stdout


_MANAGED_REDACTION = (
    "# >>> soc-ai setup.sh >>>\nANALYST_CLOUD_REDACTION=true\n# <<< soc-ai setup.sh <<<\n"
)


@pytest.mark.parametrize("old", [_MANAGED_REDACTION, "ANALYST_CLOUD_REDACTION=True\n"])
def test_a_reconfigure_keeps_the_redaction(tmp_path: Path, old: str) -> None:
    """A reconfigure removed the line of the managed block, and read a line set by
    hand as off."""
    run = run_interactive(
        tmp_path,
        "y\n",
        env={**_RECONFIGURE_ENV, "LITELLM_BASE_URL": "https://api.example.com"},
        existing_env=old,
    )
    out = run.proc.stderr + run.proc.stdout
    assert run.proc.returncode == 0, out
    assert "The redaction is on." in out
    assert _CLEAR_WARNING not in out
    block = run.env_text.split("# >>> soc-ai setup.sh >>>", 1)[1]
    assert "\nANALYST_CLOUD_REDACTION=true\n" in block


def test_an_off_value_of_setup_conf_applies_over_a_hand_set_line(tmp_path: Path) -> None:
    run = run_interactive(
        tmp_path,
        "y\n",
        existing_env="ANALYST_CLOUD_REDACTION=true\n",
        conf="ANALYST_CLOUD_REDACTION=false\n",
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)["ANALYST_CLOUD_REDACTION"] == "false"


# ── a gateway URL with no scheme ──────────────────────────────────────────────

_NO_SCHEME = "LITELLM_BASE_URL must start with http:// or https://. The value is '{}'."


@pytest.mark.parametrize("url", ["10.1.1.1:4000", "gateway", "ftp://10.1.1.1", "http:/10.1.1.1"])
def test_a_gateway_url_with_no_scheme_stops_the_automatic_install(tmp_path: Path, url: str) -> None:
    """The value went to .env and the build ran. The app then did not start,
    because its settings refuse the value."""
    run = run_setup(tmp_path, _conf_with_gateway(url))
    assert run.proc.returncode != 0
    assert _NO_SCHEME.format(url) in run.proc.stderr
    assert not (run.workdir / ".env").exists()


def test_an_interactive_install_asks_again_for_a_url_with_a_scheme(tmp_path: Path) -> None:
    env = {**_RECONFIGURE_ENV, "LITELLM_BASE_URL": ""}
    # Four questions come before the gateway URL: the grid URL, its TLS check, the
    # user name and the Elasticsearch URL.
    answers = "\n" * 4 + "10.1.1.1:4000\nhttp://10.1.1.1:4000/v1\n"
    run = run_interactive(tmp_path, answers, env=env)
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert out.count(_NO_SCHEME.format("10.1.1.1:4000")) == 1
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == "http://10.1.1.1:4000"


def test_enter_after_a_refused_gateway_url_leaves_it_blank(tmp_path: Path) -> None:
    """The refused value is no default, so Enter does not repeat the question for ever."""
    env = {**_RECONFIGURE_ENV, "LITELLM_BASE_URL": "10.1.1.1:4000"}
    run = run_interactive(tmp_path, "", env=env)
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert out.count(_NO_SCHEME.format("10.1.1.1:4000")) == 1
    assert "No gateway URL." in out
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == ""


def test_negative_control_a_scheme_in_capitals_passes(tmp_path: Path) -> None:
    run = run_setup(tmp_path, _conf_with_gateway("HTTP://10.1.1.1:4000"))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout


# ── the model question ────────────────────────────────────────────────────────


def _curl_with_models(*models: str) -> str:
    body = ",".join(f'{{"id":"{m}"}}' for m in models)
    return f"""#!/bin/sh
case "$*" in
  */v1/models*) printf '%s\\n' '{{"data":[{body}]}}' ;;
  *) echo 000 ;;
esac
exit 0
"""


@pytest.mark.parametrize(
    ("models", "picked"),
    [
        (("alpha-model", "beta-model"), "alpha-model"),
        # A suggestion stays the default.
        (("alpha-model", "deepseek-model"), "deepseek-model"),
    ],
)
def test_enter_at_the_model_question_takes_the_shown_default(
    tmp_path: Path, models: tuple[str, ...], picked: str
) -> None:
    """The question showed [1] with no suggestion, and Enter wrote a blank model."""
    env = {**_RECONFIGURE_ENV, "ANALYST_MODEL": ""}
    run = run_interactive(tmp_path, "", env=env, stubs={"curl": _curl_with_models(*models)})
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Gateway serves 2 models." in run.proc.stdout
    assert env_values(run.env_text)["ANALYST_MODEL"] == picked


# ── the line after the doctor ─────────────────────────────────────────────────


def _docker_with_doctor(rows: str, code: int = 0) -> str:
    """A docker stub whose doctor prints *rows* and exits *code*. The container is up."""
    return f"""#!/bin/sh
case "$*" in
  *"soc_ai doctor"*) printf '{rows}\\n'; exit {code} ;;
  *"ps -q"*) echo 0123456789ab ;;
esac
exit 0
"""


_CLEAN = "Preflight clean."
_READ_WARN = "The doctor found no FAIL line. Read each WARN line above."
_PASS_ROW = "PASS  config             settings loaded. A WARN would show here"


@pytest.mark.parametrize("warn", ["WARN", "\\033[33mWARN"])
def test_a_doctor_with_a_warn_row_is_not_clean(tmp_path: Path, warn: str) -> None:
    """The doctor exits 0 with WARN rows, and setup.sh printed "Preflight clean."."""
    rows = f"{_PASS_ROW}\\n{warn}  gateway redaction  the redaction is off"
    run = run_setup_full(tmp_path, BASE_CONF, stubs={"docker": _docker_with_doctor(rows)})
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "gateway redaction  the redaction is off" in out
    assert _READ_WARN in out
    assert _CLEAN not in out


def test_negative_control_a_doctor_with_pass_rows_is_clean(tmp_path: Path) -> None:
    run = run_setup_full(tmp_path, BASE_CONF, stubs={"docker": _docker_with_doctor(_PASS_ROW)})
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _CLEAN in run.proc.stdout
    assert _READ_WARN not in run.proc.stdout


def test_a_doctor_with_a_fail_row_still_reports_the_failure(tmp_path: Path) -> None:
    """The output goes through tee. The exit code of the doctor must survive it."""
    stub = _docker_with_doctor("WARN  a  b\\nFAIL  config  bad", code=1)
    run = run_setup_full(tmp_path, BASE_CONF, stubs={"docker": stub})
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert "Doctor reported FAIL lines above" in run.proc.stdout
    assert _CLEAN not in run.proc.stdout
    assert _READ_WARN not in run.proc.stdout


def test_the_audit_grant_hint_states_that_the_console_shows_the_reason(tmp_path: Path) -> None:
    """The hint said that an action without the audit grant aborts with no error.
    The card of the action shows the reason."""
    stub = _docker_with_doctor("FAIL  audit write grant  no write\\n", code=1)
    out = run_setup_full(tmp_path, BASE_CONF, stubs={"docker": stub}).proc.stdout
    assert (
        "Without the audit grant, soc-ai stops each acknowledge, escalate and comment, "
        "and the console shows the reason."
    ) in out
    assert "silently aborts" not in out


# ── the backup step ───────────────────────────────────────────────────────────

_BACKUP_COMMAND = "python -m soc_ai backup"
_BACKUP_POSTGRES = (
    "Back up before every upgrade. See docs/DOCKER.md, section PostgreSQL store backup."
)


def test_the_backup_step_of_a_postgresql_store_names_the_section(tmp_path: Path) -> None:
    """The next steps printed `soc-ai backup`, which refuses a PostgreSQL store."""
    run = run_setup_full(tmp_path, BASE_CONF + "STORE_POSTGRES=y\n")
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _BACKUP_POSTGRES in run.proc.stdout
    assert _BACKUP_COMMAND not in run.proc.stdout
    assert "### PostgreSQL store backup" in (REPO / "docs" / "DOCKER.md").read_text()


def test_the_backup_step_of_a_kept_env_reads_the_store_of_env(tmp_path: Path) -> None:
    existing = "SOC_AI_DATABASE_URL='postgresql+asyncpg://soc_ai@db.test.lan:5432/soc_ai'\n"
    run = run_setup_full(tmp_path, BASE_CONF, existing_env=existing)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _BACKUP_POSTGRES in run.proc.stdout
    assert _BACKUP_COMMAND not in run.proc.stdout


def test_negative_control_the_backup_step_of_sqlite_keeps_the_command(tmp_path: Path) -> None:
    run = run_setup_full(tmp_path, BASE_CONF)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert _BACKUP_COMMAND in run.proc.stdout
    assert _BACKUP_POSTGRES not in run.proc.stdout


def test_the_backup_step_writes_a_dated_archive_where_status_reads(tmp_path: Path) -> None:
    """Panel 1.6.2, I03: the step wrote `<data>/backup.tar.gz`, which Status and the
    doctor do not read, and no step copied it off the volume."""
    out = run_setup_full(tmp_path, BASE_CONF).proc.stdout
    assert (
        "soc_ai backup --out /var/lib/soc-ai/data/backups/"
        "soc-ai-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz\n"
    ) in out
    assert (
        "Then copy the archive off this host. See docs/DOCKER.md, section Backup and restore."
    ) in out


# ── --auto on a host with a .env ──────────────────────────────────────────────


def test_auto_with_an_existing_env_states_that_setup_conf_does_not_apply(tmp_path: Path) -> None:
    """--auto printed "Loaded settings from setup.conf" and kept the .env, so a
    changed setup.conf had no effect and no line said so."""
    existing = "SO_HOST=https://old.test.lan\n"
    run = run_setup_full(tmp_path, BASE_CONF + "LLM_ROUTE=2\n", existing_env=existing)
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert "Keeping the existing .env." in out
    assert (
        "setup.sh applies no connection setting of setup.conf. "
        "To apply them, run ./setup.sh with no --auto and answer y."
    ) in out
    assert env_values(run.env_text)["SO_HOST"] == "https://old.test.lan"


def test_a_kept_env_names_the_setup_file_that_was_given(tmp_path: Path) -> None:
    first = run_setup(tmp_path, BASE_CONF)
    assert first.proc.returncode == 0, first.proc.stderr + first.proc.stdout
    assert "applies no connection setting" not in first.proc.stdout
    (first.workdir / "myhost.conf").write_text(BASE_CONF)
    proc = subprocess.run(
        ["bash", "setup.sh", "--auto", "myhost.conf", "--env-only"],
        cwd=first.workdir,
        env=_hermetic_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "applies no connection setting of myhost.conf." in proc.stdout
    assert "run ./setup.sh --config myhost.conf with no --auto" in proc.stdout


def test_the_changelog_limits_the_stops_to_an_install_that_writes_env() -> None:
    release = (REPO / "CHANGELOG.md").read_text().split("\n## [1.6.2]", 1)[1]
    release = release.split("\n## [", 1)[0]
    for title in ("Setup file with `LLM_ROUTE=2`.", "Cloud route of `setup.sh`."):
        entry = " ".join(release.split(f"- **{title}**", 1)[1].split("\n- **", 1)[0].split())
        assert "on a fresh install or a reconfigure" in entry, title
        assert "`./setup.sh --auto` keeps an existing `.env`" in entry, title


# ── installer texts ───────────────────────────────────────────────────────────


def test_the_refresh_question_names_each_cloud_provider(tmp_path: Path) -> None:
    """The refresh reads the Azure prefixes from Microsoft. The question left the
    provider out."""
    script = (REPO / "setup.sh").read_text()
    questions = re.findall(r'_seed_q="([^"]+)"', script)
    assert len(questions) == 2
    assert all("AWS/GCP/Azure/Cloudflare" in q for q in questions), questions


def test_a_model_that_the_gateway_does_not_serve_gets_a_plain_warning(tmp_path: Path) -> None:
    run = run_setup(tmp_path, BASE_CONF, stubs={"curl": _curl_with_models("alpha-model")})
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert (
        "ANALYST_MODEL 'soc-ai-analyst-test' is not in the gateway list. Hunts fail until it is."
    ) in run.proc.stdout


def test_a_failed_model_list_names_the_three_causes(tmp_path: Path) -> None:
    run = run_setup(tmp_path, BASE_CONF)
    assert (
        "setup.sh could not list the gateway models. The gateway is unreachable, "
        "the key is wrong, or the TLS setting does not match."
    ) in run.proc.stdout
    assert "see docs/LESSER_MODELS.md, section Standing one up." in run.proc.stdout


# ── the place of the first admin password ─────────────────────────────────────


def test_the_summary_names_the_place_of_a_kept_password(tmp_path: Path) -> None:
    """The build of the first install failed, so no summary printed the password.
    The reconfigure then printed "Password: unchanged." and named no place."""
    failing_build = '#!/bin/sh\ncase "$*" in *build*) exit 1 ;; esac\nexit 0\n'
    (tmp_path / "a").mkdir()
    first = run_interactive(tmp_path / "a", "", args=(), stubs={"docker": failing_build})
    password = env_values(first.env_text)["BOOTSTRAP_ADMIN_PASSWORD"]
    assert first.proc.returncode != 0
    assert password
    assert "Password:" not in first.proc.stdout
    (tmp_path / "b").mkdir()
    second = run_interactive(tmp_path / "b", "y\n", existing_env=first.env_text, args=())
    out = second.proc.stdout
    assert second.proc.returncode == 0, second.proc.stderr + out
    assert (
        "    Password: unchanged.\n"
        "              The first admin password is BOOTSTRAP_ADMIN_PASSWORD in .env.\n"
    ) in out
    # The openssl stub prints the same word during the certificate step.
    assert password not in out.split("soc-ai is running.", 1)[1]


# ── a grid URL with no scheme ─────────────────────────────────────────────────


def _conf_with(key: str, value: str) -> str:
    """BASE_CONF with one value replaced."""
    conf, count = re.subn(rf"^{key}=.*$", lambda _: f"{key}={value}", BASE_CONF, flags=re.M)
    assert count == 1
    return conf


@pytest.mark.parametrize(
    ("key", "value", "refused"),
    [
        ("SO_HOST", "192.0.2.1", "192.0.2.1"),
        ("SO_HOST", "ftp://so.test.lan", "ftp://so.test.lan"),
        ("ES_HOSTS", "192.0.2.1:9200", "192.0.2.1:9200"),
        ("ES_HOSTS", "https://a.test.lan:9200,b.test.lan:9200", "b.test.lan:9200"),
    ],
)
def test_a_grid_url_with_no_scheme_stops_the_automatic_install(
    tmp_path: Path, key: str, value: str, refused: str
) -> None:
    """Both values went to .env. The settings refuse them, so the app did not
    start after the build."""
    run = run_setup(tmp_path, _conf_with(key, value))
    assert run.proc.returncode != 0
    assert (
        f"{key} must start with http:// or https://. The value is '{refused}'." in run.proc.stderr
    )
    assert not (run.workdir / ".env").exists()


_WHITE_SPACE = "{} must hold no white space. The value is '{}'."
_NO_HOST = "{} must name a host. The value is '{}'."
_BAD_HOST = "The host of {} must be a valid name or address. The value is '{}'."
_BAD_PORT = "The port of {} must be a number up to 65535. The value is '{}'."


@pytest.mark.parametrize("key", ["SO_HOST", "ES_HOSTS", "LITELLM_BASE_URL"])
@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("http://a b:4000", _WHITE_SPACE),
        ("http://", _NO_HOST),
        ("http://:4000", _NO_HOST),
        ("http://user@:4000", _NO_HOST),
        ("http://256.1.1.1", _BAD_HOST),
        ("http://192.0.2.1.5:4000", _BAD_HOST),
        ("http://192.0.2.09", _BAD_HOST),
        ("http://gw.lan.1:4000", _BAD_HOST),
        ("http://[zz]:80", _BAD_HOST),
        ("http://[2001:db8:::1]:80", _BAD_HOST),
        ("http://[2001:db8::1", _BAD_HOST),
        ("http://[1::2::3]", _BAD_HOST),
        ("http://[1:2:3]", _BAD_HOST),
        ("http://[1:2:3:4:5:6:7:8:9]", _BAD_HOST),
        ("http://[1:2:3:4::5:6:7:8]", _BAD_HOST),
        ("http://[1:2:3:4:5:6:7:]", _BAD_HOST),
        ("http://[:1:2:3:4:5:6:7]", _BAD_HOST),
        ("http://[12345::1]", _BAD_HOST),
        ("http://[::1.2.3.999]", _BAD_HOST),
        ("http://[::1.2.3.4:5]", _BAD_HOST),
        ("http://gw%lan:4000", _BAD_HOST),
        ("http://gw<lan", _BAD_HOST),
        ("http://gw|lan", _BAD_HOST),
        ("http://gw^lan", _BAD_HOST),
        ("http://gw.lan:port", _BAD_PORT),
        ("http://gw.lan:65536", _BAD_PORT),
        ("http://[2001:db8::1]:port/v1", _BAD_PORT),
    ],
)
def test_a_url_that_the_settings_refuse_stops_the_automatic_install(
    tmp_path: Path, key: str, value: str, message: str
) -> None:
    """These values went to .env, and the app did not start. The message for
    http:// named the value 'http:', which the operator did not type."""
    run = run_setup(tmp_path, _conf_with(key, value))
    assert run.proc.returncode != 0
    assert message.format(key, value) in run.proc.stderr
    assert not (run.workdir / ".env").exists()
    with pytest.raises(ValidationError):
        TypeAdapter(AnyHttpUrl).validate_python(value)


@pytest.mark.parametrize(
    "value",
    [
        "http://gw.lan",
        "http://gw.lan:4000/api",
        "http://user:changeme@gw.lan:4000",
        "http://[2001:db8::1]:4000/",
        "http://[2001:db8::1]",
        "http://gw.lan/a:b",
        "http://gw.lan/a%20b|c",
        "http://us%40er:changeme@gw.lan:4000",
        "http://192.0.2.255:4000",
        "http://192.0.2.1.:4000",
        "http://010.1.2.3:4000",
        "http://1.gw_2.lan",
        "http://bücher.lan:4000",
        "http://[::ffff:192.0.2.1]:4000",
        "http://[2001:db8:1:2:3:4:5:6]:4000",
        "http://[2001:db8:1:2:3:4:192.0.2.1]:4000",
        "http://[2001:DB8:1::]:4000",
        "http://[1:2:3:4:5:6:7::]:4000",
        "http://[::]:4000",
    ],
)
def test_negative_control_a_url_that_the_settings_take_passes(tmp_path: Path, value: str) -> None:
    conf = _conf_with("LITELLM_BASE_URL", value) + "ANALYST_CLOUD_REDACTION=true\n"
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == value.rstrip("/")
    TypeAdapter(AnyHttpUrl).validate_python(value)


@pytest.mark.parametrize("value", ["http://v1", "https://v1/", "http:///v1"])
def test_the_message_for_a_base_with_no_host_shows_the_typed_value(
    tmp_path: Path, value: str
) -> None:
    """The message for http://v1 named the value 'http:/', which is the base
    after the cut of /v1."""
    run = run_setup(tmp_path, _conf_with("LITELLM_BASE_URL", value))
    assert run.proc.returncode != 0
    assert f"The value is '{value}'." in run.proc.stderr
    assert "LITELLM_BASE_URL must name a host" in run.proc.stderr
    assert not (run.workdir / ".env").exists()


def test_an_interactive_install_asks_again_for_a_gateway_url_with_a_bad_port(
    tmp_path: Path,
) -> None:
    env = {**_RECONFIGURE_ENV, "LITELLM_BASE_URL": ""}
    answers = "\n" * 4 + "http://gw.lan:port\nhttp://gw.lan:4000\n"
    run = run_interactive(tmp_path, answers, env=env)
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    assert out.count(_BAD_PORT.format("LITELLM_BASE_URL", "http://gw.lan:port")) == 1
    assert env_values(run.env_text)["LITELLM_BASE_URL"] == "http://gw.lan:4000"


@pytest.mark.parametrize(
    ("grid", "default"),
    [
        ("https://so.test.lan:8443", "https://so.test.lan:9200"),
        ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:9200"),
        ("https://[2001:db8::1]", "https://[2001:db8::1]:9200"),
    ],
)
def test_the_default_elasticsearch_url_drops_the_port_of_the_grid_url(
    tmp_path: Path, grid: str, default: str
) -> None:
    """The default was the grid URL with :9200 after its port. The port check
    refuses such a value, and Enter at the question then asks for ever."""
    conf = _conf_with("SO_HOST", grid).replace("ES_HOSTS=https://so.test.lan:9200\n", "")
    assert "ES_HOSTS" not in conf
    run = run_setup(tmp_path, conf)
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)["ES_HOSTS"] == default


def test_an_interactive_install_asks_again_for_the_grid_urls(tmp_path: Path) -> None:
    env = {**_RECONFIGURE_ENV, "SO_HOST": ""}
    # The grid URL twice, the TLS check and the user name, then the
    # Elasticsearch URL twice.
    answers = "192.0.2.1\nhttps://192.0.2.1\n\n\n192.0.2.1:9200\n\n"
    run = run_interactive(tmp_path, answers, env=env)
    out = run.proc.stdout
    assert run.proc.returncode == 0, run.proc.stderr + out
    sentence = "{} must start with http:// or https://. The value is '{}'."
    assert out.count(sentence.format("SO_HOST", "192.0.2.1")) == 1
    assert out.count(sentence.format("ES_HOSTS", "192.0.2.1:9200")) == 1
    values = env_values(run.env_text)
    assert values["SO_HOST"] == "https://192.0.2.1"
    assert values["ES_HOSTS"] == "https://192.0.2.1:9200"


@pytest.mark.parametrize(
    "value",
    [
        "HTTPS://a.test.lan:9200",
        "https://a.test.lan:9200, https://b.test.lan:9200",
        '["https://a.test.lan:9200", "https://b.test.lan:9200"]',
        "https://[2001:db8::1]:9200",
    ],
)
def test_negative_control_each_list_form_of_the_settings_passes(tmp_path: Path, value: str) -> None:
    run = run_setup(tmp_path, _conf_with("ES_HOSTS", value))
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)["ES_HOSTS"] == value


@pytest.mark.parametrize(
    "value",
    [
        "[https://a.test.lan:9200]",
        "['https://a.test.lan:9200']",
        '["https://a.test.lan:9200",]',
        '["https://a.test.lan:9200"',
        "[]",
    ],
)
def test_a_broken_json_list_stops_the_automatic_install(tmp_path: Path, value: str) -> None:
    """The brackets and the quotes went before the check, so such a value passed to
    .env. The settings refuse it, and the app did not start."""
    run = run_setup(tmp_path, _conf_with("ES_HOSTS", value))
    assert run.proc.returncode != 0
    sentence = "ES_HOSTS must be a comma list or a JSON list of quoted URLs. The value is '{}'."
    assert sentence.format(value) in run.proc.stderr
    assert not (run.workdir / ".env").exists()


# ── a value of .env that setup.sh cannot write back ───────────────────────────

_UNSAFE_ENV_VALUES = [
    ("BOOTSTRAP_ADMIN_PASSWORD", "\"old'admin'value\""),
    ("BOOTSTRAP_ADMIN_PASSWORD", "old\\admin"),
    ("CONFIG_SECRET_KEY", '"old\'key"'),
]


@pytest.mark.parametrize(("key", "value"), _UNSAFE_ENV_VALUES)
def test_an_unsafe_value_of_env_stops_before_the_first_question(
    tmp_path: Path, key: str, value: str
) -> None:
    """The stop came after all the questions, and the message did not name .env."""
    run = run_interactive(tmp_path, "y\n", existing_env=f"{key}={value}\n")
    assert run.proc.returncode != 0
    assert (
        f"{key} in .env contains a single quote or a backslash. setup.sh cannot keep that value. "
        f"Set another value for {key} in .env or in setup.conf."
    ) in run.proc.stderr
    assert "Security Onion connection:" not in run.proc.stdout
    assert value.strip('"') not in run.proc.stderr + run.proc.stdout
    assert run.env_text.endswith(f"\n{key}={value}\n")


@pytest.mark.parametrize(("key", "value"), _UNSAFE_ENV_VALUES)
def test_a_value_of_setup_conf_replaces_an_unsafe_value_of_env(
    tmp_path: Path, key: str, value: str
) -> None:
    run = run_interactive(
        tmp_path, "y\n", existing_env=f"{key}={value}\n", conf=f"{key}=new-value\n"
    )
    assert run.proc.returncode == 0, run.proc.stderr + run.proc.stdout
    assert env_values(run.env_text)[key] == "new-value"


@pytest.mark.parametrize("key", ["CONFIG_SECRET_KEY", "BOOTSTRAP_ADMIN_PASSWORD"])
def test_conf_example_states_that_a_reconfigure_keeps_the_secret(key: str) -> None:
    """The comments said that a blank value always gives a new one."""
    lines = (REPO / "setup.conf.example").read_text().splitlines()
    comment = lines[lines.index(f"{key}=") - 1]
    assert comment.startswith("# ")
    assert comment.endswith("A reconfigure keeps the value of .env.")


# ── the recorded install walkthrough ──────────────────────────────────────────


_ANSI_CODE = re.compile(r"\x1b\[[0-9;]*m")


def test_the_walkthrough_shows_the_texts_of_setup(tmp_path: Path) -> None:
    """The recording kept two texts that setup.sh no longer prints."""
    setup = (REPO / "setup.sh").read_text()
    cast = (REPO / "docs" / "demo" / "install-walkthrough.cast").read_text()
    output = "".join(json.loads(line)[2] for line in cast.splitlines()[1:])
    for start in ("For an install with no backend", "Turn it off in "):
        text = next(line for line in setup.splitlines() if start in line)
        text = text[text.index(start) :].rstrip('"')
        assert text in output, text
    # The recording shows the TLS question of the gateway, so its gateway is https.
    question = "Verify the gateway's TLS cert? (No for a self-signed gateway)"
    assert question in setup
    assert question in output
    assert re.search(r"Gateway URL, .*?: https://", _ANSI_CODE.sub("", output))
    # The script beside the recording makes the same recording. The script reads
    # the version from pyproject.toml, two folders up. The scratch copy holds the
    # version of the recording, so a version bump alone does not fail this test.
    script = tmp_path / "docs" / "demo" / "make_walkthrough_cast.py"
    script.parent.mkdir(parents=True)
    script.write_text((REPO / "docs" / "demo" / "make_walkthrough_cast.py").read_text())
    version = re.search(r'"version": ?"(\d+\.\d+\.\d+)"', output)
    assert version, "the recording shows no version"
    (tmp_path / "pyproject.toml").write_text(f'[project]\nversion = "{version.group(1)}"\n')
    subprocess.run([sys.executable, str(script)], check=True, capture_output=True, timeout=60)
    assert (script.parent / "install-walkthrough.cast").read_text() == cast
