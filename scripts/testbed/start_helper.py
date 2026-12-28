"""The steps of scripts/testbed/start.sh that a shell does badly.

Subcommands:
  answers URL              succeed when the address gives a 200 in 5 seconds
  check-addresses URL...   refuse a grid or model address outside this machine
  check-fake KIND URL      refuse a server that is not the fake grid or the scripted model
  check-alerts             compare the count of the grid with the fixture file
  check-ports PORT...      refuse a port that is in use on 127.0.0.1
  check-demo OPTION...     refuse an option when SOC_AI_DEMO is on
  check-store --store DB   refuse a store whose saved settings leave this machine
  credentials              write credentials.txt with mode 0600
  accounts                 make the admin and the two analysts through the API
  model-mode URL MODE      set the mode of the scripted model
  model-state URL          print the mode and the type of the answers of the scripted model

Each subcommand that sends a request refuses an address that is not on this machine,
and an address with a user name. It refuses before any connection and any name lookup, and it follows no redirect.

Standard library only. No subcommand prints a password.
"""

from __future__ import annotations

import argparse
import http.client
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import sys
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# The settings that name a grid or a model (soc_ai/config.py).
ADDRESS_SETTINGS = ("es_hosts", "so_host", "litellm_base_url")
ACCOUNTS = (("admin", "admin"), ("analyst1", "analyst"), ("analyst2", "analyst"))
MODEL_MODES = ("normal", "garbage", "slow")
ANSWER_KINDS = ("fixed", "varied")
# The file in which the app puts its first admin password
# (soc_ai/bootstrap_credential.py).
SIDECAR = "bootstrap-admin-password.txt"
PROBE_LIMIT_S = 5
# Each subcommand that sends a request, and the argument with its address.
SENDERS = {
    "answers": "url",
    "check-fake": "url",
    "check-alerts": "url",
    "model-mode": "url",
    "model-state": "url",
    "accounts": "base",
}
TRUE_WORDS = {"1", "true", "t", "yes", "y", "on"}  # the words that the app reads as true


def has_user_name(url: str) -> bool:
    """True when ``url`` has a part for a user name before the host."""
    try:
        return "@" in urlsplit(url).netloc
    except ValueError:
        return False


def is_loopback(url: str) -> bool:
    """True when ``url`` is an http address of this machine with no user name."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        _ = parts.port  # a bad port raises here
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"}:
        return False
    if has_user_name(url):
        # urllib keeps the user name in the host, and it looks up the whole text as a name.
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def address_fault(addresses: Iterable[str], far: str = "is not on this machine") -> str | None:
    """Why the testbed refuses the first bad address, as the end of a sentence, or None."""
    for url in addresses:
        if has_user_name(url):
            return "holds a user name"
        if not is_loopback(url):
            return far
    return None


def _addresses(raw: str) -> list[str]:
    """The addresses of one setting: one URL, a comma list, or a JSON list."""
    try:
        value = json.loads(raw)
    except ValueError:
        value = raw
    items = value if isinstance(value, list) else str(value).split(",")
    return [str(item).strip() for item in items if str(item).strip()]


def _refuse_remote(pairs: Iterable[tuple[str, str]]) -> int:
    code = 0
    for name, raw in pairs:
        fault = address_fault(_addresses(raw), far="is not an address of this machine")
        if fault is not None:
            # The value can hold a user name or a password, so it stays out.
            print(
                f"REFUSED: {name} {fault}. "
                "The testbed accepts only a loopback address with no user name.",
                file=sys.stderr,
            )
            code = 2
    return code


def check_addresses(urls: list[str]) -> int:
    """Refuse an option or an environment variable that names another machine."""
    pairs = [("the given address", url) for url in urls if url]
    # The settings of the app ignore the case of a name, so this check does too.
    pairs += [
        (f"{name} in the environment", value)
        for name, value in os.environ.items()
        if name.lower() in ADDRESS_SETTINGS
    ]
    return _refuse_remote(pairs)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect can name another machine, so it counts as an error answer."""

    def redirect_request(self, *_args: Any, **_more: Any) -> None:
        return None


def local_opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    """An opener for a checked address. It uses no proxy and follows no redirect."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, *handlers)


def _direct_get(url: str) -> bytes | None:
    """The body of a plain 200 answer of this machine, and None for each other answer."""
    parts = urlsplit(url)
    kind = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    # http.client follows no redirect and reads no proxy setting.
    connection = kind(parts.hostname or "", parts.port, timeout=10)
    try:
        connection.request("GET", parts.path)
        answer = connection.getresponse()
        return answer.read() if answer.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def _direct_json(url: str) -> Any:
    """The JSON of a plain 200 answer of this machine, and None for each other answer."""
    body = _direct_get(url)
    try:
        return None if body is None else json.loads(body)
    except ValueError:
        return None


def answers(url: str) -> int:
    """0 when the address gives a whole 200 answer in time, and 1 otherwise."""

    def stop(_signal: int, _frame: object) -> None:
        raise TimeoutError

    # The timeout of a socket starts again at each byte. The alarm covers the whole request.
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(PROBE_LIMIT_S)
    try:
        return 1 if _direct_get(url) is None else 0
    finally:
        signal.alarm(0)


def check_fake(kind: str, base: str) -> int:
    """Refuse a server that does not give the answer that only our fake gives.

    A status alone proves nothing: a web console answers each path with a
    redirect, and the fake grid without --testbed answers each path with a 200.
    """
    if kind == "grid":
        found = _direct_json(f"{base}/__writes")
        good = (
            isinstance(found, dict)
            and isinstance(found.get("writes"), list)
            and found.get("count") == len(found["writes"])
        )
        name = "a fake grid with --testbed"
    else:
        found = _direct_json(f"{base}/__mode")
        good = isinstance(found, dict) and found.get("mode") in MODEL_MODES
        name = "the scripted model"
    if not good:
        print(f"REFUSED: the given address is not {name}.", file=sys.stderr)
        return 2
    return 0


def check_alerts(base: str, fixtures: Path) -> int:
    """Compare the documents that the grid serves with the documents of the file."""
    query = {"size": 0, "track_total_hits": True, "query": {"match_all": {}}}
    request = urllib.request.Request(
        f"{base}/logs-*/_search",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json"},
    )
    opener = local_opener()
    try:
        data = json.loads(fixtures.read_text(encoding="utf-8"))
        want = len(data["alerts"]) + len(data["documents"])
        with opener.open(request, timeout=60) as answer:
            held = json.load(answer)["hits"]["total"]["value"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: the count of the alerts failed: {type(exc).__name__}.", file=sys.stderr)
        return 1
    if held != want:
        print(f"ERROR: the grid holds {held} of {want} documents.", file=sys.stderr)
        return 1
    return 0


def demo_is_on() -> bool:
    """Whether this process belongs to the public demo."""
    # The settings of the app ignore the case of a name, so this check does too.
    return any(
        name.lower() == "soc_ai_demo" and value.strip().lower() in TRUE_WORDS
        for name, value in os.environ.items()
    )


def check_demo(options: list[str]) -> int:
    """Refuse the options of the testbed in the public demo."""
    if not demo_is_on():
        return 0
    print(
        f"REFUSED: SOC_AI_DEMO is on, and the public demo takes no {' and no '.join(f'--{o}' for o in options)}.",
        file=sys.stderr,
    )
    return 2


def set_model_mode(base: str, mode: str) -> int:
    """Set the mode of the scripted model on this machine."""
    request = urllib.request.Request(f"{base}/__mode/{mode}", data=b"", method="POST")
    opener = local_opener()
    try:
        with opener.open(request, timeout=10) as answer:
            return 0 if json.load(answer).get("mode") == mode else 1
    except (OSError, ValueError) as exc:
        print(f"ERROR: the model did not take its mode: {type(exc).__name__}.", file=sys.stderr)
        return 1


def model_state(base: str) -> int:
    """Print the state of the scripted model. The model does not give its start number."""
    found = [_direct_json(f"{base}/{name}") for name in ("__mode", "__answers")]
    mode, kind = (
        str(answer.get(key)) if isinstance(answer, dict) else ""
        for answer, key in zip(found, ("mode", "answers"), strict=True)
    )
    if mode not in MODEL_MODES or kind not in ANSWER_KINDS:
        print("ERROR: the model did not give its state.", file=sys.stderr)
        return 1
    print(f"Model mode: {mode}. Answers: {kind}.")
    return 0


def check_ports(ports: list[int]) -> int:
    code = 0
    for port in ports:
        with socket.socket() as probe:
            # Without this option a port that closed a moment ago looks busy.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                print(f"REFUSED: port {port} is in use. Give another --port-base.", file=sys.stderr)
                code = 2
    return code


def check_store(store: Path) -> int:
    """Refuse a reused store in which an admin saved an address of another machine."""
    if not store.exists():
        return 0
    marks = ", ".join("?" for _ in ADDRESS_SETTINGS)
    try:
        db = sqlite3.connect(f"{store.resolve().as_uri()}?mode=ro", uri=True)
        try:
            rows = db.execute(
                f"SELECT key, value FROM config_overrides WHERE key IN ({marks})", ADDRESS_SETTINGS
            ).fetchall()
        finally:
            db.close()
    except sqlite3.Error as exc:
        print(f"REFUSED: the store does not answer: {exc}.", file=sys.stderr)
        return 2
    return _refuse_remote((f"the saved setting {key}", value) for key, value in rows)


def read_credentials(path: Path) -> dict[str, str]:
    """The passwords of credentials.txt by user name."""
    found: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1] in {"admin", "analyst"}:
            found[fields[0]] = fields[2]
    return found


def write_credentials(path: Path, url: str) -> int:
    """Write the file. A file of an earlier start keeps its passwords."""
    known = read_credentials(path) if path.exists() else {}
    lines = ["# The accounts of one soc-ai testbed: user name, role, password.", f"# {url}"]
    lines += [
        f"{name} {role} {known.get(name) or secrets.token_hex(12)}" for name, role in ACCOUNTS
    ]
    fresh = path.with_name(f".{path.name}.new")
    fresh.unlink(missing_ok=True)
    # Born 0600, so no other user can read it at any moment.
    fd = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    fresh.replace(path)
    return 0


class ApiError(RuntimeError):
    """The app refused a request. The text holds no request body."""


class Api:
    """A signed-in session on the API of the app."""

    def __init__(self, base: str, wait_s: float = 30) -> None:
        self._base = base
        self._wait_s = wait_s
        self._opener = local_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, path: str, body: dict[str, str] | None = None) -> Any:
        request = urllib.request.Request(
            f"{self._base}/api/v1{path}",
            data=None if body is None else json.dumps(body).encode(),
            # The app refuses a cookie write without the origin of its own console.
            headers={"Content-Type": "application/json", "Origin": self._base},
        )
        try:
            with self._opener.open(request, timeout=self._wait_s) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as exc:
            raise ApiError(f"{path} answered {exc.code}{_reason(exc.read())}") from None
        except (OSError, ValueError) as exc:
            raise ApiError(f"{path} gave no usable answer: {type(exc).__name__}") from None


def _reason(raw: bytes) -> str:
    """The machine reason of an API refusal, and nothing else of the body."""
    try:
        reason = json.loads(raw)["detail"]["reason"]
    except (ValueError, KeyError, TypeError):
        return ""
    return f" ({reason})" if re.fullmatch(r"[a-z_]+", str(reason)) else ""


def make_accounts(file: Path, base: str, store_dir: Path) -> int:
    """Give the bootstrap admin its password, then create the analysts."""
    passwords = read_credentials(file)
    sidecar = store_dir / SIDECAR
    api = Api(base)
    try:
        if sidecar.exists():
            first = sidecar.read_text(encoding="utf-8").strip()
            api.call("/login", {"username": "admin", "password": first})
            api.call(
                "/me/password", {"current_password": first, "new_password": passwords["admin"]}
            )
            api = Api(base)
        api.call("/login", {"username": "admin", "password": passwords["admin"]})
        present = {user["username"] for user in api.call("/config/users")["users"]}
        for name, role in _analysts():
            if name not in present:
                api.call(
                    "/config/users", {"username": name, "password": passwords[name], "role": role}
                )
        api.call("/logout", {})
        for name, _role in _analysts():
            seat = Api(base)
            seat.call("/login", {"username": name, "password": passwords[name]})
            seat.call("/logout", {})
    except ApiError as exc:
        print(f"ERROR: {exc}.", file=sys.stderr)
        return 1
    return 0


def _analysts() -> Iterator[tuple[str, str]]:
    return ((name, role) for name, role in ACCOUNTS if name != "admin")


def main() -> int:
    parser = argparse.ArgumentParser(description="The helper of scripts/testbed/start.sh.")
    sub = parser.add_subparsers(dest="command", required=True)
    probe = sub.add_parser("answers")
    probe.add_argument("url")
    addresses = sub.add_parser("check-addresses")
    addresses.add_argument("urls", nargs="*")
    fake = sub.add_parser("check-fake")
    fake.add_argument("kind", choices=("grid", "model"))
    fake.add_argument("url")
    alerts = sub.add_parser("check-alerts")
    alerts.add_argument("--url", required=True)
    alerts.add_argument("--fixtures", type=Path, required=True)
    ports = sub.add_parser("check-ports")
    ports.add_argument("ports", nargs="+", type=int)
    demo = sub.add_parser("check-demo")
    demo.add_argument("options", nargs="+")
    mode = sub.add_parser("model-mode")
    mode.add_argument("url")
    mode.add_argument("mode", choices=MODEL_MODES)
    state = sub.add_parser("model-state")
    state.add_argument("url")
    store = sub.add_parser("check-store")
    store.add_argument("--store", type=Path, required=True)
    creds = sub.add_parser("credentials")
    creds.add_argument("--file", type=Path, required=True)
    creds.add_argument("--url", required=True)
    accounts = sub.add_parser("accounts")
    accounts.add_argument("--file", type=Path, required=True)
    accounts.add_argument("--base", required=True)
    accounts.add_argument("--store-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.command in SENDERS:
        fault = address_fault([getattr(args, SENDERS[args.command])])
        if fault is not None:
            # The address can hold a user name or a password, so it stays out.
            print(f"REFUSED: the given address {fault}. No request was sent.", file=sys.stderr)
            return 2
    if args.command == "answers":
        return answers(args.url)
    if args.command == "check-addresses":
        return check_addresses(args.urls)
    if args.command == "check-fake":
        return check_fake(args.kind, args.url)
    if args.command == "check-alerts":
        return check_alerts(args.url, args.fixtures)
    if args.command == "check-ports":
        return check_ports(args.ports)
    if args.command == "check-demo":
        return check_demo(args.options)
    if args.command == "model-mode":
        return set_model_mode(args.url, args.mode)
    if args.command == "model-state":
        return model_state(args.url)
    if args.command == "check-store":
        return check_store(args.store)
    if args.command == "credentials":
        return write_credentials(args.file, args.url)
    return make_accounts(args.file, args.base, args.store_dir)


if __name__ == "__main__":
    sys.exit(main())
