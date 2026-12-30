"""Two visitors of the interactive demo: each read page, and one real use of each open write.

``RECIPES`` holds one entry for each open route of ``soc_ai/demo/open_routes.py``. An
entry brings the copy of its visitor into the state that the route needs, and then
sends the request. The route must succeed, because a write that the product refuses
proves nothing. ``read_pages`` reads each GET route of the app for one visitor.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import itertools
import json
import re
import sqlite3
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

import httpx
from soc_ai.api.webui import routes_hosts
from soc_ai.audit.origin import BULK_PRESS
from soc_ai.campaigns import decisions
from soc_ai.demo import edge, limits
from soc_ai.demo.hunt_replay import recorded_questions
from soc_ai.demo.open_routes import DEMO_ROUTES, find_route
from soc_ai.demo.sandbox import Copy
from soc_ai.so_client import inventory
from soc_ai.store.auth import utcnow
from soc_ai.store.models import AuthorizedActivity, Hunt, Investigation
from soc_ai.webui import bulk_verbs, hunt_manager

from tests.demo_app import Demo, touch
from tests.test_demo_model import running

API = "/api/v1/"

# Records of the sample data (soc_ai/demo/fixtures.json).
EMOTET = "01DEMOPGZVMA2X3SZFE25S10GS"  # a true positive with an escalate that waits
URLHAUS = "01DEMOP3XD42HDDHRAK52AD0PH"  # the same, for the actions that a visitor dismisses
CERTUTIL = "01DEMOJDM1BMQCEXGR30GA5FAB"  # needs more info, and it waits
PREVIEW = "01DEMOQJYD4QKXZYF4QBMJ7W5V"  # needs more info, and it waits
DUCKDNS = "01DEMO7C4TTN4E7W99ZWHG3MTX"  # needs more info, and it waits
FAILED = "01DEMODSC002931CYDZFNHTV9P"  # it ended with an error
PSEXEC = "01DEMOMN84EQQ566EMY50AFMFS"  # in campaign 1
FINDING = "01DEMO3ZZNW0J3KXFY17PKH46Y"  # the investigation of a finding of a hunt
TXT_RULE = "ET MALWARE Potential DNS Command and Control via TXT queries"
SQL_RULE = "ET WEB_SPECIFIC_APPS Possible SQL Injection UNION SELECT"
SMB_RULE = "ET POLICY SMB2 NT Create AndX Request For an Executable File"
EMOTET_RULE = "ETPRO TROJAN Win32/Emotet CnC Activity (POST)"
TOMCAT_ALERT = "wBNHh2s4DB1EM2CndVTm"
CLAIMED_ALERT = "1N6cTp8BwxVkvmc70vqC"
HOST = "10.20.0.20"
OPEN_LEAD = 8


def rule_key(name: str) -> str:
    return base64.urlsafe_b64encode(name.encode()).decode().rstrip("=")


# -- the read pages --------------------------------------------------------------

# The values of the path parameters. Each name that a GET route can hold has a row, so
# a new parameter fails ``page_list`` until somebody names its values here.
_VALUES: dict[str, tuple[str, ...]] = {
    "inv_id": (EMOTET, URLHAUS, CERTUTIL, PREVIEW, DUCKDNS, FAILED, PSEXEC, FINDING),
    "index": ("0",),
    "campaign_id": ("1", "2", "3"),
    "lead_id": ("1", "4", "5", "8"),
    "rule_key": tuple(rule_key(name) for name in (SQL_RULE, SMB_RULE, TXT_RULE)),
    "gap_id": ("1",),
    "press_id": ("1", "2"),
    "hunt_id": ("01DEMOAQ81XH3QPKAXE1JTTF2E", "01DEMO53ZM5YP0H3J7MHA2PW5C"),
    "analytic_id": ("profile-connection-rate-collapsed",),
    "backtest_id": ("1",),
    "ip": (HOST,),
    "value": (HOST,),
    "key": ("10.20.0.50",),
    "event_id": (TOMCAT_ALERT,),
    "proposal_id": ("1",),
    "case_id": ("a-case",),
}
# The query of a route that asks for one, and the other forms of the large lists.
_QUERIES: dict[str, tuple[str, ...]] = {
    "alerts": ("", "?range=30d", "?range=30d&hide_acked=true", "?range=30d&q=10.20.0.30"),
    "alerts/siblings": (f"?inv_id={EMOTET}",),
    "alerts/events": (f"?range=30d&rule_name={quote(SQL_RULE)}",),
    "alerts/representative": (f"?range=30d&rule_name={quote(TXT_RULE)}",),
    "investigations": ("", "?limit=200&archived=include", "?needs_you=true", "?q=ws-sales"),
    "leads": ("", "?status=all&archived=include"),
    "campaigns": ("", "?archived=include"),
    "hunts": ("", "?archived=include"),
    "needs-you/items": ("", "?archived=only"),
    "authorized-activity": ("?ended=true",),
    "hunts/observations": (f"?entity={HOST}",),
    "hosts/resolve": (f"?value={HOST}",),
    "hosts/names": (f"?ip={HOST}",),
    "hosts/last-events": (f"?ip={HOST}",),
    "search/entities": ("?q=ws-",),
    "campaigns/1/exclude-scope": (f"?runId={PSEXEC}",),
    "campaigns/2/exclude-scope": ("?runId=01DEMOD76ECJH7M1PRCCFE1TEM",),
    "campaigns/3/exclude-scope": ("?runId=01DEMO6QGRPTFQQ8X2EWN2YSBW",),
}
# The state of the copy of the visitor who asks. It is not a page of the sample data.
_OWN_STATE = "/api/v1/demo-status"


def page_list(app: Any) -> list[str]:
    """One address or more for each GET route of the app."""
    pages: list[str] = []
    for route in app.routes:
        path = getattr(route, "path", "")
        if "GET" not in (getattr(route, "methods", None) or ()) or path in ("/", _OWN_STATE):
            continue
        filled = [path]
        for name in re.findall(r"\{(\w+)\}", path):
            assert name in _VALUES, f"name the values of {name} in tests/demo_abuse.py: {path}"
            filled = [
                part.replace(f"{{{name}}}", quote(value, safe=""))
                for part in filled
                for value in _VALUES[name]
            ]
        for part in filled:
            pages += [part + query for query in _QUERIES.get(part.removeprefix(API), ("",))]
    return pages


# A time, an age, or a number that moves with the clock.
_CLOCK = re.compile(
    r"\d{4}-\d\d-\d\d[T ][\d:.]+(?:Z| UTC|[+-]\d\d:\d\d)?"
    r'|"(?:now|\d+[smhd])"|\b\d+ (?:second|minute)s?\b'
    # The value 0 stays, because a write can make it.
    r'|(?<="weight":)(?!0(?:\.0)?[,}])[\d.]+'
    r'|(?<="weight_now":)(?!0(?:\.0)?[,}])[\d.]+'
    r'|(?<="stale_hours":)[\d.]+'
    # The age of a hunt that runs, and of a health check.
    r'|(?<="elapsedLabel":")[^"]+|(?<="elapsedSec":)\d+|(?<="elapsed_sec":)\d+|(?<="age_s":)[\d.]+'
    r'|(?<="elapsed_ms":)\d+|(?<=types at weight )[\d.]+|(?<=type at weight )[\d.]+'
)


def plain(path: str, answer: httpx.Response) -> str:
    """The status and the text of an answer with no time in it."""
    text = answer.text
    if path.partition("?")[0] == "/api/v1/hosts" and answer.status_code == 200:
        # The records of the history go on, and this page sorts by the last one.
        body = answer.json()
        body["rows"].sort(key=lambda row: str(row["key"]))
        text = json.dumps(body, separators=(",", ":"))
    return f"{answer.status_code} {_CLOCK.sub('#', unquote(text))}"


async def read_pages(client: httpx.AsyncClient, pages: list[str]) -> dict[str, str]:
    return {path: plain(path, await client.get(path)) for path in pages}


async def reader_pages(demo: Demo, pages: list[str]) -> dict[str, str]:
    """The pages of a visitor with no copy, with no answer from the shared cache."""
    demo.edge.cache.__init__(demo.clock)  # type: ignore[misc]
    async with demo.visitor() as reader:
        return await read_pages(reader, pages)


def differences(one: dict[str, str], two: dict[str, str]) -> list[str]:
    """The start of the difference on each page that is not equal."""
    found = []
    for path, page in one.items():
        other = two[path]
        if page != other:
            at = next((n for n, (x, y) in enumerate(zip(page, other, strict=False)) if x != y), 0)
            start = max(0, at - 80)
            found.append(f"{path}: {page[start : at + 80]!r} and {other[start : at + 80]!r}")
    return found


# The answers that a page keeps for 30 s to 5 minutes on the state of its visitor, and those
# that it keeps for the grid client of its visitor.
KEPT_ON_STATE = (
    "_needs_you_alert_cache",
    "_rule_summary_cache",
    "_rule_plan_cache",
    "sibling_cache",
)
KEPT_FOR_CLIENT = (routes_hosts._live_sort_kept, inventory._CACHE)


def forget_kept(demo: Demo, client: httpx.AsyncClient) -> None:
    """Drop the kept answers of this visitor and of the reader.

    The sample history goes on, so two answers of different age can differ with no write.
    No two visitors hold one kept answer. That would be a leak, and it fails here, because
    the drop would hide it. ``None`` is no answer: a bulk press and a rule decision empty
    their slots with it.
    """
    copies = {held.visitor_id: held.state for held in demo.registry._copies.values()}
    reader = demo.registry.reader.state
    states = [state for state in (*copies.values(), reader) if state is not None]
    assert len({id(state.elastic) for state in states}) == len(states)
    for name in KEPT_ON_STATE:
        slots = [vars(state).get(name) for state in states]
        kept = [id(answer) for answer in slots if answer is not None]
        assert len(set(kept)) == len(kept), f"two visitors share {name}"
    visitor = client.cookies.get(limits.COOKIE_NAME, "").partition(".")[0]
    for state in (copies.get(visitor, reader), reader):
        for name in KEPT_ON_STATE:
            vars(state).pop(name, None)
        for cache in KEPT_FOR_CLIENT:
            cache.pop(state.elastic, None)


async def changed_by_others(
    demo: Demo, client: httpx.AsyncClient, before: dict[str, str]
) -> tuple[list[str], dict[str, str]]:
    """The pages of ``client`` that changed, without those that only the clock moved,
    and all pages as they are now.

    Some pages count records in hours before now. Such a page is equal to the page of a
    visitor who comes now. ``base_print`` holds that no write reached the base, so that
    visitor is a true comparison. Both visitors read with no kept answer then.
    """
    now = await read_pages(client, list(before))
    moved = [path for path in before if before[path] != now[path]]
    for _ in range(3):  # the clock can move between the two reads
        if not moved:
            break
        forget_kept(demo, client)
        one, two = await read_pages(client, moved), await reader_pages(demo, moved)
        moved = [path for path in moved if one[path] != two[path]]
    return differences({path: before[path] for path in moved}, now), now


async def base_print(demo: Demo) -> str:
    """One hash of what each visitor starts from: the template, and the alerts, the cases,
    and the audit records of the grid with no view."""
    digest = hashlib.sha256((demo.folder / "template.db").read_bytes())
    async with httpx.AsyncClient(base_url=str(demo.settings.es_hosts[0])) as grid:
        for index, query in (
            ("logs-*,*:logs-*", {"term": {"tags": "alert"}}),
            ("*:so-case*,so-case*", {"match_all": {}}),
            ("*-audit*", {"match_all": {}}),
        ):
            body = {"query": query, "size": 5000, "sort": [{"@timestamp": "asc"}]}
            answer = await grid.post(f"/{index}/_search", json=body)
            answer.raise_for_status()
            hits = answer.json()["hits"]["hits"]
            assert hits or "case" in index or "audit" in index
            digest.update(json.dumps(sorted(hits, key=lambda hit: str(hit["_id"]))).encode())
    return digest.hexdigest()


@contextlib.asynccontextmanager
async def roomy_demo(folder: Path, history: Path) -> AsyncIterator[Demo]:
    """The demo on its own grid, with room for each request. The limits have tests of
    their own, and a refusal at a limit would hide a write here."""
    async with running(folder, history) as demo:
        demo.registry._limit = 100
        for rate in (
            demo.edge._visitor_calls,
            demo.edge._address_calls,
            demo.edge._new_cookies,
            demo.registry._new_copies,
        ):
            rate._limit = 10**9
        yield demo


# -- one visitor who writes ------------------------------------------------------


class Writer:
    """A visitor with a copy. ``mark`` goes into each text that the visitor can type."""

    def __init__(self, demo: Demo, client: httpx.AsyncClient, held: Copy, mark: str) -> None:
        self.demo = demo
        self.client = client
        self.held = held
        self.mark = mark
        # The addresses of records that exist in this copy only.
        self.own: list[str] = []
        self.sent: list[tuple[str, str]] = []

    async def send(self, method: str, path: str, body: Any = None) -> httpx.Response:
        self.held.write_times.clear()  # the limits have tests of their own
        self.held.writes = 0
        return await self.client.request(method, API + path, json=body)

    async def post(self, path: str, body: Any = None, method: str = "POST") -> Any:
        answer = await self.send(method, path, body)
        assert answer.status_code in (200, 202), f"{path}: {answer.status_code} {answer.text}"
        self.sent.append((method, path))
        return answer.json() if answer.content else None

    async def get(self, path: str) -> Any:
        answer = await self.client.get(API + path)
        assert answer.status_code == 200, f"{path}: {answer.status_code} {answer.text}"
        return answer.json()

    async def change(self, work: Callable[[Any], Awaitable[None]]) -> None:
        """Prepare the store of the copy, for a state that no action of the demo makes."""
        async with self.held.state.db_sessionmaker() as db:
            await work(db)
            await db.commit()

    async def investigation(self, inv_id: str) -> None:
        self.own.append(f"{API}investigations/{inv_id}")
        await hunt_manager.get_manager(self.held.state).wait(inv_id)

    async def press(self, scope: str, ids: list[dict[str, str]], verb: str) -> int:
        """A bulk press, from the preview to its end."""
        seen = await self.post("bulk/preview", {"scope": scope, "ids": ids})
        [plan] = [plan for plan in seen["plans"] if plan["verb"] == verb]
        made = await self.post(
            "bulk/execute",
            {
                "token": seen["token"],
                "verb": verb,
                "expected": plan["applies"],
                "reason": "known_change" if verb == "dismiss" else "",
                "note": self.mark,
            },
        )
        self.own.append(f"{API}bulk/presses/{made['press_id']}")
        await self.settled(int(made["press_id"]))
        return int(made["press_id"])

    async def settled(self, press: int) -> None:
        for _ in range(500):
            if (await self.get(f"bulk/presses/{press}"))["state"] != "running":
                return
            await asyncio.sleep(0.02)
        raise AssertionError(f"press {press} did not end")


Recipe = Callable[[Writer], Awaitable[None]]
RECIPES: dict[tuple[str, str], Recipe] = {}


def _use(path: str, method: str = "POST") -> Callable[[Recipe], Recipe]:
    def add(recipe: Recipe) -> Recipe:
        RECIPES[(method, API + path)] = recipe
        return recipe

    return add


def _body(path: str, sent: str, body: Any = None, method: str = "POST") -> None:
    """A route that needs one request. ``MARK`` in the body becomes the text of the visitor."""

    async def recipe(w: Writer) -> None:
        text = json.dumps(body).replace("MARK", w.mark)
        await w.post(sent, json.loads(text), method=method)

    RECIPES[(method, API + path)] = recipe


# alerts

_body("alerts/ack-events", "alerts/ack-events", {"es_ids": [TOMCAT_ALERT]})
_body(
    "alerts/ack-group",
    "alerts/ack-group",
    {"rule_name": TXT_RULE, "kind": "suricata", "range": "30d"},
)
_body("escalations/check", "escalations/check", {"alert_id": CLAIMED_ALERT})


@_use("alerts/assign")
async def _assign(w: Writer) -> None:
    await w.post("alerts/assign", {"rule_name": SQL_RULE})
    await w.post("alerts/assign", {"rule_name": w.mark})


@_use("alerts/escalate-group")
async def _escalate_group(w: Writer) -> None:
    body = {"rule_name": EMOTET_RULE, "kind": "suricata", "range": "30d"}
    assert (await w.post("alerts/escalate-group", body))["escalated"] > 0


# investigations


@_use("investigations/{inv_id}/actions/{index}/execute")
async def _execute(w: Writer) -> None:
    await w.post(f"investigations/{EMOTET}/actions/0/execute", {})
    page = (await w.client.get(f"{API}investigations/{EMOTET}")).text
    found = re.search(r"/api/v1/demo/cases/[\w-]+", page)
    assert found is not None
    assert (await w.client.get(found[0])).status_code == 200
    w.own.append(found[0])


@_use("investigations/{inv_id}/actions/{index}/dismiss")
async def _dismiss_action(w: Writer) -> None:
    await w.post(f"investigations/{URLHAUS}/actions/0/dismiss")


@_use("investigations/{inv_id}/actions/{index}/restore")
async def _restore_action(w: Writer) -> None:
    await _dismiss_action(w)
    await w.post(f"investigations/{URLHAUS}/actions/0/restore")


_body(
    "investigations/{inv_id}/override",
    f"investigations/{EMOTET}/override",
    {"verdict": "false_positive", "rationale": "MARK"},
)
_body(
    "investigations/{inv_id}/close-no-verdict",
    f"investigations/{PREVIEW}/close-no-verdict",
    {"reason": "MARK"},
)


@_use("investigations/{inv_id}/close-no-verdict/undo")
async def _close_no_verdict_undo(w: Writer) -> None:
    await w.post(f"investigations/{PREVIEW}/close-no-verdict", {"reason": w.mark})
    await w.post(f"investigations/{PREVIEW}/close-no-verdict/undo")


@_use("investigations/{inv_id}/handled")
async def _handled(w: Writer) -> None:
    async def prepare(db: Any) -> None:
        # No waiting investigation of the sample data has a text action only.
        inv = await db.get(Investigation, EMOTET)
        step = {"tool_name": "isolate_host", "tool_args": {}, "rationale": "Isolate the host."}
        inv.report = {**inv.report, "recommended_actions": [step]}

    await w.change(prepare)
    await w.post(f"investigations/{EMOTET}/handled")


@_use("investigations/{inv_id}/handled/undo")
async def _handled_undo(w: Writer) -> None:
    await _handled(w)
    await w.post(f"investigations/{EMOTET}/handled/undo")


_body("investigations/{inv_id}/dismiss-error", f"investigations/{FAILED}/dismiss-error")


@_use("investigations/{inv_id}/dismiss-error/undo")
async def _dismiss_error_undo(w: Writer) -> None:
    await w.post(f"investigations/{FAILED}/dismiss-error")
    await w.post(f"investigations/{FAILED}/dismiss-error/undo")


@_use("hunt")
async def _investigate(w: Writer) -> None:
    started = await w.post("hunt", {"alert_id": TOMCAT_ALERT})
    await w.investigation(started["investigation_id"])


@_use("investigations/{inv_id}/cancel")
async def _cancel(w: Writer) -> None:
    started = await w.post("hunt", {"alert_id": TOMCAT_ALERT})
    await w.post(f"investigations/{started['investigation_id']}/cancel")
    await w.investigation(started["investigation_id"])


@_use("investigations/rehunt")
async def _again(w: Writer) -> None:
    answer = await w.post("investigations/rehunt", {"inv_ids": [EMOTET]})
    await w.investigation(answer["started"][0]["newInvId"])


@_use("investigations/{inv_id}/request-more-info")
async def _more_info(w: Writer) -> None:
    started = await w.post(f"investigations/{DUCKDNS}/request-more-info")
    await w.investigation(started["investigation_id"])


# leads and hits


async def _dismiss_lead(w: Writer) -> None:
    body = {"reason": "known_change", "note": w.mark}
    await w.post(f"hunts/leads/{OPEN_LEAD}/dismiss", body)


RECIPES[("POST", API + "hunts/leads/{lead_id}/dismiss")] = _dismiss_lead


@_use("hunts/leads/{lead_id}/reopen")
async def _reopen_lead(w: Writer) -> None:
    await _dismiss_lead(w)
    await w.post(f"hunts/leads/{OPEN_LEAD}/reopen")


async def _finding_on_lead(w: Writer) -> None:
    """The lead gets the hunt of an investigation of a finding."""

    async def prepare(db: Any) -> None:
        inv = await db.get(Investigation, FINDING)
        inv.finding_ordinal = 0
        (await db.get(Hunt, inv.hunt_id)).lead_id = OPEN_LEAD

    await w.change(prepare)


@_use("hunts/leads/{lead_id}/close-promoted")
async def _close_promoted(w: Writer) -> None:
    await _finding_on_lead(w)
    await w.post(f"hunts/leads/{OPEN_LEAD}/close-promoted", {"investigation_id": FINDING})


@_use("hunts/leads/{lead_id}/keep-open")
async def _keep_open(w: Writer) -> None:
    await _finding_on_lead(w)
    await w.post(f"hunts/leads/{OPEN_LEAD}/keep-open", {"investigation_id": FINDING})


async def _bulk_dismiss(w: Writer) -> None:
    body = {"ids": [OPEN_LEAD], "expected": 1, "reason": "known_change", "note": w.mark}
    assert (await w.post("hunts/leads/bulk-dismiss", body))["done"]


async def _bulk_reopen(w: Writer) -> None:
    await _bulk_dismiss(w)
    body = {"ids": [OPEN_LEAD], "expected": 1}
    assert (await w.post("hunts/leads/bulk-reopen", body))["done"]


RECIPES[("POST", API + "hunts/leads/bulk-dismiss")] = _bulk_dismiss
RECIPES[("POST", API + "hunts/leads/bulk-reopen")] = _bulk_reopen


@_use("hunts/leads/bulk-dismiss-again")
async def _bulk_dismiss_again(w: Writer) -> None:
    await _bulk_reopen(w)
    body = {"ids": [OPEN_LEAD], "expected": 1}
    assert (await w.post("hunts/leads/bulk-dismiss-again", body))["done"]


@_use("hunts/observations/{observation_id}/benign")
async def _benign(w: Writer) -> None:
    hit = (await w.get("hunts/hits"))["hits"][0]["id"]
    await w.post(f"hunts/observations/{hit}/benign", {"reason": "known_change", "note": w.mark})


@_use("grid/gaps/{gap_id}/hits/benign")
async def _gap_benign(w: Writer) -> None:
    ids = [hit["id"] for hit in (await w.get("grid/gaps/1/hits"))["hits"]]
    body = {"ids": ids, "expected": len(ids)}
    assert (await w.post("grid/gaps/1/hits/benign", body))["marked"] == len(ids) > 0


@_use("hunts/shadow-hits/{obs_id}/read")
async def _read_hit(w: Writer) -> None:
    hits = (await w.get("hunts/shadow-hits"))["hits"]
    hit = next(hit["id"] for hit in hits if not hit["read"])
    await w.post(f"hunts/shadow-hits/{hit}/read")


def _now() -> str:
    return f"{utcnow():%Y-%m-%dT%H:%M:%S}Z"


@_use("hunts/shadow-hits/read-all")
async def _read_all(w: Writer) -> None:
    assert (await w.post("hunts/shadow-hits/read-all", {"before": _now()}))["read"] > 0


@_use("hunts/shadow-hits/read-analytic")
async def _read_analytic(w: Writer) -> None:
    hits = (await w.get("hunts/shadow-hits"))["hits"]
    named = next(hit["analytic_id"] for hit in hits if not hit["read"])
    body = {"before": _now(), "analytic_id": named}
    assert (await w.post("hunts/shadow-hits/read-analytic", body))["read"] > 0


# rules and bulk presses


async def _leave_open(w: Writer) -> None:
    body = {"decision": "leave_open", "note": w.mark}
    await w.post(f"rule-decisions/{rule_key(SMB_RULE)}", body)


@_use("rule-decisions/{rule_key}")
async def _decide(w: Writer) -> None:
    await _leave_open(w)
    body = {"decision": "acknowledge", "note": w.mark}
    await w.post(f"rule-decisions/{rule_key(SQL_RULE)}", body)


@_use("rule-decisions/{rule_key}/end")
async def _end_decision(w: Writer) -> None:
    await _leave_open(w)
    await w.post(f"rule-decisions/{rule_key(SMB_RULE)}/end", {"decision": "leave_open"})


ARCHIVED = [{"type": "investigation", "id": FINDING}, {"type": "investigation", "id": PSEXEC}]
GROUPS = [{"type": "alert_group", "id": f"suricata:{SQL_RULE}"}]


@_use("bulk/preview")
async def _preview(w: Writer) -> None:
    body = {"scope": "investigations", "filter": {"q": w.mark, "rules": [w.mark]}}
    await w.send("POST", "bulk/preview", body)  # a typed search that finds nothing
    await w.post("bulk/preview", {"scope": "investigations", "ids": ARCHIVED})


@_use("bulk/execute")
async def _archive(w: Writer) -> None:
    await w.press("investigations", ARCHIVED, "archive")
    rules = [{"type": "rule", "id": rule_key(SQL_RULE)}]
    await w.press("needs_you", rules, "acknowledge")


@_use("bulk/presses/{press_id}/undo")
async def _undo_press(w: Writer) -> None:
    press = await w.press("investigations", ARCHIVED, "archive")
    undone = await w.post(f"bulk/presses/{press}/undo")
    await w.settled(int(undone["press_id"]))


@contextlib.contextmanager
def _press_waits_for_stop(w: Writer) -> Iterator[None]:
    """Hold the work of a press of this copy until its stop. The work is a few reads of
    the store, so on a busy machine it can end before the request to stop it arrives."""
    state = w.held.state
    real = state.db_sessionmaker

    @contextlib.asynccontextmanager
    async def session() -> AsyncIterator[Any]:
        press = BULK_PRESS.get()  # None outside of the work of a press
        if press is not None:
            await bulk_verbs._running(state)[press][1].wait()
        async with real() as db:
            yield db

    state.db_sessionmaker = session
    try:
        yield
    finally:
        state.db_sessionmaker = real


@_use("bulk/presses/{press_id}/stop")
async def _stop_press(w: Writer) -> None:
    ids = [{"type": "rule", "id": rule_key(name)} for name in (SQL_RULE, SMB_RULE)]
    seen = await w.post("bulk/preview", {"scope": "needs_you", "ids": ids})
    [plan] = [plan for plan in seen["plans"] if plan["verb"] == "acknowledge"]
    body = {"token": seen["token"], "verb": "acknowledge", "expected": plan["applies"]}
    with _press_waits_for_stop(w):
        made = await w.post("bulk/execute", {**body, "note": w.mark})
        assert made["state"] == "running"
        await w.post(f"bulk/presses/{made['press_id']}/stop")
    await w.settled(int(made["press_id"]))
    assert (await w.get(f"bulk/presses/{made['press_id']}"))["state"] == "stopped"


# campaigns


async def _open_case(w: Writer) -> None:
    await w.post("campaigns/1/case", {"note": w.mark})
    page = (await w.client.get(f"{API}campaigns/1")).text
    found = re.search(r"/api/v1/demo/cases/[\w-]+", page)
    assert found is not None
    w.own.append(found[0])


RECIPES[("POST", API + "campaigns/{campaign_id}/case")] = _open_case


@_use("campaigns/{campaign_id}/case/retry")
async def _retry_case(w: Writer) -> None:
    async def prepare(db: Any) -> None:
        intent = {"intentId": "a-press", "by": "anonymous", "title": w.mark, "alerts": 1}
        db.add(decisions.change(1, decisions.CHANGE_CASE_INTENT, intent, utcnow()))

    await w.change(prepare)
    await w.post("campaigns/1/case/retry")


async def _close_campaign(w: Writer) -> None:
    await w.post("campaigns/1/close", {"reason": "handled_outside", "note": w.mark})


RECIPES[("POST", API + "campaigns/{campaign_id}/close")] = _close_campaign


@_use("campaigns/{campaign_id}/reopen")
async def _reopen_campaign(w: Writer) -> None:
    await _close_campaign(w)
    await w.post("campaigns/1/reopen", {"note": w.mark})


@_use("campaigns/{campaign_id}/acknowledge")
async def _ack_campaign(w: Writer) -> None:
    await _close_campaign(w)
    await w.post("campaigns/1/acknowledge")


async def _exclude(w: Writer) -> None:
    await w.post("campaigns/1/exclude", {"runId": PSEXEC, "reason": w.mark})


RECIPES[("POST", API + "campaigns/{campaign_id}/exclude")] = _exclude


@_use("campaigns/{campaign_id}/include")
async def _include(w: Writer) -> None:
    # An investigation with no settled verdict is "Related, not proven".
    body = {"verdict": "needs_more_info", "rationale": w.mark}
    await w.post(f"investigations/{PSEXEC}/override", body)
    await w.get("campaigns")
    await w.post("campaigns/1/include", {"runId": PSEXEC, "reason": w.mark})


@_use("campaigns/{campaign_id}/overrides/{run_id}/undo")
async def _undo_override(w: Writer) -> None:
    await _exclude(w)
    await w.post(f"campaigns/1/overrides/{PSEXEC}/undo")


_body(
    "campaigns/{campaign_id}/revoke-authorization",
    "campaigns/2/revoke-authorization",
    {"reason": "MARK"},
)


@_use("authorized-activity/{authorization_id}/revoke")
async def _revoke(w: Writer) -> None:
    async def prepare(db: Any) -> None:
        # The first record is not on a campaign, and it ended. The visitor sees it active.
        (await db.get(AuthorizedActivity, 1)).expires_at = utcnow() + timedelta(days=1)

    await w.change(prepare)
    await w.post("authorized-activity/1/revoke", {"reason": w.mark})


# the chat, which stores nothing

for _path, _sent in (
    ("chat", "chat"),
    ("investigations/{inv_id}/chat", f"investigations/{EMOTET}/chat"),
    ("dossiers/{ip}/chat", f"dossiers/{HOST}/chat"),
    ("hunts/leads/{lead_id}/chat", f"hunts/leads/{OPEN_LEAD}/chat"),
    ("hunts/{hunt_id}/chat", "hunts/01DEMO53ZM5YP0H3J7MHA2PW5C/chat"),
):
    _body(_path, _sent, {"message": "MARK"})
    if "inv_id" not in _path and "hunt_id" not in _path:
        _body(_path, _sent, method="DELETE")


@_use("hunts/chat")
async def _start_hunt(w: Writer) -> None:
    refused = await w.send("POST", "hunts/chat", {"objective": w.mark})
    assert refused.status_code == 503, refused.text  # a question that is not on the list
    [objective, *_] = recorded_questions(w.demo.app.state.demo_fixtures)
    await w.post("hunts/chat", {"objective": objective})


@_use("demo/reset")
async def _reset(w: Writer) -> None:
    await _dismiss_lead(w)
    await w.post("demo/reset")
    assert w.held.closed
    assert (await touch(w.client)).status_code == 200
    w.held = w.demo.copy_of(w.client)


# The pages that show most writes.
SEEN_BY_ALL = [
    API + path
    for path in (
        "investigations?limit=200&archived=include",
        "leads?status=all&archived=include",
        "campaigns",
        "campaigns/1",
        "campaigns/2",
        "rule-decisions",
        "bulk/presses",
        "alerts?range=30d",
        "authorized-activity?ended=true",
        "hunts/hits",
        "needs-you/items",
        f"investigations/{EMOTET}",
        f"investigations/{PREVIEW}",
        f"hunts/leads/{OPEN_LEAD}",
    )
]
# The entries that change no page of their own visitor: the chat stores nothing, a
# preview writes nothing, and a reset gives a new copy.
NO_TRACE = {
    key
    for key in RECIPES
    if key[1].endswith(("/chat", "/hunts/chat", "/bulk/preview", "/demo/reset"))
}


async def left_a_trace(w: Writer) -> bool:
    """Whether the copy holds a record that the sample data does not: a row of the store,
    or an audit record on the grid. An undo gives the first page back, and it still
    writes an audit record."""

    def rows(path: Path) -> set[str]:
        with contextlib.closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as store:
            return set(store.iterdump())

    if rows(w.held.path) != rows(w.demo.folder / "template.db"):
        return True
    counts = []
    async with httpx.AsyncClient(base_url=str(w.demo.settings.es_hosts[0])) as grid:
        for headers in ({}, {limits.GRID_VIEW_HEADER: w.held.token}):
            answer = await grid.post("/*-audit*/_count", json={}, headers=headers)
            counts.append(answer.json()["count"])
    return bool(counts[1] - counts[0] > 1)  # ``with_copy`` writes the first one


async def use(w: Writer, method: str, path: str) -> None:
    """Run one entry, and make sure that it sent the request to the route that it names."""
    await RECIPES[(method, path)](w)
    used = {find_route(sent, API + to) for sent, to in w.sent}
    assert next(r for r in DEMO_ROUTES if (r.method, r.path) == (method, path)) in used


# -- many different reads ---------------------------------------------------------


# The filters of the Investigations page. Each combination is a statement of its own.
FILTERS: dict[str, tuple[str, ...]] = {
    "archived": ("exclude", "only", "include"),
    "primary_only": ("", "true"),
    "waits": ("", "true"),
    "tp_parts": ("", "true"),
    "include_backtest": ("", "true"),
    "clock": ("", "investigated"),
    "since": ("", "2026-11-01T00:00:00Z"),
    "until": ("", "2026-12-22T00:00:00Z"),
    "q": ("", "a"),
    "entity": ("", "10.20.0.20"),
    "impact": ("", "succeeded"),
}


async def read_different_pages(
    demo: Demo, reader: httpx.AsyncClient, writer: httpx.AsyncClient, count: int
) -> Counter[int]:
    """Read ``count`` pages with different filters, each fifth one from a copy."""
    codes = Counter[int]()
    for number, row in enumerate(itertools.islice(itertools.product(*FILTERS.values()), count)):
        demo.clock.now += 0.3  # under the calls of one minute
        way = {name: value for name, value in zip(FILTERS, row, strict=True) if value}
        client = writer if number % 5 == 0 else reader
        answer = await client.get(API + "investigations", params={**way, "limit": 1})
        codes[answer.status_code] += 1
    return codes


def assert_caches_in_bounds(demo: Demo) -> None:
    """Each cache and register of the demo that a read can fill."""
    shared = demo.registry._engines._shared
    assert set(shared) == {True, False}
    for _, statements in shared.values():
        assert 10 < len(statements) <= limits.COMPILED_STATEMENTS
        assert limits.COMPILED_SQL_CHARS / 2 < statements.chars <= limits.COMPILED_SQL_CHARS
        kept = statements._kept.values()
        assert statements.chars == sum(len(compiled.string) for compiled in kept)
    assert len(demo.edge.cache) <= limits.ANSWER_CACHE_ENTRIES
    assert demo.edge.cache.size <= limits.ANSWER_CACHE_BYTES
    assert demo.edge.cache._under_way == {}
    assert len(edge._RUNNING) <= limits.TASKS_AFTER_ANSWER
    assert not demo.edge._gate._present
    assert not demo.edge._gate._at_work
    calls = demo.edge._visitor_calls._events.values()
    assert sum(map(len, calls)) <= 2 * limits.API_CALLS_PER_MINUTE


__all__ = [
    "KEPT_FOR_CLIENT",
    "KEPT_ON_STATE",
    "NO_TRACE",
    "RECIPES",
    "SEEN_BY_ALL",
    "Writer",
    "assert_caches_in_bounds",
    "base_print",
    "changed_by_others",
    "differences",
    "forget_kept",
    "left_a_trace",
    "page_list",
    "read_different_pages",
    "read_pages",
    "reader_pages",
    "roomy_demo",
    "rule_key",
    "use",
]
