"""The recheck of the cloud redaction on 2026-12-21: findings N1 to N10.

Each test drives the analyst egress guard, the chat store tools or the Oracle
case with plain test names, and asserts that no name reaches the outbound
text. The values are harmless test values.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from soc_ai.agent.context import InvestigationContext
from soc_ai.agent.egress_guard import EgressGuard
from soc_ai.config import Settings

from tests.test_egress_field_redaction import _chat_tools

USER = "jdoe"
# The host name must not occur in the static text of a prompt. The OQL
# primer of the prompts holds the example "robocopy filesrv", so a host named
# "filesrv" read as a leak in each outbound check.
HOST = "filesrv07"
OTHER_HOST = "hrdb"


def _guard(**kw: Any) -> EgressGuard:
    return EgressGuard(extra_hosts=kw.get("hosts", ()), extra_suffixes=kw.get("suffixes", ()))


def _leaks(out: Any, *names: str) -> list[str]:
    text = out if isinstance(out, str) else json.dumps(out)
    text = text.replace("\\\\", "\\").lower()
    return [n for n in names if n.lower() in text]


# ---------------------------------------------------------------------------
# N2: an OQL groupby on a field whose name holds an underscore
# ---------------------------------------------------------------------------

_UNDERSCORE_FIELDS = (
    "ssl.server_name",
    "http.virtual_host",
    "winlog.computer_name",
    "user.full_name",
    "tls.client.server_name",
    "ntlm.server_nb_computer_name",
)


@pytest.mark.parametrize("field", _UNDERSCORE_FIELDS)
def test_groupby_keys_of_a_field_with_an_underscore_are_replaced(field: str) -> None:
    agg = "by_" + field.replace(".", "_")
    result = {
        "total": 5,
        "hits": [],
        "aggregations": {agg: {"buckets": [{"key": HOST, "doc_count": 3}]}},
    }
    out = _guard().sanitize_obj(result, tool_name="t_query_events_oql")
    assert _leaks(out, HOST) == [], out


async def test_chat_groupby_on_the_sni_is_replaced_inside_the_envelope(
    settings_kratos: Settings,
) -> None:
    """The real chat registration, an SNI count: the common hunt query."""
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = _guard()
    tools = _chat_tools(ctx)
    oql = MagicMock()
    oql.model_dump.return_value = {
        "total": 2,
        "hits": [],
        "aggregations": {"by_ssl_server_name": {"buckets": [{"key": HOST, "doc_count": 2}]}},
    }
    with patch("soc_ai.agent.toolset.query_events_oql", AsyncMock(return_value=oql)):
        query = "event.dataset:zeek.ssl | groupby ssl.server_name"
        result = await tools["t_query_events_oql"](query)
    assert result["untrusted"] is True
    assert _leaks(result, HOST) == [], result


def test_a_public_sni_in_a_groupby_still_passes() -> None:
    result = {
        "aggregations": {
            "by_ssl_server_name": {"buckets": [{"key": "www.example.com", "doc_count": 9}]}
        }
    }
    out = _guard().sanitize_obj(result, tool_name="t_query_events_oql")
    assert "www.example.com" in json.dumps(out)


# ---------------------------------------------------------------------------
# N1: the chat store tools send machine names under the key title
# ---------------------------------------------------------------------------


class _StoreToolServer:
    """A fake model that calls one store tool once, then answers in text."""

    def __init__(self, tool: str, args: dict[str, Any]) -> None:
        self.tool, self.args = tool, args
        self.bodies: list[str] = []

    def handler(self, request: Any) -> Any:
        from tests.test_egress_field_redaction import _completion, _tool_call

        self.bodies.append(request.content.decode())
        if len(self.bodies) == 1:
            return _tool_call(self.tool, self.args, 1)
        return _completion({"role": "assistant", "content": "Done."}, "stop")


def _store_model(server: _StoreToolServer) -> Any:
    import httpx
    from openai import AsyncOpenAI
    from pydantic_ai.models.openai import OpenAIChatModel
    from pydantic_ai.providers.openai import OpenAIProvider

    client = AsyncOpenAI(
        base_url="http://model.invalid/v1",
        api_key="test",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(server.handler)),
        max_retries=0,
    )
    return OpenAIChatModel("test-model", provider=OpenAIProvider(openai_client=client))


_HOST_ROW = {
    "key": "m-10.0.0.9",
    "href": "/hosts/10.0.0.9",
    "name": HOST,
    "names": [{"value": HOST, "source": "dhcp"}],
    "primary_ip": "10.0.0.9",
    "addresses": ["10.0.0.9"],
    "agent": {"id": "a1", "name": HOST},
}
_CAMPAIGN_ROW = {
    "id": 4,
    "title": f"Lateral movement from {HOST} to {OTHER_HOST}",
    "status": "open",
    "actors": [{"machineKey": "m-10.0.0.9", "name": HOST, "address": "10.0.0.9"}],
    "targets": [{"machineKey": "m-10.0.0.12", "name": OTHER_HOST, "address": "10.0.0.12"}],
    "firstEvent": "2026-12-21T09:00:00Z",
    "lastEvent": "2026-12-21T10:00:00Z",
    "members": 2,
}


@pytest.mark.parametrize(
    ("record_type", "body"),
    [
        ("hosts", {"machines": [_HOST_ROW], "total": 1}),
        ("campaigns", {"rows": [_CAMPAIGN_ROW], "total": 1}),
    ],
)
async def test_store_list_sends_no_machine_name(
    settings_kratos: Settings, record_type: str, body: Any
) -> None:
    from pydantic_ai import Agent
    from soc_ai.agent.chat_store_tools import register_chat_store_tools

    from tests.test_tool_surface import _turn

    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = _guard()
    turn = _turn(settings_kratos)
    turn.state.app = object()
    server = _StoreToolServer("t_soc_list", {"record_type": record_type})
    agent: Agent[None, str] = Agent(_store_model(server))
    register_chat_store_tools(agent, turn, [], investigation=ctx)
    with (
        patch("soc_ai.webui.chat_actions.views.call_route", AsyncMock(return_value=(200, body))),
        patch("soc_ai.webui.chat_actions.views._route_query_names", return_value=None),
        patch("soc_ai.webui.chat_actions.views._counted", AsyncMock(return_value=(1, True))),
    ):
        await agent.run("Which hosts and campaigns are open?")
    assert len(server.bodies) == 2
    tool_body = server.bodies[1]
    assert '"role":"tool"' in tool_body.replace(" ", "")
    assert "HOST_" in tool_body, json.loads(tool_body)["messages"][2]
    assert _leaks(json.loads(tool_body)["messages"], HOST, OTHER_HOST) == [], tool_body


# ---------------------------------------------------------------------------
# N5: the EVE leaves and the common ECS and winlog name leaves
# ---------------------------------------------------------------------------


def _nest(path: str, value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    cur = out
    parts = path.split(".")
    for part in parts[:-1]:
        cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value
    return out


_N5_FIELDS: tuple[tuple[str, Any, tuple[str, ...]], ...] = (
    ("tls.sni", HOST, (HOST,)),
    ("dns.rrname", OTHER_HOST, (OTHER_HOST,)),
    ("dns.query", [{"rrname": OTHER_HOST, "rrtype": "A"}], (OTHER_HOST,)),
    ("krb5.cname", "asmith", ("asmith",)),
    ("krb5.realm", "CORP", ("CORP",)),
    ("krb5.sname", f"cifs/{OTHER_HOST}", (OTHER_HOST,)),
    ("http.http_refer", f"http://{OTHER_HOST}/portal", (OTHER_HOST,)),
    ("url.full", f"http://{HOST}/app", (HOST,)),
    ("http.request.referrer", f"http://{HOST}/portal", (HOST,)),
    ("user.email", f"{USER}@corp.lan", (USER,)),
    ("winlog.event_data.UserPrincipalName", f"{USER}@corp.example", (USER,)),
    ("winlog.event_data.TargetOutboundUserName", USER, (USER,)),
    ("ssh.user", USER, (USER,)),
    ("ftp.user", USER, (USER,)),
    ("system.auth.user", USER, (USER,)),
    ("system.auth.ssh.user", USER, (USER,)),
    ("winlog.event_data.DestinationHostname", HOST, (HOST,)),
    ("winlog.event_data.SourceHostname", HOST, (HOST,)),
    ("winlog.event_data.ServerName", HOST, (HOST,)),
    ("rdp.client_name", HOST, (HOST,)),
    ("dhcp.client_fqdn", f"{HOST}.corp.lan", (HOST,)),
    ("ntlm.server_dns_computer_name", f"{HOST}.corp.lan", (HOST,)),
    ("ssl.subject", f"CN={HOST},O=Example", (HOST,)),
    ("tls.subject", f"CN={HOST}", (HOST,)),
    ("x509.san.dns", [HOST], (HOST,)),
    ("dns.answers.name", HOST, (HOST,)),
    ("winlog.event_data.ObjectDN", f"CN={USER},OU=Staff,DC=corp,DC=example", (USER,)),
    ("ldap.object", f"CN={USER},OU=Staff,DC=corp,DC=example", (USER,)),
)


@pytest.mark.parametrize(("path", "value", "names"), _N5_FIELDS)
def test_each_new_name_field_is_replaced(path: str, value: Any, names: tuple[str, ...]) -> None:
    out = _guard().sanitize_obj({"total": 1, "hits": [_nest(path, value)]})
    assert _leaks(out, *names) == [], (path, out)


@pytest.mark.parametrize(("path", "value", "names"), _N5_FIELDS)
def test_each_new_name_field_is_replaced_in_an_eve_record_text(
    path: str, value: Any, names: tuple[str, ...]
) -> None:
    """The EVE record of a Suricata alert arrives as JSON text in ``message``."""
    alert = {"id": "a1", "message": json.dumps({"event_type": "alert", **_nest(path, value)})}
    out = _guard().sanitize_obj(alert)
    assert _leaks(out, *names) == [], (path, out)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("tls.sni", "www.example.com"),
        ("http.http_refer", "https://www.example.com/a"),
        ("winlog.event_data.DestinationHostname", "update.example.com"),
        ("ssl.subject", "CN=www.example.com,O=Example"),
    ],
)
def test_a_public_name_on_a_new_field_still_passes(path: str, value: str) -> None:
    out = _guard().sanitize_obj({"hits": [_nest(path, value)]})
    public = value.rsplit("CN=", maxsplit=1)[-1].split(",", maxsplit=1)[0]
    assert public in json.dumps(out), out


def test_the_whole_eve_record_keeps_no_name() -> None:
    eve = {
        "event_type": "alert",
        "src_ip": "10.0.0.5",
        "tls": {"sni": HOST},
        "dns": {"query": [{"rrname": OTHER_HOST}], "rrname": OTHER_HOST},
        "krb5": {"cname": "asmith", "realm": "CORP", "sname": f"cifs/{OTHER_HOST}"},
        "http": {"hostname": HOST, "http_refer": f"http://{OTHER_HOST}/portal"},
    }
    out = _guard().sanitize_obj({"message": json.dumps(eve)})
    assert _leaks(out, HOST, OTHER_HOST, "asmith", "CORP") == [], out


# ---------------------------------------------------------------------------
# N6: the internal domain of a network with no configured suffix
# ---------------------------------------------------------------------------

_DOMAIN = "corp.example.com"


def test_the_domain_of_a_learned_fqdn_is_replaced_in_the_same_payload() -> None:
    out = _guard().sanitize_obj(
        {
            "host": {"name": f"{HOST}.{_DOMAIN}"},
            "message": f"mail from {USER}@{_DOMAIN} to dc01.{_DOMAIN}; {HOST} answered",
        }
    )
    assert _leaks(out, "example", HOST, "dc01", USER) == [], out


def test_the_domain_of_a_learned_fqdn_is_replaced_in_a_later_payload() -> None:
    guard = _guard()
    guard.sanitize_obj({"host": {"name": f"{HOST}.{_DOMAIN}"}})
    later = guard.sanitize_obj(
        {
            "dns": {"query": {"name": f"{OTHER_HOST}.{_DOMAIN}"}},
            "user": {"email": f"{USER}@{_DOMAIN}"},
            "message": f"{OTHER_HOST}.{_DOMAIN} and {HOST}.{_DOMAIN}",
        }
    )
    assert _leaks(later, "example", HOST, OTHER_HOST, USER) == [], later
    # The strict mode reads the same domain.
    assert guard.residue(f"ping {OTHER_HOST}.{_DOMAIN}") != []


def test_a_label_in_front_of_a_configured_domain_drops_the_domain() -> None:
    guard = _guard(suffixes=("." + _DOMAIN,))
    guard.sanitize_obj({"host": {"name": HOST}})
    out = guard.sanitize_text(f"resolved {HOST}.{_DOMAIN} at noon")
    assert out == "resolved HOST_01 at noon", out


def test_a_public_name_stays_after_a_domain_is_learned() -> None:
    guard = _guard()
    guard.sanitize_obj({"host": {"name": f"{HOST}.{_DOMAIN}"}})
    out = guard.sanitize_text("beacon to update.example.org and cdn.example.net")
    assert "update.example.org" in out and "cdn.example.net" in out, out


# Review of N6, R4: only a field that names a machine teaches a domain.


@pytest.mark.parametrize(
    "event",
    [
        {"http": {"hostname": "www.google.com", "url": "/"}},
        {"suricata": {"eve": {"http": {"hostname": "www.google.com"}}}},
        {"tls": {"sni": "www.google.com"}},
        {"dns": {"question": {"name": "www.google.com"}}},
        {"url": {"domain": "www.google.com", "full": "https://www.google.com/x"}},
        {"destination": {"domain": "www.google.com"}},
    ],
)
def test_the_far_end_of_a_connection_teaches_no_domain(event: dict[str, Any]) -> None:
    guard = _guard()
    guard.sanitize_obj(event)
    out = guard.sanitize_text("Later: mail.google.com, accounts.google.com and x@google.com")
    assert "mail.google.com" in out and "accounts.google.com" in out, out
    assert "x@google.com" in out, out
    assert guard._learned_suffixes == set()
    assert guard.residue("ping mail.google.com") == []


@pytest.mark.parametrize(
    "event",
    [
        {"observer": {"hostname": f"sensor.{_DOMAIN}"}},
        {"winlog": {"computer_name": f"ws1.{_DOMAIN}"}},
        {"agent": {"name": f"ws1.{_DOMAIN}"}},
        {"winlog": {"event_data": {"WorkstationName": f"ws1.{_DOMAIN}"}}},
    ],
)
def test_a_machine_field_teaches_its_domain(event: dict[str, Any]) -> None:
    guard = _guard()
    guard.sanitize_obj(event)
    out = guard.sanitize_text(f"Later: dc9.{_DOMAIN}")
    assert "example" not in out, out
    assert guard._learned_suffixes == {f".{_DOMAIN}"}


def test_a_domain_of_one_label_is_never_learned() -> None:
    guard = _guard()
    guard.sanitize_obj({"host": {"name": "filesrv.example"}})
    out = guard.sanitize_text("beacon to www.example")
    assert "www.example" in out, out


# ---------------------------------------------------------------------------
# N7: the Oracle case after the restore of the analyst labels
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool_loop", [False, True])
def test_oracle_case_rekeys_each_loop_tool_result(tool_loop: bool) -> None:
    from soc_ai.oracle.client import OracleToolGuard, sanitize_initial_payload
    from soc_ai.oracle.sanitize import Mapping, unsafe_residue

    case = {
        "alert_summary": {"source": {"ip": "10.0.0.5"}, "destination": {"ip": "10.0.0.9"}},
        "local_verdict": "needs_more_info",
        "loop_evidence": f"asmith used {OTHER_HOST} and {HOST}.",
        "loop_tool_results": [
            {
                "tool": "t_field_values",
                "result": {"field": "user.name", "values": [{"value": "asmith", "count": 3}]},
            },
            {
                "tool": "t_query_events_oql",
                "result": {
                    "total": 9,
                    "hits": [],
                    "aggregations": {
                        "by_host_name": {"buckets": [{"key": OTHER_HOST, "doc_count": 9}]}
                    },
                },
            },
            {
                "tool": "t_host_dossier",
                "result": {"ip": "10.0.0.9", "fields": {"hostname": {"value": HOST}}},
            },
        ],
        "loop_evidence_bullets": [],
    }
    mapping = Mapping()
    no_propagate: set[str] = set()
    guard = (
        OracleToolGuard(
            mapping=mapping,
            allowlist=(),
            extra_hosts=(),
            extra_suffixes=(),
            no_propagate=no_propagate,
        )
        if tool_loop
        else None
    )
    out = sanitize_initial_payload(
        case,
        mapping,
        allowlist=(),
        extra_hosts=(),
        extra_suffixes=(),
        no_propagate=no_propagate,
        guard=guard,
    )
    assert "__oracle_rekey__" not in out
    assert _leaks(out, "asmith", HOST, OTHER_HOST) == [], out
    if not tool_loop:
        assert "USER_" in out["loop_evidence"] and "HOST_" in out["loop_evidence"]
    text = json.dumps(out)
    assert unsafe_residue(text, allowlist=(), extra_hosts=(), extra_suffixes=()) == []


# ---------------------------------------------------------------------------
# The real chat routes, with a model whose transport records each request body
# ---------------------------------------------------------------------------


class _BodyServer:
    """A fake model behind the real OpenAI client: it records each request body.

    ``steps`` are tool calls the model makes first, one for each request. Then
    it answers ``answer``.
    """

    def __init__(
        self,
        answer: str | Any = "Noted.",
        steps: list[tuple[str, Any]] | None = None,
    ) -> None:
        # ``answer`` is a text, or a callable that reads the request body.
        self.answer = answer
        self.steps = list(steps or [])
        self.bodies: list[str] = []

    def handler(self, request: Any) -> Any:
        from tests.test_egress_field_redaction import _completion, _tool_call

        body = json.loads(request.content)
        self.bodies.append(request.content.decode())
        offered = {t["function"]["name"] for t in body.get("tools") or []}
        while self.steps:
            name, args = self.steps.pop(0)
            if name in offered:
                return _tool_call(name, args, len(self.bodies))
        text = self.answer(body) if callable(self.answer) else self.answer
        return _completion({"role": "assistant", "content": text}, "stop")

    def messages(self, index: int = -1) -> str:
        text = json.dumps(json.loads(self.bodies[index])["messages"])
        return text.replace("\\\\", "\\")


def _http_provider(server: _BodyServer) -> Any:
    import httpx
    from openai import AsyncOpenAI
    from pydantic_ai.providers.openai import OpenAIProvider

    client = AsyncOpenAI(
        base_url="http://model.invalid/v1",
        api_key="test",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(server.handler)),
        max_retries=0,
    )
    return OpenAIProvider(openai_client=client)


def _http_model(server: _BodyServer) -> Any:
    from pydantic_ai.models.openai import OpenAIChatModel

    return OpenAIChatModel("test-model", provider=_http_provider(server))


def ask_http(client: Any, path: str, message: str, server: _BodyServer) -> dict[str, Any]:
    """Post one message to a chat route, let the real turn run, return the thread."""
    import time

    from tests.test_chat_action_injection import ORIGIN

    with patch("soc_ai.webui.chat_turn.build_investigator_model", return_value=_http_model(server)):
        res = client.post(path, json={"message": message}, headers=ORIGIN)
        assert res.status_code == 200, res.text
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            thread: dict[str, Any] = client.get(path).json()
            if not thread["pending"]:
                return thread
            time.sleep(0.05)
    raise AssertionError("the chat turn did not end")


@pytest.fixture
def redacted_client(settings_kratos: Settings) -> Any:
    from tests.chat_action_helpers import app_client

    settings = settings_kratos.model_copy(
        update={
            "analyst_cloud_redaction": True,
            "oracle_internal_suffixes": (".lan", ".local", ".internal", ".corp", "." + _DOMAIN),
        }
    )
    with (
        app_client(settings) as client,
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
        patch(
            "soc_ai.webui.general_chat_manager.inventory_prompt_block",
            AsyncMock(return_value=""),
        ),
        patch("soc_ai.webui.general_chat_manager._top_rules", AsyncMock(return_value=None)),
    ):
        yield client


# ---------------------------------------------------------------------------
# N4: the general chat sends the configured internal DNS suffixes
# ---------------------------------------------------------------------------


def test_general_chat_sends_no_configured_suffix(redacted_client: Any) -> None:
    server = _BodyServer()
    thread = ask_http(redacted_client, "/api/v1/chat", "What is internal here?", server)
    assert thread["messages"][-1]["role"] == "assistant"
    assert server.bodies, "the model was never called"
    first = server.messages(0)
    assert _leaks(first, "example.com") == [], first
    assert "Internal DNS suffixes: 5 configured." in first


# ---------------------------------------------------------------------------
# N3: names that soc-ai holds as structure and writes into a prompt as text
# ---------------------------------------------------------------------------


def _seed_lead(client: Any, entities: list[list[str]]) -> int:
    import asyncio

    from soc_ai.store.models import Lead

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status="open", entities_json=entities, kinds_json=["catalog_match"], shadow=False
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def _seed_hunt(client: Any, findings: list[dict[str, Any]]) -> str:
    import asyncio

    from soc_ai.store import hunts as hunt_svc

    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(
                db, objective="look for lateral movement", started_by="admin", kind="chat"
            )
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative="The hunt found SMB admin share access.",
                report={"findings": findings, "narrative": "SMB admin share access."},
            )
            await db.commit()
            return str(hunt.id)

    return asyncio.run(go())


_LEAD_ENTITIES = [["host", "10.0.0.9"], ["user", USER], ["host", HOST], ["user", "CORP\\asmith"]]


def test_lead_chat_sends_no_entity_name(redacted_client: Any) -> None:
    lead_id = _seed_lead(redacted_client, _LEAD_ENTITIES)
    server = _BodyServer()
    ask_http(redacted_client, f"/api/v1/hunts/leads/{lead_id}/chat", "Is this real?", server)
    assert server.bodies, "the model was never called"
    first = server.messages(0)
    assert "USER_" in first and "HOST_" in first, first
    assert _leaks(first, USER, HOST, "asmith", "10.0.0.9") == [], first


def test_hunt_chat_sends_no_finding_host(redacted_client: Any) -> None:
    hunt_id = _seed_hunt(
        redacted_client,
        [
            {
                "title": f"SMB admin share access from {HOST} to {OTHER_HOST}",
                "detail": f"Repeated C$ access on {OTHER_HOST}.",
                "severity": "high",
                "hosts": [f"{HOST} (file server, 10.0.0.9)", OTHER_HOST],
                "citations": [],
            }
        ],
    )
    server = _BodyServer()
    ask_http(redacted_client, f"/api/v1/hunts/{hunt_id}/chat", "Which host started it?", server)
    assert server.bodies, "the model was never called"
    assert _leaks(server.messages(0), HOST, OTHER_HOST) == [], server.messages(0)


def test_subject_block_of_a_hunt_finding_holds_no_host_name() -> None:
    from soc_ai.agent.context import HuntSubject, SubjectFinding, SubjectRelatedLead
    from soc_ai.agent.egress_guard import subject_identifiers, teach_egress_guard

    finding = SubjectFinding(
        ordinal=1,
        title="SMB admin share access between two servers",
        detail="Repeated C$ access in 10 minutes.",
        severity="high",
        hosts=[f"{HOST} (file server, 10.0.0.9)", OTHER_HOST],
        citations=["doc-1"],
        promoted=True,
    )
    subject = HuntSubject(
        hunt_id="h1",
        objective="Find lateral movement over SMB",
        narrative="The hunt found C$ access from 10.0.0.9.",
        findings=[finding],
        lead_id=7,
        related_leads=[
            SubjectRelatedLead(lead_id=8, reason="same host", entities=[["user", USER]])
        ],
        documents=[],
    )
    ctx = MagicMock()
    ctx.egress_teach = []
    ctx.egress_guard = _guard()
    for identifiers in subject_identifiers(subject):
        teach_egress_guard(ctx, identifiers)
    out = ctx.egress_guard.sanitize_text(subject.render_block())
    assert _leaks(out, HOST, OTHER_HOST, USER) == [], out


def test_the_orchestrator_teaches_the_subject_before_the_block() -> None:
    """The investigation calls the teach right after it renders the subject block."""
    import inspect

    from soc_ai.agent import orchestrator

    source = inspect.getsource(orchestrator)
    render = source.index("subject_block = subject.render_block()")
    teach = source.index("for identifiers in subject_identifiers(subject):")
    assert 0 < teach - render < 400


async def test_sigma_drafter_sends_no_cited_name(settings_kratos: Settings) -> None:
    from soc_ai.api.webui.routes_detection import _build_evidence, _teach_drafter_guard
    from soc_ai.detection.drafter import draft_detection

    settings_kratos.analyst_cloud_redaction = True
    finding = {
        "title": f"Kerberoast of the service account svc_sql from {HOST}",
        "detail": f"{USER} requested RC4 tickets for svc_sql from {HOST}",
        "hosts": [f"{HOST} (file server, 10.0.0.9)"],
        "citations": ["abc123"],
    }
    docs = [
        {
            "_id": "abc123",
            "_source": {
                "host": {"name": HOST},
                "user": {"name": USER},
                "winlog": {"event_data": {"ServiceName": "svc_sql", "TargetUserName": USER}},
                "source": {"ip": "10.0.0.5"},
            },
        }
    ]
    guard = _guard()
    _teach_drafter_guard(guard, finding, docs)
    evidence = _build_evidence(finding, docs)
    server = _BodyServer(answer="{}")
    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: _http_provider(server)),
        pytest.raises(Exception),  # noqa: B017 - the fake model writes no draft
    ):
        await draft_detection(settings_kratos, finding=finding, evidence=evidence, guard=guard)
    assert server.bodies, "the model was never called"
    assert _leaks(server.messages(0), HOST, USER, "svc_sql") == [], server.messages(0)


async def test_hunt_campaign_block_and_earlier_hosts_are_replaced(
    settings_kratos: Settings,
) -> None:
    from soc_ai.api import hunt_runner
    from soc_ai.hunting import campaign_block
    from soc_ai.hunting.earlier import Confirmed, EarlierConclusions

    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.analyst_redaction_fail_closed = True
    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    text = f'- Machines: actor "{HOST}" at "10.0.0.9"; target "{OTHER_HOST}".'
    block = campaign_block.CampaignBlock(
        campaign_id=4,
        title="Lateral movement",
        text=text,
        machine_names=(HOST, "10.0.0.9", OTHER_HOST),
    )
    with patch.object(campaign_block, "blocks_for_hunt", AsyncMock(return_value=(block,))):
        kept = await hunt_runner._vetted_campaigns(ctx, campaign_block.Scope(), hours=24)
    assert kept.dropped == ()
    guard = ctx.egress_guard
    assert guard is not None
    assert _leaks(guard.sanitize_text(text), HOST, OTHER_HOST) == []
    earlier = EarlierConclusions(
        text=f"A true positive on {'dbsrv01'} at noon.",
        confirmed=(Confirmed(phrase="the alert", hosts=("dbsrv01",)),),
        parts=(("window", "A true positive on dbsrv01 at noon."),),
    )
    out, dropped = await hunt_runner._vetted_earlier(ctx, earlier)
    assert dropped == []
    assert _leaks(guard.sanitize_text(out or ""), "dbsrv01") == []


# ---------------------------------------------------------------------------
# N9: a value that equals a dict key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"user": {"name": "user"}, "message": "x"},
        {"host": {"name": "host"}},
        {"winlog": {"event_data": {"TargetDomainName": "winlog"}}},
        {"dns": {"query": {"name": "dns"}}},
    ],
)
def test_a_name_that_equals_a_key_leaves_the_key_as_it_is(payload: dict[str, Any]) -> None:
    out = _guard().sanitize_obj(payload)
    assert list(out) == list(payload), out
    inner = next(iter(out.values()))
    assert json.dumps(inner) != json.dumps(next(iter(payload.values()))), out


def test_a_key_that_is_a_learned_name_is_still_replaced() -> None:
    """A map keyed by host name: the key is data, not structure."""
    out = _guard().sanitize_obj({"host": {"name": HOST}, "by_host": {HOST: 12}})
    assert _leaks(out, HOST) == [], out


# ---------------------------------------------------------------------------
# N10: the realm of a dossier in the block text
# ---------------------------------------------------------------------------


async def test_dossier_block_sends_no_realm(settings_kratos: Settings) -> None:
    from tests.test_egress_field_redaction import DOMAIN, _dossier_block, _dossier_ctx

    guard = _guard()
    ctx = _dossier_ctx(settings_kratos, guard)
    block = await _dossier_block(ctx)
    assert f"domain: {DOMAIN}" in block
    out = guard.sanitize_text(block)
    assert f"domain: {DOMAIN}" not in out, out
    assert "domain: HOST_" in out, out
    # The realm still does not rewrite a public name or a plain word.
    assert "corp.example.com" in guard.sanitize_text("beacon to corp.example.com")
    assert "the corp office" in guard.sanitize_text("the corp office")


@pytest.mark.parametrize(
    "text",
    ["realm CORP", "Domain: corp", "workgroup=CORP", "NT domain: CORP"],
)
def test_a_learned_realm_after_a_realm_word_is_replaced(text: str) -> None:
    guard = _guard()
    guard.learn({"winlog": {"event_data": {"TargetDomainName": "CORP"}}})
    out = guard.sanitize_text(text)
    assert _leaks(out, "CORP") == [], out


# ---------------------------------------------------------------------------
# D4, the rest: JSON after a prefix, JSON lines, a deeper JSON text
# ---------------------------------------------------------------------------


def test_json_after_a_text_prefix_keeps_its_field_roles() -> None:
    raw = "EVE: " + json.dumps({"http": {"hostname": HOST}, "smb": {"ntlmssp": {"host": HOST}}})
    out = _guard().sanitize_obj({"message": raw})
    assert _leaks(out, HOST) == [], out
    assert out["message"].startswith("EVE: {")
    assert out["message"].replace("HOST_01", HOST) == raw


def test_json_lines_keep_their_field_roles() -> None:
    raw = json.dumps({"host": {"name": HOST}}) + "\n" + json.dumps({"host": {"name": OTHER_HOST}})
    out = _guard().sanitize_obj({"message": raw})
    assert _leaks(out, HOST, OTHER_HOST) == [], out
    assert out["message"].count("\n") == 1


def test_a_json_text_four_levels_deep_keeps_its_field_roles() -> None:
    inner: Any = {"host": {"name": HOST}}
    for key in ("d", "c", "b", "a"):
        inner = {key: json.dumps(inner)}
    out = _guard().sanitize_obj(inner)
    assert _leaks(out, HOST) == [], out


def test_plain_text_with_a_bracket_stays_as_it_is() -> None:
    text = "Logon [failed] for an account"
    assert _guard().sanitize_text(text) == text


# ---------------------------------------------------------------------------
# P16d of review 3: a reverse DNS name of an internal address
# ---------------------------------------------------------------------------

_V6_PTR = ".".join(reversed("fd000000000000000000000000000001")) + ".ip6.arpa"


def test_a_reverse_dns_name_takes_the_label_of_its_address() -> None:
    guard = _guard()
    out = guard.sanitize_text("PTR query for 5.0.0.10.in-addr.arpa from 10.0.0.5")
    assert out == "PTR query for IP_01 from IP_01", out
    assert guard.desanitize_obj(out) == "PTR query for 10.0.0.5 from 10.0.0.5"
    v6 = guard.sanitize_text(f"PTR {_V6_PTR}")
    assert "ip6.arpa" not in v6 and "IP_" in v6, v6


def test_a_public_reverse_dns_name_stays() -> None:
    assert "8.8.8.8.in-addr.arpa" in _guard().sanitize_text("PTR 8.8.8.8.in-addr.arpa")


def test_the_residue_sweep_and_the_leak_check_find_a_reverse_dns_name() -> None:
    from types import SimpleNamespace

    from soc_ai.oracle.sanitize import unsafe_residue
    from soc_ai.tools.online import first_internal_identifier

    text = "lookup 5.0.0.10.in-addr.arpa"
    assert unsafe_residue(text, allowlist=(), extra_hosts=(), extra_suffixes=()) != []
    settings = SimpleNamespace(
        oracle_internal_suffixes=(), oracle_extra_hosts=(), internal_cidrs=[]
    )
    assert first_internal_identifier(text, settings) == "5.0.0.10.in-addr.arpa"
    assert first_internal_identifier("lookup 8.8.8.8.in-addr.arpa", settings) is None


# ---------------------------------------------------------------------------
# The Host header of a raw request in payload_printable
# ---------------------------------------------------------------------------


def test_the_host_header_of_a_raw_request_is_replaced() -> None:
    raw = f"GET / HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: curl\r\n\r\n"
    out = _guard().sanitize_obj({"payload_printable": raw})
    assert _leaks(out, HOST) == [], out
    assert "Host: HOST_01\r\n" in out["payload_printable"]


@pytest.mark.parametrize(
    "raw",
    ["GET / HTTP/1.1\r\nHost: www.example.com\r\n", "Host: the server is down", "Host: 10.0.0.5"],
)
def test_a_public_or_prose_host_line_keeps_its_name(raw: str) -> None:
    out = _guard().sanitize_text(raw)
    assert "www.example.com" in out or "the server" in out or "IP_01" in out, out


# ---------------------------------------------------------------------------
# D9: a name that one chat turn replaced, in each later turn of the same chat
# ---------------------------------------------------------------------------

_TOOL_NAME = "asmith"


def _answer_with_the_user_label(body: dict[str, Any]) -> str:
    """The model names the user label that the tool result gave it."""
    import re

    tool_texts = [m["content"] for m in body["messages"] if m.get("role") == "tool"]
    labels = re.findall(r"USER_\d+", " ".join(tool_texts))
    assert labels, "the tool result held no user label"
    return f"{labels[-1]} logged on to the share."


def _chat_path(client: Any, chat: str) -> str:
    from tests.chat_action_helpers import seed

    if chat == "investigation":
        (inv_id,) = seed(client, [1])
        return f"/api/v1/investigations/{inv_id}/chat"
    if chat == "general":
        return "/api/v1/chat"
    if chat == "host":
        return "/api/v1/dossiers/192.0.2.5/chat"
    if chat == "lead":
        return f"/api/v1/hunts/leads/{_seed_lead(client, [['host', '192.0.2.5']])}/chat"
    return f"/api/v1/hunts/{_seed_hunt(client, [])}/chat"


@pytest.mark.parametrize("chat", ["investigation", "general", "host", "lead", "hunt"])
def test_a_name_of_an_earlier_turn_is_replaced_in_the_next_turn(
    redacted_client: Any, chat: str
) -> None:
    path = _chat_path(redacted_client, chat)
    values = {"field": "user.name", "values": [{"value": _TOOL_NAME, "count": 3}]}
    first = _BodyServer(
        answer=_answer_with_the_user_label,
        steps=[("t_field_values", {"field": "user.name"})],
    )
    with patch("soc_ai.agent.toolset.field_values", AsyncMock(return_value=values)):
        thread = ask_http(redacted_client, path, "Who logged on?", first)
    # The stored answer holds the real name: the analyst reads it.
    assert f"{_TOOL_NAME} logged on" in thread["messages"][-1]["text"], thread["messages"][-1]
    assert _leaks(first.messages(-1), _TOOL_NAME) == []

    second = _BodyServer(answer="It was a planned logon.")
    ask_http(redacted_client, path, "Was that logon expected?", second)
    assert second.bodies, "the model was never called"
    final = second.messages(-1)
    assert "logged on to the share" in final, final
    assert _leaks(final, _TOOL_NAME) == [], final


# ---------------------------------------------------------------------------
# F7 of the panel of release 1.6.2: the shapes that got through the redaction
# ---------------------------------------------------------------------------

# The text, the names that must not leave, and a part of the text that must stay.
_PANEL_TEXTS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("home", "home /home/kvhome.whiskey/docs", ("kvhome", "whiskey"), "/docs"),
    ("home dot", "home /home/kvhome.whiskey. Next", ("kvhome", "whiskey"), ". Next"),
    ("macos", "mac /Users/kvmac.echo/Library", ("kvmac", "echo"), "/Library"),
    ("workstation", "box DESKTOP-KVQ21G. Next", ("kvq21g",), ". Next"),
    ("suffix workstation", "box KVFIN-PC. Next", ("kvfin",), ". Next"),
    (
        "logon",
        "logon KVCORP\\kvlast.whiskey. Also KVCORP\\kvhome ran it",
        ("kvcorp", "kvlast", "whiskey", "kvhome"),
        " ran it",
    ),
    ("plain logon", "logon KVCORP\\kvplainone. Also", ("kvcorp", "kvplainone"), ". Also"),
    ("profile", "win C:\\Users\\kvwin.tango\\Desktop", ("kvwin", "tango"), "C:\\Users\\"),
    (
        "doubled profile",
        "win C:\\\\Users\\\\kvwin.tango\\\\Desktop",
        ("kvwin", "tango"),
        "C:\\\\Users\\\\",
    ),
    ("ipv6", "peer fd12:3456::7. Next", ("fd12",), ". Next"),
)
_PANEL_IDS = [row[0] for row in _PANEL_TEXTS]


@pytest.mark.parametrize(("_id", "raw", "names", "kept"), _PANEL_TEXTS, ids=_PANEL_IDS)
def test_a_panel_shape_is_replaced(_id: str, raw: str, names: tuple[str, ...], kept: str) -> None:
    guard = _guard(suffixes=(".corp.example",))
    # ``user.name`` teaches a part of the dotted user of the home path.
    out = guard.sanitize_obj({"message": raw, "user": {"name": "kvhome"}})["message"]
    assert [n for n in names if n in out.lower()] == [], out
    assert kept in out, out
    assert guard.residue(out) == []
    assert guard.desanitize_obj(out) == raw


@pytest.mark.parametrize(("_id", "raw", "names", "kept"), _PANEL_TEXTS, ids=_PANEL_IDS)
def test_the_residue_check_finds_a_panel_shape(
    _id: str, raw: str, names: tuple[str, ...], kept: str
) -> None:
    from soc_ai.oracle.sanitize import unsafe_residue

    assert _guard().residue(raw) != []
    assert unsafe_residue(json.dumps({"message": raw}), wire_escaped=True) != []


def test_the_residue_check_finds_a_half_replaced_home_path() -> None:
    assert _guard().residue("home /home/USER_01.whiskey/docs") != []


_SHORT = "beacon text KVBAREHOSTB again on its own"


@pytest.mark.parametrize(
    "teacher",
    [
        {"message": "query for kvbarehostb.corp.example sent"},
        {"dns": {"query": {"name": "kvbarehostb.corp.example"}}},
        {"typed_zeek": {"dns_queries": ["kvbarehostb.corp.example"]}},
        {"payload": "GET / HTTP/1.1\r\nHost: kvbarehostb.corp.example\r\n\r\n"},
        {"host": {"name": "kvbarehostb.corp.example"}},
    ],
    ids=["text", "dns", "dns list", "host header", "host field"],
)
def test_the_first_label_of_an_internal_name_is_replaced(teacher: dict[str, Any]) -> None:
    guard = _guard(suffixes=(".corp.example",))
    out = guard.sanitize_obj({"payload_printable": _SHORT, **teacher})
    assert _leaks(out, "kvbarehostb") == [], out
    # A later payload of the same guard, and the check of the raw text.
    assert _leaks(guard.sanitize_text(_SHORT), "kvbarehostb") == []
    assert any("KVBAREHOSTB".lower() in r for r in guard.residue(_SHORT))


def test_a_first_label_never_rewrites_a_public_name() -> None:
    """The name that a DNS search suffix makes: ``github.com.corp.example``."""
    guard = _guard(suffixes=(".corp.example",))
    public = "beacon to github.com now, then intranet-cdn.evil.com and cdn.intranet.evil.com"
    guard.sanitize_obj(
        {
            "destination": {"domain": "github.com.corp.example"},
            "dns": {"query": {"name": "github.com.corp.example"}},
            "message": "github.com.corp.example and intranet.corp.example",
        }
    )
    assert guard.sanitize_text(public) == public
    assert guard.residue(public) == []


def test_the_strict_border_of_a_first_label_survives_a_chat_turn() -> None:
    first = _guard(suffixes=(".corp.example",))
    first.learn({"message": "open intranet.corp.example"})
    second = _guard(suffixes=(".corp.example",))
    second.seed_labels(first.export_labels())
    public = "seen intranet-cdn.evil.com"
    assert second.sanitize_text(public) == public
    assert "intranet" not in second.sanitize_text("the intranet page")


def test_a_generic_first_label_is_not_learned() -> None:
    guard = _guard(suffixes=(".corp.example",))
    for word in ("mail", "login", "files", "2024", "_ldap"):
        guard.learn({"message": f"query for {word}.corp.example"})
    text = "the login of the mail server in 2024 wrote files"
    assert guard.sanitize_text(text) == text
    assert guard.residue(text) == []


def test_a_learned_realm_before_a_full_stop_is_replaced() -> None:
    guard = _guard()
    out = guard.sanitize_obj(
        {"TargetDomainName": "KVCORP", "message": "joined domain KVCORP. Next"}
    )
    assert out["message"] == "joined domain HOST_01. Next"
    public = "domain kvcorp.example.com"
    assert guard.sanitize_text(public) == public


def test_an_allowed_name_in_a_path_stays() -> None:
    guard = EgressGuard(extra_hosts=(), extra_suffixes=(), allowlist=("kvmac.echo", "kvwin.tango"))
    raw = "/Users/kvmac.echo/x and C:\\Users\\kvwin.tango\\y"
    assert guard.sanitize_text(raw) == raw
    assert guard.residue(raw) == []


# ---------------------------------------------------------------------------
# F7, review 1: the sender of the traffic chooses the name in a DNS query
# ---------------------------------------------------------------------------

_EVIDENCE_WORDS = (
    *("powershell", "mimikatz", "cobaltstrike", "rundll32", "psexec", "lsass"),
    *("severity", "verdict", "evidence", "rationale", "malware", "critical", "beacon"),
    *("suricata", "zeek", "doc_count", "payloads", "downloading", "ET-MALWARE"),
)


def _teach_queries(words: tuple[str, ...]) -> dict[str, Any]:
    """Each way that traffic teaches a first label, for each word."""
    names = [f"{w}.corp.example" for w in words]
    return {
        "dns": {"query": {"name": names}},
        "typed_zeek": {"dns_queries": names},
        "message": "queries for " + " and ".join(names),
        "tls": {"client": {"server_name": names[0]}},
        "http": {"virtual_host": names[-1]},
        "destination": {"domain": names[1]},
        "payload": "".join(f"GET / HTTP/1.1\r\nHost: {n}\r\n\r\n" for n in names),
    }


def test_a_query_never_rewrites_an_evidence_word_or_a_key() -> None:
    guard = _guard(suffixes=(".corp.example",))
    evidence = {
        "process": {"command_line": "powershell -enc SQBFAFgA; mimikatz sekurlsa"},
        "rule": {"name": "ET-MALWARE CobaltStrike beacon via PowerShell"},
        "counts": {"severity": 3, "verdict": "malware", "doc_count": 7},
        "note": "critical evidence in zeek and suricata: payloads, downloading, rundll32 lsass",
    }
    out = guard.sanitize_obj({**_teach_queries(_EVIDENCE_WORDS), **evidence})
    assert {k: out[k] for k in evidence} == evidence
    text = json.dumps(evidence)
    assert guard.sanitize_text(text) == text
    assert guard.residue(text) == []
    assert "corp.example" not in json.dumps(out)


def test_the_word_rule_keeps_a_machine_name() -> None:
    """A name that is no evidence word is learned beside the words."""
    guard = _guard(suffixes=(".corp.example",))
    guard.learn(_teach_queries((*_EVIDENCE_WORDS, "kvbarehostb", "backup-server")))
    out = guard.sanitize_text("on KVBAREHOSTB and backup-server with powershell")
    assert _leaks(out, "kvbarehostb", "backup-server") == [], out
    assert out.endswith("with powershell")


def test_a_machine_field_still_teaches_an_evidence_word() -> None:
    """``host.name`` names a machine of the network, so its name leaves as a label."""
    guard = _guard(suffixes=(".corp.example",))
    out = guard.sanitize_obj({"host": {"name": "sigma.corp.example"}, "message": "on SIGMA now"})
    assert out["message"] == "on HOST_01 now"


@pytest.mark.parametrize("redaction", [False, True], ids=["ledger only", "redaction on"])
def test_a_query_never_cuts_a_web_search(settings_kratos: Any, redaction: bool) -> None:
    from soc_ai.agent.egress_guard import egress_ledger
    from soc_ai.tools.egress_scrub import InternalTokens, scrub_query

    settings = settings_kratos.model_copy(update={"web_search_enabled": True})
    ctx = SimpleNamespace(
        settings=settings,
        egress_guard=_guard(suffixes=(".corp.example",)) if redaction else None,
        egress_ledger=None,
        effective_internal_hosts=(),
        effective_internal_suffixes=(".corp.example",),
    )
    ledger = egress_ledger(ctx)
    assert ledger is not None
    ledger.learn(_teach_queries((*_EVIDENCE_WORDS, "kvtoolone", "mail")))
    ledger.learn({"dns": {"query": {"name": "kvbarehostb.corp.example"}}})
    rules = InternalTokens(settings, suffixes=(".corp.example",), known=ledger.known_names())
    for query in (
        "mimikatz lsass dump technique",
        "CobaltStrike beacon JA3 " + "a" * 32,
        "kvtoolone tunnel detection",
    ):
        assert scrub_query(query, rules) == (query, 0)
    # A name that only traffic names stays out of the search rules (review 2):
    # the sender of a query must not stop a search. A machine field still counts.
    assert scrub_query("kvbarehostb", rules) == ("kvbarehostb", 0)
    ledger.learn({"host": {"name": "kvbarehostb.corp.example"}})
    rules = InternalTokens(settings, suffixes=(".corp.example",), known=ledger.known_names())
    assert scrub_query("kvbarehostb", rules) == (None, 1)


# Review 2: words that the list of evidence words does not hold. The fields of
# the evidence protect them, so a new tool needs no entry in the list.
_UNLISTED = ("kvtoolone", "kvtooltwo", "kvtoolthree", "kvtoolfour")
_UNLISTED_EVIDENCE: dict[str, Any] = {
    "process": {
        "name": "kvtoolone.exe",
        "command_line": "powershell -c kvtoolone ifm; kvtooltwo cl Security",
        "parent": {"args": ["cmd", "/c", "kvtoolfour"]},
    },
    "rule": {"name": "ET MALWARE kvtoolthree tunnel"},
    "message": "Sysmon: powershell -c kvtoolone ifm; kvtooltwo cl Security",
}


@pytest.mark.parametrize("order", ["one payload", "query first", "evidence first"])
def test_an_evidence_field_protects_a_word_that_no_list_holds(order: str) -> None:
    from soc_ai.oracle.sanitize import identifying_first_label

    assert all(identifying_first_label(w) for w in _UNLISTED)
    guard = _guard(suffixes=(".corp.example",))
    queries = {"typed_zeek": {"dns_queries": [f"{w}.corp.example" for w in _UNLISTED]}}
    if order == "one payload":
        out = guard.sanitize_obj({**queries, **_UNLISTED_EVIDENCE})
        assert "corp.example" not in json.dumps(out)
        out.pop("typed_zeek")
    elif order == "query first":
        guard.learn(queries)
        out = guard.sanitize_obj(_UNLISTED_EVIDENCE)
    else:
        guard.learn(_UNLISTED_EVIDENCE)
        guard.learn(queries)
        out = guard.sanitize_obj(_UNLISTED_EVIDENCE)
    assert out == _UNLISTED_EVIDENCE
    prompt = "Alert: ET MALWARE kvtoolthree tunnel, then kvtoolone ifm"
    assert guard.sanitize_text(prompt) == prompt
    assert guard.residue(json.dumps(_UNLISTED_EVIDENCE)) == []
    # The next turn of the chat keeps the protection.
    second = _guard(suffixes=(".corp.example",))
    second.seed_labels(guard.export_labels())
    second.learn(queries)
    assert second.sanitize_text(prompt) == prompt


def test_the_word_list_holds_common_tools() -> None:
    """The second layer: a text that no evidence field stands beside."""
    from soc_ai.oracle.sanitize import identifying_first_label

    tools = (
        "ntdsutil wevtutil dnscat dnscat2 iodine adfind regedit taskmgr mstsc cmdkey klist icacls "
        "takeown findstr cmstp msdt dcdiag systemd crontab sudo passwd openssl telnet nginx "
        "apache busybox docker kubectl linpeas winpeas proxychains qilin rhysida"
    )
    assert [w for w in tools.split() if identifying_first_label(w)] == []


def test_a_command_line_does_not_protect_the_host_it_names() -> None:
    """A word in the place of a host is no evidence word."""
    guard = _guard(suffixes=(".corp.example",))
    guard.learn({"dns": {"query": {"name": "kvbarehostb.corp.example"}}})
    for command in (
        "net use \\\\kvbarehostb\\share",
        "ssh kvbarehostb",
        "wmic /node:kvbarehostb process list",
        "mstsc /v:kvbarehostb",
        "Get-Process -ComputerName kvbarehostb",
        "curl http://kvbarehostb/x",
        "scp a.txt root@kvbarehostb:/tmp",
        "ping kvbarehostb.corp.example",
    ):
        out = guard.sanitize_obj({"process": {"command_line": command}, "message": _SHORT})
        assert _leaks(out, "kvbarehostb") == [], (command, out)


# Review 3: the other places that hold a tool name. Each row is a tool envelope
# or a field as a tool returns it, with the tool name that calls the guard.
_ENVELOPES: dict[str, tuple[str | None, Any]] = {
    "rule content": (
        "t_get_rule_content",
        {
            "found": True,
            "public_id": "9000001",
            "title": "ET MALWARE kvtool Tunnel Activity",
            "engine": "suricata",
            "description": "Detects kvtool",
            "content": 'alert dns (msg:"ET MALWARE kvtool Tunnel"; content:"kvtool"; sid:9000001;)',
        },
    ),
    "detection rows": (
        "t_query_detections",
        [{"id": "d1", "title": "kvtool Execution", "publicId": "9000002", "is_enabled": True}],
    ),
    "detection document": (None, {"so_detection": {"title": "kvtool Execution"}}),
    "rule body of an alert": (
        None,
        {"message": json.dumps({"alert": {"rule": 'alert dns (msg:"kvtool Tunnel"; sid:9;)'}})},
    ),
    "file path": ("t_query_events_oql", {"events": [{"file": {"path": "/tmp/kvtool"}}]}),
    "windows file path": (None, {"file": {"path": "C:\\tools\\kvtool\\x"}}),
    "working directory": (
        "t_query_events_oql",
        {"events": [{"process": {"working_directory": "/opt/kvtool"}}]},
    ),
    "user agent": (
        "t_query_events_oql",
        {"events": [{"user_agent": {"original": "kvtool/1.0"}}]},
    ),
    "zeek user agent": ("t_query_zeek", {"rows": [{"zeek_http_user_agent": "kvtool/1.0"}]}),
    "field values": (
        "t_field_values",
        {"field": "file.path", "values": [{"value": "/tmp/kvtool", "count": 2}]},
    ),
    "doubled backslashes": (
        "t_query_events_oql",
        {"events": [{"process": {"command_line": "C:\\\\tools\\\\kvtool -x"}}]},
    ),
    "doubled backslashes after a space": (
        None,
        {"process": {"command_line": '"C:\\\\Program Files (x86)\\\\kvtool" -x'}},
    ),
    "doubled slashes": (None, {"process": {"command_line": "/opt//kvtool -x"}}),
}


@pytest.mark.parametrize("order", ["query first", "evidence first"])
@pytest.mark.parametrize("envelope", list(_ENVELOPES))
def test_a_query_never_rewrites_a_tool_envelope(envelope: str, order: str) -> None:
    tool, raw = _ENVELOPES[envelope]
    guard = _guard(suffixes=(".corp.example",))
    query = {"dns": {"query": {"name": "kvtool.corp.example"}}}
    if order == "query first":
        guard.learn(query)
        assert guard.sanitize_text("kvtool") == "HOST_01"
    else:
        guard.learn(raw, tool_name=tool)
        guard.learn(query)
    assert guard.sanitize_obj(raw, tool_name=tool) == raw
    assert guard.residue(json.dumps(raw)) == []


@pytest.mark.parametrize(
    "command",
    [
        *("dir \\\\kvbarehostb\\c$", "\\\\kvbarehostb\\c$", 'type "\\\\kvbarehostb\\x"'),
        *("copy a /d:\\\\kvbarehostb\\x", "net use z: \\\\\\\\kvbarehostb\\\\x"),
        "robocopy c:\\x,\\\\kvbarehostb\\x",
        *("curl https://kvbarehostb/x", "mount //kvbarehostb/x"),
        "type \\\\?\\UNC\\kvbarehostb\\x",
    ],
)
def test_a_share_at_the_start_of_a_token_is_no_evidence(command: str) -> None:
    guard = _guard(suffixes=(".corp.example",))
    guard.learn({"dns": {"query": {"name": "kvbarehostb.corp.example"}}})
    out = guard.sanitize_obj({"process": {"command_line": command}, "message": _SHORT})
    assert _leaks(out, "kvbarehostb") == [], out


# ---------------------------------------------------------------------------
# F7, review 2: a name that release 1.6.3 replaced is still replaced
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["kvfin.corp.example", "kvfin.site.corp.example"])
@pytest.mark.parametrize(
    "path",
    [
        *("hostname", "source.domain", "source.address", "client.domain", "client.address"),
        *("server.domain", "destination.domain", "related.hosts", "x509.san.dns"),
        *("dns.answers.name", "url.domain", "url.full", "tls.client.server_name"),
        *("ssl.server_name", "http.virtual_host", "http.hostname", "zeek_http_host"),
    ],
)
def test_the_short_name_of_a_host_field_is_replaced(path: str, name: str) -> None:
    value: Any = f"https://{name}/x" if path == "url.full" else name
    if path == "related.hosts":
        value = [value]
    for key in reversed(path.split(".")):
        value = {key: value}
    guard = _guard(suffixes=(".corp.example",))
    out = guard.sanitize_obj({**value, "message": "logon on KVFIN by x"})
    assert out["message"] == "logon on HOST_01 by x"
    assert guard.residue("logon on KVFIN by x") != []


def test_a_hostname_field_teaches_an_evidence_word() -> None:
    """``hostname`` names a machine. ``http.hostname`` names the far end."""
    guard = _guard(suffixes=(".corp.example",))
    out = guard.sanitize_obj({"hostname": "fleet.corp.example", "message": "on FLEET now"})
    assert out["message"] == "on HOST_01 now"
    guard = _guard(suffixes=(".corp.example",))
    out = guard.sanitize_obj(
        {"http": {"hostname": "mimikatz.corp.example"}, "message": "mimikatz sekurlsa"}
    )
    assert out["message"] == "mimikatz sekurlsa"


# ---------------------------------------------------------------------------
# F7, review 2: a web request chooses the path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("root", ["/Users/", "/home/"])
def test_a_path_user_that_is_an_evidence_word_is_replaced_in_place_only(root: str) -> None:
    guard = _guard()
    raw = {
        "url": {"path": f"{root}ntdsutil/x {root}powershell/y"},
        "process": {"command_line": "powershell -c ntdsutil ifm"},
    }
    out = guard.sanitize_obj(raw)
    assert out["url"]["path"] == f"{root}USER_01/x {root}USER_02/y"
    assert out["process"] == raw["process"]
    text = "PowerShell and ntdsutil"
    assert guard.sanitize_text(text) == text
    assert guard.residue(text) == []
    assert guard.desanitize_obj(out) == raw


@pytest.mark.parametrize(
    "request_",
    [
        {"url": {"path": "/Users/kvtoolone/x"}},
        {"zeek_http_uri": "/Users/kvtoolone/x"},
        {"payload_printable": "GET /Users/kvtoolone/x HTTP/1.1"},
    ],
    ids=["url field", "uri field", "request line"],
)
def test_a_web_request_teaches_no_macos_user(request_: dict[str, Any]) -> None:
    guard = _guard()
    out = guard.sanitize_obj({**request_, "note": "kvtoolone ifm"})
    assert out["note"] == "kvtoolone ifm"
    assert _leaks({k: v for k, v in out.items() if k != "note"}, "kvtoolone") == []
    # A path of a machine still teaches its user.
    guard.learn({"file": {"path": "/Users/kvtoolone/Library"}})
    assert guard.sanitize_text("kvtoolone logged on") == "USER_01 logged on"


# A name of a person that is also a common word, a tool or a malware family.
_NAMES_OF_PEOPLE = (
    *("wilson", "grant", "mark", "will", "bill", "rose", "hope", "ruby", "rita", "akira"),
    *("darwin", "conti", "yara", "vidar", "young", "king", "page", "mespinoza", "amadey", "gozi"),
)


@pytest.mark.parametrize(
    ("root", "user"),
    [
        *(("/home/", u) for u in (*_NAMES_OF_PEOPLE, "powershell", "kvhome")),
        *(("/Users/", u) for u in (*_NAMES_OF_PEOPLE, "kvhome")),
    ],
)
def test_the_user_of_a_host_path_is_replaced_in_each_text(root: str, user: str) -> None:
    """The host writes this path. The sender of the traffic does not."""
    guard = _guard()
    raw = {
        "process": {"command_line": f"cat {root}{user}/.ssh/id_rsa"},
        "note": f"session opened for {user} by root",
    }
    out = guard.sanitize_obj(raw)
    assert out["note"] == "session opened for USER_01 by root"
    assert out["process"]["command_line"] == f"cat {root}USER_01/.ssh/id_rsa"
    assert guard.residue(raw["note"]) != []
    assert guard.desanitize_obj(out) == raw


@pytest.mark.parametrize("user", _NAMES_OF_PEOPLE)
def test_a_name_of_a_person_in_a_web_home_path_is_replaced(user: str) -> None:
    guard = _guard()
    out = guard.sanitize_obj({"url": {"path": f"/home/{user}/x"}, "note": f"logon of {user}"})
    assert out == {"url": {"path": "/home/USER_01/x"}, "note": "logon of USER_01"}


def test_the_first_part_of_a_dotted_home_user_is_replaced_too() -> None:
    """The base read ``kvhome`` of ``/home/kvhome.whiskey`` as the user."""
    guard = _guard()
    out = guard.sanitize_obj(
        {"process": {"command_line": "ls /home/kvhome.whiskey/x"}, "note": "logon of kvhome"}
    )
    assert out["process"]["command_line"] == "ls /home/USER_01/x"
    assert out["note"] == "logon of USER_01"
    second = _guard()
    second.seed_labels(guard.export_labels())
    assert second.sanitize_text("logon of kvhome") == "logon of USER_01"


def test_the_evidence_words_cover_the_keys_and_the_prompts() -> None:
    """The model reads these words, so no name of the traffic may replace them.

    A new field key or tool belongs in ``soc_ai/oracle/_evidence_words.py``. The
    prose of the prompts may hold a few words that the list does not have.
    """
    from pydantic_ai import Agent
    from soc_ai.agent import chat_agent, hunt, prompts
    from soc_ai.agent.toolset import register_read_tools
    from soc_ai.oracle import client
    from soc_ai.oracle.redact import _structural_keys
    from soc_ai.oracle.sanitize import identifying_first_label
    from soc_ai.triage_models import TriageReport

    keys = {*_structural_keys(), *TriageReport.model_fields, *hunt.HuntReport.model_fields}
    keys |= set(client.OracleVerdict.model_fields)
    texts = [
        value
        for module in (prompts, hunt, chat_agent, client)
        for name, value in vars(module).items()
        if isinstance(value, str) and not name.startswith("__")
    ]
    ctx = InvestigationContext(
        settings=Settings.model_construct(web_search_enabled=True, crawl4ai_enabled=True),
        auth=cast("Any", object()),
        elastic=cast("Any", type("Grid", (), {})()),
    )
    for role in ("investigator", "chat", "hunt", "oracle"):
        agent: Agent[None, str] = Agent()
        register_read_tools(agent, ctx, role=cast("Any", role))
        for name, tool in agent._function_toolset.tools.items():
            schema = tool.tool_def.parameters_json_schema
            keys |= {name, *schema.get("properties", {})}
            texts.append(f"{name} {tool.tool_def.description} {json.dumps(schema)}")
    assert sorted(k for k in keys if identifying_first_label(k)) == []
    words = {w for text in texts for w in re.findall(r"(?<![\w-])[a-z]{4,}(?![\w-])", text.lower())}
    missing = sorted(w for w in words if identifying_first_label(w))
    assert len(words) > 1500
    assert len(missing) < len(words) * 0.03, missing


def test_two_names_of_one_host_as_keys_keep_both_values() -> None:
    guard = _guard(suffixes=(".corp.example",))
    raw = {"buckets": {"kvbare.corp.example": 5, "kvbare": 7}}
    for case in (raw, {"buckets": dict(reversed(raw["buckets"].items()))}):
        out = guard.sanitize_obj(case)["buckets"]
        assert sorted(out.values()) == [5, 7], out
        assert next(iter(out)) == "HOST_01"
        assert _leaks(out, "kvbare") == [], out
        # A second pass changes nothing.
        assert guard.sanitize_obj({"buckets": out})["buckets"] == out
