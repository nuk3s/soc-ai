"""The rate limit of the hosted demo and the address that it keys on (cloud review 3, T1).

render.yaml sets ``API_RATE_LIMIT_PER_MIN=120`` and no ``PROXY_TRUSTED_IPS``. The
limiter keys on ``client_ip()``, and ``client_ip()`` trusts ``X-Forwarded-For``
only from a peer in ``proxy_trusted_ips``. Behind the platform edge, every
visitor then shares the bucket of the edge address. The Render documentation
does not name the source range of its load balancer or the place of the client
in ``X-Forwarded-For``. So the trust setting stays as it is, and the demo logs
the peer and the full forwarded header of its first requests. The owner reads that
line in the Render log and then sets the trust range.

docker/demo-entrypoint.sh starts uvicorn with ``--no-proxy-headers``, so no
middleware of uvicorn changes the peer before the app. All addresses are
documentation addresses or private addresses. Nothing leaves the process.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._shared import client_ip
from soc_ai.config import Settings
from soc_ai.demo.fixtures import FIXTURES_VERSION
from soc_ai.main import create_app
from starlette.datastructures import Headers

from tests.conftest import _base_settings_kwargs

EDGE = "10.20.30.40"  # a stand-in for the platform edge, in a private range
VISITOR_A = "203.0.113.10"
VISITOR_B = "203.0.113.20"


@pytest.fixture(autouse=True)
def no_sample_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A demo with no sample record. No test here reads one, and each start of the demo
    writes all of them."""
    empty = tmp_path / "fixtures.json"
    empty.write_text(json.dumps({"version": FIXTURES_VERSION, "anchor": "2026-12-01T00:00:00Z"}))
    monkeypatch.setattr("soc_ai.demo.fixtures.DEFAULT_FIXTURES", empty)


@contextmanager
def _client(settings: Settings, peer: str = EDGE) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app, client=(peer, 50000)) as c:
            yield c


def _settings(*, demo: bool = False, **overrides: Any) -> Settings:
    kwargs = {**_base_settings_kwargs(), **overrides}
    if demo:
        kwargs["es_hosts"] = ["http://127.0.0.1:9200"]
    return Settings(**kwargs).model_copy(update={"soc_ai_demo": demo})


def _codes(settings: Settings, peer: str = EDGE) -> list[int]:
    out: list[int] = []
    with _client(settings, peer) as c:
        for _ in range(3):
            out.append(c.get("/api/v1/none", headers={"x-forwarded-for": VISITOR_A}).status_code)
        out.append(c.get("/api/v1/none", headers={"x-forwarded-for": VISITOR_B}).status_code)
    return out


def _peer_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if "demo peer check" in r.getMessage()]


# --- client_ip for a trusted and an untrusted peer ---------------------------


def _request(peer: str, xff: str) -> Any:
    return SimpleNamespace(
        client=SimpleNamespace(host=peer), headers=Headers({"x-forwarded-for": xff})
    )


def test_a_peer_in_a_trusted_range_gives_the_right_most_untrusted_hop() -> None:
    settings = SimpleNamespace(proxy_trusted_ips=["10.0.0.0/8"])
    assert client_ip(_request(EDGE, f"198.51.100.1, {VISITOR_A}"), settings) == VISITOR_A


def test_an_untrusted_peer_keeps_its_own_address() -> None:
    """A visitor that reaches the app directly cannot choose its bucket."""
    settings = SimpleNamespace(proxy_trusted_ips=["10.0.0.0/8"])
    assert client_ip(_request("192.0.2.50", VISITOR_A), settings) == "192.0.2.50"


def test_with_no_trusted_proxy_every_visitor_shares_the_edge_bucket() -> None:
    """The demo setting of render.yaml: visitor B is refused after visitor A spent the bucket."""
    assert _codes(_settings(api_rate_limit_per_min=3)) == [404, 404, 404, 429]


def test_with_the_edge_range_trusted_each_visitor_has_a_bucket() -> None:
    settings = _settings(api_rate_limit_per_min=3, proxy_trusted_ips=["10.0.0.0/8"])
    assert _codes(settings) == [404, 404, 404, 404]


@pytest.mark.parametrize(
    ("trusted", "second_network"),
    [(["10.0.0.0/8"], 429), (["10.0.0.0/8", "198.51.100.0/24"], 200)],
    ids=["only the nearest proxy", "both proxies"],
)
def test_the_api_shows_a_wrong_trust_list_and_the_page_does_not(
    trusted: list[str], second_network: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 11 of the owner steps in the demo design document.

    The limiter does not count /app, so the page opens for a visitor whose API
    requests get the answer 429. Only an API path can prove the trust list.
    """
    # One minute for the whole test, because the count starts again each minute. Only
    # the name in soc_ai.main changes: the event loop reads time.monotonic itself.
    monkeypatch.setattr("soc_ai.main.time", SimpleNamespace(monotonic=lambda: 6000.0))
    settings = _settings(demo=True, api_rate_limit_per_min=3, proxy_trusted_ips=trusted)
    first = {"x-forwarded-for": f"{VISITOR_A}, 198.51.100.7"}
    second = {"x-forwarded-for": f"{VISITOR_B}, 198.51.100.7"}
    with _client(settings) as c:
        codes = [c.get("/api/v1/about", headers=first).status_code for _ in range(4)]
        assert codes == [200, 200, 200, 429]
        assert c.get("/api/v1/about", headers=second).status_code == second_network
        assert c.get("/app/", headers=second).status_code != 429


def test_a_trusted_range_does_not_trust_a_peer_outside_it() -> None:
    settings = _settings(api_rate_limit_per_min=3, proxy_trusted_ips=["10.0.0.0/8"])
    assert _codes(settings, peer="192.0.2.50") == [404, 404, 404, 429]


# --- the peer line at demo start ---------------------------------------------


def test_the_demo_logs_the_peer_and_the_forwarded_header_of_its_first_requests(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings(demo=True)) as c:
        c.get("/healthz")
        for i in range(7):
            c.get("/api/v1/none", headers={"x-forwarded-for": f"203.0.113.{i + 1}"})
        c.get("/api/v1/none")
    assert _peer_lines(caplog) == [
        f"demo peer check {i + 1} of 5: peer='{EDGE}' x-forwarded-for='203.0.113.{i + 1}'"
        for i in range(5)
    ]


def test_a_page_load_uses_one_line_so_the_second_network_shows(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """One page load is a dozen requests. They must not use every line."""
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings(demo=True)) as c:
        for visitor in (VISITOR_A, VISITOR_B):
            for _ in range(12):
                c.get("/api/v1/none", headers={"x-forwarded-for": f"{visitor}, 198.51.100.7"})
    assert _peer_lines(caplog) == [
        f"demo peer check 1 of 5: peer='{EDGE}' x-forwarded-for='{VISITOR_A}, 198.51.100.7'",
        f"demo peer check 2 of 5: peer='{EDGE}' x-forwarded-for='{VISITOR_B}, 198.51.100.7'",
    ]


def test_the_two_requests_of_the_owner_steps_show_before_a_page_load_uses_the_lines(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A CDN can send one page load through many addresses, and each pair uses a line.

    The owner steps in the demo design document send the two requests of the check
    before a browser opens the demo, so both have a line.
    """
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings(demo=True)) as c:
        c.get(
            "/api/v1/about", headers={"x-forwarded-for": f"192.0.2.66, {VISITOR_A}, 198.51.100.1"}
        )
        c.get("/api/v1/about", headers={"x-forwarded-for": f"{VISITOR_B}, 198.51.100.2"})
        for i in range(12):
            chain = f"{VISITOR_A}, 198.51.100.{i % 6 + 1}"
            c.get("/api/v1/none", headers={"x-forwarded-for": chain})
    lines = _peer_lines(caplog)
    assert len(lines) == 5
    assert f"'192.0.2.66, {VISITOR_A}, 198.51.100.1'" in lines[0]
    assert f"'{VISITOR_B}, 198.51.100.2'" in lines[1]


def test_a_visitor_that_the_shared_limit_refuses_still_has_a_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    assert _codes(_settings(demo=True, api_rate_limit_per_min=3)) == [404, 404, 404, 429]
    assert [line.rpartition("=")[2] for line in _peer_lines(caplog)] == [
        f"'{VISITOR_A}'",
        f"'{VISITOR_B}'",
    ]


def test_the_peer_line_holds_every_forwarded_header_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings(demo=True)) as c:
        c.get(
            "/api/v1/none",
            headers=[("x-forwarded-for", VISITOR_A), ("x-forwarded-for", "198.51.100.7")],
        )
    assert _peer_lines(caplog) == [
        f"demo peer check 1 of 5: peer='{EDGE}' x-forwarded-for='{VISITOR_A}, 198.51.100.7'"
    ]


def test_the_demo_logs_no_peer_line_when_the_trust_range_is_set(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The check is over, and each start of the free host would log visitors again."""
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings(demo=True, proxy_trusted_ips=["10.0.0.0/8"])) as c:
        c.get("/api/v1/none", headers={"x-forwarded-for": VISITOR_A})
    assert _peer_lines(caplog) == []


def test_the_demo_logs_no_peer_line_when_the_check_is_off(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unclear check leaves the trust list empty, and the lines must still end."""
    monkeypatch.setenv("SOC_AI_DEMO_PEER_CHECK", "false")
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings(demo=True)) as c:
        c.get("/api/v1/none", headers={"x-forwarded-for": VISITOR_A})
    assert _peer_lines(caplog) == []


def test_the_demo_entrypoint_leaves_the_socket_peer_alone() -> None:
    """FORWARDED_ALLOW_IPS on the host must not make uvicorn rewrite the peer."""

    script = Path(__file__).resolve().parents[1] / "docker" / "demo-entrypoint.sh"
    code = script.read_text(encoding="utf-8").replace("\\\n", " ")
    (command,) = [line for line in code.splitlines() if line.startswith("exec python -m uvicorn")]
    assert "--no-proxy-headers" in command.split()


def test_an_install_that_is_not_the_demo_logs_no_peer_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="soc_ai.main")
    with _client(_settings()) as c:
        c.get("/api/v1/none", headers={"x-forwarded-for": VISITOR_A})
    assert _peer_lines(caplog) == []


def test_render_yaml_never_trusts_every_peer() -> None:
    """A trust range must come from the peer line, never from a guess of all peers."""
    import ipaddress

    import yaml

    blueprint = yaml.safe_load(
        (Path(__file__).resolve().parents[1] / "render.yaml").read_text(encoding="utf-8")
    )
    env = {e["key"]: str(e.get("value", "")) for e in blueprint["services"][0]["envVars"]}
    for entry in filter(None, (x.strip() for x in env.get("PROXY_TRUSTED_IPS", "").split(","))):
        assert ipaddress.ip_network(entry, strict=False).prefixlen > 0, entry


def test_the_render_yaml_comment_agrees_with_the_full_procedure() -> None:
    """R37 of the final review: the comment said to open the demo from two networks.
    One page load can use all 5 lines, so the procedure forbids an open page."""

    raw = (Path(__file__).resolve().parents[1] / "render.yaml").read_text(encoding="utf-8")
    text = " ".join(raw.replace("#", " ").split())
    assert "Open the demo from two networks" not in text
    assert "close each open page of the demo and send one request to /api/v1/about" in text
    assert "then delete the logged addresses" in text
    assert "docs/dev/superpowers/specs/2026-07-12-demo-site-design.md in the lab repository" in text
    assert "limits of the demo with copies for one visitor address need PROXY_TRUSTED_IPS" in text
