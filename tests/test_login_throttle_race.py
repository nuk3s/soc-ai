"""The credential throttles hold under concurrent requests.

The sign-in route and the password-change route used to check the lock, await
the bcrypt check, and only then record the failure. Every request in a burst
passed the check before the first failure landed, so on the range 40 concurrent
wrong sign-ins for one username answered 40 times 401 and never 429. These
tests drive the real routes through an in-process ASGI client and fire the
requests with ``asyncio.gather``, so they interleave at every await the way a
burst does on a live server.

The burst tests hold each password check open with :func:`_slow_counted_checks`
and count the checks. The suite runs bcrypt at cost 4, so a real check takes
about 1 ms. With a check that short, the old check-then-act code let few extra
requests through, and the password change test passed on the old code in 5 of
6 runs (review of 2026-12-12). A held check keeps the race window open on every
run, so the old code fails each time with 40 checks.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from contextlib import ExitStack, asynccontextmanager, contextmanager
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import auth as auth_svc

ADMIN_PW = "race-admin-pw"
NEW_PW = "a-much-better-pw"
ORIGIN = {"Origin": "http://testserver"}
PEER = "192.0.2.10"
BURST = 40
# How long each password check stays open in the burst tests. All 40 requests
# reach the throttle inside this time, also on a slow CI runner.
HOLD_S = 0.3


class _Checks:
    """The number of password checks that started."""

    def __init__(self) -> None:
        self.count = 0


@contextmanager
def _slow_counted_checks() -> Iterator[_Checks]:
    """Count each password check and hold it open for ``HOLD_S`` seconds.

    The sign-in route reaches ``verify_password`` through ``authenticate`` and
    the password change route calls it through the module, so one patch on the
    module covers both. The count is the property the fix must hold: at most
    the limit of checks for one key.
    """
    real = auth_svc.verify_password
    checks = _Checks()

    async def held(password: str, password_hash: str) -> bool:
        checks.count += 1
        await asyncio.sleep(HOLD_S)
        return await real(password, password_hash)

    with patch.object(auth_svc, "verify_password", held):
        yield checks


@pytest.fixture
def auth_settings(settings_kratos: Settings, tmp_path: Path) -> Settings:
    return settings_kratos.model_copy(
        update={
            "api_auth_required": True,
            "bootstrap_admin_password": SecretStr(ADMIN_PW),
            "soc_ai_data_dir": tmp_path / "data",
        }
    )


@asynccontextmanager
async def _asgi_client(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    """The real app, with its lifespan, behind an in-process httpx client."""
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, client=(PEER, 50000))
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                yield client


async def _sign_in(client: httpx.AsyncClient, username: str, password: str) -> httpx.Response:
    return await client.post("/api/v1/login", json={"username": username, "password": password})


async def _change(client: httpx.AsyncClient, current: str) -> httpx.Response:
    return await client.post(
        "/api/v1/me/password",
        json={"current_password": current, "new_password": NEW_PW},
        headers=ORIGIN,
    )


async def test_concurrent_wrong_sign_ins_for_one_username_stop_at_the_limit(
    auth_settings: Settings,
) -> None:
    """40 concurrent wrong sign-ins: 5 reach the password check, 35 get 429."""
    limit = auth_svc.login_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        with _slow_counted_checks() as checks:
            answers = await asyncio.gather(
                *(_sign_in(client, "admin", f"wrong-{i}") for i in range(BURST))
            )
        codes = Counter(r.status_code for r in answers)
        assert checks.count == limit, (checks.count, codes)
        assert codes == {401: limit, 429: BURST - limit}, codes
        refused = [r for r in answers if r.status_code == 429]
        assert {r.json()["detail"]["reason"] for r in refused} == {"too_many_attempts"}
        assert {r.headers["Retry-After"] for r in refused} == {"300"}
        # The lock holds after the burst, also for the right password.
        assert (await _sign_in(client, "admin", ADMIN_PW)).status_code == 429


async def test_concurrent_sign_ins_for_many_usernames_stop_at_the_address_limit(
    auth_settings: Settings,
) -> None:
    """A spray of 40 usernames from one address: 20 reach the check, 20 get 429."""
    limit = auth_svc.login_ip_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        with _slow_counted_checks() as checks:
            answers = await asyncio.gather(
                *(_sign_in(client, f"user{i}", "wrong") for i in range(BURST))
            )
        codes = Counter(r.status_code for r in answers)
        # An unknown username still gets a check against the dummy hash.
        assert checks.count == limit, (checks.count, codes)
        assert codes == {401: limit, 429: BURST - limit}, codes
        hints = {r.json()["detail"]["hint"] for r in answers if r.status_code == 429}
        assert hints == {"Too many failed sign-ins from this address. Try again in 15 minutes."}
    # The address slot refused after the username slot was reserved. The route
    # gave the username slot back, so each refused username keeps every try.
    user_throttle = auth_svc.login_throttle
    for i, answer in enumerate(answers):
        if answer.status_code == 429:
            with ExitStack() as held:
                for _ in range(user_throttle.max_failures):
                    held.enter_context(user_throttle.attempt(PEER, f"user{i}"))


async def test_concurrent_wrong_current_passwords_stop_at_the_limit(
    auth_settings: Settings,
) -> None:
    """The password change is the same oracle and holds the same limit."""
    limit = auth_svc.password_change_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        assert (await _sign_in(client, "admin", ADMIN_PW)).status_code == 200
        with _slow_counted_checks() as checks:
            answers = await asyncio.gather(*(_change(client, f"wrong-{i}") for i in range(BURST)))
        codes = Counter(r.status_code for r in answers)
        assert checks.count == limit, (checks.count, codes)
        assert codes == {400: limit, 429: BURST - limit}, codes
        refused = [r for r in answers if r.status_code == 429]
        assert {r.json()["detail"]["reason"] for r in refused} == {"too_many_attempts"}
        # The lock holds for the right current password too.
        assert (await _change(client, ADMIN_PW)).status_code == 429


async def test_right_password_after_fewer_failures_than_the_limit_signs_in(
    auth_settings: Settings,
) -> None:
    """Four concurrent failures leave one try. The right password still signs in."""
    limit = auth_svc.login_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        wrong = await asyncio.gather(
            *(_sign_in(client, "admin", f"wrong-{i}") for i in range(limit - 1))
        )
        assert [r.status_code for r in wrong] == [401] * (limit - 1)
        ok = await _sign_in(client, "admin", ADMIN_PW)
        assert ok.status_code == 200, ok.text


async def test_right_password_inside_a_burst_below_the_limit_signs_in(
    auth_settings: Settings,
) -> None:
    """A slot held by a request in flight does not refuse a request below the limit."""
    limit = auth_svc.login_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        answers = await asyncio.gather(
            _sign_in(client, "admin", ADMIN_PW),
            *(_sign_in(client, "admin", f"wrong-{i}") for i in range(limit - 1)),
        )
        assert answers[0].status_code == 200, answers[0].text
        assert [r.status_code for r in answers[1:]] == [401] * (limit - 1)


async def test_success_resets_the_count_for_the_next_burst(auth_settings: Settings) -> None:
    """A success clears the count. The next burst again gets the full limit."""
    limit = auth_svc.login_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        for i in range(limit - 1):
            assert (await _sign_in(client, "admin", f"wrong-{i}")).status_code == 401
        assert (await _sign_in(client, "admin", ADMIN_PW)).status_code == 200
        answers = await asyncio.gather(
            *(_sign_in(client, "admin", f"again-{i}") for i in range(BURST))
        )
        codes = Counter(r.status_code for r in answers)
        assert codes == {401: limit, 429: BURST - limit}, codes


async def test_password_change_success_resets_its_count(auth_settings: Settings) -> None:
    limit = auth_svc.password_change_throttle.max_failures
    async with _asgi_client(auth_settings) as client:
        assert (await _sign_in(client, "admin", ADMIN_PW)).status_code == 200
        for i in range(limit - 1):
            assert (await _change(client, f"wrong-{i}")).status_code == 400
        ok = await _change(client, ADMIN_PW)
        assert ok.status_code == 200, ok.text
        assert (await _change(client, "wrong-again")).status_code == 400


# ── the slot contract, without the routes ───────────────────────────────────


def test_a_held_slot_counts_against_the_limit_until_it_settles() -> None:
    throttle = auth_svc.LoginThrottle(max_failures=2, cooldown_s=300)
    with throttle.attempt("192.0.2.7", "admin"), throttle.attempt("192.0.2.7", "admin"):
        # Two checks in flight hold both tries. A third is refused at once,
        # with the wait the lock has if both fail.
        with (
            pytest.raises(auth_svc.ThrottleRefusedError) as refused,
            throttle.attempt("192.0.2.7", "admin"),
        ):
            pass
        assert refused.value.throttle is throttle
        assert refused.value.retry_after == 300
        # Another username and another address are other keys.
        with throttle.attempt("192.0.2.7", "jordan"), throttle.attempt("192.0.2.8", "admin"):
            pass


def test_an_unsettled_slot_gives_its_try_back() -> None:
    """An exception before the verdict counts nothing, as before the fix."""
    throttle = auth_svc.LoginThrottle(max_failures=1)
    with pytest.raises(RuntimeError, match="boom"), throttle.attempt("192.0.2.7", "admin"):
        raise RuntimeError("boom")
    assert throttle.failures_left("192.0.2.7", "admin") == 1
    with throttle.attempt("192.0.2.7", "admin") as slot:
        assert slot.failed() is True
    assert throttle.is_locked("192.0.2.7", "admin") is True


def test_a_success_keeps_the_slots_other_requests_hold() -> None:
    """A failure that lands after a success still counts."""
    throttle = auth_svc.LoginThrottle(max_failures=2)
    with throttle.attempt("192.0.2.7", "admin") as wrong:
        with throttle.attempt("192.0.2.7", "admin") as right:
            right.succeeded()
        # The success did not free the slot the wrong guess holds.
        with throttle.attempt("192.0.2.7", "admin") as third:
            with (
                pytest.raises(auth_svc.ThrottleRefusedError),
                throttle.attempt("192.0.2.7", "admin"),
            ):
                pass
            assert third.failed() is False
        assert wrong.failed() is True


def test_a_slot_settles_once() -> None:
    throttle = auth_svc.LoginThrottle()
    with throttle.attempt("192.0.2.7", "admin") as slot:
        slot.failed()
        with pytest.raises(RuntimeError, match="once"):
            slot.succeeded()
    with pytest.raises(RuntimeError, match="once"):
        throttle.attempt("192.0.2.7", "admin").failed()
