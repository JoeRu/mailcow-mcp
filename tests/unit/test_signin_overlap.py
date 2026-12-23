"""Submissions of one sign-in that overlap, such as double clicks."""

import asyncio
import gc
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx2
import pytest
from oauth_server import ORIGIN, PASSWORD, events, query
from signin_site import IP, MAILBOX, SAME, Site, returned

from mailcow_mcp.oauth.browser import cookie_name, csrf_token
from mailcow_mcp.signin import attempts

type Capture = pytest.CaptureFixture[str]

OK = {"event": "signin_ok", "ip": IP, "mailbox": MAILBOX}


def failed(reason: str) -> dict[str, str]:
    return {"event": "signin_failed", "ip": IP, "mailbox": MAILBOX, "reason": reason}


def wait_until(condition: Callable[[], bool]) -> None:
    for _ in range(1000):
        if condition():
            return
        time.sleep(0.005)
    pytest.fail("it did not happen")


class Clicks:
    """Sends forms while the checks are held up."""

    def __init__(self, site: Site) -> None:
        self.site = site
        self.gate = site.method.gate = threading.Event()
        self.path, self.token, self.verifier = site.open()
        self.pending = self.path.partition("=")[2]
        # As sent by the browser before the first answer deletes it.
        self.cookie = f"{cookie_name(self.pending)}={site.secret(self.pending)}"
        self.pool = ThreadPoolExecutor(10)
        self.arrived = 0
        original = site.provider.pending

        async def pending(pending_id: str, secret: str | None) -> Any:
            try:
                return await original(pending_id, secret)
            finally:
                self.arrived += 1

        site.provider.pending = pending  # type: ignore[method-assign]

    def post(self, cookie: str | None = None, **fields: Any) -> Any:
        """Send a form from a browser window that has only the sign-in's cookie."""
        data = {"csrf": self.token, "mailbox": MAILBOX, "password": PASSWORD} | fields
        headers = SAME | {"X-Real-IP": IP, "Cookie": cookie or self.cookie}
        assert self.site.http.portal

        async def send() -> Any:
            nginx = ("10.249.77.7", 40000)
            transport = httpx2.ASGITransport(app=self.site.app, client=nginx)
            async with httpx2.AsyncClient(transport=transport, base_url=ORIGIN) as browser:
                return await browser.post(self.path, data=data, headers=headers)

        return self.site.http.portal.call(send)

    def click(self, **fields: Any) -> "Future[Any]":
        """Send a form and return when the server has it."""
        before = self.arrived
        answer = self.pool.submit(self.post, **fields)
        wait_until(lambda: self.arrived > before)
        time.sleep(0.05)  # the step after that needs no waiting
        return answer


@pytest.fixture
def site(tmp_path: Path) -> Iterator[Site]:
    site = Site(tmp_path)
    with site.http:
        yield site
    site.store.close()


@pytest.fixture
def clicks(site: Site) -> Iterator[Clicks]:
    clicks = Clicks(site)
    yield clicks
    clicks.gate.set()
    clicks.pool.shutdown()


def test_same_values_share_one_check(clicks: Clicks, site: Site, capsys: Capture) -> None:
    answers = [clicks.click() for _ in range(4)]
    assert not any(answer.done() for answer in answers)
    clicks.gate.set()
    urls = {returned(answer.result(5)) for answer in answers}
    assert len(site.method.calls) == 1
    assert len(urls) == 1 and site.rows("connections") == 1
    assert events(capsys) == [OK]
    assert site.redeem(query(urls.pop())["code"], clicks.verifier).status_code == 200


@pytest.mark.parametrize(("seconds", "shared"), [(0, True), (30, True), (31, False)])
def test_second_click_after_the_first_has_finished(
    seconds: int, shared: bool, clicks: Clicks, site: Site, capsys: Capture
) -> None:
    clicks.gate.set()
    first = returned(clicks.post())
    site.clock.now += seconds
    second = clicks.post()
    assert len(site.method.calls) == site.rows("connections") == 1
    if shared:
        assert returned(second) == first
        assert events(capsys) == [OK]
    else:
        assert second.status_code == 404
        assert [event["event"] for event in events(capsys)] == ["signin_ok", "request_rejected"]


@pytest.mark.parametrize(
    "fields",
    [{"password": "other"}, {"mailbox": "other@example.org"}, {"permission": ["send"]}],
)
def test_finished_result_is_not_given_for_other_values(
    fields: dict[str, Any], clicks: Clicks, site: Site
) -> None:
    clicks.gate.set()
    returned(clicks.post())
    answer = clicks.post(**fields)
    assert answer.status_code == 404 and "code=" not in answer.text
    assert len(site.method.calls) == 1


def test_other_values_during_a_successful_check(
    clicks: Clicks, site: Site, capsys: Capture
) -> None:
    first, second = clicks.click(), clicks.click(password="other")
    assert len(site.method.calls) == 1
    clicks.gate.set()
    assert returned(first.result(5)) == returned(second.result(5))
    assert [call[1] for call in site.method.calls] == [PASSWORD]
    assert events(capsys) == [OK] and site.rows("connections") == 1


def test_other_values_during_a_failing_check(clicks: Clicks, site: Site, capsys: Capture) -> None:
    site.method.reasons = {"wrong": "bad_credentials"}
    first, second = clicks.click(password="wrong"), clicks.click()
    third = clicks.click()  # the same as the second
    assert len(site.method.calls) == 1
    clicks.gate.set()
    assert first.result(5).status_code == 403
    assert returned(second.result(5)) == returned(third.result(5))
    assert [call[1] for call in site.method.calls] == ["wrong", PASSWORD]
    assert events(capsys) == [failed("bad_credentials"), OK]


def test_wrong_password_twice(clicks: Clicks, site: Site, capsys: Capture) -> None:
    """A double click must not count as two attacks."""
    site.method.reason = "bad_credentials"
    answers = [clicks.click(), clicks.click()]
    clicks.gate.set()
    assert [answer.result(5).status_code for answer in answers] == [403, 403]
    assert clicks.post().status_code == 403
    assert events(capsys) == [failed("bad_credentials")]
    site.clock.now += 31
    clicks.post()
    assert events(capsys) == [failed("bad_credentials")]
    assert len(site.method.calls) == 2 and site.rows("pending") == 1


@pytest.mark.parametrize("reason", ["temporary", "certificate"])
def test_trying_again_after_a_temporary_failure_checks_again(
    reason: Any, clicks: Clicks, site: Site, capsys: Capture
) -> None:
    site.method.reason = reason
    answers = [clicks.click(), clicks.click()]
    clicks.gate.set()
    assert all("did not answer in time" in answer.result(5).text for answer in answers)
    assert events(capsys) == [failed(reason)]
    site.method.reason = None
    returned(clicks.post())
    assert events(capsys) == [OK]


@pytest.mark.parametrize("password", [PASSWORD, "other"])
@pytest.mark.parametrize("leaving", [0, 1])
def test_one_client_disconnects(
    leaving: int, password: str, clicks: Clicks, site: Site, capsys: Capture
) -> None:
    """Neither the first nor a later one may take the check away from the other."""
    assert site.http.portal
    requests: list[asyncio.Task[Any]] = []

    async def begin(password: str) -> None:
        transport = httpx2.ASGITransport(app=site.app, client=("10.249.77.7", 40000))
        data = {"csrf": clicks.token, "mailbox": MAILBOX, "password": password}
        headers = SAME | {"X-Real-IP": IP, "Cookie": clicks.cookie}
        browser = httpx2.AsyncClient(transport=transport, base_url=ORIGIN)
        request = browser.post(clicks.path, data=data, headers=headers)
        requests.append(asyncio.ensure_future(request))

    async def disconnect() -> None:
        """Cancel a request, as a server may do when the connection is lost."""
        requests[leaving].cancel()
        with pytest.raises(asyncio.CancelledError):
            await requests[leaving]

    async def answer() -> Any:
        return await asyncio.wait_for(requests[1 - leaving], 5)

    site.http.portal.call(begin, PASSWORD)
    wait_until(lambda: len(site.method.calls) == 1)
    before = clicks.arrived
    site.http.portal.call(begin, password)
    wait_until(lambda: clicks.arrived > before)
    time.sleep(0.05)
    site.http.portal.call(disconnect)
    time.sleep(0.05)
    assert not requests[1 - leaving].done()
    clicks.gate.set()
    returned(site.http.portal.call(answer))
    assert [call[1] for call in site.method.calls] == [PASSWORD]
    assert site.rows("connections") == 1
    assert events(capsys) == [OK]


def test_everybody_disconnects(clicks: Clicks, site: Site, capsys: Capture) -> None:
    """The check still ends properly and is logged."""
    assert site.http.portal

    async def scenario() -> None:
        transport = httpx2.ASGITransport(app=site.app, client=("10.249.77.7", 40000))
        data = {"csrf": clicks.token, "mailbox": MAILBOX, "password": PASSWORD}
        headers = SAME | {"X-Real-IP": IP, "Cookie": clicks.cookie}
        async with httpx2.AsyncClient(transport=transport, base_url=ORIGIN) as browser:
            request = asyncio.ensure_future(browser.post(clicks.path, data=data, headers=headers))
            while not site.method.calls:
                await asyncio.sleep(0.005)
            request.cancel()

    site.http.portal.call(scenario)
    clicks.gate.set()
    wait_until(lambda: site.rows("connections") == 1)
    returned(clicks.post())
    assert events(capsys) == [OK]


@pytest.mark.parametrize("finished", [False, True])
def test_foreign_browser_gets_nothing(
    finished: bool, clicks: Clicks, site: Site, capsys: Capture
) -> None:
    first = clicks.click()
    if finished:
        clicks.gate.set()
        returned(first.result(5))
    capsys.readouterr()
    name = cookie_name(clicks.pending)
    # The attacker knows the URL and all values, but not the cookie.
    for secret in ("guess", ""):
        for token in (clicks.token, csrf_token(secret)):
            cookie = f"{name}={secret}"
            answer = clicks.pool.submit(clicks.post, cookie, csrf=token).result(5)
            assert answer.status_code == 404
            assert "code=" not in answer.text and "app.example.com" not in answer.text
            assert [event["reason"] for event in events(capsys)] == ["signin_unknown"]
    answer = clicks.pool.submit(clicks.post, csrf="wrong").result(5)  # right cookie
    assert answer.status_code == 403 and "code=" not in answer.text
    assert [event["reason"] for event in events(capsys)] == ["csrf_failed"]
    # Opening the page is no way to the result either.
    if finished:
        page = site.browser().get(clicks.path, headers={"Cookie": clicks.cookie})
        assert page.status_code == 404
    clicks.gate.set()
    returned(first.result(5))
    assert len(site.method.calls) == 1


def test_cancelling_during_the_check(clicks: Clicks, site: Site, capsys: Capture) -> None:
    first = clicks.click()
    values = query(returned(clicks.post(cancel="1")))
    assert values["error"] == "access_denied"
    clicks.gate.set()
    assert first.result(5).status_code == 404
    assert events(capsys) == [failed("signin_expired")]
    assert site.rows("connections") == 0


def test_two_signins_do_not_wait_for_each_other(site: Site) -> None:
    one = Clicks(site)
    first = one.click()
    site.method.gate = None
    path, token, _ = site.open()
    returned(site.submit(path, token))
    assert not first.done()
    one.gate.set()
    returned(first.result(5))
    one.pool.shutdown()


def test_memory_is_bounded(site: Site, monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    monkeypatch.setattr(attempts, "MAX_ATTEMPTS", 2)
    site.method.reason = "bad_credentials"
    opened = [site.open()[:2] for _ in range(3)]
    for path, token in [*opened, opened[0]]:
        site.submit(path, token)
    assert len(site.method.calls) == 4  # the oldest result was dropped
    site.submit(*opened[2])
    assert len(site.method.calls) == 4  # the newer ones are still there

    # Running checks are never dropped. If there are too many, new ones are refused.
    site.method.reason = None
    held = [Clicks(site) for _ in range(2)]
    running = [each.click() for each in held]
    capsys.readouterr()
    path, token, _ = site.open()
    assert "did not answer in time" in site.submit(path, token).text
    assert events(capsys) == [failed("temporary")]
    held[1].gate.set()  # the one that the checks wait for
    for each, answer in zip(held, running, strict=True):
        returned(answer.result(5))
        each.pool.shutdown()


def test_no_password_is_kept(clicks: Clicks) -> None:
    clicks.gate.set()
    returned(clicks.post())
    gc.collect()
    entries = [found for found in gc.get_objects() if isinstance(found, attempts._Attempt)]
    assert entries
    for entry in entries:
        assert entry.running is None  # the check, which had the password
        assert PASSWORD not in repr([getattr(entry, name) for name in entry.__slots__])
