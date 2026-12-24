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
from signin_site import IP, MAILBOX, SAME, Site, check_headers, returned, ticked, token_in

from mailcow_mcp.mail.errors import CredentialsRejected
from mailcow_mcp.oauth.browser import cookie_name, csrf_token
from mailcow_mcp.signin import attempts, method
from mailcow_mcp.signin.page import signin_routes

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

    def post(self, cookie: str | None = None, language: str = "en", **fields: Any) -> Any:
        """Send a form from a browser window that has only the sign-in's cookie."""
        data = {"csrf": self.token, "mailbox": MAILBOX, "password": PASSWORD} | fields
        headers = SAME | {"X-Real-IP": IP, "Cookie": cookie or self.cookie}
        headers["Accept-Language"] = language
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


BUSY = {"event": "request_rejected", "ip": IP, "reason": "signin_busy"}
BUSY_TEXTS = {
    "en": "The previous attempt is still being checked. Please wait a few seconds and try again.",
    "de": "Der vorherige Versuch wird noch geprüft. Bitte warten Sie einige Sekunden und "
    "versuchen Sie es erneut.",
}


def many(site: Site, forms: list[tuple[Clicks, str]], then: Callable[[], None]) -> list[Any]:
    """Send forms with these passwords at once, and disconnect all clients after then()."""
    assert site.http.portal

    async def send(browser: httpx2.AsyncClient, clicks: Clicks, password: str) -> Any:
        data = {"csrf": clicks.token, "mailbox": MAILBOX, "password": password}
        headers = SAME | {"X-Real-IP": IP, "Cookie": clicks.cookie}
        return await browser.post(clicks.path, data=data, headers=headers)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        """Go on after a disconnect, like uvicorn."""
        await asyncio.shield(asyncio.ensure_future(site.app(scope, receive, send)))

    async def run() -> list[Any]:
        transport = httpx2.ASGITransport(app=app, client=("10.249.77.7", 40000))
        async with httpx2.AsyncClient(transport=transport, base_url=ORIGIN) as browser:
            tasks = [asyncio.create_task(send(browser, *form)) for form in forms]
            await asyncio.to_thread(then)
            for task in tasks:
                task.cancel()
            done = await asyncio.gather(*tasks, return_exceptions=True)
        return [answer for answer in done if not isinstance(answer, asyncio.CancelledError)]

    return site.http.portal.call(run)


@pytest.mark.parametrize("reason", [None, "bad_credentials"])
@pytest.mark.parametrize("language", ["en", "de"])
def test_other_values_during_a_check_are_not_checked(
    language: str, reason: Any, clicks: Clicks, site: Site, capsys: Capture
) -> None:
    site.method.reason = reason
    first = clicks.click()
    data = {"password": "0ther", "permission": ["organise"], "language": language}
    answer = clicks.pool.submit(clicks.post, **data).result(5)
    assert not first.done()
    assert answer.status_code == 409
    check_headers(answer)
    assert BUSY_TEXTS[language] in answer.text
    assert "code=" not in answer.text and "0ther" not in answer.text
    assert token_in(answer.text) == clicks.token and f'value="{MAILBOX}"' in answer.text
    assert ticked(answer.text) == {"organise"}
    assert "set-cookie" not in answer.headers  # the sign-in goes on
    assert events(capsys) == [BUSY]
    clicks.gate.set()
    assert first.result(5).status_code == (403 if reason else 200)
    assert [call[1] for call in site.method.calls] == [PASSWORD]
    # The next one is checked again, if the sign-in still exists.
    assert clicks.post(password="other").status_code == (403 if reason else 404)
    assert len(site.method.calls) == (2 if reason else 1)


def test_other_values_after_a_success_are_logged(
    clicks: Clicks, site: Site, capsys: Capture
) -> None:
    clicks.gate.set()
    returned(clicks.post())
    assert clicks.post(password="other").status_code == 404
    rejected = {"event": "request_rejected", "ip": IP, "reason": "signin_expired"}
    assert events(capsys) == [OK, rejected]


def test_many_passwords_at_once(clicks: Clicks, site: Site, capsys: Capture) -> None:
    site.method.reason = "bad_credentials"
    seen: list[dict[str, Any]] = []

    def refused() -> None:
        wait_until(lambda: bool(seen.extend(events(capsys))) or len(seen) == 199)
        time.sleep(0.5)  # events are logged before the answers reach the clients

    answers = many(site, [(clicks, f"guess {n}") for n in range(200)], refused)
    assert [answer.status_code for answer in answers] == [409] * 199
    assert seen == [BUSY] * 199
    clicks.gate.set()
    wait_until(lambda: bool(seen.extend(events(capsys))) or len(seen) == 200)
    assert seen[-1] == failed("bad_credentials")
    time.sleep(0.05)
    assert len(site.method.calls) == 1


def test_no_check_starts_after_its_time_limit(
    site: Site, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    """1,000 guesses for 20 sign-ins, while there are threads for 5 logins."""
    go, logins = threading.Event(), []

    class Imap:
        @staticmethod
        def login(settings: Any, mailbox: str, password: str, ip: str) -> Any:
            logins.append(password)
            go.wait(10)
            raise CredentialsRejected

    monkeypatch.setattr(method, "ImapSession", Imap)
    monkeypatch.setattr(method, "_IMAP_THREADS", 5)
    monkeypatch.setattr(method, "IMAP_SECONDS", 0.5)
    site.method = method.AppPasswordMethod(site.settings)  # type: ignore[assignment]
    routes = signin_routes(site.provider, site.method, site.settings, site.clock)
    opened = [Clicks(site) for _ in range(20)]
    site.serve(list(routes))
    seen: list[dict[str, Any]] = []

    def failures(count: int) -> bool:
        seen.extend(events(capsys))
        return sum(event["event"] == "signin_failed" for event in seen) >= count

    with site.http:
        many(
            site,
            [(opened[n % 20], f"guess {n}") for n in range(1000)],
            lambda: wait_until(lambda: len(logins) == 5),
        )
        wait_until(lambda: failures(20))
        assert [event for event in seen if event["event"] == "signin_failed"] == (
            [failed("temporary")] * 20
        )
        go.set()
        time.sleep(0.1)
        assert len(logins) == 5 and not events(capsys)


def test_requests_that_share_a_check_are_limited(
    clicks: Clicks, site: Site, capsys: Capture
) -> None:
    answers = [clicks.click() for _ in range(attempts.MAX_SHARING)]
    assert attempts.MAX_SHARING == 10
    refused = ThreadPoolExecutor(1).submit(clicks.post)
    assert refused.result(5).status_code == 409
    assert events(capsys) == [BUSY]
    clicks.gate.set()
    assert len({returned(answer.result(5)) for answer in answers}) == 1
    returned(clicks.post())  # nobody waits any more
    assert events(capsys) == [OK] and len(site.method.calls) == 1


def test_no_check_starts_for_a_cancelled_signin(site: Site, capsys: Capture) -> None:
    """The sign-in may end between the first look at it and the start of the check."""
    path, token, _ = site.open()
    original = site.provider.pending

    async def pending(pending_id: str, secret: str | None) -> Any:
        view = await original(pending_id, secret)
        if view is not None:
            await site.provider.cancel_signin(pending_id, secret)
        return view

    site.provider.pending = pending  # type: ignore[method-assign]
    assert site.submit(path, token).status_code == 404
    assert site.method.calls == [] and site.rows("connections") == 0
    assert events(capsys) == [failed("signin_expired")]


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


@pytest.mark.parametrize("leaving", [0, 1])
def test_one_client_disconnects(
    leaving: int, clicks: Clicks, site: Site, capsys: Capture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither the first nor a later one may take the check away from the other."""
    assert site.http.portal
    monkeypatch.setattr(attempts, "MAX_SHARING", 2)
    requests: list[asyncio.Task[Any]] = []

    async def begin() -> None:
        transport = httpx2.ASGITransport(app=site.app, client=("10.249.77.7", 40000))
        data = {"csrf": clicks.token, "mailbox": MAILBOX, "password": PASSWORD}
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

    site.http.portal.call(begin)
    wait_until(lambda: len(site.method.calls) == 1)
    before = clicks.arrived
    site.http.portal.call(begin)
    wait_until(lambda: clicks.arrived > before)
    time.sleep(0.05)
    site.http.portal.call(disconnect)
    time.sleep(0.05)
    assert not requests[1 - leaving].done()
    third = clicks.click()  # takes the free place
    clicks.gate.set()
    returned(third.result(5))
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


def kept(clicks: Clicks) -> list[attempts._Attempt]:
    found = [each for each in gc.get_objects() if isinstance(each, attempts.Attempts)]
    return [each._attempts[clicks.pending] for each in found if clicks.pending in each._attempts]


def finished_attempt(clicks: Clicks) -> attempts._Attempt:
    clicks.gate.set()
    clicks.post()
    (attempt,) = kept(clicks)
    return attempt


def test_results_are_forgotten_in_time(clicks: Clicks) -> None:
    """They contain a code, so they must not stay until somebody sends the next form."""

    attempt = finished_attempt(clicks)
    timer = attempt.timer
    assert timer and clicks.site.http.portal

    async def seconds_left() -> float:
        return timer.when() - asyncio.get_running_loop().time()

    assert 0 < clicks.site.http.portal.call(seconds_left) <= attempts.SHARED_SECONDS == 30
    clicks.site.http.portal.call(timer._run)
    assert not kept(clicks)


def test_old_timer_does_not_end_a_newer_check(clicks: Clicks, site: Site) -> None:
    site.method.reason = "temporary"
    timer = finished_attempt(clicks).timer
    assert timer and not timer.cancelled()
    clicks.gate.clear()
    second = clicks.click()
    assert timer.cancelled()
    assert clicks.pool.submit(clicks.post, password="other").result(5).status_code == 409
    clicks.gate.set()
    second.result(5)
    assert len(site.method.calls) == 2
