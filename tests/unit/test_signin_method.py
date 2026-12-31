import asyncio
import base64
import contextlib
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from dav_server import DavServer
from sieve_server import Server as SieveServer
from sieve_server import make_settings
from starlette.requests import Request
from test_mail_pop3 import Server as Pop3Server

from mailcow_mcp.config import ConfigError, Grant, Permission, Settings
from mailcow_mcp.dav import client as dav
from mailcow_mcp.mail import pop3, sieve
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    ContactsNotAllowed,
    ContactsUnavailable,
    CredentialsRejected,
    InvalidInput,
    MailError,
    TemporaryFailure,
)
from mailcow_mcp.signin import method
from mailcow_mcp.signin.address import canonical_mailbox, client_ip
from mailcow_mcp.signin.method import AppPasswordMethod, SignInFailed, SignInForm

REAL_POP3 = pop3.login_refused
REAL_DAV = method.DavSession
MAILBOX = "user@example.org"
PASSWORD = "correct horse"
IP = "203.0.113.7"


# --- addresses


@pytest.mark.parametrize(
    ("given", "canonical"),
    [
        ("user@example.org", MAILBOX),
        ("  User@Example.ORG  ", MAILBOX),
        ("a.b-c_d+e@example.org", "a.b-c_d+e@example.org"),
        ("user@Bücher.example", "user@xn--bcher-kva.example"),
        ("user@XN--BCHER-KVA.example", "user@xn--bcher-kva.example"),
        (f"{'a' * 242}@example.org", f"{'a' * 242}@example.org"),  # 254 characters
    ],
)
def test_canonical_mailbox(given: str, canonical: str) -> None:
    assert canonical_mailbox(given) == canonical
    assert canonical_mailbox(canonical) == canonical


@pytest.mark.parametrize(
    "given",
    [
        *("\tuser@example.org", "user@example.org\t", "user@example.org\n"),
        *("\r\nuser@example.org", "user@example.org\x00", "\u00a0user@example.org"),
        *("user@example.org\u2003", "user@example.org\x1f"),
        *("", " ", "user", "@example.org", "user@", "user@@example.org", "a@b@example.org"),
        *("user*master@example.org", "user@example.org*master", "*@example.org"),
        *('"user"@example.org', '"a b"@example.org', "us er@example.org", "user @example.org"),
        *("us\ter@example.org", "user\n@example.org", "us\x00er@example.org", "user@exa mple.org"),
        *("üser@example.org", "\u212aelvin@example.org", "user\u00a0x@example.org"),
        *("user@example.org.", "user@.example.org", "user@localhost", "user@127.0.0.1"),
        *("user@[127.0.0.1]", "user@-a.example", "user@straße.example", "user\uff20example.org"),
        *("user@exam\u200dple.org", "user@exam\u00adple.org", "User <user@example.org>"),
        *("a..b@example.org", ".a@example.org", "a.@example.org", "\ud800@example.org"),
        *("user@\ud800.org", "a%b@example.org", "a!b@example.org", "a,b@example.org"),
        *(f"{'a' * 243}@example.org", "a" * 100_000 + "@example.org", "ü" * 100_000),
    ],
)
def test_other_addresses_are_refused(given: str) -> None:
    assert canonical_mailbox(given) is None


def request(peer: str | None, *real_ip: str) -> Request:
    headers = [(b"x-real-ip", value.encode("latin-1")) for value in real_ip]
    headers.append((b"x-forwarded-for", b"198.51.100.1"))
    client = (peer, 1234) if peer is not None else None
    return Request({"type": "http", "headers": headers, "client": client})


@pytest.mark.parametrize("peer", ["10.249.77.7", "172.22.1.2", "127.0.0.1", "fd00::1"])
@pytest.mark.parametrize(
    ("header", "address"),
    [
        (IP, IP),
        ("2001:DB8:0::7", "2001:db8::7"),
        ("::ffff:203.0.113.7", IP),
        ("192.168.1.5", "192.168.1.5"),
        ("fe80::1%eth0", None),
        ("203.0.113.7, 10.0.0.1", None),
        ("203.0.113.7:80", None),
        ("unknown", None),
        ("", None),
    ],
)
def test_address_reported_by_nginx(peer: str, header: str, address: str | None) -> None:
    assert client_ip(request(peer, header)) == address


@pytest.mark.parametrize("peer", ["8.8.8.8", "2606:4700::1", "::ffff:8.8.8.8", "testclient", None])
def test_address_from_others_does_not_count(peer: str | None) -> None:
    assert client_ip(request(peer, IP)) is None


def test_missing_or_repeated_header() -> None:
    assert client_ip(request("10.0.0.1")) is None
    assert client_ip(request("10.0.0.1", IP, "198.51.100.1")) is None


# --- checks


class Mailcow:
    """Records the checks. An exception as the answer is raised."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.imap: Exception | None = None
        self.smtp: Exception | None = None
        self.sieve: Exception | bool = True
        self.sieve_timeout = 0.0
        self.pop3: Exception | bool = True
        self.pop3_timeout = 0.0
        self.dav: Exception | None = None
        self.dav_timeout = 0.0
        self.closed = 0
        self.wait: Callable[[], None] = lambda: None

    def login(self, settings: Settings, mailbox: str, password: str, client_ip: str) -> Any:
        self.calls.append(("imap", mailbox, password, client_ip))
        self.wait()
        if self.imap:
            raise self.imap
        return self

    def close(self) -> None:
        self.closed += 1

    async def check_login(self, settings: Settings, mailbox: str, password: str) -> None:
        self.calls.append(("smtp", mailbox, password))
        if isinstance(self.smtp, TimeoutError):
            await asyncio.Event().wait()
        if self.smtp:
            raise self.smtp

    async def login_refused(
        self, settings: Settings, mailbox: str, password: str, ip: str, *, timeout: float
    ) -> bool:
        self.calls.append(("sieve", mailbox, password, ip))
        self.sieve_timeout = timeout
        if isinstance(self.sieve, Exception):
            raise self.sieve
        return self.sieve

    async def pop3_refused(
        self, settings: Settings, mailbox: str, password: str, ip: str, *, timeout: float
    ) -> bool:
        self.calls.append(("pop3", mailbox, password, ip))
        self.pop3_timeout = timeout
        if isinstance(self.pop3, Exception):
            raise self.pop3
        return self.pop3

    @contextmanager
    def dav_session(
        self, settings: Settings, mailbox: str, password: str, timeout: float
    ) -> Iterator["Mailcow.Dav"]:
        self.dav_timeout = timeout
        yield Mailcow.Dav(self, mailbox, password)

    class Dav:
        def __init__(self, mailcow: "Mailcow", mailbox: str, password: str) -> None:
            self.mailcow, self.login = mailcow, (mailbox, password)

        def check(self) -> None:
            self.mailcow.calls.append(("dav", *self.login))
            if self.mailcow.dav:
                raise self.mailcow.dav


@pytest.fixture
def mailcow(monkeypatch: pytest.MonkeyPatch) -> Mailcow:
    mailcow = Mailcow()
    monkeypatch.setattr(method, "ImapSession", mailcow)
    monkeypatch.setattr(method, "check_login", mailcow.check_login)
    monkeypatch.setattr(method, "login_refused", mailcow.login_refused)
    monkeypatch.setattr(method.pop3, "login_refused", mailcow.pop3_refused)
    monkeypatch.setattr(method, "DavSession", mailcow.dav_session)
    return mailcow


@pytest.fixture
def settings() -> Settings:
    return Settings.from_env({"MAILCOW_HOSTNAME": "mail.example.org"})


def verify(
    settings: Settings,
    permission: Permission = Permission.SEND,
    filters: bool = False,
    contacts: bool = False,
) -> Any:
    form = SignInForm(MAILBOX, PASSWORD, Grant(permission, filters, contacts))
    return asyncio.run(AppPasswordMethod(settings).verify(form, IP))


def reason(
    settings: Settings,
    permission: Permission = Permission.SEND,
    filters: bool = False,
    contacts: bool = False,
) -> str:
    with pytest.raises(SignInFailed) as caught:
        verify(settings, permission, filters, contacts)
    assert PASSWORD not in repr(caught.value)
    return caught.value.reason


IMAP = ("imap", MAILBOX, PASSWORD, IP)
SMTP = ("smtp", MAILBOX, PASSWORD)
SIEVE = ("sieve", MAILBOX, PASSWORD, IP)
POP3 = ("pop3", MAILBOX, PASSWORD, IP)


def test_order_of_the_checks(mailcow: Mailcow, settings: Settings) -> None:
    verified = verify(settings)
    assert (verified.mailbox, verified.password) == (MAILBOX, PASSWORD)
    assert mailcow.calls == [IMAP, SMTP, SIEVE, POP3]
    assert mailcow.closed == 1


@pytest.mark.parametrize("permission", [Permission.READ, Permission.ORGANISE])
def test_smtp_is_checked_only_for_sending(
    permission: Permission, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.smtp = CredentialsRejected()
    verify(settings, permission)
    assert mailcow.calls == [IMAP, SIEVE, POP3]


def test_main_passwords_may_be_allowed(mailcow: Mailcow, settings: Settings) -> None:
    mailcow.sieve = False
    verify(replace(settings, require_app_password=False))
    assert mailcow.calls == [IMAP, SMTP]


@pytest.mark.parametrize(
    ("step", "answer", "expected", "calls"),
    [
        ("imap", CredentialsRejected(), "bad_credentials", 1),
        ("imap", InvalidInput(), "bad_credentials", 1),
        ("imap", TemporaryFailure(), "temporary", 1),
        ("imap", MailError(), "temporary", 1),
        ("imap", ConfigError("ca"), "certificate", 1),
        ("imap", CertificateInvalid(), "certificate", 1),
        ("smtp", CredentialsRejected(), "smtp_not_allowed", 2),
        ("smtp", TemporaryFailure(), "temporary", 2),
        ("smtp", CertificateInvalid(), "certificate", 2),
        ("sieve", False, "sieve_not_ticked", 4),
        ("sieve", TemporaryFailure(), "temporary", 3),
        ("sieve", CertificateInvalid(), "certificate", 3),
        ("pop3", False, "pop3_main_password", 4),
        ("pop3", TemporaryFailure(), "temporary", 4),
    ],
)
def test_first_failure_ends_the_attempt(
    step: str, answer: Any, expected: str, calls: int, mailcow: Mailcow, settings: Settings
) -> None:
    setattr(mailcow, step, answer)
    assert reason(settings) == expected
    assert len(mailcow.calls) == calls


ACCEPTED, REFUSED = False, True  # what login_refused returns


@pytest.mark.parametrize(
    ("filters", "require", "sieve", "pop3", "result", "asked"),
    [
        (False, True, REFUSED, REFUSED, "ok", ["sieve", "pop3"]),
        (False, True, REFUSED, ACCEPTED, "pop3_main_password", ["sieve", "pop3"]),
        (False, True, ACCEPTED, REFUSED, "sieve_not_ticked", ["sieve", "pop3"]),
        (False, True, ACCEPTED, ACCEPTED, "main_password", ["sieve", "pop3"]),
        (False, False, None, None, "ok", []),
        (True, True, REFUSED, None, "sieve_not_allowed", ["sieve"]),
        (True, True, ACCEPTED, REFUSED, "ok", ["sieve", "pop3"]),
        (True, True, ACCEPTED, ACCEPTED, "main_password", ["sieve", "pop3"]),
        (True, False, ACCEPTED, None, "ok", ["sieve"]),
        # Without the check of main passwords, the password must still open ManageSieve.
        (True, False, REFUSED, None, "sieve_not_allowed", ["sieve"]),
    ],
)
def test_sieve_and_pop3(
    filters: bool,
    require: bool,
    sieve: bool | None,
    pop3: bool | None,
    result: str,
    asked: list[str],
    mailcow: Mailcow,
    settings: Settings,
) -> None:
    settings = replace(settings, require_app_password=require)
    # What must not be asked would give away that it was.
    mailcow.sieve = AssertionError() if sieve is None else sieve
    mailcow.pop3 = AssertionError() if pop3 is None else pop3
    if result == "ok":
        assert verify(settings, filters=filters).password == PASSWORD
    else:
        assert reason(settings, filters=filters) == result
    assert [call[0] for call in mailcow.calls] == ["imap", "smtp", *asked]
    assert [call[0] for call in mailcow.calls].count("pop3") <= 1
    assert all(call == (call[0], MAILBOX, PASSWORD, IP) for call in mailcow.calls[2:])


@pytest.mark.parametrize(
    ("step", "answer", "expected"),
    [
        ("sieve", TemporaryFailure(), "temporary"),
        ("sieve", TimeoutError(), "temporary"),
        ("sieve", CertificateInvalid(), "certificate"),
        ("pop3", TemporaryFailure(), "temporary"),
        ("pop3", TimeoutError(), "temporary"),
        ("pop3", MailError(), "temporary"),
        ("pop3", CertificateInvalid(), "certificate"),
        ("pop3", ConfigError("ca"), "certificate"),
    ],
)
def test_unclear_answers_with_filters(
    step: str, answer: Exception, expected: str, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve = ACCEPTED
    setattr(mailcow, step, answer)
    assert reason(settings, filters=True) == expected


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        # It is refused in any case, and only the explanation depends on POP3.
        (TemporaryFailure(), "main_password"),
        (TimeoutError(), "main_password"),
        (MailError(), "main_password"),
        (CertificateInvalid(), "certificate"),
        (ConfigError("ca"), "certificate"),
    ],
)
def test_unclear_pop3_without_filters(
    answer: Exception, expected: str, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve, mailcow.pop3 = ACCEPTED, answer
    assert reason(settings) == expected


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        # Sieve has refused, so only POP3 can tell. It must not let a password in by not answering.
        (TemporaryFailure(), "temporary"),
        (TimeoutError(), "temporary"),
        (MailError(), "temporary"),
        (CertificateInvalid(), "certificate"),
        (ConfigError("ca"), "certificate"),
    ],
)
def test_unclear_pop3_after_sieve_refused(
    answer: Exception, expected: str, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve, mailcow.pop3 = REFUSED, answer
    assert reason(settings) == expected


@pytest.mark.parametrize("permission", list(Permission))
def test_main_password_gets_in_if_sieve_and_pop3_are_off(
    permission: Permission, mailcow: Mailcow, settings: Settings
) -> None:
    """The documented gap: a mailbox with both disabled refuses the main password on both."""
    mailcow.sieve, mailcow.pop3 = REFUSED, REFUSED
    assert verify(settings, permission).password == PASSWORD


@pytest.mark.parametrize("accepted", [True, False])
def test_pop3_is_tried_only_once(accepted: bool, mailcow: Mailcow, settings: Settings) -> None:
    mailcow.sieve, mailcow.pop3 = REFUSED, not accepted
    with contextlib.suppress(SignInFailed):
        verify(settings)
    assert mailcow.calls.count(POP3) == 1


def test_main_password_is_not_reported_before_the_password_is_known_to_be_right(
    mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.imap, mailcow.sieve = CredentialsRejected(), False
    assert reason(settings) == "bad_credentials"
    mailcow.imap = TemporaryFailure()
    assert reason(settings) == "temporary"


def test_time_limits(mailcow: Mailcow, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    assert (method.TOTAL_SECONDS, method.IMAP_SECONDS, method.LATER_SECONDS) == (50, 30, 10)
    verify(settings)
    assert 40 < mailcow.sieve_timeout <= 50  # only the share of POP3 is kept back
    # Even if IMAP and SMTP use all their time, ManageSieve has the rest.
    monkeypatch.setattr(method, "TOTAL_SECONDS", 3.0)
    monkeypatch.setattr(method, "IMAP_SECONDS", 2.4)
    monkeypatch.setattr(method, "QUIT_TIMEOUT", 0.1)
    mailcow.smtp = TimeoutError()
    started = time.monotonic()
    assert reason(settings) == "temporary"
    assert time.monotonic() - started < 5
    assert mailcow.calls[-1][0] == "smtp"


@pytest.mark.parametrize(
    ("permission", "require", "filters", "contacts", "limits"),
    [
        # Without the tick, POP3 has to answer, too, and has its share like with it.
        (Permission.READ, True, False, False, [30, None, 40, 50, None]),
        (Permission.SEND, True, False, False, [30, 50 - 2 * 20 / 3, 50 - 20 / 3, 50, None]),
        (Permission.SEND, False, False, False, [30, 50 - method.QUIT_TIMEOUT, None, None, None]),
        # With the tick, the checks after IMAP share the other 20 s.
        (Permission.SEND, True, True, False, [30, 50 - 2 * 20 / 3, 50 - 20 / 3, 50, None]),
        (Permission.READ, True, True, False, [30, None, 40, 50, None]),
        (Permission.SEND, False, True, False, [30, 40, 50, None, None]),
        # With contacts, too, and SOGo comes last.
        (Permission.READ, True, False, True, [30, None, 50 - 2 * 20 / 3, 50 - 20 / 3, 50]),
        (Permission.SEND, True, False, True, [30, 35, 40, 45, 50]),
        (Permission.READ, True, True, True, [30, None, 50 - 2 * 20 / 3, 50 - 20 / 3, 50]),
        (Permission.SEND, True, True, True, [30, 35, 40, 45, 50]),
        (Permission.READ, False, False, True, [30, None, None, None, 50]),
        (Permission.SEND, False, False, True, [30, 40, None, None, 50]),
        (Permission.SEND, False, True, True, [30, 50 - 2 * 20 / 3, 50 - 20 / 3, None, 50]),
    ],
)
def test_limit_of_each_check(
    permission: Permission,
    require: bool,
    filters: bool,
    contacts: bool,
    limits: list[float | None],
    mailcow: Mailcow,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In seconds from the start, for IMAP, SMTP, ManageSieve, POP3 and SOGo. No time passes."""
    ends: list[float] = []
    timeout_at = asyncio.timeout_at

    def record(when: float | None) -> asyncio.Timeout:
        assert when is not None
        ends.append(when - asyncio.get_running_loop().time())
        return timeout_at(when)

    monkeypatch.setattr(method.asyncio, "timeout_at", record)
    # Accepted, so that POP3 is asked wherever it can be.
    mailcow.sieve = ACCEPTED
    form = SignInForm(MAILBOX, PASSWORD, Grant(permission, filters, contacts))
    signin = AppPasswordMethod(replace(settings, require_app_password=require))
    try:
        asyncio.run(signin.verify(form, IP))
    except SignInFailed as error:
        assert error.reason == "sieve_not_ticked"
        assert mailcow.dav_timeout == 0  # not asked after a refusal
        if contacts:  # SOGo has its time in an attempt that ManageSieve does not end
            asked, ends[:] = (mailcow.sieve_timeout, mailcow.pop3_timeout, list(ends)), []
            mailcow.sieve = REFUSED
            asyncio.run(signin.verify(form, IP))
            mailcow.sieve_timeout, mailcow.pop3_timeout, ends[:] = asked
    imap, smtp, sieve, pop3, sogo = limits
    assert ends == pytest.approx([end for end in (imap, smtp) if end is not None], abs=0.5)
    assert (mailcow.sieve_timeout or None) == (sieve and pytest.approx(sieve, abs=0.5))
    assert (mailcow.pop3_timeout or None) == (pop3 and pytest.approx(pop3, abs=0.5))
    assert (mailcow.dav_timeout or None) == (sogo and pytest.approx(sogo, abs=0.5))
    if sogo:  # even if all others use all of theirs
        assert sogo - max(end for end in limits[:4] if end is not None) >= 5


@pytest.mark.parametrize("filters", [False, True])
def test_late_refusal_of_imap_is_a_wrong_password(
    filters: bool, mailcow: Mailcow, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dovecot delays wrong passwords, and bans depend on the reason in the log."""
    passed = 0.0
    loops: list[asyncio.AbstractEventLoop] = []
    mailcow.imap = CredentialsRejected()

    def answer_after_25_seconds() -> None:
        nonlocal passed
        passed = 25.0
        # The answer comes only after the loop has run the timers that are due by then.
        seen = threading.Event()
        loops[0].call_soon_threadsafe(loops[0].call_later, 0.01, seen.set)
        assert seen.wait(5)

    async def sign_in() -> None:
        loop = asyncio.get_running_loop()
        loops.append(loop)
        clock = loop.time
        monkeypatch.setattr(loop, "time", lambda: clock() + passed)
        form = SignInForm(MAILBOX, PASSWORD, Grant(Permission.SEND, filters))
        await AppPasswordMethod(settings).verify(form, IP)

    mailcow.wait = answer_after_25_seconds
    with pytest.raises(SignInFailed) as caught:
        asyncio.run(sign_in())
    assert caught.value.reason == "bad_credentials"


def test_slow_imap_is_temporary_and_its_session_is_closed(
    mailcow: Mailcow, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(method, "IMAP_SECONDS", 0.1)
    go, closed = threading.Event(), threading.Event()
    mailcow.wait = lambda: None if go.wait(5) else None
    monkeypatch.setattr(mailcow, "close", closed.set)
    assert reason(settings) == "temporary"
    assert [call[0] for call in mailcow.calls] == ["imap"]
    go.set()
    assert closed.wait(5)


def test_login_does_not_start_after_its_time_limit(
    mailcow: Mailcow, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also if the event loop is too busy to stop it in time."""

    class Full(ThreadPoolExecutor):
        def submit(self, *args: Any, **kwargs: Any) -> Any:
            loop = asyncio.get_running_loop()
            late = loop.time() + method.IMAP_SECONDS + 1
            monkeypatch.setattr(loop, "time", lambda: late)
            return super().submit(*args, **kwargs)

    monkeypatch.setattr(method, "ThreadPoolExecutor", Full)
    assert reason(settings) == "temporary"
    assert mailcow.calls == []


def test_waiting_imap_logins_do_not_use_the_threads_of_others(
    mailcow: Mailcow, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise attackers with wrong passwords could stop the whole server."""
    names: list[str] = []
    mailcow.wait = lambda: names.append(threading.current_thread().name)
    verify(settings)
    assert names[0].startswith("signin")


# --- contacts


@pytest.mark.parametrize("filters", [False, True])
@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (ContactsNotAllowed(), "dav_not_allowed"),
        (ContactsUnavailable(), "contacts_unavailable"),
        (TemporaryFailure(), "temporary"),
        (TimeoutError(), "temporary"),
        (CertificateInvalid(), "certificate"),
    ],
)
def test_contacts_are_checked_last(
    answer: Exception, expected: str, filters: bool, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve = not filters  # whether the login is refused
    mailcow.dav = answer
    assert reason(settings, filters=filters, contacts=True) == expected
    assert mailcow.calls[-1] == ("dav", MAILBOX, PASSWORD)
    mailcow.dav = None
    assert verify(settings, filters=filters, contacts=True).mailbox == MAILBOX


def test_mailbox_with_an_apostrophe(mailcow: Mailcow, settings: Settings) -> None:
    """SOGo accepts the sign-in, but then has no books for it."""
    form = SignInForm("o'neil@example.org", PASSWORD, Grant(Permission.READ, contacts=True))
    with pytest.raises(SignInFailed, match="contacts_unavailable"):
        asyncio.run(AppPasswordMethod(settings).verify(form, IP))
    assert mailcow.calls == []
    without = replace(form, grant=Grant(Permission.READ))
    assert asyncio.run(AppPasswordMethod(settings).verify(without, IP))


@pytest.mark.parametrize("filters", [False, True])
def test_without_the_tick_sogo_is_never_asked(
    filters: bool, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve, mailcow.dav = not filters, AssertionError()
    assert verify(settings, filters=filters)
    assert "dav" not in [call[0] for call in mailcow.calls]


@pytest.mark.parametrize(
    ("step", "answer", "filters", "expected"),
    [
        ("imap", CredentialsRejected(), False, "bad_credentials"),
        ("imap", TemporaryFailure(), False, "temporary"),
        ("smtp", CredentialsRejected(), False, "smtp_not_allowed"),
        ("sieve", TemporaryFailure(), False, "temporary"),
        ("sieve", False, False, "sieve_not_ticked"),
        ("sieve", True, True, "sieve_not_allowed"),
        ("pop3", TemporaryFailure(), True, "temporary"),
    ],
)
def test_earlier_refusals_end_before_sogo(
    step: str, answer: Any, filters: bool, expected: str, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve = not filters
    setattr(mailcow, step, answer)
    assert reason(settings, filters=filters, contacts=True) == expected
    assert "dav" not in [call[0] for call in mailcow.calls]


@pytest.mark.parametrize("filters", [False, True])
def test_main_passwords_are_recognised_although_sogo_accepts_them(
    filters: bool, mailcow: Mailcow, settings: Settings
) -> None:
    mailcow.sieve, mailcow.pop3 = ACCEPTED, ACCEPTED
    assert reason(settings, filters=filters, contacts=True) == "main_password"
    assert "dav" not in [call[0] for call in mailcow.calls]


@pytest.mark.parametrize(
    ("password", "status", "result"),
    [
        (PASSWORD, None, "ok"),
        ("another", None, "dav_not_allowed"),
        (PASSWORD, 404, "contacts_unavailable"),
        (PASSWORD, 503, "temporary"),
    ],
)
def test_sign_in_against_sogo(
    password: str,
    status: int | None,
    result: str,
    mailcow: Mailcow,
    certificate: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = DavServer(certificate)
    try:
        server.password = password
        if status:
            server.answers[server.base] = (status, b"")
        monkeypatch.setattr(method, "DavSession", REAL_DAV)
        monkeypatch.setattr(dav, "PORT", server.server_address[1])
        settings = replace(make_settings(certificate), gate="127.0.0.1")
        if result == "ok":
            assert verify(settings, contacts=True).mailbox == MAILBOX
        else:
            assert reason(settings, contacts=True) == result
        assert [(used, path) for used, path, _ in server.requests] == [("PROPFIND", server.base)]
    finally:
        server.close()


@pytest.mark.parametrize("write", [False, True])
def test_writing_contacts_asks_sogo_no_more(
    write: bool, mailcow: Mailcow, certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = DavServer(certificate)
    try:
        server.password = PASSWORD
        monkeypatch.setattr(method, "DavSession", REAL_DAV)
        monkeypatch.setattr(dav, "PORT", server.server_address[1])
        settings = replace(make_settings(certificate), gate="127.0.0.1")
        grant = Grant(
            Permission.READ,
            contacts=True,
            write=write,
            write_address=write,
            write_delete=write,
        )
        form = SignInForm(MAILBOX, PASSWORD, grant)
        asyncio.run(AppPasswordMethod(settings).verify(form, IP))
        assert [(used, path) for used, path, _ in server.requests] == [("PROPFIND", server.base)]
    finally:
        server.close()


def test_passwords_do_not_show_in_repr() -> None:
    assert PASSWORD not in repr(SignInForm(MAILBOX, PASSWORD, Grant(Permission.READ)))
    assert PASSWORD not in repr(method.VerifiedMailbox(MAILBOX, PASSWORD))


# --- with the real checks of ManageSieve and POP3


@pytest.fixture
def servers(
    certificate: Path, mailcow: Mailcow, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[SieveServer, Pop3Server]]:
    """Scripted servers, which accept the password in ManageSieve. IMAP and SMTP stay faked."""
    monkeypatch.setattr(method, "login_refused", sieve.login_refused)
    monkeypatch.setattr(method.pop3, "login_refused", REAL_POP3)
    managesieve, post = SieveServer(certificate), Pop3Server(certificate)
    managesieve.answers["AUTHENTICATE"] = b'OK "Logged in."\r\n'
    monkeypatch.setattr(sieve, "SIEVE_PORT", managesieve.listener.getsockname()[1])
    monkeypatch.setattr(pop3, "POP3_PORT", post.listener.getsockname()[1])
    yield managesieve, post
    managesieve.listener.close()
    post.listener.close()


@pytest.mark.parametrize(
    ("filters", "answer", "result"),
    [
        (True, b"+OK Logged in.\r\n", "main_password"),
        (True, b"-ERR [AUTH] Authentication failed.\r\n", "ok"),
        (True, b"-ERR [SYS/TEMP] Try later.\r\n", "temporary"),
        (False, b"+OK Logged in.\r\n", "main_password"),
        (False, b"-ERR [AUTH] Authentication failed.\r\n", "sieve_not_ticked"),
        (False, b"-ERR [SYS/TEMP] Try later.\r\n", "main_password"),
        (False, b"", "main_password"),
    ],
)
def test_sign_in_against_both_servers(
    filters: bool,
    answer: bytes,
    result: str,
    servers: tuple[SieveServer, Pop3Server],
    certificate: Path,
) -> None:
    managesieve, post = servers
    post.answers["credentials"] = answer
    settings = make_settings(certificate)
    if result == "ok":
        assert verify(settings, filters=filters).password == PASSWORD
    else:
        assert reason(settings, filters=filters) == result
    # Both were really asked, with the password.
    credentials = base64.b64encode(f"\0{MAILBOX}\0{PASSWORD}".encode()).decode()
    assert f'AUTHENTICATE "PLAIN" "{credentials}"' in managesieve.commands
    assert post.commands[-1] == credentials


@pytest.mark.parametrize("level", ["read", "write"])
def test_calendar_is_checked_as_contacts_are(
    level: Any, mailcow: Mailcow, settings: Settings
) -> None:
    form = SignInForm(MAILBOX, PASSWORD, Grant(Permission.READ, calendar=level))
    method_ = method.AppPasswordMethod(settings)
    mailcow.dav = ContactsNotAllowed()
    with pytest.raises(SignInFailed) as failed:
        asyncio.run(method_.verify(form, "192.0.2.1"))
    assert failed.value.reason == "dav_not_allowed"
    assert mailcow.calls[-1] == ("dav", MAILBOX, PASSWORD)
