"""The POP3 check at sign-in with the test mailcow (mail organisation spec 7 and 9).

The mailbox without POP3 runs with run.sh. That the check adds no ban line can only be seen on
the host, where netfilter's channel is, as root:

uv run pytest -m e2e -s tests/integration/test_signin_pop3.py
"""

import asyncio
import re
import secrets
import time
from collections.abc import Iterator

import pytest
from e2e import Accounts, BanChannel
from e2e import settings as host_settings
from helpers import DOMAIN, Password, api
from kinds import STACK, docker, lock

from mailcow_mcp.config import Grant, Permission, Settings
from mailcow_mcp.mail import pop3
from mailcow_mcp.signin.method import AppPasswordMethod, SignInFailed, SignInForm

PHP = "mcptest-php-fpm-mailcow-1"


def address() -> str:
    """A documentation address. Dovecot delays logins of an address with failures."""
    return f"198.51.100.{secrets.randbelow(200) + 20}"


def sign_in(settings: Settings, mailbox: str, password: str) -> str:
    form = SignInForm(mailbox, Password(password), Grant(Permission.READ))
    try:
        asyncio.run(AppPasswordMethod(settings).verify(form, address()))
    except SignInFailed as error:
        return error.reason
    return "ok"


def refused(settings: Settings, mailbox: str, password: str) -> bool:
    """Raises TemporaryFailure if the answer is neither +OK nor -ERR [AUTH]."""
    return asyncio.run(pop3.login_refused(settings, mailbox, password, address(), timeout=30))


@pytest.fixture
def without_pop3(settings: Settings) -> Iterator[tuple[str, str, str]]:
    """A mailbox with POP3 disabled: its address, main password and an app password."""
    local = f"mcptest-pop-{secrets.token_hex(4)}"
    mailbox = f"{local}@{DOMAIN}"
    main, app = (Password(secrets.token_urlsafe(24) + "aA1") for _ in range(2))
    new = {"local_part": local, "domain": DOMAIN, "name": local, "quota": 64, "active": 1}
    new |= {"password": main, "password2": main, "force_pw_update": 0, "sieve_access": 1}
    api(settings, "add/mailbox", new)
    try:
        api(settings, "edit/mailbox", {"items": [mailbox], "attr": {"pop3_access": "0"}})
        added = {"username": mailbox, "app_name": "mcptest", "active": 1}
        added |= {"app_passwd": app, "app_passwd2": app}
        api(settings, "add/app-passwd", added | {"protocols": ["imap_access", "smtp_access"]})
        yield mailbox, main, app
    finally:
        api(settings, "delete/mailbox", [mailbox])


@pytest.mark.mailcow
def test_mailbox_without_pop3(settings: Settings, without_pop3: tuple[str, str, str]) -> None:
    """Dovecot has to answer -ERR [AUTH], or nobody with such a mailbox could sign in: any other
    answer would give "temporary" after Sieve has refused."""
    mailbox, main, app = without_pop3
    assert refused(settings, mailbox, app)
    assert refused(settings, mailbox, main)
    assert sign_in(settings, mailbox, app) == "ok"
    # The main password opens Sieve, and POP3 cannot tell: the known gap.
    assert sign_in(settings, mailbox, main) == "sieve_not_ticked"


@pytest.mark.e2e
@pytest.mark.skipif(not (STACK / "credentials.env").exists(), reason="needs the test mailcow")
def test_the_pop3_check_adds_no_ban_line() -> None:
    """netfilter counts what mailcow publishes for it. A right app password without POP3 is
    denied, not failed, and must not be published."""
    settings = host_settings()
    with lock():
        accounts = Accounts()
        account = accounts(f"popban-{secrets.token_hex(3)}", quota=64)
        channel = BanChannel()
        try:
            since = time.time()
            assert sign_in(settings, account.mailbox, account.password) == "ok"
            time.sleep(3)
            assert channel.counted(account.mailbox) == []
            # The check was really asked, and mailcow denied it.
            log = docker("logs", "--since", f"{since:.3f}", PHP)
            mailbox = re.escape(account.mailbox)
            assert re.search(rf"Login denied for user {mailbox} with service pop3", log)
            # And the channel would have shown a failed login.
            assert refused(settings, account.mailbox, "wrong password")
            assert channel.wait(account.mailbox, 1).total() == 1
        finally:
            channel.close()
            accounts.remove(account.mailbox)
