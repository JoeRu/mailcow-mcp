"""Checks whether somebody may use a mailbox (spec 4.3)."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Literal, Protocol

from mailcow_mcp.config import ConfigError, Grant, Permission, Settings
from mailcow_mcp.dav.client import DavSession, is_supported
from mailcow_mcp.mail import pop3
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    ContactsNotAllowed,
    ContactsUnavailable,
    CredentialsRejected,
    InvalidInput,
    MailError,
)
from mailcow_mcp.mail.imap import ImapSession
from mailcow_mcp.mail.sieve import login_refused
from mailcow_mcp.mail.smtp import QUIT_TIMEOUT, check_login
from mailcow_mcp.mail.tls import in_thread

# nginx waits 60 s for an answer.
TOTAL_SECONDS = 50.0
IMAP_SECONDS = 30.0
LATER_SECONDS = 10.0  # at least this for SMTP and for ManageSieve; with filters, see below
_IMAP_THREADS = 64

Reason = Literal[
    "bad_credentials",
    "smtp_not_allowed",
    "main_password",
    "pop3_main_password",
    "sieve_not_allowed",
    "sieve_not_ticked",
    "dav_not_allowed",
    "contacts_unavailable",
    "temporary",
    "certificate",
]
# Everything that the log can give as the reason of signin_failed (spec 6).
FailureReason = Literal[
    Reason,
    "invalid_address",
    "invalid_password",
    "client_address_unknown",
    "signin_expired",
    "client_unknown",
    "storage_unavailable",
    "internal_error",
]


@dataclass(frozen=True, slots=True)
class SignInForm:
    mailbox: str
    """In the spelling of canonical_mailbox()."""
    password: str = field(repr=False)
    grant: Grant


@dataclass(frozen=True, slots=True)
class VerifiedMailbox:
    mailbox: str
    password: str = field(repr=False)


class SignInFailed(Exception):
    """The sign-in was refused. The reason is also written to the log."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason)
        self.reason: Reason = reason


class SignInMethod(Protocol):
    async def verify(self, form: SignInForm, client_ip: str) -> VerifiedMailbox:
        """Return the mailbox and the password to store. Raises SignInFailed."""
        ...


class AppPasswordMethod:
    """Asks mailcow whether an app password works, and refuses other passwords."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # Dovecot delays wrong passwords for many seconds. Attackers must not be able to
        # use up the threads that everything else needs.
        self._threads = ThreadPoolExecutor(_IMAP_THREADS, "signin")

    async def verify(self, form: SignInForm, client_ip: str) -> VerifiedMailbox:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + TOTAL_SECONDS
        send = form.grant.permission >= Permission.SEND
        filters = form.grant.filters
        # Calendars are reached as contacts are, so one question to SOGo serves both.
        dav = form.grant.contacts or form.grant.calendar != "no"
        if dav and not is_supported(form.mailbox):
            raise SignInFailed("contacts_unavailable")
        need_app_password = self._settings.require_app_password
        # ManageSieve and POP3 tell main passwords apart, and filters need ManageSieve.
        ask_sieve = need_app_password or filters
        ask_pop3 = need_app_password
        # IMAP always has its time: a delayed wrong password must still count as one, or
        # nobody gets banned. Every check after it has to answer, so they share the rest.
        later = send + ask_sieve + ask_pop3 + dav
        share = max(0.0, min(LATER_SECONDS, (TOTAL_SECONDS - IMAP_SECONDS) / (later or 1)))
        dav_reserve = share * dav
        pop3_reserve = share * ask_pop3 + dav_reserve

        imap_deadline = loop.time() + IMAP_SECONDS

        def imap() -> None:
            # The login may have waited for a thread, and nobody may have stopped it in time.
            if loop.time() >= imap_deadline:
                raise TimeoutError
            # Closed here, because nobody may be waiting for the result any more.
            ImapSession.login(self._settings, form.mailbox, form.password, client_ip).close()

        rejected: Reason = "bad_credentials"
        refusal: Reason | None = None
        try:
            async with asyncio.timeout_at(imap_deadline):
                await loop.run_in_executor(self._threads, imap)
            if send:
                rejected = "smtp_not_allowed"
                reserve = max(QUIT_TIMEOUT, share * ask_sieve + pop3_reserve)
                async with asyncio.timeout_at(deadline - reserve):
                    await check_login(self._settings, form.mailbox, form.password)
            if ask_sieve:
                accepted = not await login_refused(
                    self._settings,
                    form.mailbox,
                    form.password,
                    client_ip,
                    timeout=deadline - pop3_reserve - loop.time(),
                )
                if filters and not accepted:
                    refusal = "sieve_not_allowed"
                elif need_app_password:
                    refusal = await self._ask_pop3(
                        form, client_ip, accepted, deadline - dav_reserve - loop.time()
                    )
            if dav and not refusal:
                await self._ask_sogo(form, deadline - loop.time())
        except (CredentialsRejected, InvalidInput):
            raise SignInFailed(rejected) from None
        except (CertificateInvalid, ConfigError):  # ConfigError: the additional CA file
            raise SignInFailed("certificate") from None
        except ContactsNotAllowed:
            raise SignInFailed("dav_not_allowed") from None
        except ContactsUnavailable:
            raise SignInFailed("contacts_unavailable") from None
        except (MailError, TimeoutError):
            raise SignInFailed("temporary") from None
        if refusal:
            raise SignInFailed(refusal)
        return VerifiedMailbox(form.mailbox, form.password)

    async def _ask_sogo(self, form: SignInForm, timeout: float) -> None:
        """Ask whether the password may use DAV. Raises MailError."""

        def check(timeout: float) -> None:
            with DavSession(self._settings, form.mailbox, form.password, timeout) as session:
                session.check()

        await in_thread(check, timeout, self._threads)

    async def _ask_pop3(
        self, form: SignInForm, client_ip: str, sieve_accepted: bool, timeout: float
    ) -> Reason | None:
        """Judge the password by POP3, in one attempt. Return None if the sign-in may go on.

        A main password gets through only if the mailbox has Sieve and POP3 disabled.
        """
        try:
            refused = await pop3.login_refused(
                self._settings, form.mailbox, form.password, client_ip, timeout=timeout
            )
        except CertificateInvalid:
            raise
        except (MailError, TimeoutError):
            if form.grant.filters or not sieve_accepted:
                raise
            # Refused in any case: only the explanation depends on the answer.
            return "main_password"
        if not refused:
            return "main_password" if sieve_accepted else "pop3_main_password"
        return "sieve_not_ticked" if sieve_accepted and not form.grant.filters else None
