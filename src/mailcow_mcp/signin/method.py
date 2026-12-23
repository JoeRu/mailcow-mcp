"""Checks whether somebody may use a mailbox (spec 4.3)."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Literal, Protocol

from mailcow_mcp.config import ConfigError, Permission, Settings
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    CredentialsRejected,
    InvalidInput,
    MailError,
)
from mailcow_mcp.mail.imap import ImapSession
from mailcow_mcp.mail.sieve import login_refused
from mailcow_mcp.mail.smtp import QUIT_TIMEOUT, check_login

# nginx waits 60 s for an answer.
TOTAL_SECONDS = 50.0
IMAP_SECONDS = 30.0
LATER_SECONDS = 10.0  # at least this for SMTP and for ManageSieve
_IMAP_THREADS = 64

Reason = Literal["bad_credentials", "smtp_not_allowed", "main_password", "temporary", "certificate"]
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
    permission: Permission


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
        need_app_password = self._settings.require_app_password

        imap_deadline = loop.time() + IMAP_SECONDS

        def imap() -> None:
            # The login may have waited for a thread, and nobody may have stopped it in time.
            if loop.time() >= imap_deadline:
                raise TimeoutError
            # Closed here, because nobody may be waiting for the result any more.
            ImapSession.login(self._settings, form.mailbox, form.password, client_ip).close()

        rejected: Reason = "bad_credentials"
        try:
            async with asyncio.timeout_at(imap_deadline):
                await loop.run_in_executor(self._threads, imap)
            if form.permission >= Permission.SEND:
                rejected = "smtp_not_allowed"
                reserve = LATER_SECONDS if need_app_password else QUIT_TIMEOUT
                async with asyncio.timeout_at(deadline - reserve):
                    await check_login(self._settings, form.mailbox, form.password)
            is_app_password = not need_app_password or await login_refused(
                self._settings,
                form.mailbox,
                form.password,
                client_ip,
                timeout=deadline - loop.time(),
            )
        except (CredentialsRejected, InvalidInput):
            raise SignInFailed(rejected) from None
        except (CertificateInvalid, ConfigError):  # ConfigError: the additional CA file
            raise SignInFailed("certificate") from None
        except (MailError, TimeoutError):
            raise SignInFailed("temporary") from None
        if not is_app_password:
            raise SignInFailed("main_password")
        return VerifiedMailbox(form.mailbox, form.password)
