"""Sending mail over SMTP with TLS.

mailcow's Postfix accepts mail from its Docker network without a password. So nothing here
goes on unless the server accepted ours, and there is no way to leave the password out.
"""

import asyncio
import base64
import re
import ssl
from collections.abc import Awaitable, Callable, Sequence
from enum import Enum

from aiosmtplib import SMTP, SMTPResponse
from aiosmtplib.protocol import SMTPProtocol

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail import large, tls
from mailcow_mcp.mail.compose import check_address
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    CredentialsRejected,
    InvalidInput,
    MailError,
    RateLimited,
    RecipientRefused,
    SenderRefused,
    TemporaryFailure,
    TooLarge,
)
from mailcow_mcp.mail.imap import check_credentials
from mailcow_mcp.mail.parse import parse_headers, parse_sender

SMTP_PORT = 465
LOGIN_TIMEOUT = 30.0  # connecting, TLS and login together; Dovecot delays some logins
ENVELOPE_TIMEOUT = 60.0
DATA_TIMEOUT = 180.0  # sending the message and mailcow's spam and virus checks
QUIT_TIMEOUT = 2.0

_PIECE = 256 * 1024

_NOT_SENT = "The message was not sent."
_REFUSED = f"The mail server refused the message. {_NOT_SENT}"
_TOO_LARGE = f"The message is larger than the mail server accepts. {_NOT_SENT}"


class SendResult(Enum):
    """SENT: the server has taken over the message. UNCERTAIN: it may have.

    After UNCERTAIN, sending again could deliver the message twice.
    """

    SENT = "sent"
    UNCERTAIN = "uncertain"


def _refusal(response: SMTPResponse, permanent: MailError) -> MailError:
    """Return the error for a response other than the expected one."""
    text = response.message.lower()
    # 451 4.7.1 Ratelimit "mailcow" exceeded. Only at the start: a recipient may follow.
    if response.code >= 400 and re.match(r"[0-9. ]*ratelimit", text):
        return RateLimited()
    if 500 <= response.code < 600:
        # Postfix checks the sender only together with the first recipient. 5.1.7 and
        # 5.1.8 mean a bad sender address or domain.
        about_sender = re.match(r"5\.1\.[78]\b", text) or "sender address rejected" in text
        return SenderRefused() if about_sender else permanent
    return TemporaryFailure(f"The mail server refused the message for now. {_NOT_SENT}")


def _translate(error: Exception) -> MailError:
    if isinstance(error.__cause__, ssl.SSLCertVerificationError):
        return CertificateInvalid()
    return TemporaryFailure()  # lost connections, timeouts, answers that make no sense


async def _connect(settings: Settings) -> SMTP:
    context = tls.make_context(settings.tls_ca_file)
    sock = await asyncio.to_thread(tls.connect, settings.smtp_host, SMTP_PORT, LOGIN_TIMEOUT)
    client = SMTP(
        hostname=settings.mail_hostname,
        sock=sock,
        use_tls=True,
        start_tls=False,
        tls_context=context,
        local_hostname=settings.mail_hostname,  # the default would show the container's
        timeout=None,  # each step has a limit of its own
    )
    await client.connect()  # closes the socket if it fails
    return client


async def _authenticate(client: SMTP, mailbox: str, password: str) -> None:
    await client.ehlo()
    if "plain" not in client.server_auth_methods:
        raise TemporaryFailure("The mail server does not offer to sign in.")
    # Not client.login(): it tries every method, and each failure counts for a ban.
    credentials = base64.b64encode(f"\0{mailbox}\0{password}".encode())
    response = await client.execute_command(b"AUTH", b"PLAIN", credentials)
    if response.code == 535:
        raise CredentialsRejected
    if response.code != 235:
        raise TemporaryFailure


async def _with_login[T](
    settings: Settings, mailbox: str, password: str, action: Callable[[SMTP], Awaitable[T]]
) -> T:
    """Sign in, run action and hang up. Only MailError and ConfigError get out.

    The original error is not kept as the context: it may contain addresses.
    """
    check_credentials(mailbox, password)
    client: SMTP | None = None
    try:
        async with asyncio.timeout(LOGIN_TIMEOUT):
            client = await _connect(settings)
            await _authenticate(client, mailbox, password)
        return await action(client)
    except (MailError, ConfigError):
        raise
    except Exception as error:
        failure = _translate(error)
    finally:
        if client is not None:
            try:
                async with asyncio.timeout(QUIT_TIMEOUT):
                    await client.quit()  # also drops a message that was only begun
            except Exception:
                pass  # the result is known already
            finally:
                client.close()
    raise failure


async def check_login(settings: Settings, mailbox: str, password: str) -> None:
    """Raise CredentialsRejected if the password may not send mail."""

    async def nothing(_: SMTP) -> None:
        pass

    await _with_login(settings, mailbox, password, nothing)


def _prepare(message: bytes) -> tuple[str, bytes]:
    """Check a message. Return its sender and the message with dots doubled.

    Postfix compares only the envelope with the signed-in mailbox. So the sender of the
    envelope is the one that people see.
    """
    newlines = message.count(b"\r\n")
    if (
        not message.isascii()
        or not message.endswith(b"\r\n")
        or not newlines == message.count(b"\n") == message.count(b"\r")
    ):
        raise InvalidInput("The message is not encoded for sending.")
    end = message.find(b"\r\n\r\n")
    headers = parse_headers(message[: end if end >= 0 else None])
    if "bcc" in headers:
        raise InvalidInput("The message must not name its Bcc recipients.")
    sender, ambiguous = parse_sender(headers.get("from", []))
    if sender is None or ambiguous:
        raise InvalidInput("The message must have exactly one sender.")
    address = check_address(sender.email)
    if address != sender.email:
        raise InvalidInput("The sender address is not in its normal form.")
    # Every line that starts with a dot gets another one; a single dot ends the message.
    # The first line is a header.
    return address, message.replace(b"\r\n.", b"\r\n..")


async def _envelope(client: SMTP, sender: str, recipients: list[str], size: int) -> None:
    too_large = TooLarge(_TOO_LARGE)
    limit = client.esmtp_extensions.get("size", "").strip()
    if limit.isdecimal() and 0 < int(limit) < size:  # 0: no limit
        raise too_large
    options = [f"SIZE={size}".encode()] if client.supports_extension("size") else []
    response = await client.execute_command(b"MAIL", f"FROM:<{sender}>".encode(), *options)
    if response.code != 250:
        errors = {552: too_large, 553: SenderRefused()}
        raise _refusal(response, errors.get(response.code, MailError(_REFUSED)))
    for recipient in recipients:
        response = await client.execute_command(b"RCPT", f"TO:<{recipient}>".encode())
        if response.code not in (250, 251):
            raise _refusal(response, RecipientRefused())


async def _start(client: SMTP, data: bytes) -> SMTPProtocol:
    """Hand the whole message to the connection, from where it cannot be taken back.

    `data` has its dots doubled already.
    """
    response = await client.execute_command(b"DATA")
    if response.code != 354:
        raise _refusal(response, MailError(_REFUSED))
    if client.protocol is None:
        raise ConnectionError
    # In pieces, because each is copied several times on its way. Nothing waits in between,
    # so this is a single step: if it fails, the final dot was not written.
    for start in range(0, len(data), _PIECE):
        client.protocol.write(data[start : start + _PIECE])
    client.protocol.write(b".\r\n")
    return client.protocol


async def _finish(client: SMTP, protocol: SMTPProtocol) -> SendResult:
    try:
        async with asyncio.timeout(DATA_TIMEOUT):
            response = await protocol.read_response()
    except Exception:
        client.close()
        return SendResult.UNCERTAIN
    except BaseException:
        client.close()  # no QUIT in the middle of the message
        raise
    if 200 <= response.code < 300:
        return SendResult.SENT
    if 400 <= response.code < 600:
        raise _refusal(
            response, TooLarge(_TOO_LARGE) if response.code == 552 else MailError(_REFUSED)
        )
    return SendResult.UNCERTAIN


async def send(
    settings: Settings,
    mailbox: str,
    password: str,
    message: bytes,
    recipients: Sequence[str],
) -> SendResult:
    """Send a message from compose.build() once, to all recipients or to none.

    The envelope sender is the address in From. `recipients` must contain everyone, see
    compose.envelope_recipients(): the headers are not used, so that Bcc does not show.
    An error means that the message was not sent. If the task is cancelled, it may have
    been sent nevertheless.
    """
    addresses = list(dict.fromkeys(map(check_address, recipients)))
    if not addresses:
        raise InvalidInput("The message has no recipients.")
    if len(addresses) > settings.max_recipients:
        raise InvalidInput(
            f"A message can have at most {settings.max_recipients} recipients in total."
        )

    async def action(client: SMTP) -> SendResult:
        try:
            async with asyncio.timeout(ENVELOPE_TIMEOUT):
                await _envelope(client, sender, addresses, len(message))
                protocol = await _start(client, data)
        except MailError:
            raise
        except Exception:
            failure = TemporaryFailure(f"The connection to the mail server was lost. {_NOT_SENT}")
        else:
            return await _finish(client, protocol)
        raise failure

    async with large.exclusive(len(message)):
        sender, data = await asyncio.to_thread(_prepare, message)
        return await _with_login(settings, mailbox, password, action)
