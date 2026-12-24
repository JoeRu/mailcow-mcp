"""The tool that sends mail."""

import asyncio
import math
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from anyio import to_thread
from mcp_types import ToolAnnotations
from pydantic import Field
from starlette.concurrency import run_in_threadpool

from mailcow_mcp.config import Permission
from mailcow_mcp.limits import Limited
from mailcow_mcp.logging import Outcome, log_internal_error
from mailcow_mcp.mail import compose, ids, large, smtp
from mailcow_mcp.mail.compose import Outgoing
from mailcow_mcp.mail.errors import (
    CredentialsRejected,
    InvalidInput,
    MailError,
    TemporaryFailure,
)
from mailcow_mcp.mail.imap import ImapSession, Original
from mailcow_mcp.mail.smtp import SendResult
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import SIGN_IN_AGAIN, Call, ConnectionEnded, Tool, ToolError
from mailcow_mcp.tools.organise import AddressList, Sender, SenderName, Text
from mailcow_mcp.tools.results import Answer, Arguments, MessageRef

_REJECTED = (
    "The mail server rejected the app password, so the next call will end this connection. "
    "The user needs to sign in again."
)
_NO_COPY = "The message was sent, but no copy could be saved in the Sent folder. Do not resend it."
_COPY_UNKNOWN = (
    "The message was sent, but it is not known whether a copy was saved in the Sent folder. "
    "Do not resend it."
)
_TOO_SLOW = "Preparing the message took too long. The message was not sent. Try again later."
_UNCERTAIN = (
    "The connection ended at the last moment, so the message may have been sent. Do not send it "
    "again on your own. Tell the user, who can ask a recipient. No copy was saved in the Sent "
    "folder."
)
_TEXT_ROOM = 3 * 1024 * 1024
"""Bytes that the text and the quoted original can add to a message."""
SEND_SECONDS = 300.0
"""For the whole call. nginx ends it after 330 seconds without an answer, and then the client
does not learn whether the message was sent."""
COPY_SECONDS = 60.0
"""For the copy in the Sent folder, including the wait for other copies."""


class SendMessage(Arguments):
    to: Annotated[
        AddressList, Field(min_length=1, description="Plain addresses like name@example.org.")
    ]
    text: Text
    subject: Annotated[
        str | None,
        Field(
            max_length=compose.MAX_SUBJECT,
            description="Required for a new message. Default otherwise: the original's.",
        ),
    ] = None
    cc: Annotated[AddressList, Field(description="Plain addresses.")] = []
    bcc: Annotated[AddressList, Field(description="Plain addresses. Others do not see them.")] = []
    reply_to_id: Annotated[MessageRef | None, Field(description="ID of a message to reply to.")] = (
        None
    )
    forward_id: Annotated[MessageRef | None, Field(description="ID of a message to forward.")] = (
        None
    )
    include_attachments: Annotated[
        bool | None, Field(description="Only with forward_id: send its attachments. Default: true.")
    ] = None
    sender: Sender = None
    sender_name: SenderName = None


def _outgoing(call: Call, arguments: SendMessage) -> Outgoing:
    if arguments.reply_to_id and arguments.forward_id:
        raise InvalidInput("A message can be a reply or a forward, not both.")
    if arguments.include_attachments is not None and not arguments.forward_id:
        raise InvalidInput("'include_attachments' is only possible with 'forward_id'.")
    is_new = not (arguments.reply_to_id or arguments.forward_id)
    if is_new and not (arguments.subject or "").strip():
        raise InvalidInput("A new message needs a subject.")
    return Outgoing(
        sender=compose.check_address(arguments.sender or call.credentials.mailbox),
        sender_name=arguments.sender_name,
        to=tuple(arguments.to),
        cc=tuple(arguments.cc),
        bcc=tuple(arguments.bcc),
        subject=arguments.subject,
        text=arguments.text,
        in_reply_to=ids.decode(arguments.reply_to_id) if arguments.reply_to_id else None,
        forward=ids.decode(arguments.forward_id) if arguments.forward_id else None,
    )


def _last_checks(call: Call) -> None:
    """Refuse an ended connection, then count the message."""
    if not call.services.provider.is_connected(call.credentials.connection_id):
        raise ConnectionEnded
    try:
        call.services.limits.take_send(call.credentials.mailbox)
    except Limited as error:
        minutes = math.ceil(error.retry_after / 60)
        text = (
            f"This server allows {call.settings.send_limit_per_hour} messages per hour for the "
            "mailbox, and they are used up. The message was not sent. Sending is possible "
            f"again in about {minutes} minutes."
        )
        raise ToolError("send_limit", text) from None


async def _save_copy(call: Call, message: bytes, on_login: Callable[[], None]) -> str | None:
    """Return what went wrong. Whatever it is, the message has been sent."""

    def save(session: ImapSession) -> str | None:
        if session.append("sent", message) is None:
            return None
        return _COPY_UNKNOWN if session.broken else _NO_COPY

    try:
        return await call.services.mailboxes.run_apart(call.credentials, save, on_login)
    except CredentialsRejected:
        # The connection does not end here but with the next call. Otherwise a client that
        # goes on to list the tools gets an error and loses the result.
        return f"{_NO_COPY} {_REJECTED}"
    except ConnectionEnded:
        return f"{_NO_COPY} {SIGN_IN_AGAIN}"
    except MailError:
        return _NO_COPY
    except Exception as error:
        log_internal_error(error)
        return _COPY_UNKNOWN


async def send_message(call: Call, arguments: SendMessage) -> Answer:
    try:
        async with asyncio.timeout(SEND_SECONDS) as limit:
            return await _send(call, arguments)
    except TimeoutError:
        if not limit.expired():
            raise
    if call.known.answer is None:
        raise TemporaryFailure(_TOO_SLOW)
    return call.known.answer


async def _send(call: Call, arguments: SendMessage) -> Answer:
    out = _outgoing(call, arguments)
    recipients = compose.envelope_recipients(out, call.settings)
    now = datetime.now(UTC)
    mid = out.in_reply_to or out.forward
    with_files = out.forward is not None and arguments.include_attachments is not False
    size: int | None = 0
    if mid and with_files:
        looked_at = await call.mailbox(lambda session: session.message(mid))
        size = sum(file.encoded_size for file in looked_at.attachments)
        if looked_at.partial:
            size = None

    # Only one large message at a time, from fetching the original to saving the copy.
    async with large.exclusive(None if size is None else size + _TEXT_ROOM):
        original: Original | None = None
        if mid:
            original = await call.mailbox(
                lambda session: session.original(mid, attachments=with_files)
            )
        message = await to_thread.run_sync(compose.build, out, original, now, call.settings)
        attached = len(original.attachments) if original else 0
        left_out = len(original.message.attachments) if original and not with_files else 0
        original = None  # frees the attachments
        # The place is not given back if sending fails: the limit counts attempts, so that
        # a client cannot go on trying without end. If the user ends the connection only
        # after this check, during the login to the SMTP server, the message is still sent.
        await run_in_threadpool(_last_checks, call)

        def answer(status: Literal["sent", "uncertain"], outcome: Outcome, *notes: str) -> Answer:
            if left_out and out.forward:
                plural = "attachment was" if left_out == 1 else "attachments were"
                notes = (*notes, f"{left_out} {plural} not included.")
            result = results.Sent(
                status=status,
                recipients=len(recipients),
                attachments=attached,
                copy_saved=outcome == "ok",
                notes=list(notes),
            )
            return Answer(result=result, count=1, outcome=outcome)

        uncertain = call.known.answer = answer("uncertain", "uncertain", _UNCERTAIN)
        sent = await smtp.send(
            call.settings, call.credentials.mailbox, call.credentials.password, message, recipients
        )
        if sent is SendResult.UNCERTAIN:
            return uncertain
        without_copy = call.known.answer = answer("sent", "sent_copy_failed", _NO_COPY)

        def copy_begins() -> None:
            call.known.answer = answer("sent", "sent_copy_failed", _COPY_UNKNOWN)

        try:
            async with asyncio.timeout(COPY_SECONDS):
                problem = await _save_copy(call, message, copy_begins)
        except TimeoutError:
            return call.known.answer or without_copy
        return answer("sent", "sent_copy_failed", problem) if problem else answer("sent", "ok")


TOOLS: list[Tool[Any]] = [
    Tool(
        name="send_message",
        title="Send a message",
        description=(
            "Send a new message, a reply (reply_to_id) or a forward (forward_id). It is sent "
            "at once and cannot be taken back. Recipients are never filled in, not even for a "
            "reply. The number of recipients and of messages per hour is limited. If the "
            "status is 'uncertain', the message may have been sent: do not send it again "
            "without asking the user."
        ),
        permission=Permission.SEND,
        arguments=SendMessage,
        result=results.Sent,
        run=send_message,
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=True,
        ),
        not_done="The message was not sent.",
    )
]
