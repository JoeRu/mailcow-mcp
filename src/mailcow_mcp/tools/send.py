"""The tool that sends mail."""

import math
from datetime import UTC, datetime
from typing import Annotated, Any

from anyio import to_thread
from mcp_types import ToolAnnotations
from pydantic import Field
from starlette.concurrency import run_in_threadpool

from mailcow_mcp.config import Permission
from mailcow_mcp.limits import Limited
from mailcow_mcp.logging import Outcome, log_internal_error
from mailcow_mcp.mail import compose, ids, large, smtp
from mailcow_mcp.mail.compose import Outgoing
from mailcow_mcp.mail.errors import CredentialsRejected, InvalidInput, MailError
from mailcow_mcp.mail.imap import Original
from mailcow_mcp.mail.smtp import SendResult
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import SIGN_IN_AGAIN, Call, ConnectionEnded, Tool, ToolError
from mailcow_mcp.tools.organise import AddressList, Sender, SenderName, Text
from mailcow_mcp.tools.results import Answer, Arguments, MessageRef

_NO_COPY = "The message was sent, but no copy could be saved in the Sent folder. Do not resend it."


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


def _count(call: Call) -> None:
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


async def _save_copy(call: Call, message: bytes) -> str | None:
    """Return what went wrong. Whatever it is, the message has been sent."""
    try:
        warning = await call.mailbox(lambda session: session.append("sent", message))
    except CredentialsRejected:
        _, text = await call.services.end(call.credentials)
        return f"{_NO_COPY} {text}"
    except ConnectionEnded:
        return f"{_NO_COPY} {SIGN_IN_AGAIN}"
    except MailError:
        return _NO_COPY
    except Exception as error:
        log_internal_error(error)
        return _NO_COPY
    return _NO_COPY if warning else None


async def send_message(call: Call, arguments: SendMessage) -> Answer:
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
    async with large.exclusive(size):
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
        # a client cannot go on trying without end.
        await run_in_threadpool(_count, call)
        sent = await smtp.send(
            call.settings, call.credentials.mailbox, call.credentials.password, message, recipients
        )
        notes = []
        outcome: Outcome = "ok"
        if sent is SendResult.UNCERTAIN:
            outcome = "uncertain"
            notes.append(
                "The connection failed at the last moment, so the message may have been sent. "
                "Do not send it again on your own. Tell the user, who can ask a recipient. No "
                "copy was saved in the Sent folder."
            )
        elif problem := await _save_copy(call, message):
            outcome = "sent_copy_failed"
            notes.append(problem)
    if left_out and out.forward:
        plural = "attachment was" if left_out == 1 else "attachments were"
        notes.append(f"{left_out} {plural} not included.")
    result = results.Sent(
        status="uncertain" if sent is SendResult.UNCERTAIN else "sent",
        recipients=len(recipients),
        attachments=attached,
        copy_saved=outcome == "ok",
        notes=notes,
    )
    return Answer(result=result, count=1, outcome=outcome)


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
