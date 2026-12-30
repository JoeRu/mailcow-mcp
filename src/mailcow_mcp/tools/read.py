"""Tools that read mail. None of them changes anything, not even the read mark."""

import base64
import codecs
from datetime import date
from typing import Annotated, Any

from mcp_types import (
    BlobResourceContents,
    ContentBlock,
    EmbeddedResource,
    ImageContent,
    ToolAnnotations,
)
from pydantic import Field

from mailcow_mcp.config import Permission
from mailcow_mcp.mail import ids
from mailcow_mcp.mail.errors import InvalidInput
from mailcow_mcp.mail.imap import (
    STANDARD_LABELS,
    TEXT_TYPE,
    THREAD_WINDOW,
    Attachment,
    ImapSession,
    NeedsRoom,
    SearchQuery,
    room_for_text,
    split_labels,
)
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import Call, Tool
from mailcow_mcp.tools.results import Answer, Arguments, MessageRef

_READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
_MAX_TEXT_ANSWER = 12 * 1024 * 1024
"""Bytes. Enough for ordinary text of 5 MB. What gets larger is returned as binary data."""


class NoArguments(Arguments):
    pass


async def list_folders(call: Call, _: NoArguments) -> Answer:
    found = await call.mailbox(lambda session: session.folders())
    items = [
        results.FolderItem(
            untrusted_name=folder.name,
            role=folder.role,
            total=folder.total,
            unread=folder.unread,
            selectable=folder.selectable,
            subscribed=folder.subscribed,
        )
        for folder in found
    ]
    result = results.Folders(folders=items, notes=[results.UNTRUSTED])
    while len(results.text_of(result)) > results.MAX_TEXT:
        items = items[: len(items) * 9 // 10]
        note = f"The list is too long: {len(found) - len(items)} folders were left out."
        result = results.Folders(folders=items, truncated=True, notes=[results.UNTRUSTED, note])
    return Answer(result=result, count=len(items))


FolderName = Annotated[
    str,
    Field(min_length=1, max_length=4096, description="Name of the folder, as in list_folders."),
]


class OneFolder(Arguments):
    folder: FolderName


_RENAMED = (
    "A user may have renamed a standard label in their mail program. This server does not see "
    "such names."
)
_UNNAMED = (
    "Some keywords have no name that this server knows. They are shown as stored; they can be "
    "added and removed in this folder."
)


async def list_labels(call: Call, arguments: OneFolder) -> Answer:
    found = await call.mailbox(lambda session: session.labels(arguments.folder))
    names, others = split_labels(found)
    present = [*names, *results.keywords(others)]
    notes = [results.UNTRUSTED, _RENAMED, *([_UNNAMED] if others else [])]
    result = results.Labels(standard=list(STANDARD_LABELS), untrusted_present=present, notes=notes)
    return Answer(result=result, count=len(present))


Term = Annotated[str, Field(min_length=1, max_length=500)]


class Criteria(Arguments):
    """Which messages of one folder. All that are given must match."""

    folder: Annotated[
        str | None,
        Field(min_length=1, max_length=4096, description="Folder name. Default: INBOX."),
    ] = None
    sender: Annotated[
        Term | None,
        Field(
            description="Part of the sender's name or address. Give the beginning of a word: "
            'with full-text search, "voice" does not find "Invoice".'
        ),
    ] = None
    recipient: Annotated[
        Term | None, Field(description="Part of a name or address in To or Cc.")
    ] = None
    subject: Annotated[
        Term | None,
        Field(
            description="Part of the subject. Give the beginning of a word: with full-text "
            'search, "voice" does not find "Invoice".'
        ),
    ] = None
    body: Annotated[
        Term | None,
        Field(description="Words in the text. Slow; needs since, and a range of at most 366 days."),
    ] = None
    since: Annotated[date | None, Field(description="First day of arrival, YYYY-MM-DD.")] = None
    before: Annotated[
        date | None, Field(description="Day after the last day of arrival, YYYY-MM-DD.")
    ] = None
    unread: Annotated[bool | None, Field(description="Only unread or only read messages.")] = None
    flagged: Annotated[bool | None, Field(description="Only with or only without flag.")] = None
    label: Annotated[
        str | None,
        Field(
            min_length=1,
            max_length=100,
            description="Only with this label: important, work, personal, to do, later, or a "
            "keyword from list_labels.",
        ),
    ] = None

    def query(self) -> SearchQuery:
        filters = self.model_dump(include=set(Criteria.model_fields), exclude_none=True)
        if not filters:
            raise InvalidInput("Give at least one filter or a folder.")
        return SearchQuery(**filters)


class Search(Criteria):
    limit: Annotated[int, Field(ge=1, le=50, description="Messages per page.")] = 20
    cursor: Annotated[
        str | None,
        Field(
            min_length=1,
            max_length=8000,
            description="next_cursor of the previous page. Repeat all other arguments.",
        ),
    ] = None


_PARTIAL = (
    "Only messages that arrived on {} or later have been searched so far. Older ones may match, "
    "too. To go on, call again with the same arguments and cursor = next_cursor."
)


async def search_messages(call: Call, arguments: Search) -> Answer:
    query = arguments.query()
    page = await call.roomy(
        lambda session, room: session.search(query, arguments.cursor, arguments.limit, room=room)
    )

    def make(**fields: Any) -> results.Messages:
        if page.reached_back:
            fields["notes"].append(_PARTIAL.format(page.reached_back.isoformat()))
        return results.Messages(
            total=page.total,
            reached_back=page.reached_back,
            next_cursor=page.next_cursor,
            **fields,
        )

    return Answer(result=results.summaries(page.messages, make), count=len(page.messages))


class ReadMessage(Arguments):
    id: MessageRef
    offset: Annotated[
        int,
        Field(ge=0, le=2**31, description="Where to start in the text: next_offset or 0."),
    ] = 0


async def read_message(call: Call, arguments: ReadMessage) -> Answer:
    mid = ids.decode(arguments.id)
    message = await call.roomy(
        lambda session, room: session.message(mid, arguments.offset, room=room)
    )
    fields = results.summary_fields(message.summary, results.MAX_PEOPLE)
    listed = message.attachments[: results.MAX_ATTACHMENTS]
    left_out = len(message.attachments) - len(listed)
    notes = [results.UNTRUSTED]
    if message.sender_ambiguous:
        notes.append(results.SENDER_AMBIGUOUS)
    missing = []
    if message.body_partial:
        missing.append("a part of the text is too large or damaged and cannot be read")
    if message.attachments_partial:
        missing.append("there are attachments that are not in the list")
    if fields["partial"] or (message.partial and not missing):
        missing.append("some headers or recipients are too long or too many and were cut")
    if missing:
        fields["partial"] = True
        notes.append(f"partial: {'; '.join(missing)}.")
    if message.next_offset is not None:
        notes.append("The text goes on. Call read_message again with offset = next_offset.")
    result = results.FullMessage(
        **fields,
        reply_to=results.people(message.reply_to, results.MAX_PEOPLE),
        untrusted_body=message.body,
        body_format=message.body_format,
        offset=message.body_offset,
        next_offset=message.next_offset,
        attachments=results.files(listed),
        more_attachments=left_out or None,
        notes=notes,
    )
    return Answer(result=result, count=1)


class ReadThread(Arguments):
    id: MessageRef


_INCOMPLETE = (
    "incomplete: only the messages of the folder that are nearest to this one were searched "
    f"(at most {THREAD_WINDOW:,}, fewer if the server is slow), or a header was too long. So "
    "older or newer messages of the conversation may be missing. search_messages may find "
    "them, for example by subject and date range."
)


async def read_thread(call: Call, arguments: ReadThread) -> Answer:
    mid = ids.decode(arguments.id)
    thread = await call.roomy(lambda session, room: session.thread(mid, room=room))

    def make(**fields: Any) -> results.Conversation:
        if thread.incomplete:
            fields["notes"].append(_INCOMPLETE)
        incomplete = thread.incomplete or None
        return results.Conversation(truncated=thread.truncated, incomplete=incomplete, **fields)

    return Answer(result=results.summaries(thread.messages, make), count=len(thread.messages))


class GetAttachment(Arguments):
    id: MessageRef
    part: Annotated[str, Field(min_length=1, max_length=200, description="part from read_message.")]


# Declared types that are passed on for binary data. A type is free text by the sender.
_BINARY_TYPES = {
    "application/gzip",
    "application/msword",
    "application/pdf",
    "application/rtf",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/zip",
    "audio/mpeg",
    "audio/ogg",
    "video/mp4",
}


def _image_type(data: bytes) -> str | None:
    """Return the type of an image by its content, never by what the sender declared."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _is_text(attachment: Attachment, declared: str) -> bool:
    if not TEXT_TYPE.fullmatch(declared):
        return False
    wide = (attachment.charset or "").lower().startswith(("utf-16", "utf16", "utf-32", "utf32"))
    return wide or b"\0" not in attachment.data


def _known_charset(name: str | None) -> str | None:
    """Return the charset that the sender declared if there is one with this name."""
    try:
        return codecs.lookup(name or "").name
    except (LookupError, ValueError):  # ValueError: a zero character
        return None


def _fits(text: str) -> bool:
    """Whether the answer does not become much larger than the file.

    It has the text twice: in the structured result, and in the text block, which is JSON
    in JSON. So a quotation mark takes six bytes and a line end five instead of two.
    """
    size = 2 * len(text.encode(errors="replace"))
    size += 4 * (text.count('"') + text.count("\\")) + 3 * (text.count("\n") + text.count("\t"))
    return size <= _MAX_TEXT_ANSWER


async def get_attachment(call: Call, arguments: GetAttachment) -> Answer:
    mid = ids.decode(arguments.id)

    def fetch(
        session: ImapSession, room: int
    ) -> tuple[Attachment, dict[str, Any], tuple[ContentBlock, ...]]:
        # Converting megabytes takes a while, so it is done in the thread.
        attachment = session.attachment(mid, arguments.part, room=room)
        declared = attachment.content_type.lower()
        if image := _image_type(attachment.data):
            data = base64.b64encode(attachment.data).decode()
            return attachment, {"kind": "image"}, (ImageContent(data=data, mime_type=image),)
        fields: dict[str, Any] = {"kind": "binary"}
        if _is_text(attachment, declared):
            if _fits(text := attachment.text()):
                if (needed := room_for_text(attachment.data, text)) > room:
                    raise NeedsRoom(needed)
                return attachment, {"kind": "text", "untrusted_text": text}, ()
            fields["untrusted_charset"] = _known_charset(attachment.charset)
        contents = BlobResourceContents(
            uri="attachment:content",
            mime_type=declared if declared in _BINARY_TYPES else "application/octet-stream",
            blob=base64.b64encode(attachment.data).decode(),
        )
        return attachment, fields, (EmbeddedResource(resource=contents),)

    attachment, fields, content = await call.roomy(fetch)
    notes = [f"{results.UNTRUSTED} This also applies to the content of the attachment."]
    if "untrusted_charset" in fields:
        notes.append("This text is too large to be returned as text. It follows as binary data.")
    if attachment.damaged:
        notes.append("damaged: the attachment is broken in the message. Its end is missing.")
    result = results.File(
        part=attachment.part,
        size=len(attachment.data),
        untrusted_filename=results.cut(attachment.filename or "", results.MAX_FILENAME) or None,
        untrusted_content_type=results.cut(attachment.content_type, results.MAX_FILENAME),
        damaged=attachment.damaged or None,
        notes=notes,
        **fields,
    )
    return Answer(result=result, count=1, content=content)


TOOLS: list[Tool[Any]] = [
    Tool(
        name="list_folders",
        title="List folders",
        description=(
            "List the mailbox's folders with their role (such as inbox, sent, archive, junk or "
            "trash), the number of all and of unread messages, and whether they are subscribed."
        ),
        permission=Permission.READ,
        arguments=NoArguments,
        result=results.Folders,
        run=list_folders,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="search_messages",
        title="Search messages",
        description=(
            "Find messages in one folder, newest first. All filters must match; at least one "
            "filter or a folder is required. Returns at most 50 messages per page without "
            "their text. For more, call again with the same arguments and cursor = next_cursor. "
            "A search for sender, recipient, subject or text goes back in time step by step. "
            "If it takes long, it returns what it has, possibly nothing, with reached_back and "
            "without total; go on with next_cursor before you say that there is no match."
        ),
        permission=Permission.READ,
        arguments=Search,
        result=results.Messages,
        run=search_messages,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="read_message",
        title="Read a message",
        description=(
            "Read one message: headers, text and list of attachments. HTML is converted to "
            "text. Returns up to 50,000 characters of the text; if next_offset is given, call "
            "again with it as offset. Does not mark the message as read."
        ),
        permission=Permission.READ,
        arguments=ReadMessage,
        result=results.FullMessage,
        run=read_message,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="read_thread",
        title="List a conversation",
        description=(
            "List the messages of the conversation that a message belongs to, oldest first and "
            "without their text. Covers only the message's folder and at most 50 messages. In a "
            f"large folder, only the messages nearest to this one are searched, at most "
            f"{THREAD_WINDOW:,} messages, so others may be missing. "
            "Use read_message for the text."
        ),
        permission=Permission.READ,
        arguments=ReadThread,
        result=results.Conversation,
        run=read_thread,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="get_attachment",
        title="Get an attachment",
        description=(
            "Get one attachment of a message. Text, HTML and SVG are returned as text; PNG, "
            "JPEG, GIF and WebP as images; everything else as binary data, also text that is "
            "too large. Attachments above the size limit of this server are refused."
        ),
        permission=Permission.READ,
        arguments=GetAttachment,
        result=results.File,
        run=get_attachment,
        annotations=_READ_ONLY,
    ),
    Tool(
        name="list_labels",
        title="List labels",
        description=(
            "List the labels that can be used: the standard ones, and the labels and keywords "
            "that one folder already has."
        ),
        permission=Permission.READ,
        arguments=OneFolder,
        result=results.Labels,
        run=list_labels,
        annotations=_READ_ONLY,
    ),
]
