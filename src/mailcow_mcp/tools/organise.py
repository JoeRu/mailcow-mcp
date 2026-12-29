"""Tools that change the mailbox but send nothing."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from mcp_types import ToolAnnotations
from pydantic import Field

from mailcow_mcp.config import Permission
from mailcow_mcp.logging import Outcome
from mailcow_mcp.mail import compose, ids
from mailcow_mcp.mail.compose import Outgoing
from mailcow_mcp.mail.errors import InvalidInput, Uncertain
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import FolderChange, ImapSession, ItemResult
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import Call, Tool
from mailcow_mcp.tools.results import Answer, Arguments, MessageRef, MessageRefs

_NOTHING = "Nothing was changed."
_CUT = "The server was stopped before the mail server confirmed the change."
_STATUS: dict[bool | None, Any] = {True: "done", False: "failed", None: "unknown"}


async def _change(
    call: Call,
    texts: list[str],
    change: Callable[[ImapSession, list[MessageId]], list[ItemResult]],
    *,
    moves: bool,
) -> Answer:
    try:
        mids = [ids.decode(text) for text in texts]
    except InvalidInput as error:
        raise InvalidInput(f"{error.user_message} {_NOTHING}") from None
    call.known.answer = _changes([ItemResult(mid, None, _CUT) for mid in mids], moves, "uncertain")
    items = await call.mailbox(lambda session: change(session, mids))
    done = all(item.success for item in items)
    return _changes(items, moves, "ok" if done else "partial")


def _changes(items: list[ItemResult], moves: bool, outcome: Outcome) -> Answer:
    notes = []
    if any(item.success is None for item in items):
        notes.append(
            "unknown: the connection ended before the result was known. Look at the messages "
            "before trying again."
        )
    if moves and any(item.success and not item.new_id for item in items):
        notes.append("Moved messages have new IDs. Search in the target folder to get them.")
    result = results.Changes(
        results=[
            results.Change(
                id=ids.encode(item.id),
                status=_STATUS[item.success],
                error=item.error,
                new_id=ids.encode(item.new_id) if item.new_id else None,
            )
            for item in items
        ],
        notes=notes,
    )
    done = sum(item.success is True for item in items)
    return Answer(result=result, count=done, outcome=outcome)


class SetFlags(Arguments):
    ids: MessageRefs
    read: Annotated[bool | None, Field(description="true: mark as read, false: unread.")] = None
    flagged: Annotated[bool | None, Field(description="true: add the flag, false: remove.")] = None


async def set_flags(call: Call, arguments: SetFlags) -> Answer:
    read, flagged = arguments.read, arguments.flagged
    if read is None and flagged is None:
        raise InvalidInput(f"Give 'read' or 'flagged'. {_NOTHING}")
    return await _change(
        call,
        arguments.ids,
        lambda session, mids: session.set_flags(mids, read=read, flagged=flagged),
        moves=False,
    )


class MoveMessages(Arguments):
    ids: MessageRefs
    folder: Annotated[
        str, Field(min_length=1, max_length=4096, description="Name of an existing folder.")
    ]


async def move_messages(call: Call, arguments: MoveMessages) -> Answer:
    return await _change(
        call,
        arguments.ids,
        lambda session, mids: session.move(mids, arguments.folder, allow_shared=call.grant.shared),
        moves=True,
    )


class TrashMessages(Arguments):
    ids: MessageRefs


async def trash_messages(call: Call, arguments: TrashMessages) -> Answer:
    return await _change(call, arguments.ids, lambda session, mids: session.trash(mids), moves=True)


# At most MCP_MAX_RECIPIENTS are allowed; that error names the number.
AddressList = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=320)]], Field(max_length=1000)
]
Subject = Annotated[
    str | None,
    Field(max_length=compose.MAX_SUBJECT, description="Default for a reply: the original's."),
]
Text = Annotated[
    str,
    Field(
        max_length=500_000,
        description="Plain text. For a reply or forward, the original is added below it.",
    ),
]
Sender = Annotated[
    str | None,
    Field(
        min_length=1,
        max_length=320,
        description="An alias to send from. Default: the mailbox's own address.",
    ),
]
SenderName = Annotated[
    str | None, Field(max_length=compose.MAX_NAME, description="Name shown as the sender.")
]


class SaveDraft(Arguments):
    text: Text
    to: Annotated[AddressList, Field(description="Plain addresses like name@example.org.")] = []
    cc: Annotated[AddressList, Field(description="Plain addresses.")] = []
    subject: Subject = None
    reply_to_id: Annotated[
        MessageRef | None, Field(description="ID of the message that the draft replies to.")
    ] = None
    sender: Sender = None
    sender_name: SenderName = None


async def save_draft(call: Call, arguments: SaveDraft) -> Answer:
    mid = ids.decode(arguments.reply_to_id) if arguments.reply_to_id else None
    out = Outgoing(
        sender=arguments.sender or call.credentials.mailbox,
        sender_name=arguments.sender_name,
        to=tuple(arguments.to),
        cc=tuple(arguments.cc),
        subject=arguments.subject,
        text=arguments.text,
        in_reply_to=mid,
    )
    now = datetime.now(UTC)

    note = "The server was stopped while saving. The draft may be in the Drafts folder. Look there."
    unknown = results.Draft(status="uncertain", notes=[note])
    call.known.answer = Answer(result=unknown, count=0, outcome="uncertain")

    def save(session: ImapSession, room: int) -> None:
        original = session.original(mid, attachments=False, room=room) if mid else None
        session.append("drafts", compose.build(out, original, now, call.settings))

    await call.roomy(save)
    notes = [
        "The draft is in the Drafts folder and was not sent. Drafts cannot store Bcc: if the "
        "user wants Bcc recipients, they have to add them when sending."
    ]
    if not out.to:
        notes.append("The draft has no recipient in To yet.")
    return Answer(result=results.Draft(notes=notes), count=1)


_FOLDER_UNKNOWN = (
    "The connection ended before the mail server confirmed the change. Call list_folders to see "
    "whether it was made before trying again, and whether the folder is subscribed."
)
_NEW_IDS = (
    "Messages in this folder and in folders inside it have new IDs. Search again to get them."
)
_OLD_NAME = (
    "Filter rules and mail programs that use the old name were not changed. The user may have to "
    "adapt them."
)
_IN_TRASH = (
    "Nothing was deleted: the folder is in the trash with everything in it. To bring it back, "
    "use rename_folder. Only the user can delete it for good, in a mail program."
)
_SUBSCRIPTIONS = (
    "The folder was changed, but not every subscription. Mail programs may not show the folder, "
    "or still show its old name. To correct it, use subscribe_folder with the new name and "
    "unsubscribe_folder with the old one, also for the folders inside it."
)


async def _change_folder(
    call: Call, change: Callable[[ImapSession], FolderChange], *notes: str
) -> Answer:
    unknown = results.ChangedFolder(status="uncertain", notes=[_FOLDER_UNKNOWN])
    call.known.answer = Answer(result=unknown, count=0, outcome="uncertain")
    try:
        changed = await call.mailbox(change)
    except Uncertain:
        return call.known.answer
    shown = [*notes] if changed.complete else [*notes, _SUBSCRIPTIONS]
    result = results.ChangedFolder(status="done", untrusted_name=changed.name, notes=shown)
    return Answer(result=result, count=1, outcome="ok" if changed.complete else "partial")


FolderName = Annotated[
    str,
    Field(min_length=1, max_length=4096, description="Name of the folder, as in list_folders."),
]
NewFolderName = Annotated[
    str,
    Field(
        min_length=1,
        max_length=4096,
        description="Full name, such as Projects/2026 for the folder 2026 in Projects.",
    ),
]


class CreateFolder(Arguments):
    folder: NewFolderName


async def create_folder(call: Call, arguments: CreateFolder) -> Answer:
    return await _change_folder(call, lambda session: session.create_folder(arguments.folder))


class RenameFolder(Arguments):
    folder: FolderName
    new_name: NewFolderName


async def rename_folder(call: Call, arguments: RenameFolder) -> Answer:
    return await _change_folder(
        call,
        lambda session: session.rename_folder(arguments.folder, arguments.new_name),
        _NEW_IDS,
        _OLD_NAME,
    )


class OneFolder(Arguments):
    folder: FolderName


async def delete_folder(call: Call, arguments: OneFolder) -> Answer:
    return await _change_folder(
        call,
        lambda session: session.trash_folder(arguments.folder),
        _IN_TRASH,
        _NEW_IDS,
        _OLD_NAME,
    )


async def subscribe_folder(call: Call, arguments: OneFolder) -> Answer:
    return await _change_folder(
        call, lambda session: session.subscribe_folder(arguments.folder, True)
    )


async def unsubscribe_folder(call: Call, arguments: OneFolder) -> Answer:
    return await _change_folder(
        call, lambda session: session.subscribe_folder(arguments.folder, False)
    )


def _hints(*, destructive: bool = False, idempotent: bool = False) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=False,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=False,
    )


_MOVES = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False
)

TOOLS: list[Tool[Any]] = [
    Tool(
        name="set_flags",
        title="Mark messages",
        description=(
            "Mark up to 50 messages as read or unread, or add or remove their flag. Returns a "
            "result for each message."
        ),
        permission=Permission.ORGANISE,
        arguments=SetFlags,
        result=results.Changes,
        run=set_flags,
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
        not_done=_NOTHING,
    ),
    Tool(
        name="move_messages",
        title="Move messages",
        description=(
            "Move up to 50 messages to another folder, for example the archive. Moving to or "
            "out of the junk folder also trains the spam filter. Returns a result for each "
            "message; use new_id from then on. Moving into or out of folders that other people "
            "share needs the right that the user ticks at sign-in; without it, only the user's "
            "own folders work. A Trash folder of another person is refused as the target."
        ),
        permission=Permission.ORGANISE,
        arguments=MoveMessages,
        result=results.Changes,
        run=move_messages,
        annotations=_MOVES,
        not_done=_NOTHING,
    ),
    Tool(
        name="trash_messages",
        title="Move messages to the trash",
        description=(
            "Move up to 50 messages to the trash, from which mailcow may delete them after "
            "some time. Messages already there are refused, and so is the whole call if one is in "
            "a folder that other people share. Returns a result for each message."
        ),
        permission=Permission.ORGANISE,
        arguments=TrashMessages,
        result=results.Changes,
        run=trash_messages,
        annotations=_MOVES,
        not_done=_NOTHING,
    ),
    Tool(
        name="save_draft",
        title="Save a draft",
        description=(
            "Save a new message or a reply in the Drafts folder without sending it, so that "
            "the user can check and send it. Recipients are not filled in for a reply. Bcc is "
            "not possible because drafts cannot store it."
        ),
        permission=Permission.ORGANISE,
        arguments=SaveDraft,
        result=results.Draft,
        run=save_draft,
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        not_done="The draft was not saved.",
    ),
    Tool(
        name="create_folder",
        title="Create a folder",
        description=(
            "Create a folder in the user's own mailbox and subscribe to it, so that mail programs "
            "show it. Missing folders above it are created, too."
        ),
        permission=Permission.ORGANISE,
        arguments=CreateFolder,
        result=results.ChangedFolder,
        run=create_folder,
        annotations=_hints(),
        not_done=_NOTHING,
    ),
    Tool(
        name="rename_folder",
        title="Rename or move a folder",
        description=(
            "Rename a folder, or move it into another one by giving its new full name. Everything "
            "in it moves along. Special folders, such as the inbox or Sent, and folders that other "
            "people share cannot be renamed."
        ),
        permission=Permission.ORGANISE,
        arguments=RenameFolder,
        result=results.ChangedFolder,
        run=rename_folder,
        annotations=_hints(destructive=True),
        not_done=_NOTHING,
    ),
    Tool(
        name="delete_folder",
        title="Move a folder to the trash",
        description=(
            "Move a folder with all its messages and the folders inside it to the trash. Nothing "
            "is deleted for good. Special folders, such as the inbox or Sent, and folders "
            "that other people share cannot be deleted."
        ),
        permission=Permission.ORGANISE,
        arguments=OneFolder,
        result=results.ChangedFolder,
        run=delete_folder,
        annotations=_hints(destructive=True),
        not_done=_NOTHING,
    ),
    Tool(
        name="subscribe_folder",
        title="Subscribe to a folder",
        description=(
            "Subscribe to one of the user's own folders. Many mail programs show only subscribed "
            "folders."
        ),
        permission=Permission.ORGANISE,
        arguments=OneFolder,
        result=results.ChangedFolder,
        run=subscribe_folder,
        annotations=_hints(idempotent=True),
        not_done=_NOTHING,
    ),
    Tool(
        name="unsubscribe_folder",
        title="Unsubscribe from a folder",
        description=(
            "End the subscription to one of the user's own folders. The folder and its messages "
            "stay, but many mail programs no longer show it. Also removes the subscription to a "
            "folder that no longer exists."
        ),
        permission=Permission.ORGANISE,
        arguments=OneFolder,
        result=results.ChangedFolder,
        run=unsubscribe_folder,
        annotations=_hints(idempotent=True),
        not_done=_NOTHING,
    ),
]
