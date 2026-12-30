"""Tools that change the mailbox but send nothing."""

from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Annotated, Any

from mcp_types import ToolAnnotations
from pydantic import Field

from mailcow_mcp.config import Permission
from mailcow_mcp.logging import Outcome
from mailcow_mcp.mail import compose, ids
from mailcow_mcp.mail.compose import Outgoing
from mailcow_mcp.mail.errors import InvalidInput, MailError, NotFound, SharedFolder, Uncertain
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import (
    MAX_BULK,
    FolderChange,
    ImapSession,
    ItemResult,
    Progress,
    flags_match,
    labels_match,
    same_folder,
)
from mailcow_mcp.tools import results
from mailcow_mcp.tools.access import Call, ConnectionEnded, Tool
from mailcow_mcp.tools.read import FolderName, OneFolder
from mailcow_mcp.tools.results import Answer, Arguments, MessageRef, MessageRefs
from mailcow_mcp.tools.selections import UNDO_TTL, Selection

_NOTHING = "Nothing was changed."
_CUT = "The server was stopped before the mail server confirmed the change."
_STATUS: dict[bool | None, Any] = {True: "done", False: "failed", None: "unknown"}


async def _change(
    call: Call,
    texts: list[str],
    change: Callable[[ImapSession, list[MessageId]], list[ItemResult]],
    *,
    moves: bool,
    target: str | None = None,
) -> Answer:
    try:
        mids = [ids.decode(text) for text in texts]
    except InvalidInput as error:
        raise InvalidInput(f"{error.user_message} {_NOTHING}") from None
    cut = [ItemResult(mid, None, _CUT) for mid in mids]
    # Whether the target is shared is not known here, so this warning says "if".
    warning = [_MAYBE_SHARED] if target and call.grant.shared else []
    call.known.answer = _changes(cut, moves, "uncertain", notes=warning)
    items = await call.mailbox(lambda session: change(session, mids))
    done = all(item.success for item in items)
    return _changes(items, moves, "ok" if done else "partial", target)


_NOW_SHARED = (
    "Others may now be able to read the messages in untrusted_shared_folder. Nobody can call "
    "back what they have read."
)
_MAYBE_SHARED = (
    "If the target is a folder that other people share, they may now be able to read the "
    "messages. Nobody can call back what they have read."
)


def _changes(
    items: list[ItemResult],
    moves: bool,
    outcome: Outcome,
    target: str | None = None,
    notes: list[str] | None = None,
) -> Answer:
    notes = list(notes or ())
    # Also if it is not known whether a message arrived there.
    shared = any(item.shared and item.success is not False for item in items)
    if shared:
        notes.append(_NOW_SHARED)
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
        untrusted_shared_folder=target if shared else None,
    )
    done = sum(item.success is True for item in items)
    return Answer(result=result, count=done, outcome=outcome)


# --- Changes of a selection

_STALE = (
    "selection_stale: there is no such selection (any more), or it is not of this folder, or "
    "it does not have the expected number of messages. Nothing was changed. Select the "
    "messages again."
)
_INTERRUPTED = "the connection ended before this was done."
_SHARED_BY_IDS = (
    "Messages are moved into or out of folders that other people share only by ids (at most "
    "50), not with a selection. Nothing was changed."
)


def _selection(call: Call, name: str, folder: str, expected: int) -> Selection:
    found = call.services.mailboxes.selections.get(call.credentials.connection_id, name)
    if found is None or not same_folder(found.folder, folder) or len(found.mids) != expected:
        raise InvalidInput(_STALE)
    return found


def _counts(items: list[ItemResult], total: int) -> results.Changes:
    """Count items of a selection of total messages. Those without a result are unknown."""
    changed = sum(item.success is True for item in items)
    not_changed = sum(item.success is False or item.untouched for item in items)
    unknown = total - changed - not_changed
    return results.Changes(results=[], changed=changed, not_changed=not_changed, unknown=unknown)


def _unfinished(items: list[ItemResult], total: int) -> Answer:
    """What to answer if the server is stopped. The selections would be lost with it."""
    result = _counts(items, total)
    result.notes = [_CUT]
    return Answer(result=result, count=result.changed or 0, outcome="uncertain")


async def _look_up(
    call: Call, items: list[ItemResult], settle: Callable[[ItemResult, Any], ItemResult]
) -> list[ItemResult]:
    """Ask once more about the messages of the block during which the connection ended."""
    asked = [item.id for item in items if item.broke]
    if not asked:
        return items
    try:
        found = await call.mailbox(lambda session: session.look_up(asked))
    except (MailError, ConnectionEnded):
        return items
    return [
        settle(item, found[item.id]) if item.broke and item.id in found else item for item in items
    ]


async def _change_selection(
    call: Call,
    selection: Selection,
    change: Callable[[ImapSession, list[MessageId], Progress], list[ItemResult]],
    settle: Callable[[ItemResult, Any], ItemResult],
) -> list[ItemResult]:
    """Apply change within the hourly quota, one call at a time for each mailbox."""
    store = call.services.mailboxes.selections
    connection_id, mailbox = call.credentials.connection_id, call.credentials.mailbox
    total = len(selection.mids)

    def progress(items: list[ItemResult]) -> None:
        call.known.answer = _unfinished(items, total)

    store.reserve(connection_id, mailbox, total)
    used: int | None = None  # all of it, unless more is known
    try:
        progress([])
        try:
            items = await call.mailbox(
                lambda session: change(session, list(selection.mids), progress)
            )
        except (MailError, ConnectionEnded):
            used = 0  # these are only raised before the first change
            raise
        items = await _look_up(call, items, settle)
        used = total - (_counts(items, total).not_changed or 0)
    finally:
        store.release(connection_id, mailbox, used)
    return items


def _selection_changes(
    call: Call,
    selection: Selection,
    items: list[ItemResult],
    undo: list[MessageId],
    notes: list[str],
) -> Answer:
    """Report numbers instead of each message, and keep the rest and the way back."""
    store = call.services.mailboxes.selections
    connection_id = call.credentials.connection_id
    result = _counts(items, len(items))
    reasons = Counter(item.error for item in items if item.success is False)
    notes += [f"{number} not changed: {reason}" for reason, number in reasons.items()]
    if result.unknown:
        notes.append(
            f"{result.unknown} unknown: it is not known whether they were changed. Look at "
            "the folder before trying again."
        )
    rest = tuple(item.id for item in items if item.untouched)
    if rest:
        result.rest = store.keep(connection_id, selection.folder, rest, lifetime=UNDO_TTL)
        result.rest_count = len(rest)
        notes.append(
            "rest: these were not changed because the connection ended. To go on, call again "
            "with this selection, the same source folder and rest_count as expected."
        )
    if undo:
        result.undo = store.keep(connection_id, undo[0].folder, tuple(undo), lifetime=UNDO_TTL)
        result.undo_count = len(undo)
        result.untrusted_undo_folder = undo[0].folder
    result.notes = notes
    outcome: Outcome = "ok" if result.changed == len(items) else "partial"
    return Answer(result=result, count=result.changed or 0, outcome=outcome)


async def _move_selection(
    call: Call,
    selection: Selection,
    change: Callable[[ImapSession, list[MessageId], Progress], list[ItemResult]],
) -> Answer:
    def settle(item: ItemResult, flags: frozenset[bytes] | None) -> ItemResult:
        if flags is None:  # gone from the source, so it was moved
            return replace(item, success=True, error=None)
        return replace(item, success=False, error=_INTERRUPTED, untouched=True)

    items = await _change_selection(call, selection, change, settle)
    undo = [item.new_id for item in items if item.success and item.new_id]
    notes = []
    unnamed = sum(item.success is True and not item.new_id for item in items)
    if unnamed:
        notes.append(
            f"{unnamed} were moved, but their new IDs are not known, so they are not in undo."
        )
    if undo:
        notes.append(
            "undo: to move them back, call move_messages with it as selection, "
            "untrusted_undo_folder as source, the old folder as folder and undo_count as expected."
        )
    return _selection_changes(call, selection, items, undo, notes)


async def _mark_selection(
    call: Call,
    selection: Selection,
    wanted: int,
    change: Callable[[ImapSession, list[MessageId], Progress], list[ItemResult]],
    matches: Callable[[frozenset[bytes]], bool],
    partly: str,
    way_back: str,
) -> Answer:
    """Change marks or labels of a selection. wanted is how many are changed per message."""

    def settle(item: ItemResult, flags: frozenset[bytes] | None) -> ItemResult:
        if flags is None:
            return replace(item, success=False, error=NotFound().user_message)
        if matches(flags):
            return replace(item, success=True, error=None)
        return replace(item, success=False, error=_INTERRUPTED, untouched=True)

    items = await _change_selection(call, selection, change, settle)
    # Only where every mark changed does the opposite call bring back what was there.
    undo = [item.id for item in items if item.success and item.differed == wanted]
    notes = []
    if any(item.success and 0 < item.differed < wanted for item in items):
        notes.append(partly)
    if undo:
        notes.append(way_back)
    return _selection_changes(call, selection, items, undo, notes)


_SOME_MARKED = (
    "Some had one of the two marks already. They are not in undo. Change one mark per "
    "call to have all in undo."
)
_SOME_LABELLED = (
    "Some had a part of this already. They are not in undo. Change one label per call to have "
    "all in undo."
)
_MARKS_BACK = (
    "undo: to take the marks back, call set_flags with it as selection, "
    "untrusted_undo_folder as folder, undo_count as expected and the opposite values."
)
_LABELS_BACK = (
    "undo: to take this back, call set_labels with it as selection, "
    "untrusted_undo_folder as folder, undo_count as expected and add and remove swapped."
)


# --- The tools for messages

SelectionName = Annotated[
    str | None,
    Field(
        min_length=1,
        max_length=64,
        description="Instead of ids: a selection from select_messages, or rest or undo.",
    ),
]
Expected = Annotated[
    int | None,
    Field(ge=1, le=MAX_BULK, description="With selection: the number of messages in it."),
]
SourceFolder = Annotated[
    str | None,
    Field(min_length=1, max_length=4096, description="With selection: the folder it is of."),
]


class _Messages(Arguments):
    ids: Annotated[
        MessageRefs | None, Field(description="Message IDs, exactly as returned. Or a selection.")
    ] = None
    selection: SelectionName = None
    expected: Expected = None

    def selected(self, call: Call, source: str | None, name: str) -> Selection | None:
        """Return the selection, or None if ids are given. name is the argument for source."""
        if (self.ids is None) == (self.selection is None):
            raise InvalidInput(f"Give either 'ids' or 'selection'. {_NOTHING}")
        if self.selection is None:
            if source is not None or self.expected is not None:
                raise InvalidInput(f"'{name}' and 'expected' go with 'selection'. {_NOTHING}")
            return None
        if source is None or self.expected is None:
            raise InvalidInput(f"With 'selection', give '{name}' and 'expected', too. {_NOTHING}")
        return _selection(call, self.selection, source, self.expected)


class SetFlags(_Messages):
    folder: SourceFolder = None
    read: Annotated[bool | None, Field(description="true: mark as read, false: unread.")] = None
    flagged: Annotated[bool | None, Field(description="true: add the flag, false: remove.")] = None


async def set_flags(call: Call, arguments: SetFlags) -> Answer:
    read, flagged = arguments.read, arguments.flagged
    if read is None and flagged is None:
        raise InvalidInput(f"Give 'read' or 'flagged'. {_NOTHING}")
    selection = arguments.selected(call, arguments.folder, "folder")
    if selection:
        return await _mark_selection(
            call,
            selection,
            (read is not None) + (flagged is not None),
            lambda session, mids, progress: session.set_flags(
                mids, read=read, flagged=flagged, progress=progress
            ),
            lambda flags: flags_match(flags, read, flagged),
            _SOME_MARKED,
            _MARKS_BACK,
        )
    return await _change(
        call,
        arguments.ids or [],
        lambda session, mids: session.set_flags(mids, read=read, flagged=flagged),
        moves=False,
    )


Labels = Annotated[list[Annotated[str, Field(min_length=1, max_length=100)]], Field(max_length=26)]


class SetLabels(_Messages):
    folder: SourceFolder = None
    add: Annotated[
        Labels,
        Field(description="important, work, personal, to do, later, or one from list_labels."),
    ] = []
    remove: Annotated[Labels, Field(description="The same, to take away.")] = []


async def set_labels(call: Call, arguments: SetLabels) -> Answer:
    add = list({name.lower(): name for name in arguments.add}.values())
    remove = list({name.lower(): name for name in arguments.remove}.values())
    if not add and not remove:
        raise InvalidInput(f"Give 'add' or 'remove'. {_NOTHING}")
    selection = arguments.selected(call, arguments.folder, "folder")
    if selection:
        return await _mark_selection(
            call,
            selection,
            len(add) + len(remove),
            lambda session, mids, progress: session.set_labels(
                mids, add=add, remove=remove, progress=progress
            ),
            lambda flags: labels_match(flags, add, remove),
            _SOME_LABELLED,
            _LABELS_BACK,
        )
    return await _change(
        call,
        arguments.ids or [],
        lambda session, mids: session.set_labels(mids, add=add, remove=remove),
        moves=False,
    )


class MoveMessages(_Messages):
    folder: Annotated[
        str,
        Field(min_length=1, max_length=4096, description="Target: name of an existing folder."),
    ]
    source: SourceFolder = None


async def move_messages(call: Call, arguments: MoveMessages) -> Answer:
    target = arguments.folder
    selection = arguments.selected(call, arguments.source, "source")
    if selection:
        # The shared right is for single messages: nobody can call back what others have read.
        try:
            return await _move_selection(
                call,
                selection,
                lambda session, mids, progress: session.move(
                    mids, target, allow_shared=False, progress=progress
                ),
            )
        except SharedFolder:
            if call.grant.shared:  # they can be moved, so say how
                raise SharedFolder(_SHARED_BY_IDS) from None
            raise
    return await _change(
        call,
        arguments.ids or [],
        lambda session, mids: session.move(mids, target, allow_shared=call.grant.shared),
        moves=True,
        target=target,
    )


class TrashMessages(_Messages):
    folder: SourceFolder = None


async def trash_messages(call: Call, arguments: TrashMessages) -> Answer:
    selection = arguments.selected(call, arguments.folder, "folder")
    if selection:
        return await _move_selection(
            call, selection, lambda session, mids, progress: session.trash(mids, progress=progress)
        )
    return await _change(
        call, arguments.ids or [], lambda session, mids: session.trash(mids), moves=True
    )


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
            "Mark messages as read or unread, or add or remove their flag: up to 50 by ids, "
            "with a result for each, or a whole selection, with numbers and a selection for "
            "the way back (undo)."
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
        name="set_labels",
        title="Label messages",
        description=(
            "Add or remove labels: up to 50 by ids, with a result for each, or a whole "
            "selection, with numbers and a selection for the way back (undo). Only the standard "
            "labels (important, work, personal, to do, later) and those that the folder already "
            "has; new ones are not created."
        ),
        permission=Permission.ORGANISE,
        arguments=SetLabels,
        result=results.Changes,
        run=set_labels,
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
            "Move messages to another folder, for example the archive: up to 50 by ids, with "
            "a result for each (use new_id from then on), or a whole selection with its source "
            "folder and number, at most 100 for the junk folder. A selection moves only "
            "between own folders and gives one for the way back (undo). Moving to or out of "
            "the junk folder also trains the spam filter. By ids, moving into or out of folders "
            "that other people share needs the right that the user ticks at sign-in; without it, "
            "only the user's own folders work. A Trash folder of another person is refused."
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
            "Move messages to the trash, from which mailcow may delete them after some time: "
            "up to 50 by ids or a whole selection with its folder and number. Messages already "
            "there are refused, and so is the whole call if one is in a folder that other "
            "people share. A selection gives one for the way back (undo)."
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
