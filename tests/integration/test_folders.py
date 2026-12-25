"""Changing folders in the test mailcow. Start with tests/integration/run.sh."""

import secrets
from collections.abc import Iterator

import pytest
from helpers import ALICE, append, simple

from mailcow_mcp.config import Settings
from mailcow_mcp.mail.errors import InvalidInput, MailError, NotFound, SharedFolder
from mailcow_mcp.mail.imap import Folder, FolderChange, ImapSession, SearchQuery

pytestmark = pytest.mark.mailcow


def named(session: ImapSession, token: str) -> dict[str, Folder]:
    return {folder.name: folder for folder in session.folders() if token in folder.name}


@pytest.fixture
def token(settings: Settings, password: str) -> Iterator[str]:
    """Part of all folder names of a test. Such folders are deleted afterwards."""
    token = f"mcptest{secrets.token_hex(4)}"
    yield token
    session = ImapSession.login(settings, ALICE, password)
    for name, folder in sorted(named(session, token).items(), reverse=True):
        session._imap.start(60)
        if folder.selectable:
            session._client.delete_folder(name)
    session._imap.start(60)
    for _, _, name in session._client.list_sub_folders():
        if token in name:
            session._client.unsubscribe_folder(name)
    session.close()


def subjects(session: ImapSession, folder: str) -> list[str]:
    page = session.search(SearchQuery(folder=folder), None, 50)
    return [message.subject for message in page.messages]


def test_create(session: ImapSession, token: str) -> None:
    name = f"{token}/Größe & mehr/2026"
    assert session.create_folder(name) == FolderChange(name, True)
    found = named(session, token)
    assert found[name].subscribed and found[name].selectable
    assert not found[token].selectable  # was missing, contains only others
    assert session.create_folder(token).complete
    assert named(session, token)[token].selectable
    with pytest.raises(InvalidInput, match="exists already"):
        session.create_folder(name)


def test_rename_with_everything_in_it(session: ImapSession, token: str) -> None:
    old, new = f"{token} alt", f"{token} über/neu"
    session.create_folder(old)
    session.create_folder(f"{old}/Kind")
    session.subscribe_folder(old, False)
    append(session, old, simple("above"))
    append(session, f"{old}/Kind", simple("below"))
    # Leave the folder open: Dovecot would end this session if it were renamed like that.
    page = session.search(SearchQuery(folder=f"{old}/Kind"), None, 50)
    session.set_flags([page.messages[0].id], read=True, flagged=True)

    assert session.rename_folder(old, new) == FolderChange(new, True)
    found = named(session, token)
    assert not [name for name in found if name.startswith(old)]
    assert subjects(session, new) == ["above"] and subjects(session, f"{new}/Kind") == ["below"]
    assert (found[new].subscribed, found[f"{new}/Kind"].subscribed) == (False, True)
    session._imap.start(30)
    subscribed = [name for _, _, name in session._client.list_sub_folders() if token in name]
    assert subscribed == [f"{new}/Kind"]


def test_deleting_keeps_all_messages(session: ImapSession, token: str) -> None:
    top, name = f"{token} top", f"{token} top/Projekt"
    trashed = f"Trash/{token} top"
    session.create_folder(name)  # top contains only this folder
    append(session, name, simple("one"), simple("two"))
    assert session.trash_folder(top) == FolderChange(trashed, True)
    assert sorted(subjects(session, f"{trashed}/Projekt")) == ["one", "two"]
    assert top not in named(session, token)
    with pytest.raises(InvalidInput, match="already in the trash"):
        session.trash_folder(f"{trashed}/Projekt")

    session.create_folder(top)
    assert session.trash_folder(top).name == f"{trashed} (2)"
    # It can be brought back.
    assert session.rename_folder(f"{trashed}/Projekt", name).complete
    assert sorted(subjects(session, name)) == ["one", "two"]


def test_subscriptions(session: ImapSession, token: str) -> None:
    session.create_folder(token)
    session.subscribe_folder(token, False)
    assert not named(session, token)[token].subscribed
    session.subscribe_folder(token, True)
    assert named(session, token)[token].subscribed


def test_folders_that_must_not_be_changed(session: ImapSession, token: str) -> None:
    before = session.folders()
    for special in ("INBOX", "Sent", "Drafts", "Trash", "Junk", "Archive"):
        for change in (
            lambda name: session.rename_folder(name, token),
            session.trash_folder,
        ):
            with pytest.raises(InvalidInput, match="special"):
                change(special)
    for name in ("Shared/bob@mcptest.example/x", "Shared/x", "Shared"):
        with pytest.raises(SharedFolder):
            session.create_folder(name)
    with pytest.raises(NotFound):
        session.trash_folder(token)
    with pytest.raises(InvalidInput, match="Nothing was changed"):
        session.create_folder("x" * 2000)  # refused by the server
    assert session.folders() == before


def test_another_session_has_the_folder_open(
    session: ImapSession, settings: Settings, password: str, token: str
) -> None:
    session.create_folder(token)
    append(session, token, simple("kept"))
    other = ImapSession.login(settings, ALICE, password)
    [message] = other.search(SearchQuery(folder=token), None, 50).messages
    session.rename_folder(token, f"{token} new")
    try:
        for _ in range(2):
            with pytest.raises(MailError):
                other.message(message.id)
    finally:
        other.close()
    assert subjects(session, f"{token} new") == ["kept"]
