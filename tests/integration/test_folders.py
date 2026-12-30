"""Changing folders in the test mailcow. Start with tests/integration/run.sh."""

import secrets
from collections.abc import Iterator

import pytest
from helpers import ALICE, BOB, MakeFolder, append, simple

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


# --- Folders that somebody shares (mail organisation spec 4 and 9)


@pytest.mark.parametrize(
    ("rights", "may"), [("lrwstipekxa", True), ("lr", False), ("li", False), ("lrws", False)]
)
def test_rights_in_a_shared_folder(
    rights: str,
    may: bool,
    session: ImapSession,
    bob: ImapSession,
    make_folder: MakeFolder,
) -> None:
    """Real MYRIGHTS of Dovecot: moving there needs both inserting and reading."""
    shared = make_folder(f"mcptest-shared-{secrets.token_hex(4)}")
    session._imap.start(30)
    session._client.setacl(shared, BOB, rights)
    name = f"Shared/{ALICE}/{shared}"
    own = f"mcptest-{secrets.token_hex(4)}"
    bob._imap.start(30)
    bob._client.create_folder(own)
    try:
        answer = bob._client._command_and_check("myrights", bob._client._normalise_folder(name))
        print(f"\n[measured] MYRIGHTS with {rights}: {answer}")
        append(bob, own, simple("to share"))
        mid = bob.search(SearchQuery(folder=own), None, 50).messages[0].id
        with pytest.raises(SharedFolder):
            bob.move([mid], name)  # never without the right of the connection
        if may:
            [done] = bob.move([mid], name, allow_shared=True)
            assert done.success and done.shared
            assert subjects(session, shared) == ["to share"]
        else:
            # Without "r", Dovecot may not offer the folder as a target at all.
            unread = "r" not in rights
            refusals = (SharedFolder, NotFound) if unread else (SharedFolder,)
            text = "folder_right_missing" + ("|does not exist" if unread else "")
            with pytest.raises(refusals, match=text) as refused:
                bob.move([mid], name, allow_shared=True)
            print(f"\n[measured] refusal with {rights}: {refused.value}")
            assert subjects(bob, own) == ["to share"] and subjects(session, shared) == []
    finally:
        bob._imap.start(30)
        if bob._imap.state == "SELECTED":
            bob._client.unselect_folder()
        bob._client.delete_folder(own)


def test_who_can_read_a_folder(session: ImapSession, make_folder: MakeFolder) -> None:
    """A measurement for the spec: what Dovecot tells the owner about a folder that is shared.
    The add-on does not ask this yet."""
    folder = make_folder(f"mcptest-shared-{secrets.token_hex(4)}")
    session._imap.start(30)
    before = session._client.getacl(folder)
    session._client.setacl(folder, BOB, "lr")
    after = session._client.getacl(folder)
    print(f"\n[measured] GETACL before {before}, after {after}")
    assert BOB not in str(before) and BOB in str(after)
