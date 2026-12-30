"""The tools that organise mail, over HTTP with the SDK's client."""

import asyncio
import threading
from email import message_from_bytes, policy
from pathlib import Path
from typing import Any

import pytest
from mcp_site import (
    MODES,
    McpSite,
    data,
    error,
    issue_tokens,
    make_settings,
    message,
    stopped_during_a_call,
    structured,
    summary,
    wait_until,
)
from oauth_server import MAILBOX, events

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.mail import errors, ids
from mailcow_mcp.mail.ids import MessageId
from mailcow_mcp.mail.imap import FolderChange, ItemResult, Original
from mailcow_mcp.tools.selections import MAX_PER_HOUR, TTL, UNDO_TTL, Selection

A, B = MessageId("INBOX", 7, 1), MessageId("INBOX", 7, 2)
IDS = [ids.encode(A), ids.encode(B)]


@pytest.fixture
def token(mcp: McpSite) -> str:
    return mcp.token(Permission.ORGANISE)


def last(capsys: pytest.CaptureFixture[str]) -> tuple[Any, ...]:
    event = [event for event in events(capsys) if event["event"] == "tool_call"][-1]
    return event["tool"], event["count"], event["outcome"]


@pytest.mark.parametrize("mode", MODES)
def test_set_flags(mode: str, mcp: McpSite, token: str, capsys: Any) -> None:
    result = data(mcp.call(token, "set_flags", {"ids": IDS, "read": True}, mode))
    assert mcp.mailbox.called("set_flags") == [(([A, B],), {"read": True, "flagged": None})]
    assert result["results"] == [{"id": IDS[0], "status": "done"}, {"id": IDS[1], "status": "done"}]
    assert last(capsys) == ("set_flags", 2, "ok")


@pytest.mark.parametrize("mode", MODES)
def test_move(mode: str, mcp: McpSite, token: str) -> None:
    result = data(mcp.call(token, "move_messages", {"ids": IDS, "folder": "Archive"}, mode))
    assert mcp.mailbox.called("move") == [(([A, B], "Archive"), {"allow_shared": False})]
    moved = ids.encode(MessageId("Archive", 9, 1))
    assert result["results"][0] == {"id": IDS[0], "status": "done", "new_id": moved}


def test_move_with_the_shared_right(mcp: McpSite) -> None:
    grant = Grant(Permission.ORGANISE, shared=True)
    issued = asyncio.run(issue_tokens(mcp.provider, Permission.ORGANISE, grant=grant))
    data(mcp.call(issued["access_token"], "move_messages", {"ids": IDS, "folder": "Shared/x"}))
    assert mcp.mailbox.called("move") == [(([A, B], "Shared/x"), {"allow_shared": True})]


def shared_move(*successes: bool | None) -> Any:
    def move(_: Any, given: list[MessageId], target: str, **__: Any) -> list[ItemResult]:
        return [
            ItemResult(mid, success, None if success else "why", shared=True)
            for mid, success in zip(given, successes, strict=True)
        ]

    return move


@pytest.mark.parametrize("successes", [(True, False), (None, False)])
def test_the_answer_names_the_shared_folder_and_warns(
    mcp: McpSite, successes: tuple[bool | None, ...]
) -> None:
    grant = Grant(Permission.ORGANISE, shared=True)
    issued = asyncio.run(issue_tokens(mcp.provider, Permission.ORGANISE, grant=grant))
    mcp.mailbox.answers["move"] = shared_move(*successes)
    arguments = {"ids": IDS, "folder": "Shared/bob@example.org/Box"}
    result = data(mcp.call(issued["access_token"], "move_messages", arguments))
    assert result["untrusted_shared_folder"] == "Shared/bob@example.org/Box"
    assert any("Others may now be able to read" in note for note in result["notes"])


def test_no_warning_if_nothing_reached_the_shared_folder(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["move"] = shared_move(False, False)
    result = data(mcp.call(token, "move_messages", {"ids": IDS, "folder": "Shared/x"}))
    assert "untrusted_shared_folder" not in result
    assert not any("read" in note for note in result["notes"])


def test_no_warning_for_an_own_folder(mcp: McpSite, token: str) -> None:
    result = data(mcp.call(token, "move_messages", {"ids": IDS, "folder": "Archive"}))
    assert "untrusted_shared_folder" not in result and result["notes"] == []


@pytest.mark.parametrize("shared", [True, False])
def test_a_selection_refused_for_a_shared_folder_points_to_ids(mcp: McpSite, shared: bool) -> None:
    grant = Grant(Permission.ORGANISE, shared=shared)
    issued = asyncio.run(issue_tokens(mcp.provider, Permission.ORGANISE, grant=grant))
    token = issued["access_token"]
    mcp.mailbox.answers["move"] = errors.SharedFolder("generic")
    name = selected(mcp, token, 2)
    text = error(mcp.call(token, "move_messages", moved(name, 2, folder="Shared/x")))
    if shared:
        assert "by ids" in text and "at most 50" in text and "Nothing was changed" in text
    else:
        assert text == "generic"
    free(mcp, token)


def test_trash_with_different_results(mcp: McpSite, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["trash"] = [ItemResult(A, False, "why"), ItemResult(B, None, "unclear")]
    result = data(mcp.call(token, "trash_messages", {"ids": IDS}))
    assert result["results"] == [
        {"id": IDS[0], "status": "failed", "error": "why"},
        {"id": IDS[1], "status": "unknown", "error": "unclear"},
    ]
    assert any("unknown" in note for note in result["notes"])
    assert last(capsys) == ("trash_messages", 0, "partial")


def test_one_wrong_id_changes_nothing(mcp: McpSite, token: str) -> None:
    text = error(mcp.call(token, "trash_messages", {"ids": [IDS[0], "abc"]}))
    assert "Nothing was changed" in text and mcp.mailbox.logins == []


@pytest.mark.parametrize("mode", MODES)
def test_save_draft(mode: str, mcp: McpSite, token: str, capsys: Any) -> None:
    arguments = {"to": ["bob@x.example"], "cc": ["c@x.example"], "subject": "S", "text": "Grüße"}
    result = data(mcp.call(token, "save_draft", arguments, mode))
    ((role, raw), _) = mcp.mailbox.called("append")[0]
    draft = message_from_bytes(raw, policy=policy.default)
    assert role == "drafts" and draft["from"] == MAILBOX and draft["to"] == "bob@x.example"
    assert draft["subject"] == "S" and draft.get_content().strip() == "Grüße"
    assert any("Bcc" in note for note in result["notes"])
    assert last(capsys) == ("save_draft", 1, "ok")


def test_reply_draft_without_recipients(mcp: McpSite, token: str) -> None:
    data(mcp.call(token, "save_draft", {"text": "Yes", "reply_to_id": IDS[0]}))
    assert mcp.mailbox.called("original") == [((A,), {"attachments": False})]
    draft = message_from_bytes(mcp.mailbox.called("append")[0][0][1], policy=policy.default)
    assert draft["subject"] == "Re: Größe" and draft["in-reply-to"] == "<1@sender.example>"
    assert "> Hello" in draft.get_content()


def test_draft_that_cannot_be_saved(mcp: McpSite, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["append"] = errors.OverQuota()
    assert error(mcp.call(token, "save_draft", {"text": "x"})) == errors.OverQuota.default
    assert last(capsys) == ("save_draft", 0, "over_quota")


def test_unexpected_error_during_a_change(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["trash"] = RuntimeError("secret")
    assert "not known" in error(mcp.call(token, "trash_messages", {"ids": IDS}))


def test_change_goes_on_after_the_client_left(mcp: McpSite, token: str, capsys: Any) -> None:
    gate = threading.Event()

    def trash(session: Any, found: list[MessageId]) -> list[ItemResult]:
        assert gate.wait(10)
        assert not session.interrupted.is_set()
        return [ItemResult(each, True) for each in found]

    mcp.mailbox.answers["trash"] = trash

    async def leave() -> None:
        async with mcp.http() as http:
            body = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "trash_messages", "arguments": {"ids": IDS}},
            }
            headers = {
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
                "MCP-Protocol-Version": "2025-11-25",
            }
            request = asyncio.create_task(http.post("/mcp", json=body, headers=headers))
            while not mcp.mailbox.calls:
                await asyncio.sleep(0.01)
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
            await asyncio.sleep(0.2)  # the server notices

    asyncio.run(leave())
    assert len(mcp.services.unfinished.tasks) == 1
    gate.set()
    wait_until(lambda: not mcp.services.unfinished.tasks)
    assert last(capsys) == ("trash_messages", 2, "ok")


def test_original_quoted_from_a_long_message(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["original"] = Original(
        message(summary=summary(id=A), body="long", next_offset=5)
    )
    data(mcp.call(token, "save_draft", {"text": "x", "reply_to_id": IDS[0]}))
    assert b"shortened" in mcp.mailbox.called("append")[0][0][1]


@pytest.mark.parametrize("in_time", [True, False])
def test_stopped_during_a_change(
    in_time: bool, tmp_path: Path, mailbox: Any, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 20 if in_time else 0.3)
    gate = threading.Event()

    def trash(session: Any, found: list[MessageId]) -> list[ItemResult]:
        while not gate.wait(0.01):
            if session.interrupted.is_set():
                raise errors.TemporaryFailure
        return [ItemResult(each, True) for each in found]

    mailbox.answers["trash"] = trash
    site = McpSite(make_settings(tmp_path), mailbox)
    begun = lambda: mailbox.called("trash")  # noqa: E731
    with stopped_during_a_call(site, "trash_messages", {"ids": IDS}, begun) as answers:
        if in_time:
            wait_until(lambda: site.services.stopping.begun)
            gate.set()
    items = structured(answers)["structuredContent"]["results"]
    assert [item["status"] for item in items] == ["done" if in_time else "unknown"] * 2
    assert last(capsys) == ("trash_messages", *((2, "ok") if in_time else (0, "uncertain")))


def test_time_runs_out_during_a_draft(
    tmp_path: Path, mailbox: Any, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)

    def append(session: Any, *_: Any) -> None:
        assert session.interrupted.wait(10)
        raise errors.TemporaryFailure

    mailbox.answers["append"] = append
    site = McpSite(make_settings(tmp_path), mailbox)
    begun = lambda: mailbox.called("append")  # noqa: E731
    with stopped_during_a_call(site, "save_draft", {"text": "x"}, begun) as answers:
        pass
    assert structured(answers)["structuredContent"]["status"] == "uncertain"
    assert last(capsys) == ("save_draft", 0, "uncertain")


# --- folders


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("tool", "arguments", "call", "name"),
    [
        ("create_folder", {"folder": "a/Größe"}, ("create_folder", ("a/Größe",)), "a/Größe"),
        (
            "rename_folder",
            {"folder": "a", "new_name": "b"},
            ("rename_folder", ("a", "b")),
            "b",
        ),
        ("delete_folder", {"folder": "a"}, ("trash_folder", ("a",)), "Trash/a"),
        ("subscribe_folder", {"folder": "a"}, ("subscribe_folder", ("a", True)), "a"),
        ("unsubscribe_folder", {"folder": "a"}, ("subscribe_folder", ("a", False)), "a"),
    ],
)
def test_folder_tools(
    tool: str,
    arguments: dict[str, str],
    call: tuple[str, tuple[Any, ...]],
    name: str,
    mode: str,
    mcp: McpSite,
    token: str,
    capsys: Any,
) -> None:
    result = data(mcp.call(token, tool, arguments, mode))
    assert mcp.mailbox.called(call[0]) == [(call[1], {})]
    assert (result["status"], result["untrusted_name"]) == ("done", name)
    assert last(capsys) == (tool, 1, "ok")


def test_deleted_folder_can_be_brought_back(mcp: McpSite, token: str) -> None:
    result = data(mcp.call(token, "delete_folder", {"folder": "a"}))
    assert any("Nothing was deleted" in note for note in result["notes"])
    assert any("IDs" in note for note in result["notes"])


def test_folder_change_with_incomplete_subscriptions(mcp: McpSite, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["rename_folder"] = FolderChange("b", False)
    result = data(mcp.call(token, "rename_folder", {"folder": "a", "new_name": "b"}))
    assert result["status"] == "done"
    assert any("unsubscribe_folder" in note for note in result["notes"])
    assert last(capsys) == ("rename_folder", 1, "partial")


@pytest.mark.parametrize(
    "tool", ["create_folder", "rename_folder", "delete_folder", "subscribe_folder"]
)
def test_unknown_result_of_a_folder_change(
    tool: str, mcp: McpSite, token: str, capsys: Any
) -> None:
    method = "trash_folder" if tool == "delete_folder" else tool
    mcp.mailbox.answers[method] = errors.Uncertain()
    arguments = {"folder": "a"} | ({"new_name": "b"} if tool == "rename_folder" else {})
    result = data(mcp.call(token, tool, arguments))
    assert result["status"] == "uncertain" and "untrusted_name" not in result
    assert any("list_folders" in note for note in result["notes"])
    assert last(capsys) == (tool, 0, "uncertain")


def test_refused_folder_change(mcp: McpSite, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["trash_folder"] = errors.SharedFolder("text")
    assert error(mcp.call(token, "delete_folder", {"folder": "Shared/x"})) == "text"
    assert last(capsys) == ("delete_folder", 0, "shared_folder_refused")


@pytest.mark.parametrize("tool", ["move_messages", "trash_messages"])
def test_refused_move(tool: str, mcp: McpSite, token: str, capsys: Any) -> None:
    method = tool.partition("_")[0]
    mcp.mailbox.answers[method] = errors.SharedFolder("text")
    more = {"folder": "Archive"} if method == "move" else {}
    assert error(mcp.call(token, tool, {"ids": IDS} | more)) == "text"
    assert last(capsys) == (tool, 0, "shared_folder_refused")


def test_stopped_during_a_folder_change(
    tmp_path: Path, mailbox: Any, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)

    def rename(session: Any, *_: Any) -> None:
        assert session.interrupted.wait(10)
        raise errors.TemporaryFailure

    mailbox.answers["rename_folder"] = rename
    site = McpSite(make_settings(tmp_path), mailbox)
    begun = lambda: mailbox.called("rename_folder")  # noqa: E731
    arguments = {"folder": "a", "new_name": "b"}
    with stopped_during_a_call(site, "rename_folder", arguments, begun) as answers:
        pass
    assert structured(answers)["structuredContent"]["status"] == "uncertain"
    assert last(capsys) == ("rename_folder", 0, "uncertain")


# --- With a selection


def mids(count: int, folder: str = "INBOX", validity: int = 7) -> tuple[MessageId, ...]:
    return tuple(MessageId(folder, validity, uid) for uid in range(1, count + 1))


def selected(site: McpSite, token: str, count: int, folder: str = "INBOX") -> str:
    store = site.services.mailboxes.selections
    return store.keep(site.connection(token), folder, mids(count, folder), lifetime=TTL)


def kept(site: McpSite, token: str, name: str) -> Selection:
    found = site.services.mailboxes.selections.get(site.connection(token), name)
    assert found is not None
    return found


def moved(name: str, count: int, **changes: Any) -> dict[str, Any]:
    values = {"selection": name, "source": "INBOX", "folder": "Archive", "expected": count}
    return values | changes


def free(site: McpSite, token: str, most: int = MAX_PER_HOUR) -> None:
    """No call holds the mailbox, and most more messages may still be changed."""
    store, connection = site.services.mailboxes.selections, site.connection(token)
    store.reserve(connection, MAILBOX, most)
    store.release(connection, MAILBOX, 0)
    with pytest.raises(errors.TooMany):
        store.reserve(connection, MAILBOX, most + 1)


def test_a_selection_is_moved_and_can_be_moved_back(mcp: McpSite, token: str, capsys: Any) -> None:
    name = selected(mcp, token, 812)
    result = data(mcp.call(token, "move_messages", moved(name, 812)))
    ((given, target), kwargs) = mcp.mailbox.called("move")[0]
    assert given == list(mids(812)) and target == "Archive"
    assert kwargs["allow_shared"] is False and callable(kwargs["progress"])
    assert result["results"] == []
    assert (result["changed"], result["not_changed"], result["unknown"]) == (812, 0, 0)
    assert "rest" not in result
    assert (result["undo_count"], result["untrusted_undo_folder"]) == (812, "Archive")
    assert last(capsys) == ("move_messages", 812, "ok")
    free(mcp, token, MAX_PER_HOUR - 812)

    undo = kept(mcp, token, result["undo"])
    assert (undo.folder, undo.uidvalidity, undo.lifetime) == ("Archive", 9, UNDO_TTL)
    assert undo.mids == mids(812, "Archive", 9)
    back = moved(result["undo"], 812, source="Archive", folder="INBOX")
    assert data(mcp.call(token, "move_messages", back))["changed"] == 812
    assert mcp.mailbox.called("move")[1][0] == (list(mids(812, "Archive", 9)), "INBOX")


def test_the_shared_right_does_not_apply_to_a_selection(mcp: McpSite) -> None:
    grant = Grant(Permission.ORGANISE, shared=True)
    issued = asyncio.run(issue_tokens(mcp.provider, Permission.ORGANISE, grant=grant))
    token = issued["access_token"]
    name = selected(mcp, token, 2)
    data(mcp.call(token, "move_messages", moved(name, 2)))
    assert mcp.mailbox.called("move")[0][1]["allow_shared"] is False


def test_a_selection_goes_to_the_trash(mcp: McpSite, token: str) -> None:
    name = selected(mcp, token, 3, "inbox")
    arguments = {"selection": name, "folder": "INBOX", "expected": 3}
    result = data(mcp.call(token, "trash_messages", arguments))
    assert (result["changed"], result["untrusted_undo_folder"]) == (3, "Trash")


@pytest.mark.parametrize(
    "changes",
    [{"expected": 2}, {"expected": 4}, {"source": "Archive"}, {"selection": "gone"}],
)
def test_a_selection_that_does_not_match(
    mcp: McpSite, token: str, changes: dict[str, Any], capsys: Any
) -> None:
    name = selected(mcp, token, 3)
    text = error(mcp.call(token, "move_messages", moved(name, 3, **changes)))
    assert "selection_stale" in text and "Nothing was changed" in text
    assert mcp.mailbox.logins == [] and mcp.mailbox.calls == []
    assert last(capsys) == ("move_messages", 0, "invalid_input")
    free(mcp, token)


def test_a_selection_of_another_connection(mcp: McpSite, token: str) -> None:
    name = selected(mcp, token, 3)
    other = mcp.token(Permission.ORGANISE)
    assert "selection_stale" in error(mcp.call(other, "move_messages", moved(name, 3)))
    assert mcp.mailbox.calls == []


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("trash_messages", {}),
        ("trash_messages", {"ids": IDS, "selection": "x", "folder": "INBOX", "expected": 2}),
        ("trash_messages", {"ids": IDS, "expected": 2}),
        ("trash_messages", {"selection": "x", "folder": "INBOX"}),
        ("trash_messages", {"selection": "x", "expected": 2}),
        ("move_messages", {"ids": IDS, "folder": "Archive", "source": "INBOX"}),
        ("move_messages", {"selection": "x", "folder": "Archive", "expected": 2}),
        ("set_flags", {"read": True}),
    ],
)
def test_ids_or_a_selection(mcp: McpSite, token: str, tool: str, arguments: dict[str, Any]) -> None:
    assert "Nothing was changed" in error(mcp.call(token, tool, arguments))
    assert mcp.mailbox.calls == []


def test_more_than_50_need_a_selection(mcp: McpSite, token: str) -> None:
    given = [ids.encode(mid) for mid in mids(51)]
    assert "'ids'" in error(mcp.call(token, "trash_messages", {"ids": given}))


def broken(given: list[MessageId], target: str) -> list[ItemResult]:
    """200 done, the connection ends during the second block, the rest is not started."""
    done = [ItemResult(i, True, None, MessageId(target, 9, i.uid)) for i in given[:200]]
    between = [ItemResult(i, None, "?", broke=True) for i in given[200:400]]
    return done + between + [ItemResult(i, None, "?", untouched=True) for i in given[400:]]


def look_up(_: Any, given: list[MessageId]) -> dict[MessageId, frozenset[bytes] | None]:
    """The first 150 of the block are gone from the source."""
    return {mid: None if mid.uid <= 350 else frozenset() for mid in given}


def test_after_a_break_the_rest_is_a_selection(mcp: McpSite, token: str, capsys: Any) -> None:
    mcp.mailbox.answers["move"] = lambda _, given, target, **__: broken(given, target)
    mcp.mailbox.answers["look_up"] = look_up
    name = selected(mcp, token, 812)
    result = data(mcp.call(token, "move_messages", moved(name, 812)))
    assert mcp.mailbox.called("look_up") == [((list(mids(812)[200:400]),), {})]
    assert (result["changed"], result["not_changed"], result["unknown"]) == (350, 462, 0)
    rest = kept(mcp, token, result["rest"])
    assert (rest.folder, rest.uidvalidity, rest.lifetime) == ("INBOX", 7, UNDO_TTL)
    assert rest.mids == mids(812)[350:] and result["rest_count"] == 462
    # The new IDs of those that were found to be gone are not known.
    assert result["undo_count"] == 200
    assert any("150" in note and "undo" in note for note in result["notes"])
    assert last(capsys) == ("move_messages", 350, "partial")
    free(mcp, token, MAX_PER_HOUR - 350)


def test_a_block_that_cannot_be_looked_up_is_unknown(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["move"] = lambda _, given, target, **__: broken(given, target)
    mcp.mailbox.answers["look_up"] = errors.TemporaryFailure()
    name = selected(mcp, token, 812)
    result = data(mcp.call(token, "move_messages", moved(name, 812)))
    assert (result["changed"], result["not_changed"], result["unknown"]) == (200, 412, 200)
    assert kept(mcp, token, result["rest"]).mids == mids(812)[400:]
    free(mcp, token, MAX_PER_HOUR - 400)  # what is unknown counts


def test_stopped_during_a_change_of_a_selection(
    tmp_path: Path, mailbox: Any, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)
    begun = threading.Event()

    def trash(session: Any, given: list[MessageId], progress: Any) -> list[ItemResult]:
        progress([ItemResult(i, True, None, MessageId("Trash", 9, i.uid)) for i in given[:200]])
        begun.set()
        assert session.interrupted.wait(10)
        raise errors.TemporaryFailure

    mailbox.answers["trash"] = trash
    site = McpSite(make_settings(tmp_path), mailbox)
    token = site.token(Permission.ORGANISE)
    arguments = {"selection": selected(site, token, 300), "folder": "INBOX", "expected": 300}
    stop = stopped_during_a_call(site, "trash_messages", arguments, begun.is_set, token=token)
    with stop as answers:
        pass
    result = structured(answers)["structuredContent"]
    assert (result["changed"], result["unknown"]) == (200, 100)
    assert last(capsys) == ("trash_messages", 200, "uncertain")


def test_undo_of_marks_takes_only_what_was_changed(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["set_flags"] = lambda _, given, **__: [
        ItemResult(i, True, differed=i.uid % 2) for i in given
    ]
    name = selected(mcp, token, 6)
    arguments = {"selection": name, "folder": "INBOX", "expected": 6, "read": True}
    result = data(mcp.call(token, "set_flags", arguments))
    assert (result["changed"], result["undo_count"]) == (6, 3)
    unread = mids(6)[::2]
    assert kept(mcp, token, result["undo"]).mids == unread
    back = {"selection": result["undo"], "folder": "INBOX", "expected": 3, "read": False}
    data(mcp.call(token, "set_flags", back))
    assert mcp.mailbox.called("set_flags")[1][0] == (list(unread),)


def test_undo_of_two_marks_leaves_out_what_was_partly_changed(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["set_flags"] = lambda _, given, **__: [
        ItemResult(i, True, differed=i.uid - 1) for i in given
    ]
    name = selected(mcp, token, 3)
    arguments = {"selection": name, "folder": "INBOX", "expected": 3}
    result = data(mcp.call(token, "set_flags", arguments | {"read": True, "flagged": True}))
    assert kept(mcp, token, result["undo"]).mids == mids(3)[2:]
    assert any("one of the two" in note for note in result["notes"])


def test_failures_are_counted_with_their_reason(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["trash"] = lambda _, given, **__: [
        ItemResult(i, False, "why") for i in given
    ]
    arguments = {"selection": selected(mcp, token, 3), "folder": "INBOX", "expected": 3}
    result = data(mcp.call(token, "trash_messages", arguments))
    assert (result["changed"], result["not_changed"]) == (0, 3)
    assert "3 not changed: why" in result["notes"]
    assert "undo" not in result and "rest" not in result
    free(mcp, token)


def test_a_refused_call_does_not_use_the_quota(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["move"] = errors.InvalidInput("too_many_for_junk")
    name = selected(mcp, token, 101)
    assert "too_many_for_junk" in error(mcp.call(token, "move_messages", moved(name, 101)))
    free(mcp, token)


def test_the_hourly_quota(mcp: McpSite, token: str, capsys: Any) -> None:
    store, connection = mcp.services.mailboxes.selections, mcp.connection(token)
    store.reserve(connection, MAILBOX, MAX_PER_HOUR - 2)
    store.release(connection, MAILBOX)
    name = selected(mcp, token, 3)
    assert "within an hour" in error(mcp.call(token, "move_messages", moved(name, 3)))
    assert mcp.mailbox.calls == []
    assert last(capsys) == ("move_messages", 0, "too_many_this_hour")
    data(mcp.call(token, "move_messages", {"ids": IDS, "folder": "Archive"}))  # ids do not count


def test_one_selection_at_a_time(mcp: McpSite, token: str, capsys: Any) -> None:
    store, connection = mcp.services.mailboxes.selections, mcp.connection(token)
    name = selected(mcp, token, 3)
    store.reserve(connection, MAILBOX, 1)
    assert error(mcp.call(token, "move_messages", moved(name, 3))) == errors.Busy.default
    assert mcp.mailbox.calls == []
    assert last(capsys) == ("move_messages", 0, "busy")


# --- Labels


@pytest.mark.parametrize("mode", MODES)
def test_set_labels(mode: str, mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["set_labels"] = [ItemResult(A, True), ItemResult(B, True)]
    result = data(mcp.call(token, "set_labels", {"ids": IDS, "add": ["work"]}, mode))
    assert mcp.mailbox.called("set_labels") == [(([A, B],), {"add": ["work"], "remove": []})]
    assert [item["status"] for item in result["results"]] == ["done", "done"]


def test_labels_of_a_selection_and_the_way_back(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["set_labels"] = lambda _, given, **__: [
        ItemResult(i, True, differed=i.uid % 2) for i in given
    ]
    name = selected(mcp, token, 6)
    arguments = {"selection": name, "folder": "INBOX", "expected": 6, "add": ["work"]}
    result = data(mcp.call(token, "set_labels", arguments))
    assert (result["changed"], result["undo_count"]) == (6, 3)
    assert kept(mcp, token, result["undo"]).mids == mids(6)[::2]
    assert any("set_labels" in note for note in result["notes"])
    free(mcp, token, MAX_PER_HOUR - 6)


def test_a_break_during_labelling(mcp: McpSite, token: str) -> None:
    def change(_: Any, given: list[MessageId], **__: Any) -> list[ItemResult]:
        return [ItemResult(i, None, "?", broke=True) for i in given]

    mcp.mailbox.answers["set_labels"] = change
    mcp.mailbox.answers["look_up"] = lambda _, given: {
        mid: frozenset({b"$label2"}) if mid.uid == 1 else frozenset() for mid in given
    }
    name = selected(mcp, token, 3)
    arguments = {"selection": name, "folder": "INBOX", "expected": 3, "add": ["work"]}
    result = data(mcp.call(token, "set_labels", arguments))
    assert (result["changed"], result["not_changed"], result["rest_count"]) == (1, 2, 2)


def test_a_refused_label_uses_no_quota(mcp: McpSite, token: str) -> None:
    mcp.mailbox.answers["set_labels"] = errors.InvalidInput("label_unknown: no")
    name = selected(mcp, token, 3)
    arguments = {"selection": name, "folder": "INBOX", "expected": 3, "add": ["x"]}
    assert "label_unknown" in error(mcp.call(token, "set_labels", arguments))
    free(mcp, token)


def test_set_labels_needs_a_label_and_organise(mcp: McpSite, token: str) -> None:
    assert "Nothing was changed" in error(mcp.call(token, "set_labels", {"ids": IDS}))
    reader = mcp.token(Permission.READ)
    assert "Organise" in error(mcp.call(reader, "set_labels", {"ids": IDS, "add": ["work"]}))
    assert mcp.mailbox.calls == []


@pytest.mark.parametrize("shared", [True, False])
def test_stopped_during_a_move_with_the_shared_right(
    shared: bool, tmp_path: Path, mailbox: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It is not known yet whether the target is shared, so the warning says "if"."""
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)

    def move(session: Any, found: list[MessageId], target: str, **_: Any) -> list[ItemResult]:
        session.interrupted.wait(30)
        raise errors.TemporaryFailure

    mailbox.answers["move"] = move
    site = McpSite(make_settings(tmp_path), mailbox)
    grant = Grant(Permission.ORGANISE, shared=shared)
    issued = asyncio.run(issue_tokens(site.provider, Permission.ORGANISE, grant=grant))
    begun = lambda: mailbox.called("move")  # noqa: E731
    arguments = {"ids": IDS, "folder": "Shared/x"}
    with stopped_during_a_call(
        site, "move_messages", arguments, begun, token=issued["access_token"]
    ) as answers:
        pass
    notes = structured(answers)["structuredContent"]["notes"]
    assert any("other people share" in note for note in notes) is shared
