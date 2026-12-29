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
