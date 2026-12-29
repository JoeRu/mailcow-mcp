"""The tools for mail filters, over HTTP with the SDK's client."""

import asyncio
import json
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sieve_server
from anyio import CapacityLimiter
from mcp_site import (
    MODES,
    McpSite,
    Scripts,
    data,
    error,
    issue_tokens,
    make_settings,
    stopped_during_a_call,
    structured,
    unread,
    wait_until,
)
from oauth_server import MAILBOX, PASSWORD, events

from mailcow_mcp.config import Grant, Permission
from mailcow_mcp.mail import errors
from mailcow_mcp.mail import sieve as mail_sieve
from mailcow_mcp.mail.sieve_rules import MAX_SCRIPT
from mailcow_mcp.tools import access, filters

FILE = 'require "fileinto"; fileinto "Invoices";'
OTHER = 'require "fileinto"; if header :is "subject" "x" { fileinto "Trash"; }'
REPLY = 'require "vacation"; vacation :days 7 "secretreply";'
FORWARD = 'keep; redirect "secret@evil.example";'
LISTED = ("a@b.example", "c@d.example")
TO_A = 'if header :contains "subject" "x" { redirect "a@b.example"; }'
COPY_TO_C = 'keep; redirect "c@d.example";'
DELETE = 'if header :contains "subject" "x" { discard; }'
CHANGES: dict[str, dict[str, Any]] = {
    "put_sieve_script": {"name": "work", "script": OTHER, "replace": True},
    # sogo is the active script in the fixture, so a plain activate would ask for a decision.
    "activate_sieve_script": {"name": "work", "sogo_rules": "switch_off"},
    "delete_sieve_script": {"name": "work"},
    "rename_sieve_script": {"name": "work", "new_name": "new"},
}
COMMANDS = {
    "put_sieve_script": "put",
    "activate_sieve_script": "activate",
    "delete_sieve_script": "delete",
    "rename_sieve_script": "rename",
}
READS: dict[str, dict[str, Any]] = {
    "list_sieve_scripts": {},
    "get_sieve_script": {"name": "work"},
    "check_sieve_script": {"script": FILE},
    "get_sieve_capabilities": {},
}
SOGO = ["sogo", "SOGO", "Sogo", "sOgO", "\u017fogo"]


@pytest.fixture
def token(mcp: McpSite) -> str:
    return mcp.token(Permission.READ, filters=True)


@pytest.fixture
def sieve(mailbox: Any) -> Scripts:
    server: Scripts = mailbox.sieve
    server.stored = {"sogo": FORWARD, "work": FILE}
    server.active = "sogo"
    return server


def last(capsys: pytest.CaptureFixture[str]) -> tuple[Any, ...]:
    event = [event for event in events(capsys) if event["event"] == "tool_call"][-1]
    return event["tool"], event["count"], event["outcome"]


def noted(result: dict[str, Any], *words: str) -> bool:
    return any(all(word in note for word in words) for note in result["notes"])


def raising(failure: Exception) -> Callable[[Any], None]:
    def fail(_: object) -> None:
        raise failure

    return fail


# --- each tool


@pytest.mark.parametrize("mode", MODES)
def test_list(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    result = data(mcp.call(token, "list_sieve_scripts", {}, mode))
    assert result["scripts"] == [
        {"untrusted_name": "sogo", "active": True, "managed_by_sogo": True},
        {"untrusted_name": "work", "active": False, "managed_by_sogo": False},
    ]
    assert noted(result, "untrusted_") and not noted(result, "100")
    assert sieve.logins == [(MAILBOX, PASSWORD)] and sieve.sessions[0].closed
    assert last(capsys) == ("list_sieve_scripts", 2, "ok")


def test_list_that_is_cut(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.stored = {f"s{number}": FILE for number in range(101)}
    sieve.active = "s100"
    result = data(mcp.call(token, "list_sieve_scripts"))
    assert len(result["scripts"]) == 100 and noted(result, "100", "more")
    assert result["scripts"][-1]["active"]


@pytest.mark.parametrize("name", ["n" * 5000, "n" * 129, "ü" * 101, "a\x07b", "a/b"])
@pytest.mark.parametrize("tool", ["get_sieve_script", *CHANGES])
def test_listed_name_that_cannot_be_used(
    tool: str, name: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.stored[name] = FILE
    listed = data(mcp.call(token, "list_sieve_scripts"))["scripts"][-1]["untrusted_name"]
    assert listed.startswith(name[:128]) and len(listed) < 200
    text = error(mcp.call(token, tool, CHANGES.get(tool, {}) | {"name": listed}))
    limit = "200 bytes" if name[0] == "ü" else "128 characters"
    assert limit in text and listed not in text
    assert last(capsys) == (tool, 0, "invalid_input") and sieve.changes == []


@pytest.mark.parametrize("mode", MODES)
def test_get(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    result = data(mcp.call(token, "get_sieve_script", {"name": "sogo"}, mode))
    assert (result["untrusted_name"], result["untrusted_script"]) == ("sogo", FORWARD)
    assert result["active"] is True and noted(result, "untrusted_")
    assert last(capsys) == ("get_sieve_script", 1, "ok")
    assert data(mcp.call(token, "get_sieve_script", {"name": "work"}))["active"] is False


def test_get_of_a_missing_script(mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    text = error(mcp.call(token, "get_sieve_script", {"name": "secretname"}))
    assert "does not exist" in text and "secretname" not in text
    assert last(capsys) == ("get_sieve_script", 0, "not_found")


@pytest.mark.parametrize("mode", MODES)
def test_check(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    result = data(mcp.call(token, "check_sieve_script", {"script": FILE}, mode))
    assert result == {"valid": True, "notes": result["notes"]}
    assert [call[0] for call in sieve.calls] == ["check"]
    assert last(capsys) == ("check_sieve_script", 1, "ok")


def test_check_by_our_rules(mcp: McpSite, sieve: Scripts, token: str) -> None:
    result = data(mcp.call(token, "check_sieve_script", {"script": FORWARD}))
    assert not result["valid"] and '"redirect" is not allowed' in result["problem"]
    assert "untrusted_problem" not in result and sieve.logins == []


def test_check_by_the_server(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.problem = "line 1: " + "x" * 9000
    result = data(mcp.call(token, "check_sieve_script", {"script": FILE}))
    assert not result["valid"] and "problem" not in result
    assert result["untrusted_problem"].startswith("line 1: x")
    assert len(result["untrusted_problem"]) < 3000 and noted(result, "untrusted_")


@pytest.mark.parametrize("mode", MODES)
def test_capabilities(mode: str, mcp: McpSite, sieve: Scripts, token: str) -> None:
    result = data(mcp.call(token, "get_sieve_capabilities", {}, mode))
    # "variables" is offered but not allowed; "vacation" needs Send; "body" is not offered.
    assert result["extensions"] == ["date", "envelope", "fileinto", "imap4flags"]
    assert {"if", "require", "keep", "fileinto", "setflag"} <= set(result["commands"])
    assert {"header", "allof", "envelope", "currentdate", "hasflag"} <= set(result["tests"])
    assert "vacation" not in result["commands"]
    assert not {"body", "duplicate"} & set(result["tests"])
    assert {"redirect", "discard", "variables", ":create", "vacation"} <= set(result["not_allowed"])
    assert noted(result, "Send")


def test_capabilities_with_send(mcp: McpSite, sieve: Scripts) -> None:
    result = data(mcp.call(mcp.token(filters=True), "get_sieve_capabilities"))
    assert "vacation" in result["extensions"] and "vacation" in result["commands"]
    assert "vacation" not in result["not_allowed"] and noted(result, ":days")


@pytest.mark.parametrize("mode", MODES)
def test_put(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    script = FILE + "\r\n# Grüße\n"
    result = data(mcp.call(token, "put_sieve_script", {"name": "new", "script": script}, mode))
    assert (result["status"], result["active"]) == ("done", False)
    assert "untrusted_previous_script" not in result and noted(result, "activate_sieve_script")
    assert sieve.stored["new"] == script and sieve.active == "sogo"
    assert last(capsys) == ("put_sieve_script", 1, "ok")


@pytest.mark.parametrize("mode", MODES)
def test_activate(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    arguments = {"name": "work", "sogo_rules": "switch_off"}
    result = data(mcp.call(token, "activate_sieve_script", arguments, mode))
    assert (result["status"], result["untrusted_previous_name"]) == ("done", "sogo")
    assert result["stops"] == 1  # sogo's one forwarding rule is switched off
    assert noted(result, "SOGo", "forwarding", "vacation") and sieve.active == "work"
    assert last(capsys) == ("activate_sieve_script", 1, "ok")


@pytest.mark.parametrize("mode", MODES)
def test_delete(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    result = data(mcp.call(token, "delete_sieve_script", {"name": "work"}, mode))
    assert (result["status"], result["untrusted_previous_script"]) == ("done", FILE)
    assert "work" not in sieve.stored and noted(result, "untrusted_")
    assert last(capsys) == ("delete_sieve_script", 1, "ok")


@pytest.mark.parametrize("mode", MODES)
def test_rename(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    arguments = {"name": "work", "new_name": "Büro"}
    assert data(mcp.call(token, "rename_sieve_script", arguments, mode))["status"] == "done"
    assert sieve.stored == {"sogo": FORWARD, "Büro": FILE}
    assert last(capsys) == ("rename_sieve_script", 1, "ok")


@pytest.mark.parametrize("tool", [*READS, *CHANGES])
def test_needs_the_permission(tool: str, mcp: McpSite, sieve: Scripts, capsys: Any) -> None:
    text = error(mcp.call(mcp.token(), tool, (READS | CHANGES)[tool]))
    assert "'Manage filters'" in text and sieve.logins == mcp.mailbox.logins == []
    assert last(capsys) == (tool, 0, "permission_denied")


# --- what may be stored


@pytest.mark.parametrize(
    "script",
    [
        FORWARD,
        'require "fileinto"; fileinto "Missing";',
        'require "fileinto"; fileinto "Shared/bob";',
        REPLY,
        "#" * (MAX_SCRIPT + 1),
        "ü" * (MAX_SCRIPT // 2 + 1),
    ],
)
@pytest.mark.parametrize("replace", [False, True])
def test_forbidden_script_is_not_stored(
    replace: bool, script: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    # A non-matching sogo, so none of these scripts repeats a known rule and becomes exempt.
    sieve.stored["sogo"] = OTHER
    arguments = {"name": "work" if replace else "new", "script": script, "replace": replace}
    assert "secret" not in error(mcp.call(token, "put_sieve_script", arguments))
    assert last(capsys) == ("put_sieve_script", 0, "filter_refused")
    assert sieve.changes == []  # nothing was stored


@pytest.mark.parametrize(
    ("granted", "maximum", "allowed"),
    [
        (Permission.READ, "send", False),
        (Permission.ORGANISE, "send", False),
        (Permission.SEND, "send", True),
        (Permission.SEND, "organise", False),
    ],
)
def test_vacation_needs_send(
    granted: Permission, maximum: str, allowed: bool, tmp_path: Path, mailbox: Any, sieve: Scripts
) -> None:
    before = McpSite(make_settings(tmp_path), mailbox)
    token = before.token(granted, filters=True)
    sieve.stored |= {"away": REPLY}
    site = McpSite(make_settings(tmp_path, MCP_MAX_PERMISSION=maximum), mailbox)
    with site.serve():
        for tool, arguments in (
            ("put_sieve_script", {"name": "new", "script": REPLY}),
            ("put_sieve_script", {"name": "away", "script": FILE, "replace": True}),
            ("put_sieve_script", {"name": "away", "script": REPLY, "replace": True}),
            ("rename_sieve_script", {"name": "new", "new_name": "newer"}),
            ("activate_sieve_script", {"name": "away", "sogo_rules": "switch_off"}),
            ("delete_sieve_script", {"name": "newer"}),
        ):
            if not allowed:
                sieve.stored |= {"new": REPLY, "newer": REPLY}
                if arguments["name"] == "new" and "script" in arguments:
                    del sieve.stored["new"]
            answer = site.call(token, tool, arguments)
            assert bool(answer.is_error) is not allowed, (tool, answer.content)
            if not allowed:
                assert "Send" in error(answer) and "secretreply" not in error(answer)
        checked = data(site.call(token, "check_sieve_script", {"script": REPLY}))
        assert checked["valid"] is allowed
    before.store.close()
    assert bool(sieve.changes) is allowed


def test_existing_script_is_not_replaced(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    text = error(mcp.call(token, "put_sieve_script", {"name": "work", "script": OTHER}))
    assert "exists already" in text and "replace" in text and sieve.changes == []
    assert last(capsys) == ("put_sieve_script", 0, "script_exists")


def test_existing_script_is_found_beyond_the_listing(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored = {f"s{number}": FILE for number in range(120)}
    error(mcp.call(token, "put_sieve_script", {"name": "s110", "script": OTHER}))
    error(mcp.call(token, "rename_sieve_script", {"name": "s1", "new_name": "s110"}))
    assert sieve.changes == []


@pytest.mark.parametrize("active", [False, True])
def test_replaced_script_is_returned(
    active: bool, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.active = "work" if active else None
    result = data(mcp.call(token, "put_sieve_script", CHANGES["put_sieve_script"]))
    assert result["untrusted_previous_script"] == FILE and noted(result, "untrusted_")
    assert result["active"] is active and noted(result, "at once") is active
    assert sieve.stored["work"] == OTHER


def test_empty_script_that_was_replaced(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.stored["work"] = ""
    result = data(mcp.call(token, "put_sieve_script", CHANGES["put_sieve_script"]))
    assert result["untrusted_previous_script"] == ""


def test_old_script_may_name_a_folder_that_is_gone(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["work"] = gone = 'require "fileinto"; fileinto "Gone";'
    result = data(mcp.call(token, "put_sieve_script", CHANGES["put_sieve_script"]))
    assert result["untrusted_previous_script"] == gone


@pytest.mark.parametrize("tool", ["put_sieve_script", "delete_sieve_script", "rename_sieve_script"])
@pytest.mark.parametrize("old", [FORWARD, REPLY])
def test_script_with_forbidden_content_is_not_changed(
    old: str, tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.stored["sogo"] = OTHER  # non-matching, so the forbidden content is foreign
    sieve.stored["work"] = old
    text = error(mcp.call(token, tool, CHANGES[tool]))
    assert "webmail" in text and "Nothing was changed" in text and "secret" not in text
    assert sieve.changes == [] and last(capsys) == (tool, 0, "filter_refused")


@pytest.mark.parametrize("tool", CHANGES)
@pytest.mark.parametrize(
    "unreadable",
    [errors.TooLarge("x"), errors.MailError("not UTF-8"), errors.TemporaryFailure()],
)
def test_script_that_cannot_be_read_is_not_changed(
    unreadable: Exception, tool: str, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["work"] = unreadable
    error(mcp.call(token, tool, CHANGES[tool]))
    assert sieve.changes == []


@pytest.mark.parametrize("unreadable", [errors.TooLarge("x"), errors.MailError("not UTF-8")])
def test_unreadable_script_is_not_overwritten_by_its_name(
    unreadable: Exception, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["old"] = unreadable
    error(mcp.call(token, "put_sieve_script", {"name": "old", "script": FILE}))
    error(mcp.call(token, "rename_sieve_script", {"name": "work", "new_name": "old"}))
    assert sieve.changes == []


def test_script_that_the_server_refuses(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.problem = "secret words of the server"
    text = error(mcp.call(token, "put_sieve_script", {"name": "new", "script": FILE}))
    assert "server refused" in text and "nothing was stored" in text and "secret" not in text
    assert "check_sieve_script" in text and "new" not in sieve.stored
    assert last(capsys) == ("put_sieve_script", 0, "refused")


# --- activating, deleting, renaming


@pytest.mark.parametrize(
    "stored", [FORWARD, REPLY, 'require "fileinto"; fileinto "Gone";', errors.TooLarge("x")]
)
def test_script_is_checked_before_it_is_activated(
    stored: Any, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["work"] = stored
    sieve.stored["sogo"] = OTHER  # non-matching, so the forbidden script is not exempt
    arguments = {"name": "work", "sogo_rules": "switch_off"}
    assert "secret" not in error(mcp.call(token, "activate_sieve_script", arguments))
    assert sieve.active == "sogo" and sieve.changes == []


def test_text_is_read_in_the_session_that_activates_it(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    data(mcp.call(token, "activate_sieve_script", {"name": "work", "sogo_rules": "switch_off"}))
    assert len(sieve.sessions) == 1
    # sogo is read as well, to compare rules and for the identical-rule exemption.
    assert sieve.calls == [("scripts",), ("get", "work"), ("get", "sogo"), ("activate", "work")]


def test_the_description_names_the_order_with_spam() -> None:
    """fileinto keeps mailcow's own filter from putting spam into Junk."""
    [put] = [tool for tool in filters.TOOLS if tool.name == "put_sieve_script"]
    assert 'not header :contains "X-Spam-Flag" "YES"' in put.description


def test_existing_script_above_the_limit_for_headers(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    """It can be replaced by a smaller one, renamed and deleted."""
    names = ", ".join(['"To"'] * 101)
    old = f'if header [{names}] "x" {{ stop; }}\n'
    sieve.stored["old"] = old
    assert data(mcp.call(token, "get_sieve_script", {"name": "old"}))["untrusted_script"] == old
    checked = data(mcp.call(token, "check_sieve_script", {"script": old}))
    assert not checked["valid"] and "at most 100 headers" in checked["problem"]
    for tool, arguments in (
        ("activate_sieve_script", {"name": "old", "sogo_rules": "switch_off"}),
        ("put_sieve_script", {"name": "old", "script": old + "keep;", "replace": True}),
        ("put_sieve_script", {"name": "new", "script": old}),
    ):
        text = error(mcp.call(token, tool, arguments))
        assert "at most 100 headers" in text and text.endswith("Nothing was changed.")
    assert sieve.changes == []
    data(mcp.call(token, "rename_sieve_script", {"name": "old", "new_name": "older"}))
    replaced = {"name": "older", "script": FILE, "replace": True}
    assert data(mcp.call(token, "put_sieve_script", replaced))["untrusted_previous_script"] == old
    sieve.stored["old"] = old
    data(mcp.call(token, "delete_sieve_script", {"name": "old"}))
    assert "old" not in sieve.stored


def test_existing_script_with_what_is_not_allowed(mcp: McpSite, sieve: Scripts, token: str) -> None:
    """Another program has stored it. It can be read, and all else is up to the user."""
    old = 'require "regex";\nif header :regex "subject" "(a?){200}" { stop; }\n'
    sieve.stored["old"] = old
    read = data(mcp.call(token, "get_sieve_script", {"name": "old"}))
    assert read["untrusted_script"] == old
    for tool, arguments in (
        ("put_sieve_script", {"name": "old", "script": FILE, "replace": True}),
        ("delete_sieve_script", {"name": "old"}),
        ("rename_sieve_script", {"name": "old", "new_name": "new"}),
    ):
        text = error(mcp.call(token, tool, arguments))
        assert "do not match" in text and "Only the user can change it" in text
        assert "Line 2: a regular expression is too complex" in text
        assert text.endswith("Nothing was changed.")
    text = error(
        mcp.call(token, "activate_sieve_script", {"name": "old", "sogo_rules": "switch_off"})
    )
    assert "Line 2: a regular expression is too complex" in text
    assert sieve.changes == []


def test_sogo_is_activated_without_our_check(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.active = "work"
    result = data(mcp.call(token, "activate_sieve_script", {"name": "sogo"}))
    assert result["untrusted_previous_name"] == "work" and sieve.active == "sogo"
    assert not noted(result, "do not work")
    assert noted(result, "was not checked") and noted(result, "forwarding")
    # Not with any other script
    result = data(mcp.call(token, "activate_sieve_script", {"name": "work"}))
    assert not noted(result, "was not checked")


@pytest.mark.parametrize("name", SOGO[1:])
def test_other_spelling_of_sogo_is_checked(
    name: str, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored[name] = FORWARD
    sieve.stored["sogo"] = OTHER  # non-matching, so the differently-spelled script is not exempt
    arguments = {"name": name, "sogo_rules": "switch_off"}
    assert "redirect" in error(mcp.call(token, "activate_sieve_script", arguments))
    assert sieve.changes == []


@pytest.mark.parametrize("name", SOGO)
def test_script_of_sogo_is_not_changed(name: str, mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.stored[name] = FILE
    sieve.active = None
    for tool, arguments in (
        ("put_sieve_script", {"name": name, "script": FILE}),
        ("put_sieve_script", {"name": name, "script": FILE, "replace": True}),
        ("delete_sieve_script", {"name": name}),
        ("rename_sieve_script", {"name": name, "new_name": "new"}),
        ("rename_sieve_script", {"name": "work", "new_name": name}),
    ):
        assert "SOGo" in error(mcp.call(token, tool, arguments))
    assert sieve.logins == []


def test_first_script_that_is_activated(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.active = None
    result = data(mcp.call(token, "activate_sieve_script", {"name": "work"}))
    assert "untrusted_previous_name" not in result and not noted(result, "SOGo")


def test_missing_script_is_not_activated(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    del sieve.stored["sogo"]
    for name in ("sogo", "new"):
        assert "not exist" in error(mcp.call(token, "activate_sieve_script", {"name": name}))
        assert last(capsys) == ("activate_sieve_script", 0, "not_found")


def test_active_script_is_not_deleted(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.active = "work"
    assert "active" in error(mcp.call(token, "delete_sieve_script", {"name": "work"}))
    assert sieve.changes == []


def test_rename_to_an_existing_name(mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    sieve.stored["new"] = OTHER
    error(mcp.call(token, "rename_sieve_script", CHANGES["rename_sieve_script"]))
    assert last(capsys) == ("rename_sieve_script", 0, "script_exists") and sieve.changes == []


# --- when the result is not known


NOTHING_NEW: dict[str, Any] = {"new_forwardings": [], "no_copy": False}
UNCERTAIN: dict[str, dict[str, Any]] = {
    "put_sieve_script": {"active": False, "untrusted_previous_script": FILE} | NOTHING_NEW,
    # work does not contain sogo's one forwarding rule, so switching sogo off stops one rule.
    "activate_sieve_script": {"untrusted_previous_name": "sogo", "stops": 1} | NOTHING_NEW,
    "delete_sieve_script": {"untrusted_previous_script": FILE},
    "rename_sieve_script": {},
}


@pytest.mark.parametrize("tool", CHANGES)
def test_uncertain_change(tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    sieve.after[COMMANDS[tool]] = raising(errors.Uncertain())
    result = data(mcp.call(token, tool, CHANGES[tool]))
    assert noted(result, "list_sieve_scripts")
    assert result == {"status": "uncertain", "notes": result["notes"]} | UNCERTAIN[tool]
    assert last(capsys) == (tool, 0, "uncertain")


def test_uncertain_change_has_the_notes_of_a_certain_one(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.after["activate"] = sieve.after["put"] = raising(errors.Uncertain())
    arguments = {"name": "work", "sogo_rules": "switch_off"}
    result = data(mcp.call(token, "activate_sieve_script", arguments))
    assert noted(result, "SOGo", "do not work") and noted(result, "after the access")
    assert noted(result, "Only one script") and noted(result, "if the change was made")
    assert sieve.active == "work"
    result = data(mcp.call(token, "put_sieve_script", CHANGES["put_sieve_script"]))
    assert noted(result, "at once") and noted(result, "after the access")
    assert noted(result, "only copy")


@pytest.mark.parametrize("tool", CHANGES)
def test_unexpected_error_after_a_change_was_sent(
    tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.after[COMMANDS[tool]] = raising(RuntimeError("secret"))
    result = data(mcp.call(token, tool, CHANGES[tool]))
    assert result == {"status": "uncertain", "notes": result["notes"]} | UNCERTAIN[tool]
    logged = events(capsys)
    assert logged[-2]["event"] == "internal_error" and logged[-1]["outcome"] == "uncertain"


@pytest.mark.parametrize(
    "failure",
    [errors.TemporaryFailure(), errors.MailError(), RuntimeError("secret"), errors.TooLarge()],
)
@pytest.mark.parametrize("tool", CHANGES)
def test_error_before_the_change_says_that_nothing_was_changed(
    tool: str, failure: Exception, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.before["get"] = raising(failure)
    text = error(mcp.call(token, tool, CHANGES[tool]))
    assert text.count("Nothing was changed.") == 1 and "not known" not in text
    assert "secret" not in text and sieve.changes == []


def test_descriptions_say_that_filters_stay() -> None:
    for tool in filters.TOOLS:
        if tool.name in ("put_sieve_script", "activate_sieve_script"):
            assert "after the access" in tool.description


@pytest.mark.parametrize("tool", CHANGES)
def test_server_that_stops_during_a_change(
    tool: str,
    tmp_path: Path,
    mailbox: Any,
    sieve: Scripts,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.3)

    def wait(session: Any) -> None:
        assert session.interrupted.wait(10)
        raise errors.Uncertain

    sieve.before[COMMANDS[tool]] = wait
    site = McpSite(make_settings(tmp_path), mailbox)
    begun = lambda: sieve.changes  # noqa: E731
    with stopped_during_a_call(site, tool, CHANGES[tool], begun, filters=True) as answers:
        pass
    result = structured(answers)["structuredContent"]
    assert result == {"status": "uncertain", "notes": result["notes"]} | UNCERTAIN[tool]
    assert last(capsys) == (tool, 0, "uncertain")


@pytest.mark.parametrize("moment", ["login", "scripts"])
def test_nothing_is_changed_after_the_call_was_given_up(
    moment: str,
    tmp_path: Path,
    mailbox: Any,
    sieve: Scripts,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its answer said that nothing happened, and the old text would be lost."""
    monkeypatch.setattr("mailcow_mcp.app.FINISH_SECONDS", 0.1)
    gate = threading.Event()
    begun = threading.Event()

    def wait(_: Any) -> None:
        begun.set()
        assert gate.wait(10)

    sieve.before[moment] = wait
    site = McpSite(make_settings(tmp_path), mailbox)
    arguments = CHANGES["put_sieve_script"]
    with stopped_during_a_call(site, "put_sieve_script", arguments, begun.is_set, True) as answers:
        wait_until(lambda: answers)
        gate.set()
        wait_until(lambda: not site.services.mailboxes.running)
    answer = structured(answers)
    assert answer["isError"] and "Nothing was changed" in answer["content"][0]["text"]
    assert sieve.changes == [] and sieve.stored["work"] == FILE
    assert last(capsys) == ("put_sieve_script", 0, "cancelled")


# --- a client that leaves


@pytest.mark.parametrize("moment", ["own_folders", "login", "get"])
@pytest.mark.parametrize("tool", CHANGES)
def test_change_is_given_up_if_the_client_leaves_before_it(
    tool: str, moment: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    """Nobody would get the old text."""
    if moment == "own_folders" and tool in ("delete_sieve_script", "rename_sieve_script"):
        pytest.skip("it needs no folders")
    begun, gate = threading.Event(), threading.Event()

    def wait(_: object) -> frozenset[str]:
        begun.set()
        assert gate.wait(10)
        return frozenset({"Invoices", "Trash"})

    sieve.before[moment] = wait
    if moment == "own_folders":
        mcp.mailbox.answers[moment] = wait
    try:
        with unread(mcp, token, tool, CHANGES[tool]):
            assert begun.wait(10)
        wait_until(lambda: not mcp.services.unfinished.tasks)
    finally:
        gate.set()
    wait_until(lambda: not mcp.services.mailboxes.running)
    assert sieve.changes == [] and last(capsys) == (tool, 0, "cancelled")


@pytest.mark.parametrize("tool", CHANGES)
def test_change_that_was_sent_is_finished_without_the_client(
    tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    begun, gate = threading.Event(), threading.Event()

    def wait(session: Any) -> None:
        begun.set()
        assert gate.wait(10) and not session.interrupted.is_set()

    sieve.before[COMMANDS[tool]] = wait
    with unread(mcp, token, tool, CHANGES[tool]):
        assert begun.wait(10)
    time.sleep(0.2)  # the server notices
    assert len(mcp.services.unfinished.tasks) == 1
    gate.set()
    wait_until(lambda: not mcp.services.unfinished.tasks)
    assert last(capsys) == (tool, 1, "ok")


# --- a connection that ends


@pytest.mark.parametrize("moment", ["login", "get"])
@pytest.mark.parametrize("tool", CHANGES)
def test_connection_that_ends_before_the_change(
    tool: str, moment: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    connection = mcp.connection(token)

    def end(session: Any) -> None:
        mcp.provider.drop_connection(connection)
        assert moment == "login" or session.interrupted.is_set()

    sieve.before[moment] = end
    result = mcp.post_call(token, tool, CHANGES[tool]).json()["result"]
    text = result["content"][0]["text"]
    assert result["isError"] and "sign in again" in text and "Nothing was changed" in text
    assert sieve.changes == [] and last(capsys) == (tool, 0, "signed_out")
    assert mcp.services.mailboxes._filtering == {}


@pytest.mark.parametrize("tool", CHANGES)
def test_connection_is_checked_right_before_the_change(
    tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    """Also if nothing has cut the session."""
    connection = mcp.connection(token)
    sieve.before["get"] = lambda _: mcp.store.delete_connection(connection)
    assert mcp.post_call(token, tool, CHANGES[tool]).json()["result"]["isError"]
    assert sieve.changes == [] and last(capsys) == (tool, 0, "signed_out")


@pytest.mark.parametrize("tool", ["put_sieve_script", "activate_sieve_script"])
def test_connection_that_ends_while_folders_are_read(
    tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    connection = mcp.connection(token)

    def end(session: Any) -> None:
        mcp.provider.drop_connection(connection)
        assert session.interrupted.is_set()
        raise errors.TemporaryFailure

    mcp.mailbox.answers["own_folders"] = end
    assert mcp.post_call(token, tool, CHANGES[tool]).json()["result"]["isError"]
    assert sieve.logins == [] and last(capsys) == (tool, 0, "signed_out")


@pytest.mark.parametrize("tool", CHANGES)
def test_connection_that_ends_during_the_change(
    tool: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    connection = mcp.connection(token)

    def end(session: Any) -> None:
        mcp.provider.drop_connection(connection)
        assert session.interrupted.is_set()
        raise errors.Uncertain

    sieve.before[COMMANDS[tool]] = end
    answer = mcp.post_call(token, tool, CHANGES[tool]).json()["result"]["structuredContent"]
    assert answer == {"status": "uncertain", "notes": answer["notes"]} | UNCERTAIN[tool]
    assert last(capsys) == (tool, 0, "uncertain")


# --- the time limit


def test_session_gets_the_time_that_is_left(mcp: McpSite, sieve: Scripts, token: str) -> None:
    def own_folders(_: object) -> frozenset[str]:
        time.sleep(0.2)
        return frozenset({"Trash"})

    mcp.mailbox.answers["own_folders"] = own_folders
    data(mcp.call(token, "put_sieve_script", CHANGES["put_sieve_script"]))
    data(mcp.call(token, "list_sieve_scripts"))
    after_folders, at_once = sieve.timeouts
    assert access.FILTER_SECONDS == 30 and 20 < after_folders <= 29.8 and 20 < at_once <= 30


@pytest.mark.parametrize("moment", ["own_folders", "login", "get"])
@pytest.mark.parametrize("tool", CHANGES)
def test_time_is_up_before_the_change(
    tool: str,
    moment: str,
    mcp: McpSite,
    sieve: Scripts,
    token: str,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if moment == "own_folders" and tool in ("delete_sieve_script", "rename_sieve_script"):
        pytest.skip("it needs no folders")
    monkeypatch.setattr(access, "FILTER_SECONDS", 0.5)
    gate = threading.Event()

    def wait(_: object) -> frozenset[str]:
        assert gate.wait(10)
        return frozenset({"Invoices", "Trash"})

    sieve.before[moment] = wait
    if moment == "own_folders":
        mcp.mailbox.answers[moment] = wait
    try:
        text = error(mcp.call(token, tool, CHANGES[tool]))
    finally:
        gate.set()
    assert "Try again later" in text and "Nothing was changed" in text
    assert last(capsys) == (tool, 0, "temporary")
    wait_until(lambda: not mcp.services.mailboxes.running)
    assert sieve.changes == []


@pytest.mark.parametrize("tool", CHANGES)
def test_time_is_up_during_the_change(
    tool: str,
    mcp: McpSite,
    sieve: Scripts,
    token: str,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(access, "FILTER_SECONDS", 0.5)

    def wait(session: Any) -> None:
        assert session.interrupted.wait(10)
        raise errors.Uncertain

    sieve.before[COMMANDS[tool]] = wait
    result = data(mcp.call(token, tool, CHANGES[tool]))
    assert result == {"status": "uncertain", "notes": result["notes"]} | UNCERTAIN[tool]
    assert last(capsys) == (tool, 0, "uncertain")


@pytest.mark.parametrize("scarce", ["turn", "thread"])
@pytest.mark.parametrize("tool", CHANGES)
def test_time_is_up_while_waiting(
    tool: str,
    scarce: str,
    mcp: McpSite,
    sieve: Scripts,
    token: str,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp.services.mailboxes, "_sieve_threads", CapacityLimiter(1))
    gate = threading.Event()
    sieve.before["extensions"] = sieve.before["scripts"] = lambda _: gate.wait(10)
    other = token if scarce == "turn" else mcp.token(mailbox="other@example.org", filters=True)
    thread = threading.Thread(target=mcp.call, args=(other, "list_sieve_scripts"))
    thread.start()
    wait_until(lambda: sieve.calls)
    monkeypatch.setattr(access, "FILTER_SECONDS", 0.5)
    try:
        assert "Too many requests" in error(mcp.call(token, tool, CHANGES[tool]))
        assert last(capsys) == (tool, 0, "busy")
    finally:
        gate.set()
    thread.join(30)
    wait_until(lambda: not mcp.services.mailboxes.running)
    assert len(sieve.logins) == 1


def test_time_is_up_while_imap_is_asked(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()
    sieve.refused = True
    mcp.mailbox.on_login = lambda: gate.wait(10) and None
    monkeypatch.setattr(access, "FILTER_SECONDS", 0.5)
    try:
        error(mcp.call(token, "list_sieve_scripts"))
        assert last(capsys)[2] == "temporary"
        text = error(mcp.call(token, "list_sieve_scripts"))
        assert "Try again later" in text and last(capsys)[2] == "temporary"
        assert len(sieve.logins) == 1 and len(mcp.mailbox.logins) == 2  # only IMAP is asked again
    finally:
        gate.set()
    monkeypatch.setattr(access, "FILTER_SECONDS", 30.0)
    for _ in range(2):
        error(mcp.call(token, "list_sieve_scripts"))
        assert last(capsys)[2] == "sieve_not_allowed"
    assert len(sieve.logins) == 1 and len(mcp.mailbox.logins) == 3  # now it is certain


def test_imap_gets_the_time_that_is_left(mcp: McpSite, sieve: Scripts, token: str) -> None:
    """Dovecot delays the answer to a wrong password, longer than an ordinary login may take."""
    sieve.refused = True
    error(mcp.call(token, "list_sieve_scripts"))
    [timeout] = mcp.mailbox.timeouts
    assert timeout is not None and 20 < timeout <= 30
    data(mcp.call(token, "list_folders"))
    assert mcp.mailbox.timeouts[1:] == [None]


def test_turn_is_given_back_before_imap_is_asked(mcp: McpSite, sieve: Scripts, token: str) -> None:
    gate = threading.Event()
    sieve.refused = True
    mcp.mailbox.on_login = lambda: gate.wait(10) and None
    thread = threading.Thread(target=mcp.call, args=(token, "list_sieve_scripts"))
    thread.start()
    try:
        wait_until(lambda: mcp.mailbox.logins)
        assert mcp.services.mailboxes._sieve_turns.queues == {}
        assert list(mcp.services.mailboxes.sieve_refused) == [mcp.connection(token)]
    finally:
        gate.set()
        thread.join(30)


# --- a login that is refused


@pytest.mark.parametrize(
    ("failure", "outcome"),
    [
        (None, "sieve_not_allowed"),
        (errors.CredentialsRejected(), "signed_out"),
        (errors.TemporaryFailure(), "temporary"),
    ],
)
def test_calls_at_once_cause_one_login(
    failure: Exception | None,
    outcome: str,
    mcp: McpSite,
    sieve: Scripts,
    token: str,
    capsys: Any,
) -> None:
    """Dovecot delays all logins of this server's address after refused ones."""
    gate = threading.Event()

    def login() -> None:
        assert gate.wait(10)
        if failure:
            raise failure

    sieve.refused = True
    mcp.mailbox.on_login = login
    capsys.readouterr()
    threads = [
        threading.Thread(target=mcp.call, args=(token, "list_sieve_scripts")) for _ in range(5)
    ]
    for thread in threads:
        thread.start()
    turns = mcp.services.mailboxes._password_turns.queues
    try:
        wait_until(lambda: [queue.users for queue in turns.values()] == [5])
    finally:
        gate.set()
    for thread in threads:
        thread.join(30)
    assert len(sieve.logins) == len(mcp.mailbox.logins) == 1 and turns == {}
    calls = [each["outcome"] for each in events(capsys) if each["event"] == "tool_call"]
    assert calls == [outcome] * 5
    assert mcp.alive(token) == (outcome != "signed_out")


def test_waiting_for_the_password_has_a_limit(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()
    sieve.refused = True
    mcp.mailbox.on_login = lambda: gate.wait(10) and None
    first = threading.Thread(target=mcp.call, args=(token, "list_sieve_scripts"))
    first.start()
    try:
        wait_until(lambda: mcp.mailbox.logins)
        monkeypatch.setattr(access, "FILTER_SECONDS", 0.5)
        error(mcp.call(token, "list_sieve_scripts"))
        assert last(capsys)[2] == "temporary"
    finally:
        gate.set()
        first.join(30)
    assert last(capsys)[2] == "sieve_not_allowed"
    assert len(sieve.logins) == len(mcp.mailbox.logins) == 1


def test_password_that_no_longer_allows_sieve(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.refused = True
    text = error(mcp.call(token, "list_sieve_scripts"))
    assert "app password" in text and "connect" in text and "Sieve" in text
    assert last(capsys) == ("list_sieve_scripts", 0, "sieve_not_allowed")
    assert mcp.alive(token) and len(mcp.mailbox.logins) == 1
    error(mcp.call(token, "list_sieve_scripts"))
    assert len(sieve.logins) == len(mcp.mailbox.logins) == 1  # nobody is asked again
    for _ in range(2):
        error(mcp.call(token, "put_sieve_script", {"name": "new", "script": FILE}))
    assert last(capsys)[2] == "sieve_not_allowed" and len(sieve.logins) == 1

    # Another connection of the mailbox may have another app password.
    error(mcp.call(mcp.token(filters=True), "list_sieve_scripts"))
    assert len(sieve.logins) == 2

    sieve.refused = False
    mcp.clock.now += 599
    error(mcp.call(token, "list_sieve_scripts"))
    assert len(sieve.logins) == 2
    mcp.clock.now += 1
    data(mcp.call(token, "list_sieve_scripts"))
    assert len(sieve.logins) == 3


def test_password_that_is_gone(mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    # A session that is still open says nothing about the password.
    data(mcp.call(token, "list_folders"))
    sieve.refused = True
    mcp.mailbox.on_login = raising_now(errors.CredentialsRejected())
    text = error(mcp.call(token, "list_sieve_scripts"))
    assert "sign in again" in text and not mcp.alive(token)
    mailboxes = mcp.services.mailboxes
    assert mailboxes.sieve_refused == {} and mailboxes.rejected == set()
    assert last(capsys) == ("list_sieve_scripts", 0, "signed_out")


def raising_now(failure: Exception) -> Callable[[], None]:
    def fail() -> None:
        raise failure

    return fail


def test_imap_is_down_after_a_refused_login(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.refused = True
    mcp.mailbox.on_login = raising_now(errors.TemporaryFailure())
    text = error(mcp.call(token, "list_sieve_scripts"))
    assert "Try again later" in text and "app password" not in text
    assert last(capsys)[2] == "temporary" and mcp.alive(token)

    mcp.mailbox.on_login = raising_now(errors.CredentialsRejected())
    text = error(mcp.call(token, "list_sieve_scripts"))
    assert "sign in again" in text and not mcp.alive(token)
    assert last(capsys)[2] == "signed_out" and len(sieve.logins) == 1
    assert mcp.services.mailboxes.sieve_refused == {}


def test_imap_is_not_asked_after_ten_minutes(mcp: McpSite, sieve: Scripts, token: str) -> None:
    sieve.refused = True
    mcp.mailbox.on_login = raising_now(errors.TemporaryFailure())
    error(mcp.call(token, "list_sieve_scripts"))
    sieve.refused = False
    mcp.clock.now += 600
    data(mcp.call(token, "list_sieve_scripts"))
    assert len(sieve.logins) == 2 and len(mcp.mailbox.logins) == 1


def test_temporary_failure_is_not_remembered(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.before["login"] = raising(errors.TemporaryFailure())
    error(mcp.call(token, "list_sieve_scripts"))
    assert last(capsys) == ("list_sieve_scripts", 0, "temporary")
    assert mcp.services.mailboxes.sieve_refused == {} and mcp.mailbox.logins == []
    del sieve.before["login"]
    data(mcp.call(token, "list_sieve_scripts"))


@pytest.mark.parametrize("moment", ["before", "during"])
def test_refusal_is_forgotten_when_the_connection_ends(
    moment: str, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    connection = mcp.connection(token)
    sieve.refused = True
    if moment == "during":
        sieve.before["login"] = lambda _: mcp.provider.drop_connection(connection)
    mcp.post_call(token, "list_sieve_scripts", {})
    refused = mcp.services.mailboxes.sieve_refused
    assert list(refused) == ([] if moment == "during" else [connection])
    mcp.provider.drop_connection(connection)
    assert refused == {}


def test_ended_connection_gets_no_session(mcp: McpSite, sieve: Scripts, token: str) -> None:
    connection = mcp.connection(token)
    sieve.before["login"] = lambda _: mcp.provider.drop_connection(connection)
    result = mcp.post_call(token, "delete_sieve_script", {"name": "work"}).json()["result"]
    assert result["isError"] and "sign in again" in result["content"][0]["text"]
    assert sieve.calls == [] and sieve.sessions[0].closed


# --- threads and the log


def test_calls_of_one_mailbox_take_turns(mcp: McpSite, sieve: Scripts, token: str) -> None:
    """Otherwise a script could be stored between the look for its name and the change."""
    gate = threading.Event()
    sieve.before["scripts"] = lambda _: gate.wait(10)
    answers: list[Any] = []
    arguments = [{"name": "new", "script": script} for script in (FILE, OTHER)]
    threads = [
        threading.Thread(
            target=lambda each=each: answers.append(mcp.call(token, "put_sieve_script", each))
        )
        for each in arguments
    ]
    for thread in threads:
        thread.start()
    turns = mcp.services.mailboxes._sieve_turns.queues
    wait_until(lambda: [queue.users for queue in turns.values()] == [2])
    assert mcp.services.mailboxes.running == {MAILBOX: 2}
    gate.set()
    for thread in threads:
        thread.join(30)
    assert sorted(bool(answer.is_error) for answer in answers) == [False, True]
    assert len(sieve.changes) == 1 and turns == {}


def test_filter_calls_count_for_the_mailbox(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    mcp.services.mailboxes.running[MAILBOX] = access.MAX_CALLS
    assert "Too many requests" in error(mcp.call(token, "list_sieve_scripts"))
    assert last(capsys)[2] == "busy" and sieve.logins == []


def test_waiting_for_another_call_ends(
    mcp: McpSite, sieve: Scripts, token: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    gate = threading.Event()
    sieve.before["scripts"] = lambda _: gate.wait(10)
    thread = threading.Thread(target=mcp.call, args=(token, "list_sieve_scripts"))
    thread.start()
    wait_until(lambda: sieve.calls)
    monkeypatch.setattr(access, "SESSION_SECONDS", 0)
    error(mcp.call(token, "list_sieve_scripts"))
    assert last(capsys)[2] == "busy"
    gate.set()
    thread.join(30)


def test_other_mail_goes_on_while_filters_are_slow(mcp: McpSite, sieve: Scripts) -> None:
    gate = threading.Event()
    sieve.before["scripts"] = lambda _: gate.wait(30)
    tokens = [
        mcp.token(mailbox=f"u{number}@example.org", filters=True)
        for number in range(access.SIEVE_THREADS + 2)
    ]
    threads = [
        threading.Thread(target=mcp.call, args=(token, "list_sieve_scripts")) for token in tokens
    ]
    for thread in threads:
        thread.start()
    wait_until(lambda: len(sieve.calls) == access.SIEVE_THREADS == 8)
    data(mcp.call(tokens[0], "list_folders"))
    assert len(sieve.logins) == access.SIEVE_THREADS
    gate.set()
    for thread in threads:
        thread.join(30)


def test_no_name_or_text_in_the_log(mcp: McpSite, sieve: Scripts, capsys: Any) -> None:
    token = mcp.token(filters=True)
    sieve.stored["secretold"] = "# secrettext\r\nkeep;"
    script = "# secrettext\r\nkeep;"
    new = {"name": "secretnew", "script": script}
    steps: list[tuple[str, dict[str, Any]]] = [
        ("put_sieve_script", new),
        ("put_sieve_script", new),
        ("put_sieve_script", new | {"replace": True}),
        ("put_sieve_script", {"name": "secretbad", "script": "secretcommand;"}),
        ("put_sieve_script", {"name": "secretbad\x07", "script": script}),
        ("check_sieve_script", {"script": 'require "secretextension";'}),
        ("get_sieve_script", {"name": "secretnew"}),
        ("get_sieve_script", {"name": "secretmissing"}),
        ("activate_sieve_script", {"name": "secretnew"}),
        ("rename_sieve_script", {"name": "secretnew", "new_name": "secretother"}),
        ("delete_sieve_script", {"name": "secretother"}),
        ("delete_sieve_script", {"name": "secretold"}),
        ("list_sieve_scripts", {}),
    ]
    for tool, arguments in steps:
        mcp.call(token, tool, arguments)
    sieve.before["put"] = raising(RuntimeError("secret"))
    assert data(mcp.call(token, "put_sieve_script", new))["status"] == "uncertain"
    output = capsys.readouterr()
    assert output.out.count('"tool_call"') == len(steps) + 1
    assert "internal_error" in output.out
    assert not re.search("secret", output.out + output.err)


# --- the rights to forward and to delete


class Client:
    """A connection with the rights of one grant."""

    def __init__(self, site: McpSite, grant: Grant) -> None:
        issued = issue_tokens(site.provider, grant.permission, grant=grant)
        self.site, self.token = site, str(asyncio.run(issued)["access_token"])

    def call(self, tool: str, **arguments: Any) -> dict[str, Any]:
        return data(self.site.call(self.token, tool, arguments))

    def refused(self, tool: str, **arguments: Any) -> str:
        return error(self.site.call(self.token, tool, arguments))


FORWARDING = Grant(Permission.READ, filters=True, forward=True, forward_to=LISTED)


@pytest.fixture
def forward_client(mcp: McpSite, sieve: Scripts) -> Client:
    return Client(mcp, FORWARDING)


def test_put_with_forward_names_the_new_address(forward_client: Client, sieve: Scripts) -> None:
    r = forward_client.call(
        "put_sieve_script",
        name="ai",
        script='if header :contains "subject" "x" { redirect "a@b.example"; }',
    )
    assert r["new_forwardings"] == ["a@b.example"]
    assert r["no_copy"] is True
    assert sieve.stored["ai"] == TO_A


def test_put_with_a_copy_that_stays(forward_client: Client) -> None:
    r = forward_client.call("put_sieve_script", name="ai", script=COPY_TO_C)
    assert (r["new_forwardings"], r["no_copy"]) == (["c@d.example"], False)


def test_only_new_forwardings_are_named(forward_client: Client, sieve: Scripts) -> None:
    sieve.stored["ai"] = TO_A
    script = TO_A + ' keep; redirect "C@D.example"; redirect "c@d.example";'
    r = forward_client.call("put_sieve_script", name="ai", script=script, replace=True)
    # The old one keeps no copy, but it is not new.
    assert (r["new_forwardings"], r["no_copy"]) == (["c@d.example"], False)
    assert r["untrusted_previous_script"] == TO_A
    r = forward_client.call("put_sieve_script", name="ai", script=script, replace=True)
    assert (r["new_forwardings"], r["no_copy"]) == ([], False)


def test_stored_script_that_cannot_be_compared_is_replaced(
    forward_client: Client, sieve: Scripts
) -> None:
    """With the right to delete, too: read_forwards() refuses what no right allows."""
    client = Client(forward_client.site, Grant(Permission.READ, filters=True, delete=True))
    sieve.stored["ai"] = DELETE
    r = client.call("put_sieve_script", name="ai", script=FILE, replace=True)
    assert r["new_forwardings"] == [] and sieve.stored["ai"] == FILE


def test_forwarding_to_an_address_that_is_not_listed(
    forward_client: Client, sieve: Scripts
) -> None:
    sieve.stored["sogo"] = OTHER  # non-matching, so the unlisted forwarding is genuinely new
    text = forward_client.refused("put_sieve_script", name="ai", script=FORWARD)
    assert "not allowed for this connection" in text and "secret" not in text
    sieve.stored["work"] = FORWARD
    for tool, arguments in (
        ("put_sieve_script", {"name": "work", "script": FILE, "replace": True}),
        ("activate_sieve_script", {"name": "work", "sogo_rules": "switch_off"}),
        ("delete_sieve_script", {"name": "work"}),
        ("rename_sieve_script", {"name": "work", "new_name": "new"}),
    ):
        assert "secret" not in forward_client.refused(tool, **arguments)
    assert sieve.changes == []


def test_stored_forwarding_to_a_listed_address_can_be_changed(
    forward_client: Client, sieve: Scripts
) -> None:
    sieve.stored["ai"] = TO_A
    forward_client.call("put_sieve_script", name="ai", script=COPY_TO_C, replace=True)
    forward_client.call("rename_sieve_script", name="ai", new_name="other")
    forward_client.call("delete_sieve_script", name="other")
    assert "other" not in sieve.stored


def test_check_with_forward(forward_client: Client) -> None:
    assert forward_client.call("check_sieve_script", script=TO_A)["valid"] is True
    assert forward_client.call("check_sieve_script", script=DELETE)["valid"] is False


def test_activate_names_the_forwardings_that_begin(forward_client: Client, sieve: Scripts) -> None:
    sieve.stored["ai"] = TO_A
    r = forward_client.call("activate_sieve_script", name="ai", sogo_rules="switch_off")
    # sogo, which was active, forwards somewhere else.
    assert (r["new_forwardings"], r["no_copy"]) == (["a@b.example"], True)
    assert sieve.active == "ai"
    r = forward_client.call("activate_sieve_script", name="ai")
    assert (r["new_forwardings"], r["no_copy"]) == ([], False)


@pytest.mark.parametrize(
    "old",
    [TO_A, 'require "variables"; keep;', errors.TooLarge("x"), errors.MailError("not UTF-8")],
)
def test_activate_compares_with_the_script_that_was_active(
    old: Any, forward_client: Client, sieve: Scripts
) -> None:
    sieve.stored |= {"old": old, "ai": TO_A}
    sieve.active = "old"
    r = forward_client.call("activate_sieve_script", name="ai")
    assert r["new_forwardings"] == ([] if old == TO_A else ["a@b.example"])
    assert sieve.active == "ai"


def test_activating_sogo_names_no_address(forward_client: Client, sieve: Scripts) -> None:
    sieve.active = "work"
    r = forward_client.call("activate_sieve_script", name="sogo")
    assert (r["new_forwardings"], r["no_copy"]) == ([], False)


@pytest.mark.parametrize("tool", ["put_sieve_script", "activate_sieve_script"])
def test_uncertain_change_names_the_new_forwarding(
    tool: str, forward_client: Client, sieve: Scripts
) -> None:
    sieve.stored["ai"] = TO_A
    sieve.after[COMMANDS[tool]] = raising(errors.Uncertain())
    arguments = (
        {"name": "ai", "sogo_rules": "switch_off"}
        if tool.startswith("activate")
        else {"name": "new", "script": TO_A}
    )
    r = forward_client.call(tool, **arguments)
    assert (r["status"], r["new_forwardings"], r["no_copy"]) == ("uncertain", ["a@b.example"], True)


def test_no_forward_address_in_the_log(forward_client: Client, sieve: Scripts, capsys: Any) -> None:
    sieve.stored["sogo"] = OTHER  # non-matching, so the FORWARD put below stays refused
    forward_client.call("put_sieve_script", name="ai", script=TO_A)
    forward_client.call("activate_sieve_script", name="ai", sogo_rules="switch_off")
    forward_client.call("get_sieve_capabilities")
    forward_client.refused("put_sieve_script", name="new", script=FORWARD)
    output = capsys.readouterr()
    assert output.out.count('"tool_call"') == 4
    for address in ("a@b.example", "c@d.example", "secret@evil.example"):
        assert address not in output.out + output.err


def test_without_the_right_nothing_is_forwarded(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    text = error(mcp.call(token, "put_sieve_script", {"name": "ai", "script": TO_A}))
    assert '"redirect" is not allowed' in text and "Traceback" not in text
    assert "a@b.example" not in text and sieve.changes == []  # nothing stored
    assert last(capsys) == ("put_sieve_script", 0, "filter_refused")
    found = data(mcp.call(token, "get_sieve_capabilities"))
    assert "redirect" in found["not_allowed"] and "redirect" not in found["commands"]
    assert {"discard", "reject", "ereject"} <= set(found["not_allowed"])
    for words in (
        ("forward", "ticked", "MCP_ALLOW_FILTER_FORWARD"),
        ("delet", "ticked", "MCP_ALLOW_FILTER_DELETE"),
    ):
        assert noted(found, *words)


def test_capabilities_with_the_rights(mcp: McpSite, sieve: Scripts) -> None:
    grant = Grant(Permission.READ, filters=True, forward=True, delete=True, forward_to=LISTED)
    found = Client(mcp, grant).call("get_sieve_capabilities")
    assert {"redirect", "discard"} <= set(found["commands"])
    assert not {"redirect", "discard"} & set(found["not_allowed"])


def test_right_that_the_administrator_took_away(
    tmp_path: Path, mailbox: Any, sieve: Scripts
) -> None:
    before = McpSite(make_settings(tmp_path), mailbox)
    client = Client(before, FORWARDING)
    env = {"MCP_ALLOW_FILTER_FORWARD": "false"}
    site = McpSite(make_settings(tmp_path, **env), mailbox)
    with site.serve():
        text = error(site.call(client.token, "put_sieve_script", {"name": "ai", "script": TO_A}))
        assert '"redirect" is not allowed' in text
    before.store.close()
    assert sieve.changes == []


# --- a forwarding that was added is logged, as a number only


TO_BOTH = 'redirect "a@b.example"; redirect "c@d.example";'
INACTIVE = "forwards nothing yet"


def forwardings_logged(capsys: Any) -> list[dict[str, Any]]:
    """The forwarding_added lines. Also checks that no line has an address or script text."""
    logged = events(capsys)
    assert not re.search("a@b|c@d|redirect", repr(logged))
    connections = {event["connection"] for event in logged if event["event"] == "tool_call"}
    found = [event for event in logged if event["event"] == "forwarding_added"]
    for event in found:
        assert list(event) == ["event", "connection", "mailbox", "count"]
        assert {event.pop("connection")} == connections
    return found


ADDED_TWO = [{"event": "forwarding_added", "mailbox": MAILBOX, "count": 2}]


def test_put_logs_the_number_of_new_forwardings(forward_client: Client, capsys: Any) -> None:
    capsys.readouterr()
    forward_client.call("put_sieve_script", name="ai", script=TO_BOTH)
    assert forwardings_logged(capsys) == ADDED_TWO


def test_activate_logs_the_number_of_new_forwardings(
    forward_client: Client, sieve: Scripts, capsys: Any
) -> None:
    sieve.stored["ai"] = TO_BOTH
    capsys.readouterr()
    forward_client.call("activate_sieve_script", name="ai", sogo_rules="switch_off")
    assert forwardings_logged(capsys) == ADDED_TWO
    forward_client.call("activate_sieve_script", name="ai")
    assert forwardings_logged(capsys) == []


def test_change_without_a_new_forwarding_logs_none(
    forward_client: Client, sieve: Scripts, capsys: Any
) -> None:
    sieve.stored["ai"] = TO_A
    capsys.readouterr()
    forward_client.call("put_sieve_script", name="ai", script=TO_A, replace=True)
    forward_client.call("put_sieve_script", name="new", script=FILE)
    assert forwardings_logged(capsys) == []


@pytest.mark.parametrize("failure", [errors.MailError(), errors.Uncertain()])
@pytest.mark.parametrize("tool", ["put_sieve_script", "activate_sieve_script"])
def test_change_that_is_not_done_logs_no_forwarding(
    tool: str, failure: Exception, forward_client: Client, sieve: Scripts, capsys: Any
) -> None:
    sieve.stored["ai"] = TO_A
    sieve.before[COMMANDS[tool]] = raising(failure)
    arguments = (
        {"name": "ai", "sogo_rules": "switch_off"}
        if tool.startswith("activate")
        else {"name": "new", "script": TO_A}
    )
    capsys.readouterr()
    forward_client.site.call(forward_client.token, tool, arguments)
    assert forwardings_logged(capsys) == []


def test_inactive_script_does_not_forward_yet(forward_client: Client, sieve: Scripts) -> None:
    r = forward_client.call("put_sieve_script", name="ai", script=TO_A)
    assert r["active"] is False and noted(r, INACTIVE, "activate_sieve_script")
    sieve.active = "ai"
    r = forward_client.call("put_sieve_script", name="ai", script=COPY_TO_C, replace=True)
    assert r["new_forwardings"] == ["c@d.example"] and not noted(r, INACTIVE)


def test_inactive_script_without_a_forwarding(forward_client: Client) -> None:
    assert not noted(forward_client.call("put_sieve_script", name="ai", script=FILE), INACTIVE)


def test_uncertain_put_of_an_inactive_script(forward_client: Client, sieve: Scripts) -> None:
    sieve.after["put"] = raising(errors.Uncertain())
    r = forward_client.call("put_sieve_script", name="ai", script=TO_A)
    assert r["status"] == "uncertain" and noted(r, INACTIVE)


# --- taking over the webmail's rules

# As SOGo writes them: forwarding, deleting and an automatic reply with ":mime".
WEBMAIL = (
    'require ["vacation","fileinto","copy"];\r\n'
    'if header :contains "subject" "a" { redirect :copy "Own@Private.example"; }\r\n'
    'if header :contains "subject" "b" { redirect "own@private.example"; discard; stop; }\r\n'
    "vacation :mime :days 7 text:\r\nContent-Type: text/plain\r\n\r\naway\r\n.\r\n;\r\n"
)


@pytest.mark.parametrize("mode", MODES)
def test_take_over(mode: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    sieve.stored["sogo"] = WEBMAIL
    result = data(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}, mode))
    assert {key: value for key, value in result.items() if key != "notes"} == {
        "name": "ai",
        "rule_count": 3,
        "forwardings": ["own@private.example"],
        "auto_reply": True,
        "not_taken": [],
    }
    assert noted(result, "not active", "activate_sieve_script")
    assert sieve.stored["ai"] == sieve.stored["sogo"] == WEBMAIL and sieve.active == "sogo"
    assert sieve.changes == [("put", "ai")]
    assert last(capsys) == ("take_over_sogo_rules", 1, "ok")


def test_take_over_of_plain_rules(mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    sieve.stored["sogo"] = FILE
    result = data(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}))
    assert (result["rule_count"], result["forwardings"], result["auto_reply"]) == (1, [], False)
    assert forwardings_logged(capsys) == []


def test_take_over_logs_the_number_of_forwardings_only(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.stored["sogo"] = WEBMAIL
    data(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}))
    output = capsys.readouterr()
    assert "private.example" not in (output.out + output.err).lower()
    logged = [e for e in map(json.loads, output.out.splitlines()) if e["event"] != "tool_call"]
    assert [e["count"] for e in logged if e["event"] == "forwarding_added"] == [1]


@pytest.mark.parametrize("name", ["ai", "work"])
def test_take_over_does_not_replace_a_script(
    name: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    if name == "ai":
        data(mcp.call(token, "take_over_sogo_rules", {"name": name}))
    before = dict(sieve.stored), list(sieve.changes)
    text = error(mcp.call(token, "take_over_sogo_rules", {"name": name}))
    assert "exists already" in text and "Nothing was changed" in text
    assert (sieve.stored, sieve.changes) == before
    assert last(capsys) == ("take_over_sogo_rules", 0, "script_exists")


@pytest.mark.parametrize("name", SOGO)
def test_take_over_cannot_write_sogo(name: str, mcp: McpSite, sieve: Scripts, token: str) -> None:
    text = error(mcp.call(token, "take_over_sogo_rules", {"name": name}))
    assert "SOGo" in text and "Nothing was changed" in text
    assert sieve.changes == []


def test_take_over_without_webmail_rules(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    del sieve.stored["sogo"]
    text = error(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}))
    assert "nothing to take over" in text and "Nothing was changed" in text
    assert sieve.changes == []
    assert last(capsys) == ("take_over_sogo_rules", 0, "not_found")


@pytest.mark.parametrize(
    ("webmail", "parts"),
    [
        ('require "variables"; set "a" "b"; redirect "${a}@x.example";', ["variables"]),
        ('require "encoded-character"; keep;', ["encoded-character"]),
        ('include "other";', ["include"]),
        (
            'require ["variables","include"]; include "o"; keep;',
            ["include", "variables"],
        ),
    ],
)
def test_take_over_creates_nothing_for_what_is_never_accepted(
    webmail: str, parts: list[str], mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = webmail
    result = data(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}))
    assert result["not_taken"] == parts
    assert (result["rule_count"], result["forwardings"], result["auto_reply"]) == (0, [], False)
    assert noted(result, "Nothing was created")
    assert "ai" not in sieve.stored and sieve.changes == []


@pytest.mark.parametrize("webmail", ['notify "mailto:a@b.example";', "if true { keep;"])
def test_take_over_of_rules_that_cannot_be_read(
    webmail: str, mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.stored["sogo"] = webmail
    text = error(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}))
    assert "cannot be taken over" in text and "Nothing was changed" in text
    assert "a@b.example" not in text and sieve.changes == []
    assert last(capsys) == ("take_over_sogo_rules", 0, "filter_refused")


def test_uncertain_take_over(mcp: McpSite, sieve: Scripts, token: str, capsys: Any) -> None:
    sieve.after["put"] = raising(errors.Uncertain("unknown"))
    result = data(mcp.call(token, "take_over_sogo_rules", {"name": "ai"}))
    assert result["name"] == "ai" and noted(result, "before the mail server confirmed")
    assert last(capsys) == ("take_over_sogo_rules", 0, "uncertain")


# --- activating over SOGo asks for a decision, and the exemption goes live ---

# A webmail script as SOGo writes it: a forwarding to an unlisted address, a reject and a filter.
# None of it is allowed to a connection without the forward or delete right, except as an exact
# copy of what the user already runs.
SOGO_RULES = (
    'require ["fileinto", "reject"];\n'
    'if header :contains "subject" "a" { redirect "boss@work.example"; }\n'
    'if header :contains "subject" "b" { reject "go away"; }\n'
    'if header :contains "subject" "c" { fileinto "Trash"; }\n'
)
ADDED_FORWARD = 'if header :contains "subject" "d" { redirect "thief@evil.example"; }\n'


def test_activating_over_sogo_asks_for_a_decision(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["ai"] = FILE
    r = data(mcp.call(token, "activate_sieve_script", {"name": "ai"}))
    assert r["decision"] == "decision_needed"
    assert (r["stops"], r["forwardings"], r["auto_reply"]) == (3, 1, False)
    assert r["choices"] == ["taken_over", "switch_off", "leave"]
    assert sieve.active == "sogo" and sieve.changes == []  # nothing changed
    assert last(capsys) == ("activate_sieve_script", 0, "ok")  # a no-op is logged as no change


def test_taken_over_is_refused_when_the_script_is_incomplete(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["ai"] = FILE
    arguments = {"name": "ai", "sogo_rules": "taken_over"}
    text = error(mcp.call(token, "activate_sieve_script", arguments))
    assert "3" in text and "Nothing was changed" in text
    assert "boss" not in text and sieve.active == "sogo" and sieve.changes == []


def test_a_taken_over_copy_activates_without_the_rights(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    """A faithful copy of sogo can be activated without the forward or delete right: every rule
    is byte-identical to one SOGo already runs. The forwarding does not begin anew."""
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["copy"] = SOGO_RULES
    r = data(mcp.call(token, "activate_sieve_script", {"name": "copy", "sogo_rules": "taken_over"}))
    assert (r["status"], r["stops"], r["new_forwardings"]) == ("done", 0, [])
    assert sieve.active == "copy"


def test_a_copy_with_an_added_forwarding_is_refused(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["copy"] = SOGO_RULES + ADDED_FORWARD  # contains all of sogo, so stops == 0
    arguments = {"name": "copy", "sogo_rules": "taken_over"}
    text = error(mcp.call(token, "activate_sieve_script", arguments))
    assert '"redirect" is not allowed' in text and "thief" not in text
    assert sieve.active == "sogo" and sieve.changes == []


def test_switch_off_activates_and_names_what_stops(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["ai"] = FILE
    r = data(mcp.call(token, "activate_sieve_script", {"name": "ai", "sogo_rules": "switch_off"}))
    assert r["status"] == "done" and r["stops"] == 3 and sieve.active == "ai"
    assert last(capsys) == ("activate_sieve_script", 1, "ok")  # a real activation counts 1


def test_once_the_ai_script_is_active_it_does_not_ask_again(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["ai"] = FILE
    sieve.active = "ai"  # sogo is no longer active
    r = data(mcp.call(token, "activate_sieve_script", {"name": "ai"}))
    assert r["status"] == "done" and "decision" not in r and sieve.active == "ai"


def test_a_copy_with_more_than_ten_forwardings_activates(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    many = "".join(
        f'if header :contains "subject" "{i}" {{ redirect "a{i}@b.example"; }}\n' for i in range(40)
    )
    sieve.stored["sogo"] = many
    sieve.stored["copy"] = many
    r = data(mcp.call(token, "activate_sieve_script", {"name": "copy", "sogo_rules": "taken_over"}))
    assert r["status"] == "done" and sieve.active == "copy"


def test_a_reject_copy_activates_without_the_delete_right(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    reject_rules = 'require ["reject"];\nif header :contains "subject" "x" { reject "no"; }\n'
    sieve.stored["sogo"] = reject_rules
    sieve.stored["copy"] = reject_rules
    r = data(mcp.call(token, "activate_sieve_script", {"name": "copy", "sogo_rules": "taken_over"}))
    assert r["status"] == "done" and sieve.active == "copy"


def test_a_restored_forwarding_is_named_but_never_logged(
    mcp: McpSite, sieve: Scripts, token: str, capsys: Any
) -> None:
    one_forward = 'if header :contains "subject" "a" { redirect "boss@work.example"; }\n'
    sieve.stored["sogo"] = one_forward
    sieve.stored["copy"] = one_forward
    sieve.stored["plain"] = FILE
    sieve.active = "plain"  # sogo is not active, so no decision is needed
    capsys.readouterr()
    r = data(mcp.call(token, "activate_sieve_script", {"name": "copy"}))
    # The unlisted address is restored from SOGo and begins against the plain script.
    assert r["new_forwardings"] == ["boss@work.example"] and sieve.active == "copy"
    output = capsys.readouterr()
    assert "boss@work.example" not in output.out + output.err  # only in the result, never logged
    added = [json.loads(line) for line in output.out.splitlines()]
    assert [e["count"] for e in added if e["event"] == "forwarding_added"] == [1]


def test_put_stores_a_taken_over_copy_without_the_right(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    r = data(mcp.call(token, "put_sieve_script", {"name": "copy", "script": SOGO_RULES}))
    assert r["status"] == "done" and sieve.stored["copy"] == SOGO_RULES


def test_put_refuses_a_new_forwarding_next_to_known_rules(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    script = SOGO_RULES + ADDED_FORWARD
    text = error(mcp.call(token, "put_sieve_script", {"name": "copy", "script": script}))
    assert '"redirect" is not allowed' in text and "thief" not in text
    assert "copy" not in sieve.stored


# --- a taken-over copy can be managed without the rights


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("delete_sieve_script", {"name": "copy"}),
        ("rename_sieve_script", {"name": "copy", "new_name": "kept"}),
        ("put_sieve_script", {"name": "copy", "script": SOGO_RULES, "replace": True}),
        ("put_sieve_script", {"name": "copy", "script": FILE, "replace": True}),
    ],
)
def test_a_taken_over_copy_is_managed_without_the_rights(
    tool: str, arguments: dict[str, Any], mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["copy"] = SOGO_RULES
    data(mcp.call(token, tool, arguments))
    assert [change[0] for change in sieve.changes] == [COMMANDS[tool]]


@pytest.mark.parametrize("tool", ["put_sieve_script", "delete_sieve_script", "rename_sieve_script"])
def test_a_script_with_a_forwarding_of_its_own_stays_foreign(
    tool: str, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["work"] = SOGO_RULES + ADDED_FORWARD
    text = error(mcp.call(token, tool, CHANGES[tool]))
    assert "do not match those of the webmail." in text
    assert "Only the user can change it" in text and text.endswith("Nothing was changed.")
    assert "set it up elsewhere" not in text and "thief" not in text
    assert sieve.changes == []


def test_a_copy_of_the_auto_reply_is_managed_without_send(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = REPLY
    sieve.stored |= {"copy": REPLY, "second": REPLY}
    data(mcp.call(token, "put_sieve_script", {"name": "copy", "script": REPLY, "replace": True}))
    data(mcp.call(token, "rename_sieve_script", {"name": "copy", "new_name": "kept"}))
    data(mcp.call(token, "delete_sieve_script", {"name": "second"}))
    assert [change[0] for change in sieve.changes] == ["put", "rename", "delete"]


@pytest.mark.parametrize("tool", ["put_sieve_script", "delete_sieve_script", "rename_sieve_script"])
def test_an_auto_reply_of_its_own_needs_send(
    tool: str, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = REPLY
    sieve.stored["work"] = REPLY.replace("secretreply", "ownwords")
    text = error(mcp.call(token, tool, CHANGES[tool]))
    assert "Send" in text and "ownwords" not in text and sieve.changes == []


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("put_sieve_script", {"name": "work", "script": FILE, "replace": True}),
        ("rename_sieve_script", {"name": "work", "new_name": "new"}),
    ],
)
def test_a_foreign_active_script_does_not_vouch_for_itself(
    tool: str, arguments: dict[str, Any], mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored["sogo"] = SOGO_RULES
    sieve.stored["work"] = foreign = SOGO_RULES + ADDED_FORWARD
    sieve.active = "work"
    text = error(mcp.call(token, tool, arguments))
    assert "do not match those of the webmail" in text and "thief" not in text
    assert sieve.changes == [] and sieve.stored["work"] == foreign


# --- what the active script lacks of SOGo's rules, in the list

RULE_A = 'if header :contains "subject" "a" { fileinto "Invoices"; }\n'
RULE_B = 'if header :contains "subject" "b" { fileinto "Trash"; }\n'
FORWARD_RULE = 'if header :contains "subject" "f" { redirect "boss@work.example"; }\n'
REPLY_RULE = 'if header :contains "subject" "r" { vacation :days 7 "secretreply"; }\n'
COMPARISON = ("sogo_rules_missing", "sogo_forwardings", "sogo_auto_reply")


def compared(mcp: McpSite, token: str) -> tuple[Any, ...]:
    result = data(mcp.call(token, "list_sieve_scripts"))
    return tuple(result.get(field) for field in COMPARISON)


@pytest.mark.parametrize(
    ("sogo", "active", "expected"),
    [
        (RULE_A + RULE_B, RULE_A, (1, 0, False)),
        (RULE_A + FORWARD_RULE + REPLY_RULE, RULE_A, (2, 1, True)),
        # What the active script has, too, is not missing, forwarding and reply included.
        (RULE_A + FORWARD_RULE + REPLY_RULE, FORWARD_RULE + REPLY_RULE, (1, 0, False)),
        (RULE_A + FORWARD_RULE, FORWARD_RULE + RULE_A, (0, 0, False)),
        (FORWARD_RULE, "", (1, 1, False)),
    ],
)
def test_list_compares_with_sogo(
    sogo: str, active: str, expected: tuple[Any, ...], mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored = {"sogo": sogo, "ai": active}
    sieve.active = "ai"
    assert compared(mcp, token) == expected
    assert sieve.changes == [] and sieve.stored == {"sogo": sogo, "ai": active}


def test_list_with_sogo_active_lacks_nothing(mcp: McpSite, sieve: Scripts, token: str) -> None:
    assert sieve.active == "sogo"
    assert compared(mcp, token) == (0, 0, False)


@pytest.mark.parametrize(
    ("stored", "active"),
    [
        ({"work": FILE}, "work"),  # no sogo
        ({}, None),
        ({"sogo": FORWARD, "work": FILE}, None),  # no active script
        ({"sogo": "if true { keep; ", "work": FILE}, "work"),  # sogo cannot be split
        ({"sogo": "#" * (MAX_SCRIPT + 1), "work": FILE}, "work"),  # sogo cannot be read
        ({"sogo": FORWARD, "work": "if true { keep; "}, "work"),  # active cannot be split
    ],
)
def test_list_without_a_comparison(
    stored: dict[str, str], active: str | None, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored = stored
    sieve.active = active
    result = data(mcp.call(token, "list_sieve_scripts"))
    assert len(result["scripts"]) == len(stored)
    assert not set(COMPARISON) & set(result)


@pytest.mark.parametrize(("has_sogo", "expected"), [(True, (1, 0, False)), (False, (None,) * 3)])
def test_list_compares_with_a_sogo_that_the_cut_list_left_out(
    has_sogo: bool, expected: tuple[Any, ...], mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored = {f"s{number}": RULE_A for number in range(100)}
    if has_sogo:
        sieve.stored["sogo"] = RULE_A + RULE_B
    else:
        sieve.stored["s100"] = RULE_A
    sieve.active = "s0"
    listed = data(mcp.call(token, "list_sieve_scripts"))["scripts"]
    assert "sogo" not in [script["untrusted_name"] for script in listed]
    assert compared(mcp, token) == expected


def test_list_with_an_active_name_that_cannot_be_used(
    mcp: McpSite, sieve: Scripts, token: str
) -> None:
    name = "n" * 201
    sieve.stored = {"sogo": RULE_A, name: RULE_A}
    sieve.active = name
    result = data(mcp.call(token, "list_sieve_scripts"))
    assert len(result["scripts"]) == 2 and not set(COMPARISON) & set(result)


@pytest.mark.parametrize("failing", ["sogo", "work"])
def test_list_when_a_text_is_not_delivered(
    failing: str, mcp: McpSite, sieve: Scripts, token: str
) -> None:
    sieve.stored = {"sogo": FILE, "work": FILE, failing: errors.TemporaryFailure()}
    sieve.active = "work"
    result = data(mcp.call(token, "list_sieve_scripts"))
    assert len(result["scripts"]) == 2 and not set(COMPARISON) & set(result)


@pytest.mark.parametrize("size", [MAX_SCRIPT + 1, 70_536])  # the second breaks the session
def test_list_with_an_oversized_sogo_over_a_real_session(
    size: int,
    mcp: McpSite,
    token: str,
    certificate: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server = sieve_server.Server(certificate)
    server.answers["AUTHENTICATE"] = b'OK "Logged in"\r\n'
    server.answers["LISTSCRIPTS"] = b'"sogo"\r\n"work" ACTIVE\r\nOK\r\n'
    server.answers["GETSCRIPT"] = b"{%d}\r\n%s\r\nOK\r\n" % (size, b"#" * size)
    settings = sieve_server.make_settings(certificate)
    monkeypatch.setattr(mail_sieve, "SIEVE_PORT", server.listener.getsockname()[1])
    monkeypatch.setattr(
        access,
        "ScriptSession",
        lambda _, mailbox, password, left: mail_sieve.ScriptSession(
            settings, mailbox, password, left
        ),
    )
    try:
        result = data(mcp.call(token, "list_sieve_scripts"))
    finally:
        server.listener.close()
    assert [script["untrusted_name"] for script in result["scripts"]] == ["sogo", "work"]
    assert not set(COMPARISON) & set(result)
    assert [line for line in server.commands if line.startswith("GETSCRIPT")] == [
        "GETSCRIPT {4+}\r\nsogo"
    ]
