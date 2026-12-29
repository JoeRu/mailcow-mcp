import json
from datetime import UTC, datetime, timedelta

import pytest

from mailcow_mcp.logging import log_event


def test_writes_one_json_line_with_event_first(capsys: pytest.CaptureFixture[str]) -> None:
    before = datetime.now(UTC) - timedelta(seconds=1)
    log_event("signin_failed", ip="203.0.113.7", mailbox="user@example.org", reason="x")
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.endswith("\n") and captured.out.count("\n") == 1
    record = json.loads(captured.out)
    assert list(record) == ["event", "ip", "mailbox", "reason", "time"]
    assert record["time"].endswith("Z")
    assert before <= datetime.fromisoformat(record["time"]) <= datetime.now(UTC)


def test_signin_failure_keeps_the_published_format(capsys: pytest.CaptureFixture[str]) -> None:
    log_event(
        "signin_failed", ip="203.0.113.7", mailbox="user@example.org", reason="bad_credentials"
    )
    assert capsys.readouterr().out.startswith(
        '{"event":"signin_failed","ip":"203.0.113.7",'
        '"mailbox":"user@example.org","reason":"bad_credentials",'
    )


def test_every_allowed_field_is_accepted(capsys: pytest.CaptureFixture[str]) -> None:
    fields: dict[str, str | int | float | bool | None] = {
        "ip": "203.0.113.7",
        "mailbox": "user@example.org",
        "reason": "temporary",
        "client_id": "client",
        "connection": "abc",
        "tool": "read_message",
        "count": 3,
        "outcome": True,
        "duration_ms": 1.5,
        "version": "0.1.0",
        "detail": None,
        "target": "dovecot",
        "gate": "busy",
    }
    log_event("tool_call", **fields)
    record = json.loads(capsys.readouterr().out)
    del record["time"]
    assert record == {"event": "tool_call"} | fields


@pytest.mark.parametrize("name", ["subject", "password", "token", "recipients", "time", "event"])
def test_other_field_names_are_refused(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match=name) as error:
        log_event("tool_call", **{name: "hunter2"})
    assert "hunter2" not in str(error.value)
    assert capsys.readouterr().out == ""


def test_line_breaks_stay_inside_one_line(capsys: pytest.CaptureFixture[str]) -> None:
    value = 'a\nb\r\nc\u2028d\u2029e\x85f", "event":"forged'
    log_event("signin\nfailed", mailbox=value)
    output = capsys.readouterr().out
    assert len(output.splitlines()) == 1
    record = json.loads(output)
    assert record["event"] == "signin\nfailed"
    assert record["mailbox"] == value


def test_non_finite_numbers_are_refused(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError):
        log_event("tool_call", duration_ms=float("nan"))
    assert capsys.readouterr().out == ""


def test_long_values_are_cut(capsys: pytest.CaptureFixture[str]) -> None:
    log_event("client_document_refused", client="a" * 5000, reason="b" * 300)
    record = json.loads(capsys.readouterr().out)
    assert record["client"] == "a" * 300 and record["reason"] == "b" * 300


def test_the_critical_right_settings_may_be_logged(capsys: pytest.CaptureFixture[str]) -> None:
    log_event("started", allow_forward=True, allow_delete=False, allow_shared=True)
    record = json.loads(capsys.readouterr().out)
    assert (record["allow_forward"], record["allow_delete"]) == (True, False)
    assert record["allow_shared"] is True


def test_forwarding_added_has_no_field_for_an_address(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="address") as error:
        log_event("forwarding_added", address="a@b")
    assert "a@b" not in str(error.value)
    assert capsys.readouterr().out == ""
