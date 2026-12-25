"""ScriptSession against a scripted ManageSieve server on localhost."""

import base64
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from sieve_server import SILENCE, Server, make_settings

from mailcow_mcp.config import Settings
from mailcow_mcp.mail import sieve
from mailcow_mcp.mail.errors import (
    CertificateInvalid,
    InvalidInput,
    MailError,
    NotFound,
    OverQuota,
    ScriptExists,
    SieveNotAllowed,
    TemporaryFailure,
    TooLarge,
    Uncertain,
)
from mailcow_mcp.mail.sieve import ScriptName, ScriptSession
from mailcow_mcp.mail.sieve_rules import MAX_SCRIPT

MAILBOX = "user@example.org"
PASSWORD = "pässword"
SCRIPT = 'require "fileinto";\r\n# \\ and "quotes"\r\nOK "x"\r\nfileinto "Ärger";\r\n'
OK = b"OK\r\n"

Use = Callable[[ScriptSession], object]
CHANGES: dict[str, Use] = {
    "PUTSCRIPT": lambda session: session.put("secretname", "secretscript"),
    "SETACTIVE": lambda session: session.activate("secretname"),
    "DELETESCRIPT": lambda session: session.delete("secretname"),
    "RENAMESCRIPT": lambda session: session.rename("secretname", "secretother"),
}
READS: dict[str, Use] = {
    "LISTSCRIPTS": lambda session: session.scripts(),
    "GETSCRIPT": lambda session: session.get("secretname"),
    "CHECKSCRIPT": lambda session: session.check("secretscript"),
}
ALL = CHANGES | READS


@pytest.fixture
def server(certificate: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    server = Server(certificate)
    server.answers["AUTHENTICATE"] = b'OK "Logged in."\r\n'
    for command in CHANGES | {"CHECKSCRIPT": None, "LISTSCRIPTS": None}:
        server.answers[command] = OK
    server.answers["GETSCRIPT"] = literal(b"keep;\r\n") + b"\r\nOK\r\n"
    monkeypatch.setattr(sieve, "SIEVE_PORT", server.listener.getsockname()[1])
    yield server
    server.listener.close()


@pytest.fixture
def settings(certificate: Path) -> Settings:
    return make_settings(certificate)


def literal(data: bytes) -> bytes:
    return b"{%d}\r\n" % len(data) + data


def sent(text: str) -> str:
    return f"{{{len(text.encode())}+}}\r\n{text}"


def connect(settings: Settings, timeout: float = 5) -> ScriptSession:
    return ScriptSession(settings, MAILBOX, PASSWORD, timeout)


def assert_clean(error: BaseException) -> None:
    assert error.__context__ is None and error.__cause__ is None
    for text in (str(error), repr(error)):
        assert "secret" not in text and PASSWORD not in text


def failure(settings: Settings, use: Use, kind: type[MailError]) -> MailError:
    with connect(settings) as session, pytest.raises(kind) as caught:
        use(session)
    assert type(caught.value) is kind
    assert_clean(caught.value)
    return caught.value


# --- signing in


def test_sign_in_sends_no_address(server: Server, settings: Settings) -> None:
    with connect(settings):
        pass
    credentials = base64.b64encode(f"\0{MAILBOX}\0{PASSWORD}".encode()).decode()
    assert server.plain == ["STARTTLS"]
    assert server.commands == [f'AUTHENTICATE "PLAIN" "{credentials}"']
    assert server.hung_up.wait(2)


@pytest.mark.parametrize(
    ("answer", "kind"),
    [
        (b'NO "secret"\r\n', SieveNotAllowed),
        (b"NO (TRYLATER)\r\n", TemporaryFailure),
        (b"BYE\r\n", TemporaryFailure),
        (b"secret\r\n", TemporaryFailure),
        (b"", TemporaryFailure),
    ],
)
def test_failed_sign_in(
    server: Server, settings: Settings, answer: bytes, kind: type[MailError]
) -> None:
    server.answers["AUTHENTICATE"] = answer
    with pytest.raises(kind) as caught:
        connect(settings)
    assert type(caught.value) is kind
    assert_clean(caught.value)
    assert server.hung_up.wait(2)


def test_wrong_certificate(server: Server, settings: Settings) -> None:
    with pytest.raises(CertificateInvalid):
        connect(replace(settings, mail_hostname="other.example.org"))
    assert server.commands == []


def test_data_before_tls(server: Server, settings: Settings) -> None:
    server.answers["STARTTLS"] += OK
    with pytest.raises(TemporaryFailure):
        connect(settings)
    assert server.commands == []


def test_password_with_nul(server: Server, settings: Settings) -> None:
    with pytest.raises(InvalidInput):
        ScriptSession(settings, MAILBOX, "a\0b")
    assert server.plain == []


def test_extensions(server: Server, settings: Settings) -> None:
    server.answers["TLS"] = (
        b'"IMPLEMENTATION" "x"\r\n"Sieve" "fileinto  vacation"\r\n"SASL" "PLAIN"\r\nOK\r\n'
    )
    with connect(settings) as session:
        assert session.extensions() == {"fileinto", "vacation"}


def test_greeting_without_extensions_is_not_an_empty_list(
    server: Server, settings: Settings
) -> None:
    server.answers["TLS"] = b'"SASL" "PLAIN"\r\nOK\r\n'
    with connect(settings) as session, pytest.raises(TemporaryFailure):
        session.extensions()


# --- reading


def test_listing(server: Server, settings: Settings) -> None:
    tricky = 'x" ACTIVE\r\nOK\r\n{3}'
    server.answers["LISTSCRIPTS"] = (
        literal(tricky.encode())
        + b"\r\n"
        + b'"a \\"b\\" \\\\c" active\r\n'
        + b'"x ACTIVE"\r\n'
        + literal("Ärger".encode())
        + b"\r\nOK\r\n"
    )
    with connect(settings) as session:
        assert session.scripts() == [
            ScriptName(tricky, False),
            ScriptName('a "b" \\c', True),
            ScriptName("x ACTIVE", False),
            ScriptName("Ärger", False),
        ]
        assert not session.more_scripts
    assert server.commands[1] == "LISTSCRIPTS"
    assert "secret" not in repr(ScriptName("secret", True))


@pytest.mark.parametrize(("count", "more"), [(0, False), (100, False), (101, True), (500, True)])
def test_listing_is_cut_at_100(server: Server, settings: Settings, count: int, more: bool) -> None:
    lines = b"".join(b'"%03d%s"\r\n' % (number, b"x" * 100) for number in range(count))
    server.answers["LISTSCRIPTS"] = lines + OK
    with connect(settings) as session:
        names = [script.name[:3] for script in session.scripts()]
        assert names == [f"{number:03}" for number in range(min(count, 100))]
        assert session.more_scripts is more
        session.delete("x")  # the whole answer was read


def test_active_script_is_listed_even_if_it_comes_late(server: Server, settings: Settings) -> None:
    lines = b"".join(b'"%d"\r\n' % number for number in range(150))
    server.answers["LISTSCRIPTS"] = lines + b'"last" ACTIVE\r\nOK\r\n'
    with connect(settings) as session:
        scripts = session.scripts()
    assert len(scripts) == 100
    assert scripts[-1] == ScriptName("last", True)


@pytest.mark.parametrize(
    "answer",
    [
        b'"secret" PASSIVE\r\nOK\r\n',
        b'"secret"x\r\nOK\r\n',
        b'"secret\r\nOK\r\n',
        b"{2}\r\nsecret\r\nOK\r\n",
        b'"secret"\r\n',
        b'"secret"\r\nBYE\r\n',
    ],
)
def test_broken_listing(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["LISTSCRIPTS"] = answer
    server.close_after = "LISTSCRIPTS"
    failure(settings, READS["LISTSCRIPTS"], TemporaryFailure)


def test_name_that_is_not_utf8(server: Server, settings: Settings) -> None:
    server.answers["LISTSCRIPTS"] = b'"secret\xff"\r\nOK\r\n'
    failure(settings, READS["LISTSCRIPTS"], MailError)


@pytest.mark.parametrize(
    "answer",
    [
        literal(SCRIPT.encode()) + b"\r\nOK\r\n",
        literal(SCRIPT.encode()) + b'\r\nOK (WARNINGS) "x"\r\n',
    ],
)
def test_get_returns_the_text_as_stored(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["GETSCRIPT"] = answer
    with connect(settings) as session:
        assert session.get('my "filter"') == SCRIPT
    name = 'my "filter"'
    assert server.commands[1] == f"GETSCRIPT {sent(name)}"


def test_get_of_a_quoted_string(server: Server, settings: Settings) -> None:
    server.answers["GETSCRIPT"] = b'"# \\"a\\" \\\\"\r\nOK\r\n'
    with connect(settings) as session:
        assert session.get("x") == '# "a" \\'


@pytest.mark.parametrize(
    "answer",
    [OK, b'"a"\r\n"b"\r\nOK\r\n', b'"a" ACTIVE\r\nOK\r\n', b'"a"\r\nBYE\r\n', b""],
)
def test_get_with_an_unclear_answer(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["GETSCRIPT"] = answer
    server.close_after = "GETSCRIPT"
    failure(settings, READS["GETSCRIPT"], TemporaryFailure)


def test_get_of_a_text_that_is_not_utf8(server: Server, settings: Settings) -> None:
    server.answers["GETSCRIPT"] = literal(b"# secret \xff") + b"\r\nOK\r\n"
    failure(settings, READS["GETSCRIPT"], MailError)


def test_get_of_the_largest_script(server: Server, settings: Settings) -> None:
    script = b"#" * MAX_SCRIPT
    server.answers["GETSCRIPT"] = literal(script) + b'\r\nOK "done"\r\n'
    with connect(settings) as session:
        assert session.get("x") == script.decode()
        # The larger limit was only for that.
        server.answers["CHECKSCRIPT"] = b"NO " + literal(b"x" * 20_000) + b"\r\n"
        with pytest.raises(TemporaryFailure):
            session.check("keep;")


@pytest.mark.parametrize(
    "answer",
    [
        literal(b"#" * (MAX_SCRIPT + 1)) + b"\r\nOK\r\n",
        literal(b"#" * (MAX_SCRIPT + 2000)) + b"\r\nOK\r\n",
        b"{1048576}\r\n",
        b'"' + b"#" * (MAX_SCRIPT + 2000) + b'"\r\nOK\r\n',
    ],
)
def test_get_of_a_larger_script(server: Server, settings: Settings, answer: bytes) -> None:
    server.answers["GETSCRIPT"] = answer
    error = failure(settings, READS["GETSCRIPT"], TooLarge)
    assert "script" in str(error) and "attachment" not in str(error)


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (OK, None),
        (b'OK (WARNINGS) "line 1: odd"\r\n', None),
        (b'NO "line 1: \\"x\\""\r\n', 'line 1: "x"'),
        (b"NO " + literal(b"line 1: a\r\nline 2: b") + b"\r\n", "line 1: a\r\nline 2: b"),
        (b'NO (QUOTA/MAXSIZE) "too big"\r\n', "too big"),
        (b'NO "\xff"\r\n', "\ufffd"),
        (b"NO\r\n", "The mail server refused the script."),
        (b'NO ""\r\n', "The mail server refused the script."),
    ],
)
def test_check(server: Server, settings: Settings, answer: bytes, message: str | None) -> None:
    server.answers["CHECKSCRIPT"] = answer
    with connect(settings) as session:
        assert session.check(SCRIPT) == message
    assert server.commands[1] == f"CHECKSCRIPT {sent(SCRIPT)}"


def test_check_that_could_not_be_done(server: Server, settings: Settings) -> None:
    server.answers["CHECKSCRIPT"] = b'NO (TRYLATER) "secret"\r\n'
    failure(settings, READS["CHECKSCRIPT"], TemporaryFailure)


# --- changing


def test_commands_of_the_changes(server: Server, settings: Settings) -> None:
    with connect(settings) as session:
        session.put('a "b" \\', SCRIPT)
        session.activate("Ärger")
        session.delete("x\u00a0y")
        session.rename("old", "n" * 128)
        session.delete("ü" * 100)
    assert server.commands[1:] == [
        f"PUTSCRIPT {sent('a ' + chr(34) + 'b' + chr(34) + ' ' + chr(92))} {sent(SCRIPT)}",
        f"SETACTIVE {sent('Ärger')}",
        f"DELETESCRIPT {sent('x' + chr(160) + 'y')}",
        f"RENAMESCRIPT {sent('old')} {sent('n' * 128)}",
        f"DELETESCRIPT {sent('ü' * 100)}",
    ]


@pytest.mark.parametrize(
    "name",
    [
        *("", "n" * 129, "a\r\nb", "a\0", "a\x7f", "a\x85", "a/b", "ü" * 101, "secret\ud800"),
        *("a\u2028b", "a\u2029"),
    ],
)
def test_bad_name_is_not_sent(server: Server, settings: Settings, name: str) -> None:
    uses: list[Use] = [
        lambda session: session.get(name),
        lambda session: session.put(name, "keep;"),
        lambda session: session.activate(name),
        lambda session: session.delete(name),
        lambda session: session.rename(name, "x"),
        lambda session: session.rename("x", name),
    ]
    with connect(settings) as session:
        for use in uses:
            with pytest.raises(InvalidInput) as caught:
                use(session)
            assert_clean(caught.value)
    assert len(server.commands) == 1


@pytest.mark.parametrize("name", ["ü" * 101, "日" * 67, "\U0001f600" * 51])
def test_name_with_too_many_bytes(server: Server, settings: Settings, name: str) -> None:
    """Dovecot would say TRYLATER, which sounds as if it could work some time."""
    text = failure(settings, lambda session: session.get(name), InvalidInput).user_message
    assert "200 bytes" in text and "ä" in text
    text = failure(settings, lambda session: session.get("ä" * 129), InvalidInput).user_message
    assert "128 characters" in text


def test_text_that_cannot_be_encoded_is_not_sent(server: Server, settings: Settings) -> None:
    failure(settings, lambda session: session.put("x", "secret\ud800"), InvalidInput)
    failure(settings, lambda session: session.check("secret\ud800"), InvalidInput)
    assert not any("SCRIPT" in command for command in server.commands)


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        (b"(NONEXISTENT)", NotFound),
        (b"(nonexistent)", NotFound),
        (b"(ALREADYEXISTS)", ScriptExists),
        (b"(ACTIVE)", InvalidInput),
        (b"(QUOTA)", OverQuota),
        (b"(QUOTA/MAXSCRIPTS)", OverQuota),
        (b"(QUOTA/MAXSIZE)", OverQuota),
        (b"(TRYLATER)", TemporaryFailure),
        (b"(SOMETHING)", MailError),
        (b'(TAG "NONEXISTENT")', MailError),
        (b"", MailError),
    ],
)
@pytest.mark.parametrize("command", [*CHANGES, "LISTSCRIPTS", "GETSCRIPT"])
def test_clear_no(
    server: Server, settings: Settings, command: str, code: bytes, kind: type[MailError]
) -> None:
    server.answers[command] = b" ".join(filter(None, [b"NO", code, b'"secret"'])) + b"\r\n"
    with connect(settings) as session:
        with pytest.raises(kind) as caught:
            ALL[command](session)
        assert type(caught.value) is kind
        assert_clean(caught.value)
        assert "folder" not in str(caught.value)
        session.activate("x") if command != "SETACTIVE" else session.delete("x")


UNCLEAR = [b"", b"BYE\r\n", b"BYE (TRYLATER)\r\n", b"secret\r\n", b"OK", b'"secret"\r\nOK\r\n']
UNCLEAR += [b"OK {3}\r\nabcJUNK\r\n", b"NO {3}\r\nabc {3}\r\nabc\r\n"]


@pytest.mark.parametrize("answer", [*UNCLEAR, SILENCE, b"NO " + b"x" * 20_000 + b"\r\n"])
@pytest.mark.parametrize("command", CHANGES)
def test_unclear_answer_to_a_change(
    server: Server, settings: Settings, command: str, answer: bytes
) -> None:
    server.answers[command] = answer
    if answer != SILENCE:
        server.close_after = command
    with connect(settings, timeout=1) as session:
        with pytest.raises(Uncertain) as caught:
            CHANGES[command](session)
        assert_clean(caught.value)
        assert "filter" in str(caught.value)
        assert server.commands[-1].startswith(command)


@pytest.mark.parametrize("command", ALL)
def test_session_is_not_used_after_an_unclear_answer(
    server: Server, settings: Settings, command: str
) -> None:
    """The next answer could belong to this command."""
    server.answers[command] = b"what\r\n"
    with connect(settings) as session:
        with pytest.raises(TemporaryFailure):
            ALL[command](session)
        for use in ALL.values():
            with pytest.raises(TemporaryFailure) as caught:
                use(session)
            assert type(caught.value) is TemporaryFailure
    assert len(server.commands) == 2


@pytest.mark.parametrize("command", ALL)
def test_connection_lost_before_the_command(
    server: Server, settings: Settings, command: str
) -> None:
    server.close_after = "AUTHENTICATE"
    with connect(settings) as session:
        assert server.hung_up.wait(2)
        with pytest.raises(TemporaryFailure) as caught:
            ALL[command](session)
    assert type(caught.value) is TemporaryFailure
    assert_clean(caught.value)


def test_connection_lost_while_a_script_is_sent(server: Server, settings: Settings) -> None:
    server.close_within = 1000
    with connect(settings) as session:
        with pytest.raises(Uncertain) as caught:
            session.put("secretname", "#" + "x" * (MAX_SCRIPT - 1))
        assert_clean(caught.value)
        for use in ALL.values():
            with pytest.raises(TemporaryFailure):
                use(session)
    assert len(server.commands) == 1


@pytest.mark.parametrize("command", ALL)
def test_mistake_in_our_code_is_not_hidden(
    server: Server, settings: Settings, command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def status(_: bytes) -> None:
        raise KeyError("a mistake")

    with connect(settings) as session:
        with monkeypatch.context() as patch:
            patch.setattr(session._connection, "_status", status)
            with pytest.raises(KeyError):
                ALL[command](session)
        for use in ALL.values():  # an answer may be left
            with pytest.raises(TemporaryFailure):
                use(session)
    assert len(server.commands) == 2


@pytest.mark.parametrize("extra", [OK, b'BYE "secret"\r\n', b"x"])
@pytest.mark.parametrize("separately", [False, True])
def test_data_that_nobody_asked_for_is_not_taken_as_an_answer(
    server: Server, settings: Settings, extra: bytes, separately: bool
) -> None:
    if separately:  # in another TLS record, so it is not read together with the answer
        server.after["AUTHENTICATE"] = extra
    else:
        server.answers["AUTHENTICATE"] += extra
    with connect(settings) as session:
        if separately:
            assert server.said_more.wait(2)
        with pytest.raises(TemporaryFailure) as caught:
            session.delete("secretname")
    assert type(caught.value) is TemporaryFailure
    assert len(server.commands) == 1


def test_no_time_left_before_a_change(server: Server, settings: Settings) -> None:
    with connect(settings, timeout=5) as session:
        session._connection._deadline = 0
        with pytest.raises(TemporaryFailure) as caught:
            session.delete("x")
    assert type(caught.value) is TemporaryFailure
    assert len(server.commands) == 1


@pytest.mark.parametrize("command", CHANGES)
def test_interrupted_change(server: Server, settings: Settings, command: str) -> None:
    server.answers[command] = SILENCE
    with connect(settings, timeout=30) as session:
        timer = threading.Timer(0.3, session.interrupt)
        timer.start()
        started = time.monotonic()
        with pytest.raises(Uncertain) as caught:
            CHANGES[command](session)
        assert time.monotonic() - started < 10
    assert_clean(caught.value)


@pytest.mark.parametrize("command", ALL)
def test_nothing_is_sent_after_an_interruption(
    server: Server, settings: Settings, command: str
) -> None:
    with connect(settings) as session:
        session.interrupt()
        with pytest.raises(TemporaryFailure) as caught:
            ALL[command](session)
    assert type(caught.value) is TemporaryFailure and len(server.commands) == 1
