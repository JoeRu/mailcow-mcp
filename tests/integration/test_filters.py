"""Filters in the test mailcow. Start with tests/integration/run.sh.

What a filter may contain is compared with Dovecot in test_sieve_compare.py.
"""

import asyncio
import json
import secrets
import smtplib
import tempfile
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from every_tool import FILTER_TOOLS
from helpers import ALICE, BOB, MakeFolder, Password, dovecot_entries, find, wait_for
from mcp_site import HttpSite, Storage, data, error, issue_tokens, oauth, running
from oauth_server import Documents
from test_server import Server

from mailcow_mcp.app import DATABASE
from mailcow_mcp.config import Permission, Settings
from mailcow_mcp.mail.compose import Outgoing, build
from mailcow_mcp.mail.errors import (
    CredentialsRejected,
    InvalidInput,
    MailError,
    NotFound,
    ScriptExists,
)
from mailcow_mcp.mail.imap import LOGIN_TIMEOUT, ImapSession
from mailcow_mcp.mail.sieve import ScriptSession
from mailcow_mcp.mail.sieve_rules import ALLOWED_EXTENSIONS
from mailcow_mcp.mail.smtp import SendResult, send
from mailcow_mcp.oauth.provider import Provider
from mailcow_mcp.store import Store
from mailcow_mcp.vault import load_server_secret

pytestmark = pytest.mark.mailcow


def clean(settings: Settings, password: str) -> None:
    with ScriptSession(settings, ALICE, password) as session:
        session._done(b'SETACTIVE ""', change=True)  # activate() cannot do that
        for script in session.scripts():
            session.delete(script.name)


@pytest.fixture
def scripts(settings: Settings, credentials: dict[str, str]) -> Iterator[ScriptSession]:
    """alice's scripts. There are none before and after each test."""
    password = credentials["ALICE_SIEVE"]
    with ScriptSession(settings, ALICE, password, timeout=120) as session:
        assert session.scripts() == [], "alice has filters that are not ours"
        try:
            yield session
        finally:
            clean(settings, password)


type Deliver = Callable[[str], None]


@pytest.fixture
def deliver(settings: Settings, credentials: dict[str, str], postfix_after_reload: None) -> Deliver:
    """Send mail from bob to alice through Postfix, as a mail program would."""

    def deliver(subject: str) -> None:
        out = Outgoing(sender=BOB, to=(ALICE,), subject=subject, text="text")
        message = build(out, None, datetime.now(UTC), settings)
        sent = asyncio.run(send(settings, BOB, credentials["BOB_NARROW"], message, [ALICE]))
        assert sent is SendResult.SENT

    return deliver


def wait_in(session: ImapSession, subject: str, folder: str) -> None:
    deadline = time.monotonic() + 30
    while not find(session, subject, folder):
        assert time.monotonic() < deadline, "the mail did not arrive in the folder"
        time.sleep(0.5)


# --- ScriptSession


def test_every_method(scripts: ScriptSession) -> None:
    assert scripts.extensions() >= ALLOWED_EXTENSIONS
    text = 'require "fileinto";\r\n# "Größe" {3+}\r\nkeep;\n'
    scripts.put("mcptest ä", text)
    assert scripts.get("mcptest ä") == text
    assert [(each.name, each.active) for each in scripts.scripts()] == [("mcptest ä", False)]
    scripts.activate("mcptest ä")
    assert [each.active for each in scripts.scripts()] == [True]
    assert scripts.check("keep;") is None
    assert "error" in (scripts.check('keep "a";') or "")

    with pytest.raises(NotFound):
        scripts.get("missing")
    with pytest.raises(NotFound):
        scripts.activate("missing")
    with pytest.raises(NotFound):
        scripts.delete("missing")
    with pytest.raises(NotFound):
        scripts.rename("missing", "other")
    with pytest.raises(InvalidInput, match="active"):
        scripts.delete("mcptest ä")
    scripts.put("other", "stop;")
    with pytest.raises(ScriptExists):
        scripts.rename("other", "mcptest ä")
    scripts.put("other", "keep;")  # overwrites
    assert scripts.get("other") == "keep;"
    scripts.delete("other")
    assert [each.name for each in scripts.scripts()] == ["mcptest ä"]


@pytest.mark.parametrize(
    "name", ["ü" * 100, "日" * 66 + "xx", "x" * 128, "a.b", '"\\', "日本", "..", " x "]
)
def test_unusual_names(name: str, scripts: ScriptSession) -> None:
    scripts.put(name, "keep;")
    scripts.activate(name)
    assert [(each.name, each.active) for each in scripts.scripts()] == [(name, True)]
    assert scripts.get(name) == "keep;"


def test_largest_script(scripts: ScriptSession) -> None:
    text = "# " + "ä" * (32 * 1024 - 5) + "\nkeep;"
    assert len(text.encode()) <= 64 * 1024
    scripts.put("large", text)
    assert scripts.get("large") == text


def test_renamed_and_refused(
    scripts: ScriptSession, session: ImapSession, folder: str, subject: str, deliver: Deliver
) -> None:
    """An active script stays active under its new name, and if the server refuses a new text."""
    text = f'require "fileinto"; fileinto "{folder}";'
    scripts.put("old", text)
    scripts.activate("old")
    scripts.rename("old", "new")
    assert [(each.name, each.active) for each in scripts.scripts()] == [("new", True)]
    with pytest.raises(MailError):
        scripts.put("new", "keep; nonsense;")
    assert scripts.get("new") == text
    deliver(subject)
    wait_in(session, subject, folder)
    assert find(session, subject) == []


# --- Sorting mail, with the tools


@pytest.fixture(scope="module")
def server() -> Iterator[Server]:
    with tempfile.TemporaryDirectory() as directory:
        server = Server(Path(directory))
        # The log has to be read all the time: the pipe can be small, and the server waits then.
        with ThreadPoolExecutor(1) as reader, running(server.env) as process:
            assert process.stdout
            reader.submit(process.stdout.read)
            yield server


def sign_in(site: HttpSite, password: str, *levels: str) -> str:
    storage = Storage()
    auth = oauth(site, storage, None, ALICE, password, *levels)
    tools = site.client(lambda client: client.list_tools(), "legacy", auth).tools
    assert [tool.name for tool in tools][-len(FILTER_TOOLS) :] == FILTER_TOOLS
    assert storage.tokens
    return Password(storage.tokens.access_token)


def quoted(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


type Use = Callable[[str], None]


@pytest.fixture
def use(
    server: Server, credentials: dict[str, str], scripts: ScriptSession
) -> Callable[[str], None]:
    """Store a script with the tools and activate it."""
    token = sign_in(server, credentials["ALICE_SIEVE"], "send", "filters")

    def use(script: str) -> None:
        arguments = {"name": "mcptest", "script": script, "replace": True}
        assert data(server.call(token, "check_sieve_script", {"script": script}))["valid"]
        assert data(server.call(token, "put_sieve_script", arguments))["status"] == "done"
        activated = data(server.call(token, "activate_sieve_script", {"name": "mcptest"}))
        assert activated["status"] == "done"
        # What Dovecot runs, not what we believe
        assert scripts.get("mcptest") == script

    return use


@pytest.mark.parametrize(
    "name", ["{} Größe", 'a "b" \\c {}', "{} ${{a}}", "{} ${{hex:41}}", "{} ${{unicode:41}} 日本"]
)
def test_mail_is_sorted(
    name: str,
    use: Use,
    session: ImapSession,
    make_folder: MakeFolder,
    subject: str,
    deliver: Deliver,
) -> None:
    folder = make_folder(name.format(f"mcptest-{secrets.token_hex(4)}"))
    use(
        'require ["fileinto", "imap4flags"];\n'
        f'if header :contains "subject" "invoice" {{ fileinto {quoted(folder)}; }}'
    )
    deliver(f"{subject} other")
    wait_for(session, f"{subject} other")
    assert find(session, subject, folder) == []
    deliver(f"{subject} invoice")
    wait_in(session, subject, folder)
    assert len(find(session, subject)) == 1  # the other one


def test_regular_expression(
    use: Use, session: ImapSession, folder: str, subject: str, deliver: Deliver
) -> None:
    """Dovecot reads bytes, so letters that are not ASCII need groups (spec, 5)."""
    expression = r"(^|[^[:alnum:]])gr(ü|u)ne rechnung +#?[0-9]{4,6} [a-zäöüß]+$"
    use(
        'require ["fileinto", "regex"];\n'
        f'if header :regex "subject" {quoted(expression)} {{ fileinto {quoted(folder)}; }}'
    )
    deliver(f"{subject} Grüne Rechnung 123 Größe")
    wait_for(session, f"{subject} Grüne Rechnung 123 Größe")
    deliver(f"{subject} Grüne Rechnung #12345 Größe")
    wait_in(session, subject, folder)
    assert [each.subject for each in find(session, subject, folder)] == [
        f"{subject} Grüne Rechnung #12345 Größe"
    ]


def test_flags(use: Use, session: ImapSession, folder: str, subject: str, deliver: Deliver) -> None:
    use(
        'require ["fileinto", "imap4flags"];\n'
        f'addflag "\\\\Flagged $Label1"; fileinto {quoted(folder)};'
    )
    deliver(subject)
    wait_in(session, subject, folder)
    session._imap.start(30)
    session._client.select_folder(folder, readonly=True)
    [flags] = session._client.get_flags(session._client.search()).values()
    assert {b"\\Flagged", b"$Label1"} <= set(flags)


def test_duplicate_loses_nothing(
    use: Use, session: ImapSession, subject: str, deliver: Deliver
) -> None:
    """mailcow's own filter, which runs after ours, discards what "duplicate" reports."""
    use('require ["duplicate", "imap4flags"];\nif duplicate { addflag "$Label1"; }')
    deliver(subject)
    wait_for(session, subject)


SPAM = 'header :contains "X-Spam-Flag" "YES"'


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        (None, {"Junk"}),
        # As long as the mail is kept, mailcow's own filter comes to its turn, too.
        ('if header "subject" "x" { fileinto "FOLDER"; }', {"Junk"}),
        ("stop;", {"Junk"}),
        ("keep;", {"Junk"}),
        ('fileinto :copy "FOLDER";', {"FOLDER", "Junk"}),
        # But not if a filter of the user has moved it.
        ('fileinto "FOLDER";', {"FOLDER"}),
        (f'if not {SPAM} {{ fileinto "FOLDER"; }}', {"Junk"}),
    ],
)
def test_spam_and_the_filters_of_mailcow(
    script: str | None,
    expected: set[str],
    use: Use,
    session: ImapSession,
    folder: str,
    subject: str,
) -> None:
    """mailcow's global filter puts mail with this header into Junk, after the user's filter."""
    if script:
        use('require ["fileinto", "copy"];\n' + script.replace("FOLDER", folder))
    with smtplib.LMTP("dovecot", 24, timeout=30) as lmtp:
        token = subject.split()[0]
        text = f"From: {BOB}\r\nTo: {ALICE}\r\nSubject: {token}\r\nX-Spam-Flag: YES\r\n\r\ntext\r\n"
        assert lmtp.sendmail(BOB, [ALICE], text) == {}
    # The mail has been stored when LMTP answers.
    places = {"INBOX": "INBOX", "Junk": "Junk", folder: "FOLDER"}
    assert {place for name, place in places.items() if find(session, token, name)} == expected


def test_automatic_reply_comes_once(
    use: Use, session: ImapSession, bob: ImapSession, subject: str, deliver: Deliver
) -> None:
    answer = f"{subject.split()[0]} reply"
    use(f'require "vacation";\nvacation :days 1 :subject "{answer}" "I am away.";')
    deliver(f"{subject} one")
    wait_for(session, subject)
    found = wait_for(bob, answer, ALICE)
    assert found.subject == answer
    deliver(f"{subject} two")
    deadline = time.monotonic() + 30
    while len(find(session, subject)) < 2:
        assert time.monotonic() < deadline
        time.sleep(0.5)
    time.sleep(5)
    assert len(find(bob, answer)) == 1


# --- Taking over SOGo's rules


def test_taken_over_rules_keep_working(
    server: Server,
    credentials: dict[str, str],
    scripts: ScriptSession,
    session: ImapSession,
    bob: ImapSession,
    folder: str,
    subject: str,
    deliver: Deliver,
) -> None:
    """As SOGo writes it, but stored directly, so this needs no SOGo. See test_sogo_rules.py."""
    theirs = (
        'require ["fileinto"];\r\n'
        f'if anyof (header :contains "subject" "{subject} sort") {{\r\n'
        f"    fileinto {quoted(folder)};\r\n    stop;\r\n}}\r\n"
        f'redirect "{BOB}";\r\nkeep;\r\n'
    )
    scripts.put("sogo", theirs)
    scripts.activate("sogo")
    access = sign_in(server, credentials["ALICE_SIEVE"], "filters")  # no right to forward

    def call(tool: str, **arguments: Any) -> Any:
        return server.call(access, tool, arguments)

    assert data(call("take_over_sogo_rules", name="ai"))["forwardings"] == [BOB]
    elsewhere = theirs.replace(BOB, "elsewhere@example.org")
    assert "redirect" in error(call("put_sieve_script", name="ai", script=elsewhere, replace=True))
    asked = data(call("activate_sieve_script", name="ai"))
    assert asked["decision"] == "decision_needed" and asked["forwardings"] == 1
    done = data(call("activate_sieve_script", name="ai", sogo_rules="taken_over"))
    assert done["status"] == "done" and not done["new_forwardings"]
    assert [each.name for each in scripts.scripts() if each.active] == ["ai"]
    assert scripts.get("sogo") == theirs

    deliver(f"{subject} sort")
    wait_in(session, f"{subject} sort", folder)
    deliver(f"{subject} other")
    wait_for(session, f"{subject} other")
    wait_for(bob, f"{subject} other", BOB)  # forwarded, with the sender as before


# --- What is refused


def test_forbidden_filter_is_not_stored(
    server: Server, credentials: dict[str, str], scripts: ScriptSession
) -> None:
    token = sign_in(server, credentials["ALICE_SIEVE"], "filters")
    for script in (
        f'redirect "{BOB}";',
        "discard;",
        'require "fileinto"; fileinto "No such folder";',
        'require "vacation"; vacation :days 1 "x";',  # needs Send
    ):
        assert not data(server.call(token, "check_sieve_script", {"script": script}))["valid"]
        text = error(server.call(token, "put_sieve_script", {"name": "x", "script": script}))
        assert "Line 1" in text and "Nothing was changed" in text
    assert scripts.scripts() == []


def test_script_from_another_program(
    server: Server, credentials: dict[str, str], scripts: ScriptSession
) -> None:
    """What the user set up elsewhere can be read, but neither changed nor activated."""
    foreign = f'redirect "{BOB}";'
    scripts.put("theirs", foreign)
    token = sign_in(server, credentials["ALICE_SIEVE"], "send", "filters")
    name = {"name": "theirs"}
    assert data(server.call(token, "get_sieve_script", name))["untrusted_script"] == foreign
    for tool, more in (
        ("activate_sieve_script", {}),
        ("delete_sieve_script", {}),
        ("rename_sieve_script", {"new_name": "x"}),
        ("put_sieve_script", {"script": "keep;", "replace": True}),
    ):
        assert "redirect" in error(server.call(token, tool, name | more))
    assert scripts.get("theirs") == foreign
    assert [each.active for each in scripts.scripts()] == [False]


def test_password_without_sieve(settings: Settings, credentials: dict[str, str]) -> None:
    """Connections made as if Sieve had been taken from the password, and as if it were gone.

    Before the second, other logins are refused, because Dovecot then delays its answers for
    longer than an ordinary login of this server may take.
    """
    with tempfile.TemporaryDirectory() as directory:
        server = Server(Path(directory))
        with running(server.env) as process:
            used = Settings.from_env(server.env)
            store = Store(used.data_dir / DATABASE)
            provider = Provider(used, store, load_server_secret(used.secret_dir), Documents())

            def connect(password: str) -> str:
                tokens = asyncio.run(
                    issue_tokens(provider, Permission.READ, ALICE, password, filters=True)
                )
                return Password(tokens["access_token"])

            def logins() -> set[tuple[str, str]]:
                """Dovecot's lines about ManageSieve, with their times."""
                time.sleep(3)
                lines = dovecot_entries(settings)
                return {each for each in lines if each[1].startswith("managesieve-login:")}

            narrow = connect(credentials["ALICE_NARROW"])
            wrong = connect(Password(secrets.token_hex(12)))
            store.close()
            before = logins()
            first = error(server.call(narrow, "list_sieve_scripts"))
            assert "does not allow managing filters" in first
            after = logins()
            [(_, refused)] = after - before
            assert "auth failed" in refused and ALICE in refused
            for tool in ("list_sieve_scripts", "get_sieve_capabilities"):
                assert "10 minutes" in error(server.call(narrow, tool))
            assert logins() <= after
            assert data(server.call(narrow, "list_folders"))["folders"]

            def refused_login() -> float:
                began = time.monotonic()
                with pytest.raises(CredentialsRejected):
                    ImapSession.login(settings, ALICE, secrets.token_hex(12), timeout=40)
                return time.monotonic() - began

            delays = [refused_login()]
            while delays[-1] < LOGIN_TIMEOUT + 1 and len(delays) < 10:
                delays.append(refused_login())
            print("Dovecot refuses after", *(f"{delay:.1f}" for delay in delays), "s")
            assert delays[-1] > LOGIN_TIMEOUT
            texts = []
            for _ in range(3):
                texts.append(error(server.call(wrong, "list_sieve_scripts")))
                if "sign in again" in texts[-1]:
                    break
            assert "sign in again" in texts[-1]
            assert all("Try again later" in text for text in texts[:-1])  # nothing else before
            ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            assert server.rpc(wrong, ping).status_code == 401
            # A login that works ends the delay, which would disturb the tests after this one.
            ImapSession.login(settings, ALICE, credentials["ALICE_NARROW"], timeout=40).close()
            process.terminate()
            out, _ = process.communicate(timeout=40)
    events = [json.loads(line) for line in out.splitlines()]
    calls: list[Any] = [each["outcome"] for each in events if each["event"] == "tool_call"]
    assert calls[:4] == ["sieve_not_allowed"] * 3 + ["ok"] and calls[-1] == "signed_out"
    assert set(calls[4:-1]) <= {"temporary"}


def test_calls_at_once_after_the_password_is_gone(
    settings: Settings, credentials: dict[str, str]
) -> None:
    """They cause one refused login to each service, because each delays all users' logins."""
    ImapSession.login(settings, ALICE, credentials["ALICE_NARROW"], timeout=40).close()

    def refused() -> set[tuple[str, str]]:
        time.sleep(3)
        return {each for each in dovecot_entries(settings) if "login:" in each[1]}

    with tempfile.TemporaryDirectory() as directory:
        server = Server(Path(directory))
        with running(server.env):
            used = Settings.from_env(server.env)
            store = Store(used.data_dir / DATABASE)
            provider = Provider(used, store, load_server_secret(used.secret_dir), Documents())
            tokens = [
                Password(
                    asyncio.run(
                        issue_tokens(provider, Permission.READ, mailbox, password, filters=True)
                    )["access_token"]
                )
                for mailbox, password in (
                    (ALICE, Password(secrets.token_hex(12))),
                    (BOB, credentials["BOB_NARROW"]),
                )
            ]
            store.close()
            before = refused()
            with ThreadPoolExecutor(5) as threads:
                began = time.monotonic()
                answers = threads.map(
                    lambda _: error(server.call(tokens[0], "list_sieve_scripts")), range(5)
                )
                assert all("sign in again" in answer for answer in answers)
                took = time.monotonic() - began
            began = time.monotonic()
            assert data(server.call(tokens[1], "list_folders"))["folders"]
            other = time.monotonic() - began
            lines = sorted(message for _, message in refused() - before if ALICE in message)
    print(f"\n[measured] five calls: {took:.1f} s, next call of another user: {other:.1f} s")
    assert [line.split(":")[0] for line in lines] == ["imap-login", "managesieve-login"]
    assert all("auth failed" in line for line in lines)
