"""Access to the test mailcow. Start with tests/integration/run.sh."""

import asyncio
import secrets
import sys
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path

import kinds
import pytest
from helpers import ALICE, BOB, RUN, MakeFolder, Password

from mailcow_mcp.config import Settings
from mailcow_mcp.mail.errors import TemporaryFailure
from mailcow_mcp.mail.imap import ImapSession
from mailcow_mcp.mail.smtp import check_login

# For the HTTP client that the tests of the whole application use.
sys.path.append(str(Path(__file__).parents[1] / "unit"))


def pytest_configure(config: pytest.Config) -> None:
    if capture := config.pluginmanager.getplugin("capturemanager"):
        kinds.visible = capture.global_and_fixture_disabled


def skip_without_stack() -> None:
    """run.sh mounts these files. Elsewhere there is no test mailcow to test with."""
    if not (RUN / "credentials.env").exists():
        pytest.skip("no test mailcow: start with tests/integration/run.sh")


@pytest.fixture(scope="session")
def credentials() -> dict[str, str]:
    skip_without_stack()
    lines = (RUN / "credentials.env").read_text().splitlines()
    pairs = (line.partition("=") for line in lines)
    return {name: Password(value.strip("'\"")) for name, _, value in pairs}


@pytest.fixture(scope="session")
def password(credentials: dict[str, str]) -> str:
    return credentials["ALICE_NARROW"]


@pytest.fixture(scope="session")
def settings() -> Settings:
    skip_without_stack()
    return Settings.from_env(
        {
            "MAILCOW_HOSTNAME": "mail.mcptest.example",
            "MCP_TLS_CA_FILE": str(RUN / "ca.pem"),
            "MCP_ATTACHMENT_MAX_MB": "1",
        }
    )


@pytest.fixture(scope="session")
def postfix_after_reload(settings: Settings, credentials: dict[str, str]) -> None:
    """Reloading Dovecot cuts Postfix's connection to it, which the next login notices. run.sh and
    the tests before this run may have done that."""
    with suppress(TemporaryFailure):
        asyncio.run(check_login(settings, ALICE, credentials["ALICE_NARROW"]))


@pytest.fixture
def session(settings: Settings, password: str) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, ALICE, password)
    yield session
    session.close()


@pytest.fixture
def make_folder(settings: Settings, password: str) -> Iterator[MakeFolder]:
    """Create folders and delete them afterwards."""
    session = ImapSession.login(settings, ALICE, password)
    session._imap.start(600)
    created = []

    def make(name: str) -> str:
        session._client.create_folder(name)
        created.append(name)
        return name

    yield make
    session._imap.start(600)
    for name in reversed(created):
        session._client.delete_folder(name)
    session.close()


@pytest.fixture
def folder(make_folder: MakeFolder) -> str:
    return make_folder(f"mcptest-{secrets.token_hex(4)}")


@pytest.fixture
def bob(settings: Settings, credentials: dict[str, str]) -> Iterator[ImapSession]:
    session = ImapSession.login(settings, BOB, credentials["BOB_NARROW"])
    yield session
    session.close()


@pytest.fixture
def subject(settings: Settings, credentials: dict[str, str]) -> Iterator[str]:
    """A subject of its own for each test. Everything with it is deleted afterwards."""
    token = f"mcptest-{secrets.token_hex(6)}"
    yield f"{token} Größe"
    for mailbox, name in ((ALICE, "ALICE_NARROW"), (BOB, "BOB_NARROW")):
        session = ImapSession.login(settings, mailbox, credentials[name])
        for folder in session.folders():
            session._imap.start(30)
            session._client.select_folder(folder.name)
            if found := session._client.search(["SUBJECT", token]):
                session._client.add_flags(found, [rb"\Deleted"], silent=True)
                session._client.uid_expunge(found)
        session.close()
