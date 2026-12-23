"""Access to the test mailcow. Start with tests/integration/run.sh."""

import secrets
from collections.abc import Iterator

import pytest
from helpers import ALICE, RUN, MakeFolder, Password

from mailcow_mcp.config import Settings
from mailcow_mcp.mail.imap import ImapSession


@pytest.fixture(scope="session")
def credentials() -> dict[str, str]:
    lines = (RUN / "credentials.env").read_text().splitlines()
    pairs = (line.partition("=") for line in lines)
    return {name: Password(value.strip("'\"")) for name, _, value in pairs}


@pytest.fixture(scope="session")
def password(credentials: dict[str, str]) -> str:
    return credentials["ALICE_NARROW"]


@pytest.fixture(scope="session")
def settings() -> Settings:
    return Settings.from_env(
        {
            "MAILCOW_HOSTNAME": "mail.mcptest.example",
            "MCP_TLS_CA_FILE": str(RUN / "ca.pem"),
            "MCP_ATTACHMENT_MAX_MB": "1",
        }
    )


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
