"""The application as a whole: HTTP rules, background jobs and complete sessions."""

import asyncio
import json
import logging
import re
import socket
import sqlite3
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, get_args

import httpx2
import pytest
from mcp_site import (
    IP,
    MID,
    MODES,
    ORIGIN,
    McpSite,
    Storage,
    data,
    make_settings,
    message,
    oauth,
    summary,
    wait_until,
)
from oauth_server import CLIENT_URL, PASSWORD, URL, events
from signin_site import MAILBOX

from mailcow_mcp import logging as event_log
from mailcow_mcp.app import Jobs, create_app
from mailcow_mcp.config import ConfigError, Permission
from mailcow_mcp.mail import ids
from mailcow_mcp.mail.imap import Address
from mailcow_mcp.oauth.errors import REASONS, Rejected
from mailcow_mcp.signin import forwarding

type Capture = pytest.CaptureFixture[str]

PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


# --- complete sessions


@pytest.mark.parametrize("client_url", [CLIENT_URL, None])
@pytest.mark.parametrize("mode", MODES)
def test_from_discovery_to_tool_calls(
    mode: str, client_url: str | None, mcp: McpSite, capsys: Capture
) -> None:
    storage = Storage()

    async def use(client: Any) -> Any:
        assert client.protocol_version == ("2025-11-25" if mode == "legacy" else mode)
        assert len((await client.list_tools()).tools) == 17
        return await client.call_tool("list_folders", {})

    auth = oauth(mcp, storage, client_url, MAILBOX, PASSWORD, "organise")
    assert data(mcp.client(use, mode, auth))["folders"]
    assert storage.tokens and storage.tokens.scope == "mail:read mail:organise"
    registered = [] if client_url else ["client_registered"]
    assert [event["event"] for event in events(capsys)] == [*registered, "signin_ok", "tool_call"]


def test_log_of_a_session_contains_nothing_private(mcp: McpSite, capsys: Capture) -> None:
    mcp.mailbox.answers["message"] = message(
        summary=summary(subject="PRIVATE", sender=Address("PRIVATE", "private@else.example")),
        body="PRIVATE",
    )
    storage = Storage()
    seen: list[str] = []

    async def use(client: Any) -> None:
        await client.call_tool("search_messages", {"subject": "PRIVATE", "folder": "PRIVATE"})
        await client.call_tool("read_message", {"id": ids.encode(MID)})
        await client.call_tool("save_draft", {"to": ["private@else.example"], "text": "PRIVATE"})
        await client.call_tool("PRIVATE", {"PRIVATE": "PRIVATE"})
        await client.call_tool("list_folders", {"PRIVATE": "PRIVATE"})

    for mode in MODES:
        auth = oauth(mcp, storage, CLIENT_URL, MAILBOX, PASSWORD, "organise")
        mcp.client(use, mode, auth)
        assert storage.tokens and storage.tokens.refresh_token
        seen += [storage.tokens.access_token, storage.tokens.refresh_token]
    mcp.rpc("PRIVATE", LIST)
    mcp.request("POST", "/mcp", headers={"Host": "private.example"})
    mcp.request("POST", "/mcp", headers={"Origin": "https://private.example"})
    form = {"client_id": CLIENT_URL, "token": storage.tokens.refresh_token}  # type: ignore[union-attr]
    mcp.request("POST", "/mcp/revoke", data=form)
    output = capsys.readouterr()
    assert output.err == ""
    for secret in [*seen, PASSWORD, "correct horse"]:
        assert secret not in output.out
    assert "private" not in output.out.lower()
    names = {json.loads(line)["event"] for line in output.out.splitlines()}
    assert names == {
        *("signin_ok", "tool_call", "token_rejected", "request_rejected", "connection_ended"),
        *("connection_created", "client_document_fetched"),
    }


# --- HTTP


def rejected(reason: str) -> list[dict[str, Any]]:
    return [{"event": "request_rejected", "ip": IP, "reason": reason}]


def test_401_names_the_metadata(mcp: McpSite, capsys: Capture) -> None:
    answer = mcp.rpc(None, LIST)
    assert answer.status_code == 401
    challenge = answer.headers["www-authenticate"]
    metadata = f"{ORIGIN}/.well-known/oauth-protected-resource/mcp"
    assert challenge.startswith("Bearer ") and f'resource_metadata="{metadata}"' in challenge
    assert "error" not in challenge and events(capsys) == []
    document = mcp.request("GET", "/.well-known/oauth-protected-resource/mcp").json()
    assert document["resource"] == URL and document["authorization_servers"] == [URL]

    answer = mcp.rpc("wrong", LIST)
    assert (
        answer.status_code == 401 and 'error="invalid_token"' in answer.headers["www-authenticate"]
    )
    assert f'resource_metadata="{metadata}"' in answer.headers["www-authenticate"]
    assert events(capsys) == [{"event": "token_rejected", "ip": IP, "reason": "token_invalid"}]


@pytest.mark.parametrize("allowed", [False, True])
def test_401_names_the_scopes(allowed: bool, tmp_path: Path, mailbox: Any) -> None:
    settings = make_settings(tmp_path, MCP_ALLOW_FILTERS="true" if allowed else "false")
    site = McpSite(settings, mailbox)
    with site.serve():
        challenge = site.rpc(None, LIST).headers["www-authenticate"]
    site.store.close()
    filters = " mail:filters" * allowed
    critical = " mail:filters:forward mail:filters:delete" * allowed + " mail:shared"
    scopes = "mail:read mail:organise mail:send" + filters + critical
    assert f'scope="{scopes}"' in challenge


def test_401_names_contacts_with_the_setting_and_the_gate(tmp_path: Path, mailbox: Any) -> None:
    settings = make_settings(tmp_path, MCP_ALLOW_CONTACTS="true", MCP_GATE="gate")
    site = McpSite(settings, mailbox)
    with site.serve():
        challenge = site.rpc(None, LIST).headers["www-authenticate"]
    site.store.close()
    scopes = "mail:read mail:organise mail:send mail:filters contacts:read"
    critical = "mail:filters:forward mail:filters:delete mail:shared"
    assert f'scope="{scopes} {critical}"' in challenge


def test_expired_token(mcp: McpSite, capsys: Capture) -> None:
    token = mcp.token()
    assert mcp.rpc(token, LIST).status_code == 200
    mcp.clock.now += 3601
    assert mcp.rpc(token, LIST).status_code == 401
    assert events(capsys)[-1]["reason"] == "token_invalid"


PATHS = [
    *("/mcp", "/mcp/authorize", "/mcp/signin", "/mcp/token", "/mcp/register", "/mcp/revoke"),
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server/mcp",
    "/other",
]


@pytest.mark.parametrize("path", PATHS)
def test_wrong_host(path: str, mcp: McpSite, capsys: Capture) -> None:
    hosts = ["other.example", "mail.example.org:8443", "mail.example.org.", "", "127.0.0.1"]
    for host in hosts:
        assert mcp.request("GET", path, headers={"Host": host}).status_code == 421, host
        assert events(capsys) == rejected("host_refused")


def test_host_with_other_spelling(mcp: McpSite) -> None:
    for host in ("MAIL.example.org", "mail.example.org:443"):
        answer = mcp.request(
            "GET", "/.well-known/oauth-protected-resource/mcp", headers={"Host": host}
        )
        assert answer.status_code == 200


def test_host_with_a_port(tmp_path: Path, mailbox: Any) -> None:
    url = "https://mail.example.org:8443/mcp"
    site = McpSite(make_settings(tmp_path, MCP_PUBLIC_URL=url), mailbox)
    with site.serve():
        for host, status in (("mail.example.org:8443", 401), ("mail.example.org", 421)):
            headers = {"Host": host, "Origin": "https://mail.example.org:8443"}
            assert site.request("POST", "/mcp", headers=headers).status_code == status


@pytest.mark.parametrize(
    "origin",
    ["https://other.example", "null", "http://mail.example.org", "https://mail.example.org.x"],
)
def test_wrong_origin(origin: str, mcp: McpSite, capsys: Capture) -> None:
    token = mcp.token()
    assert mcp.rpc(token, LIST, Origin=origin).status_code == 403
    assert events(capsys) == rejected("origin_refused")
    assert mcp.rpc(token, LIST, Origin=ORIGIN).status_code == 200


def test_other_endpoints_keep_their_origin_rules(mcp: McpSite) -> None:
    foreign = {"Origin": "https://inspector.example"}
    for path in PATHS[6:8]:
        answer = mcp.request("GET", path, headers=foreign)
        assert answer.status_code == 200 and answer.headers["access-control-allow-origin"] == "*"
    answer = mcp.request("POST", "/mcp/token", headers=foreign, data={"x": "y"})
    assert answer.status_code == 401 and answer.headers["access-control-allow-origin"] == "*"


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT", "HEAD", "OPTIONS"])
def test_mcp_accepts_only_post(method: str, mcp: McpSite, capsys: Capture) -> None:
    for version in ("2025-11-25", "2026-07-28"):
        answer = mcp.request(
            method,
            "/mcp",
            headers={
                "Authorization": f"Bearer {mcp.token()}",
                "Accept": "text/event-stream",
                "MCP-Protocol-Version": version,
            },
        )
        assert answer.status_code == 405 and answer.headers["allow"] == "POST"
        assert events(capsys) == rejected("method_refused")


@pytest.mark.parametrize("path", ["/mcp/token", "/mcp/signin", "/mcp/authorize"])
def test_wrong_methods_are_logged_once(path: str, mcp: McpSite, capsys: Capture) -> None:
    assert mcp.request("DELETE", path).status_code == 405
    assert events(capsys) == rejected("method_refused")


def test_large_bodies(mcp: McpSite, capsys: Capture) -> None:
    token = mcp.token()
    limit = 1024 * 1024
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    filler = json.dumps(PING).encode()
    fits = filler + b" " * (limit - len(filler))
    assert mcp.request("POST", "/mcp", headers=headers, content=fits).status_code == 200

    async def chunks() -> Any:
        for _ in range(17):
            yield b" " * (64 * 1024)

    for content in (fits + b" ", chunks()):
        answer = mcp.request("POST", "/mcp", headers=headers, content=content)
        assert answer.status_code == 413
        connection = mcp.services.provider.credentials(token).connection_id
        (event,) = events(capsys)
        assert [event] == [rejected("request_too_large")[0] | {"connection": connection}]
    # Without a token, nothing is read.
    del headers["Authorization"]
    assert mcp.request("POST", "/mcp", headers=headers, content=fits + b" ").status_code == 401


@pytest.mark.parametrize("path", ["/mcp", "/healthz", "/mcp/signin"])
def test_large_headers(path: str, mcp: McpSite, capsys: Capture) -> None:
    """Without h11, which refuses only headers that arrive in several pieces."""

    async def get(size: int) -> int:
        transport = httpx2.ASGITransport(app=mcp.app, client=("10.1.2.3", 1))
        async with httpx2.AsyncClient(transport=transport, base_url=ORIGIN) as http:
            headers = {"X-Real-IP": IP, "X-Filler": "x" * size}
            return int((await http.get(path, headers=headers)).status_code)

    assert asyncio.run(get(33_000)) == 431
    assert events(capsys) == rejected("request_too_large")
    assert asyncio.run(get(31_000)) != 431


def test_h11_refuses_large_headers_without_an_event(mcp: McpSite, capsys: Capture) -> None:
    with socket.create_connection(("127.0.0.1", mcp.port), 10) as sock:
        sock.sendall(b"GET /mcp HTTP/1.1\r\nHost: mail.example.org\r\nX-Filler: " + b"x" * 33_000)
        assert sock.recv(100).startswith(b"HTTP/1.1 400 ")
    assert events(capsys) == []


def test_too_many_requests(mcp: McpSite, monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    monkeypatch.setattr("mailcow_mcp.endpoint.MAX_REQUESTS", 2)
    gate = threading.Event()
    mcp.mailbox.answers["folders"] = lambda session: gate.wait(30) and []
    token = mcp.token()
    threads = [
        threading.Thread(target=mcp.call, args=(token, "list_folders"), daemon=True)
        for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    wait_until(lambda: len(mcp.mailbox.called("folders")) == 2)
    answer = mcp.rpc(token, LIST)
    assert answer.status_code == 503 and answer.headers["retry-after"]
    assert events(capsys) == rejected("server_busy")
    assert mcp.request("GET", "/healthz", {}).status_code == 200
    gate.set()
    for thread in threads:
        thread.join(30)
    assert mcp.rpc(token, LIST).status_code == 200


def test_too_many_connections(
    mcp: McpSite, monkeypatch: pytest.MonkeyPatch, library_logs: None, capsys: Capture
) -> None:
    """uvicorn refuses them itself, before anything knows the client's address."""
    monkeypatch.setattr(mcp.server.config, "limit_concurrency", 1)
    assert mcp.request("GET", "/mcp/authorize").status_code == 503
    assert events(capsys) == [{"event": "request_rejected", "ip": None, "reason": "server_busy"}]


def test_sign_ins_cannot_take_the_places_of_mail(
    mcp: McpSite, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    monkeypatch.setattr("mailcow_mcp.endpoint.MAX_REQUESTS", 2)
    gate = threading.Event()
    waiting: list[None] = []

    async def fetch(url: str) -> Any:
        waiting.append(None)
        while not gate.is_set():
            await asyncio.sleep(0.01)
        raise Rejected("client_unreachable")

    monkeypatch.setattr(mcp.provider._fetcher, "fetch", fetch)
    path = "/mcp/authorize?client_id=https://slow.example/c"
    threads = [
        threading.Thread(target=mcp.request, args=("GET", path), daemon=True) for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    wait_until(lambda: len(waiting) == 2)
    assert mcp.request("GET", path).status_code == 503
    assert events(capsys) == rejected("server_busy")
    assert mcp.rpc(mcp.token(), LIST).status_code == 200
    assert mcp.request("POST", "/mcp/token").status_code == 400
    gate.set()
    for thread in threads:
        thread.join(30)


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28", None])
def test_batches_are_refused(version: str | None, mcp: McpSite) -> None:
    answer = mcp.rpc(mcp.token(), [PING, LIST], version)
    assert answer.status_code == 400 and "result" not in answer.text


def test_unknown_protocol_version(mcp: McpSite) -> None:
    answer = mcp.rpc(mcp.token(), LIST, "2099-01-01")
    assert answer.status_code == 400 and "error" in answer.json()


def test_answers_are_not_cached(mcp: McpSite) -> None:
    answer = mcp.rpc(mcp.token(), LIST)
    assert answer.headers["cache-control"] == "no-store"
    assert "mcp-session-id" not in answer.headers and "server" not in answer.headers


def test_store_that_fails_is_no_401(
    mcp: McpSite, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    async def fail(_: str) -> None:
        raise Rejected("storage_unavailable")

    monkeypatch.setattr(mcp.provider, "verify_token", fail)
    assert mcp.rpc("x", LIST).status_code == 503
    assert events(capsys) == [
        {"event": "oauth_rejected", "ip": IP, "reason": "storage_unavailable"}
    ]


def test_health(mcp: McpSite, capsys: Capture) -> None:
    answer = mcp.request("GET", "/healthz", {}, headers={"Host": "localhost:8080"})
    assert (answer.status_code, answer.json()) == (200, {"status": "ok"})
    assert mcp.request("GET", "/healthz").status_code == 404  # through nginx
    assert mcp.mailbox.logins == [] and events(capsys) == []


def test_health_only_for_private_peers(tmp_path: Path, mailbox: Any) -> None:
    app = create_app(make_settings(tmp_path))
    for peer, status in (("10.1.2.3", 200), ("8.8.8.8", 404)):
        transport = httpx2.ASGITransport(app=app, client=(peer, 1))

        async def get(transport: Any = transport) -> int:
            async with httpx2.AsyncClient(transport=transport, base_url="http://x") as http:
                return int((await http.get("/healthz")).status_code)

        assert asyncio.run(get()) == status
    app.state.services.store.close()


# --- background jobs


class Sleeps:
    """Records waiting times instead of waiting, and ends the job after some of them."""

    def __init__(self, count: int) -> None:
        self.count = count
        self.seconds: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.seconds.append(seconds)
        if len(self.seconds) == self.count:
            raise asyncio.CancelledError


def run_job(job: Callable[[Jobs], Any], services: Any, count: int) -> list[float]:
    sleeps = Sleeps(count)

    async def run() -> None:
        with pytest.raises(asyncio.CancelledError):
            await job(Jobs(services, sleeps))

    asyncio.run(run())
    return sleeps.seconds


@pytest.fixture
def idle(tmp_path: Path) -> Iterator[Any]:
    """The services of a server that does not run, so that its own jobs do not interfere."""
    services = create_app(make_settings(tmp_path)).state.services
    yield services
    services.store.close()


def test_purge_is_repeated_soon_if_incomplete(
    idle: Any, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    results: list[Any] = [True, False, sqlite3.OperationalError("secret"), True]
    retentions = []

    def purge(retention: float, *_: Any) -> bool:
        retentions.append(retention)
        result = results.pop(0)
        if isinstance(result, Exception):
            raise result
        return bool(result)

    monkeypatch.setattr(idle.store, "purge", purge)
    assert run_job(Jobs.purge, idle, 4) == [3600, 60, 60, 3600]
    assert set(retentions) == {90 * 86400}
    assert events(capsys) == [
        {"event": "purge_incomplete", "reason": "blocked"},
        {"event": "purge_incomplete", "reason": "failed"},
    ]


def test_other_jobs_survive_errors(
    idle: Any, monkeypatch: pytest.MonkeyPatch, capsys: Capture
) -> None:
    calls = []

    def fail() -> None:
        calls.append(1)
        raise RuntimeError("secret")

    monkeypatch.setattr(idle.pool, "close_expired", fail)
    assert run_job(Jobs.close_sessions, idle, 3) == [15] * 3
    assert len(calls) == 3
    assert (
        events(capsys)
        == [
            {
                "event": "internal_error",
                "detail": f"RuntimeError in test_app:{fail.__code__.co_firstlineno + 2}",
            }
        ]
        * 3
    )
    monkeypatch.setattr(idle.forwarding, "refresh", fail)
    assert run_job(Jobs.check_forwarding, idle, 2) == [300] * 2


def test_slow_forwarding_check_does_not_delay_the_start(
    tmp_path: Path, mailbox: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    ended = []

    async def never(_: object) -> bool:
        try:
            await asyncio.sleep(3600)
        finally:
            ended.append(1)
        return True

    monkeypatch.setattr(forwarding, "probe_forwarding", never)
    monkeypatch.setattr("mailcow_mcp.app.FIRST_CHECK_SECONDS", 0.1)
    site = McpSite(make_settings(tmp_path), mailbox)
    with site.serve():
        assert site.request("GET", "/healthz", {}).status_code == 200
    assert ended == [1]


def test_shutdown_closes_everything(tmp_path: Path, mailbox: Any) -> None:
    site = McpSite(make_settings(tmp_path), mailbox)
    with site.serve():
        data(site.call(site.token(), "list_folders"))
        assert not mailbox.sessions[0].closed
    assert mailbox.sessions[0].closed
    with pytest.raises(sqlite3.ProgrammingError):
        site.store.get_client("x")


# --- startup


@pytest.mark.parametrize(
    ("break_it", "named"),
    [
        (lambda path: (path / "data").write_text(""), "MCP_DATA_DIR"),
        (lambda path: (path / "secret").write_text(""), "MCP_SECRET_DIR"),
        (
            lambda path: (
                (path / "data").mkdir(),
                (path / "data/mailcow-mcp.db").write_text("x" * 999),
            ),
            "MCP_DATA_DIR",
        ),
    ],
)
def test_unusable_directories(break_it: Any, named: str, tmp_path: Path) -> None:
    break_it(tmp_path)
    with pytest.raises(ConfigError, match=named):
        create_app(make_settings(tmp_path))


def test_unusable_ca_file(tmp_path: Path) -> None:
    (tmp_path / "ca.pem").write_text("nothing")
    with pytest.raises(ConfigError, match="MCP_TLS_CA_FILE"):
        create_app(make_settings(tmp_path, MCP_TLS_CA_FILE=str(tmp_path / "ca.pem")))


# --- the log


@pytest.fixture
def library_logs() -> Iterator[None]:
    """The log as the real process sets it up."""
    root = logging.getLogger()
    before = root.handlers, root.level, logging.raiseExceptions
    try:
        event_log.replace_library_logs()
        yield
    finally:
        root.handlers, logging.raiseExceptions = before[0], before[2]
        root.setLevel(before[1])
        logging.getLogger("imapclient").setLevel(logging.CRITICAL + 1)


def test_libraries_cannot_write_to_the_log(library_logs: None, capsys: Capture) -> None:
    for name in ("mcp.server.runner", "uvicorn.error", "imapclient.x", "aiosmtplib", "asyncio"):
        logger = logging.getLogger(name)
        logger.setLevel(logging.DEBUG)
        logger.debug("secret")
        logger.warning("secret")
        try:
            raise ValueError("secret")
        except ValueError:
            logger.exception("secret %s", "secret")
        logger.setLevel(logging.NOTSET)
    output = capsys.readouterr()
    assert "secret" not in output.out + output.err
    details = [json.loads(line)["detail"] for line in output.out.splitlines()]
    assert details == ["mcp", "uvicorn", "imapclient", "aiosmtplib", "asyncio"]


@pytest.mark.parametrize(
    ("event", "used"),
    [
        ("oauth_rejected", REASONS),
        ("token_rejected", get_args(event_log.TokenReason)),
        ("request_rejected", get_args(event_log.RequestReason)),
        ("connection_ended", get_args(event_log.EndReason)),
        ("forwarding_inactive", get_args(event_log.ForwardingReason)),
        ("contacts_inactive", get_args(event_log.ContactsReason)),
        ("calendar_inactive", get_args(event_log.CalendarReason)),
        ("purge_incomplete", get_args(event_log.PurgeReason)),
        ("storage_limit_reached", get_args(event_log.StorageReason)),
        ("tool_call", get_args(event_log.Outcome)),
    ],
)
def test_reasons_are_those_of_the_spec(event: str, used: Any) -> None:
    path = Path(__file__).parents[2] / "docs/superpowers/specs/2026-12-23-mailcow-mcp-design.md"
    word = "Outcomes" if event == "tool_call" else "Reasons"
    [sentence] = re.findall(rf"{word} of `{event}`: (.*?)\.", path.read_text())
    listed = re.findall(r"`(\w+)`", sentence)
    assert len(listed) == len(set(listed)) and set(listed) == set(used)


def test_permissions_of_the_files(mcp: McpSite) -> None:
    assert mcp.token(Permission.READ)
    files = [
        path
        for directory in (mcp.settings.data_dir, mcp.settings.secret_dir)
        for path in directory.iterdir()
    ]
    assert len(files) >= 2
    assert all(path.stat().st_mode & 0o077 == 0 for path in files)


def test_all_events_are_in_the_tables_of_the_specs() -> None:
    root = Path(__file__).parents[2]
    specs = root / "docs/superpowers/specs"
    text = (specs / "2026-12-23-mailcow-mcp-design.md").read_text()
    table = text.partition("**Log format.**")[2].partition("```json")[0]
    listed = set(re.findall(r"^\| `(\w+)` \|", table, re.M))
    text = (specs / "2026-12-26-gate-design.md").read_text()
    table = text.partition("## 9. Errors and log")[2].partition("## 10.")[0]
    for cell in re.findall(r"^\| (`gate_[^|]+) \|", table, re.M):
        listed |= set(re.findall(r"\w+", cell))
    code = "".join(path.read_text() for path in (root / "src").rglob("*.py"))
    assert listed == set(re.findall(r'(?:log_event|_summary\.add)\(\s*"(\w+)"', code))
