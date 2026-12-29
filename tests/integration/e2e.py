"""What test_e2e.py needs: clients that come through nginx, accounts, mailcow's ban channel, and a
record of everything private that was ever sent, to look for it in the logs."""

import base64
import ipaddress
import json
import re
import runpy
import secrets
import socket
import ssl
import subprocess
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

import httpx2
import test_deploy as deploy
from helpers import DOMAIN, Password, find
from kinds import ADDON, GATE, WITH_GATE, Installed, inspect, seen_by_postfix
from mcp.client.auth import OAuthClientProvider
from mcp_site import MODES, HttpSite, Storage, oauth
from test_deploy import DOVECOT, HOST, STACK, Browser, docker, wait_until, web

from mailcow_mcp.config import Settings
from mailcow_mcp.mail.imap import ImapSession

POSTFIX, REDIS = "mcptest-postfix-mailcow-1", "mcptest-redis-mailcow-1"
MYSQL, RSPAMD = "mcptest-mysql-mailcow-1", "mcptest-rspamd-mailcow-1"
RECIPIENT = f"e2e-recipient@{DOMAIN}"
"""Gets mail, but never signs in through the add-on. So its address must not be in a log."""


@cache  # not on import: run.sh collects this file in a container that has other paths
def settings() -> Settings:
    return Settings.from_env(
        {
            "MAILCOW_HOSTNAME": HOST,
            "MCP_TLS_CA_FILE": str(STACK / "ca.pem"),
            "MCP_IMAP_HOST": "10.249.77.250",
            "MCP_SMTP_HOST": "10.249.77.253",
        }
    )


def note(what: str, **values: Any) -> None:
    """Show what was measured."""
    shown = ", ".join(
        f"{k}={v:.2f}" if isinstance(v, float) else f"{k}={v}" for k, v in values.items()
    )
    print(f"\n[measured] {what}: {shown}", flush=True)


# --- Private data


class Private:
    """Everything that must not be in a log. The clients below fill it by themselves."""

    _SHORTEST = 6
    # In forms, headers and answers of the sign-in
    _NAMES = frozenset(
        [
            *("password", "csrf", "code", "refresh_token", "access_token", "code_verifier"),
            *("code_challenge", "client_secret", "token", "state", "id"),
        ]
    )

    def __init__(self) -> None:
        self.found: dict[str, set[str]] = {}
        self.public = {HOST, deploy.URL}
        """Never recorded: names that the log may contain, such as mailboxes that sign in."""
        self._lock = threading.Lock()

    def add(self, kind: str, *values: str) -> None:
        with self._lock:
            for value in values:
                if len(value) >= self._SHORTEST and value not in self.public:
                    self.found.setdefault(kind, set()).add(value)

    def fields(self, pairs: Any) -> None:
        for name, value in pairs:
            if name in self._NAMES and isinstance(value, str):
                self.add(name, value)

    def url(self, url: str) -> None:
        self.fields(parse_qsl(urlsplit(url).query))

    def leaves(self, kind: str, value: Any) -> None:
        if isinstance(value, str):
            self.add(kind, value)
        for item in (
            value.values()
            if isinstance(value, dict)
            else value
            if isinstance(value, list | tuple)
            else ()
        ):
            self.leaves(kind, item)

    def _untrusted(self, value: Any) -> None:
        """What other people wrote, in the result of a tool, and the IDs of messages."""
        if isinstance(value, list):
            for item in value:
                self._untrusted(item)
        elif isinstance(value, dict):
            for name, item in value.items():
                if name.startswith("untrusted_") or name in ("id", "new_id", "email", "name"):
                    self.leaves(f"result {name}", item)
                else:
                    self._untrusted(item)

    def request(self, path: str, headers: Any, body: bytes) -> None:
        self.url(path)
        for name, value in headers:
            if name.lower() == "authorization":
                self.add("access_token", value.partition(" ")[2])
            if name.lower() == "cookie":
                self.add("cookie", *re.findall(r"=([^;]+)", value))
        if body.startswith(b"{"):
            message = json.loads(body)
            if message.get("method") == "tools/call":
                self.leaves("argument", message["params"].get("arguments"))
        else:
            self.fields(parse_qsl(body.decode(errors="replace")))

    def reply(self, headers: Any, body: bytes) -> None:
        for name, value in headers:
            if name.lower() == "set-cookie":
                self.add("cookie", value.partition(";")[0].partition("=")[2])
            if name.lower() == "location":
                self.url(value)
        if body.startswith(b"{"):
            answer = json.loads(body)
            self.fields(answer.items())
            result = answer.get("result")
            if isinstance(result, dict):
                self._untrusted(result.get("structuredContent"))
        elif b"<html" in body[:200]:
            for link in re.findall(r'href="([^"]*)"', body.decode()):
                self.url(link.replace("&amp;", "&"))

    @staticmethod
    def spellings(value: str) -> set[str]:
        """The forms in which a log could show a value."""
        value = "".join(value)  # the repr() of Password hides it
        data = value.encode()
        found = {value, quote(value), quote(value, safe=""), quote_plus(value)}
        found |= {json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}
        found |= {repr(value)[1:-1], base64.b64encode(data).decode(), data.hex()}
        found.add(re.sub(r"[^ -!#-\[\]-~]", lambda m: nginx_escape(m[0]), value))
        return found

    def leaks(self, text: str) -> list[tuple[str, str]]:
        """Return the kind of everything private that is in a text, and the masked line."""
        return [
            (kind, line.replace(form, "<private>"))
            for kind, values in self.found.items()
            for value in values
            for form in self.spellings(value)
            if form in text
            for line in text.splitlines()
            if form in line
        ]


def nginx_escape(character: str) -> str:
    return "".join(f"\\x{byte:02X}" for byte in character.encode())


PRIVATE = Private()


# --- Clients


class ThroughNginx(httpx2.AsyncBaseTransport):
    """Connects to mailcow's nginx, as a client with a given address."""

    def __init__(self, address: str) -> None:
        self.address = address
        self.ip = deploy.nginx_ip()
        context = ssl.create_default_context(cafile=str(STACK / "ca.pem"))
        self.inner = httpx2.AsyncHTTPTransport(verify=context)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        body = await request.aread()
        PRIVATE.request(str(request.url), request.headers.items(), body)
        headers = dict(request.headers) | {"x-forwarded-for": self.address}
        passed_on = httpx2.Request(
            request.method,
            request.url.copy_with(host=self.ip),
            headers=headers | {"accept-encoding": "identity"},
            content=body,
            extensions=request.extensions | {"sni_hostname": HOST},
        )
        answer = await self.inner.handle_async_request(passed_on)
        data = await answer.aread()
        PRIVATE.reply(answer.headers.multi_items(), data)
        return httpx2.Response(answer.status_code, headers=answer.headers, content=data)

    async def aclose(self) -> None:
        await self.inner.aclose()


class Site(HttpSite):
    """The SDK's client and its user, at one address."""

    url = deploy.URL

    def __init__(self, address: str | None = None) -> None:
        super().__init__(443)
        self.address = address or deploy.new_address()

    def http(self, headers: dict[str, str] | None = None, **options: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=ThroughNginx(self.address),
            base_url=f"https://{HOST}",
            timeout=400,
            headers=headers,
            **options,
        )


@dataclass
class Connected:
    """A client after the sign-in."""

    site: Site
    storage: Storage
    auth: OAuthClientProvider

    @property
    def token(self) -> str:
        assert self.storage.tokens
        return Password(self.storage.tokens.access_token)

    @property
    def refresh_token(self) -> str:
        assert self.storage.tokens and self.storage.tokens.refresh_token
        return Password(self.storage.tokens.refresh_token)

    @property
    def client_id(self) -> str:
        assert self.storage.client and self.storage.client.client_id
        return self.storage.client.client_id

    def call(self, tool: str, arguments: dict[str, Any] | None = None, mode: str = MODES[0]) -> Any:
        return self.site.call(self.token, tool, arguments, mode)

    def tools(self, mode: str = MODES[0]) -> list[str]:
        found = self.site.client(lambda client: client.list_tools(), mode, self.token)
        return [tool.name for tool in found.tools]

    def raw(self, tool: str, arguments: dict[str, Any] | None = None) -> httpx2.Response:
        """Call a tool with one request, to see the status that nginx gives."""
        params = {"name": tool, "arguments": arguments or {}}
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        return self.site.rpc(self.token, body)

    def post(self, path: str, **form: str) -> httpx2.Response:
        """Send something to an OAuth endpoint, the way the SDK's client would."""
        assert self.storage.client
        form |= {"client_id": self.client_id}
        if secret := self.storage.client.client_secret:
            form["client_secret"] = secret
        return self.site.request("POST", path, data=form)


def sign_in(
    account: "Account",
    *levels: str,
    mode: str = MODES[0],
    address: str | None = None,
    forward_to: str = "",
) -> Connected:
    PRIVATE.public.add(account.mailbox)
    site, storage = Site(address), Storage()
    auth = oauth(
        site, storage, None, account.mailbox, account.password, *levels, forward_to=forward_to
    )
    site.client(lambda client: client.list_tools(), mode, auth)
    return Connected(site, storage, auth)


class User(Browser):
    """Only the sign-in page, without the SDK. Also measures the last request."""

    def __init__(self, address: str | None = None) -> None:
        super().__init__()
        self.address = address or self.address
        self.seconds = 0.0

    def send(self, method: str, path: str, form: Any = None, **headers: str) -> deploy.Reply:
        started = time.monotonic()
        reply = super().send(method, path, form, **headers)
        self.seconds = time.monotonic() - started
        PRIVATE.url(path)
        PRIVATE.fields((form or {}).items())
        PRIVATE.add("cookie", *(v for k, v in self.cookies.items() if k != "MCSESSID"))
        PRIVATE.reply(reply.headers, reply.body)
        return reply

    def try_password(self, mailbox: str, password: str | None = None, *levels: str) -> str:
        """Submit the page. Return "ok" after a sign-in, otherwise the status, which can be
        200, too. Without a password: a new wrong one."""
        PRIVATE.public.add(mailbox)
        password = password or Password(secrets.token_hex(12))
        reply = self.submit(password, mailbox=mailbox, permission=list(levels))
        return "ok" if 'http-equiv="refresh"' in reply.text else str(reply.status)


class Unread:
    """A client that asks a tool for something and reads only the first bytes of the answer."""

    def __init__(self, client: Connected, tool: str, arguments: dict[str, Any]) -> None:
        params = {"name": tool, "arguments": arguments}
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        body = json.dumps(rpc).encode()
        head = (
            f"POST /mcp HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: {client.site.address}\r\n"
            "Accept: application/json, text/event-stream\r\n"
            f"Authorization: Bearer {''.join(client.token)}\r\n"
            "MCP-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        )
        PRIVATE.leaves("argument", arguments)
        raw = socket.socket()
        # Before connecting, so that the kernel does not take much of the answer.
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
        raw.settimeout(300)
        raw.connect((deploy.nginx_ip(), 443))
        context = ssl.create_default_context(cafile=str(STACK / "ca.pem"))
        self._sock = context.wrap_socket(raw, server_hostname=HOST)
        self._sock.sendall(head.encode() + body)

    def begin(self) -> tuple[int, int]:
        """Wait for the answer. Return its status and size."""
        self._got = b""
        while b"\r\n\r\n" not in self._got:
            piece = self._sock.recv(1024)
            assert piece, "no answer"
            self._got += piece
        size = re.search(rb"(?i)content-length: (\d+)", self._got)
        return int(self._got.split()[1]), int(size[1]) if size else 0

    def rest(self) -> int:
        """Read what still comes. Return how much of the body came in all."""
        got = len(self._got.partition(b"\r\n\r\n")[2])
        with suppress(OSError):
            while piece := self._sock.recv(65536):
                got += len(piece)
        return got

    def close(self) -> None:
        self._sock.close()


# --- mailcow


def api(path: str, data: object = None) -> Any:
    """Call mailcow's API. Raises AssertionError if a change is refused."""
    name, _, key = (STACK / "api-header").read_text().strip().partition(": ")
    headers = {name: key, "Content-Type": "application/json"}
    if data is None:
        return web("GET", f"/api/v1/{path}", None, headers).json
    answers = web("POST", f"/api/v1/{path}", json.dumps(data).encode(), headers).json
    kinds = {answer["type"] for answer in answers}
    # Deleting a mailbox gives an additional warning, because the test stack has no dockerapi.
    messages = [answer.get("msg") for answer in answers]
    assert "success" in kinds and not {"danger", "error"} & kinds, f"API {path}: {messages}"
    return answers


@dataclass
class Account:
    mailbox: str
    main: str
    password: str = ""

    def edit(self, **attributes: Any) -> None:
        api("edit/mailbox", {"items": [self.mailbox], "attr": attributes})

    def add_password(self, *protocols: str) -> str:
        """Create an app password and return it."""
        password = Password(secrets.token_urlsafe(24) + "aA1")
        PRIVATE.add("password", password)
        new = {"username": self.mailbox, "app_name": "e2e", "active": 1}
        new |= {"app_passwd": password, "app_passwd2": password}
        api("add/app-passwd", new | {"protocols": list(protocols)})
        return password

    def delete_passwords(self) -> None:
        found = api(f"get/app-passwd/all/{self.mailbox}")
        api("delete/app-passwd", [each["id"] for each in found])

    def session(self) -> ImapSession:
        """Look into the mailbox directly, not through the add-on."""
        # The largest limit there is, so that it can read whatever the add-on forwarded.
        most = replace(settings(), forward_max_bytes=50 * 1024**2)
        return ImapSession.login(most, self.mailbox, self.password)

    def count(self, subject: str, folder: str = "INBOX") -> int:
        session = self.session()
        try:
            return len(find(session, subject, folder))
        finally:
            session.close()


class Accounts:
    """Creates mailboxes called e2e-... and removes them with all their mail."""

    def __init__(self) -> None:
        self.all: dict[str, Account] = {}

    def __call__(self, name: str, quota: int = 256, **attributes: Any) -> Account:
        local = f"e2e-{name}"
        mailbox = f"{local}@{DOMAIN}"
        if mailbox in self.all:
            return self.all[mailbox]
        main = Password(secrets.token_urlsafe(24) + "aA1")
        PRIVATE.add("password", main)
        new = {"local_part": local, "domain": DOMAIN, "name": local, "quota": quota, "active": 1}
        new |= {"password": main, "password2": main, "force_pw_update": 0, "sieve_access": 1}
        api("add/mailbox", new | attributes)
        account = self.all[mailbox] = Account(mailbox, main)
        account.password = account.add_password("imap_access", "smtp_access")
        return account

    def names(self) -> list[str]:
        return [mailbox.partition("@")[0].removeprefix("e2e-") for mailbox in self.all]

    @staticmethod
    def remove(*mailboxes: str) -> None:
        for mailbox in mailboxes:
            assert re.fullmatch(rf"e2e-[a-z0-9-]+@{re.escape(DOMAIN)}", mailbox)
            api("delete/mailbox", [mailbox])
            # mailcow leaves this to dockerapi, which the test stack does not have.
            local = mailbox.partition("@")[0]
            docker("exec", DOVECOT, "doveadm", "kick", mailbox, check=False)
            paths = (f"/var/vmail/{DOMAIN}/{local}", f"/var/vmail_index/{mailbox}")
            deadline = time.monotonic() + 30  # what still runs may write new files
            while "cannot remove" in docker("exec", DOVECOT, "rm", "-rf", *paths, check=False):
                assert time.monotonic() < deadline, "the mail could not be removed"
                time.sleep(1)

    def remove_all(self, *but: str) -> None:
        keep = {f"e2e-{name}@{DOMAIN}" for name in but}
        found = {each["username"] for each in api("get/mailbox/all")}
        self.remove(*(name for name in found - keep if name.startswith("e2e-")))
        self.all = {name: account for name, account in self.all.items() if name in keep}


@contextmanager
def more_mailboxes(number: int) -> Iterator[None]:
    """Let the domain of the test stack have more than ten for a while."""
    before = api(f"get/domain/{DOMAIN}")["max_num_mboxes_for_domain"]

    def allow(count: int) -> None:
        api("edit/domain", {"items": [DOMAIN], "attr": {"mailboxes": count}})
        assert int(api(f"get/domain/{DOMAIN}")["max_num_mboxes_for_domain"]) == count

    allow(number)
    try:
        yield
    finally:
        allow(int(before))


def dovecot_sessions(mailbox: str) -> list[str]:
    """Return mailcow's open IMAP sessions of a mailbox that belong to the add-on."""
    lines = docker("exec", DOVECOT, "doveadm", "who", "-1", mailbox, check=False).splitlines()
    return [line for line in lines if mailbox in line and deploy.ADDRESS in line]


@contextmanager
def paused(container: str) -> Iterator[None]:
    assert container.startswith("mcptest-")
    docker("pause", container)
    try:
        yield
    finally:
        docker("unpause", container)


@contextmanager
def without_forwarding() -> Iterator[None]:
    text = deploy.EXTRA.read_text()
    deploy.EXTRA.unlink()
    try:
        assert deploy.reload_dovecot() == "login_trusted_networks ="
        yield
    finally:
        deploy.EXTRA.write_text(text)
        assert deploy.reload_dovecot().endswith(deploy.ADDRESS)


# --- Bans


class BanChannel:
    """What netfilter reads. Its rules come from the test mailcow's own source file."""

    _SOURCE = STACK / "mailcow/data/Dockerfiles/netfilter/modules/Regexes.py"

    def __init__(self) -> None:
        # Unlike an import, this leaves no __pycache__ in mailcow's directory.
        self._rules = runpy.run_path(str(self._SOURCE))["Regexes"](None)
        self._rules.refresh(self)  # without rules in Redis, it uses its defaults
        assert len(self._rules.rules) >= 8
        self.lines: list[str] = []
        script = 'echo $$; exec redis-cli -a "$REDISPASS" --no-auth-warning SUBSCRIBE F2B_CHANNEL'
        command = ["docker", "exec", REDIS, "sh", "-c", script]
        self._process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
        assert self._process.stdout
        self._pid = self._process.stdout.readline().strip()
        threading.Thread(target=self._read, daemon=True).start()
        wait_until(lambda: "F2B_CHANNEL" in self.lines, 10)

    # What the rules want from Redis

    def get(self, _: str) -> str | None:
        rules = docker("exec", REDIS, "sh", "-c", 'redis-cli -a "$REDISPASS" GET F2B_REGEX')
        return next((line for line in rules.splitlines() if line.startswith("{")), None)

    def set(self, *_: Any, **__: Any) -> None:
        """Nothing is written."""

    def _read(self) -> None:
        assert self._process.stdout
        for line in self._process.stdout:
            self.lines.append(line.rstrip("\n"))

    def counted(self, mailbox: str | None = None) -> list[str]:
        """Return the address of each line that a rule matches."""
        lines = [line for line in self.lines if mailbox is None or mailbox in line]
        return [found[1] for line in lines if (found := self._rules.match(line))]

    def wait(self, mailbox: str, count: int, seconds: float = 40) -> Counter[str]:
        """Wait for lines, and a bit longer in case there are too many."""
        deadline = time.monotonic() + seconds
        while len(self.counted(mailbox)) < count and time.monotonic() < deadline:
            time.sleep(0.2)
        time.sleep(2)
        return Counter(self.counted(mailbox))

    def close(self) -> None:
        docker("exec", REDIS, "kill", self._pid, check=False)
        self._process.wait(10)


def public_address() -> str:
    """Return an address that netfilter would ban. It never bans documentation addresses.

    Nothing is ever sent there: it is only the name of a client in the test mailcow."""
    address = f"9.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
    assert ipaddress.ip_address(address).is_global
    return address


# --- The gate


def gate_events() -> list[dict[str, Any]]:
    return [json.loads(line) for line in docker("logs", GATE).splitlines()]


def counted(event: str, value: str) -> int:
    """How often the gate has logged that it refused something, or did not reach it."""
    return sum(e["count"] for e in gate_events() if e["event"] == event and value in e.values())


# --- The add-on


class Addon:
    """The add-on's container, with all that its predecessors have logged."""

    since = 0.0

    def __init__(self, installed: Installed) -> None:
        self._installed = installed
        self._old: list[str] = []
        self._start: tuple[int, str] | None = None

    @staticmethod
    def _state() -> tuple[int, str]:
        found = inspect()
        return found["RestartCount"], found["State"]["StartedAt"]

    def watch(self) -> None:
        """From now on, check_running() notices if the container starts again."""
        self._start = self._state()

    def check_running(self) -> None:
        """Docker starts a killed container again at once, with new counters of the kernel. So
        those cannot show the kill."""
        assert self._start and self._state() == self._start, (self._start, self._state())

    def log(self, container: str = ADDON) -> list[str]:
        """The gate has no predecessors: recreate() leaves it alone."""
        old = self._old if container == ADDON else []
        return [*old, *docker("logs", container).splitlines()]

    def events(self, name: str, **fields: Any) -> list[dict[str, Any]]:
        found = [json.loads(line) for line in self.log() if f'"event":"{name}"' in line]
        return [each for each in found if all(each.get(k) == v for k, v in fields.items())]

    def recreate(self, **env: str) -> None:
        """Change settings, as an admin does in mailcow.conf."""
        self._old += docker("logs", ADDON).splitlines()
        self._installed.change(**env)
        self._installed("up", "-d", "--no-deps", "--force-recreate", "mailcow-mcp")
        deploy.wait_healthy()

    def restart(self) -> None:
        docker("restart", ADDON)
        deploy.wait_healthy()

    @contextmanager
    def settings(self, **env: str) -> Iterator[None]:
        self.recreate(**env)
        try:
            yield
        finally:
            self.recreate()


def accepted_by_postfix(since: float) -> Counter[str]:
    """How often Postfix took over each message of the add-on, by Message-ID.

    The mailbox of a recipient does not show it: mailcow's Sieve filter drops a second message
    with the same Message-ID. Other mail servers do not. It includes what is not delivered yet.
    """
    log = docker("logs", "--since", f"{since:.3f}", POSTFIX)
    client = rf"smtpd\[\d+\]: (\w+): client=\S*\[{seen_by_postfix()}\]"
    ours = set(re.findall(client, log))
    accepted = set(re.findall(r"qmgr\[\d+\]: (\w+): from=", log))  # not if it was cut off
    ids = re.findall(r"cleanup\[\d+\]: (\w+): message-id=(\S+)", log)
    return Counter(message for queued, message in ids if queued in ours & accepted)


def connections_to(address: str, port: int = 993) -> int:
    """How many connections the add-on has with a port of a container. With the gate, there are
    also those that come from it."""
    table = Path(f"/proc/{inspect()['State']['Pid']}/net/tcp").read_text()
    remote = bytes(reversed(ipaddress.IPv4Address(address).packed)).hex().upper()
    rows = [line.split() for line in table.splitlines()[1:]]
    return sum(row[2] == f"{remote}:{port:04X}" and row[3] == "01" for row in rows)


def cgroup(file: str, container: str = ADDON) -> str:
    """Read a value of the container's control group from the host."""
    group = Path(f"/sys/fs/cgroup/system.slice/docker-{inspect(container)['Id']}.scope")
    return (group / file).read_text()


def memory(container: str = ADDON) -> dict[str, int]:
    """Return the container's memory in MiB, and how often it was killed for it."""
    stat = dict(line.split() for line in cgroup("memory.stat", container).splitlines())
    events = dict(line.split() for line in cgroup("memory.events", container).splitlines())
    size = 1024**2
    return {
        "peak": int(cgroup("memory.peak", container)) // size,
        "now": int(cgroup("memory.current", container)) // size,
        "anon": int(stat["anon"]) // size,
        "swap": int(cgroup("memory.swap.peak", container)) // size,
        "at_limit": int(events["max"]),
        "oom_kill": int(events["oom_kill"]),
    }


def memory_of_the_gate() -> None:
    """Its process stays the same, so the peak is the one since the beginning of the run."""
    if WITH_GATE:
        found = memory(GATE)
        note("memory of the gate in MiB", **found)
        assert found["oom_kill"] == 0 and found["at_limit"] == 0 and found["swap"] == 0


class Background:
    """Runs something in a thread and hands out its result or error."""

    def __init__(self, work: Callable[[], Any]) -> None:
        self._result: Any = None
        self._error: BaseException | None = None
        self.seconds = 0.0

        def run() -> None:
            started = time.monotonic()
            try:
                self._result = work()
            except BaseException as error:
                self._error = error
            self.seconds = time.monotonic() - started

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    def result(self, seconds: float = 420) -> Any:
        self._thread.join(seconds)
        assert not self.running, "it did not end"
        if self._error:
            raise self._error
        return self._result


def at_once(works: list[Callable[[], Any]]) -> list[Any]:
    return [each.result() for each in [Background(work) for work in works]]
