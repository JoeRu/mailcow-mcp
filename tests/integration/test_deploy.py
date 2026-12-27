"""Installs the add-on in the test mailcow (tests/mailcow/stack.sh up and seed), as an admin would.

uv run pytest -m deploy tests/integration/test_deploy.py

Runs on the host, as root. Adds files to the checkout of the test mailcow and removes them
afterwards, together with its own containers and volumes. With MCPTEST_FORWARDING=1, extra.conf
is one of these files. MCPTEST_KIND chooses the Compose file, see kinds.py.
"""

import base64
import hashlib
import html
import http.client
import json
import os
import re
import secrets
import signal
import socket
import ssl
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from crowdsec import DEPLOY, replay
from helpers import ALICE, Password
from kinds import (
    ADDON,
    ADDRESS,
    GATE,
    IMAGE,
    INNER,
    REPO,
    STACK,
    WITH_GATE,
    WRITTEN,
    Installed,
    docker,
    inspect,
    is_healthy,
    lock,
    run,
    wait_until,
)

pytestmark = pytest.mark.deploy

CONF = STACK / "mailcow/data/conf"
SITE, SERVER = CONF / "nginx/site.mailcow-mcp.custom", CONF / "nginx/mailcow-mcp.conf"
EXTRA = CONF / "dovecot/extra.conf"
FORWARDING = os.environ.get("MCPTEST_FORWARDING") == "1"

HOST = "mail.mcptest.example"
URL = f"https://{HOST}/mcp"
NGINX, DOVECOT = "mcptest-nginx-mailcow-1", "mcptest-dovecot-mailcow-1"
ECHO = "mcptest-echo"
VOLUMES = ["mcptest_mailcow-mcp-data", "mcptest_mailcow-mcp-secret"]

PAGES = ["/mcp/authorize", "/mcp/signin"]
OTHERS = [
    *("/mcp", "/mcp/token", "/mcp/register", "/mcp/revoke"),
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server/mcp",
]


# --- HTTP


def nginx_ip() -> str:
    form = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
    return docker("inspect", "-f", form, NGINX).strip()


class Web(http.client.HTTPSConnection):
    def __init__(self) -> None:
        self._tls = ssl.create_default_context(cafile=str(STACK / "ca.pem"))
        super().__init__(HOST, timeout=60)

    def connect(self) -> None:
        sock = socket.create_connection((nginx_ip(), 443), 60)
        self.sock = self._tls.wrap_socket(sock, server_hostname=HOST)


@dataclass
class Reply:
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def all(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]

    @property
    def text(self) -> str:
        return self.body.decode()

    @property
    def json(self) -> Any:
        return json.loads(self.body)


def web(
    method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None
) -> Reply:
    connection = Web()
    try:
        connection.request(method, path, body, headers or {})
        answer = connection.getresponse()
        return Reply(answer.status, answer.getheaders(), answer.read())
    finally:
        connection.close()


def raw(request: str) -> str:
    """Send a request that a proper client would not send."""
    connection = Web()
    connection.connect()
    with connection.sock as sock:
        sock.sendall(request.encode())
        return b"".join(iter(lambda: sock.recv(65536), b"")).decode()


def curl(*args: str) -> list[str]:
    return [
        *("curl", "-sS", "--noproxy", "*", "--max-time", "60", "--cacert", str(STACK / "ca.pem")),
        *("--resolve", f"{HOST}:443:{nginx_ip()}", *args),
    ]


# The networks for documentation. From 10 on, as some tests name a low address themselves.
# Shuffled: mailcow can still remember the addresses of the run before.
UNUSED_ADDRESSES = [
    f"{network}.{number}"
    for network in ("192.0.2", "198.51.100", "203.0.113")
    for number in range(10, 255)
]
secrets.SystemRandom().shuffle(UNUSED_ADDRESSES)


def new_address() -> str:
    """Return a client address that no other test of this run gets.

    nginx believes X-Forwarded-For from the host.
    """
    return UNUSED_ADDRESSES.pop()


def from_address(address: str) -> dict[str, str]:
    return {"X-Forwarded-For": address}


# --- nginx's log


class NginxLog:
    """What nginx has logged since this object was made."""

    def __init__(self) -> None:
        self._since = f"{time.time():.6f}"

    def read(self) -> tuple[list[str], list[str]]:
        """Return the access log and the error log."""
        done = subprocess.run(
            ["docker", "logs", "--since", self._since, NGINX],
            capture_output=True,
            text=True,
            check=True,
        )
        return done.stdout.splitlines(), done.stderr.splitlines()

    def of(self, address: str) -> list[str]:
        return [line for line in self.read()[0] if line.startswith(f"{address} ")]

    def requests(self, address: str, count: int) -> list[str]:
        """Wait for the lines of an address, and a bit longer in case there are too many."""
        wait_until(lambda: len(self.of(address)) >= count, 10)
        time.sleep(0.3)
        lines = self.of(address)
        assert len(lines) == count, lines
        return lines


# --- Installation


def reload_nginx() -> None:
    docker("exec", NGINX, "nginx", "-t")
    docker("exec", NGINX, "nginx", "-s", "reload")


def install(change: Callable[[str], str] = lambda text: text) -> None:
    for path in (SITE, SERVER):
        path.write_text(change((DEPLOY / "data/conf/nginx" / path.name).read_text()))


@pytest.fixture
def short_limits(files: None) -> Iterator[None]:
    """The time limits of nginx, but only a second long."""
    install(lambda text: re.sub(r"(proxy_read_timeout) \d+s", r"\1 1s", text))
    # The outer server has to wait longer than the inner one.
    before, inner, after = SITE.read_text().rpartition("proxy_read_timeout 1s")
    assert inner
    SITE.write_text(f"{before}proxy_read_timeout 2s{after}")
    reload_nginx()
    time.sleep(1)
    yield
    install()
    reload_nginx()
    time.sleep(1)


@pytest.fixture
def no_redirect(files: None) -> Iterator[None]:
    """mailcow's configuration for HTTP_REDIRECT=n, made by its own script."""

    # As in the entry point of mailcow's image
    hosts = (
        'export PHPFPMHOST=php-fpm-mailcow RSPAMDHOST=rspamd-mailcow SOGOHOST="$IPV4_NETWORK.248"'
    )

    def render(value: str) -> None:
        script = f"{hosts} HTTP_REDIRECT={value}; python3 /bootstrap.py"
        docker("exec", NGINX, "sh", "-c", script)
        reload_nginx()
        time.sleep(1)

    files = ["/etc/nginx/nginx.conf", "/etc/nginx/includes/sites-default.conf"]
    before = docker("exec", NGINX, "cat", *files)
    try:
        render("n")
        assert "return 301" not in docker("exec", NGINX, "cat", files[0])
        yield
    finally:
        render("y")
        assert docker("exec", NGINX, "cat", *files) == before


def reload_dovecot() -> str:
    docker("exec", DOVECOT, "doveadm", "reload")
    time.sleep(2)
    return docker("exec", DOVECOT, "doveconf", "login_trusted_networks").strip()


@pytest.fixture(scope="session")
def credentials() -> dict[str, str]:
    lines = (STACK / "credentials.env").read_text().splitlines()
    pairs = (line.partition("=") for line in lines)
    return {name: Password(value) for name, _, value in pairs}


@pytest.fixture(scope="module", autouse=True)
def files() -> Iterator[None]:
    """Copy the nginx files, and extra.conf on demand. Refuse if something is there already.
    Nobody else uses the test mailcow meanwhile."""
    with lock():
        yield from put_files()


def put_files() -> Iterator[None]:
    assert docker("inspect", "-f", "{{.State.Running}}", NGINX, DOVECOT).split() == ["true"] * 2
    for path in (SITE, SERVER, EXTRA, *WRITTEN):
        assert not path.exists(), f"{path} exists"
    assert not docker("ps", "-aq", "--filter", f"name=^({ADDON}|{GATE})$").strip()
    assert not docker("network", "ls", "-q", "--filter", f"name=^{INNER}$").strip()
    try:
        install()
        reload_nginx()
        if FORWARDING:
            text = (DEPLOY / "data/conf/dovecot/extra.conf").read_text()
            EXTRA.write_text(text.replace("= 172.22.1.211\n", f"= {ADDRESS}\n"))
            assert reload_dovecot() == f"login_trusted_networks = {ADDRESS}"
        yield
    finally:
        docker("rm", "-fv", ADDON, GATE, ECHO, f"{ECHO}-2", check=False)
        docker("network", "rm", INNER, check=False)
        docker("volume", "rm", *VOLUMES, check=False)
        for path in (SITE, SERVER, *WRITTEN):
            path.unlink(missing_ok=True)
        reload_nginx()
        if FORWARDING:
            EXTRA.unlink(missing_ok=True)
            assert reload_dovecot() == "login_trusted_networks ="


def test_mailcow_ignores_our_files_in_git() -> None:
    """The included file is the exception: mailcow's git shows it as a new one."""
    included = Path("docker-compose.mailcow-mcp.yml")
    shipped = [
        path.relative_to(DEPLOY)
        for name in ("data", "docker-compose.override.yml", included)
        for path in [DEPLOY / name, *(DEPLOY / name).rglob("*")]
        if path.is_file()
    ]
    assert len(shipped) == 5
    git = ("git", "-C", str(STACK / "mailcow"))
    for path in shipped:
        done = subprocess.run([*git, "check-ignore", "-q", "--no-index", str(path)])
        assert done.returncode == (1 if path == included else 0), path
        assert run(*git, "ls-files", str(path)) == ""


# --- nginx without the container


def test_container_absent() -> None:
    docker("restart", NGINX)

    def answers() -> bool:
        try:
            return web("GET", "/").status == 200
        except OSError:
            return False

    wait_until(answers, 60)
    log, address = NginxLog(), new_address()
    token = secrets.token_hex(8)
    for path in [*PAGES, *OTHERS]:
        for body in (None, b"x" * 100_000):
            method = "POST" if body else "GET"
            reply = web(method, f"{path}?state={token}", body, from_address(address))
            assert reply.status == 503, path
            assert "Preparing" not in reply.text and reply.all("Retry-After") == ["60"]
    command = curl("--http2", "-o", "/dev/null", "-w", "%{http_version} %{http_code}")
    assert run(*command, f"https://{HOST}/mcp/signin?id={token}") == "2 503"
    assert "mail UI" in web("GET", "/").text

    lines = log.requests(address, 16)
    # The error log names the path of the other requests, but nothing of the sign-in pages.
    errors = "\n".join(log.read()[1])
    assert "GET /mcp/token" in errors
    assert not any(token in line for line in lines if "/mcp/authorize" in line)
    assert "/mcp/authorize" not in errors and "/mcp/signin" not in errors


def test_second_file_missing() -> None:
    """The sign-in pages are down then, but mailcow is not."""
    SERVER.unlink()
    try:
        reload_nginx()
        wait_until(lambda: web("GET", "/mcp/signin?id=x").status == 503)
        assert web("GET", "/").status == 200
    finally:
        install()
        reload_nginx()


# --- nginx with a server that returns what it gets

ECHO_CODE = r"""
import hashlib, json, socket, struct, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def body(self):
        if self.headers.get("Transfer-Encoding") != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = b""
        while size := int(self.rfile.readline(), 16):
            data += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return data
    def do_GET(self):
        data = self.body()
        if "slow" in self.path:
            time.sleep(3)
        if "break=" in self.path:
            self.close_connection = True
            if "half" in self.path:
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Ty")
            if "reset" in self.path:
                option = struct.pack("ii", 1, 0)
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, option)
                socket.close(self.connection.detach())
            return
        self.send_response(200)
        if "stream" in self.path:
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for n in range(5):
                part = b"data: %d\n\n" % n
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
                time.sleep(0.4)
            self.wfile.write(b"0\r\n\r\n")
            return
        if "long" in self.path:
            self.send_header("Location", "https://client.example/?state=" + "x" * 7500)
        answer = json.dumps({"method": self.command, "path": self.path, "size": len(data),
            "hash": hashlib.sha256(data).hexdigest(), "headers": self.headers.items()}).encode()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)
    do_POST = do_GET
    def log_message(self, *_): pass

ThreadingHTTPServer(("", 8080), Handler).serve_forever()
"""


@pytest.fixture(scope="module")
def installed(files: None, tmp_path_factory: pytest.TempPathFactory) -> Installed:
    """The add-on's Compose files and its image. Nothing runs yet."""
    docker("build", "-t", IMAGE, str(REPO))
    return Installed(tmp_path_factory.mktemp("deploy"))


# How a container gets the requests: from the gate or, without one, from nginx
BEHIND_NGINX = (
    *("--network", INNER if WITH_GATE else "mcptest_mailcow-network"),
    *("--network-alias", "mailcow-mcp-app" if WITH_GATE else "mailcow-mcp"),
    *("--label", "com.docker.compose.project=mcptest"),
)


@pytest.fixture(scope="class")  # it must be gone before the real container starts
def echo(installed: Installed) -> Iterator[None]:
    """This server instead of the add-on. If there is a gate, it is the real one."""
    if WITH_GATE:
        installed("up", "-d", "--no-deps", "mailcow-mcp-gate")
        wait_until(lambda: is_healthy(GATE))
    docker(
        *("run", "-d", "--name", ECHO, *BEHIND_NGINX),
        *("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"),
        *("--memory=128m", "python:3.13-alpine", "python3", "-c", ECHO_CODE),
    )
    try:
        wait_until(lambda: web("GET", "/mcp").status == 200)
        yield
    finally:
        docker("rm", "-f", ECHO)
        if WITH_GATE:
            installed.remove()


@pytest.mark.usefixtures("echo")
class TestNginx:
    @pytest.mark.parametrize("path", [*PAGES, *OTHERS])
    def test_request_arrives(self, path: str) -> None:
        full, body = f"{path}?a=b%2Fc&u=https%3A%2F%2Fx.example%2Fy%3Fz", secrets.token_bytes(5000)
        address = new_address()
        forged = {
            "X-Real-IP": "9.9.9.9",
            "Forwarded": "for=9.9.9.9",
            "Cookie": "a=1; MCSESSID=mailcow; __Host-mcp-signin-1=ours",
            "Authorization": "Bearer x",
            "Origin": "https://client.example",
        }
        got = web("POST", full, body, forged | from_address(address)).json
        headers = {name.lower(): value for name, value in got["headers"]}
        assert len(headers) == len(got["headers"])
        assert (got["method"], got["path"], got["size"]) == ("POST", full, len(body))
        assert got["hash"] == hashlib.sha256(body).hexdigest()
        assert (headers["host"], headers["x-real-ip"]) == (HOST, address)
        assert headers["authorization"] == "Bearer x"
        assert headers["origin"] == "https://client.example"
        assert "9.9.9.9" not in str(got)
        assert not {"forwarded", "x-forwarded-for"} & headers.keys()
        cookies = headers.get("cookie")
        assert cookies == ("a=1; __Host-mcp-signin-1=ours" if path in PAGES else None)

    @pytest.mark.parametrize(
        ("sent", "expected"),
        [
            ("MCSESSID=x", None),
            ("MCSESSID=x; ours=1", "ours=1"),
            ("ours=1; MCSESSID=x", "ours=1; "),
            ("ours=1; OTHERMCSESSID=x; two=2", "ours=1; OTHERMCSESSID=x; two=2"),
            ("MCSESSID=x; ours=1; MCSESSID=y; two=2", "ours=1; two=2"),
            ("MCSESSID=x; MCSESSID=y", None),
            ("MCSESSID=x; ours=1; MCSESSID=y; MCSESSID=z", None),  # rather none than one of them
        ],
    )
    def test_mailcows_session_stays_with_mailcow(self, sent: str, expected: str | None) -> None:
        got = web("GET", "/mcp/signin", headers={"Cookie": sent}).json
        assert dict(got["headers"]).get("Cookie") == expected

    def test_other_paths_stay_with_mailcow(self) -> None:
        for path in ("/mcp/", "/mcpx", "/mcp.php", "/mcp/healthz", "/healthz"):
            reply = web("GET", path)
            assert reply.status == 404 and b"X-Real-IP" not in reply.body, path

    @pytest.mark.parametrize("path", ["/mcp", "/mcp/signin"])
    @pytest.mark.parametrize("chunked", [False, True])
    def test_size_limit(self, path: str, chunked: bool) -> None:
        log, address = NginxLog(), new_address()
        for size, status in ((1024 * 1024, "200"), (1024 * 1024 + 1, "413")):
            encoding = ["-H", "Transfer-Encoding: chunked"] if chunked else []
            command = curl("--http1.1", "-o", "/dev/null", "-w", "%{http_code}", *encoding)
            done = subprocess.run(
                [*command, "-H", f"X-Forwarded-For: {address}", "--data-binary", "@-"]
                + ["-H", "Expect:", f"https://{HOST}{path}"],
                input=b"x" * size,
                capture_output=True,
                timeout=60,
            )
            assert done.stdout.decode() == status, done.stderr
        accepted, refused = log.requests(address, 2)
        assert '" 200 ' in accepted and '" 413 ' in refused

    @pytest.mark.parametrize("path", ["/mcp", "/mcp/signin"])
    @pytest.mark.parametrize("version", ["--http1.1", "--http2"])
    def test_answers_are_not_buffered(self, path: str, version: str) -> None:
        command = curl(version, "-N", "--compressed", f"https://{HOST}{path}?stream")
        with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
            assert process.stdout
            times = [time.monotonic() for line in process.stdout if line.startswith(b"data")]
        gaps = [after - before for before, after in zip(times, times[1:], strict=False)]
        assert len(times) == 5 and all(0.2 < gap < 0.8 for gap in gaps), gaps

    def test_long_address_to_return_to(self) -> None:
        [location] = web("GET", "/mcp/authorize?long").all("Location")
        assert len(location) > 7500

    def test_pages_are_logged_without_query_and_referrer(self) -> None:
        log, address, token = NginxLog(), new_address(), secrets.token_hex(8)
        headers = from_address(address) | {
            "Referer": f"https://{HOST}/mcp/signin?id={token}",
            "User-Agent": 'Example/1.0 "quoted"',
        }
        web("GET", f"/mcp/authorize?client_id=x&state={token}", headers=headers)
        web("POST", f"/mcp/signin?id={token}", b"password=x", headers)
        web("GET", "/mcp", headers=from_address(address))
        lines = log.requests(address, 3)
        stamp = r"\[\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d \+0000\]"
        user_agent = r'"Example/1\.0 \\x22quoted\\x22"'
        for line, request in zip(lines, ["GET /mcp/authorize", "POST /mcp/signin"], strict=False):
            pattern = rf'{address} - - {stamp} "{request} HTTP/1\.1" 200 \d+ "-" {user_agent}'
            assert re.fullmatch(pattern, line), line
        assert '"GET /mcp HTTP/1.1" 200' in lines[2]
        assert token not in "\n".join(sum(log.read(), []))

    def test_long_address_over_http2(self) -> None:
        """nginx limits the compressed length there, so more fits than over HTTP/1.1."""
        log, address = NginxLog(), new_address()
        command = curl("--http2", "-o", "/dev/null", "-w", "%{http_code}")
        path = f"/mcp/authorize?state={'x' * 9_000}"
        status = run(*command, "-H", f"X-Forwarded-For: {address}", f"https://{HOST}{path}")
        assert status == "200"
        [line] = log.requests(address, 1)
        assert '"GET /mcp/authorize HTTP/1.1" 200 ' in line

    def test_client_that_leaves_is_logged(self) -> None:
        log, address = NginxLog(), new_address()
        command = curl("-H", f"X-Forwarded-For: {address}", "--max-time", "1")
        run(*command, f"https://{HOST}/mcp/signin?slow", check=False)
        [line] = log.requests(address, 1)
        assert '"GET /mcp/signin HTTP/1.1" 499 ' in line

    @pytest.mark.parametrize("path", PAGES)
    def test_request_without_host(self, path: str) -> None:
        """Possible only with HTTP/1.0. Refused, but the log has the real address."""
        log, address, token = NginxLog(), new_address(), secrets.token_hex(8)
        reply = raw(f"POST {path}?state={token} HTTP/1.0\r\nX-Forwarded-For: {address}\r\n\r\n")
        assert reply.startswith("HTTP/1.1 400 ") and "X-Real-IP" not in reply
        [line] = log.requests(address, 1)
        assert f'"POST {path} HTTP/1.1" 400 ' in line
        assert token not in "\n".join(sum(log.read(), []))
        assert not log.of("127.0.0.1")

    def test_other_request_without_host(self) -> None:
        log, address = NginxLog(), new_address()
        reply = raw(f"GET /mcp HTTP/1.0\r\nX-Forwarded-For: {address}\r\n\r\n")
        assert '"Host"' not in reply  # the add-on itself refuses that, see TestAddon
        assert len(log.requests(address, 1)) == 1

    @pytest.mark.parametrize("path", ["/mcp", "/mcp/signin"])
    def test_time_limit(self, path: str, short_limits: None) -> None:
        """Not 503 with Retry-After: a client could send a message twice."""
        reply = web("POST", f"{path}?slow", b"x")
        assert reply.status == 504
        assert reply.all("Retry-After") == [] and reply.all("Cache-Control") == ["no-store"]

    @pytest.mark.parametrize("path", [*PAGES, *OTHERS])
    @pytest.mark.parametrize("how", ["close", "reset", "half"])
    def test_connection_breaks(self, path: str, how: str) -> None:
        """The add-on got the request, so it may have sent a message before it crashed."""
        for body in (None, b"x" * 100):
            reply = web("POST" if body else "GET", f"{path}?break={how}", body)
            assert reply.status == 504 and reply.all("Retry-After") == []
            assert reply.all("Cache-Control") == ["no-store"]

    def test_several_addresses(self) -> None:
        """nginx goes on to the next address after a refusal, but not after a request. So does the
        gate, which is the one that sees two addresses then."""
        second = f"{ECHO}-2"
        docker(
            *("run", "-d", "--init", "--name", second, *BEHIND_NGINX),
            *("--cap-drop=ALL", "python:3.13-alpine", "sleep", "600"),
        )
        try:
            reload_nginx()
            time.sleep(1)
            for path in ("/mcp", "/mcp/signin"):
                for _ in range(6):
                    assert web("POST", path, b"x").status == 200
                    reply = web("POST", f"{path}?break=close", b"x")
                    assert reply.status == 504 and reply.all("Retry-After") == []
        finally:
            docker("rm", "-f", second)
            reload_nginx()
            time.sleep(1)

    @pytest.mark.parametrize("miss", ["signin/", "authorize/", "signin/x", "signinx", "SignIn"])
    def test_near_misses_of_the_pages(self, miss: str) -> None:
        log, address, token = NginxLog(), new_address(), secrets.token_hex(8)
        reply = web("GET", f"/mcp/{miss}?id={token}", headers=from_address(address))
        assert reply.status == 404 and "X-Real-IP" not in reply.text
        [line] = log.requests(address, 1)
        assert f'"GET /mcp/{miss} HTTP/1.1" 404 ' in line
        assert token not in "\n".join(sum(log.read(), []))

    def test_plain_http(self, no_redirect: None) -> None:
        """With HTTP_REDIRECT=n, mailcow's sites answer there, too."""
        for path in [*PAGES, *OTHERS]:
            log, address, token = NginxLog(), new_address(), secrets.token_hex(8)
            url = f"http://{HOST}{path}?state={token}"
            got = json.loads(
                run(
                    *("curl", "-sS", "--noproxy", "*", "--resolve", f"{HOST}:80:{nginx_ip()}"),
                    *("-H", f"X-Forwarded-For: {address}", url),
                )
            )
            assert dict(got["headers"])["X-Real-IP"] == address
            [line] = log.requests(address, 1)
            if path in PAGES:
                assert f'"GET {path} HTTP/1.1" 200 ' in line
                assert token not in "\n".join(sum(log.read(), []))


@pytest.mark.parametrize("path", ["/mcp", "/mcp/signin"])
def test_no_connection_in_time(path: str) -> None:
    """The request did not reach the add-on, so the client can repeat it."""

    def change(text: str) -> str:
        # Nobody has this address. The kernel takes 3 seconds to find that out.
        text = text.replace("//mailcow-mcp:8080", "//10.249.77.222:8080")
        return text.replace("proxy_connect_timeout 10s", "proxy_connect_timeout 1s")

    install(change)
    try:
        reload_nginx()
        time.sleep(1)
        log = NginxLog()
        reply = web("GET", path)
        assert reply.status == 503 and reply.all("Retry-After") == ["60"]
        if path == "/mcp":
            assert "timed out" in "\n".join(log.read()[1])
    finally:
        install()
        reload_nginx()
        time.sleep(1)


@pytest.mark.parametrize("path", ["/mcp", "/mcp/signin"])
def test_connection_refused(path: str) -> None:
    """While the add-on starts, for example. Here with a container that has no such port."""
    form = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
    other = docker("inspect", "-f", form, DOVECOT).strip()
    install(lambda text: text.replace("//mailcow-mcp:8080", f"//{other}:8080"))
    try:
        reload_nginx()
        time.sleep(1)
        log = NginxLog()
        reply = web("POST", path, b"x")
        assert reply.status == 503 and reply.all("Retry-After") == ["60"]
        if path == "/mcp":
            assert "refused" in "\n".join(log.read()[1])
    finally:
        install()
        reload_nginx()
        time.sleep(1)


# --- The real container


@pytest.fixture(scope="module")
def addon(installed: Installed) -> Iterator[Installed]:
    """Start the service with the shipped Compose file. Only image and CA are different."""

    def containers() -> set[str]:
        label = "label=com.docker.compose.project=mcptest"
        return set(docker("ps", "-q", "--no-trunc", "--filter", label).split())

    others = containers()
    try:
        installed.start()
        wait_healthy()
        yield installed
        assert others <= containers()  # nothing else was recreated
    finally:
        installed.remove()
        docker("volume", "rm", *VOLUMES)


def wait_healthy() -> None:
    wait_until(lambda: is_healthy(ADDON), 60)
    # nginx may know the address of the last container for 10 s.
    path = "/.well-known/oauth-protected-resource/mcp"
    wait_until(lambda: web("GET", path).status == 200)


def events(name: str) -> list[dict[str, Any]]:
    lines = docker("logs", ADDON).splitlines()
    return [found for line in lines if (found := json.loads(line))["event"] == name]


class Browser:
    """A user with a browser and an AI client, at one address."""

    def __init__(self) -> None:
        self.address = new_address()
        self.cookies: dict[str, str] = {"MCSESSID": "mailcow"}
        self.replies: list[Reply] = []
        self.page = ""

    def send(
        self, method: str, path: str, form: dict[str, Any] | None = None, **headers: str
    ) -> Reply:
        body = urlencode(form, doseq=True).encode() if form else None
        headers |= from_address(self.address)
        if form:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if path.partition("?")[0] in PAGES:
            headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in self.cookies.items())
        reply = web(method, path, body, headers)
        for cookie in reply.all("Set-Cookie"):
            name, _, value = cookie.partition(";")[0].partition("=")
            self.cookies[name] = value
        self.replies.append(reply)
        return reply

    def open(self) -> str:
        """Register a client and open the sign-in page. Return the path of the page."""
        client = {"client_name": "Test", "redirect_uris": ["https://client.example/callback"]}
        client["token_endpoint_auth_method"] = "none"
        body = json.dumps(client).encode()
        json_type = {"Content-Type": "application/json"}
        reply = web("POST", "/mcp/register", body, json_type | from_address(self.address))
        assert reply.status == 201, reply.text
        self.client_id = reply.json["client_id"]
        self.verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(self.verifier.encode()).digest()
        query = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": client["redirect_uris"][0],
            "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
            "code_challenge_method": "S256",
            "resource": URL,
            "state": "some-state",
        }
        reply = self.send("GET", f"/mcp/authorize?{urlencode(query)}")
        assert reply.status == 302, reply.text
        target = urlsplit(reply.all("Location")[0])
        assert target.path == "/mcp/signin"
        self.page = f"{target.path}?{target.query}"
        return self.page

    def submit(self, password: str, **more: Any) -> Reply:
        page = self.send("GET", self.page)
        assert page.status == 200
        csrf = re.findall(r'name="csrf" value="([0-9a-f]{64})"', page.text)[0]
        form = {"csrf": csrf, "mailbox": ALICE, "password": password}
        return self.send("POST", self.page, form | more, Origin="null")

    def tokens(self, password: str) -> dict[str, Any]:
        self.open()
        reply = self.submit(password, permission=["organise"])
        assert reply.status == 200, reply.status
        link = html.unescape(re.findall(r'<a href="([^"]*)"', reply.text)[0])
        [code] = parse_qs(urlsplit(link).query)["code"]
        return self.token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://client.example/callback",
            code_verifier=self.verifier,
        )

    def token(self, **form: str) -> dict[str, Any]:
        reply = self.send("POST", "/mcp/token", form | {"client_id": self.client_id})
        assert reply.status == 200, reply.status
        found: dict[str, Any] = reply.json
        return found


def folders(tokens: dict[str, Any]) -> list[str]:
    """Call a tool."""
    params = {"name": "list_folders", "arguments": {}}
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {tokens['access_token']}",
    }
    reply = web("POST", "/mcp", json.dumps(call).encode(), headers)
    assert reply.status == 200, reply.text
    result = reply.json["result"]
    assert not result.get("isError"), result
    return [folder["untrusted_name"] for folder in result["structuredContent"]["folders"]]


@contextmanager
def seconds(most: float) -> Iterator[None]:
    started = time.monotonic()
    yield
    assert time.monotonic() - started < most


@pytest.mark.usefixtures("addon")
class TestAddon:
    def test_container_has_no_rights(self) -> None:
        info = inspect()
        host, config = info["HostConfig"], info["Config"]
        assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["CapAdd"]
        assert host["SecurityOpt"] == ["no-new-privileges:true"] and not host["Privileged"]
        assert host["PidsLimit"] == 512
        assert host["Memory"] == 768 * 1024**2 and not host["PortBindings"]
        assert host["RestartPolicy"]["Name"] == "always" and config["StopTimeout"] == 45
        assert config["User"] == "10211:10211"
        assert {mount["Destination"] for mount in info["Mounts"]} == {"/data", "/secret", "/ca.pem"}
        networks = info["NetworkSettings"]["Networks"]
        if WITH_GATE:
            assert list(networks) == [INNER]
        else:
            [network] = networks.values()
            assert network["IPAddress"] == ADDRESS
        script = """
            id -u; grep -E '^Cap(Prm|Eff|Bnd)' /proc/1/status | sort -u -k2 | cut -f2
            for path in / /app /usr /home /etc; do touch $path/x 2>/dev/null && echo $path; done
            stat -c '%u %a' /data /secret /secret/*
        """
        output = docker("exec", ADDON, "sh", "-c", script).splitlines()
        assert output == ["10211", "0" * 16, "10211 700", "10211 700", "10211 600"]

    @pytest.mark.skipif(not WITH_GATE, reason="this kind has no gate")
    def test_gate_has_no_rights(self) -> None:
        info = inspect(GATE)
        host, config = info["HostConfig"], info["Config"]
        assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["CapAdd"]
        assert host["SecurityOpt"] == ["no-new-privileges:true"] and not host["Privileged"]
        assert host["Memory"] == 512 * 1024**2 and host["PidsLimit"] == 64
        assert not host["PortBindings"] and info["Mounts"] == []
        assert host["RestartPolicy"]["Name"] == "always" and config["StopTimeout"] == 45
        assert config["User"] == "10211:10211"
        networks = info["NetworkSettings"]["Networks"]
        assert networks.keys() == {INNER, "mcptest_mailcow-network"}
        assert networks["mcptest_mailcow-network"]["IPAddress"] == ADDRESS

    def test_metadata(self) -> None:
        for path in OTHERS[-2:]:
            reply = web("GET", path)
            assert reply.status == 200 and URL in reply.text
        reply = web("POST", "/mcp", b"{}")
        [challenge] = reply.all("WWW-Authenticate")
        assert reply.status == 401
        assert f'resource_metadata="https://{HOST}/.well-known/' in challenge

    def test_other_names_are_refused(self) -> None:
        for path in ("/mcp", "/mcp/signin?id=x"):
            assert web("GET", path, headers={"Host": "autoconfig.x.example"}).status == 421

    def test_request_without_host_is_refused(self) -> None:
        for path in ("/mcp", "/mcp/token", "/mcp/signin?id=x"):
            assert re.match(r"HTTP/1\.1 4\d\d ", raw(f"GET {path} HTTP/1.0\r\n\r\n")), path

    def test_headers_do_not_contradict_each_other(self, credentials: dict[str, str]) -> None:
        browser = Browser()
        browser.tokens(credentials["ALICE_NARROW"])
        redirect, page, forwarding, _ = browser.replies
        for reply in (page, forwarding):
            [policy] = reply.all("Content-Security-Policy")
            assert "frame-ancestors 'none'" in policy and "default-src 'none'" in policy
        for reply in (redirect, page, forwarding, web("GET", "/mcp"), web("POST", "/mcp/token")):
            names = [name.lower() for name, _ in reply.headers if name.lower() != "set-cookie"]
            assert len(names) == len(set(names)), names
            assert reply.all("X-Frame-Options") == ["DENY"]
            assert reply.all("X-Content-Type-Options") == ["nosniff"]
            assert reply.all("Strict-Transport-Security") == ["max-age=31536000;"]
            assert reply.all("Cache-Control") == ["no-store"]
        for reply in (redirect, page, forwarding):
            assert reply.all("Referrer-Policy") == ["no-referrer"]
            assert reply.all("Content-Encoding") == []

    def test_connection_survives_a_restart(
        self, credentials: dict[str, str], addon: Installed
    ) -> None:
        browser = Browser()
        tokens = browser.tokens(credentials["ALICE_NARROW"])
        assert "INBOX" in folders(tokens)
        waiting = Browser()
        waiting.open()  # this sign-in goes on afterwards, too
        with seconds(30):
            docker("stop", ADDON)
        assert inspect()["State"]["ExitCode"] == 0
        assert web("GET", "/mcp").status == 503
        docker("start", ADDON)
        wait_healthy()
        assert "INBOX" in folders(tokens)
        assert waiting.submit(credentials["ALICE_NARROW"]).status == 200

        before = inspect()["Id"]
        addon("up", "-d", "--no-deps", "--force-recreate", "mailcow-mcp")
        wait_healthy()
        assert inspect()["Id"] != before
        assert "INBOX" in folders(tokens)
        fresh = browser.token(grant_type="refresh_token", refresh_token=tokens["refresh_token"])
        assert "INBOX" in folders(fresh)

    def test_signals_that_do_not_come_from_docker(self) -> None:
        """Docker starts the container again. It would not do so after "docker stop".

        During the first moments, before Python has a handler, the kernel ignores the signal,
        because the process has the number 1.
        """

        def terminate() -> None:
            pid = inspect()["State"]["Pid"]
            assert pid > 1
            os.kill(pid, signal.SIGTERM)

        for delay in (0, 0.2, 0.5):
            docker("restart", "-t", "60", ADDON)
            time.sleep(delay)
            terminate()
            wait_until(lambda: inspect()["State"]["Pid"] > 1)
            wait_healthy()
        count = inspect()["RestartCount"]
        terminate()
        wait_until(lambda: inspect()["RestartCount"] == count + 1)
        wait_healthy()

    def test_logs_through_crowdsec(self) -> None:
        """A wrong password, in the logs of nginx and the add-on."""
        log, browser = NginxLog(), Browser()
        browser.open()
        reply = browser.submit(Password(secrets.token_hex(16)))
        assert reply.status in (200, 400, 401, 403), reply.status
        access = log.requests(browser.address, 4)
        assert not any("?" in line for line in access)
        [failed] = [
            line
            for line in docker("logs", ADDON).splitlines()
            if "signin_failed" in line and browser.address in line
        ]
        assert json.loads(failed)["reason"] == "bad_credentials"
        results = replay({"a.nginx": access, "b.mailcow-mcp": [failed]})
        found = results["a.nginx"].parsed
        assert [found[line]["http_path"] for line in access] == [
            *("/mcp/register", "/mcp/authorize", "/mcp/signin", "/mcp/signin")
        ]
        assert {entry["source_ip"] for entry in found.values()} == {browser.address}
        assert found[access[3]]["http_status"] == str(reply.status)
        assert results["b.mailcow-mcp"].parsed[failed]["source_ip"] == browser.address

    def test_forwarding(self) -> None:
        """Dovecot believes our container, or the gate, only with extra.conf."""
        docker("restart", ADDON)
        started = inspect()["State"]["StartedAt"]
        wait_healthy()
        lines = docker("logs", "--since", started, ADDON).splitlines()
        reasons = [e["reason"] for e in map(json.loads, lines) if "forwarding" in e["event"]]
        assert reasons == ([] if FORWARDING else ["not_trusted"])

        browser = Browser()
        browser.open()
        browser.submit(Password(secrets.token_hex(16)))
        logged = browser.address if FORWARDING else ADDRESS

        def found() -> bool:
            lines = docker("logs", "--since", started, DOVECOT).splitlines()
            return any("imap-login" in line and f"rip={logged}," in line for line in lines)

        wait_until(found)
