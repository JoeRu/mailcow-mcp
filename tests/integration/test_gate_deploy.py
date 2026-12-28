"""The gate in the test mailcow: what the add-on can reach, sending, the switch, and restarts.

MCPTEST_FORWARDING=1 uv run pytest -m deploy -s --tb=short tests/integration/test_gate_deploy.py

Runs on the host, as root, with the installation of test_deploy.py. -s shows the measured values.
The first tests install the add-on in a way of their own, so they come before the others.
"""

import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Self

import pytest
import test_deploy as deploy
from e2e import (
    POSTFIX,
    RECIPIENT,
    RSPAMD,
    Accounts,
    Background,
    accepted_by_postfix,
    cgroup,
    connections_to,
    counted,
    gate_events,
    memory,
    note,
    paused,
    sign_in,
)
from helpers import ALICE, BOB, DOMAIN, Password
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
    mail_address,
    run,
    wait_until,
)
from test_deploy import (
    DOVECOT,
    HOST,
    NGINX,
    OTHERS,
    PAGES,
    VOLUMES,
    Browser,
    curl,
    folders,
    wait_healthy,
    web,
)

pytestmark = [
    pytest.mark.deploy,
    pytest.mark.skipif(not WITH_GATE, reason="this kind has no gate"),
]

files = deploy.files
installed = deploy.installed
addon = deploy.addon
credentials = deploy.credentials

MAILCOW = "mcptest_mailcow-network"
PROJECT = "label=com.docker.compose.project=mcptest"
LABEL = ("--label", "com.docker.compose.project=mcptest")
POSTFIX_IP, DOVECOT_IP, DNS_IP = "10.249.77.253", "10.249.77.250", "10.249.77.254"
ALPINE = "python:3.13-alpine"
UNBOUND = "mcptest-unbound-mailcow-1"
OWN_PORTS = [110, 465, 993, 3128, 4190, 8080]


def python(*command: str, code: str, given: object = None) -> Any:
    """Run code in a container, with a value on stdin, and return what it prints. The command is
    the one for Docker, without the program."""
    done = subprocess.run(
        ["docker", *command, "python3", "-c", code],
        input=Password(json.dumps(given)),  # it can contain one
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def throwaway(network: str = MAILCOW) -> tuple[str, ...]:
    """The command for a container that exists only for one call."""
    name = f"mcptest-try-{secrets.token_hex(4)}"
    return ("run", "--rm", "-i", "--name", name, "--network", network, *LABEL, ALPINE)


class Outage:
    """How long /mcp does not answer. Asks several times a second."""

    def __init__(self) -> None:
        self._answered = [time.monotonic()]
        self.statuses = Counter[int]()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.end()

    def _run(self) -> None:
        while not self._stop.wait(0.05):
            try:
                status = web("POST", "/mcp", b"{}").status
            except OSError:
                status = 0
            self.statuses[status] += 1
            if status in (200, 401):
                self._answered.append(time.monotonic())

    def end(self) -> float:
        """Return the longest time between two answers."""
        self._stop.set()
        self._thread.join()
        times = [*self._answered, time.monotonic()]
        return max(after - before for before, after in zip(times, times[1:], strict=False))


# --- Postfix

SMTP = r"""
import json, smtplib, socket, ssl, sys

given = json.load(sys.stdin)
context = ssl.create_default_context(cafile="/ca.pem")

class Client(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        raw = socket.create_connection((host, port), timeout)
        raw.sendall(given.get("first", "").encode())
        try:
            return context.wrap_socket(raw, server_hostname="mail.mcptest.example")
        except OSError as error:
            print(json.dumps([0, type(error).__name__]))
            sys.exit()

client = Client(given["host"], 465, timeout=30)
client.ehlo("mcptest.example")
answer = 235, b""
if given.get("password"):
    client.user, client.password = given["user"], given["password"]
    try:
        answer = client.auth("PLAIN", client.auth_plain)
    except smtplib.SMTPAuthenticationError as error:
        answer = error.args
if answer[0] < 300:
    answer = client.docmd("MAIL", f"FROM:<{given['sender']}>")
if answer[0] < 300:
    answer = client.docmd("RCPT", f"TO:<{given['to']}>")
if answer[0] < 300:
    answer = client.data(given["message"].encode())
print(json.dumps([answer[0], answer[1].decode()]))
"""


def submit(
    host: str, subject: str = "", password: str = "", sender: str = ALICE, first: str = ""
) -> tuple[int, str]:
    """Send a message to Bob from the add-on's container. Return the last answer of Postfix, or 0
    if there is no TLS connection."""
    message = (
        f"From: <{sender}>\r\nTo: <{BOB}>\r\nSubject: {subject}\r\n"
        f"Message-ID: <{subject}@{DOMAIN}>\r\nDate: Sat, 26 Dec 2026 12:00:00 +0000\r\n\r\n"
        "Hello Bob, this is a message of the test mailcow.\r\n"
    )
    given = {"host": host, "user": ALICE, "password": password, "to": BOB}
    given |= {"sender": sender, "message": message, "first": first}
    code, text = python("exec", "-i", ADDON, code=SMTP, given=given)
    return code, text


@contextmanager
def delivered(subject: str) -> Iterator[tuple[str, str]]:
    """Wait for a message to Bob. Return its folder and headers. It is removed afterwards."""
    where = ("-u", BOB, "mailbox", "*", "header", "subject", subject)
    fetch = ("doveadm", "-f", "flow", "fetch", *where[:2], "mailbox hdr", *where[2:])
    found = ""

    def arrived() -> bool:
        nonlocal found
        found = docker("exec", DOVECOT, *fetch, check=False)
        return "mailbox=" in found

    wait_until(arrived)
    try:
        folder, _, headers = found.partition("mailbox=")[2].partition(" hdr=")
        yield folder, headers
    finally:
        docker("exec", DOVECOT, "doveadm", "expunge", *where)


def judged(subject: str) -> tuple[float, str]:
    """Return Rspamd's score for a message, and the address that it saw."""
    lines = [
        line
        for line in docker("logs", "--since", "2m", RSPAMD).splitlines()
        if "rspamd_task_write_log" in line and subject in line
    ]
    [line] = lines
    [score] = re.findall(r"\[(-?[\d.]+)/[\d.]+\]", line)
    [address] = re.findall(r" ip: ([\d.]+),", line)
    return float(score), address


def send_and_judge(host: str, password: str) -> tuple[float, str, list[str]]:
    subject = f"mcptest-{secrets.token_hex(6)}"
    code, text = submit(host, subject, password)
    assert code == 250, text
    with delivered(subject) as (folder, headers):
        assert folder == "INBOX"
        score, address = judged(subject)
        shown = re.findall(r"(?im)^((?:Received|X-Spam[\w-]*):.*(?:\n[ \t].*)*)", headers)
        shown = [" ".join(each.split()) for each in shown]
        note(f"mail through {host}", score=score, address_for_rspamd=address, headers=shown)
        assert address not in headers  # mailcow removes it, so recipients do not see it
        return score, address, shown


# --- The switch


def started() -> Any:
    """Whether the add-on says that it has a gate. None: this version does not know gates."""
    [event] = deploy.events("started")
    return event.get("gate")


def test_switch_and_way_back(
    installed: Installed, credentials: dict[str, str], tmp_path: Path
) -> None:
    """The way of an existing installation, with a client that signs in only once."""
    image = run(str(REPO / "tests/integration/released_image.sh")).splitlines()[0]
    released = Installed(tmp_path, "0.3.0", image)
    old = Installed(tmp_path, "0.3.0", IMAGE)
    both = "mailcow-mcp", "mailcow-mcp-gate"
    said = []
    try:
        released.start()
        wait_healthy()
        said.append(started())
        tokens = Browser().tokens(credentials["ALICE_NARROW"])
        assert "INBOX" in folders(tokens)

        def works(outage: Outage, what: str) -> None:
            wait_healthy()
            time.sleep(1)
            note(f"{what}: /mcp is away", seconds=outage.end(), statuses=dict(outage.statuses))
            assert "INBOX" in folders(tokens)
            assert outage.statuses[0] == 0 and set(outage.statuses) <= {200, 401, 503}
            said.append(started())

        with Outage() as outage:
            old.start()  # what an automatic update does
            works(outage, "new image, old file")
        assert deploy.docker("ps", "-aq", "--filter", f"name=^{GATE}$") == ""
        before = send_and_judge("postfix", credentials["ALICE_NARROW"])

        with Outage() as outage:
            installed("rm", "-sf", "mailcow-mcp")
            installed.start()
            works(outage, "switch to the gate")
        assert inspect(GATE)["NetworkSettings"]["Networks"][MAILCOW]["IPAddress"] == ADDRESS
        assert list(inspect()["NetworkSettings"]["Networks"]) == [INNER]
        after = send_and_judge("mailcow-mcp-gate", credentials["ALICE_NARROW"])
        assert after[0] <= before[0], "Rspamd thinks worse of mail that comes through the gate"

        with Outage() as outage:
            installed("rm", "-sf", *both)
            released.start()
            works(outage, "way back")
        assert inspect()["NetworkSettings"]["Networks"][MAILCOW]["IPAddress"] == ADDRESS
        docker("network", "rm", INNER)

        # Once more, straight from the old image and the old file
        with Outage() as outage:
            installed("rm", "-sf", "mailcow-mcp")
            installed.start()
            works(outage, "switch from the released version")
        assert inspect(GATE)["NetworkSettings"]["Networks"][MAILCOW]["IPAddress"] == ADDRESS
        assert said == [None, False, True, None, True]
    finally:
        docker("rm", "-fv", ADDON, GATE, check=False)
        docker("network", "rm", INNER, check=False)
        docker("volume", "rm", *VOLUMES, check=False)
        for path in WRITTEN:
            path.unlink(missing_ok=True)


# --- The limits, with stand-ins for the add-on and Dovecot

FLOOD = r"""
import json, selectors, socket, sys, time

DATA = bytes(256 * 1024)

class Peers:
    # Nothing happens on an idle connection. On the others, one side sends without end and the
    # other does not read: "D" for down, the answers, "U" for up, the requests.
    def __init__(self):
        self.all, self.selector = [], selectors.DefaultSelector()

    def add(self, sock):
        sock.setblocking(False)
        self.all.append(sock)
        self.selector.register(sock, selectors.EVENT_READ)

    def stall(self, sock, sends):
        if sends:
            self.selector.modify(sock, selectors.EVENT_WRITE)
        else:
            self.selector.unregister(sock)

    def turn(self, seconds):
        for key, events in self.selector.select(seconds):
            sock = key.fileobj
            if sock not in self.all:
                self.accept(sock)
                continue
            try:
                if events & selectors.EVENT_WRITE:
                    sock.send(DATA)
                elif kind := sock.recv(1):
                    self.stall(sock, kind == b"D")
                else:
                    raise OSError
            except BlockingIOError:
                pass
            except OSError:
                self.selector.unregister(sock)
                self.all.remove(sock)
                sock.close()

    def accept(self, server):
        self.add(server.accept()[0])

peers = Peers()
if sys.argv[1] == "serve":
    for port in (8080, 993):
        server = socket.create_server(("", port), backlog=1024)
        peers.selector.register(server, selectors.EVENT_READ)
    while True:
        peers.turn(None)

_, host, port, kind, stalled, idle = sys.argv
address = socket.gethostbyname(host), int(port)
for number in range(int(stalled) + int(idle)):
    try:
        sock = socket.create_connection(address, 10)
    except ConnectionResetError:  # refused, and faster than we are
        continue
    peers.add(sock)
    if number < int(stalled):
        sock.sendall(kind.encode())
        peers.stall(sock, kind == "U")
    peers.turn(0)
end = time.monotonic() + 15
while time.monotonic() < end:
    peers.turn(0.5)
print(len(peers.all), flush=True)
sys.stdin.read()
"""


@contextmanager
def flood(
    command: list[str], host: str, port: int, stalled: int, idle: int, kind: str = "D"
) -> Iterator[int]:
    """Hold connections. Returns how many of them there are after 15 seconds."""
    arguments = [host, str(port), kind, str(stalled), str(idle)]
    process = subprocess.Popen(
        [*command, "-c", FLOOD, *arguments],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdin and process.stdout
    try:
        yield int(process.stdout.readline())
    finally:
        process.stdin.close()
        process.wait(30)


@pytest.fixture
def stand_ins(installed: Installed) -> Iterator[None]:
    """Only the gate, with containers that send without end in the places of the add-on and
    Dovecot."""
    names = "mcptest-flood-addon", "mcptest-flood-dovecot"
    places = (INNER, "mailcow-mcp-app"), (MAILCOW, "dovecot")
    try:
        docker("stop", DOVECOT)
        installed("up", "-d", "--no-deps", "mailcow-mcp-gate")
        for name, (network, alias) in zip(names, places, strict=True):
            docker(
                *("run", "-d", "--rm", "--init", "--name", name, "--network", network, *LABEL),
                *(
                    "--network-alias",
                    alias,
                    "--ulimit",
                    "nofile=8192",
                    "--cap-drop=ALL",
                    "--memory=1g",
                ),
                *(ALPINE, "python3", "-c", FLOOD, "serve"),
            )
        wait_until(lambda: is_healthy(GATE))
        yield
    finally:
        try:
            docker("rm", "-f", *names, check=False)
            installed.remove()
        finally:
            docker("start", DOVECOT)
            wait_until(lambda: "OK" in greeting(), 60)


# Runs in the gate's network namespace and gives its loopback interface a public address and that of
# mailcow's DNS server. So the gate finds a host on the internet here, and nobody else is affected.
PUBLIC_IP, PUBLIC_NAME = "93.184.216.34", "client.example"
SILENT = r"""
import socket, subprocess, sys, threading

for address in sys.argv[1:]:
    subprocess.run(["ip", "address", "add", address + "/32", "dev", "lo"], check=True)

def names():
    dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns.bind((sys.argv[2], 53))
    while True:
        data, client = dns.recvfrom(4096)
        question = data[12 : data.index(0, 12) + 5]
        ipv4 = question[-4:-2] == bytes([0, 1])
        head = data[:2] + bytes([0x81, 0x80, 0, 1, 0, ipv4, 0, 0, 0, 0])
        record = bytes([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]) + socket.inet_aton(sys.argv[1])
        dns.sendto(head + question + (record if ipv4 else b""), client)

threading.Thread(target=names, daemon=True).start()
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
server.bind((sys.argv[1], 443))
server.listen(64)
print("ready", flush=True)

def serve(sock):
    try:
        if sock.recv(1) == b"D":
            while True:
                sock.sendall(bytes(65536))
        threading.Event().wait()
    except OSError:
        pass

while True:
    threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
"""

# Asks for all hosts at once, then holds what it has got for a few seconds. In a tunnel, one side
# sends as much as the gate allows, and the other does not read.
TUNNELS = r"""
import json, socket, sys, time

hosts, kind = json.load(sys.stdin)
address = socket.gethostbyname("mailcow-mcp-gate"), 3128
socks = []
for host in hosts:
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.settimeout(10)
    sock.connect(address)
    sock.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
    socks.append(sock)
answers = [sock.recv(19).decode() for sock in socks]
for sock, answer in zip(socks, answers):
    if " 200 " in answer:
        sock.setblocking(False)
        try:
            sock.send(b"D" if kind == "D" else b"U" + bytes(64 * 1024 - 1))
        except BlockingIOError:
            pass
if any(" 200 " in answer for answer in answers):
    time.sleep(4)
alive = 0
for sock, answer in zip(socks, answers):
    try:
        alive += " 200 " in answer and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    except OSError:
        pass
print(json.dumps([[answer[9:12] for answer in answers], alive]))
"""


@contextmanager
def silent_host() -> Iterator[None]:
    """A host on the internet that the gate can reach by its name."""
    name = "mcptest-flood-internet"
    docker(
        *("run", "-d", "--rm", "--init", "--name", name, "--network", f"container:{GATE}", *LABEL),
        *("--cap-drop=ALL", "--cap-add=NET_ADMIN", "--memory=256m"),
        *(ALPINE, "python3", "-c", SILENT, PUBLIC_IP, DNS_IP),
    )
    try:
        wait_until(lambda: "ready" in docker("logs", name))
        yield
    finally:
        docker("rm", "-f", name, check=False)


def tunnels(hosts: list[str], kind: str = "") -> tuple[Counter[str], int]:
    """Return the answers of the gate, and how many tunnels are still open after some seconds."""
    command = ("exec", "-i", "mcptest-flood-addon")
    statuses, alive = python(*command, code=TUNNELS, given=[hosts, kind])
    return Counter(statuses), alive


def greeting() -> str:
    try:
        with socket.create_connection((DOVECOT_IP, 143), 5) as sock:
            sock.settimeout(5)
            return sock.recv(100).decode()
    except OSError:
        return ""


@pytest.mark.parametrize("kind", ["D", "U"], ids=["answers", "requests"])
@pytest.mark.usefixtures("stand_ins")
def test_memory_at_the_limits(kind: str) -> None:
    """The most that the add-on can have at a time, 256 requests and 112 connections for mail, do
    not move, and all other places are taken by connections that are idle. All 32 for the internet
    do not move either. If all 1,536 others stalled,
    which only somebody who took over the add-on could cause, 512 MB would not be enough."""
    web_stalled, mail_stalled = 256, 112
    note("gate before", **memory(GATE))
    inside = ["docker", "exec", "-i", "mcptest-flood-addon", "python3"]
    more_web, more_mail, before = 100, 50, inspect(GATE)["State"]["StartedAt"]
    with (
        flood([sys.executable], ADDRESS, 8080, web_stalled, 512 - web_stalled, kind) as web_open,
        flood(
            inside, "mailcow-mcp-gate", 993, mail_stalled, 1024 - mail_stalled, kind
        ) as mail_open,
    ):
        what = f"{web_stalled} + {mail_stalled} stalled, {kind}"
        note(what, web=web_open, mail=mail_open, **memory(GATE))
        assert (web_open, mail_open) == (512, 1024)
        replies = [web("GET", "/mcp") for _ in range(more_web)]
        statuses = Counter(reply.status for reply in replies)
        with flood(inside, "mailcow-mcp-gate", 993, 0, more_mail) as mail_too_many:
            pass
        wait_until(lambda: counted("gate_refused", "busy") >= more_web + more_mail, 70)
        time.sleep(3)
        busy = counted("gate_refused", "busy")
        note("above the limits", statuses=dict(statuses), mail=mail_too_many, logged=busy)
        after = memory(GATE)
        note(what, **after)
        assert statuses == {503: more_web} and mail_too_many == 0
        assert {tuple(reply.all("Retry-After")) for reply in replies} == {("60",)}
        assert busy == more_web + more_mail
        # The threads stay, so they are counted together with those for Dovecot.
        with paused(UNBOUND):
            slow, _ = tunnels([f"slow{number}.example.org" for number in range(32)])
        threads = int(cgroup("pids.peak", GATE))
        note("32 lookups that hang", answers=dict(slow), processes_and_threads=threads)
        assert slow == {"502": 32}
        assert 1 + 32 + 8 <= threads <= 50  # of 64. The health check comes and goes
        with silent_host():
            answers, alive = tunnels([PUBLIC_NAME] * 33, kind)
        after = memory(GATE)
        note("and 32 tunnels", answers=dict(answers), alive=alive, **after)
        assert answers == {"200": 32, "503": 1} and alive == 32
        assert is_healthy(GATE)
    time.sleep(3)
    note("all closed", **memory(GATE))
    for name in ("mcptest-flood-addon", "mcptest-flood-dovecot"):
        assert memory(name)["at_limit"] == 0  # they had all that they needed
    assert after["peak"] < 300  # MiB, of 512
    assert after["oom_kill"] == 0 and after["at_limit"] == 0 and after["swap"] == 0
    assert inspect(GATE)["State"]["StartedAt"] == before


# --- mailcow's own "down" and "up -d", as in an update


def subnets() -> dict[str, list[str]]:
    names = docker("network", "ls", "--filter", PROJECT, "--format", "{{.Name}}").split()
    form = "{{range .IPAM.Config}}{{.Subnet}} {{end}}"
    return {name: docker("network", "inspect", "-f", form, name).split() for name in names}


def test_down_and_up(installed: Installed, credentials: dict[str, str]) -> None:
    """Of all of mailcow. The data stays: neither command removes a volume."""
    expected = {MAILCOW: ["10.249.77.0/24"], INNER: ["10.249.87.0/24"]}

    def volumes() -> set[str]:
        return set(docker("volume", "ls", "-q", "--filter", PROJECT).split())

    def names() -> set[str]:
        return set(docker("ps", "-a", "--filter", PROJECT, "--format", "{{.Names}}").split())

    try:
        installed.start()
        wait_healthy()
        tokens = Browser().tokens(credentials["ALICE_NARROW"])
        assert "INBOX" in folders(tokens)
        before, containers = volumes(), names()
        # With SOGo on (stack.sh sogo on) there are SOGo and memcached, too
        assert subnets() == expected and len(containers) == (
            14 if (STACK / "sogo").exists() else 12
        )
        begun = time.monotonic()
        installed("down")
        down = time.monotonic()
        assert names() == set() and subnets() == {} and volumes() == before
        installed("up", "-d", "--remove-orphans")
        up = time.monotonic()

        def ready() -> bool:
            status = run(str(REPO / "tests/mailcow/stack.sh"), "status")
            states = [inspect(name)["State"] for name in containers]
            health = {state.get("Health", {}).get("Status", "healthy") for state in states}
            return "] ready" in status and health == {"healthy"}

        wait_until(ready, 300)
        wait_healthy()
        note("down and up", down=down - begun, up=up - down, ready=time.monotonic() - up)
        assert subnets() == expected and volumes() == before and names() == containers
        assert inspect(GATE)["NetworkSettings"]["Networks"][MAILCOW]["IPAddress"] == ADDRESS
        assert "INBOX" in folders(tokens)
    finally:
        installed("up", "-d")  # mailcow must run, whatever happened
        installed.remove()
        docker("volume", "rm", *VOLUMES)


# --- What the add-on can reach

# All services of mailcow in the design of the gate, and the ports of its databases
PORTS = [
    *(22, 24, 25, 53, 80, 110, 143, 443, 465, 587, 588, 590, 591, 993, 995, 3306, 4190, 6379),
    *(8081, 9001, 9002, 9081, 9082, 10001, 10025, 10465, 10587, 11334, 12345, 20000),
]
OPENS = r"""
import json, socket, sys
from concurrent.futures import ThreadPoolExecutor

def opens(target):
    try:
        socket.create_connection(target, 2).close()
        return True
    except OSError:
        return False

targets = [tuple(each) for each in json.load(sys.stdin)]
with ThreadPoolExecutor(64) as pool:
    found = list(pool.map(opens, targets))
print(json.dumps([target for target, ok in zip(targets, found) if ok]))
"""


def reached(*command: str) -> set[tuple[str, int]]:
    """Which addresses of mailcow and the host a container can connect to."""
    names = docker("ps", "--filter", PROJECT, "--format", "{{.Names}}").split()
    form = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"
    addresses = {"10.249.77.1", "10.249.87.1"}
    # The host has no address in an isolated network, so Docker gives the first one to a container.
    addresses -= {mail_address()}
    for name in names:
        if name not in (GATE, ADDON):
            addresses |= set(docker("inspect", "-f", form, name).split())
    targets = [(address, port) for address in addresses for port in PORTS]
    return {(address, port) for address, port in python(*command, code=OPENS, given=targets)}


@pytest.mark.usefixtures("addon")
def test_nothing_but_the_gate_can_be_reached() -> None:
    before = reached(*throwaway())
    note("open for a container in mailcow's network", ports=len(before))
    # So the search can find something.
    assert {(DOVECOT_IP, 10001), (DOVECOT_IP, 993), (POSTFIX_IP, 465), (POSTFIX_IP, 25)} <= before
    assert reached("exec", "-i", ADDON) == set()


@pytest.mark.usefixtures("addon")
def test_only_the_two_are_in_the_inner_network() -> None:
    """Not the host either, although the search above leaves out its usual address there."""
    links = json.loads(run("ip", "-j", "-4", "addr", "show"))
    own = [address["local"] for link in links for address in link["addr_info"]]
    assert "10.249.77.1" in own and not [each for each in own if each.startswith("10.249.87.")]
    members = json.loads(docker("network", "inspect", INNER))[0]["Containers"].values()
    assert {member["Name"] for member in members} == {GATE, ADDON}
    assert mail_address() in {member["IPv4Address"].partition("/")[0] for member in members}


@pytest.mark.usefixtures("addon")
def test_no_way_to_other_networks() -> None:
    """The kernel does not even know where to send something. This covers every other address,
    such as those of the host in other networks and of other containers."""
    [_, *routes] = docker("exec", ADDON, "cat", "/proc/net/route").splitlines()
    [[interface, target, gateway, *_]] = [line.split() for line in routes]
    assert (target, gateway) == ("0057F90A", "00000000")  # 10.249.87.0, directly
    interfaces = docker("exec", ADDON, "ls", "/sys/class/net").split()
    assert {"lo", interface} <= set(interfaces)
    inet6 = docker("exec", ADDON, "cat", "/proc/net/if_inet6").splitlines()
    assert {line.split()[-1] for line in inet6} <= {"lo"}
    code = """
import json, socket
found = []
for address in ("172.17.0.1", "192.0.2.1", "10.249.77.253"):
    try:
        socket.create_connection((address, 443), 2)
        found.append("open")
    except OSError as error:
        found.append(error.errno)
print(json.dumps(found))
"""
    assert python("exec", "-i", ADDON, code=code) == [101] * 3  # ENETUNREACH


LOOKUP = r"""
import json, socket, struct, sys

def ask(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    query = struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(10)
        sock.sendto(query, ("127.0.0.11", 53))
        answer = sock.recv(4096)
    return answer[3] & 15, int.from_bytes(answer[6:8])

print(json.dumps([ask(name) for name in json.load(sys.stdin)]))
"""
NOT_ASKED, UNKNOWN = 2, 3  # SERVFAIL comes from Docker itself, NXDOMAIN from another server


@pytest.mark.usefixtures("addon")
def test_no_name_is_looked_up_outside() -> None:
    """Data could also leave the server in the names that somebody looks up."""
    names = ["dovecot", "postfix", "nginx", "redis", "mailcow-mcp-gate.example.com", "example.com"]
    script = "import socket, sys; print(socket.getaddrinfo(sys.argv[1], 443))"
    for name in names:
        assert "gaierror" in docker("exec", ADDON, "python3", "-c", script, name, check=False)
    # Whoever asks another server gets its answer: here it is that the name does not exist.
    random = f"{secrets.token_hex(8)}.example.com"
    assert python("exec", "-i", GATE, code=LOOKUP, given=[random]) == [[UNKNOWN, 0]]
    found = python("exec", "-i", ADDON, code=LOOKUP, given=[*names, random, "mailcow-mcp-gate"])
    assert found == [[NOT_ASKED, 0]] * 7 + [[0, 1]]


CONNECTS = r"""
import json, socket, sys

def attempt(host, port, data):
    try:
        with socket.create_connection((host, port), 5) as sock:
            sock.settimeout(5)
            sock.sendall(data.encode())
            return sock.recv(100).decode(errors="replace")
    except OSError as error:
        return type(error).__name__

print(json.dumps([attempt(*each) for each in json.load(sys.stdin)]))
"""
SCAN = r"""
import json, socket, sys
from concurrent.futures import ThreadPoolExecutor

address = socket.gethostbyname(json.load(sys.stdin))

def opens(port):
    try:
        socket.create_connection((address, port), 5).close()
    except ConnectionRefusedError:
        return False
    except ConnectionResetError:  # it was open, but the gate was faster than we are
        pass
    return True

with ThreadPoolExecutor(64) as pool:
    found = list(pool.map(opens, range(1, 65536)))
print(json.dumps([port for port, ok in enumerate(found, 1) if ok]))
"""
BROKEN_OFF = {"", "ConnectionResetError", "BrokenPipeError"}


@pytest.mark.usefixtures("addon")
def test_ports_of_the_gate() -> None:
    gate = "mailcow-mcp-gate"
    before = counted("gate_refused", "wrong_side")
    assert python("exec", "-i", ADDON, code=SCAN, given=gate) == OWN_PORTS
    request = "GET /mcp HTTP/1.1\r\nHost: x\r\n\r\n"
    [web_port, imap] = python(
        "exec", "-i", ADDON, code=CONNECTS, given=[(gate, 8080, request), (gate, 110, "")]
    )
    assert web_port in BROKEN_OFF and imap.startswith("+OK")
    # Both connections to 8080. Within a minute they are in the log, and not in the next test.
    wait_until(lambda: counted("gate_refused", "wrong_side") == before + 2, 70)


@pytest.mark.usefixtures("addon")
def test_other_containers_cannot_use_the_gate() -> None:
    """Postfix would believe the header that the gate writes."""
    before = counted("gate_refused", "wrong_side")
    ports = [465, 3128, 993, 4190, 110]
    connect = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
    given = [(ADDRESS, port, connect if port == 3128 else "") for port in ports]
    assert set(python(*throwaway(), code=CONNECTS, given=given)) <= BROKEN_OFF
    # The gate sums up what happens within a minute.
    wait_until(lambda: counted("gate_refused", "wrong_side") >= before + len(ports), 70)
    assert counted("gate_refused", "wrong_side") == before + len(ports)


@pytest.mark.usefixtures("addon")
def test_postfix(credentials: dict[str, str]) -> None:
    gate, password = "mailcow-mcp-gate", credentials["ALICE_NARROW"]
    code, text = submit(gate)
    assert code == 554 and "Client host rejected" in text
    assert submit(gate, password=Password(secrets.token_hex(12)))[0] == 535
    code, text = submit(gate, password=password, sender=BOB)
    assert code == 553 and "not owned by user" in text
    # A header of the add-on's own, with Dovecot's address, which Postfix trusts
    since = time.time()
    header = "PROXY TCP4 10.249.77.250 10.249.77.253 1 465\r\n"
    assert submit(gate, first=header)[0] == 0
    log = docker("logs", "--since", f"{since:.3f}", POSTFIX)
    assert "SSL_accept error from unknown[10.249.87." in log and DOVECOT_IP not in log
    send_and_judge(gate, password)


# --- Restarts


@pytest.fixture(scope="module")
def accounts(addon: Installed) -> Iterator[Accounts]:
    accounts = Accounts()
    accounts.remove_all()
    try:
        accounts("recipient")
        yield accounts
    finally:
        accounts.remove_all()


def start_gate() -> None:
    docker("start", GATE)
    wait_until(lambda: is_healthy(GATE))
    wait_healthy()


@pytest.mark.usefixtures("addon")
def test_restart_during_a_call(credentials: dict[str, str]) -> None:
    tokens = Browser().tokens(credentials["ALICE_NARROW"])
    folders(tokens)
    with Outage() as outage:
        with paused(DOVECOT):
            call = Background(lambda: folders(tokens))
            time.sleep(1)
            restart = Background(lambda: docker("restart", "-t", "45", GATE))
            time.sleep(3)
            assert call.running and restart.running
        assert "INBOX" in call.result()
        restart.result()
        wait_until(lambda: is_healthy(GATE))
        wait_healthy()
        assert "INBOX" in folders(tokens)
        note("restart during a call", call=call.seconds, restart=restart.seconds, away=outage.end())
    # Docker did not have to kill it. How long it takes to start again hardly matters here.
    assert restart.seconds < 70
    ends = [e["event"] for e in gate_events() if e["event"] in ("gate_started", "gate_stopped")]
    assert ends[-2:] == ["gate_stopped", "gate_started"]


def test_kill_during_a_send(addon: Installed, accounts: Accounts) -> None:
    sender, recipient = accounts("sender"), accounts("recipient")
    client = sign_in(sender, "organise", "send")
    since = time.time()

    def send(subject: str) -> Any:
        message = {"to": [RECIPIENT], "subject": subject, "text": "hello"}
        return client.raw("send_message", message)

    seen = []
    # Postfix answers nothing in the first case, so the gate certainly dies during the send.
    for delay in (1.0, 0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6):
        subject = f"e2e-{secrets.token_hex(6)}"
        try:
            with paused(POSTFIX) if delay == 1.0 else nullcontext():
                call = Background(lambda s=subject: send(s))
                time.sleep(delay)
                docker("kill", GATE)
                answer = call.result()
        finally:
            start_gate()
        if answer.status_code == 504:
            assert "retry-after" not in answer.headers
            assert answer.headers["cache-control"] == "no-store"
        seen.append((delay, answer.status_code, subject))
    time.sleep(10)
    # All that Postfix has accepted must arrive. Only its log shows a second copy.
    wait_until(
        lambda: (
            sum(recipient.count(subject) for *_, subject in seen) >= len(accepted_by_postfix(since))
        ),
        60,
    )
    accepted = accepted_by_postfix(since)
    result = [(delay, status, recipient.count(subject)) for delay, status, subject in seen]
    note("gate killed during a send: moment, status, delivered", all=result)
    assert result[0][:2] == (1.0, 504)
    for _, status, count in result:
        assert count in {200: {1}, 503: {0}, 504: {0, 1}}[status]
    arrived = sum(count for *_, count in result)
    note("messages", accepted=accepted.total(), different=len(accepted), delivered=arrived)
    assert accepted.total() == len(accepted) == arrived >= 1
    assert not client.call("list_folders").is_error  # with the same sign-in


@pytest.mark.usefixtures("addon")
def test_gate_is_stopped_while_nginx_starts(credentials: dict[str, str]) -> None:
    tokens = Browser().tokens(credentials["ALICE_NARROW"])
    docker("stop", GATE)
    try:
        for path in [*PAGES, *OTHERS]:
            reply = web("GET", path)
            assert reply.status == 503 and reply.all("Retry-After") == ["60"], path
        docker("restart", NGINX)

        def answers() -> bool:
            try:
                return web("GET", "/").status == 200
            except OSError:
                return False

        wait_until(answers, 60)
        assert "mail UI" in web("GET", "/").text
        reply = web("GET", "/mcp")
        assert reply.status == 503 and reply.all("Retry-After") == ["60"]
    finally:
        start_gate()
    assert "INBOX" in folders(tokens)


@pytest.mark.usefixtures("addon")
def test_addon_is_stopped(tmp_path: Path) -> None:
    """The gate itself answers then."""
    large = tmp_path / "large"
    large.write_bytes(b"x" * 1024**2)
    before = counted("gate_unreachable", "addon")
    paths = [*PAGES, *OTHERS]
    asked = 0
    docker("stop", ADDON)
    try:
        for path in paths:
            for version in ("--http1.1", "--http2"):
                for body in ([], ["-H", "Expect:", "--data-binary", f"@{large}"]):
                    command = curl(version, "-D", "-", "-o", "/dev/null", *body)
                    head = run(*command, f"https://{HOST}{path}").lower().splitlines()
                    assert " 503" in head[0], (path, version, head)
                    assert head.count("retry-after: 60") == 1
                    assert head.count("cache-control: no-store") == 1, (path, version, head)
                    asked += 1
    finally:
        docker("start", ADDON)
        wait_healthy()
    assert counted("gate_unreachable", "addon") > before
    # The rest comes within a minute.
    wait_until(lambda: counted("gate_unreachable", "addon") >= before + asked, 70)


# --- Updates while mailboxes have idle sessions


SHIM = """#!/bin/bash
# Instead of docker, for the hook. Everything that changes something goes through the check.
export PATH={path}
case "$2" in
  version) exec docker "$@" ;;
  config) printf '%s\\n' nginx-mailcow mailcow-mcp-gate mailcow-mcp ;;
  pull) ;; # the new image is there already
  *) shift; exec {command} "$@" ;;
esac
"""


def idle_sessions(tokens: list[dict[str, Any]]) -> int:
    """Use every connection three times at once, so that its sessions stay open for a minute."""
    calls = [Background(lambda t=t: folders(t)) for t in tokens for _ in range(3)]
    for call in calls:
        assert "INBOX" in call.result()
    return connections_to(mail_address())


def test_idle_sessions_do_not_hold_up_an_update(
    addon: Installed, credentials: dict[str, str], tmp_path: Path
) -> None:
    """The gate would wait 40 seconds for them. Compose stops the add-on first, which ends them."""
    tokens = [
        Browser().tokens(credentials["ALICE_NARROW"]) for _ in range(3)
    ]  # at most ten calls at a time
    updated = "mcptest/mailcow-mcp:update"
    ours = {inspect(name)["Id"][:12] for name in (GATE, ADDON)}
    others = set(docker("ps", "-q", "--filter", PROJECT).split()) - ours

    def measure(what: str, *command: str) -> None:
        nonlocal ours
        sessions = idle_sessions(tokens)
        with Outage() as outage:
            begun = time.monotonic()
            print(run(*command))
            seconds = time.monotonic() - begun
            wait_until(lambda: is_healthy(GATE), 60)
            wait_healthy()
        note(what, seconds=seconds, sessions=sessions, away=outage.end())
        now = {inspect(name)["Id"][:12] for name in (GATE, ADDON)}
        # Only the sum. How many each connection has depends on how the calls overlap.
        assert sessions >= len(tokens) and not now & ours
        assert others <= set(docker("ps", "-q", "--filter", PROJECT).split())
        ours = now
        assert seconds < 35  # with the 40 seconds of the gate, it would be more
        for each in tokens:
            assert "INBOX" in folders(each)

    try:
        docker("build", "--label", "mcptest=update", "-t", updated, str(REPO))
        addon.image = updated
        (tmp_path / "bin").mkdir()
        shim, hook = tmp_path / "bin/docker", tmp_path / "post_update_hook.sh"
        command = shlex.join(addon.command())
        path = shlex.quote(os.environ["PATH"])
        shim.write_text(SHIM.format(path=path, command=command))
        shim.chmod(0o755)
        shutil.copy(REPO / "deploy/post_update_hook.sh.example", hook)
        measure("hook", "env", f"PATH={tmp_path}/bin:{os.environ['PATH']}", "bash", str(hook))
        image = docker("image", "inspect", "-f", "{{.Id}}", updated).strip()
        assert {inspect(name)["Image"] for name in (GATE, ADDON)} == {image}
        recreate = ("up", "-d", "--no-deps", "--force-recreate")
        measure("both anew", *addon.command(*recreate, "mailcow-mcp-gate", "mailcow-mcp"))
    finally:
        addon.image = IMAGE
        addon.start()
        docker("rmi", updated, check=False)
