"""The gate as a process. Never with its real ports, which could be in use on this machine."""

import json
import os
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from mcp_site import accepts, free_socket, wait_until

from mailcow_mcp import __version__, gate

SCRIPT = str(Path(__file__).with_name("gate_process.py"))
NEEDED = 2 * (512 + 1024 + 32) + 32 + 96


@pytest.fixture
def ports() -> list[int]:
    """For the add-on, Dovecot and the internet."""
    return free_ports(3)


def free_ports(count: int) -> list[int]:
    sockets = [free_socket() for _ in range(count)]
    numbers = [sock.getsockname()[1] for sock in sockets]
    for sock in sockets:
        sock.close()
    return numbers


def start(
    command: list[str],
    address: str | None = "127.0.0.2",
    files: tuple[int, int] | None = None,
    settings: dict[str, str] | None = None,
) -> subprocess.Popen[str]:
    """files: the soft and the hard limit of open files."""
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(Path(SCRIPT).parent), **(settings or {})}
    if address is not None:
        env["MCP_GATE_ADDRESS"] = address
    if files:
        lower = "import os, resource, sys; resource.setrlimit(resource.RLIMIT_NOFILE, "
        lower += f"{files}); os.execv(sys.executable, [sys.executable, *sys.argv[1:]])"
        command = ["-c", lower, *command]
    pipe = subprocess.PIPE
    return subprocess.Popen(
        [sys.executable, *command], env=env, stdout=pipe, stderr=pipe, text=True
    )


@pytest.fixture
def processes() -> Iterator[list[subprocess.Popen[str]]]:
    """Those in the list are ended after the test."""
    started: list[subprocess.Popen[str]] = []
    yield started
    for process in started:
        process.kill()
        process.communicate()


def run_gate(
    processes: list[subprocess.Popen[str]],
    ports: list[int],
    files: tuple[int, int] | None = None,
    contacts: int | None = None,
    settings: dict[str, str] | None = None,
) -> subprocess.Popen[str]:
    more = [] if contacts is None else [contacts]
    process = start([SCRIPT, *map(str, [*ports, *more])], files=files, settings=settings)
    processes.append(process)
    # The last port, so all are open
    wait_until(lambda: process.poll() is not None or accepts(ports[-1]), 30)
    assert process.poll() is None, process.communicate()
    return process


def failure(process: subprocess.Popen[str]) -> str:
    """The one line of a process that could not start."""
    try:
        out, err = process.communicate(timeout=30)
    finally:
        process.kill()  # if it has started after all
    assert (process.returncode, out) == (1, "")
    (line,) = err.splitlines()
    assert line.startswith("mailcow-mcp-gate: ")
    return line.removeprefix("mailcow-mcp-gate: ")


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_process(
    number: signal.Signals, ports: list[int], processes: list[subprocess.Popen[str]]
) -> None:
    process = run_gate(processes, ports)
    assert gate.check(ports[0]) == 0
    process.send_signal(number)
    out, err = process.communicate(timeout=30)
    assert (process.returncode, err) == (0, "")
    lines = [json.loads(line) for line in out.splitlines()]
    for line in lines:
        del line["time"]
    assert lines == [
        {"event": "gate_started", "version": __version__},
        {"event": "gate_stopped", "version": __version__},
    ]


@pytest.mark.parametrize(
    ("settings", "is_open"),
    [({}, False), ({"MCP_ALLOW_CONTACTS": "false"}, False), ({"MCP_ALLOW_CONTACTS": "true"}, True)],
)
def test_port_for_contacts(
    settings: dict[str, str], is_open: bool, processes: list[subprocess.Popen[str]]
) -> None:
    *ports, contacts = free_ports(4)
    run_gate(processes, ports, contacts=contacts, settings=settings)
    assert accepts(contacts) == is_open


def test_wrong_https_port(processes: list[subprocess.Popen[str]]) -> None:
    """Mail works, and one line says why contacts do not."""
    *ports, contacts = free_ports(4)
    settings = {"MCP_ALLOW_CONTACTS": "true", "HTTPS_PORT": "x"}
    process = run_gate(processes, ports, contacts=contacts, settings=settings)
    assert all(map(accepts, ports)) and not accepts(contacts)
    process.terminate()
    _, err = process.communicate(timeout=30)
    assert process.returncode == 0
    assert err == "mailcow-mcp-gate: HTTPS_PORT is no port, so contacts and calendars do not work\n"


@pytest.mark.parametrize("address", [None, "", "mail", "fd00::1", "192.0.2.1"])
def test_wrong_address(address: str | None, ports: list[int]) -> None:
    """It ends before it opens a port: otherwise it would name the one that is in use."""
    with socket.create_server(("127.0.0.1", ports[0])):
        line = failure(start([SCRIPT, *map(str, ports)], address))
    assert line.startswith("MCP_GATE_ADDRESS ")


def test_start_command() -> None:
    """This one has the real ports, so the process refuses them first. It runs the module as
    `python -m` does, with a limit of open files that is too low to go on."""
    launcher = "import real_ports, resource, runpy; "
    launcher += "resource.setrlimit(resource.RLIMIT_NOFILE, (6, 6)); "
    launcher += "runpy.run_module('mailcow_mcp.gate', run_name='__main__')"
    line = failure(start(["-c", launcher]))
    assert line == f"the limit of open files is 6, but the gate needs {NEEDED}"


@pytest.mark.parametrize("address", ["0.0.0.0", "224.0.0.1", "255.255.255.255", "127.255.255.255"])
def test_address_that_only_bind_accepts(address: str) -> None:
    with pytest.raises(gate.GateError, match="^MCP_GATE_ADDRESS is not an address"):
        gate.read_address({"MCP_GATE_ADDRESS": address})


def test_port_in_use(ports: list[int]) -> None:
    with socket.create_server(("127.0.0.1", ports[1])):
        line = failure(start([SCRIPT, *map(str, ports)]))
    assert f"port {ports[1]}:" in line


@pytest.mark.parametrize(
    ("before", "after"),
    [((1024, NEEDED), NEEDED), ((1024, 5000), NEEDED), ((4000, 5000), 4000)],
)
def test_open_files(
    before: tuple[int, int],
    after: int,
    ports: list[int],
    processes: list[subprocess.Popen[str]],
) -> None:
    """The process raises its limit to what it needs. A higher one stays."""
    process = run_gate(processes, ports, files=before)
    assert resource.prlimit(process.pid, resource.RLIMIT_NOFILE) == (after, before[1])


def test_too_few_open_files(ports: list[int]) -> None:
    """It ends before it opens a port: otherwise it would name the one that is in use."""
    with socket.create_server(("127.0.0.1", ports[0])):
        line = failure(start([SCRIPT, *map(str, ports)], files=(1024, NEEDED - 1)))
    assert "open files" in line and str(NEEDED) in line


def test_a_lookup_that_hangs_does_not_hold_up_the_end(
    ports: list[int], processes: list[subprocess.Popen[str]], tmp_path: Path
) -> None:
    """Neither one for the internet nor one for Dovecot."""
    script = tmp_path / "slow.py"
    script.write_text(
        "import runpy, socket, sys, time\n"
        "def slow(host, *_, **__):\n"
        "    print(host, file=sys.stderr, flush=True)\n"
        "    time.sleep(60)\n"
        "socket.getaddrinfo = slow\n"
        "from mailcow_mcp import gate\n"
        "gate.Gate.stop.__defaults__ = (0.5,)\n"
        "sys.argv = sys.argv[1:]\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    process = start([str(script), SCRIPT, *map(str, ports)])
    processes.append(process)
    wait_until(lambda: process.poll() is not None or accepts(ports[-1]), 30)
    assert process.stderr
    timer = threading.Timer(30, process.kill)  # readline() has no time limit
    timer.start()
    with (
        socket.create_connection(("127.0.0.3", ports[1]), 10),
        socket.create_connection(("127.0.0.3", ports[2]), 10) as internet,
    ):
        assert process.stderr.readline() == "127.0.0.1\n"
        internet.sendall(b"CONNECT client.example:443 HTTP/1.1\r\nHost: client.example:443\r\n\r\n")
        assert process.stderr.readline() == "client.example\n"
        process.terminate()
        process.communicate(timeout=20)
    timer.cancel()
    assert process.returncode == 0


def test_threads(processes: list[subprocess.Popen[str]], ports: list[int], tmp_path: Path) -> None:
    """The container may have 64, with the health check. The number must not depend on the number of
    processors, as asyncio's own does."""
    script = tmp_path / "slow.py"
    script.write_text(
        "import runpy, socket, sys, time\n"
        "socket.getaddrinfo = lambda *_, **__: time.sleep(60)\n"
        "import os\n"
        "os.process_cpu_count = os.cpu_count = lambda: 64\n"
        "sys.argv = sys.argv[1:]\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    process = start([str(script), SCRIPT, *map(str, ports)])
    processes.append(process)
    wait_until(lambda: process.poll() is not None or accepts(ports[-1]), 30)
    request = b"CONNECT client.example:443 HTTP/1.1\r\nHost: client.example:443\r\n\r\n"
    clients = []
    try:
        for port in [ports[1]] * 60 + [ports[2]] * 40:
            clients.append(socket.create_connection(("127.0.0.3", port), 10))
            if port == ports[2]:
                clients[-1].sendall(request)
        threads = Path(f"/proc/{process.pid}/task")
        wait_until(lambda: len(list(threads.iterdir())) >= 1 + 32 + 8, 10)
        time.sleep(0.5)
        assert len(list(threads.iterdir())) == 1 + 32 + 8
    finally:
        for client in clients:
            client.close()


def test_health_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gate, "check", lambda: 7)
    monkeypatch.setattr(gate, "Gate", lambda *_: pytest.fail("started"))
    assert gate.main(["--check"]) == 7


def test_unknown_argument(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gate, "Gate", lambda *_: pytest.fail("started"))
    assert gate.main(["--chek"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "mailcow-mcp-gate: arguments: --check | --reach-listen PORT | --reach HOST PORT\n"
    )
