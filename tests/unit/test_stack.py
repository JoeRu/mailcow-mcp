"""tests/mailcow/stack.sh protects the host that the test mailcow runs on. No test needs Docker:
where a function calls it, there is a program in its place that only writes down what it gets."""

import copy
import fcntl
import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

STACK_SH = Path(__file__).parents[1] / "mailcow/stack.sh"
DIR = "/nowhere/mcptest"
CHECKOUT = f"{DIR}/mailcow"
SERVICES = [
    *("dockerapi-stub", "dovecot-mailcow", "mysql-mailcow", "netfilter-mailcow", "nginx-mailcow"),
    *("php-fpm-mailcow", "postfix-mailcow", "rspamd-mailcow", "redis-mailcow", "unbound-mailcow"),
]
OURS, GATE, INNER = "mailcow-mcp", "mailcow-mcp-gate", "mailcow-mcp-inner"
ISOLATED = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}
type Config = dict[str, Any]
type Change = Callable[[Config], object]


def mailcow() -> Config:
    """The parts that matter of what Compose makes of the files of the test stack."""
    services: Config = {
        name: {"image": "example.org/x", "networks": {"mailcow-network": None}} for name in SERVICES
    }
    services["netfilter-mailcow"]["image"] = "python:3.13-alpine"
    services["dockerapi-stub"]["cap_add"] = ["NET_BIND_SERVICE"]
    services["nginx-mailcow"]["volumes"] = [
        {"type": "bind", "source": f"{CHECKOUT}/data/conf/nginx", "target": "/etc/nginx/conf.d"},
        {"type": "volume", "source": "vmail-vol-1", "target": "/var/vmail"},
    ]
    network = {
        "name": "mcptest_mailcow-network",
        "driver_opts": {"com.docker.network.bridge.name": "br-mcptest"},
        "ipam": {"config": [{"subnet": "10.249.77.0/24"}]},
        "internal": True,
        "enable_ipv6": False,
    }
    return {
        "name": "mcptest",
        "services": services,
        "networks": {"mailcow-network": network},
        "volumes": {"vmail-vol-1": {"name": "mcptest_vmail-vol-1"}},
    }


def with_addon(kind: str) -> Config:
    config = mailcow()
    addon: Config = {
        "image": "mcptest/mailcow-mcp:deploy",
        "volumes": [
            {"type": "volume", "source": "mailcow-mcp-data", "target": "/data"},
            {"type": "volume", "source": "mailcow-mcp-secret", "target": "/secret"},
            {"type": "bind", "source": f"{DIR}/ca.pem", "target": "/ca.pem", "read_only": True},
        ],
    }
    config["services"][OURS] = addon
    config["volumes"] |= {"mailcow-mcp-data": {}, "mailcow-mcp-secret": {}}
    in_mailcow = {"ipv4_address": "10.249.77.211", "aliases": ["mailcow-mcp"]}
    if kind == "0.3.0":
        addon["networks"] = {"mailcow-network": in_mailcow}
        return config
    addon["networks"] = {INNER: {"aliases": ["mailcow-mcp-app"]}}
    config["services"][GATE] = {
        "image": "mcptest/mailcow-mcp:deploy",
        "networks": {"mailcow-network": in_mailcow, INNER: None},
    }
    config["networks"][INNER] = {
        "name": f"mcptest_{INNER}",
        "driver_opts": dict(ISOLATED),
        "ipam": {"config": [{"subnet": "10.249.87.0/24"}]},
        "internal": True,
        "enable_ipv6": False,
    }
    return config


def call(
    script: str, *args: str, given: str = "", directory: str = DIR, path: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run something after stack.sh was read, as test_deploy.py does."""
    return subprocess.run(
        ["bash", "-c", f'stack=$1; shift; . "$stack"; {script}', "bash", str(STACK_SH), *args],
        input=given,
        env={"PATH": path or os.environ["PATH"], "HOME": "/nowhere", "MCPTEST_DIR": directory},
        capture_output=True,
        text=True,
        timeout=30,
    )


def refusal(config: Config, kind: str | None = None) -> str:
    """Return why a configuration is refused, or nothing if it is accepted. Without a kind: as
    mailcow alone."""
    script = "stack_is_safe" if kind is None else 'addon_is_safe "$1"'
    done = call(script, *([kind] if kind else []), given=json.dumps(config))
    assert (done.returncode == 0) == (done.stderr == ""), done
    assert done.stdout == ""
    return done.stderr


def change(*path: str | int, to: Any) -> Change:
    def apply(config: Config) -> None:
        *parents, last = path
        found: Any = config
        for name in parents:
            found = found[name]
        found[last] = to

    return apply


def test_accepted() -> None:
    assert refusal(mailcow()) == ""
    for kind in ("gate", "0.3.0"):
        assert refusal(with_addon(kind), kind) == ""


def test_the_kind_is_not_mixed_up() -> None:
    assert "unexpected services" in refusal(with_addon("gate"), "0.3.0")
    assert "unexpected services" in refusal(with_addon("0.3.0"), "gate")
    for kind in ("gate", "0.3.0"):
        assert "unexpected services" in refusal(mailcow(), kind)
        assert "unexpected set of services" in refusal(with_addon(kind))


BIND = {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}
NGINX = ("services", "nginx-mailcow")
NETWORK = ("networks", "mailcow-network")

IN_MAILCOWS_PART = {
    "project": (change("name", to="other"), "wrong project name"),
    "service more": (change("services", "acme-mailcow", to={}), "unexpected set of services"),
    "service less": (lambda c: c["services"].pop("nginx-mailcow"), "unexpected set of services"),
    "privileged": (change(*NGINX, "privileged", to=True), "privileged container"),
    "network_mode": (change(*NGINX, "network_mode", to="host"), "host namespace or device"),
    "pid": (change(*NGINX, "pid", to="host"), "host namespace or device"),
    "ipc": (change(*NGINX, "ipc", to="host"), "host namespace or device"),
    "devices": (change(*NGINX, "devices", to=[{"source": "/dev/x"}]), "host namespace or device"),
    "port": (change(*NGINX, "ports", to=[{"target": 443}]), "published port"),
    "capability": (change(*NGINX, "cap_add", to=["NET_ADMIN"]), "extra capability"),
    "mount type": (change(*NGINX, "volumes", to=[BIND | {"type": "npipe"}]), "unknown mount type"),
    "socket": (change(*NGINX, "volumes", to=[BIND]), "bind mount from outside the checkout"),
    "the CA": (
        change(*NGINX, "volumes", to=[BIND | {"source": f"{DIR}/ca.pem"}]),
        "bind mount from outside the checkout",
    ),
    "volume": (
        change("volumes", "vmail-vol-1", "driver_opts", to={"device": "/"}),
        "volume with driver options",
    ),
    "other network": (change(*NGINX, "networks", to={"other": None}), "other network"),
    "netfilter": (
        change("services", "netfilter-mailcow", "image", to="ghcr.io/mailcow/netfilter:1"),
        "real netfilter image",
    ),
    "network more": (change("networks", "other", to={"internal": True}), "extra network"),
    "not internal": (change(*NETWORK, "internal", to=False), "network is not internal"),
    "IPv6": (change(*NETWORK, "enable_ipv6", to=True), "IPv6 is on"),
    "bridge": (
        change(*NETWORK, "driver_opts", "com.docker.network.bridge.name", to="br-x"),
        "wrong bridge name",
    ),
    "subnet": (
        change(*NETWORK, "ipam", "config", 0, "subnet", to="172.22.1.0/24"),
        "wrong subnet",
    ),
    "second subnet": (
        lambda c: c["networks"]["mailcow-network"]["ipam"]["config"].append(
            {"subnet": "fd00::/64"}
        ),
        "wrong subnet",
    ),
}


@pytest.mark.parametrize("kind", [None, "gate", "0.3.0"])
@pytest.mark.parametrize(("apply", "message"), IN_MAILCOWS_PART.values(), ids=IN_MAILCOWS_PART)
def test_refused_in_mailcows_part(apply: Change, message: str, kind: str | None) -> None:
    """The rules are as strict with the add-on as without it."""
    config = with_addon(kind) if kind else mailcow()
    apply(config)
    assert message in refusal(config, kind)


OUR_NETWORK = ("networks", INNER)
NOT_IN_OURS: dict[str, tuple[tuple[str, Any], str]] = {
    "privileged": (("privileged", True), "host access"),
    "network_mode": (("network_mode", "host"), "host access"),
    "pid": (("pid", "host"), "host access"),
    "ipc": (("ipc", "host"), "host access"),
    "devices": (("devices", [{"source": "/dev/x"}]), "host access"),
    "port": (("ports", [{"target": 8080, "published": "24001"}]), "published port or capability"),
    "capability": (("cap_add", ["NET_BIND_SERVICE"]), "published port or capability"),
    "socket": (("volumes", [BIND]), "unknown mount"),
    "checkout": (("volumes", [BIND | {"source": f"{CHECKOUT}/data"}]), "unknown mount"),
    "mount type": (("volumes", [{"type": "tmpfs", "target": "/x"}]), "unknown mount"),
}


@pytest.mark.parametrize(
    ("kind", "service"), [("0.3.0", OURS), ("gate", OURS), ("gate", GATE)], ids=str
)
@pytest.mark.parametrize(("setting", "message"), NOT_IN_OURS.values(), ids=NOT_IN_OURS)
def test_refused_in_our_services(
    setting: tuple[str, Any], message: str, kind: str, service: str
) -> None:
    config = with_addon(kind)
    config["services"][service][setting[0]] = setting[1]
    assert message in refusal(config, kind)


@pytest.mark.parametrize(
    ("apply", "message"),
    [
        (
            change("services", OURS, "networks", "mailcow-network", to=None),
            "the add-on is not isolated",
        ),
        (change("services", OURS, "networks", to={}), "the add-on is not isolated"),
        (change(*OUR_NETWORK, "internal", to=False), "inner network is not internal"),
        (lambda c: c["networks"][INNER].pop("internal"), "inner network is not internal"),
        (change(*OUR_NETWORK, "enable_ipv6", to=True), "IPv6 is on"),
        (lambda c: c["networks"][INNER].pop("driver_opts"), "not isolated"),
        (
            change(*OUR_NETWORK, "driver_opts", "com.docker.network.bridge.name", to="br-x"),
            "not isolated",
        ),
        (
            change(*OUR_NETWORK, "ipam", "config", 0, "subnet", to="10.222.211.0/28"),
            "wrong inner subnet",
        ),
        (
            lambda c: c["networks"][INNER]["ipam"]["config"].append({"subnet": "10.1.0.0/24"}),
            "wrong inner subnet",
        ),
        (lambda c: c["networks"][INNER].pop("ipam"), "wrong inner subnet"),
        (change("networks", "third", to={"internal": True}), "extra network"),
    ],
)
def test_refused_with_the_gate(apply: Change, message: str) -> None:
    config = with_addon("gate")
    apply(config)
    assert message in refusal(config, "gate")


def test_refused_without_the_gate() -> None:
    config = with_addon("0.3.0")
    config["networks"][INNER] = copy.deepcopy(with_addon("gate")["networks"][INNER])
    assert "extra network" in refusal(config, "0.3.0")
    # As if the name of the network were enough
    config = with_addon("0.3.0")
    config["networks"]["third"] = {"internal": True}
    assert "extra network" in refusal(config, "0.3.0")


def test_no_configuration_is_no_safe_one() -> None:
    for given in ("", "null", "{}", "no JSON"):
        for script in ("stack_is_safe", "addon_is_safe gate", "addon_is_safe 0.3.0"):
            assert call(script, given=given).returncode != 0, (script, given)


# --- What calls Docker


@pytest.fixture
def docker(tmp_path: Path) -> Callable[..., tuple[subprocess.CompletedProcess[str], list[str]]]:
    """Calls stack.sh with a "docker" that shows a configuration and writes down each call."""
    programs, stack = tmp_path / "bin", tmp_path / "stack"
    programs.mkdir()
    stack.mkdir()
    (stack / ".mcptest-stack").write_text(f"{stack}\n")
    calls, shown = tmp_path / "calls", tmp_path / "config.json"
    (programs / "docker").write_text(
        f'#!/bin/sh\necho "$@" >>"{calls}"\n'
        f'echo "MCP_INNER_NETWORK=$MCP_INNER_NETWORK" >"{tmp_path}/env"\n'
        f'case "$*" in *" config "*) cat "{shown}" ;; "network inspect"*) exit 1 ;; esac\n'
    )
    (programs / "ip").write_text(
        '#!/bin/sh\necho \'[{"dst": "default"}, {"dst": "10.249.86.0/23"}]\'\n'
    )
    for program in programs.iterdir():
        program.chmod(0o755)

    def run(
        script: str, config: Config | None = None
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        calls.write_text("")
        shown.write_text(json.dumps(config or {}).replace(DIR, str(stack)))
        path = f"{programs}:{os.environ['PATH']}"
        done = call(script, directory=str(stack), path=path)
        return done, calls.read_text().splitlines()

    return run


type Docker = Callable[..., tuple[subprocess.CompletedProcess[str], list[str]]]


@pytest.mark.parametrize("kind", ["gate", "0.3.0"])
def test_compose_runs_after_the_check(docker: Docker, kind: str, tmp_path: Path) -> None:
    command = f"compose_addon {kind} -f /a.yml -f /b.yml -- up -d mailcow-mcp"
    done, calls = docker(command, with_addon(kind))
    assert done.returncode == 0, done.stderr
    check, up = calls
    assert check.endswith("-f /a.yml -f /b.yml config --format json")
    assert up == check.replace("config --format json", "up -d mailcow-mcp")
    assert " -p mcptest " in up
    # Nothing in the caller's environment decides this.
    assert (tmp_path / "env").read_text() == "MCP_INNER_NETWORK=10.249.87.0/24\n"


def test_compose_does_not_run_after_a_refusal(docker: Docker) -> None:
    config = with_addon("gate")
    config["services"][GATE]["volumes"] = [BIND]
    done, calls = docker("compose_addon gate -f /a.yml -- up -d", config)
    assert done.returncode != 0 and "unknown mount" in done.stderr
    assert len(calls) == 1 and calls[0].endswith("config --format json")


@pytest.mark.parametrize(
    "arguments",
    [
        "other -f /a.yml -- up",
        "gate -f /a.yml up",  # no "--"
        "gate -f /a.yml --",
        # What the check has not seen
        "gate -f /a.yml -- -f /b.yml up",
        "gate -f /a.yml -- --profile never up",
        "gate --profile never -f /a.yml -- up",
        "gate -f /a.yml -- run -v /:/host mailcow-mcp",
        "gate -f /a.yml -- up -d dockerapi-mailcow",
    ],
)
def test_calls_that_go_around_the_check(docker: Docker, arguments: str) -> None:
    done, calls = docker(f"compose_addon {arguments}", with_addon("gate"))
    assert done.returncode != 0 and "ERROR" in done.stderr
    assert calls == []


def test_subnet_in_use(docker: Docker) -> None:
    for subnet, free in (("10.249.77.0/24", True), ("10.249.87.0/24", False)):
        done, _ = docker(f"check_network_free some-network {subnet}")
        assert (done.returncode == 0) is free
        assert free or f"subnet {subnet} is already in use" in done.stderr


def test_down_waits_for_nobody(docker: Docker, tmp_path: Path) -> None:
    """It refuses while a test runs, whether that has the lock alone or shares it."""
    stack = tmp_path / "stack"
    for kind in (fcntl.LOCK_SH, fcntl.LOCK_EX):
        with (stack / "lock").open("a") as file:
            fcntl.flock(file, kind)
            done, calls = docker("cmd_down")
        assert done.returncode != 0 and "tests are running" in done.stderr
        assert not any(" rm " in f" {each} " for each in calls) and stack.is_dir()
    done, _ = docker("cmd_down")
    assert done.returncode == 0, done.stderr
    assert not stack.exists()
