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
        "x-helper": {"image": "python:3.13-alpine"},
    }


def ours(more: Config) -> Config:
    """What both of our services have."""
    return {
        **{"image": "mcptest/mailcow-mcp:deploy", "pull_policy": "never", "restart": "always"},
        **{"command": None, "entrypoint": None, "environment": {"A": "b"}},
        **{"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "read_only": True},
        **{"mem_limit": "536870912", "pids_limit": 64, "stop_grace_period": "45s"},
        **{"tmpfs": ["/tmp:size=1m"], "logging": {"driver": "json-file", "options": {}}},
        **more,
    }


def with_addon(kind: str) -> Config:
    config = mailcow()
    volumes = ("mailcow-mcp-data", "mailcow-mcp-secret")
    mounts: list[Config] = [{"type": "volume", "source": v, "target": "/x"} for v in volumes]
    mounts.append({"type": "bind", "source": f"{DIR}/ca.pem", "target": "/ca", "read_only": True})
    addon = config["services"][OURS] = ours({"volumes": mounts})
    config["volumes"] |= {name: {"name": f"mcptest_{name}"} for name in volumes}
    in_mailcow = {"ipv4_address": "10.249.77.211", "aliases": ["mailcow-mcp"]}
    if kind == "0.3.0":
        addon |= {"networks": {"mailcow-network": in_mailcow}, "dns": ["10.249.77.254"]}
        return config
    addon["depends_on"] = {GATE: {"condition": "service_started", "restart": True}}
    addon["networks"] = {INNER: {"aliases": ["mailcow-mcp-app"]}}
    config["services"][GATE] = ours(
        {
            "networks": {"mailcow-network": in_mailcow, INNER: None},
            "sysctls": {"net.ipv4.ip_forward": "0"},
            "healthcheck": {"test": ["CMD", "true"]},
            "dns": ["10.249.77.254"],
        }
    )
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
    "out of the checkout": (
        change(*NGINX, "volumes", to=[BIND | {"source": f"{CHECKOUT}/../../../etc/shadow"}]),
        "bind mount from outside the checkout",
    ),
    "above the checkout": (
        change(*NGINX, "volumes", to=[BIND | {"source": f"{CHECKOUT}/data/../.."}]),
        "bind mount from outside the checkout",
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


# What gives access to the host, or to containers that are not part of the test
HOST_ACCESS: dict[str, Any] = {
    "use_api_socket": True,
    "configs": [{"source": "x", "target": "/x"}],
    "secrets": [{"source": "x", "target": "/x"}],
    "volumes_from": ["container:production"],
    "userns_mode": "host",
    "uts": "host",
    "cgroup": "host",
    "cgroup_parent": "/x",
    "gpus": [{"count": -1}],
    "deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"]}]}}},
    "device_cgroup_rules": ["c 1:3 mr"],
    "security_opt": ["no-new-privileges:true", "apparmor=unconfined"],
    "post_start": [{"command": ["true"], "privileged": True}],
    "pre_stop": [{"command": ["true"], "privileged": True}],
    "provider": {"type": "model"},
    "external_links": ["production"],
    "env_file": [{"path": "/etc/shadow"}],
    "something_new": True,
}
EVERYWHERE = [
    *((None, "nginx-mailcow"), ("gate", "nginx-mailcow"), ("0.3.0", "nginx-mailcow")),
    *(("0.3.0", OURS), ("gate", OURS), ("gate", GATE)),
]


@pytest.mark.parametrize(("kind", "service"), EVERYWHERE)
@pytest.mark.parametrize("setting", HOST_ACCESS)
def test_unknown_settings_are_refused(setting: str, kind: str | None, service: str) -> None:
    config = with_addon(kind) if kind else mailcow()
    config["services"][service][setting] = HOST_ACCESS[setting]
    message = refusal(config, kind)
    assert "unexpected security_opt" in message or f"unexpected setting: {setting}" in message


@pytest.mark.parametrize("kind", [None, "gate", "0.3.0"])
@pytest.mark.parametrize(
    ("apply", "message"),
    [
        (change("configs", to={"x": {"file": "/etc/shadow"}}), "unexpected part: configs"),
        (change("secrets", to={"x": {"file": "/etc/shadow"}}), "unexpected part: secrets"),
        (change("models", to={}), "unexpected part: models"),
        (change("volumes", "vmail-vol-1", "external", to=True), "external"),
        (change("volumes", "vmail-vol-1", "name", to="production"), "not a volume of this project"),
        (lambda c: c["volumes"]["vmail-vol-1"].pop("name"), "not a volume of this project"),
        (change("volumes", "vmail-vol-1", "driver", to="x"), "volume with a driver"),
        (change(*NETWORK, "external", to=True), "external"),
        (change(*NETWORK, "name", to="production"), "not a network of this project"),
        (change(*NETWORK, "driver", to="macvlan"), "network with another driver"),
        (change(*NETWORK, "attachable", to=True), "unexpected setting of a network"),
        (change(*NETWORK, "driver_opts", "x", to="y"), "wrong bridge name"),
        (change(*NETWORK, "ipam", "driver", to="x"), "unexpected setting of a network"),
    ],
)
def test_refused_in_the_whole_configuration(apply: Change, message: str, kind: str | None) -> None:
    config = with_addon(kind) if kind else mailcow()
    apply(config)
    assert message in refusal(config, kind)


@pytest.mark.parametrize(
    ("apply", "message"),
    [
        (change("volumes", "mailcow-mcp-data", "external", to=True), "external"),
        (change("volumes", "mailcow-mcp-data", "name", to="production"), "not a volume of this"),
        (change(*OUR_NETWORK, "external", to=True), "external"),
        (change(*OUR_NETWORK, "name", to="production"), "not a network of this project"),
        (change(*OUR_NETWORK, "driver", to="ipvlan"), "network with another driver"),
        (change("services", OURS, "volumes", 2, "read_only", to=False), "unknown mount"),
        (change("services", OURS, "volumes", 2, "bind", to={"propagation": "x"}), "unknown mount"),
        (change("services", OURS, "volumes", 0, "source", to="vmail-vol-1"), "unknown mount"),
        (change("services", GATE, "logging", "driver", to="syslog"), "unexpected logging"),
        (change("services", GATE, "sysctls", to={"kernel.x": "1"}), "unexpected sysctls"),
        (change("services", OURS, "networks", INNER, "driver_opts", to={}), "unexpected network"),
        (change("services", GATE, "networks", to={INNER: None}), "unexpected network"),
    ],
)
def test_values_of_our_part(apply: Change, message: str) -> None:
    config = with_addon("gate")
    apply(config)
    assert message in refusal(config, "gate")


def test_network_settings_without_the_gate() -> None:
    config = with_addon("0.3.0")
    config["services"][OURS]["networks"]["mailcow-network"]["driver_opts"] = {}
    assert "unexpected network setting" in refusal(config, "0.3.0")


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
    (tmp_path / "unresolved.json").touch()
    (programs / "docker").write_text(
        f'#!/bin/sh\necho "$@" >>"{calls}"\n'
        f'echo "MCP_INNER_NETWORK=$MCP_INNER_NETWORK" >"{tmp_path}/env"\n'
        'case "$*" in\n'
        f'*"--profile * config --services") cat "{tmp_path}/services" ;;\n'
        f'*" config "*--no-env-resolution*) cat "{tmp_path}/unresolved.json" ;;\n'
        f'*" config "*) cat "{shown}" ;;\n'
        '"network inspect"*) exit 1 ;;\n'
        '"ps -aq"*) echo 1 ;;\n'
        # Whatever changes something: does stack.sh have the lock?
        f'"rm "* | *" up "*) flock -n "{stack}/lock" true || echo locked >>"{calls}" ;;\n'
        "esac\n"
    )
    (programs / "ip").write_text(
        '#!/bin/sh\necho \'[{"dst": "default"}, {"dst": "10.249.86.0/23"}]\'\n'
    )
    for program in programs.iterdir():
        program.chmod(0o755)

    def run(
        script: str, config: Config | None = None, unresolved: Config | None = None
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        calls.write_text("")
        for path, content in (
            (shown, config),
            (tmp_path / "unresolved.json", unresolved or config),
        ):
            path.write_text(json.dumps(content or {}).replace(DIR, str(stack)))
        services = [*(config or {}).get("services", []), "helper", "dockerapi-mailcow"]
        (tmp_path / "services").write_text("\n".join(services) + "\n")
        search = f"{programs}:{os.environ['PATH']}"
        done = call(script, directory=str(stack), path=search)
        return done, calls.read_text().splitlines()

    return run


type Docker = Callable[..., tuple[subprocess.CompletedProcess[str], list[str]]]


@pytest.mark.parametrize("kind", ["gate", "0.3.0"])
def test_compose_runs_after_the_check(docker: Docker, kind: str, tmp_path: Path) -> None:
    command = f"compose_addon {kind} -f /a.yml -f /b.yml -- up -d mailcow-mcp"
    done, calls = docker(command, with_addon(kind))
    assert done.returncode == 0, done.stderr
    check, unresolved, names, up = calls
    assert unresolved == f"{check} --no-env-resolution"
    assert names == check.replace("config --format json", "--profile * config --services")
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
    assert not any(" up" in each for each in calls)


@pytest.mark.parametrize("service", ["nginx-mailcow", OURS, GATE])
def test_env_file_is_noticed(docker: Docker, service: str) -> None:
    """Compose puts its content into "environment" and does not show the name of the file."""
    unresolved = with_addon("gate")
    unresolved["services"][service]["env_file"] = [{"path": "/etc/shadow"}]
    done, calls = docker("compose_addon gate -f /a.yml -- up -d", with_addon("gate"), unresolved)
    assert done.returncode != 0 and "unexpected setting: env_file" in done.stderr
    assert not any(" up" in each for each in calls)

    unresolved = mailcow()
    unresolved["services"]["nginx-mailcow"]["env_file"] = [{"path": "/etc/shadow"}]
    done, _ = docker("check_config", mailcow(), unresolved)
    assert done.returncode != 0 and "unexpected setting: env_file" in done.stderr
    assert docker("check_config", mailcow())[0].returncode == 0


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
        "gate -f /a.yml -- cp /etc/shadow mailcow-mcp:/tmp",
        "gate -f /a.yml -- scale helper=1",
        "gate -f /a.yml -- exec --privileged mailcow-mcp id",
        "gate -f /a.yml -- exec --privileged=true mailcow-mcp id",
        # Off, so not in the checked configuration, but Compose starts what is named
        "gate -f /a.yml -- up -d dockerapi-mailcow",
        "gate -f /a.yml -- up -d helper",
        "gate -f /a.yml -- up -d --scale helper=1",
        "gate -f /a.yml -- up --attach=helper",
        "gate -f /a.yml -- start helper",
        # Writes a file on the host, and removes what other projects may use, or the test data
        "gate -f /a.yml -- config -o /etc/x",
        "gate -f /a.yml -- down --rmi all",
        "gate -f /a.yml -- down --rmi=all",
        "gate -f /a.yml -- down -v",
        "gate -f /a.yml -- down --volumes",
    ],
)
def test_calls_that_go_around_the_check(docker: Docker, arguments: str) -> None:
    done, calls = docker(f"compose_addon {arguments}", with_addon("gate"))
    assert done.returncode != 0 and "ERROR" in done.stderr
    assert all(" config " in each for each in calls)


def test_services_that_compose_does_not_name(docker: Docker, tmp_path: Path) -> None:
    """Without the full list, nothing is known about what is off."""
    program = tmp_path / "bin/docker"
    program.write_text(program.read_text().replace(f'cat "{tmp_path}/services"', "exit 1"))
    done, calls = docker("compose_addon gate -f /a.yml -- up -d", with_addon("gate"))
    assert done.returncode != 0 and not any(" up" in each for each in calls)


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
    done, calls = docker("cmd_down")
    assert done.returncode == 0, done.stderr
    assert not stack.exists()
    assert "locked" in calls  # nobody can begin while it removes things


UP = """
check_resources() { :; }; check_network_free() { :; }; check_bridge_free() { :; }
fetch_mailcow() { :; }; write_config() { :; }; write_certificates() { :; }; check_config() { :; }
ready() { :; }; nginx_ip() { :; }; cmd_up
"""


@pytest.mark.parametrize("new", [False, True])
def test_up_has_the_lock(docker: Docker, tmp_path: Path, new: bool) -> None:
    if new:
        (tmp_path / "stack/.mcptest-stack").unlink()
        (tmp_path / "stack").rmdir()
        program = tmp_path / "bin/docker"  # nothing exists yet
        program.write_text(program.read_text().replace("echo 1", "true"))
    done, calls = docker(UP)
    assert done.returncode == 0, done.stderr
    assert calls[-1] == "locked" and calls[-2].endswith("up -d")


def test_up_refuses_while_a_test_runs(docker: Docker, tmp_path: Path) -> None:
    with (tmp_path / "stack/lock").open("a") as file:
        fcntl.flock(file, fcntl.LOCK_SH)
        done, calls = docker(UP)
    assert done.returncode != 0 and "tests are running" in done.stderr
    assert not any(" up " in each or " pull " in each for each in calls)


# --- SOGo as an option

SOGO_SERVICES = ["memcached-mailcow", "sogo-mailcow"]


def with_sogo() -> Config:
    config = mailcow()
    for name in SOGO_SERVICES:
        config["services"][name] = {"image": "x", "networks": {"mailcow-network": None}}
    return config


def sogo_stack(tmp_path: Path, on: bool) -> Path:
    """The stack of the fixture "docker" with a mailcow.conf, and SOGo on or off."""
    stack = tmp_path / "stack"
    (stack / "mailcow").mkdir()
    (stack / "mailcow/mailcow.conf").write_text(f"A=1\nSKIP_SOGO={'n' if on else 'y'}\nB=2\n")
    if on:
        (stack / "sogo").touch()
    return stack


@pytest.mark.parametrize("on", [False, True])
def test_the_compose_files_follow_sogo(docker: Docker, tmp_path: Path, on: bool) -> None:
    sogo_stack(tmp_path, on)
    done, calls = docker("compose config")
    assert done.returncode == 0, done.stderr
    used = [Path(word).name for word in calls[0].split() if word.endswith(".yml")]
    third = "docker-compose.sogo.yml" if on else "docker-compose.no-sogo.yml"
    assert used == ["docker-compose.yml", "docker-compose.override.yml", third]
    assert (tmp_path / "env").read_text() == "MCP_INNER_NETWORK=10.249.87.0/24\n"


@pytest.mark.parametrize("on", [False, True])
def test_the_services_follow_sogo(docker: Docker, tmp_path: Path, on: bool) -> None:
    sogo_stack(tmp_path, on)
    done, _ = docker("services")
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == SERVICES + (SOGO_SERVICES if on else [])


def test_sogo_is_refused_while_it_is_off(docker: Docker, tmp_path: Path) -> None:
    stack = sogo_stack(tmp_path, False)
    done, _ = docker("check_config", with_sogo())
    assert done.returncode != 0 and "unexpected set of services" in done.stderr
    (stack / "sogo").touch()
    done, _ = docker("check_config", with_sogo())
    assert done.returncode == 0, done.stderr
    done, _ = docker("check_config", mailcow())
    assert done.returncode != 0 and "unexpected set of services" in done.stderr


# What would need more than a stand-in: the host's resources and the running mailcow
SOGO_RUNS = "check_resources() { :; }; ready() { :; }; curl() { :; }; cmd_sogo"


@pytest.mark.parametrize("on", [False, True])
def test_sogo_on_and_off(docker: Docker, tmp_path: Path, on: bool) -> None:
    stack = sogo_stack(tmp_path, not on)
    word, skip = ("on", "n") if on else ("off", "y")
    done, calls = docker(f"{SOGO_RUNS} {word}", with_sogo() if on else mailcow())
    assert done.returncode == 0, done.stderr
    assert (stack / "sogo").exists() is on
    assert (stack / "mailcow/mailcow.conf").read_text() == f"A=1\nSKIP_SOGO={skip}\nB=2\n"
    assert calls[-1] == "locked" and calls[-2].endswith(" up -d")
    removed = [each for each in calls if each.endswith(" rm -sf sogo-mailcow memcached-mailcow")]
    # Removed while the files still name them
    assert [("docker-compose.sogo.yml" in each) for each in removed] == ([] if on else [True])


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("word", ["", "maybe", "on off"])
def test_sogo_with_another_word(docker: Docker, tmp_path: Path, word: str, on: bool) -> None:
    stack = sogo_stack(tmp_path, on)
    before = (stack / "mailcow/mailcow.conf").read_text()
    done, calls = docker(f"{SOGO_RUNS} '{word}'", with_sogo())
    assert done.returncode != 0 and "sogo on|off" in done.stderr
    assert calls == [] and (stack / "sogo").exists() is on
    assert (stack / "mailcow/mailcow.conf").read_text() == before


@pytest.mark.parametrize("word", ["on", "off"])
def test_sogo_waits_for_nobody(docker: Docker, tmp_path: Path, word: str) -> None:
    stack = sogo_stack(tmp_path, word == "off")
    before = (stack / "mailcow/mailcow.conf").read_text()
    for kind in (fcntl.LOCK_SH, fcntl.LOCK_EX):
        with (stack / "lock").open("a") as file:
            fcntl.flock(file, kind)
            done, calls = docker(f"{SOGO_RUNS} {word}", with_sogo())
        assert done.returncode != 0 and "a test is running" in done.stderr
        assert all(each.startswith("ps ") for each in calls)
        assert (stack / "sogo").exists() is (word == "off")
        assert (stack / "mailcow/mailcow.conf").read_text() == before
