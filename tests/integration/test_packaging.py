"""The image and the files in deploy/. Needs Docker, but no mailcow:

uv run pytest -m docker tests/integration/test_packaging.py
"""

import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterator
from ipaddress import IPv4Network
from pathlib import Path
from typing import Any

import pytest
from crowdsec import DEPLOY, replay

pytestmark = pytest.mark.docker

REPO = Path(__file__).parents[2]
IMAGE = "mcptest/mailcow-mcp:test"
NGINX = "ghcr.io/mailcow/nginx:1.30.9-1"
OVERRIDE = DEPLOY / "docker-compose.override.yml"
GATED = DEPLOY / "docker-compose.mailcow-mcp.yml"  # what the override includes
WITHOUT_GATE = DEPLOY / "docker-compose.without-gate.yml"
README = REPO / "README.md"
RELEASED = REPO / "tests/integration/compose-0.3.0.yml"
HOOK = DEPLOY / "post_update_hook.sh.example"
BOTH_KINDS = pytest.mark.parametrize("file", [WITHOUT_GATE, OVERRIDE], ids=["alone", "gate"])
HARDENED = ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs=/tmp"]


def docker(*args: str, check: bool = True, **options: Any) -> str:
    done = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=600, **options)
    assert not check or done.returncode == 0, done.stdout + done.stderr
    return done.stdout + done.stderr


def wait_until(condition: Callable[[], object], seconds: float = 30) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "it did not happen"
        time.sleep(0.2)


# --- the image


@pytest.fixture(scope="module")
def image() -> str:
    docker("build", "-t", IMAGE, "--build-arg", "VERSION=0.0.0-test", str(REPO))
    return IMAGE


@pytest.fixture
def container() -> Iterator[str]:
    name = "mcptest-image"
    docker("rm", "-fv", name, check=False)
    yield name
    docker("rm", "-fv", name, check=False)


def test_settings_of_the_image(image: str) -> None:
    [info] = json.loads(docker("image", "inspect", image))
    config = info["Config"]
    assert config["User"] == "10211:10211"
    assert config["Entrypoint"] == ["python3", "-m", "mailcow_mcp"] and not config.get("Cmd")
    assert config["Healthcheck"]["Test"][0] == "CMD"
    labels = {key.rpartition(".")[2]: value for key, value in config["Labels"].items()}
    assert labels["licenses"] == "MIT" and labels["version"] == "0.0.0-test"
    assert labels["source"] == "https://github.com/JoeRu/mailcow-mcp"


def test_content_of_the_image(image: str) -> None:
    script = """
        for name in uv pip pip3 gcc cc make; do command -v $name && exit 1; done
        python3 -c 'import pip' 2>/dev/null && exit 1
        find / -xdev \\( -name tests -path '*mailcow*' -o -name 'pip-*' -o -name '.git' \\
            -o -name '*spike-results*' -o -name '.superpowers' \\) | grep . && exit 1
        find / -xdev -perm /6000 -type f | grep . && exit 1
        stat -c '%u:%g %a %n' /data /secret
        find /app -name '*.py' -path '*site-packages*' | wc -l
        find /app -name '*.pyc' | wc -l
    """
    output = docker("run", "--rm", "--network=none", "-u0", "--entrypoint=sh", image, "-c", script)
    data, secret, sources, compiled = output.splitlines()
    assert data == "10211:10211 700 /data" and secret == "10211:10211 700 /secret"
    assert int(sources) == int(compiled) > 500


def test_versions_are_those_of_the_lock_file(image: str) -> None:
    code = (
        "from importlib.metadata import distributions as d;"
        "print(*sorted(f'{i.name}=={i.version}' for i in d()), sep='\\n')"
    )
    command = ["run", "--rm", "--network=none", "--entrypoint=python3", image, "-c", code]
    installed = {line.lower().replace("_", "-") for line in docker(*command).splitlines()}
    exported = subprocess.run(
        ["uv", "export", "--quiet", "--locked", "--no-dev", "--no-emit-project", "--no-hashes"],
        cwd=REPO,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    locked = set(re.findall(r"^([\w.-]+==[^\s;]+)", exported, re.M))
    ours = {name for name in installed if name.startswith("mailcow-mcp==")}
    assert len(ours) == 1 and installed - ours <= {name.lower() for name in locked}
    assert len(installed) > 20


def test_starts_hardened_and_stops_cleanly(image: str, container: str) -> None:
    docker(
        *("run", "-d", "--name", container, "--network=none", *HARDENED),
        *("-e", "MAILCOW_HOSTNAME=mail.mcptest.example", image),
    )
    health = ("inspect", "-f", "{{.State.Health.Status}}", container)
    wait_until(lambda: docker(*health).strip() == "healthy")
    docker("stop", "-t", "30", container)
    assert docker("inspect", "-f", "{{.State.ExitCode}}", container).strip() == "0"


def test_configuration_error(image: str, container: str) -> None:
    output = docker("run", "--name", container, "--network=none", *HARDENED, image, check=False)
    assert output == "mailcow-mcp: MAILCOW_HOSTNAME is not set\n"
    assert docker("inspect", "-f", "{{.State.ExitCode}}", container).strip() == "1"


def test_gate_is_in_the_image(image: str, container: str) -> None:
    """An older image would stop with an error of Python, and never start a second add-on."""
    command = ("run", "--name", container, "--network=none", *HARDENED, "--entrypoint=python3")
    output = docker(*command, image, "-m", "mailcow_mcp.gate", check=False)
    assert output == "mailcow-mcp-gate: MCP_GATE_ADDRESS must be the gate's IPv4 address\n"
    assert docker("inspect", "-f", "{{.State.ExitCode}}", container).strip() == "1"


# --- the Compose files

# The parts of mailcow's docker-compose.yml that the file refers to
BASE = """
services:
    nginx-mailcow:
      image: example.org/nginx
      networks:
        mailcow-network:
          aliases:
            - nginx
networks:
  mailcow-network:
    driver: bridge
    ipam:
      driver: default
      config:
        - subnet: ${IPV4_NETWORK:-172.22.1}.0/24
volumes:
  vmail-vol-1:
"""
# As in Mailcow-Crowdsec
EXISTING = """
services:
    crowdsec:
      image: crowdsecurity/crowdsec:latest
      volumes:
        - crowdsec-db:/var/lib/crowdsec/data
      networks:
        mailcow-network:
          ipv4_address: ${IPV4_NETWORK:-172.22.1}.210

volumes:
    crowdsec-db:
"""
CONF = "MAILCOW_HOSTNAME=mail.example.org\n"


def merged(directory: Path, override: str, conf: str = CONF) -> dict[str, Any]:
    """Return what Compose makes of the files, as it finds them in a mailcow directory."""
    (directory / "docker-compose.yml").write_text(BASE)
    (directory / "docker-compose.override.yml").write_text(override)
    (directory / GATED.name).write_text(GATED.read_text())
    (directory / ".env").write_text(conf)
    clean = {key: os.environ[key] for key in ("PATH", "HOME") if key in os.environ}
    output = subprocess.run(
        ["docker", "compose", "-p", "mcptest-merge", "config", "--format", "json"],
        cwd=directory,
        env=clean,
        capture_output=True,
        text=True,
    )
    assert output.returncode == 0 and output.stderr == "", output.stderr
    config: dict[str, Any] = json.loads(output.stdout)
    return config


@BOTH_KINDS
def test_service(file: Path, tmp_path: Path) -> None:
    config = merged(tmp_path, file.read_text())
    service = config["services"]["mailcow-mcp"]
    assert service["image"] == "ghcr.io/joeru/mailcow-mcp:latest"
    assert service["pull_policy"] == "missing"  # what is there is enough to start
    assert service["restart"] == "always" and service["stop_grace_period"] == "45s"
    assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert int(service["mem_limit"]) == 768 * 1024**2
    assert service["pids_limit"] == 512
    assert service["tmpfs"][0].startswith("/tmp:")
    assert service["logging"]["options"] == {"max-size": "10m", "max-file": "3"}
    if file == WITHOUT_GATE:
        assert service["networks"] == {
            "mailcow-network": {"ipv4_address": "172.22.1.211", "aliases": ["mailcow-mcp"]}
        }
    else:
        assert service["networks"] == {"mailcow-mcp-inner": {"aliases": ["mailcow-mcp-app"]}}
    assert {"ports", "privileged", "cap_add", "devices", "user"}.isdisjoint(service)
    mounts = {(volume["type"], volume["source"], volume["target"]) for volume in service["volumes"]}
    assert mounts == {
        ("volume", "mailcow-mcp-data", "/data"),
        ("volume", "mailcow-mcp-secret", "/secret"),
    }


def test_without_gate_is_as_in_0_3_0(tmp_path: Path) -> None:
    """The no-gate deployment stays the 0.3.0 one, grown only by 0.6's settings for filter
    rights and selections.

    Those extend filters and mail, which already worked without the gate; only
    contacts need it.
    """
    now = merged(tmp_path, WITHOUT_GATE.read_text())
    then = merged(tmp_path, RELEASED.read_text())
    added = ["MCP_ALLOW_FILTER_FORWARD", "MCP_ALLOW_FILTER_DELETE", "MCP_ALLOW_SHARED_FOLDERS"]
    environment = now["services"]["mailcow-mcp"]["environment"]
    assert all(environment.get(name) == "true" for name in added)
    for name in added:
        del environment[name]
    assert environment.pop("MCP_BULK_MAX") == "1000"
    assert now == then


def test_gate(tmp_path: Path) -> None:
    config = merged(tmp_path, OVERRIDE.read_text())
    assert set(config["services"]) == {"nginx-mailcow", "mailcow-mcp", "mailcow-mcp-gate"}
    gate, addon = config["services"]["mailcow-mcp-gate"], config["services"]["mailcow-mcp"]
    assert gate["networks"] == {
        "mailcow-network": {"ipv4_address": "172.22.1.211", "aliases": ["mailcow-mcp"]},
        "mailcow-mcp-inner": None,
    }
    inner = config["networks"]["mailcow-mcp-inner"]
    assert inner["internal"] is True and inner["enable_ipv6"] is False
    assert inner["driver_opts"] == {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}
    assert inner["ipam"] == {"config": [{"subnet": "10.222.211.0/28"}]}
    # mailcow's update.sh searches for this and expects one result: its own
    assert "com.docker.network.bridge.name" not in json.dumps(config)
    assert gate["image"] == addon["image"] and gate["pull_policy"] == "missing"
    assert gate["entrypoint"] == ["python3", "-m", "mailcow_mcp.gate"]
    assert gate["environment"] == {
        "MCP_GATE_ADDRESS": "172.22.1.211",
        "MCP_ALLOW_CONTACTS": "false",
        "MCP_ALLOW_CALENDAR": "no",
        "HTTPS_PORT": "443",
    }
    assert gate["dns"] == ["172.22.1.254"] and "dns" not in addon
    assert gate["sysctls"] == {"net.ipv4.ip_forward": "0"}
    assert gate["restart"] == "always" and gate["stop_grace_period"] == "45s"
    assert gate["read_only"] is True and gate["cap_drop"] == ["ALL"]
    assert gate["security_opt"] == ["no-new-privileges:true"]
    assert int(gate["mem_limit"]) == 512 * 1024**2 and gate["pids_limit"] == 64
    assert [mount.partition(":")[0] for mount in gate["tmpfs"]] == ["/tmp", "/data", "/secret"]
    assert gate["logging"] == addon["logging"]
    forbidden = {"ports", "privileged", "cap_add", "devices", "user", "volumes", "network_mode"}
    assert forbidden.isdisjoint(gate)
    dependency = {"condition": "service_started", "restart": True, "required": True}
    assert addon["depends_on"] == {"mailcow-mcp-gate": dependency}


DEFAULTS = {
    "MAILCOW_HOSTNAME": "mail.example.org",
    "MCP_PUBLIC_URL": "https://mail.example.org/mcp",
    "MCP_MAX_PERMISSION": "send",
    "MCP_REQUIRE_APP_PASSWORD": "true",
    "MCP_ALLOW_DCR": "true",
    "MCP_ALLOW_FILTERS": "true",
    "MCP_ALLOW_FILTER_FORWARD": "true",
    "MCP_ALLOW_FILTER_DELETE": "true",
    "MCP_ALLOW_SHARED_FOLDERS": "true",
    "MCP_BULK_MAX": "1000",
    "MCP_SEND_LIMIT_PER_HOUR": "20",
    "MCP_MAX_RECIPIENTS": "20",
    "MCP_ATTACHMENT_MAX_MB": "5",
    "MCP_FORWARD_MAX_MB": "25",
    "MCP_REFRESH_TOKEN_DAYS": "90",
    "MCP_TLS_CA_FILE": "",
}


def test_subnet_of_the_inner_network(tmp_path: Path) -> None:
    """After "down", Docker creates this network before mailcow's. Without a subnet of its own, it
    could take 172.22.0.0/16. mailcow's network would be refused then, and mailcow stay down."""

    def subnet(conf: str) -> IPv4Network:
        config = merged(tmp_path, OVERRIDE.read_text(), CONF + conf)
        [found] = config["networks"]["mailcow-mcp-inner"]["ipam"]["config"]
        return IPv4Network(found["subnet"])

    default = subnet("")
    # Where Docker takes subnets from if none is given. mailcow's is there, too.
    for pool in ("172.16.0.0/12", "192.168.0.0/16"):
        assert not default.overlaps(IPv4Network(pool))
    assert subnet("MCP_INNER_NETWORK=\n") == default
    assert subnet("MCP_INNER_NETWORK=10.9.8.0/28\n") == IPv4Network("10.9.8.0/28")


@pytest.mark.parametrize(
    ("conf", "allowed", "port"),
    [
        ("", "false", "443"),
        ("MCP_ALLOW_CONTACTS=\nHTTPS_PORT=\n", "false", "443"),
        ("MCP_ALLOW_CONTACTS=true\nHTTPS_PORT=8443\n", "true", "8443"),
    ],
)
def test_contacts_settings(conf: str, allowed: str, port: str, tmp_path: Path) -> None:
    services = merged(tmp_path, OVERRIDE.read_text(), CONF + conf)["services"]
    gate, addon = services["mailcow-mcp-gate"], services["mailcow-mcp"]
    assert addon["environment"]["MCP_ALLOW_CONTACTS"] == allowed
    assert addon["environment"]["MCP_ALLOW_CONTACT_WRITE"] == "false"  # default, off until set
    assert gate["environment"]["MCP_ALLOW_CONTACTS"] == allowed
    assert gate["environment"]["HTTPS_PORT"] == port


@pytest.mark.parametrize("level", ["no", "read", "write"])
def test_calendar_settings(level: str, tmp_path: Path) -> None:
    conf = CONF + ("" if level == "no" else f"MCP_ALLOW_CALENDAR={level}\n")
    services = merged(tmp_path, OVERRIDE.read_text(), conf)["services"]
    gate, addon = services["mailcow-mcp-gate"], services["mailcow-mcp"]
    assert addon["environment"]["MCP_ALLOW_CALENDAR"] == level
    assert gate["environment"]["MCP_ALLOW_CALENDAR"] == level
    assert addon["environment"]["MCP_ALLOW_CALENDAR_SHARED"] == "true"
    assert addon["environment"]["MCP_ALLOW_CALENDAR_INVITE"] == "false"


def split(config: dict[str, Any]) -> tuple[dict[str, str], str]:
    """Return the settings of the add-on and the address in mailcow's network."""
    services = config["services"]
    settings = dict(services["mailcow-mcp"]["environment"])
    if gate := services.get("mailcow-mcp-gate"):
        assert settings.pop("MCP_GATE") == "mailcow-mcp-gate"
        address = gate["networks"]["mailcow-network"]["ipv4_address"]
        # Only with the gate. test_contacts_settings looks at the values.
        contacts = settings.pop("MCP_ALLOW_CONTACTS")
        settings.pop("MCP_ALLOW_CONTACT_WRITE")  # add-on only, needs the gate; default seen there
        calendar = settings.pop("MCP_ALLOW_CALENDAR")
        for name in ("MCP_ALLOW_CALENDAR_SHARED", "MCP_ALLOW_CALENDAR_INVITE"):
            settings.pop(name)
        assert gate["environment"].keys() == {
            "MCP_GATE_ADDRESS",
            "MCP_ALLOW_CONTACTS",
            "MCP_ALLOW_CALENDAR",
            "HTTPS_PORT",
        }
        assert gate["environment"]["MCP_GATE_ADDRESS"] == address
        assert gate["environment"]["MCP_ALLOW_CONTACTS"] == contacts
        assert gate["environment"]["MCP_ALLOW_CALENDAR"] == calendar
        return settings, address
    return settings, services["mailcow-mcp"]["networks"]["mailcow-network"]["ipv4_address"]


@BOTH_KINDS
@pytest.mark.parametrize("empty", [False, True])
def test_missing_and_empty_settings(empty: bool, file: Path, tmp_path: Path) -> None:
    names = [name for name in DEFAULTS if name.startswith("MCP_")] + ["MCP_IPV4_ADDRESS"]
    conf = CONF + "".join(f"{name}=\n" for name in names if empty)
    assert split(merged(tmp_path, file.read_text(), conf)) == (DEFAULTS, "172.22.1.211")


@BOTH_KINDS
def test_changed_settings(file: Path, tmp_path: Path) -> None:
    changed = {name: f"x{number}" for number, name in enumerate(DEFAULTS)}
    conf = "".join(f"{name}={value}\n" for name, value in changed.items())
    config = merged(tmp_path, file.read_text(), conf + "IPV4_NETWORK=10.1.2\n")
    assert split(config) == (changed, "10.1.2.211")
    own = merged(tmp_path, file.read_text(), CONF + "MCP_IPV4_ADDRESS=172.22.1.77\n")
    assert split(own) == (DEFAULTS, "172.22.1.77")


def test_merged_into_an_existing_file(tmp_path: Path) -> None:
    """The service and the volumes are pasted into the file of Mailcow-Crowdsec."""
    ours = WITHOUT_GATE.read_text()
    _, _, rest = ours.partition("\nservices:\n")
    service, _, volumes = rest.partition("\nvolumes:\n")
    text = EXISTING.replace("services:\n", f"services:\n{service}\n", 1) + volumes
    config = merged(tmp_path, text)
    assert set(config["services"]) == {"nginx-mailcow", "crowdsec", "mailcow-mcp"}
    assert set(config["volumes"]) >= {"crowdsec-db", "mailcow-mcp-data", "mailcow-mcp-secret"}
    alone = merged(tmp_path, ours)["services"]["mailcow-mcp"]
    assert config["services"]["mailcow-mcp"] == alone
    crowdsec = config["services"]["crowdsec"]["networks"]["mailcow-network"]
    assert crowdsec["ipv4_address"] == "172.22.1.210"


def test_included_in_an_existing_file(tmp_path: Path) -> None:
    """The two lines are added to the file of Mailcow-Crowdsec."""
    alone = merged(tmp_path, OVERRIDE.read_text())
    before = merged(tmp_path, EXISTING)
    config = merged(tmp_path, EXISTING + OVERRIDE.read_text())
    crowdsec = {"crowdsec": before["services"]["crowdsec"]}
    assert config["services"] == alone["services"] | crowdsec
    assert config["networks"] == alone["networks"]
    assert config["volumes"] == alone["volumes"] | before["volumes"]


def kind_of(directory: Path) -> str:
    """What the README's check says about the files in this directory."""
    [command] = re.findall(r"^ *(docker compose config .*\| jq .*)$", README.read_text(), re.M)
    clean = {key: os.environ[key] for key in ("PATH", "HOME") if key in os.environ}
    env = clean | {"COMPOSE_PROJECT_NAME": "mcptest-merge"}
    done = subprocess.run(
        ["bash", "-c", command], cwd=directory, env=env, capture_output=True, text=True
    )
    return done.stdout.strip()


def test_check_after_the_switch(tmp_path: Path) -> None:
    """Whoever forgets to take out the old service must notice it. Newer versions of Compose merge
    both, and the add-on would stay in mailcow's network. Older ones refuse the file."""
    merged(tmp_path, OVERRIDE.read_text())
    assert kind_of(tmp_path) == "isolated"
    (tmp_path / OVERRIDE.name).write_text(OVERRIDE.read_text() + RELEASED.read_text())
    config = subprocess.run(["docker", "compose", "config", "-q"], cwd=tmp_path)
    said = kind_of(tmp_path)
    assert said.startswith("STOP: ") if config.returncode == 0 else said == ""


def test_changes_of_the_user_in_a_second_file(tmp_path: Path) -> None:
    ours = merged(tmp_path, OVERRIDE.read_text())
    settings = README.read_text().partition("\n## Settings\n")[2].partition("\n## ")[0]
    changes, include = re.findall(r"^```yaml\n(.*?)^```", settings, re.M | re.S)
    (tmp_path / "my-changes.yml").write_text(changes)
    config = merged(tmp_path, include)
    volumes = config["services"]["mailcow-mcp"]["volumes"]
    [mount] = [volume for volume in volumes if volume["target"] == "/ca.pem"]
    assert mount["type"] == "bind" and mount["read_only"] is True
    assert mount["source"] == str(tmp_path / "data/assets/ssl/mailcow-mcp-ca.pem")
    volumes.remove(mount)
    assert config == ours


# --- a small project instead of mailcow

START = "mcptest-start"
NETWORK, FREE = f"{START}_mailcow-network", "10.249.78.211"
UNREACHABLE = "127.0.0.1:24999/mcptest/mailcow-mcp:latest"  # nothing listens there
SERVICE = "mcptest/service:local"  # exists only here, so that no test pulls it
NEWER = "mcptest/mailcow-mcp:newer"
GATE, ADDON = f"{START}-mailcow-mcp-gate-1", f"{START}-mailcow-mcp-1"
INNER, INNER_SUBNET = f"{START}_mailcow-mcp-inner", "10.249.79.0/28"
# A Dovecot that stays silent. Like the real one, it closes when the client has ended. Otherwise the
# gate would wait for it in any case, and the test of the hook could not see who ended first.
SILENT = """
import socket, threading
def serve(client):
    while client.recv(99): pass
    client.close()
server = socket.create_server(("", 993))
while True: threading.Thread(target=serve, args=(server.accept()[0],)).start()
"""
# Images that the tests need, and where a fresh machine gets them: IMAGE and SERVICE are built
# from the Dockerfile. "docker run" pulls NGINX and the one in crowdsec.py if they are missing.
Compose = Callable[..., tuple[int, str]]


@pytest.fixture
def project(image: str, tmp_path: Path) -> Iterator[Compose]:
    """mailcow's network and one service. The add-on's image is there, its registry is not."""
    version = docker("version", "-f", "{{.Server.Version}}").strip()
    assert int(version.partition(".")[0]) >= 28, f"needs Docker 28, this is {version}"
    sleep = (
        f"image: {SERVICE}\n      pull_policy: never\n      init: true\n      command: sleep 600"
    )
    base = BASE.replace("image: example.org/nginx", sleep)
    (tmp_path / "docker-compose.yml").write_text(base)
    (tmp_path / ".env").write_text(
        CONF + f"IPV4_NETWORK=10.249.78\nMCP_INNER_NETWORK={INNER_SUBNET}\n"
        f"COMPOSE_PROJECT_NAME={START}\n"
    )
    clean = {key: os.environ[key] for key in ("PATH", "HOME") if key in os.environ}

    def compose(*args: str) -> tuple[int, str]:
        command = ["docker", "compose", "-p", START, *args]
        done = subprocess.run(command, cwd=tmp_path, env=clean, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    docker("tag", image, UNREACHABLE)
    # Python without the add-on, so that no volumes are created for it
    docker("build", "-t", SERVICE, "--target", "base", str(REPO))
    try:
        assert compose("up", "-d")[0] == 0
        yield compose
    finally:
        docker("rm", "-f", f"{START}-other", check=False)
        compose("down", "-v")
        # What the files do not name any more, because a test took ours out
        label = ("--filter", f"label=com.docker.compose.project={START}")
        for container in docker("ps", "-aq", *label).split():
            docker("rm", "-fv", container)
        for kind in ("network", "volume"):
            for left in docker(kind, "ls", "-q", *label).split():
                docker(kind, "rm", left)
        docker("rmi", UNREACHABLE, SERVICE)


@pytest.fixture
def newer_image() -> Iterator[str]:
    docker("build", "-t", NEWER, "--build-arg", "VERSION=0.0.1-test", str(REPO))
    yield NEWER
    docker("rmi", NEWER)


def add(directory: Path, image: str = UNREACHABLE, file: Path = WITHOUT_GATE) -> None:
    """Copy a file for the add-on alone, as the override."""
    name = "image: ghcr.io/joeru/mailcow-mcp:latest"
    text = file.read_text()
    assert text.count(name) == 1
    (directory / OVERRIDE.name).write_text(text.replace(name, f"image: {image}"))


def add_gate(directory: Path, image: str = UNREACHABLE) -> None:
    """Copy both files for the add-on with a gate."""
    name = "image: &image ghcr.io/joeru/mailcow-mcp:latest"
    text = GATED.read_text()
    assert text.count(name) == 1
    (directory / GATED.name).write_text(text.replace(name, f"image: &image {image}"))
    (directory / OVERRIDE.name).write_text(OVERRIDE.read_text())


KINDS = pytest.mark.parametrize("put", [add, add_gate], ids=["alone", "gate"])
Put = Callable[..., None]


def ours(put: Put) -> set[str]:
    return {"mailcow-mcp", "mailcow-mcp-gate"} if put is add_gate else {"mailcow-mcp"}


def inner_subnet() -> str:
    [network] = json.loads(docker("network", "inspect", INNER))
    [config] = network["IPAM"]["Config"]
    return str(config["Subnet"])


def take_out(directory: Path) -> None:
    (directory / OVERRIDE.name).unlink()
    (directory / GATED.name).unlink(missing_ok=True)


def state(container: str) -> dict[str, Any]:
    [found] = json.loads(docker("inspect", container))
    return dict(found)


def healthy(container: str) -> bool:
    return bool(state(container)["State"]["Health"]["Status"] == "healthy")


def running(compose: Compose) -> set[str]:
    return set(compose("ps", "--services", "--status", "running")[1].split())


@KINDS
def test_update_while_the_registry_is_unreachable(
    put: Put, project: Compose, tmp_path: Path
) -> None:
    """The steps of mailcow's update.sh. mailcow must start again."""
    put(tmp_path)
    assert project("up", "-d", "mailcow-mcp")[0] == 0
    assert put is add or inner_subnet() == INNER_SUBNET
    project("down")
    status, output = project("pull")
    # Docker names the image or, with its older image store, only the address of the registry.
    assert status != 0 and UNREACHABLE.partition("/")[0] in output
    assert "Pulled" not in output  # nothing came from a real registry
    # mailcow does not wait for the add-on or the gate.
    assert project("up", "-d", "nginx-mailcow")[0] == 0 and running(project) == {"nginx-mailcow"}
    status, output = project("up", "-d", "--remove-orphans")
    assert status == 0, output
    assert running(project) == {"nginx-mailcow"} | ours(put)
    known = state(GATE if put is add_gate else ADDON)["NetworkSettings"]["Networks"][NETWORK]
    assert known["IPAddress"] == FREE
    assert put is add or inner_subnet() == INNER_SUBNET


@KINDS
def test_way_back(put: Put, project: Compose, tmp_path: Path) -> None:
    """If the add-on cannot start, all of mailcow may stay down. Taking it out is enough."""
    put(tmp_path, UNREACHABLE.replace("latest", "missing"))
    project("down")
    assert project("config", "-q") == (0, "")  # does not notice it
    assert project("up", "-d")[0] != 0 and running(project) == set()
    take_out(tmp_path)
    assert project("up", "-d")[0] == 0 and running(project) == {"nginx-mailcow"}


@KINDS
def test_way_back_leaves_no_container(put: Put, project: Compose, tmp_path: Path) -> None:
    """It would start again with Docker, at the address that Dovecot trusts."""
    file = GATED if put is add_gate else WITHOUT_GATE
    header = file.read_text().partition("\nservices:\n")[0]
    [command] = re.findall(r"^# +docker compose (rm -sf .*)$", header, re.M)
    networks = re.findall(r"^# +docker network rm (\S+)$", header, re.M)
    assert networks == (["mailcowdockerized_mailcow-mcp-inner"] if put is add_gate else [])
    assert set(command.split()[2:]) == ours(put)
    text = " ".join(line.removeprefix("#").strip() for line in header.splitlines())
    _, _, way_back = text.partition("If step 4 fails")
    remove, change, up = map(
        way_back.find, ("docker compose rm -sf mailcow-mcp", "remove", "up -d")
    )
    assert 0 < remove < up and change < up
    containers = ("ps", "-aq", "--filter", f"name={START}-mailcow-mcp")
    put(tmp_path)
    assert project("up", "-d", "mailcow-mcp")[0] == 0
    assert len(docker(*containers).split()) == len(ours(put))
    assert project(*command.split())[0] == 0
    for network in networks:
        docker("network", "rm", network.replace("mailcowdockerized", START))
    take_out(tmp_path)
    assert project("up", "-d")[0] == 0 and running(project) == {"nginx-mailcow"}
    assert docker(*containers) == ""


@pytest.mark.parametrize("file", [WITHOUT_GATE, GATED], ids=["alone", "gate"])
def test_checks_before_the_installation(file: Path, project: Compose, tmp_path: Path) -> None:
    """The commands in the header of the Compose file."""
    header = file.read_text().partition("\nservices:\n")[0]
    [start] = re.findall(r"^# +(docker run .*)$", header, re.M)
    [search] = re.findall(r"^# +(docker compose config \| .*)$", header, re.M)
    names = {
        "mailcowdockerized_mailcow-network": NETWORK,
        "ghcr.io/joeru/mailcow-mcp:latest": UNREACHABLE,
        "docker compose": f"docker compose -p {START}",
    }

    def shell(command: str, address: str) -> subprocess.CompletedProcess[str]:
        assert "172.22.1.211" in command
        for old, new in (names | {"172.22.1.211": address}).items():
            command = command.replace(old, new)
        return subprocess.run(["sh", "-c", command], cwd=tmp_path, capture_output=True, text=True)

    def check(address: str) -> tuple[bool, bool]:
        """Whether each of the two commands says that the address is free."""
        return shell(start, address).returncode == 0, shell(search, address).stdout == ""

    assert check(FREE) == (True, True)
    assert check("10.250.1.1") == (False, True)  # not in mailcow's network
    other = ("run", "-d", "--init", "--name", f"{START}-other", "--network", NETWORK)
    docker(*other, "--ip", FREE, SERVICE, "sleep", "600")
    assert check(FREE) == (False, True)
    docker("rm", "-f", f"{START}-other")

    # Docker does not reserve the address of a stopped container, but it will be needed again.
    (tmp_path / OVERRIDE.name).write_text(EXISTING)
    assert check("10.249.78.210") == (True, False)


def test_check_of_the_network(tmp_path: Path) -> None:
    """The first command in the header. It asks for the network of the file, and leaves none."""
    header, _, rest = GATED.read_text().partition("\nservices:\n")
    [command] = re.findall(r"^# +(docker network create .*)$", header, re.M)
    assert header.index("docker version -f") < header.index("docker network create")
    [mode] = re.findall(r"^ +(com\.docker\.network\.\S+): (\S+)$", rest, re.M)
    [subnet] = re.findall(r"^ +- subnet: \$\{MCP_INNER_NETWORK:-(\S+)\}$", rest, re.M)
    assert "--internal" in command and "=".join(mode) in command
    assert f"--subnet {subnet} " in command
    name = f"{START}-try"
    command = command.replace("mcp-try", name).replace(subnet, INNER_SUBNET)
    try:
        done = subprocess.run(["sh", "-c", command], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        assert docker("network", "ls", "-q", "--filter", f"name={name}") == ""
    finally:
        docker("network", "rm", name, check=False)


def test_both_start_without_any_right(project: Compose, tmp_path: Path) -> None:
    """Healthy means that the gate has opened 110, 465 and 993: without a capability."""
    add_gate(tmp_path)
    status, output = project("up", "-d", "--wait", "mailcow-mcp")
    assert status == 0, output
    wait_until(lambda: healthy(GATE))
    # What the README's step 7 shows about the running container
    [command] = re.findall(r"^docker inspect .*NetworkSettings.*$", README.read_text(), re.M)
    command = command.replace("docker compose", f"docker compose -p {START}")
    done = subprocess.run(["bash", "-c", command], cwd=tmp_path, capture_output=True, text=True)
    assert done.stdout.split() == [INNER], done.stderr
    gate = state(GATE)
    assert gate["HostConfig"]["CapDrop"] == ["ALL"] and not gate["HostConfig"]["CapAdd"]
    assert gate["Mounts"] == []
    label = f"label=com.docker.compose.project={START}"
    volumes = set(docker("volume", "ls", "-q", "--filter", label).split())
    assert volumes == {f"{START}_mailcow-mcp-data", f"{START}_mailcow-mcp-secret"}


def test_hook_replaces_both_without_waiting(
    project: Compose, tmp_path: Path, newer_image: str
) -> None:
    """The add-on holds an idle connection, like an IMAP session. If the gate ended first, it
    would wait 40 seconds for it."""
    add_gate(tmp_path)
    docker(
        *("run", "-d", "--init", "--name", f"{START}-other", "--network", NETWORK),
        *("--network-alias", "dovecot", SERVICE, "python3", "-c", SILENT),
    )
    assert project("up", "-d", "--wait", "mailcow-mcp")[0] == 0
    hold = "import socket,time;s=socket.create_connection(('mailcow-mcp-gate',993));time.sleep(600)"
    docker("exec", "-d", ADDON, "python3", "-c", hold)
    # Port 993 is 03E1, and 01 means connected: the way through the gate is open.
    connections = ("exec", f"{START}-other", "cat", "/proc/net/tcp")
    wait_until(lambda: re.search(r":03E1 \S+ 01 ", docker(*connections)))
    before = {name: state(name)["Image"] for name in (GATE, ADDON)}
    others = docker("ps", "-q", "--filter", f"name={START}-nginx").split()
    text = HOOK.read_text().replace(
        "$compose pull mailcow-mcp", f"docker tag {newer_image} {UNREACHABLE}"
    )
    assert "docker tag" in text
    (tmp_path / "post_update_hook.sh").write_text(text)
    started = time.monotonic()
    done = subprocess.run(["bash", "post_update_hook.sh"], cwd=tmp_path, capture_output=True)
    assert time.monotonic() - started < 30, done
    wait_until(lambda: healthy(ADDON) and healthy(GATE))
    after = {name: state(name)["Image"] for name in (GATE, ADDON)}
    assert len(set(after.values())) == 1 and set(after.values()) != set(before.values())
    assert docker("ps", "-q", "--filter", f"name={START}-nginx").split() == others


def test_switch_and_way_back(project: Compose, tmp_path: Path) -> None:
    """The commands of the README. The gate takes over the address, the volumes stay."""
    add(tmp_path, file=RELEASED)
    assert project("up", "-d", "--wait", "mailcow-mcp")[0] == 0
    docker("exec", ADDON, "sh", "-c", "echo mine > /data/mark")
    add_gate(tmp_path)
    assert project("rm", "-sf", "mailcow-mcp")[0] == 0
    assert project("up", "-d", "--wait", "mailcow-mcp")[0] == 0
    networks = state(GATE)["NetworkSettings"]["Networks"]
    assert networks[NETWORK]["IPAddress"] == FREE
    assert list(state(ADDON)["NetworkSettings"]["Networks"]) == [INNER]
    assert docker("exec", ADDON, "cat", "/data/mark") == "mine\n"
    assert project("rm", "-sf", "mailcow-mcp", "mailcow-mcp-gate")[0] == 0
    add(tmp_path, file=RELEASED)
    assert project("up", "-d", "--wait", "mailcow-mcp")[0] == 0
    assert state(ADDON)["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] == FREE
    assert docker("exec", ADDON, "cat", "/data/mark") == "mine\n"


# --- nginx. The routes themselves are tested with a real mailcow in test_deploy.py.

NGINX_CONF = r"""
events {}
http {
    server {
        listen 80;
        access_log /var/log/nginx/access.log;
        location / { return 200 "mailcow"; }
        include /etc/nginx/conf.d/site.*.custom;
        error_page 502 @awaitingupstream;
        location @awaitingupstream { return 502 "Preparing"; }
    }
    include /etc/nginx/conf.d/*.conf;
}
"""


@pytest.mark.parametrize("complete", [True, False])
def test_nginx_starts_without_the_container(complete: bool, container: str, tmp_path: Path) -> None:
    conf = DEPLOY / "data/conf/nginx"
    (tmp_path / "nginx.conf").write_text(NGINX_CONF)
    (tmp_path / "conf.d").mkdir()
    for file in ("site.mailcow-mcp.custom", "mailcow-mcp.conf")[: 2 if complete else 1]:
        (tmp_path / "conf.d" / file).write_text((conf / file).read_text())
    docker(
        *("run", "-d", "--name", container, "--network=none"),
        *("-v", f"{tmp_path}/nginx.conf:/etc/nginx/nginx.conf:ro"),
        *("-v", f"{tmp_path}/conf.d:/etc/nginx/conf.d:ro"),
        *("--entrypoint=nginx", NGINX, "-g", "daemon off;"),
    )

    def status(path: str) -> str:
        url = f"http://127.0.0.1{path}"
        output = docker("exec", container, "curl", "-sS", "-w", "%{http_code}", url, check=False)
        return output.strip()

    wait_until(lambda: status("/") == "mailcow200")
    for path in ("/mcp", "/mcp/token", "/mcp/authorize?a=b", "/mcp/signin?id=x"):
        answer = status(path)
        assert answer.endswith("503") and "Preparing" not in answer, path


# --- CrowdSec

USER, PROVIDER = "203.0.113.7", "198.51.100.9"


def event(name: str, second: int, **fields: Any) -> str:
    time = f"2026-12-24T10:{second // 60:02d}:{second % 60:02d}.123Z"
    return json.dumps({"event": name, **fields, "time": time}, separators=(",", ":"))


def failures(count: int, reason: str = "bad_credentials", ip: str | None = USER) -> list[str]:
    fields = {"ip": ip, "mailbox": "user@example.org", "reason": reason}
    return [event("signin_failed", second, **fields) for second in range(count)]


def request(second: int, line: str, status: int, address: str = PROVIDER) -> str:
    time = f"24/Dec/2026:10:{second // 60:02d}:{second % 60:02d} +0000"
    return f'{address} - - [{time}] "{line}" {status} 87 "-" "Example/1.0"'


# What must not hide behind the exemption for AI providers: request and status
SCANS = {
    "traversal": ("GET /.well-known/oauth-/../../{n}.php", 404),
    "traversal-2": ("GET /.well-known/oauth-protected-resource/../../{n}.php", 404),
    "encoded": ("GET /.well-known/oauth-protected-resource%2f..%2f..%2f{n}.php", 404),
    "slashes": ("GET /.well-known/oauth-protected-resource//{n}", 404),
    "suffix": ("GET /mcp/.well-known/{n}", 404),
    "issuer": ("GET /.well-known/openid-configuration/{n}", 404),
    "query-and-path": ("GET /{n}?/.well-known/openid-configuration", 404),
    "method-discovery": ("POST /.well-known/oauth-protected-resource", 404),
    "method-token": ("GET /mcp/token", 400),
    "status-discovery": ("GET /.well-known/oauth-protected-resource", 403),
    "status-mcp": ("GET /mcp", 404),
    "status-token": ("POST /mcp/token", 403),
    "sign-in": ("POST /mcp/signin", 403),
}


def test_crowdsec() -> None:
    discovery = [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
        "/.well-known/openid-configuration/mcp",
        "/mcp/.well-known/oauth-protected-resource",
        "/mcp/.well-known/oauth-authorization-server",
        "/mcp/.well-known/openid-configuration",
        "/.well-known/oauth-protected-resource?a=b",
    ]
    addresses = {f"192.0.2.{number}": name for number, name in enumerate(SCANS, 1)}
    scans = [
        request(n, f"{SCANS[name][0].format(n=n)} HTTP/2.0", SCANS[name][1], address)
        for address, name in addresses.items()
        for n in range(40)
    ]
    others = [
        event("signin_ok", 1, ip=USER, mailbox="user@example.org"),
        event("tool_call", 2, connection="x", mailbox="user@example.org", outcome="ok"),
        event("forwarding_inactive", 3, reason="not_trusted"),
        event("started", 4, version="0.2.0", max_permission="send"),
        event("stopped", 5),
        *[
            event("connection_created", n, connection="x", mailbox="user@example.org")
            for n in range(6, 46)
        ],
        *[event("connection_refreshed", n, connection="x") for n in range(6, 46)],
        *[event("client_document_refused", n, client="a.example") for n in range(6, 46)],
        *[event("storage_limit_reached", n, reason="signins") for n in range(6, 46)],
    ]
    provider = [
        *[event("token_rejected", n, ip=PROVIDER, reason="token_invalid") for n in range(40)],
        *[event("oauth_rejected", n, ip=PROVIDER, reason="refresh_unknown") for n in range(40)],
        *[event("request_rejected", n, ip=PROVIDER, reason="origin_refused") for n in range(40)],
    ]
    normal = [
        *[request(n, "POST /mcp HTTP/2.0", 401) for n in range(40)],
        *[request(n, "GET /mcp HTTP/2.0", 401) for n in range(40)],
        *[request(n, "POST /mcp/token HTTP/2.0", 400) for n in range(40, 80)],
        *[request(n, f"GET {discovery[n % 8]} HTTP/2.0", 404) for n in range(80, 120)],
    ]
    signin = [
        request(1, "GET /mcp/authorize HTTP/1.1", 302, USER),
        request(2, "POST /mcp/signin HTTP/1.1", 400, "2001:db8::7"),
    ]
    results = replay(
        {
            "ten.mailcow-mcp": failures(10),
            "eleven.mailcow-mcp": failures(11),
            "outage.mailcow-mcp": failures(40, "temporary") + failures(40, "main_password"),
            "unknown.mailcow-mcp": failures(40, ip=None),
            "others.mailcow-mcp": [*others, "mailcow-mcp: MAILCOW_HOSTNAME is not set"],
            "provider.mailcow-mcp": provider,
            "normal.nginx": normal,
            "signin.nginx": signin,
            "scan.nginx": [request(n, f"GET /{n}.php HTTP/1.1", 404, USER) for n in range(40)],
            "scans.nginx": scans,
        }
    )
    assert [error for result in results.values() for error in result.errors] == []
    alerts = {name.partition(".")[0]: result.alerts for name, result in results.items()}
    assert alerts.pop("eleven") == [("local/mailcow-mcp-bf", USER)]
    assert ("crowdsecurity/http-probing", USER) in alerts.pop("scan")  # others still work
    noticed = {addresses[address] for _, address in alerts.pop("scans")}
    assert SCANS.keys() - noticed == set()
    assert alerts == dict.fromkeys(alerts, [])

    first = failures(1)[0]
    found = results["ten.mailcow-mcp"].parsed[first]
    assert (found["log_type"], found["source_ip"]) == ("mailcow-mcp_signin_failed", USER)
    assert found["timestamp"].startswith("2026-12-24T10:00:00")
    assert set(results["others.mailcow-mcp"].parsed) == set(others)
    for name in ("others", "provider", "unknown"):
        assert all("source_ip" not in m for m in results[f"{name}.mailcow-mcp"].parsed.values())
    pages = results["signin.nginx"].parsed
    keys = ("source_ip", "http_verb", "http_path", "http_status")
    assert [tuple(pages[line][key] for key in keys) for line in signin] == [
        (USER, "GET", "/mcp/authorize", "302"),
        ("2001:db8::7", "POST", "/mcp/signin", "400"),
    ]


def test_crowdsec_without_our_files() -> None:
    """Why mailcow-mcp-ai-providers.yaml is needed: expired tokens get a provider banned."""
    lines = [request(n, "POST /mcp HTTP/2.0", 401) for n in range(40)]
    result = replay({"normal.nginx": lines}, ours=False)["normal.nginx"]
    assert result.alerts == [("LePresidente/http-generic-401-bf", PROVIDER)]
