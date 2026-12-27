"""The commands of the README's Quickstart, with a stand-in for docker, in bash and zsh."""

import os
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
OVERRIDE, SERVICES = "docker-compose.override.yml", "docker-compose.mailcow-mcp.yml"
DOVECOT = "data/conf/dovecot/extra.conf"
NGINX = {"data/conf/nginx/site.mailcow-mcp.custom", "data/conf/nginx/mailcow-mcp.conf"}
URL = "https://github.com/JoeRu/mailcow-mcp"

# Writes down what it is asked, and fails if that contains $FAIL.
STAND_IN = """#!/bin/sh
asked="$(basename "$0") $*"
echo "$asked" >> "$ASKED"
[ -z "$FAIL" ] || case "$asked" in *"$FAIL"*) exit 1;; esac
"""
DOCKER = (
    'if [ "$1" = version ]; then echo "$DOCKER_VERSION"; fi\n'
    'case "$*" in *doveconf*) grep ^login_trusted data/conf/dovecot/extra.conf;; esac\nexit 0\n'
)

type Run = Callable[..., str]


def git(directory: Path, *arguments: str) -> None:
    """Without the settings of whoever runs the tests, such as signed tags."""
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.org")
    environment = os.environ | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(
        ["git", "-C", str(directory), *identity, *arguments], check=True, env=environment
    )


def contents(mailcow: Path) -> dict[str, str]:
    return {
        str(each.relative_to(mailcow)): each.read_text()
        for each in mailcow.rglob("*")
        if each.is_file()
    }


@pytest.fixture
def mailcow(tmp_path: Path) -> Path:
    """A mailcow directory and a repository to clone, with this version and an old one."""
    for name in ("dovecot", "nginx"):
        (tmp_path / "mailcow/data/conf" / name).mkdir(parents=True)
    (tmp_path / "mailcow/mailcow.conf").write_text(
        "COMPOSE_PROJECT_NAME=x\nIPV4_NETWORK=172.22.1\n"
    )
    source = tmp_path / "source"
    shutil.copytree(REPO / "deploy", source / "deploy")
    tag = re.findall(r"--branch (v\S+)", (REPO / "README.md").read_text())[0]
    git(tmp_path, "init", "-q", str(source))
    git(source, "add", ".")
    git(source, "commit", "-qm", "old")
    git(source, "tag", "v0.0.1")
    git(source, "commit", "-qm", "new", "--allow-empty")
    git(source, "tag", tag)
    return tmp_path / "mailcow"


@pytest.fixture(params=["bash", "zsh"])
def run(request: pytest.FixtureRequest, mailcow: Path, tmp_path: Path) -> Run:
    shell = shutil.which(request.param)
    if shell is None:
        pytest.skip(f"{request.param} is not installed")
    chapter = (REPO / "README.md").read_text().split("\n## ")[2]
    assert chapter.startswith("Quickstart\n")
    blocks = re.findall(r"```bash\n(.*?)```", chapter, re.DOTALL)
    assert len(blocks) == 2
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("docker", "git", "cp"):
        rest = DOCKER if name == "docker" else f'exec {shutil.which(name)} "$@"\n'
        (programs / name).write_text(STAND_IN + rest)
        (programs / name).chmod(0o755)

    def run(step: int, fail: str = "", version: str = "29.1.0") -> str:
        script = blocks[step - 1]
        script = script.replace("/opt/mailcow-dockerized", str(mailcow))
        script = script.replace("/opt/mailcow-mcp", str(tmp_path / "clone"))
        assert "/opt" not in script
        environment = {
            "PATH": f"{programs}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "ASKED": str(tmp_path / "asked"),
            "FAIL": fail,
            "DOCKER_VERSION": version,
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{tmp_path / 'source'}.insteadOf",
            "GIT_CONFIG_VALUE_0": URL,
        }
        done = subprocess.run(
            [shell, "-c", script], env=environment, cwd=tmp_path, capture_output=True, text=True
        )
        # One of both, and what the shell returns fits to it.
        assert ("STOP: " in done.stdout) is (done.returncode != 0), done.stdout + done.stderr
        assert ("OK, go on" in done.stdout) is (done.returncode == 0), done.stdout + done.stderr
        return done.stdout

    return run


def test_both_steps(run: Run, mailcow: Path, tmp_path: Path) -> None:
    before = contents(mailcow)
    assert "OK, go on with step 2" in run(1)
    assert "OK, go on with step 3" in run(2)
    names = (OVERRIDE, SERVICES, DOVECOT, *NGINX)
    new = {name: (REPO / "deploy" / name).read_text() for name in names}
    assert contents(mailcow) == before | new
    asked = (tmp_path / "asked").read_text()
    assert "doveadm reload" in asked and "nginx -s reload" in asked
    # A second time, nothing is changed.
    assert f"{OVERRIDE} exists already" in run(1)
    assert f"{DOVECOT} exists already" in run(2)
    assert contents(mailcow) == before | new


@pytest.mark.parametrize(
    ("line", "own"),
    [
        ("", ""),
        ("MCP_INNER_NETWORK=", ""),
        ("MCP_INNER_NETWORK=10.9.8.0/28", "10.9.8.0/28"),
        ('MCP_INNER_NETWORK="10.9.8.0/28"', "10.9.8.0/28"),
        ("MCP_INNER_NETWORK='10.9.8.0/28' # mine", "10.9.8.0/28"),
        ("MCP_INNER_NETWORK=10.9.8.0/28  # not 10.9.7.0/28", "10.9.8.0/28"),
        ("MCP_INNER_NETWORK=10.9.7.0/28\nMCP_INNER_NETWORK=10.9.8.0/28", "10.9.8.0/28"),
    ],
)
def test_network_is_tried_with_its_subnet(
    run: Run, mailcow: Path, tmp_path: Path, line: str, own: str
) -> None:
    """The one that Compose reads from mailcow.conf."""
    text = (REPO / "deploy" / SERVICES).read_text()
    [default] = re.findall(r"\$\{MCP_INNER_NETWORK:-(\S+)\}", text)
    with (mailcow / "mailcow.conf").open("a") as conf:
        conf.write(f"{line}\n")
    run(1)
    assert f"--subnet {own or default} " in (tmp_path / "asked").read_text()


@pytest.mark.parametrize(
    ("version", "enough"),
    [("26.1.4", False), ("27.5.1", False), ("28.0.0", True), ("29.10.2", True), ("", False)],
)
def test_version_of_docker(
    run: Run, mailcow: Path, tmp_path: Path, version: str, enough: bool
) -> None:
    """Before anything is changed. Older versions may create the network, but not isolated."""
    before = contents(mailcow)
    said = run(1, version=version)
    asked = (tmp_path / "asked").read_text()
    if enough:
        assert "OK, go on with step 2" in said
    else:
        assert "STOP: Docker is older than 28" in said
        assert contents(mailcow) == before
        assert re.findall("^docker (\\S+)", asked, re.M) == ["version"]


def test_clone_that_exists(run: Run, mailcow: Path, tmp_path: Path) -> None:
    before = contents(mailcow)
    clone = tmp_path / "clone"
    clone.mkdir()
    assert "files of the add-on are missing" in run(1)
    git(tmp_path, "clone", "-q", "--branch", "v0.0.1", str(tmp_path / "source"), str(clone))
    assert "is not at v" in run(1)
    assert contents(mailcow) == before
    assert not (tmp_path / "asked").read_text().count("docker")
    git(
        clone, "checkout", "-q", re.findall(r"checkout (v\S+)", (REPO / "README.md").read_text())[0]
    )
    assert "OK, go on with step 2" in run(1)


@pytest.mark.parametrize("link", [False, True])
@pytest.mark.parametrize("name", [OVERRIDE, SERVICES, DOVECOT, *sorted(NGINX)])
def test_files_of_the_user(run: Run, mailcow: Path, tmp_path: Path, name: str, link: bool) -> None:
    """Also a symbolic link to a file that does not exist."""
    file = mailcow / name

    def put() -> None:
        if link:
            file.symlink_to("missing")
        else:
            file.write_text("mine")

    def is_there() -> bool:
        return file.is_symlink() if link else file.read_text() == "mine"

    put()
    before = contents(mailcow)
    assert f"{name} exists already" in run(1)
    assert is_there() and contents(mailcow) == before
    assert "docker" not in (tmp_path / "asked").read_text()
    if name in (OVERRIDE, SERVICES):
        assert "do step 1 first" in run(2)
    else:
        file.unlink()
        run(1)
        put()
        before = contents(mailcow)
        assert f"{name} exists already" in run(2)
    assert is_there() and contents(mailcow) == before


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        ("git clone", "files of the add-on are missing"),
        ("tag --points-at", "is not at v"),
        ("docker version", "older than 28"),
        ("docker pull", "no image"),
        ("hasattr(", "older than 0.4.1"),  # "(" so that tmp_path does not match
        ("docker network create", "MCP_INNER_NETWORK"),
        ("reach mcp-try-listen", "cannot reach each other"),
        ("172.22.1.211", "is not free"),
        ("override.yml .", "removed again"),
        ("compose up", "removed again"),
        ("docker compose", "removed again"),  # also what removes the container
    ],
)
def test_step_1_fails(run: Run, mailcow: Path, tmp_path: Path, fail: str, message: str) -> None:
    before = contents(mailcow)
    assert message in run(1, fail)
    assert contents(mailcow) == before  # so both files are gone
    asked = (tmp_path / "asked").read_text()
    if "compose up" in asked:
        assert "compose rm -sf mailcow-mcp mailcow-mcp-gate\n" in asked
        assert "docker network rm x_mailcow-mcp-inner\n" in asked
    elif fail == "docker network create":
        # the image is pulled and the capability probe runs before the network is created,
        # but the reach test (listener + connector) never starts, and nothing is installed.
        assert "reach-listen" not in asked
        assert "compose up" not in asked
    assert "OK, go on with step 2" in run(1)


@pytest.mark.parametrize(
    ("fail", "message", "left"),
    [
        ("extra.conf data", "Dovecot does not accept", set()),  # cp
        ("doveconf", "Dovecot does not accept", set()),
        ("doveadm reload", "step 5 of the full installation", {DOVECOT}),
        ("mailcow-mcp.conf data", "step 6 of the full installation", {DOVECOT}),  # cp
        ("nginx -t", "The service and extra.conf remain", {DOVECOT}),
        ("nginx -s reload", "step 6 of the full installation", {DOVECOT, *NGINX}),
    ],
)
def test_step_2_fails(run: Run, mailcow: Path, fail: str, message: str, left: set[str]) -> None:
    run(1)
    before = contents(mailcow)
    assert message in run(2, fail)
    after = contents(mailcow)
    assert set(after) - set(before) == left
    assert before.items() <= after.items()
