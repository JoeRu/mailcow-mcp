"""The documentation: commands with a stand-in for docker, links, and no names of real servers."""

import json
import os
import re
import shutil
import subprocess
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).parents[2]
PAGES = [REPO / "README.md", *sorted((REPO / "docs").glob("*.md"))]
OVERRIDE, SERVICES = "docker-compose.override.yml", "docker-compose.mailcow-mcp.yml"


def shell(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        pytest.skip(f"{name} is not installed")
    return found


def stand_in(directory: Path, script: str) -> dict[str, str]:
    """Return an environment in which this script is docker."""
    programs = directory / "bin"
    programs.mkdir()
    (programs / "docker").write_text("#!/bin/bash\n" + script)
    (programs / "docker").chmod(0o755)
    return {"PATH": f"{programs}:{os.environ['PATH']}", "HOME": str(directory)}


# --- add_service in the pilot

# Compose looks for an included file next to the file that names it.
COMPOSE = f"""
[ "$1 $2 $4 $6 $7" = "compose -f -f config --services" ] || exit 1
echo nginx-mailcow
[ -z "$REFUSES" ] || exit 1
file=$(dirname "$5")/{SERVICES}
if grep -qxF "  - {SERVICES}" "$5"; then sed -n 's/^    \\(mailcow-mcp.*\\):$/\\1/p' "$file"; fi
"""
CROWDSEC = """services:
    crowdsec:
      image: crowdsecurity/crowdsec:latest
      volumes:
        - crowdsec-db:/var/lib/crowdsec/data

volumes:
    crowdsec-db:
"""


class Pilot:
    def __init__(self, directory: Path) -> None:
        self.mailcow = directory / "mailcow"
        self.mailcow.mkdir()
        (self.mailcow / "mailcow.conf").write_text("COMPOSE_PROJECT_NAME=x\n")
        self._env = stand_in(directory, COMPOSE)
        self._home = directory / "pilot"
        page = (REPO / "docs/pilot.md").read_text()
        [block] = [b for b in re.findall(r"```bash\n(.*?)```", page, re.DOTALL) if "<<'EOF'" in b]
        self._create = block.replace("/root/mailcow-mcp-pilot", str(self._home)).replace(
            "/opt/mailcow-mcp", str(REPO)
        )
        assert "/root" not in self._create and "/opt" not in self._create

    def run(self, command: str, **env: str) -> str:
        done = subprocess.run(
            [shell("bash"), "-c", command],
            cwd=self.mailcow,
            env=self._env | env,
            capture_output=True,
            text=True,
        )
        return done.stdout + done.stderr

    def start(self) -> None:
        self.run(self._create)
        assert "backup is good" in self("backup")

    def __call__(self, command: str, **env: str) -> str:
        return self.run(f". {self._home}/env.sh && {command}", **env)

    def files(self) -> dict[str, str]:
        return {each.name: each.read_text() for each in self.mailcow.iterdir()}


@pytest.fixture
def pilot(tmp_path: Path) -> Pilot:
    return Pilot(tmp_path)


@pytest.mark.parametrize("existing", [None, CROWDSEC, CROWDSEC.rstrip()])
def test_pilot_adds_the_service(pilot: Pilot, existing: str | None) -> None:
    if existing:
        (pilot.mailcow / OVERRIDE).write_text(existing)
        (pilot.mailcow / OVERRIDE).chmod(0o640)
    before = pilot.files()
    pilot.start()
    assert pilot("add_service") == "service added\n"
    after = pilot.files()
    assert after.keys() == before.keys() | {OVERRIDE, SERVICES}
    assert after[OVERRIDE] == f"include:\n  - {SERVICES}\n\n{existing or ''}"
    assert not existing or (pilot.mailcow / OVERRIDE).stat().st_mode & 0o777 == 0o640
    [image] = re.findall(r"^IMAGE=(\S+)$", (REPO / "docs/pilot.md").read_text(), re.M)
    assert re.findall(r"^ +image: &image (\S+)$", after[SERVICES], re.M) == [image]
    assert pilot("add_service") == "the service is there already\n"
    assert pilot.files() == after
    # Part 4 brings back what was there.
    pilot(f"restore {OVERRIDE}; restore {SERVICES}")
    assert pilot.files() == before


@pytest.mark.parametrize(
    "existing",
    [
        f"include:\n  - other.yml\n{CROWDSEC}",
        CROWDSEC.replace("services:\n", "services:\n    mailcow-mcp:\n      image: x\n"),
    ],
    ids=["include", "service"],
)
def test_pilot_leaves_an_unknown_file_alone(pilot: Pilot, existing: str) -> None:
    pilot.start()
    (pilot.mailcow / OVERRIDE).write_text(existing)
    before = pilot.files()
    assert f"STOP: {OVERRIDE} looks different" in pilot("add_service")
    assert pilot.files() == before


@pytest.mark.parametrize("existing", [None, CROWDSEC])
def test_pilot_changes_nothing_if_compose_refuses(pilot: Pilot, existing: str | None) -> None:
    if existing:
        (pilot.mailcow / OVERRIDE).write_text(existing)
    before = pilot.files()
    pilot.start()
    assert "Nothing was changed" in pilot("add_service", REFUSES="1")
    assert pilot.files() == before


def test_pilot_goes_on_after_an_interruption(pilot: Pilot) -> None:
    """Our file is there, but nothing names it, and the one for the comparison was left."""
    pilot.start()
    before = pilot.files()
    (pilot.mailcow / SERVICES).write_text("half")
    (pilot.mailcow / "docker-compose.override.new.yml").write_text("half")
    assert pilot("add_service") == "service added\n"
    assert pilot.files().keys() == before.keys() | {OVERRIDE, SERVICES}
    assert "mailcow-mcp-gate:" in pilot.files()[SERVICES]


def test_pilot_keeps_our_file_if_it_was_there_before(pilot: Pilot) -> None:
    (pilot.mailcow / SERVICES).write_text("mine")
    before = pilot.files()
    pilot.start()
    assert "STOP" in pilot("add_service", REFUSES="1")
    assert pilot.files() == before


def test_pilot_says_if_it_cannot_write(pilot: Pilot) -> None:
    pilot.start()
    fail = 'cp() { case "$2" in docker-compose.override.yml) return 1;; esac; command cp "$@"; }'
    said = pilot(f"{fail}; add_service")
    assert "STOP: cannot write" in said and "service added" not in said
    pilot(f"restore {OVERRIDE}; restore {SERVICES}")
    assert not (pilot.mailcow / SERVICES).exists()


# --- the check of Docker's version, before the network is tried

DOCKER = """
echo "$*" >>"$ASKED"
if [ "$1" = version ]; then echo "$DOCKER_VERSION"; [ -n "$DOCKER_VERSION" ]; fi
"""


@pytest.mark.parametrize("page", ["README.md", "docs/pilot.md"])
@pytest.mark.parametrize(
    ("version", "enough"),
    [("26.1.4", False), ("27.5.1", False), ("28.0.0", True), ("29.10.2", True), ("", False)],
)
def test_check_of_the_network(tmp_path: Path, page: str, version: str, enough: bool) -> None:
    text = (REPO / page).read_text()
    [block] = re.findall(r"^if \[ \"\$\(docker version.*?^else .*?; fi$", text, re.M | re.S)
    env = stand_in(tmp_path, DOCKER) | {
        "DOCKER_VERSION": version,
        "ASKED": str(tmp_path / "asked"),
        "INNER": "10.9.8.0/28",
    }
    done = subprocess.run([shell("bash"), "-c", block], env=env, capture_output=True, text=True)
    asked = (tmp_path / "asked").read_text()
    assert done.stderr == ""
    if enough:
        assert done.stdout.endswith("network works\n") and "--subnet 10.9.8.0/28 " in asked
    else:
        assert done.stdout.startswith("STOP: Docker is older than 28")
        assert "network" not in asked


# --- the way back from the gate

OLD = """# With Docker 28 or later, use docker-compose.mailcow-mcp.yml instead
services:
    mailcow-mcp:
      image: x
"""
NEW = f"include:\n  - {SERVICES}\n"
BACK = """
echo "$*" >>"$ASKED"
[ -z "$FAIL" ] || case "$*" in *"$FAIL"*) echo "message of docker" >&2; exit 1;; esac
"""


class Back:
    def __init__(self, directory: Path) -> None:
        self.mailcow, self.backup = directory / "mailcow", directory / "backup"
        for each in (self.mailcow, self.backup):
            each.mkdir()
        (self.mailcow / "mailcow.conf").write_text("COMPOSE_PROJECT_NAME=x\n")
        (self.mailcow / OVERRIDE).write_text(NEW)
        (self.mailcow / SERVICES).write_text("ours")
        chapter = (REPO / "README.md").read_text().partition("\n### The way back\n")[2]
        blocks = re.findall(r"^```bash\n(.*?)^```", chapter.partition("\n## ")[0], re.M | re.S)
        self._find, self._block = blocks
        self._asked = directory / "asked"
        self._env = stand_in(directory, BACK) | {"ASKED": str(self._asked)}

    def run(self, backup: str | None = None, fail: str = "") -> tuple[int, str]:
        """In a new shell. Returns its exit code and what it says."""
        env = self._env | {"FAIL": fail} | ({} if backup is None else {"BACKUP": backup})
        command = [shell("bash"), "-c", self._block]
        done = subprocess.run(command, cwd=self.mailcow, env=env, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def asked(self) -> list[str]:
        return self._asked.read_text().splitlines() if self._asked.exists() else []

    def find(self, directory: Path) -> str:
        command = self._find.splitlines()[0].replace("/root/mailcow-mcp-backup-", f"{directory}/")
        done = subprocess.run([shell("bash"), "-c", command], capture_output=True, text=True)
        return done.stdout


@pytest.fixture
def back(tmp_path: Path) -> Back:
    return Back(tmp_path)


def test_way_back(back: Back) -> None:
    (back.backup / OVERRIDE).write_text(OLD)
    code, said = back.run(str(back.backup))
    assert code == 0 and "the old add-on is back" in said
    assert (back.mailcow / OVERRIDE).read_text() == OLD
    assert not (back.mailcow / SERVICES).exists()
    assert back.asked() == [
        "compose rm -sf mailcow-mcp mailcow-mcp-gate",
        "compose config -q",
        "compose up -d mailcow-mcp",
        "network rm x_mailcow-mcp-inner",
    ]


@pytest.mark.parametrize(
    "backup",
    [None, "", "/does-not-exist", NEW, OLD + NEW, "services:\n    crowdsec:\n      image: x\n"],
    ids=["not set", "empty", "missing", "made after the switch", "both", "never had the old one"],
)
def test_way_back_with_the_wrong_backup(back: Back, backup: str | None) -> None:
    """The included file must stay. Without it, all of mailcow would not start."""
    if backup and "\n" in backup:
        (back.backup / OVERRIDE).write_text(backup)
        backup = str(back.backup)
    code, said = back.run(backup)
    assert code != 0 and "STOP: " in said and "Nothing was changed" in said
    assert back.asked() == []
    assert (back.mailcow / OVERRIDE).read_text() == NEW and (back.mailcow / SERVICES).exists()


@pytest.mark.parametrize("fail", ["compose rm", "config -q", "up -d"])
def test_way_back_shows_a_failure(back: Back, fail: str) -> None:
    (back.backup / OVERRIDE).write_text(OLD)
    code, said = back.run(str(back.backup), fail)
    assert code != 0 and "STOP: " in said and "message of docker" in said
    assert (fail == "compose rm") is (back.mailcow / SERVICES).exists()
    assert fail != "config -q" or not any(" up " in each for each in back.asked())


def test_backups_from_before_the_switch_are_found(back: Back, tmp_path: Path) -> None:
    for name, text in (("1", OLD), ("2", OLD), ("3", NEW)):
        (tmp_path / "all" / name).mkdir(parents=True)
        (tmp_path / "all" / name / OVERRIDE).write_text(text)
    found = back.find(tmp_path / "all").splitlines()
    assert found == [str(tmp_path / "all" / name / OVERRIDE) for name in ("1", "2")]


# --- the first block of logs.md

MAIN = {"mailcow-network": {"ipv4_address": "172.22.1.211", "aliases": ["mailcow-mcp"]}}
KINDS: dict[str, dict[str, Any]] = {
    "gate": {
        "mailcow-mcp-gate": {"networks": MAIN | {"mailcow-mcp-inner": None}},
        "mailcow-mcp": {"networks": {"mailcow-mcp-inner": {"aliases": ["mailcow-mcp-app"]}}},
    },
    "alone": {"mailcow-mcp": {"networks": MAIN}},
    "removed": {},
}
POSTFIX = "Dec 27 10:00:00 0123456789ab"
SENT = {
    "gate": f"{POSTFIX} postfix/smtps-haproxy/smtpd[7]: A1: client=unknown[10.222.211.3], sasl_",
    "alone": f"{POSTFIX} postfix/smtps/smtpd[7]: A1: client=unknown[172.22.1.211], sasl_",
}
OTHER = f"{POSTFIX} postfix/smtps/smtpd[7]: A2: client=unknown[172.22.1.210], sasl_"
LOGS = """
case "$*" in
  "compose config --services") jq -r 'keys[]' <<<"$SERVICES" ;;
  "compose config --format json") echo "{\\"services\\":$SERVICES}" ;;
  "compose ps -aq "*) shift 3; echo "id-of-$1" ;;
  "inspect "*) case "${!#}" in "id-of-$HAS_IPV6") echo fd00::7 ;; *) echo ;; esac ;;
  "compose logs "*) echo '{"event":"of '"${!#}"'"}'; echo "no JSON" ;;
  *) exit 1 ;;
esac
"""


@pytest.mark.parametrize("name", ["bash", "zsh"])
@pytest.mark.parametrize("kind", list(KINDS))
def test_first_block_of_the_logs(tmp_path: Path, name: str, kind: str) -> None:
    env = stand_in(tmp_path, LOGS) | {
        "SERVICES": json.dumps(KINDS[kind]),
        "HAS_IPV6": "mailcow-mcp-gate" if kind == "gate" else "mailcow-mcp",
    }
    block = re.findall(r"```bash\n(.*?)```", (REPO / "docs/logs.md").read_text(), re.DOTALL)[0]

    def run(command: str, given: str = "") -> str:
        done = subprocess.run(
            [shell(name), "-c", f"{block}\n{command}"],
            input=given,
            env=env,
            capture_output=True,
            text=True,
        )
        return done.stdout.partition("\n")[2] if command else done.stdout

    if kind == "removed":
        assert run("").startswith("IPv4: STOP, not found")
        return
    assert run("") == "IPv4: 172.22.1.211   IPv6: fd00::7\n"
    assert run("mcplog 2h") == '{"event":"of mailcow-mcp"}\n'
    if kind == "gate":
        assert run("gatelog") == '{"event":"of mailcow-mcp-gate"}\n'
    # Always the address, because whoever is in the gate can send without the special port.
    direct = SENT["alone"]
    lines = [SENT[kind], direct, OTHER, "user=<a>, rip=172.22.1.211, x", "rip=fd00::7, x", "rip=1"]
    found = run("fromaddon", "\n".join(lines) + "\n").splitlines()
    assert found == [SENT[kind], direct, *lines[3:5]]
    if kind == "alone":
        assert run("fromaddon", SENT["gate"] + "\n") == ""  # of another proxy


# --- the count of searches for contacts in logs.md

SEARCHES = """
[ "$*" = "compose logs --no-log-prefix --since 24h mailcow-mcp" ] || exit 1
cat "$LOG"
"""


@pytest.mark.parametrize("name", ["bash", "zsh"])
def test_searches_for_contacts_are_counted(tmp_path: Path, name: str) -> None:
    shell("jq")
    blocks = re.findall(r"```bash\n(.*?)```", (REPO / "docs/logs.md").read_text(), re.DOTALL)
    [block] = [each for each in blocks if "find_contacts" in each]

    def call(tool: str, connection: str, mailbox: str) -> str:
        event = {"event": "tool_call", "connection": connection, "mailbox": mailbox, "tool": tool}
        return json.dumps(event)

    first, second = ("a1", "one@example.org"), ("b2", "two@example.org")
    # The busier connection is the second by name, and the lines of both alternate: so the
    # command needs both of its sorts.
    lines = [
        call("find_contacts", *second),
        call("find_contacts", *first),
        "no JSON",
        call("search_messages", *first),
        call("get_contact", *first),
        call("find_contacts", *second),
        call("find_contacts", *second),
        json.dumps({"event": "started", "tool": "find_contacts"}),
    ]
    (tmp_path / "log").write_text("\n".join(lines) + "\n")
    env = stand_in(tmp_path, SEARCHES) | {"LOG": str(tmp_path / "log")}
    done = subprocess.run([shell(name), "-c", block], env=env, capture_output=True, text=True)
    assert done.stderr == ""
    counted = [line.split() for line in done.stdout.splitlines()]
    assert counted == [["3", *second], ["1", *first]]


# --- links and names


def anchors(page: Path) -> set[str]:
    """As GitHub makes them from the headings."""
    text = re.sub(r"^```.*?^```", "", page.read_text(), flags=re.DOTALL | re.MULTILINE)
    found: list[str] = []
    for heading in re.findall(r"^#+ (.+)$", text, re.MULTILINE):
        slug = re.sub(r"[^\w\- ]", "", re.sub(r"\]\([^)]*\)", "", heading).lower())
        slug = slug.strip().replace(" ", "-")
        found.append(f"{slug}-{found.count(slug)}" if slug in found else slug)
    return set(found)


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links(page: Path) -> None:
    text = re.sub(r"^ *```.*?^ *```", "", page.read_text(), flags=re.DOTALL | re.MULTILINE)
    links = re.findall(r"\]\(([^)\s]+)\)", re.sub(r"`[^`\n]*`", "", text))
    for link in links:
        if re.match(r"https?:|mailto:", link):
            continue
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        assert target.exists(), link
        if anchor:
            assert anchor in anchors(target), link


# Everybody may know these. The names of the test mailcow end with "example".
KNOWN_HOSTS = {
    "github.com",
    "support.claude.com",
    "help.openai.com",
    "docs.mailcow.email",
}


@pytest.mark.parametrize(
    "page", [*PAGES, REPO / "CHANGELOG.md", REPO / "SECURITY.md"], ids=lambda page: page.name
)
def test_no_real_servers(page: Path) -> None:
    text = page.read_text()
    for number in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\w)", text):
        assert number == "9.9.9.9" or not IPv4Address(number).is_global, number  # Quad9
    hosts = re.findall(r"(?:https?://|[\w.+-]@)([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text, re.IGNORECASE)
    for host in {host.lower() for host in hosts}:
        example = re.search(r"(^|\.)example(\.(org|com|net))?$", host)
        assert example or host in KNOWN_HOSTS, host
