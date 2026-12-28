"""The two kinds of the add-on in the test mailcow (tests/mailcow/stack.sh), with the same image.

MCPTEST_KIND=gate     the files in deploy/, with a gate. This is the default
MCPTEST_KIND=0.3.0    the Compose file of 0.3.0, as in installations that only get a new image
"""

import fcntl
import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from pathlib import Path
from typing import Any

KIND = os.environ.get("MCPTEST_KIND") or "gate"
if KIND not in ("gate", "0.3.0"):
    raise ValueError(f"MCPTEST_KIND is {KIND!r}, but must be gate or 0.3.0")
WITH_GATE = KIND == "gate"

REPO = Path(__file__).parents[2]
STACK = Path(os.environ.get("MCPTEST_DIR") or "/var/tmp/mcptest")
CHECKOUT = STACK / "mailcow"
IMAGE = "mcptest/mailcow-mcp:deploy"
"""Not the one of test_packaging.py, which can run at the same time."""

ADDRESS = "10.249.77.211"
"""The one that nginx and Dovecot know: of the gate or, without one, of the add-on."""
ADDON, GATE = "mcptest-mailcow-mcp-1", "mcptest-mailcow-mcp-gate-1"
INNER = "mcptest_mailcow-mcp-inner"
INCLUDED = CHECKOUT / "docker-compose.mailcow-mcp.yml"
WRITTEN = (INCLUDED, CHECKOUT / "mcptest-addon.yml", CHECKOUT / "mcptest-overlay.yml")
"""What the kind with the gate adds to the checkout. The subnet of its network is in stack.sh."""


def run(*command: str, check: bool = True) -> str:
    done = subprocess.run(command, capture_output=True, text=True, timeout=600)
    assert not check or done.returncode == 0, done.stdout + done.stderr
    return done.stdout + done.stderr


def docker(*args: str, check: bool = True) -> str:
    return run("docker", *args, check=check)


def wait_until(condition: Callable[[], object], seconds: float = 30) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "it did not happen"
        time.sleep(0.2)


def inspect(container: str = ADDON) -> Any:
    [info] = json.loads(docker("inspect", container))
    return info


def is_healthy(container: str) -> bool:
    return bool(inspect(container)["State"].get("Health", {}).get("Status") == "healthy")


class Installed:
    """The add-on's Compose files in the test mailcow. Every call goes through compose_addon, which
    checks the result first. Only the image and the CA are different from what an admin has."""

    def __init__(
        self,
        directory: Path,
        kind: str = KIND,
        image: str = IMAGE,
        gate_image: str | None = None,
    ) -> None:
        """gate_image is for a gate of another version than the add-on."""
        self.kind = kind
        self.services = ["mailcow-mcp"]
        self.image = image
        self.gate_image = gate_image
        self._env: dict[str, str] = {}
        self._overlay = directory / "overlay.yml"
        if kind == "gate":
            self.services = ["mailcow-mcp-gate", "mailcow-mcp"]
            self._overlay = WRITTEN[2]

    def change(self, **env: str) -> None:
        """Settings for the add-on, as in mailcow.conf, instead of those from the last call. They
        count when the container is created."""
        self._env = env

    def _files(self) -> list[Path]:
        """Write what Compose reads. Return what it gets with -f."""
        image = {"image": self.image, "pull_policy": "never"}
        services: dict[str, Any] = {name: dict(image) for name in self.services}
        if self.gate_image and "mailcow-mcp-gate" in services:
            services["mailcow-mcp-gate"]["image"] = self.gate_image
        services["mailcow-mcp"] |= {
            "environment": {"MCP_TLS_CA_FILE": "/ca.pem"} | self._env,
            "volumes": [f"{STACK / 'ca.pem'}:/ca.pem:ro"],
        }
        self._overlay.write_text(json.dumps({"services": services}))
        if self.kind == "0.3.0":
            return [REPO / "tests/integration/compose-0.3.0.yml", self._overlay]
        INCLUDED.write_text((REPO / "deploy" / INCLUDED.name).read_text())
        # Both in the include: older versions of Compose refuse a change from outside.
        include = {"include": [{"path": [INCLUDED.name, self._overlay.name]}]}
        WRITTEN[1].write_text(json.dumps(include))
        return [WRITTEN[1]]

    def command(self, *args: str) -> list[str]:
        """Return the command that calls Compose with these files."""
        script = 'stack=$1; shift; . "$stack"; compose_addon "$@"'
        stack = REPO / "tests/mailcow/stack.sh"
        files = [part for path in self._files() for part in ("-f", str(path))]
        return ["bash", "-c", script, "bash", str(stack), self.kind, *files, "--", *args]

    def __call__(self, *args: str) -> str:
        return run(*self.command(*args))

    def start(self) -> None:
        self("up", "-d", "mailcow-mcp")
        for service in self.services:
            wait_until(lambda name=f"mcptest-{service}-1": is_healthy(name), 60)

    def remove(self) -> None:
        """Remove the containers, their network and the files, but not the volumes."""
        self("rm", "-sfv", *self.services)
        if self.kind == "gate":
            docker("network", "rm", INNER)
            for path in WRITTEN:
                path.unlink()


visible: Callable[[], AbstractContextManager[None]] = nullcontext
"""Lets a message through that pytest would keep until the end. See conftest.py."""


@contextmanager
def lock(shared: bool = False) -> Iterator[None]:
    """Use the test mailcow alone, or together with others who do not change it either."""
    kind = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    with (STACK / "lock").open("a") as file:
        try:
            fcntl.flock(file, kind | fcntl.LOCK_NB)
        except BlockingIOError:
            with visible():
                print("\nwaiting for other tests in the test mailcow", flush=True)
            fcntl.flock(file, kind)
        # "stack.sh down" may have had it, and "up" makes a new one.
        assert os.path.samestat(os.fstat(file.fileno()), (STACK / "lock").stat())
        yield


def seen_by_postfix() -> str:
    """Return a regular expression for the add-on's address in Postfix's log. The gate passes on
    the one from the inner network."""
    return r"10\.249\.87\.\d+" if WITH_GATE else re.escape(ADDRESS)


def mail_address() -> str:
    """Return the address that the add-on's IMAP connections go to: the gate or Dovecot."""
    if WITH_GATE:
        return str(inspect(GATE)["NetworkSettings"]["Networks"][INNER]["IPAddress"])
    return "10.249.77.250"
