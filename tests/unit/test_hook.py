"""post_update_hook.sh.example, with a stub instead of docker."""

import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).parents[2] / "deploy/post_update_hook.sh.example"
CONFIG = "compose config --services"
PULL, UP = "compose pull mailcow-mcp", "compose up -d --no-deps mailcow-mcp"
UP_BOTH = "compose up -d --no-deps mailcow-mcp-gate mailcow-mcp"
WITH_GATE = "nginx-mailcow mailcow-mcp-gate mailcow-mcp"
STUB = """#!/bin/sh
printf '%s: %s\\n' "$PWD" "$*" >>"$CALLS"
case "$*" in
    "compose version") exit ${NO_PLUGIN:-0} ;;
    "compose ps -q mailcow-mcp") echo $RUNNING ;;
    "compose config --services") printf '%s\\n' $SERVICES; exit ${CONFIG_FAILS:-0} ;;
    *pull*) exit ${PULL_FAILS:-0} ;;
    *up*) exit ${UP_FAILS:-0} ;;
esac
"""


def run(
    directory: Path, script: str = "", **env: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the hook like update.sh does and return its calls of docker."""
    mailcow = directory / "mail cow"
    mailcow.mkdir()
    (mailcow / "post_update_hook.sh").write_text(script or HOOK.read_text())
    tools = directory / "bin"
    tools.mkdir()
    for name in ("docker", "docker-compose"):
        text = STUB if name == "docker" else '#!/bin/sh\nexec docker compose "$@"\n'
        (tools / name).write_text(text)
        (tools / name).chmod(0o755)
    calls = directory / "calls"
    calls.touch()
    done = subprocess.run(
        ["bash", str(mailcow / "post_update_hook.sh")],
        env={"PATH": f"{tools}:/usr/bin:/bin", "CALLS": str(calls), "RUNNING": "abc"}
        | {"SERVICES": "nginx-mailcow mailcow-mcp"}
        | env,
        cwd="/",
        capture_output=True,
        text=True,
        timeout=60,
    )
    lines = calls.read_text().splitlines()
    assert all(line.startswith(f"{mailcow}: ") for line in lines)
    return done, [line.partition(": ")[2] for line in lines]


def test_updates_only_our_service(tmp_path: Path) -> None:
    done, calls = run(tmp_path)
    assert calls == ["compose version", "compose ps -q mailcow-mcp", CONFIG, PULL, UP]
    assert (done.returncode, done.stderr) == (0, "")


def test_updates_the_gate_too(tmp_path: Path) -> None:
    done, calls = run(tmp_path, SERVICES=WITH_GATE)
    assert calls == ["compose version", "compose ps -q mailcow-mcp", CONFIG, PULL, UP_BOTH]
    assert (done.returncode, done.stderr) == (0, "")


@pytest.mark.parametrize(
    "env",
    [
        {"SERVICES": WITH_GATE, "CONFIG_FAILS": "1"},
        {"SERVICES": "nginx-mailcow my-mailcow-mcp-gate mailcow-mcp"},
    ],
)
def test_without_a_known_gate_only_our_service(env: dict[str, str], tmp_path: Path) -> None:
    done, calls = run(tmp_path, **env)
    assert calls[-2:] == [PULL, UP] and done.returncode == 0


@pytest.mark.parametrize(("failure", "last"), [("PULL_FAILS", PULL), ("UP_FAILS", UP)])
def test_failures_do_not_fail_the_update(failure: str, last: str, tmp_path: Path) -> None:
    done, calls = run(tmp_path, **{failure: "1"})
    assert calls[-1] == last and done.returncode == 0
    assert "mailcow itself is not affected" in done.stderr


def test_stopped_service_stays_stopped(tmp_path: Path) -> None:
    done, calls = run(tmp_path, RUNNING="")
    assert calls[-1] == "compose ps -q mailcow-mcp" and done.returncode == 0


def test_standalone_compose(tmp_path: Path) -> None:
    done, calls = run(tmp_path, NO_PLUGIN="1")
    assert calls[-2:] == [PULL, UP] and done.returncode == 0


def test_time_limit(tmp_path: Path) -> None:
    text = HOOK.read_text()
    slow = text.replace("timeout -k 10 300 $compose pull mailcow-mcp", "timeout -k 1 0.5 sleep 30")
    assert slow != text
    done, calls = run(tmp_path, slow)
    assert UP not in calls and done.returncode == 0


def test_added_to_a_strict_hook(tmp_path: Path) -> None:
    text = "#!/usr/bin/env bash\nset -euo pipefail\n" + HOOK.read_text() + "echo the rest\n"
    done, _ = run(tmp_path, text, PULL_FAILS="1")
    assert done.returncode == 0 and done.stdout.endswith("the rest\n")
