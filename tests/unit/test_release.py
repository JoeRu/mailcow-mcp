"""tests/integration/release.sh, with stand-ins for all of its parts, and the lock that they use."""

import fcntl
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

INTEGRATION = Path(__file__).parents[1] / "integration"
# Instead of uv and run.sh. Writes down how it was called, then may wait. Like pytest, it still
# cleans up after a SIGINT.
PART = """#!/bin/bash
[ "$1" != sync ] || exit 0
settings="kind=$MCPTEST_KIND forwarding=$MCPTEST_FORWARDING more=$PYTEST_ADDOPTS"
echo "${0##*/} $settings $*" >>"$LOG/calls"
[ -n "$SLOW" ] && [[ "$*$MCPTEST_FORWARDING" == *$SLOW* ]] || exit 0
echo $$ >>"$LOG/pids"
trap 'kill $child; sleep 0.5; echo $$ >>"$LOG/cleaned"; exit 1' INT
[ -z "$STUBBORN" ] || [[ "$*" != *$STUBBORN* ]] || trap '' INT
sleep 60 & child=$!
echo $child >>"$LOG/pids"
wait
"""
# Instead of docker. The image is there, can be pulled, cannot be pulled, or the pull hangs.
DOCKER = """#!/bin/bash
echo "$*" >>"$LOG/docker"
case "$1 ${REGISTRY:-there}" in
  "image there") ;;
  "pull works") echo pulled ;;
  "pull hangs") exec sleep 60 ;;
  *) echo "no such image" >&2; exit 1 ;;
esac
"""
type Start = Callable[..., subprocess.Popen[str]]


@pytest.fixture
def release(tmp_path: Path) -> Iterator[Start]:
    """Start a copy of the scripts."""
    for name in ("tests/integration", "tests/mailcow", "tests/unit", "bin", "logs"):
        (tmp_path / name).mkdir(parents=True)
    script = tmp_path / "tests/integration/release.sh"
    for name in (script.name, "released_image.sh"):
        shutil.copy(INTEGRATION / name, script.parent)
    stand_ins = {"bin/uv": PART, "tests/integration/run.sh": PART, "bin/docker": DOCKER}
    stand_ins["tests/mailcow/stack.sh"] = PART
    for file, text in stand_ins.items():
        (tmp_path / file).write_text(text)
        (tmp_path / file).chmod(0o755)
    for n in range(5):
        (tmp_path / f"tests/unit/test_{n}.py").touch()
    started = []

    def start(slow: str = "", ignore: bool = False, **env: str) -> subprocess.Popen[str]:
        path = f"{tmp_path}/bin:{os.environ['PATH']}"
        process = subprocess.Popen(
            [*(["sh", "-c", "trap '' INT; exec \"$@\"", "sh"] if ignore else [])]
            + ["bash", str(script), str(tmp_path / "logs")],
            env={"PATH": path, "LOG": str(tmp_path), "SLOW": slow, **env},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        started.append(process)
        return process

    yield start
    for process in started:
        process.kill()
        process.wait()
    for pid in lines(tmp_path / "pids"):
        if alive(pid):
            os.kill(int(pid), signal.SIGKILL)


def lines(path: Path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


def alive(pid: str) -> bool:
    """Whether a process runs and is still one of the stand-ins."""
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"sleep\x0060" in command or b"/uv" in command or b"/run.sh" in command


def test_each_part_gets_its_own_settings(release: Start, tmp_path: Path) -> None:
    """Whatever the caller has set. Otherwise a part would be missing, but reported as ok."""
    process = release(MCPTEST_KIND="0.3.0", MCPTEST_FORWARDING="1", PYTEST_ADDOPTS="-k nothing")
    output, _ = process.communicate(timeout=30)
    assert process.returncode == 0 and output.count("ok      ") == 22 and "FAILED" not in output
    calls = lines(tmp_path / "calls")
    assert len(calls) == 22 and all(" more= " in call for call in calls)
    assert [call.partition(" more=")[0] for call in calls if call.startswith("run.sh")] == [
        "run.sh kind= forwarding=",
        "run.sh kind= forwarding=1",
        "run.sh kind= forwarding=",
    ]
    found = [call.split()[1:3] for call in calls if "test_deploy.py" in call]
    assert found == [
        [f"kind={kind}", f"forwarding={value}"] for kind in ("0.3.0", "gate") for value in ("", "1")
    ]
    [isolation] = [call for call in calls if "test_gate_deploy.py" in call]
    assert "kind=gate forwarding=1 " in isolation
    [compare] = [c for c in calls if "test_sieve_compare.py" in c and "sogo" not in c]
    assert "kind= forwarding= " in compare
    # SOGo is on only for the parts of the contacts, which come before the end-to-end tests
    on, off = (
        next(i for i, c in enumerate(calls) if c.endswith(f" sogo {state}"))
        for state in ("on", "off")
    )
    contacts, deployed, calendar, compared = calls[on + 1 : off]
    assert contacts.startswith("run.sh ") and contacts.endswith(
        "tests/integration/test_dav.py tests/integration/test_contacts.py "
        "tests/integration/test_calendar.py"
    )
    assert "kind=gate forwarding=1 " in deployed and "test_contacts_deploy.py" in deployed
    assert "kind=gate forwarding=1 " in calendar and "test_calendar_deploy.py" in calendar
    assert "deploy and sogo" in compared and "test_sieve_compare.py" in compared
    assert off < next(i for i, c in enumerate(calls) if "test_e2e.py" in c)


@pytest.mark.parametrize("registry", ["there", "works"])
def test_released_image_is_pulled_if_missing(release: Start, tmp_path: Path, registry: str) -> None:
    """Exactly the three images, and before anything else."""
    process = release(REGISTRY=registry)
    process.communicate(timeout=30)
    assert process.returncode == 0 and len(lines(tmp_path / "calls")) == 22
    calls = lines(tmp_path / "docker")
    expected = ["image", "pull"][: 1 + (registry == "works")]
    assert [call.split()[0] for call in calls] == 3 * expected
    images = [call.split()[-1].partition("@sha256:") for call in calls]
    pinned = [digest for name, _, digest in images if not name.endswith(":0.5.0")]  # not yet
    assert all(re.fullmatch("[0-9a-f]{64}", digest) for digest in pinned)
    assert [name for name, *_ in images] == [
        f"ghcr.io/joeru/mailcow-mcp:{version}"
        for version in ("0.3.0", "0.4.0", "0.5.0")
        for _ in expected
    ]


@pytest.mark.parametrize(("registry", "seconds"), [("refuses", 4), ("hangs", 4), ("hangs", 0)])
def test_without_the_released_image_nothing_starts(
    release: Start, tmp_path: Path, registry: str, seconds: int
) -> None:
    """Otherwise the part that needs it would fail after hours. With no time left, the pull must
    still have a limit: for "timeout", 0 means none."""
    script = tmp_path / "tests/integration/released_image.sh"
    text = script.read_text()
    assert "SECONDS + 50" in text and "sleep 10" in text
    script.write_text(
        text.replace("SECONDS + 50", f"SECONDS + {seconds}").replace("sleep 10", "sleep 1")
    )
    process = release(REGISTRY=registry)
    output, _ = process.communicate(timeout=20)
    assert process.returncode == 1 and "cannot get ghcr.io/joeru/mailcow-mcp:0.3.0@" in output
    assert not (tmp_path / "calls").exists()


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize(
    ("slow", "count", "never"),
    [
        ("test_packaging.py", 1, "test_deploy.py"),  # while others run at the same time
        ("test_", 7, "test_deploy.py"),
        ("test_deploy.py", 1, "test_e2e.py"),
    ],
)
def test_interrupted(
    release: Start, tmp_path: Path, number: int, slow: str, count: int, never: str
) -> None:
    """The parts end and clean up, the next one does not begin, and nobody else is stopped."""
    with subprocess.Popen(["sleep", "50"]) as other:
        process = release(slow)
        deadline = time.monotonic() + 20
        while len(lines(tmp_path / "pids")) < 2 * count:
            assert time.monotonic() < deadline and process.poll() is None
            time.sleep(0.05)
        os.kill(process.pid, number)
        output, _ = process.communicate(timeout=20)
        assert process.returncode == 128 + number, output
        assert len(lines(tmp_path / "cleaned")) == count
        assert not any(alive(pid) for pid in lines(tmp_path / "pids"))
        assert not any(never in call for call in lines(tmp_path / "calls"))
        assert other.poll() is None
        other.kill()


def test_only_those_that_still_run_get_the_next_signal(release: Start, tmp_path: Path) -> None:
    """The number of a group that has ended can belong to somebody else by then."""
    script = tmp_path / "tests/integration/release.sh"
    text = script.read_text()
    logged = 'kill() { echo "$*" >>"$LOG/kills"; builtin kill "$@"; }\n'
    assert "i < 1200" in text  # two minutes
    script.write_text(text.replace("i < 1200", "i < 20").replace("set -m", f"{logged}set -m"))
    process = release("test_", STUBBORN="test_packaging.py")
    deadline = time.monotonic() + 20
    while len(lines(tmp_path / "pids")) < 14:
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.05)
    os.kill(process.pid, signal.SIGINT)
    process.communicate(timeout=20)
    assert process.returncode == 130 and len(lines(tmp_path / "cleaned")) == 6
    assert not any(alive(pid) for pid in lines(tmp_path / "pids"))
    kills = [line.split()[1] for line in lines(tmp_path / "kills") if line.startswith("-s")]
    assert (kills.count("INT"), kills.count("TERM"), kills.count("KILL")) == (7, 1, 0)


def test_interrupted_in_the_background(release: Start, tmp_path: Path) -> None:
    """A shell without job control starts "release.sh &" with SIGINT ignored, and all processes
    below inherit that. The parts must still get it: nothing else makes pytest clean up."""
    process = release("test_deploy.py", ignore=True)
    deadline = time.monotonic() + 20
    while len(lines(tmp_path / "pids")) < 2:
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.05)
    os.kill(process.pid, signal.SIGTERM)
    process.communicate(timeout=20)
    assert process.returncode == 143 and len(lines(tmp_path / "cleaned")) == 1


def test_waiting_for_the_lock_is_visible(tmp_path: Path) -> None:
    """Although pytest captures the output of a test."""
    output = tmp_path / "output"
    with (tmp_path / "lock").open("a") as file, output.open("w") as out:
        fcntl.flock(file, fcntl.LOCK_EX)
        command = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-m", "deploy"]
        process = subprocess.Popen(
            [*command, "-k", "test_what_is_forbidden", str(INTEGRATION / "test_sieve_compare.py")],
            env={**os.environ, "MCPTEST_DIR": str(tmp_path)},
            stdout=out,
        )
        try:
            deadline = time.monotonic() + 30
            while "waiting for other tests" not in output.read_text():
                assert time.monotonic() < deadline and process.poll() is None
                time.sleep(0.1)
        finally:
            process.kill()  # it never got the lock, so it has done nothing
            process.wait()
