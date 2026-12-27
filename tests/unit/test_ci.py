"""The scripts of the CI."""

import hashlib
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
IS_LATEST = REPO / ".github/is-latest.sh"


@pytest.mark.parametrize(
    ("version", "tags", "expected"),
    [
        ("1.0.0", "v1.0.0", True),
        ("1.0.0", "", True),
        ("1.10.0", "v1.10.0 v1.9.3 v1.2.0", True),
        ("1.9.4", "v1.10.0 v1.9.4 v1.9.3", False),  # a fix for an older version
        ("1.10.0", "v1.10.0 v2.0.0rc1 v2.0.0-beta.1", True),  # these are not released
        ("2.0.0rc1", "v2.0.0rc1 v1.0.0", False),
        ("2.0.0-1", "v2.0.0-1", False),
        ("1.0", "v1.0", False),
        ("", "", False),
        ("1.0.0", "v1.0.0 nightly v9 x2.0.0 v3.0.0.1", True),
    ],
)
def test_latest_does_not_move_backwards(version: str, tags: str, expected: bool) -> None:
    done = subprocess.run(["sh", str(IS_LATEST), version], input=tags.replace(" ", "\n"), text=True)
    assert done.returncode == (0 if expected else 1)


def test_tests_run_with_the_python_of_the_image() -> None:
    """The standard library's IMAP client behaves differently even between patch versions."""
    version = (REPO / ".python-version").read_text().strip()
    assert f"FROM python:{version}-alpine" in (REPO / "Dockerfile").read_text()


def create_release(version: str, directory: Path) -> tuple[int, str]:
    """Run the script with a gh that only shows what it gets. Return exit code and output."""
    gh = directory / "gh"
    gh.write_text('#!/bin/sh\necho "$@"\ncat\n')
    gh.chmod(0o755)
    done = subprocess.run(
        ["sh", str(REPO / ".github/create-release.sh"), version, "ghcr.io/x/y@sha256:1"],
        env={"PATH": f"{directory}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
    )
    return done.returncode, done.stdout


def test_early_version_becomes_a_pre_release(tmp_path: Path) -> None:
    code, output = create_release("0.1.0", tmp_path)
    assert code == 0
    command, *notes = output.splitlines()
    assert command.startswith("release create v0.1.0 --verify-tag --prerelease --title ")
    assert any("Not production ready" in line for line in notes)
    assert not any(line.startswith("## ") for line in notes)
    assert notes[-1] == "Image: `ghcr.io/x/y@sha256:1`"


def test_kinds_of_release(tmp_path: Path) -> None:
    scripts = tmp_path / ".github"
    scripts.mkdir()
    script = scripts / "create-release.sh"
    script.write_text((REPO / ".github/create-release.sh").read_text())
    (tmp_path / "CHANGELOG.md").write_text(
        "## 1.0.0 - x\n\nA\n\n## 1.0.0rc1\n\nB\n\n## 0.10.0\n\nC\n"
    )
    gh = tmp_path / "gh"
    gh.write_text('#!/bin/sh\necho "$5"\ncat\n')
    gh.chmod(0o755)

    def lines(version: str) -> list[str]:
        command = ["sh", str(script), version, "image"]
        env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
        done = subprocess.run(command, env=env, capture_output=True, text=True)
        return [line for line in done.stdout.splitlines() if line]

    assert lines("1.0.0") == ["--prerelease=false", "A", "Image: `image`"]
    assert lines("1.0.0rc1") == ["--prerelease", "B", "Image: `image`"]
    assert lines("0.10.0") == ["--prerelease", "C", "Image: `image`"]
    assert lines("0.1.0") == []  # no section: no release


@pytest.mark.parametrize(
    ("release", "image", "allowed"),
    [
        ("gh: Not Found (HTTP 404)", "ghcr.io/x/y:0.1.0: not found", True),
        ("gh: Not Found (HTTP 404)", "denied: requested access to the resource is denied", True),
        ("", "ghcr.io/x/y:0.1.0: not found", False),  # "Re-run all jobs" after a release
        ("gh: Not Found (HTTP 404)", "", False),  # published, but the page is missing
        ("gh: Bad Gateway (HTTP 502)", "ghcr.io/x/y:0.1.0: not found", False),
        ("gh: Bad credentials (HTTP 401)", "ghcr.io/x/y:0.1.0: not found", False),
        ("release not found", "ghcr.io/x/y:0.1.0: not found", False),  # not an answer of the API
        ("gh: Not Found (HTTP 404)", "dial tcp: i/o timeout", False),
    ],
)
def test_nothing_is_published_twice(
    tmp_path: Path, release: str, image: str, allowed: bool
) -> None:
    """An empty message: the command succeeds, so there is one."""
    for name, message in (("gh", release), ("docker", image)):
        script = tmp_path / name
        script.write_text(
            f"#!/bin/sh\necho \"$@\" >'{script}.args'\n"
            f"echo '{message}' >&2\nexit {1 if message else 0}\n"
        )
        script.chmod(0o755)
    done = subprocess.run(
        ["sh", str(REPO / ".github/check-unpublished.sh"), "0.1.0", "ghcr.io/x/y"],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "GH_REPO": "x/y"},
    )
    assert (done.returncode == 0) is allowed
    assert (tmp_path / "gh.args").read_text() == "api repos/x/y/releases/tags/v0.1.0\n"


def test_the_check_runs_before_anything_is_published() -> None:
    workflow = (REPO / ".github/workflows/ci.yml").read_text()
    assert "needs: [check, image, unpublished]" in workflow
    assert workflow.index("check-unpublished.sh") < workflow.index("docker/build-push-action")


def test_version_is_the_same_everywhere() -> None:
    version = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["version"]
    assert f"\n## {version} - " in (REPO / "CHANGELOG.md").read_text()
    compose = [f"deploy/docker-compose.{kind}.yml" for kind in ("mailcow-mcp", "without-gate")]
    for name in ("README.md", "docs/pilot.md", *compose):
        text = (REPO / name).read_text()
        named = re.findall(
            r"(?:ghcr\.io/joeru/mailcow-mcp:|--branch v|checkout v|-qxF v)(\d[\w.]*)", text
        )
        assert set(named) == {version}, name
    assert "/opt/mailcow-mcp is not at v" + version in (REPO / "README.md").read_text()
    short = version.rpartition(".")[0]
    assert f"**Early version {short}, " in (REPO / "README.md").read_text()
    assert f"This is an early version, {short}. " in (REPO / "SECURITY.md").read_text()


def test_the_compose_file_of_0_3_0_is_the_released_one() -> None:
    """It stands for the installations that get a new image without anybody looking."""
    data = (REPO / "tests/integration/compose-0.3.0.yml").read_bytes()
    released = "00e449d320eda5b46dc866ae6fe572541a3bb273f042df3d2dc7ab1787d0399c"
    assert hashlib.sha256(data).hexdigest() == released


def test_one_line_names_the_image() -> None:
    """Otherwise somebody pins the add-on and forgets the gate."""
    lines = (REPO / "deploy/docker-compose.mailcow-mcp.yml").read_text().splitlines()
    images = [line.strip() for line in lines if line.strip().startswith("image:")]
    assert images == ["image: &image ghcr.io/joeru/mailcow-mcp:latest", "image: *image"]
