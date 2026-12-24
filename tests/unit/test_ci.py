"""The scripts of the CI."""

import subprocess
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
