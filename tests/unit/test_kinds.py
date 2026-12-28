"""The stand-in for an admin's Compose files, tests/integration/kinds.py."""

import json
import sys
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).parents[1] / "integration"))
import kinds


@pytest.mark.parametrize("gate_image", [None, "example/old:1"])
def test_gate_of_another_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gate_image: str | None
) -> None:
    included, overlay = tmp_path / "docker-compose.mailcow-mcp.yml", tmp_path / "overlay.yml"
    monkeypatch.setattr(kinds, "INCLUDED", included)
    monkeypatch.setattr(kinds, "WRITTEN", (included, tmp_path / "addon.yml", overlay))
    installed = kinds.Installed(tmp_path, "gate", "example/new:2", gate_image)
    installed._files()
    services = json.loads(overlay.read_text())["services"]
    assert services["mailcow-mcp"]["image"] == "example/new:2"
    assert services["mailcow-mcp-gate"]["image"] == (gate_image or "example/new:2")
