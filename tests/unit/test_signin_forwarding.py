import asyncio
import json
from typing import Any

import pytest

from mailcow_mcp.config import ConfigError, Settings
from mailcow_mcp.mail.errors import CertificateInvalid, TemporaryFailure
from mailcow_mcp.signin import forwarding
from mailcow_mcp.signin.forwarding import Forwarding


@pytest.fixture
def settings() -> Settings:
    return Settings.from_env({"MAILCOW_HOSTNAME": "mail.example.org"})


def answer(monkeypatch: pytest.MonkeyPatch, result: bool | BaseException) -> None:
    async def probe(settings: Settings) -> bool:
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr(forwarding, "probe_forwarding", probe)


def logged(capsys: pytest.CaptureFixture[str]) -> list[dict[str, Any]]:
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    return [{k: v for k, v in line.items() if k != "time"} for line in lines]


def test_every_failed_check_is_logged(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = Forwarding(settings)
    assert state.accepted is False
    not_trusted = {"event": "forwarding_inactive", "reason": "not_trusted"}
    unknown = {"event": "forwarding_inactive", "reason": "check_failed"}
    certificate = {"event": "forwarding_inactive", "reason": "certificate"}
    steps: list[tuple[bool | Exception, bool, list[dict[str, str]]]] = [
        (False, False, [not_trusted]),
        (False, False, [not_trusted]),
        (True, True, []),
        (TemporaryFailure(), False, [unknown]),
        (CertificateInvalid(), False, [certificate]),
        (ConfigError("secret"), False, [certificate]),
        (RuntimeError("secret"), False, [unknown]),
        (True, True, []),
        (False, False, [not_trusted]),
    ]
    for result, accepted, events in steps:
        answer(monkeypatch, result)
        asyncio.run(state.refresh())
        assert state.accepted is accepted
        assert logged(capsys) == events


def test_cancelling_works(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    answer(monkeypatch, asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(Forwarding(settings).refresh())
