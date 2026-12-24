"""The server with an SMTP server that never answers. Arguments: seconds to finish and in all."""

import asyncio
import sys
import time
from typing import Any

import mailcow_mcp.app
from mailcow_mcp import __main__
from mailcow_mcp.logging import log_event
from mailcow_mcp.mail import smtp


async def send(*_: Any) -> smtp.SendResult:
    log_event("smtp_started")
    if sys.argv[3] == "thread":
        await asyncio.to_thread(time.sleep, 60)  # cannot be cancelled
    await asyncio.sleep(60)
    return smtp.SendResult.SENT


smtp.send = send
mailcow_mcp.app.FINISH_SECONDS = float(sys.argv[1])
__main__.STOP_SECONDS = float(sys.argv[2])
sys.exit(__main__.main())
