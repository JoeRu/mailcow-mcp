"""Import this to keep the process from opening the gate's real ports, also if the gate is wrong.

They could be in use on this machine, or reachable from outside."""

import sys
from typing import Any

PORTS = {110, 443, 465, 993, 3128, 4190, 8080}


def refuse(event: str, arguments: tuple[Any, ...]) -> None:
    if event == "socket.bind" and isinstance(arguments[1], tuple) and arguments[1][1] in PORTS:
        raise RuntimeError(f"a test must not open port {arguments[1][1]}")


sys.addaudithook(refuse)  # Python calls it before each bind()
