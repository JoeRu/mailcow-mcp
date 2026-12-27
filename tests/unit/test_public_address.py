import subprocess
import sys

import pytest

from mailcow_mcp.public_address import NotPublic, check_addresses

PUBLIC, PUBLIC_V6 = "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"


def test_ipv4_comes_first_and_each_address_once() -> None:
    assert check_addresses([PUBLIC_V6, PUBLIC, f"::ffff:{PUBLIC}"]) == [PUBLIC, PUBLIC_V6]
    assert check_addresses([]) == []


@pytest.mark.parametrize(
    "address",
    [
        *("127.0.0.1", "0.0.0.0", "10.0.0.1", "172.22.1.250", "100.64.0.1", "169.254.169.254"),
        *("192.0.0.9", "192.88.99.1", "224.0.0.1", "::", "::1", "fd00::1", "fe80::1%eth0"),
        *("::ffff:10.0.0.1", "::10.0.0.1", "2002:0a00:0001::1", "64:ff9b::93.184.216.34", "x"),
    ],
)
def test_one_address_that_is_not_public_refuses_all(address: str) -> None:
    for found in ([address], [PUBLIC, address], [address, PUBLIC_V6]):
        with pytest.raises(NotPublic):
            check_addresses(found)


def test_only_the_standard_library() -> None:
    """The gate loads it."""
    script = (
        "import sys; before = set(sys.modules); import mailcow_mcp.public_address;"
        "print(*set(sys.modules) - before)"
    )
    command = [sys.executable, "-c", script]
    names = subprocess.run(command, capture_output=True, text=True, check=True).stdout.split()
    assert {n.partition(".")[0] for n in names} - {"mailcow_mcp"} <= sys.stdlib_module_names
