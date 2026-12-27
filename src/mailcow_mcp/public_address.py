"""Which addresses are public.

The gate uses this too, so it needs nothing but the standard library.
"""

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address

_GLOBAL_UNICAST = IPv6Network("2000::/3")
# Not public, or leading to an IPv4 address inside, although is_global can be true.
_REFUSED: tuple[IPv4Network | IPv6Network, ...] = (
    IPv4Network("192.0.0.0/24"),  # protocol assignments
    IPv4Network("192.88.99.0/24"),  # 6to4 relays
    IPv6Network("2002::/16"),  # 6to4
    IPv6Network("2001::/32"),  # Teredo
)


class NotPublic(Exception):
    """At least one address is not public."""


def public_address(text: str) -> IPv4Address | IPv6Address | None:
    """Return the address to connect to, or None if it is not public."""
    try:
        address = ip_address(text)
    except ValueError:
        return None
    # IPv4-mapped and -compatible addresses count as the IPv4 address inside.
    if isinstance(address, IPv6Address) and int(address) >> 32 in (0, 0xFFFF):
        address = IPv4Address(int(address) & 0xFFFFFFFF)
    if not address.is_global or address.is_multicast:
        return None
    if isinstance(address, IPv6Address) and address not in _GLOBAL_UNICAST:  # NAT64 and others
        return None
    if any(address in network for network in _REFUSED):
        return None
    return address


def check_addresses(found: Iterable[str]) -> list[str]:
    """Return the addresses, IPv4 first. Raises NotPublic unless all are public."""
    addresses = set()
    for text in found:
        address = public_address(text)
        if address is None:
            raise NotPublic
        addresses.add(address)
    return [str(address) for address in sorted(addresses, key=lambda a: (a.version, int(a)))]
