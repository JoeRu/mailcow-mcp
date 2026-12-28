"""The gate with other ports. Arguments: the ports for the add-on, Dovecot and the internet, and,
if wanted, for contacts."""

import os
import sys
from dataclasses import replace
from ipaddress import IPv4Network

import real_ports  # noqa: F401

from mailcow_mcp import gate

web, dovecot, internet, *contacts = map(int, sys.argv[1:])
gate.CONTACTS_PORT = contacts[0] if contacts else 0  # never 443
gate.ROUTES = (
    replace(gate.ROUTES[0], port=web, host="127.0.0.1", to=1),
    replace(gate.ROUTES[1], port=dovecot, host="127.0.0.1", to=1),
)
gate.Gate.__init__.__kwdefaults__.update(
    internet_port=internet, loopback=IPv4Network("127.0.0.1/32")
)
code = gate.main([])
sys.stdout.flush()
os._exit(code)
