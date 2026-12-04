"""Shared fixtures for the pq unit tests: deterministic, offline name resolution."""
import ipaddress
import socket
from typing import Callable, Dict, List, Union

import pytest

DEFAULT_PUBLIC_IP = "93.184.216.34"

Mapping = Dict[str, Union[str, List[str]]]


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


@pytest.fixture
def _dns_table() -> Dict[str, List[str]]:
    return {}


@pytest.fixture(autouse=True)
def _fake_getaddrinfo(monkeypatch, _dns_table):
    """Patch ``socket.getaddrinfo`` so no test touches real DNS.

    IP literals resolve to themselves. Any other host resolves through the
    table that ``resolve_to`` extends, and defaults to a public address.
    """

    def fake(host, port, family=0, type=0, proto=0, flags=0):
        if isinstance(host, bytes):
            host = host.decode("ascii")
        host = host.strip("[]")
        if _is_ip_literal(host):
            addresses = [host]
        else:
            addresses = _dns_table.get(host, [DEFAULT_PUBLIC_IP])
        number = int(port) if port else 0
        results = []
        for address in addresses:
            if ":" in address:
                results.append(
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, number, 0, 0))
                )
            else:
                results.append(
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, number))
                )
        return results

    monkeypatch.setattr(socket, "getaddrinfo", fake)


@pytest.fixture
def resolve_to(_dns_table) -> Callable[[Mapping], None]:
    """Return ``resolve_to(mapping)``, which maps host names to IP addresses.

    A value is one address, or a list of addresses for a multi-address host.
    """

    def extend(mapping: Mapping) -> None:
        for host, value in mapping.items():
            _dns_table[host] = [value] if isinstance(value, str) else list(value)

    return extend
