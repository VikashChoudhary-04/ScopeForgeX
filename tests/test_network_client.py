
"""Tests for the authorized network client boundary.

All tests use fake transports and perform no network I/O.
"""

from dataclasses import dataclass, field
from ipaddress import ip_address

import pytest

from scopeforgex.authorization import AssessmentAuthorization
from scopeforgex.connection_binding import (
    ConnectionBinding,
    bind_authorized_connection,
)
from scopeforgex.hostname_policy import authorize_hostname_resolution
from scopeforgex.network_client import AuthorizedNetworkClient


@dataclass
class FakeTransport:
    """Record connection requests without opening sockets."""

    calls: list[ConnectionBinding] = field(default_factory=list)

    def connect(self, binding: ConnectionBinding) -> None:
        """Record the exact binding supplied by the client."""
        self.calls.append(binding)


@dataclass
class FailingTransport:
    """Simulate a transport that fails during connection."""

    calls: list[ConnectionBinding] = field(default_factory=list)

    def connect(self, binding: ConnectionBinding) -> None:
        """Record the request and raise a simulated failure."""
        self.calls.append(binding)
        raise ConnectionError("simulated transport failure")


def make_binding(
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    """Create a binding through the existing authorization policy."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
    )

    resolution = authorize_hostname_resolution(
        "example.com",
        (address,),
        authorization,
    )

    return bind_authorized_connection(resolution, port)


def test_ipv4_binding_forwarded_unchanged() -> None:
    """The client forwards the exact authorized IPv4 binding."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)
    binding = make_binding()

    client.connect(binding)

    assert transport.calls == [binding]
    assert transport.calls[0] is binding
    assert binding.address == ip_address("192.0.2.10")


def test_ipv6_binding_forwarded_unchanged() -> None:
    """The client forwards an authorized IPv6 destination."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)
    binding = make_binding("2001:db8::10", 8443)

    client.connect(binding)

    assert transport.calls == [binding]
    assert transport.calls[0].address == ip_address("2001:db8::10")
    assert transport.calls[0].port == 8443


@pytest.mark.parametrize("port", [1, 80, 443, 8080, 65535])
def test_valid_ports_forwarded(port: int) -> None:
    """The client preserves the authorized destination port."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)
    binding = make_binding(port=port)

    client.connect(binding)

    assert len(transport.calls) == 1
    assert transport.calls[0].port == port


def test_multiple_connections_preserve_order() -> None:
    """Bindings are delegated in the order supplied."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)

    first = make_binding("192.0.2.10", 80)
    second = make_binding("192.0.2.11", 443)
    third = make_binding("2001:db8::10", 8443)

    client.connect(first)
    client.connect(second)
    client.connect(third)

    assert transport.calls == [first, second, third]


@pytest.mark.parametrize(
    "invalid_binding",
    [
        None,
        "example.com",
        "192.0.2.10",
        443,
        True,
        ("example.com", "192.0.2.10", 443),
        {"hostname": "example.com", "port": 443},
    ],
)
def test_invalid_binding_rejected_before_transport(
    invalid_binding: object,
) -> None:
    """Invalid input never reaches the transport."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)

    with pytest.raises(TypeError, match="binding"):
        client.connect(  # type: ignore[arg-type]
            invalid_binding,
        )

    assert transport.calls == []


def test_transport_failure_propagates() -> None:
    """The client does not suppress transport failures."""
    transport = FailingTransport()
    client = AuthorizedNetworkClient(transport=transport)
    binding = make_binding()

    with pytest.raises(
        ConnectionError,
        match="simulated transport failure",
    ):
        client.connect(binding)

    assert transport.calls == [binding]


def test_client_preserves_transport_identity() -> None:
    """The configured transport instance is retained."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)

    assert client.transport is transport


def test_client_is_immutable() -> None:
    """The client cannot be assigned another transport."""
    from dataclasses import FrozenInstanceError

    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)

    with pytest.raises(FrozenInstanceError):
        client.transport = FakeTransport()  # type: ignore[misc]


def test_no_connection_before_explicit_call() -> None:
    """Constructing a client does not initiate transport activity."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)

    assert client.transport is transport
    assert transport.calls == []


def test_binding_fields_preserved() -> None:
    """Hostname, IP, and port are not modified by the client."""
    transport = FakeTransport()
    client = AuthorizedNetworkClient(transport=transport)
    binding = make_binding("192.0.2.25", 8443)

    client.connect(binding)

    forwarded = transport.calls[0]

    assert forwarded.hostname == "example.com"
    assert forwarded.address == ip_address("192.0.2.25")
    assert forwarded.port == 8443
    assert forwarded is binding
