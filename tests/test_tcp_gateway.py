
"""Isolated regression tests for the TCP execution gateway.

The concrete TCP transport is mocked in every connection test.
No real network I/O is performed.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.tcp_gateway import TCPExecutionGateway
from scopeforgex.tcp_transport import PinnedTCPTransport


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Build a declared assessment authorization."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def make_gateway(
    timeout: float = 5.0,
) -> TCPExecutionGateway:
    """Create a gateway with authorized hostname and IP ranges."""
    return TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
        timeout=timeout,
    )


def make_binding(
    hostname: str = "example.com",
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    """Construct a binding to exercise execution-time checks."""
    return ConnectionBinding(
        hostname=hostname,
        address=ip_address(address),
        port=port,
    )


def test_gateway_construction_does_not_connect() -> None:
    """Constructing a gateway must not initiate TCP traffic."""
    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway = make_gateway()

    assert gateway.timeout == 5.0
    connect.assert_not_called()


def test_authorized_ipv4_connection_delegated() -> None:
    """Authorized IPv4 connections reach the pinned transport."""
    gateway = make_gateway()
    binding = make_binding()

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    connect.assert_called_once_with(binding)


def test_authorized_ipv6_connection_delegated() -> None:
    """Authorized IPv6 connections reach the pinned transport."""
    gateway = make_gateway()
    binding = make_binding(address="2001:db8::10", port=8443)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    connect.assert_called_once_with(binding)


@pytest.mark.parametrize("port", [1, 80, 443, 8080, 65535])
def test_valid_ports_preserved(port: int) -> None:
    """The gateway forwards the selected destination port."""
    gateway = make_gateway()
    binding = make_binding(port=port)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    connect.assert_called_once_with(binding)
    assert binding.port == port


@pytest.mark.parametrize(
    "hostname",
    [
        "other.example.com",
        "sub.example.com",
        "example.org",
        "example.com.evil.test",
    ],
)
def test_out_of_scope_hostname_never_connects(
    hostname: str,
) -> None:
    """Unauthorized hostnames never reach the TCP transport."""
    gateway = make_gateway()
    binding = make_binding(hostname=hostname)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError, match="hostname"):
            gateway.connect(binding)

    connect.assert_not_called()


@pytest.mark.parametrize(
    "address",
    [
        "198.51.100.10",
        "203.0.113.10",
        "127.0.0.1",
        "10.0.0.1",
        "169.254.1.1",
        "::1",
        "fe80::1",
    ],
)
def test_out_of_scope_ip_never_connects(address: str) -> None:
    """Unauthorized IP destinations never reach the transport."""
    gateway = make_gateway()
    binding = make_binding(address=address)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(binding)

    connect.assert_not_called()


def test_hostname_only_scope_rejected() -> None:
    """Hostname authorization cannot replace IP authorization."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization("example.com"),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(make_binding())

    connect.assert_not_called()


def test_ip_only_scope_rejected() -> None:
    """IP authorization cannot replace hostname authorization."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization("192.0.2.0/24"),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError, match="hostname"):
            gateway.connect(make_binding())

    connect.assert_not_called()


def test_unacknowledged_authorization_rejected() -> None:
    """A gateway cannot be created without acknowledgement."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        TCPExecutionGateway(
            authorization=make_authorization(
                "example.com",
                "192.0.2.0/24",
                acknowledged=False,
            ),
        )


def test_invalid_authorization_type_rejected() -> None:
    """The gateway requires an authorization object."""
    with pytest.raises(TypeError, match="authorization"):
        TCPExecutionGateway(
            authorization=None,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "timeout",
    [0, -1, 60.1, float("inf"), float("nan")],
)
def test_invalid_timeout_values_rejected(timeout: float) -> None:
    """Invalid timeouts fail during gateway construction."""
    with pytest.raises(ValueError, match="timeout"):
        make_gateway(timeout=timeout)


@pytest.mark.parametrize("timeout", [True, False, "5", None])
def test_invalid_timeout_types_rejected(timeout: object) -> None:
    """Non-numeric and boolean timeouts are rejected."""
    with pytest.raises(TypeError, match="timeout"):
        make_gateway(timeout=timeout)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "invalid_binding",
    [None, "example.com", "192.0.2.10", 443, True],
)
def test_invalid_binding_never_connects(
    invalid_binding: object,
) -> None:
    """Invalid bindings are rejected before TCP execution."""
    gateway = make_gateway()

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(TypeError, match="binding"):
            gateway.connect(  # type: ignore[arg-type]
                invalid_binding
            )

    connect.assert_not_called()


def test_transport_failure_propagates() -> None:
    """TCP failures must not be silently suppressed."""
    gateway = make_gateway()
    binding = make_binding()

    with patch.object(
        PinnedTCPTransport,
        "connect",
        side_effect=ConnectionRefusedError("simulated refusal"),
    ) as connect:
        with pytest.raises(
            ConnectionRefusedError,
            match="simulated refusal",
        ):
            gateway.connect(binding)

    connect.assert_called_once_with(binding)


def test_gateway_preserves_binding_identity() -> None:
    """The exact binding object reaches the pinned transport."""
    gateway = make_gateway()
    binding = make_binding(address="192.0.2.25", port=8443)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    forwarded = connect.call_args.args[0]

    assert forwarded is binding
    assert forwarded.hostname == "example.com"
    assert forwarded.address == ip_address("192.0.2.25")
    assert forwarded.port == 8443


def test_gateway_is_immutable() -> None:
    """Gateway authorization cannot be reassigned."""
    gateway = make_gateway()

    with pytest.raises(FrozenInstanceError):
        gateway.authorization = make_authorization(  # type: ignore[misc]
            "other.example.com",
            "198.51.100.0/24",
        )


def test_timeout_is_forwarded_to_transport() -> None:
    """The configured timeout reaches the pinned transport."""
    gateway = make_gateway(timeout=12.5)

    assert gateway._guarded_transport.transport.timeout == 12.5
