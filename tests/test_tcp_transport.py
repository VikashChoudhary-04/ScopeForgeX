
"""Isolated regression tests for destination-pinned TCP transport.

All socket operations are mocked. No real network I/O is performed.
"""

import socket
from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import MagicMock, patch

import pytest

from scopeforgex.authorization import AssessmentAuthorization
from scopeforgex.connection_binding import (
    ConnectionBinding,
    bind_authorized_connection,
)
from scopeforgex.hostname_policy import authorize_hostname_resolution
from scopeforgex.tcp_transport import PinnedTCPTransport


def make_binding(
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    """Create a binding through the authorization policy."""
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


def make_mock_socket() -> tuple[MagicMock, MagicMock]:
    """Create a mocked socket constructor and context manager."""
    constructor = MagicMock()
    connection = MagicMock()

    constructor.return_value.__enter__.return_value = connection

    return constructor, connection


def test_ipv4_connects_to_bound_ip() -> None:
    """IPv4 connections use AF_INET and the exact authorized IP."""
    binding = make_binding("192.0.2.10", 443)
    constructor, connection = make_mock_socket()

    with patch("scopeforgex.tcp_transport.socket.socket", constructor):
        PinnedTCPTransport(timeout=5.0).connect(binding)

    constructor.assert_called_once_with(
        socket.AF_INET,
        socket.SOCK_STREAM,
    )
    connection.settimeout.assert_called_once_with(5.0)
    connection.connect.assert_called_once_with(
        ("192.0.2.10", 443)
    )


def test_ipv6_connects_to_bound_ip() -> None:
    """IPv6 connections use AF_INET6 and the bound IP literal."""
    binding = make_binding("2001:db8::10", 8443)
    constructor, connection = make_mock_socket()

    with patch("scopeforgex.tcp_transport.socket.socket", constructor):
        PinnedTCPTransport(timeout=3.0).connect(binding)

    constructor.assert_called_once_with(
        socket.AF_INET6,
        socket.SOCK_STREAM,
    )
    connection.settimeout.assert_called_once_with(3.0)
    connection.connect.assert_called_once_with(
        ("2001:db8::10", 8443)
    )


@pytest.mark.parametrize("timeout", [0.1, 1.0, 5.0, 30.0, 60.0])
def test_valid_timeouts(timeout: float) -> None:
    """Positive bounded timeout values are accepted."""
    transport = PinnedTCPTransport(timeout=timeout)

    assert transport.timeout == timeout


@pytest.mark.parametrize(
    "timeout",
    [0, -1, -0.5, 60.1, 120, float("inf"), float("nan")],
)
def test_invalid_timeout_values_rejected(timeout: float) -> None:
    """Out-of-range and non-finite timeout values are rejected."""
    with pytest.raises(ValueError, match="timeout"):
        PinnedTCPTransport(timeout=timeout)


@pytest.mark.parametrize(
    "timeout",
    [True, False, "5", None, object()],
)
def test_invalid_timeout_types_rejected(timeout: object) -> None:
    """Timeouts must be numeric and cannot be booleans."""
    with pytest.raises(TypeError, match="timeout"):
        PinnedTCPTransport(timeout=timeout)  # type: ignore[arg-type]


def test_connection_failure_propagates() -> None:
    """A socket connection failure is not silently suppressed."""
    binding = make_binding()
    constructor, connection = make_mock_socket()
    connection.connect.side_effect = ConnectionRefusedError(
        "simulated refusal"
    )

    with patch("scopeforgex.tcp_transport.socket.socket", constructor):
        with pytest.raises(
            ConnectionRefusedError,
            match="simulated refusal",
        ):
            PinnedTCPTransport().connect(binding)

    connection.connect.assert_called_once_with(
        ("192.0.2.10", 443)
    )
    constructor.return_value.__exit__.assert_called_once()


def test_socket_context_exits_after_success() -> None:
    """The socket context manager exits after a successful connect."""
    binding = make_binding()
    constructor, _ = make_mock_socket()

    with patch("scopeforgex.tcp_transport.socket.socket", constructor):
        PinnedTCPTransport().connect(binding)

    constructor.return_value.__exit__.assert_called_once()


def test_invalid_binding_rejected_before_socket_creation() -> None:
    """Invalid input must not create a socket."""
    constructor, _ = make_mock_socket()

    with patch("scopeforgex.tcp_transport.socket.socket", constructor):
        with pytest.raises(TypeError, match="binding"):
            PinnedTCPTransport().connect(  # type: ignore[arg-type]
                None
            )

    constructor.assert_not_called()


def test_transport_does_not_call_dns_resolution() -> None:
    """The transport must not invoke getaddrinfo."""
    binding = make_binding()
    constructor, connection = make_mock_socket()

    with (
        patch("scopeforgex.tcp_transport.socket.socket", constructor),
        patch(
            "scopeforgex.tcp_transport.socket.getaddrinfo"
        ) as getaddrinfo,
    ):
        PinnedTCPTransport().connect(binding)

    getaddrinfo.assert_not_called()
    connection.connect.assert_called_once_with(
        ("192.0.2.10", 443)
    )


def test_transport_is_immutable() -> None:
    """Transport configuration cannot be reassigned."""
    transport = PinnedTCPTransport(timeout=5.0)

    with pytest.raises(FrozenInstanceError):
        transport.timeout = 10.0  # type: ignore[misc]


def test_binding_address_remains_unchanged() -> None:
    """Transport execution must not modify the selected IP."""
    binding = make_binding("192.0.2.25", 8080)
    constructor, _ = make_mock_socket()

    with patch("scopeforgex.tcp_transport.socket.socket", constructor):
        PinnedTCPTransport().connect(binding)

    assert binding.address == ip_address("192.0.2.25")
    assert binding.port == 8080
    assert binding.hostname == "example.com"
