
"""Offline regression tests for pinned-peer verified TLS transport.

These tests use simulated sockets and TLS contexts. No real TCP
connections or TLS handshakes are performed.
"""

import ipaddress
import math
import ssl
from unittest.mock import Mock, patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.tls_context import TLSPolicy
from scopeforgex.tls_transport import VerifiedTLSTransport


class FakeSocket:
    """Simulate a connected TCP socket without network access."""

    def __init__(
        self,
        *,
        peer_address: str = "192.0.2.10",
        peer_port: int = 443,
        peer: object | None = None,
        peer_error: Exception | None = None,
    ) -> None:
        self.peer_address = peer_address
        self.peer_port = peer_port
        self.peer = peer
        self.peer_error = peer_error
        self.closed = False
        self.close_calls = 0
        self.peer_checks = 0

    def getpeername(self) -> object:
        """Return a simulated connected peer."""
        self.peer_checks += 1

        if self.peer_error is not None:
            raise self.peer_error

        if self.peer is not None:
            return self.peer

        return (self.peer_address, self.peer_port)

    def close(self) -> None:
        """Record socket closure."""
        self.closed = True
        self.close_calls += 1


class TimedFakeSocket(FakeSocket):
    """Simulate a socket supporting timeout configuration."""

    def __init__(
        self,
        *,
        timeout_error: Exception | None = None,
    ) -> None:
        super().__init__()
        self.timeout_error = timeout_error
        self.timeout_values: list[float] = []
        self.events: list[str] = []

    def settimeout(self, value: float) -> None:
        """Record timeout application or simulate failure."""
        self.events.append("settimeout")

        if self.timeout_error is not None:
            raise self.timeout_error

        self.timeout_values.append(value)

    def getpeername(self) -> object:
        """Record the peer verification step."""
        self.events.append("getpeername")
        return super().getpeername()

    def close(self) -> None:
        """Record socket cleanup."""
        self.events.append("close")
        super().close()


def make_binding(
    *,
    hostname: str = "example.com",
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    """Construct a pinned connection binding."""
    return ConnectionBinding(
        hostname=hostname,
        address=ipaddress.ip_address(address),
        port=port,
    )


def make_context() -> Mock:
    """Build a simulated verified client TLS context."""
    context = Mock(spec=ssl.SSLContext)
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def make_transport(context: Mock) -> VerifiedTLSTransport:
    """Inject a simulated TLS context during construction."""
    with patch(
        "scopeforgex.tls_transport.create_tls_context",
        return_value=context,
    ):
        transport = VerifiedTLSTransport()

    return transport


def wrap_fake(
    transport: VerifiedTLSTransport,
    connection: FakeSocket,
    binding: ConnectionBinding,
) -> object:
    """Run the transport against the simulated socket type."""
    with patch(
        "scopeforgex.tls_transport.socket.socket",
        FakeSocket,
    ):
        return transport.wrap(
            connection=connection,  # type: ignore[arg-type]
            binding=binding,
        )


def test_transport_construction() -> None:
    """Construction delegates context creation to the factory."""
    context = make_context()

    transport = make_transport(context)

    assert transport.context is context


def test_default_context_is_verified() -> None:
    """The real factory produces a verified client context."""
    transport = VerifiedTLSTransport()

    assert transport.context.verify_mode == ssl.CERT_REQUIRED
    assert transport.context.check_hostname is True
    assert (
        transport.context.minimum_version
        >= ssl.TLSVersion.TLSv1_2
    )


def test_explicit_tls_policy() -> None:
    """An explicit TLS policy is passed to context creation."""
    policy = TLSPolicy(
        minimum_version=ssl.TLSVersion.TLSv1_3,
    )
    context = make_context()

    with patch(
        "scopeforgex.tls_transport.create_tls_context",
        return_value=context,
    ) as factory:
        transport = VerifiedTLSTransport(policy=policy)

    assert transport.context is context
    factory.assert_called_once_with(policy)


def test_invalid_tls_policy() -> None:
    """The transport rejects unsupported policy objects."""
    with pytest.raises(TypeError, match="policy"):
        VerifiedTLSTransport(
            policy="insecure",  # type: ignore[arg-type]
        )


def test_matching_pinned_peer() -> None:
    """A matching IP and port permit verified TLS wrapping."""
    connection = FakeSocket()
    binding = make_binding()
    context = make_context()
    tls_socket = object()
    context.wrap_socket.return_value = tls_socket

    result = wrap_fake(
        make_transport(context),
        connection,
        binding,
    )

    assert result is tls_socket
    assert connection.peer_checks == 1
    assert connection.closed is False
    context.wrap_socket.assert_called_once_with(
        connection,
        server_hostname="example.com",
        do_handshake_on_connect=True,
    )


def test_hostname_used_for_sni() -> None:
    """TLS uses the authorized hostname rather than the pinned IP."""
    connection = FakeSocket()
    binding = make_binding(hostname="api.example.com")
    context = make_context()

    wrap_fake(
        make_transport(context),
        connection,
        binding,
    )

    assert (
        context.wrap_socket.call_args.kwargs["server_hostname"]
        == "api.example.com"
    )


def test_ipv6_pinned_peer() -> None:
    """IPv6 peers are checked against the authorized IPv6 address."""
    connection = FakeSocket(
        peer_address="2001:db8::10",
        peer_port=443,
    )
    binding = make_binding(address="2001:db8::10")
    context = make_context()

    wrap_fake(
        make_transport(context),
        connection,
        binding,
    )

    context.wrap_socket.assert_called_once()


def test_ipv6_canonical_equivalence() -> None:
    """Equivalent IPv6 representations match the same pinned IP."""
    connection = FakeSocket(
        peer_address="2001:0db8:0:0:0:0:0:10",
    )
    binding = make_binding(address="2001:db8::10")
    context = make_context()

    wrap_fake(
        make_transport(context),
        connection,
        binding,
    )

    context.wrap_socket.assert_called_once()


def test_ipv6_scoped_peer() -> None:
    """A scope suffix is removed before IPv6 address comparison."""
    connection = FakeSocket(
        peer_address="2001:db8::10%2",
    )
    binding = make_binding(address="2001:db8::10")
    context = make_context()

    wrap_fake(
        make_transport(context),
        connection,
        binding,
    )

    context.wrap_socket.assert_called_once()


@pytest.mark.parametrize(
    ("peer_address", "peer_port"),
    [
        ("192.0.2.11", 443),
        ("192.0.2.10", 8443),
        ("198.51.100.20", 80),
    ],
)
def test_mismatched_peer_rejected(
    peer_address: str,
    peer_port: int,
) -> None:
    """An unexpected IP or port prevents TLS negotiation."""
    connection = FakeSocket(
        peer_address=peer_address,
        peer_port=peer_port,
    )
    context = make_context()

    with pytest.raises(AuthorizationError, match="peer"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True
    context.wrap_socket.assert_not_called()


def test_ip_family_mismatch_rejected() -> None:
    """An IPv4 peer cannot satisfy an IPv6 binding."""
    connection = FakeSocket(peer_address="192.0.2.10")
    context = make_context()

    with pytest.raises(AuthorizationError, match="pinned IP"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(address="2001:db8::10"),
        )

    assert connection.closed is True
    context.wrap_socket.assert_not_called()


@pytest.mark.parametrize(
    "peer",
    [
        (),
        ("192.0.2.10",),
        "192.0.2.10",
        443,
    ],
)
def test_invalid_peer_structure(peer: object) -> None:
    """The peer address must have the expected tuple structure."""
    connection = FakeSocket(peer=peer)
    context = make_context()

    with pytest.raises(AuthorizationError, match="peer"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True
    context.wrap_socket.assert_not_called()


def test_invalid_peer_port_type() -> None:
    """Boolean ports are not valid peer port numbers."""
    connection = FakeSocket(
        peer=("192.0.2.10", True),
    )
    context = make_context()

    with pytest.raises(AuthorizationError, match="port"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True


def test_invalid_peer_address_type() -> None:
    """The peer IP must be represented as a string."""
    connection = FakeSocket(
        peer=(12345, 443),
    )
    context = make_context()

    with pytest.raises(AuthorizationError, match="address"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True


def test_invalid_peer_ip_literal() -> None:
    """Non-IP peer addresses cannot satisfy a pinned binding."""
    connection = FakeSocket(
        peer_address="not-an-ip",
    )
    context = make_context()

    with pytest.raises(AuthorizationError, match="pinned IP"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True


def test_peer_lookup_failure_closes_socket() -> None:
    """A failed peer lookup must not leave the socket open."""
    connection = FakeSocket(
        peer_error=OSError("peer unavailable"),
    )
    context = make_context()

    with pytest.raises(OSError, match="peer unavailable"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True
    context.wrap_socket.assert_not_called()


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        " example.com",
        "example.com ",
        "example.com\x00",
    ],
)
def test_invalid_binding_hostname(hostname: str) -> None:
    """Invalid hostname values cannot reach TLS negotiation."""
    binding = make_binding()

    object.__setattr__(binding, "hostname", hostname)

    context = make_context()
    connection = FakeSocket()

    with pytest.raises(AuthorizationError, match="hostname"):
        wrap_fake(
            make_transport(context),
            connection,
            binding,
        )

    context.wrap_socket.assert_not_called()


def test_invalid_connection_type() -> None:
    """The transport requires a socket instance."""
    context = make_context()
    transport = make_transport(context)

    with pytest.raises(TypeError, match="connection"):
        transport.wrap(
            connection=object(),  # type: ignore[arg-type]
            binding=make_binding(),
        )

    context.wrap_socket.assert_not_called()


def test_invalid_binding_type() -> None:
    """A valid socket with an invalid binding is rejected."""
    context = make_context()
    transport = make_transport(context)
    connection = FakeSocket()

    with patch(
        "scopeforgex.tls_transport.socket.socket",
        FakeSocket,
    ):
        with pytest.raises(TypeError, match="binding"):
            transport.wrap(
                connection=connection,  # type: ignore[arg-type]
                binding=None,  # type: ignore[arg-type]
            )

    context.wrap_socket.assert_not_called()


@pytest.mark.parametrize(
    ("verify_mode", "check_hostname", "minimum_version"),
    [
        (
            ssl.CERT_NONE,
            False,
            ssl.TLSVersion.TLSv1_2,
        ),
        (
            ssl.CERT_OPTIONAL,
            True,
            ssl.TLSVersion.TLSv1_2,
        ),
        (
            ssl.CERT_REQUIRED,
            False,
            ssl.TLSVersion.TLSv1_2,
        ),
        (
            ssl.CERT_REQUIRED,
            True,
            ssl.TLSVersion.TLSv1_1,
        ),
    ],
)
def test_insecure_context_rejected(
    verify_mode: ssl.VerifyMode,
    check_hostname: bool,
    minimum_version: ssl.TLSVersion,
) -> None:
    """TLS wrapping refuses weakened security configurations."""
    context = make_context()
    context.verify_mode = verify_mode
    context.check_hostname = check_hostname
    context.minimum_version = minimum_version

    connection = FakeSocket()

    with pytest.raises(AuthorizationError, match="verification"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True
    context.wrap_socket.assert_not_called()


def test_tls_handshake_failure_closes_socket() -> None:
    """TLS handshake errors propagate and close the TCP socket."""
    connection = FakeSocket()
    context = make_context()
    context.wrap_socket.side_effect = ssl.SSLError(
        "simulated handshake failure"
    )

    with pytest.raises(ssl.SSLError, match="handshake failure"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True


def test_certificate_verification_failure() -> None:
    """Certificate validation failures must not be suppressed."""
    connection = FakeSocket()
    context = make_context()
    context.wrap_socket.side_effect = (
        ssl.SSLCertVerificationError(
            "simulated certificate verification failure"
        )
    )

    with pytest.raises(ssl.SSLCertVerificationError):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True


def test_success_does_not_close_socket() -> None:
    """Successful wrapping transfers socket ownership to the caller."""
    connection = FakeSocket()
    context = make_context()

    wrap_fake(
        make_transport(context),
        connection,
        make_binding(),
    )

    assert connection.closed is False
    assert connection.close_calls == 0


def test_no_dns_resolution_or_tcp_connection() -> None:
    """Wrapping does not perform DNS resolution or TCP connection."""
    connection = FakeSocket()
    context = make_context()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS"),
        ) as dns,
        patch(
            "socket.create_connection",
            side_effect=AssertionError("unexpected TCP connect"),
        ) as tcp,
    ):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    dns.assert_not_called()
    tcp.assert_not_called()


def test_context_is_reused_by_transport() -> None:
    """A transport uses its configured TLS context."""
    context = make_context()
    transport = make_transport(context)

    first = FakeSocket()
    second = FakeSocket()

    wrap_fake(transport, first, make_binding())
    wrap_fake(transport, second, make_binding())

    assert context.wrap_socket.call_count == 2
    assert transport.context is context


# Handshake timeout regression tests


def test_default_handshake_timeout() -> None:
    """The default handshake timeout is five seconds."""
    transport = VerifiedTLSTransport()

    assert transport.handshake_timeout == 5.0


@pytest.mark.parametrize(
    "timeout",
    [0.1, 1, 2.5, 5.0, 30, 60.0],
)
def test_valid_handshake_timeout(timeout: float) -> None:
    """Supported finite timeouts are accepted."""
    transport = VerifiedTLSTransport(
        handshake_timeout=timeout,
    )

    assert transport.handshake_timeout == float(timeout)


@pytest.mark.parametrize(
    "timeout",
    [0, -1, -0.01, 60.01, 61, 1000],
)
def test_out_of_range_handshake_timeout(
    timeout: float,
) -> None:
    """Zero, negative and excessive timeouts are rejected."""
    with pytest.raises(
        AuthorizationError,
        match="handshake_timeout",
    ):
        VerifiedTLSTransport(
            handshake_timeout=timeout,
        )


@pytest.mark.parametrize(
    "timeout",
    [
        True,
        False,
        None,
        "5",
        float("nan"),
        float("inf"),
        -float("inf"),
    ],
)
def test_invalid_handshake_timeout_type(
    timeout: object,
) -> None:
    """Invalid types and nonfinite values are rejected."""
    with pytest.raises(
        TypeError,
        match="handshake_timeout",
    ):
        VerifiedTLSTransport(
            handshake_timeout=timeout,  # type: ignore[arg-type]
        )


def test_timeout_is_finite() -> None:
    """The configured timeout cannot be infinite."""
    transport = VerifiedTLSTransport(
        handshake_timeout=5.0,
    )

    assert math.isfinite(transport.handshake_timeout)


def test_timeout_applied_before_tls_handshake() -> None:
    """The timeout is configured before TLS wrapping begins."""
    connection = TimedFakeSocket()
    context = make_context()
    transport = make_transport(context)

    def verify_timeout(*args: object, **kwargs: object) -> object:
        assert connection.timeout_values == [5.0]
        assert connection.events == [
            "getpeername",
            "settimeout",
        ]
        return object()

    context.wrap_socket.side_effect = verify_timeout

    wrap_fake(
        transport,
        connection,
        make_binding(),
    )

    assert connection.closed is False
    context.wrap_socket.assert_called_once()


def test_custom_timeout_applied_to_socket() -> None:
    """A configured timeout reaches the underlying socket."""
    connection = TimedFakeSocket()
    context = make_context()

    with patch(
        "scopeforgex.tls_transport.create_tls_context",
        return_value=context,
    ):
        transport = VerifiedTLSTransport(
            handshake_timeout=12.5,
        )

    wrap_fake(
        transport,
        connection,
        make_binding(),
    )

    assert connection.timeout_values == [12.5]
    assert connection.closed is False


def test_timeout_configuration_failure_closes_socket() -> None:
    """Failure to configure a timeout closes the connection."""
    connection = TimedFakeSocket(
        timeout_error=OSError("timeout configuration failed"),
    )
    context = make_context()

    with pytest.raises(
        OSError,
        match="timeout configuration failed",
    ):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.closed is True
    assert connection.close_calls == 1
    context.wrap_socket.assert_not_called()


def test_timeout_error_closes_socket() -> None:
    """A simulated TLS handshake timeout closes the connection."""
    connection = TimedFakeSocket()
    context = make_context()
    context.wrap_socket.side_effect = TimeoutError(
        "TLS handshake timed out"
    )

    with pytest.raises(
        TimeoutError,
        match="TLS handshake timed out",
    ):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.timeout_values == [5.0]
    assert connection.closed is True


def test_peer_rejection_does_not_apply_timeout() -> None:
    """Peer authorization fails before timeout configuration."""
    connection = TimedFakeSocket()
    connection.peer_address = "198.51.100.10"
    context = make_context()

    with pytest.raises(AuthorizationError, match="peer"):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.timeout_values == []
    assert connection.closed is True
    context.wrap_socket.assert_not_called()


def test_insecure_context_does_not_apply_timeout() -> None:
    """TLS security checks precede timeout configuration."""
    connection = TimedFakeSocket()
    context = make_context()
    context.check_hostname = False

    with pytest.raises(
        AuthorizationError,
        match="verification",
    ):
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    assert connection.timeout_values == []
    assert connection.closed is True
    context.wrap_socket.assert_not_called()


def test_timeout_does_not_trigger_dns_resolution() -> None:
    """Timeout configuration must not initiate DNS resolution."""
    connection = TimedFakeSocket()
    context = make_context()

    with patch(
        "socket.getaddrinfo",
        side_effect=AssertionError("unexpected DNS"),
    ) as dns:
        wrap_fake(
            make_transport(context),
            connection,
            make_binding(),
        )

    dns.assert_not_called()
    assert connection.timeout_values == [5.0]


def test_timeout_configuration_is_per_connection() -> None:
    """Each wrapped connection receives its own timeout."""
    context = make_context()
    transport = make_transport(context)

    first = TimedFakeSocket()
    second = TimedFakeSocket()

    wrap_fake(transport, first, make_binding())
    wrap_fake(transport, second, make_binding())

    assert first.timeout_values == [5.0]
    assert second.timeout_values == [5.0]
    assert context.wrap_socket.call_count == 2
