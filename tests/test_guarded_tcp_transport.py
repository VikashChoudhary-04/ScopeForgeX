
"""Isolated regression tests for guarded TCP transport.

All tests use a fake transport. No network I/O is performed.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.guarded_tcp_transport import GuardedTCPTransport
from scopeforgex.tcp_transport import PinnedTCPTransport


class RecordingTCPTransport(PinnedTCPTransport):
    """Record delegated bindings without opening sockets."""

    def connect(self, binding: ConnectionBinding) -> None:
        """Record a connection request instead of executing it."""
        self.calls.append(binding)  # type: ignore[attr-defined]


def make_transport() -> RecordingTCPTransport:
    """Create a recording transport with isolated call storage."""
    transport = RecordingTCPTransport()
    object.__setattr__(transport, "calls", [])
    return transport


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Build a declared authorization scope."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def make_binding(
    hostname: str = "example.com",
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    """Construct a binding directly to test execution-time checks."""
    return ConnectionBinding(
        hostname=hostname,
        address=ip_address(address),
        port=port,
    )


def test_authorized_ipv4_connection_delegated() -> None:
    """An authorized hostname and IPv4 reach the transport."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        transport=transport,
    )
    binding = make_binding()

    guard.connect(binding)

    assert transport.calls == [binding]  # type: ignore[attr-defined]


def test_authorized_ipv6_connection_delegated() -> None:
    """An authorized hostname and IPv6 reach the transport."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization(
            "example.com",
            "2001:db8::/32",
        ),
        transport=transport,
    )
    binding = make_binding(address="2001:db8::10")

    guard.connect(binding)

    assert transport.calls == [binding]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "hostname",
    [
        "other.example.com",
        "sub.example.com",
        "example.org",
        "example.com.evil.test",
    ],
)
def test_out_of_scope_hostname_never_delegated(
    hostname: str,
) -> None:
    """Unauthorized hostnames are rejected before TCP execution."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        transport=transport,
    )

    with pytest.raises(AuthorizationError, match="hostname"):
        guard.connect(make_binding(hostname=hostname))

    assert transport.calls == []  # type: ignore[attr-defined]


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
def test_out_of_scope_ip_never_delegated(address: str) -> None:
    """Unauthorized destination IPs are rejected before TCP."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        transport=transport,
    )

    with pytest.raises(AuthorizationError):
        guard.connect(make_binding(address=address))

    assert transport.calls == []  # type: ignore[attr-defined]


def test_hostname_only_scope_cannot_authorize_tcp() -> None:
    """Hostname authorization alone is insufficient."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization("example.com"),
        transport=transport,
    )

    with pytest.raises(AuthorizationError):
        guard.connect(make_binding())

    assert transport.calls == []  # type: ignore[attr-defined]


def test_ip_only_scope_cannot_authorize_hostname() -> None:
    """IP authorization alone is insufficient."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization("192.0.2.0/24"),
        transport=transport,
    )

    with pytest.raises(AuthorizationError, match="hostname"):
        guard.connect(make_binding())

    assert transport.calls == []  # type: ignore[attr-defined]


def test_unacknowledged_authorization_rejected() -> None:
    """An unacknowledged authorization cannot create the guard."""
    transport = make_transport()

    with pytest.raises(AuthorizationError, match="acknowledgement"):
        GuardedTCPTransport(
            authorization=make_authorization(
                "example.com",
                "192.0.2.0/24",
                acknowledged=False,
            ),
            transport=transport,
        )

    assert transport.calls == []  # type: ignore[attr-defined]


def test_invalid_binding_rejected_before_transport() -> None:
    """Non-binding inputs never reach the transport."""
    transport = make_transport()
    guard = GuardedTCPTransport(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        transport=transport,
    )

    with pytest.raises(TypeError, match="binding"):
        guard.connect(None)  # type: ignore[arg-type]

    assert transport.calls == []  # type: ignore[attr-defined]


def test_invalid_authorization_type_rejected() -> None:
    """A valid authorization object is mandatory."""
    with pytest.raises(TypeError, match="authorization"):
        GuardedTCPTransport(
            authorization=None,  # type: ignore[arg-type]
        )


def test_invalid_transport_type_rejected() -> None:
    """The guard requires a pinned TCP transport."""
    with pytest.raises(TypeError, match="transport"):
        GuardedTCPTransport(
            authorization=make_authorization(
                "example.com",
                "192.0.2.0/24",
            ),
            transport=None,  # type: ignore[arg-type]
        )


def test_guard_is_immutable() -> None:
    """The guard's authorization cannot be reassigned."""
    guard = GuardedTCPTransport(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        transport=make_transport(),
    )

    with pytest.raises(FrozenInstanceError):
        guard.authorization = make_authorization(  # type: ignore[misc]
            "other.example.com",
            "198.51.100.0/24",
        )
