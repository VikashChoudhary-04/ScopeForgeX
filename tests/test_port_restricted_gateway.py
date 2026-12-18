
"""Isolated tests for the port-restricted TCP execution gateway.

All TCP connections are mocked. No real network I/O is performed.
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
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.port_restricted_gateway import PortRestrictedTCPGateway
from scopeforgex.tcp_gateway import TCPExecutionGateway
from scopeforgex.tcp_transport import PinnedTCPTransport


def make_authorization(
    *targets: str,
) -> AssessmentAuthorization:
    """Build an acknowledged authorization declaration."""
    return AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=targets,
    )


def make_gateway(
    *ports: int,
) -> PortRestrictedTCPGateway:
    """Create a port-restricted gateway with hostname/IP scope."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
    )

    return PortRestrictedTCPGateway(
        gateway=gateway,
        port_policy=TCPPortPolicy(allowed_ports=ports),
    )


def make_binding(
    hostname: str = "example.com",
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    """Create a destination binding for policy checks."""
    return ConnectionBinding(
        hostname=hostname,
        address=ip_address(address),
        port=port,
    )


def test_construction_does_not_connect() -> None:
    """Constructing a gateway must not initiate network traffic."""
    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted = make_gateway(80, 443)

    assert restricted.port_policy.allowed_ports == (80, 443)
    connect.assert_not_called()


@pytest.mark.parametrize("port", [80, 443, 8443])
def test_authorized_ports_reach_transport(port: int) -> None:
    """Explicitly allowed ports reach the pinned TCP transport."""
    restricted = make_gateway(80, 443, 8443)
    binding = make_binding(port=port)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted.connect(binding)

    connect.assert_called_once_with(binding)


@pytest.mark.parametrize(
    "port",
    [1, 21, 22, 25, 3306, 5432, 65535],
)
def test_unauthorized_ports_never_connect(port: int) -> None:
    """Ports outside the allowlist never reach TCP execution."""
    restricted = make_gateway(80, 443)
    binding = make_binding(port=port)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="port",
        ):
            restricted.connect(binding)

    connect.assert_not_called()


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
    """Port authorization cannot bypass hostname authorization."""
    restricted = make_gateway(443)
    binding = make_binding(hostname=hostname)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="hostname",
        ):
            restricted.connect(binding)

    connect.assert_not_called()


@pytest.mark.parametrize(
    "address",
    [
        "198.51.100.10",
        "203.0.113.10",
        "127.0.0.1",
        "10.0.0.1",
        "::1",
        "fe80::1",
    ],
)
def test_out_of_scope_ip_never_connects(address: str) -> None:
    """Port authorization cannot bypass IP authorization."""
    restricted = make_gateway(443)
    binding = make_binding(address=address)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            restricted.connect(binding)

    connect.assert_not_called()


def test_ipv6_authorized_port_connects() -> None:
    """IPv6 and port authorization work together."""
    restricted = make_gateway(8443)
    binding = make_binding(
        address="2001:db8::10",
        port=8443,
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted.connect(binding)

    connect.assert_called_once_with(binding)


def test_hostname_only_scope_still_rejected() -> None:
    """A port allowlist does not replace IP authorization."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization("example.com"),
    )
    restricted = PortRestrictedTCPGateway(
        gateway=gateway,
        port_policy=TCPPortPolicy((443,)),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            restricted.connect(make_binding())

    connect.assert_not_called()


def test_ip_only_scope_still_rejected() -> None:
    """A port allowlist does not replace hostname authorization."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization("192.0.2.0/24"),
    )
    restricted = PortRestrictedTCPGateway(
        gateway=gateway,
        port_policy=TCPPortPolicy((443,)),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError, match="hostname"):
            restricted.connect(make_binding())

    connect.assert_not_called()


def test_invalid_gateway_type_rejected() -> None:
    """A valid TCP execution gateway is mandatory."""
    with pytest.raises(TypeError, match="gateway"):
        PortRestrictedTCPGateway(
            gateway=None,  # type: ignore[arg-type]
            port_policy=TCPPortPolicy((443,)),
        )


def test_invalid_port_policy_type_rejected() -> None:
    """A valid TCP port policy is mandatory."""
    with pytest.raises(TypeError, match="port_policy"):
        PortRestrictedTCPGateway(
            gateway=TCPExecutionGateway(
                authorization=make_authorization(
                    "example.com",
                    "192.0.2.0/24",
                ),
            ),
            port_policy=None,  # type: ignore[arg-type]
        )


def test_invalid_binding_rejected_before_tcp() -> None:
    """Non-binding inputs never reach the transport."""
    restricted = make_gateway(443)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(TypeError, match="binding"):
            restricted.connect(None)  # type: ignore[arg-type]

    connect.assert_not_called()


def test_transport_failure_propagates() -> None:
    """A TCP failure must not be silently suppressed."""
    restricted = make_gateway(443)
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
            restricted.connect(binding)

    connect.assert_called_once_with(binding)


def test_binding_identity_preserved() -> None:
    """The exact authorized binding reaches the TCP transport."""
    restricted = make_gateway(443)
    binding = make_binding("example.com", "192.0.2.25", 443)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted.connect(binding)

    forwarded = connect.call_args.args[0]

    assert forwarded is binding
    assert forwarded.hostname == "example.com"
    assert forwarded.address == ip_address("192.0.2.25")
    assert forwarded.port == 443


def test_restricted_gateway_is_immutable() -> None:
    """The declared port policy cannot be reassigned."""
    restricted = make_gateway(80, 443)

    with pytest.raises(FrozenInstanceError):
        restricted.port_policy = TCPPortPolicy(  # type: ignore[misc]
            (22,)
        )


def test_unauthorized_port_preserves_policy() -> None:
    """Rejected requests do not modify the allowlist."""
    restricted = make_gateway(80, 443)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            restricted.connect(make_binding(port=3306))

    assert restricted.port_policy.allowed_ports == (80, 443)
    connect.assert_not_called()


def test_missing_gateway_policy_is_propagated() -> None:
    """A missing inner policy is replaced with the explicit allowlist."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )
    policy = TCPPortPolicy((443,))

    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted = PortRestrictedTCPGateway(
            gateway=gateway,
            port_policy=policy,
        )

    assert gateway.port_policy is None
    assert restricted.gateway is not gateway
    assert restricted.gateway.port_policy is policy
    assert restricted.gateway.authorization is gateway.authorization
    assert restricted.gateway.timeout == gateway.timeout
    connect.assert_not_called()


def test_matching_gateway_policy_is_reused() -> None:
    """Matching policies preserve the existing gateway instance."""
    policy = TCPPortPolicy((80, 443))
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        port_policy=policy,
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted = PortRestrictedTCPGateway(
            gateway=gateway,
            port_policy=policy,
        )

    assert restricted.gateway is gateway
    assert restricted.gateway.port_policy is policy
    connect.assert_not_called()


def test_equal_gateway_policy_is_accepted() -> None:
    """Equivalent independently created policies are compatible."""
    inner_policy = TCPPortPolicy((80, 443))
    outer_policy = TCPPortPolicy((80, 443))
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        port_policy=inner_policy,
    )

    restricted = PortRestrictedTCPGateway(
        gateway=gateway,
        port_policy=outer_policy,
    )

    assert restricted.gateway is gateway
    assert restricted.gateway.port_policy is inner_policy


@pytest.mark.parametrize(
    ("inner_ports", "outer_ports"),
    [
        ((443,), (80, 443)),
        ((80, 443), (443,)),
        ((80,), (443,)),
        ((80, 443), (443, 80)),
    ],
)
def test_conflicting_gateway_policies_rejected(
    inner_ports: tuple[int, ...],
    outer_ports: tuple[int, ...],
) -> None:
    """Different policies must never silently broaden scope."""
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        port_policy=TCPPortPolicy(inner_ports),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="conflicting TCP destination-port policies",
        ):
            PortRestrictedTCPGateway(
                gateway=gateway,
                port_policy=TCPPortPolicy(outer_ports),
            )

    assert gateway.port_policy is not None
    assert gateway.port_policy.allowed_ports == inner_ports
    connect.assert_not_called()


def test_propagated_policy_rejects_unlisted_port() -> None:
    """The inner gateway independently enforces the propagated policy."""
    restricted = make_gateway(443)
    binding = make_binding(port=80)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError, match="port"):
            restricted.gateway.connect(binding)

    connect.assert_not_called()


def test_propagated_policy_allows_listed_port() -> None:
    """The inner gateway can execute an explicitly authorized binding."""
    restricted = make_gateway(443)
    binding = make_binding()

    with patch.object(PinnedTCPTransport, "connect") as connect:
        restricted.gateway.connect(binding)

    connect.assert_called_once_with(binding)
