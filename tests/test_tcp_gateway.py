
"""Regression tests for the TCP execution gateway.

All TCP connections are mocked. No real network I/O occurs.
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
from scopeforgex.tcp_gateway import TCPExecutionGateway
from scopeforgex.tcp_transport import PinnedTCPTransport


AUTHORIZED_PORTS = (1, 22, 80, 443, 8080, 8443, 65535)


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def make_gateway(
    *,
    timeout: float = 5.0,
    ports: tuple[int, ...] = AUTHORIZED_PORTS,
) -> TCPExecutionGateway:
    return TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
        timeout=timeout,
        port_policy=TCPPortPolicy(ports),
    )


def make_binding(
    hostname: str = "example.com",
    address: str = "192.0.2.10",
    port: int = 443,
) -> ConnectionBinding:
    return ConnectionBinding(
        hostname=hostname,
        address=ip_address(address),
        port=port,
    )


def test_construction_does_not_connect() -> None:
    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway = make_gateway()

    assert gateway.port_policy is not None
    connect.assert_not_called()


def test_authorized_ipv4_connection_delegated() -> None:
    gateway = make_gateway()
    binding = make_binding()

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    connect.assert_called_once_with(binding)


def test_authorized_ipv6_connection_delegated() -> None:
    gateway = make_gateway()
    binding = make_binding(
        address="2001:db8::10",
        port=8443,
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    connect.assert_called_once_with(binding)


@pytest.mark.parametrize("port", AUTHORIZED_PORTS)
def test_explicitly_authorized_ports_preserved(port: int) -> None:
    gateway = make_gateway()
    binding = make_binding(port=port)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    connect.assert_called_once_with(binding)


@pytest.mark.parametrize("port", [21, 25, 3306, 5432, 9000])
def test_unauthorized_ports_never_connect(port: int) -> None:
    gateway = make_gateway()
    binding = make_binding(port=port)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="port",
        ):
            gateway.connect(binding)

    connect.assert_not_called()


def test_missing_port_policy_fails_closed() -> None:
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="destination-port authorization",
        ):
            gateway.connect(make_binding())

    connect.assert_not_called()


def test_missing_port_policy_does_not_block_construction() -> None:
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    assert gateway.port_policy is None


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
    gateway = make_gateway()
    binding = make_binding(hostname=hostname)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="hostname",
        ):
            gateway.connect(binding)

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
    gateway = make_gateway()
    binding = make_binding(address=address)

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(binding)

    connect.assert_not_called()


def test_hostname_only_scope_rejected() -> None:
    gateway = TCPExecutionGateway(
        authorization=make_authorization("example.com"),
        port_policy=TCPPortPolicy((443,)),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(make_binding())

    connect.assert_not_called()


def test_ip_only_scope_rejected() -> None:
    gateway = TCPExecutionGateway(
        authorization=make_authorization("192.0.2.0/24"),
        port_policy=TCPPortPolicy((443,)),
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(
            AuthorizationError,
            match="hostname",
        ):
            gateway.connect(make_binding())

    connect.assert_not_called()


def test_unacknowledged_authorization_rejected() -> None:
    authorization = make_authorization(
        "example.com",
        "192.0.2.0/24",
        acknowledged=False,
    )

    with pytest.raises(
        AuthorizationError,
        match="acknowledgement",
    ):
        TCPExecutionGateway(
            authorization=authorization,
            port_policy=TCPPortPolicy((443,)),
        )


def test_invalid_authorization_type_rejected() -> None:
    with pytest.raises(TypeError, match="authorization"):
        TCPExecutionGateway(
            authorization=None,  # type: ignore[arg-type]
            port_policy=TCPPortPolicy((443,)),
        )


@pytest.mark.parametrize(
    "policy",
    [
        "443",
        443,
        (443,),
        True,
    ],
)
def test_invalid_port_policy_type_rejected(
    policy: object,
) -> None:
    with pytest.raises(TypeError, match="port_policy"):
        TCPExecutionGateway(
            authorization=make_authorization(
                "example.com",
                "192.0.2.0/24",
            ),
            port_policy=policy,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "timeout",
    [0.0, -1.0, -5.0, 60.1, 120.0],
)
def test_invalid_timeouts_rejected(timeout: float) -> None:
    with pytest.raises(ValueError):
        make_gateway(timeout=timeout)


def test_invalid_binding_rejected_before_transport() -> None:
    gateway = make_gateway()

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(TypeError, match="binding"):
            gateway.connect(None)  # type: ignore[arg-type]

    connect.assert_not_called()


def test_transport_failure_propagates() -> None:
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
    gateway = make_gateway()
    binding = make_binding(
        address="192.0.2.25",
        port=8443,
    )

    with patch.object(PinnedTCPTransport, "connect") as connect:
        gateway.connect(binding)

    assert connect.call_args.args[0] is binding


def test_gateway_preserves_timeout() -> None:
    gateway = make_gateway(timeout=12.5)

    assert gateway.timeout == 12.5


def test_gateway_preserves_policy_identity() -> None:
    policy = TCPPortPolicy((80, 443))
    gateway = TCPExecutionGateway(
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
        port_policy=policy,
    )

    assert gateway.port_policy is policy


def test_gateway_is_immutable() -> None:
    gateway = make_gateway()

    with pytest.raises(FrozenInstanceError):
        gateway.port_policy = None  # type: ignore[misc]


def test_rejected_port_does_not_modify_policy() -> None:
    gateway = make_gateway(ports=(80, 443))

    with patch.object(PinnedTCPTransport, "connect") as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(make_binding(port=3306))

    assert gateway.port_policy is not None
    assert gateway.port_policy.allowed_ports == (80, 443)
    connect.assert_not_called()
