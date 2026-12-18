
"""Offline regression tests for HTTP execution-time authorization.

All TCP delegation is mocked. No real network connections occur.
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
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_execution_gateway import HTTPExecutionGateway
from scopeforgex.http_url_policy import HTTPDestination
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.tcp_gateway import TCPExecutionGateway


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Create explicit hostname and IP authorization."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def make_gateway(
    *,
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443, 8443),
) -> HTTPExecutionGateway:
    """Construct consistent HTTP and TCP execution policies."""
    authorization = make_authorization(*targets)
    port_policy = TCPPortPolicy(ports)

    return HTTPExecutionGateway(
        authorization=authorization,
        port_policy=port_policy,
        tcp_gateway=TCPExecutionGateway(
            authorization=authorization,
            port_policy=port_policy,
        ),
    )


def make_plan(
    *,
    scheme: str = "https",
    hostname: str = "example.com",
    port: int = 443,
    path: str = "/start",
    binding_hostname: str | None = None,
    binding_ip: str = "192.0.2.10",
    binding_port: int | None = None,
) -> HTTPConnectionPlan:
    """Construct connection metadata for boundary testing."""
    return HTTPConnectionPlan(
        destination=HTTPDestination(
            scheme=scheme,
            hostname=hostname,
            port=port,
            path_and_query=path,
        ),
        binding=ConnectionBinding(
            hostname=(
                hostname
                if binding_hostname is None
                else binding_hostname
            ),
            address=ip_address(binding_ip),
            port=port if binding_port is None else binding_port,
        ),
    )


def test_valid_plan_delegates_once() -> None:
    """An authorized plan reaches the existing TCP gateway."""
    gateway = make_gateway()
    plan = make_plan()

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        gateway.connect(plan)

    connect.assert_called_once_with(
        gateway.tcp_gateway,
        plan.binding,
    )


@pytest.mark.parametrize(
    ("scheme", "port"),
    [
        ("http", 80),
        ("https", 443),
        ("https", 8443),
    ],
)
def test_authorized_schemes_and_ports_delegate(
    scheme: str,
    port: int,
) -> None:
    """Approved HTTP and HTTPS destinations may reach TCP."""
    gateway = make_gateway()
    plan = make_plan(scheme=scheme, port=port)

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        gateway.connect(plan)

    connect.assert_called_once()


def test_authorized_ipv6_binding_delegates() -> None:
    """An explicitly authorized IPv6 destination may reach TCP."""
    gateway = make_gateway()
    plan = make_plan(binding_ip="2001:db8::10")

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        gateway.connect(plan)

    connect.assert_called_once()


@pytest.mark.parametrize(
    "hostname",
    [
        "evil.test",
        "sub.example.com",
        "localhost",
    ],
)
def test_out_of_scope_hostname_blocked(
    hostname: str,
) -> None:
    """An unauthorized URL hostname must not reach TCP."""
    gateway = make_gateway()
    plan = make_plan(hostname=hostname)

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(plan)

    connect.assert_not_called()


@pytest.mark.parametrize(
    "binding_ip",
    [
        "198.51.100.10",
        "127.0.0.1",
        "10.0.0.1",
        "::1",
        "fe80::1",
    ],
)
def test_out_of_scope_ip_blocked(
    binding_ip: str,
) -> None:
    """A pinned IP outside declared scope must not reach TCP."""
    gateway = make_gateway()
    plan = make_plan(binding_ip=binding_ip)

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(plan)

    connect.assert_not_called()


@pytest.mark.parametrize(
    "port",
    [22, 8080, 9000],
)
def test_out_of_scope_port_blocked(port: int) -> None:
    """An unapproved destination port must not reach TCP."""
    gateway = make_gateway()
    plan = make_plan(port=port)

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError, match="port"):
            gateway.connect(plan)

    connect.assert_not_called()


def test_mismatched_binding_hostname_blocked() -> None:
    """The TCP binding hostname must match the HTTP destination."""
    gateway = make_gateway()
    plan = make_plan(binding_hostname="api.example.com")

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError, match="hostname"):
            gateway.connect(plan)

    connect.assert_not_called()


def test_mismatched_binding_port_blocked() -> None:
    """The TCP binding port must match the HTTP destination."""
    gateway = make_gateway()
    plan = make_plan(binding_port=8443)

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError, match="port"):
            gateway.connect(plan)

    connect.assert_not_called()


@pytest.mark.parametrize(
    "scheme",
    ["ftp", "file", "javascript"],
)
def test_unsupported_http_scheme_blocked(
    scheme: str,
) -> None:
    """Only HTTP and HTTPS destinations are permitted."""
    gateway = make_gateway()
    plan = make_plan(scheme=scheme)

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(plan)

    connect.assert_not_called()


def test_conflicting_authorization_scopes_rejected() -> None:
    """HTTP and TCP gateways must share the same authorization."""
    http_authorization = make_authorization(
        "example.com",
        "192.0.2.0/24",
    )
    tcp_authorization = make_authorization(
        "example.com",
        "198.51.100.0/24",
    )
    ports = TCPPortPolicy((443,))

    with pytest.raises(AuthorizationError, match="conflicting"):
        HTTPExecutionGateway(
            authorization=http_authorization,
            port_policy=ports,
            tcp_gateway=TCPExecutionGateway(
                authorization=tcp_authorization,
                port_policy=ports,
            ),
        )


def test_conflicting_port_policies_rejected() -> None:
    """HTTP and TCP port policies must be equivalent."""
    authorization = make_authorization(
        "example.com",
        "192.0.2.0/24",
    )

    with pytest.raises(AuthorizationError, match="conflicting"):
        HTTPExecutionGateway(
            authorization=authorization,
            port_policy=TCPPortPolicy((443,)),
            tcp_gateway=TCPExecutionGateway(
                authorization=authorization,
                port_policy=TCPPortPolicy((80,)),
            ),
        )


def test_missing_tcp_port_policy_rejected() -> None:
    """A TCP gateway without explicit port scope cannot be used."""
    authorization = make_authorization(
        "example.com",
        "192.0.2.0/24",
    )

    with pytest.raises(AuthorizationError, match="conflicting"):
        HTTPExecutionGateway(
            authorization=authorization,
            port_policy=TCPPortPolicy((443,)),
            tcp_gateway=TCPExecutionGateway(
                authorization=authorization,
            ),
        )


def test_unacknowledged_authorization_rejected() -> None:
    """The underlying TCP gateway rejects unacknowledged scope."""
    authorization = make_authorization(
        "example.com",
        acknowledged=False,
    )

    with pytest.raises(AuthorizationError, match="acknowledgement"):
        TCPExecutionGateway(
            authorization=authorization,
            port_policy=TCPPortPolicy((443,)),
        )


def test_invalid_tcp_gateway_type_rejected() -> None:
    """An HTTP gateway requires a valid TCP execution gateway."""
    authorization = make_authorization(
        "example.com",
        "192.0.2.0/24",
    )

    with pytest.raises(TypeError, match="tcp_gateway"):
        HTTPExecutionGateway(
            authorization=authorization,
            port_policy=TCPPortPolicy((443,)),
            tcp_gateway=None,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "invalid_plan",
    [None, "https://example.com", 123],
)
def test_invalid_plan_type_rejected(
    invalid_plan: object,
) -> None:
    """Only structured HTTP connection plans can be executed."""
    gateway = make_gateway()

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(TypeError, match="plan"):
            gateway.connect(invalid_plan)  # type: ignore[arg-type]

    connect.assert_not_called()


def test_gateway_is_immutable() -> None:
    """The execution policy cannot be reassigned after creation."""
    gateway = make_gateway()

    with pytest.raises(FrozenInstanceError):
        gateway.port_policy = None  # type: ignore[misc]


def test_invalid_url_metadata_blocked() -> None:
    """Malformed URL metadata cannot bypass URL authorization."""
    gateway = make_gateway()
    plan = make_plan(path="/bad path")

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(plan)

    connect.assert_not_called()


def test_no_network_activity_in_boundary_tests() -> None:
    """A mocked TCP gateway prevents all real socket operations."""
    gateway = make_gateway()
    plan = make_plan()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket creation"),
        ) as socket,
        patch.object(
            TCPExecutionGateway,
            "connect",
            autospec=True,
        ) as connect,
    ):
        gateway.connect(plan)

    connect.assert_called_once()
    dns.assert_not_called()
    socket.assert_not_called()
