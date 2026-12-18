
"""Offline regression tests for DNS-provenance HTTP execution.

The underlying HTTP execution gateway is mocked in delegation
tests. No real DNS queries, TCP connections, or HTTP requests occur.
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
from scopeforgex.dns_policy import AuthorizedResolution
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_dns_provenance import HTTPDNSProvenance
from scopeforgex.http_execution_gateway import HTTPExecutionGateway
from scopeforgex.http_url_policy import HTTPDestination
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.provenance_http_gateway import ProvenanceHTTPGateway
from scopeforgex.tcp_gateway import TCPExecutionGateway


def make_gateway(
    *,
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443, 8443),
) -> ProvenanceHTTPGateway:
    """Build a gateway with matching HTTP and TCP policies."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=targets,
    )
    policy = TCPPortPolicy(allowed_ports=ports)

    http_gateway = HTTPExecutionGateway(
        authorization=authorization,
        port_policy=policy,
        tcp_gateway=TCPExecutionGateway(
            authorization=authorization,
            port_policy=policy,
        ),
    )

    return ProvenanceHTTPGateway(gateway=http_gateway)


def make_plan(
    *,
    hostname: str = "example.com",
    binding_hostname: str | None = None,
    address: str = "192.0.2.10",
    scheme: str = "https",
    port: int = 443,
    binding_port: int | None = None,
    path: str = "/",
) -> HTTPConnectionPlan:
    """Build HTTP destination and pinned TCP binding metadata."""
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
            address=ip_address(address),
            port=port if binding_port is None else binding_port,
        ),
    )


def make_resolution(
    *addresses: str,
    hostname: str = "example.com",
) -> AuthorizedResolution:
    """Build supplied DNS evidence without performing DNS lookup."""
    return AuthorizedResolution(
        hostname=hostname,
        addresses=tuple(ip_address(value) for value in addresses),
    )


def test_valid_provenance_delegates_once() -> None:
    """Valid DNS evidence allows exactly one HTTP gateway call."""
    gateway = make_gateway()
    plan = make_plan()
    resolution = make_resolution("192.0.2.10")

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        gateway.connect(plan, resolution)

    connect.assert_called_once_with(gateway.gateway, plan)


def test_validate_returns_provenance_record() -> None:
    """The validation method returns the checked plan and evidence."""
    gateway = make_gateway()
    plan = make_plan()
    resolution = make_resolution("192.0.2.10")

    result = gateway.validate(plan, resolution)

    assert isinstance(result, HTTPDNSProvenance)
    assert result.plan == plan
    assert result.resolution == resolution


def test_multiple_authorized_answers_delegate() -> None:
    """The selected address may be any authorized DNS answer."""
    gateway = make_gateway()
    plan = make_plan(address="192.0.2.11")
    resolution = make_resolution(
        "192.0.2.10",
        "192.0.2.11",
    )

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        gateway.connect(plan, resolution)

    connect.assert_called_once_with(gateway.gateway, plan)


def test_authorized_ipv6_delegates() -> None:
    """IPv6 DNS evidence can authorize a pinned IPv6 binding."""
    gateway = make_gateway()
    plan = make_plan(address="2001:db8::10")
    resolution = make_resolution("2001:db8::10")

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        gateway.connect(plan, resolution)

    connect.assert_called_once()


@pytest.mark.parametrize(
    "address",
    [
        "192.0.2.11",
        "192.0.2.200",
        "2001:db8::10",
    ],
)
def test_missing_selected_ip_blocks_delegation(
    address: str,
) -> None:
    """An in-scope IP not in DNS evidence cannot be executed."""
    gateway = make_gateway()
    plan = make_plan(address=address)
    resolution = make_resolution("192.0.2.10")

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(plan, resolution)

    connect.assert_not_called()


@pytest.mark.parametrize(
    "addresses",
    [
        ("198.51.100.10",),
        ("192.0.2.10", "198.51.100.10"),
        ("127.0.0.1",),
        ("::1",),
        ("fe80::1",),
    ],
)
def test_out_of_scope_dns_answers_block_delegation(
    addresses: tuple[str, ...],
) -> None:
    """Every DNS answer must be authorized before execution."""
    gateway = make_gateway()
    plan = make_plan()
    resolution = make_resolution(*addresses)

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(plan, resolution)

    connect.assert_not_called()


def test_empty_dns_evidence_blocks_delegation() -> None:
    """Empty DNS evidence cannot authorize a connection."""
    gateway = make_gateway()

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(make_plan(), make_resolution())

    connect.assert_not_called()


def test_duplicate_dns_answers_block_delegation() -> None:
    """Repeated DNS addresses must fail revalidation."""
    gateway = make_gateway()
    resolution = make_resolution(
        "192.0.2.10",
        "192.0.2.10",
    )

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(make_plan(), resolution)

    connect.assert_not_called()


def test_mismatched_dns_hostname_blocks_delegation() -> None:
    """DNS evidence for another hostname cannot be reused."""
    gateway = make_gateway()
    resolution = make_resolution(
        "192.0.2.10",
        hostname="other.example.com",
    )

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError, match="hostname"):
            gateway.connect(make_plan(), resolution)

    connect.assert_not_called()


def test_mismatched_binding_hostname_blocks_delegation() -> None:
    """TCP hostname substitution must be rejected."""
    gateway = make_gateway()
    plan = make_plan(binding_hostname="other.example.com")

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError, match="hostname"):
            gateway.connect(
                plan,
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_mismatched_binding_port_blocks_delegation() -> None:
    """The TCP binding must use the authorized HTTP port."""
    gateway = make_gateway()
    plan = make_plan(binding_port=8443)

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError, match="port"):
            gateway.connect(
                plan,
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


@pytest.mark.parametrize("port", [22, 8080, 9000])
def test_unauthorized_ports_block_delegation(port: int) -> None:
    """A DNS match does not override destination-port policy."""
    gateway = make_gateway()
    plan = make_plan(port=port)

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(
                plan,
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


@pytest.mark.parametrize(
    "scheme",
    ["ftp", "file", "javascript"],
)
def test_unsupported_schemes_block_delegation(
    scheme: str,
) -> None:
    """DNS evidence cannot authorize unsupported URL schemes."""
    gateway = make_gateway()
    plan = make_plan(scheme=scheme)

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(
                plan,
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_out_of_scope_http_hostname_blocks_delegation() -> None:
    """The destination hostname requires explicit authorization."""
    gateway = make_gateway()
    plan = make_plan(hostname="evil.test")

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(
                plan,
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_hostname_only_scope_blocks_delegation() -> None:
    """Hostname authorization alone cannot authorize the IP."""
    gateway = make_gateway(targets=("example.com",))

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(
                make_plan(),
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_ip_only_scope_blocks_delegation() -> None:
    """IP authorization alone cannot authorize the hostname."""
    gateway = make_gateway(targets=("192.0.2.0/24",))

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(
                make_plan(),
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_invalid_url_metadata_blocks_delegation() -> None:
    """Malformed HTTP URL metadata must fail closed."""
    gateway = make_gateway()
    plan = make_plan(path="/bad path")

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            gateway.connect(
                plan,
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_invalid_plan_type_blocks_delegation() -> None:
    """A non-plan object cannot reach the HTTP gateway."""
    gateway = make_gateway()

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(TypeError, match="plan"):
            gateway.connect(
                None,  # type: ignore[arg-type]
                make_resolution("192.0.2.10"),
            )

    connect.assert_not_called()


def test_invalid_resolution_type_blocks_delegation() -> None:
    """A missing resolution record cannot authorize execution."""
    gateway = make_gateway()

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(TypeError, match="resolution"):
            gateway.connect(
                make_plan(),
                None,  # type: ignore[arg-type]
            )

    connect.assert_not_called()


def test_invalid_gateway_type_rejected() -> None:
    """The wrapper requires an HTTP execution gateway."""
    with pytest.raises(TypeError, match="gateway"):
        ProvenanceHTTPGateway(
            gateway=None,  # type: ignore[arg-type]
        )


def test_gateway_is_immutable() -> None:
    """The configured gateway reference cannot be reassigned."""
    gateway = make_gateway()

    with pytest.raises(FrozenInstanceError):
        gateway.gateway = None  # type: ignore[misc]


def test_validation_does_not_delegate() -> None:
    """Calling validate alone must never execute a connection."""
    gateway = make_gateway()

    with patch.object(
        HTTPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = gateway.validate(
            make_plan(),
            make_resolution("192.0.2.10"),
        )

    assert isinstance(result, HTTPDNSProvenance)
    connect.assert_not_called()


def test_no_network_io_during_validation() -> None:
    """Provenance validation is entirely offline."""
    gateway = make_gateway()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
    ):
        gateway.validate(
            make_plan(),
            make_resolution("192.0.2.10"),
        )

    dns.assert_not_called()
    socket.assert_not_called()


def test_no_network_io_with_mocked_delegation() -> None:
    """A mocked execution boundary prevents network activity."""
    gateway = make_gateway()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
        patch.object(
            HTTPExecutionGateway,
            "connect",
            autospec=True,
        ) as connect,
    ):
        gateway.connect(
            make_plan(),
            make_resolution("192.0.2.10"),
        )

    connect.assert_called_once()
    dns.assert_not_called()
    socket.assert_not_called()
