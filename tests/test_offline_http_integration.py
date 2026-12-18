
"""Offline integration tests for the authorized HTTP TCP workflow.

Exercise URL authorization, static DNS resolution, IP pinning,
DNS provenance, and execution gateway delegation together.

All TCP connections are mocked. No real network access occurs.
"""

from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_execution_coordinator import HTTPExecutionCoordinator
from scopeforgex.http_execution_gateway import HTTPExecutionGateway
from scopeforgex.http_preparation import HTTPConnectionPreparer
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.provenance_http_gateway import ProvenanceHTTPGateway
from scopeforgex.static_dns_resolver import (
    StaticDNSRecord,
    StaticDNSResolver,
)
from scopeforgex.tcp_gateway import TCPExecutionGateway


def make_coordinator(
    *,
    hostname: str = "example.com",
    addresses: tuple[str, ...] = ("192.0.2.10",),
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443),
) -> HTTPExecutionCoordinator:
    """Build a complete offline HTTP connection workflow."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=targets,
    )
    port_policy = TCPPortPolicy(allowed_ports=ports)

    resolver = StaticDNSResolver(
        records=(
            StaticDNSRecord(
                hostname=hostname,
                addresses=addresses,
            ),
        ),
    )

    preparer = HTTPConnectionPreparer(
        authorization=authorization,
        port_policy=port_policy,
        resolver=resolver,
    )

    tcp_gateway = TCPExecutionGateway(
        authorization=authorization,
        port_policy=port_policy,
    )

    http_gateway = HTTPExecutionGateway(
        authorization=authorization,
        port_policy=port_policy,
        tcp_gateway=tcp_gateway,
    )

    provenance_gateway = ProvenanceHTTPGateway(
        gateway=http_gateway,
    )

    return HTTPExecutionCoordinator(
        preparer=preparer,
        gateway=provenance_gateway,
    )


def test_complete_authorized_https_workflow() -> None:
    """An authorized HTTPS destination reaches the pinned TCP gateway."""
    coordinator = make_coordinator()

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute(
            "https://example.com/report?format=json"
        )

    assert result.plan.destination.scheme == "https"
    assert result.plan.destination.hostname == "example.com"
    assert result.plan.destination.port == 443
    assert result.plan.binding.hostname == "example.com"
    assert result.plan.binding.address == ip_address("192.0.2.10")
    assert result.plan.binding.port == 443
    assert result.resolution.addresses == (ip_address("192.0.2.10"),)

    connect.assert_called_once_with(
        coordinator.gateway.gateway.tcp_gateway,
        result.plan.binding,
    )


def test_complete_authorized_http_workflow() -> None:
    """Authorized HTTP traffic uses the explicitly allowed port."""
    coordinator = make_coordinator()

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute("http://example.com/")

    assert result.plan.destination.scheme == "http"
    assert result.plan.binding.port == 80
    connect.assert_called_once()


def test_authorized_ipv6_workflow() -> None:
    """An authorized IPv6 DNS answer remains pinned through execution."""
    coordinator = make_coordinator(
        addresses=("2001:db8::10",),
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute("https://example.com/")

    assert result.plan.binding.address == ip_address("2001:db8::10")
    connect.assert_called_once()


def test_second_authorized_dns_address_can_be_selected() -> None:
    """Selection preserves the chosen address and complete DNS evidence."""
    coordinator = make_coordinator(
        addresses=("192.0.2.10", "192.0.2.11"),
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute(
            "https://example.com/",
            address_index=1,
        )

    assert result.plan.binding.address == ip_address("192.0.2.11")
    assert result.resolution.addresses == (
        ip_address("192.0.2.10"),
        ip_address("192.0.2.11"),
    )
    connect.assert_called_once()


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "https://example.com:8080/",
        "ftp://example.com/",
        "https://user@example.com/",
    ],
)
def test_unauthorized_destinations_never_reach_tcp(
    url: str,
) -> None:
    """URL authorization failures block the TCP execution boundary."""
    coordinator = make_coordinator()

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute(url)

    connect.assert_not_called()


def test_unknown_static_hostname_fails_closed() -> None:
    """Missing DNS fixtures cannot fall back to live DNS."""
    coordinator = make_coordinator(
        hostname="other.example.com",
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    connect.assert_not_called()


def test_out_of_scope_dns_address_blocks_tcp() -> None:
    """A resolved address outside authorized IP ranges blocks execution."""
    coordinator = make_coordinator(
        addresses=("198.51.100.10",),
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    connect.assert_not_called()


def test_mixed_dns_answers_block_tcp() -> None:
    """One unauthorized DNS answer invalidates the entire resolution."""
    coordinator = make_coordinator(
        addresses=("192.0.2.10", "198.51.100.10"),
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    connect.assert_not_called()


def test_hostname_only_scope_blocks_tcp() -> None:
    """Hostname scope alone does not authorize a resolved IP."""
    coordinator = make_coordinator(
        targets=("example.com",),
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    connect.assert_not_called()


def test_ip_only_scope_blocks_tcp() -> None:
    """An authorized IP range does not authorize an arbitrary hostname."""
    coordinator = make_coordinator(
        targets=("192.0.2.0/24",),
    )

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    connect.assert_not_called()


def test_preparation_never_connects() -> None:
    """Preparing a valid connection cannot reach the TCP gateway."""
    coordinator = make_coordinator()

    with patch.object(
        TCPExecutionGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.prepare("https://example.com/")

    assert result.plan.binding.address == ip_address("192.0.2.10")
    connect.assert_not_called()


def test_full_workflow_avoids_system_dns_and_real_sockets() -> None:
    """Mocked execution and static resolution are completely offline."""
    coordinator = make_coordinator()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS"),
        ) as system_dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected TCP socket"),
        ) as socket,
        patch.object(
            TCPExecutionGateway,
            "connect",
            autospec=True,
        ) as connect,
    ):
        result = coordinator.execute("https://example.com/")

    assert result.plan.binding.address == ip_address("192.0.2.10")
    system_dns.assert_not_called()
    socket.assert_not_called()
    connect.assert_called_once()


def test_provenance_is_revalidated_before_tcp_delegation() -> None:
    """Real provenance validation must precede mocked TCP execution."""
    coordinator = make_coordinator()
    original_validate = ProvenanceHTTPGateway.validate
    events: list[str] = []

    def validation_spy(
        gateway: ProvenanceHTTPGateway,
        plan: object,
        resolution: object,
    ) -> object:
        """Observe validation while preserving its real behavior."""
        events.append("validate")
        return original_validate(
            gateway,
            plan=plan,  # type: ignore[arg-type]
            resolution=resolution,  # type: ignore[arg-type]
        )

    def tcp_spy(*args: object, **kwargs: object) -> None:
        """Record TCP delegation without opening a socket."""
        events.append("tcp")

    with (
        patch.object(
            ProvenanceHTTPGateway,
            "validate",
            autospec=True,
            side_effect=validation_spy,
        ) as validate,
        patch.object(
            TCPExecutionGateway,
            "connect",
            autospec=True,
            side_effect=tcp_spy,
        ) as connect,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected TCP socket"),
        ) as socket,
    ):
        result = coordinator.execute("https://example.com/")

    validate.assert_called_once_with(
        coordinator.gateway,
        plan=result.plan,
        resolution=result.resolution,
    )
    connect.assert_called_once_with(
        coordinator.gateway.gateway.tcp_gateway,
        result.plan.binding,
    )
    assert events == ["validate", "tcp"]
    socket.assert_not_called()
