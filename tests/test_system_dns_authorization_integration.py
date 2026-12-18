
"""Offline integration tests for authorized system DNS resolution.

Verify that hostname and port authorization precede system DNS,
that every returned IP is checked, and that TCP execution is
blocked whenever authorization or DNS validation fails.

All DNS and TCP operations are mocked.
"""

import socket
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
from scopeforgex.system_dns_resolver import SystemDNSResolver
from scopeforgex.tcp_gateway import TCPExecutionGateway


def ipv4(address: str) -> tuple[object, ...]:
    """Construct a mocked IPv4 getaddrinfo response."""
    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, 0),
    )


def ipv6(address: str) -> tuple[object, ...]:
    """Construct a mocked IPv6 getaddrinfo response."""
    return (
        socket.AF_INET6,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, 0, 0, 0),
    )


def make_coordinator(
    *,
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443),
    acknowledged: bool = True,
    max_addresses: int = 32,
) -> HTTPExecutionCoordinator:
    """Build an HTTP workflow using the system DNS adapter."""
    authorization = AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )
    port_policy = TCPPortPolicy(allowed_ports=ports)

    preparer = HTTPConnectionPreparer(
        authorization=authorization,
        port_policy=port_policy,
        resolver=SystemDNSResolver(max_addresses=max_addresses),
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

    return HTTPExecutionCoordinator(
        preparer=preparer,
        gateway=ProvenanceHTTPGateway(gateway=http_gateway),
    )


def test_authorized_hostname_resolves_once() -> None:
    """A permitted URL triggers exactly one system DNS lookup."""
    coordinator = make_coordinator()

    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4("192.0.2.10")],
    ) as lookup:
        result = coordinator.prepare("https://example.com/")

    assert result.plan.binding.address == ip_address("192.0.2.10")
    lookup.assert_called_once_with(
        "example.com",
        None,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "http://localhost/",
        "https://example.com:8080/",
        "ftp://example.com/",
        "https://user@example.com/",
    ],
)
def test_invalid_destination_never_queries_dns(
    url: str,
) -> None:
    """Invalid destinations are rejected before system DNS."""
    coordinator = make_coordinator()

    with patch("socket.getaddrinfo") as lookup:
        with pytest.raises(AuthorizationError):
            coordinator.prepare(url)

    lookup.assert_not_called()


def test_hostname_only_scope_rejects_resolved_ip() -> None:
    """Hostname permission does not grant arbitrary IP access."""
    coordinator = make_coordinator(targets=("example.com",))

    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4("192.0.2.10")],
    ) as lookup:
        with pytest.raises(AuthorizationError):
            coordinator.prepare("https://example.com/")

    lookup.assert_called_once()


def test_ip_only_scope_blocks_dns_lookup() -> None:
    """A hostname must be authorized before system DNS is invoked."""
    coordinator = make_coordinator(targets=("192.0.2.0/24",))

    with patch("socket.getaddrinfo") as lookup:
        with pytest.raises(AuthorizationError):
            coordinator.prepare("https://example.com/")

    lookup.assert_not_called()


def test_mixed_dns_answers_rejected() -> None:
    """Every DNS answer must be in scope, not only the selected IP."""
    coordinator = make_coordinator()

    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("198.51.100.10"),
        ],
    ):
        with pytest.raises(AuthorizationError):
            coordinator.prepare("https://example.com/")


def test_private_or_loopback_dns_answer_rejected() -> None:
    """Out-of-scope loopback addresses cannot be selected."""
    coordinator = make_coordinator()

    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4("127.0.0.1")],
    ):
        with pytest.raises(AuthorizationError):
            coordinator.prepare("https://example.com/")


def test_authorized_ipv6_answer_is_pinned() -> None:
    """A permitted IPv6 address remains bound to the destination."""
    coordinator = make_coordinator()

    with patch(
        "socket.getaddrinfo",
        return_value=[ipv6("2001:db8::10")],
    ):
        result = coordinator.prepare("https://example.com/")

    assert result.plan.binding.address == ip_address("2001:db8::10")


def test_dns_answer_limit_failure_blocks_preparation() -> None:
    """Too many unique DNS answers cannot produce a connection plan."""
    coordinator = make_coordinator(max_addresses=1)

    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("192.0.2.11"),
        ],
    ):
        with pytest.raises(AuthorizationError, match="count"):
            coordinator.prepare("https://example.com/")


def test_dns_lookup_failure_blocks_preparation() -> None:
    """DNS errors cannot produce a connection plan."""
    coordinator = make_coordinator()

    with patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror("lookup failed"),
    ):
        with pytest.raises(AuthorizationError, match="resolution failed"):
            coordinator.prepare("https://example.com/")


def test_authorized_execution_uses_pinned_ip() -> None:
    """A valid DNS answer reaches TCP execution without a new DNS lookup."""
    coordinator = make_coordinator()

    with (
        patch(
            "socket.getaddrinfo",
            return_value=[ipv4("192.0.2.10")],
        ) as lookup,
        patch.object(
            TCPExecutionGateway,
            "connect",
            autospec=True,
        ) as connect,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected real socket"),
        ) as socket_mock,
    ):
        result = coordinator.execute("https://example.com/")

    assert result.plan.binding.address == ip_address("192.0.2.10")
    lookup.assert_called_once()
    connect.assert_called_once_with(
        coordinator.gateway.gateway.tcp_gateway,
        result.plan.binding,
    )
    socket_mock.assert_not_called()


def test_out_of_scope_dns_answer_never_reaches_tcp() -> None:
    """Invalid DNS evidence must prevent TCP execution."""
    coordinator = make_coordinator()

    with (
        patch(
            "socket.getaddrinfo",
            return_value=[ipv4("198.51.100.10")],
        ) as lookup,
        patch.object(
            TCPExecutionGateway,
            "connect",
            autospec=True,
        ) as connect,
    ):
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    lookup.assert_called_once()
    connect.assert_not_called()


def test_unauthorized_url_never_reaches_dns_or_tcp() -> None:
    """URL authorization is the first network-related boundary."""
    coordinator = make_coordinator()

    with (
        patch("socket.getaddrinfo") as lookup,
        patch.object(
            TCPExecutionGateway,
            "connect",
            autospec=True,
        ) as connect,
    ):
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://evil.test/")

    lookup.assert_not_called()
    connect.assert_not_called()


def test_preparation_never_opens_tcp_socket() -> None:
    """System DNS preparation performs no application TCP connection."""
    coordinator = make_coordinator()

    with (
        patch(
            "socket.getaddrinfo",
            return_value=[ipv4("192.0.2.10")],
        ),
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket_mock,
    ):
        result = coordinator.prepare("https://example.com/")

    assert result.plan.binding.address == ip_address("192.0.2.10")
    socket_mock.assert_not_called()
