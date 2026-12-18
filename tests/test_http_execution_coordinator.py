
"""Offline regression tests for coordinated HTTP preparation and execution.

All DNS answers are supplied by a fake resolver. TCP execution is
mocked. No real DNS queries or network connections occur.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_dns_provenance import HTTPDNSProvenance
from scopeforgex.http_execution_coordinator import HTTPExecutionCoordinator
from scopeforgex.http_execution_gateway import HTTPExecutionGateway
from scopeforgex.http_preparation import HTTPConnectionPreparer
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.provenance_http_gateway import ProvenanceHTTPGateway
from scopeforgex.tcp_gateway import TCPExecutionGateway


class FakeResolver:
    """Supply deterministic DNS answers and record every lookup."""

    def __init__(self, *addresses: str) -> None:
        self.addresses = addresses
        self.calls: list[str] = []

    def resolve(self, hostname: str) -> tuple[str, ...]:
        self.calls.append(hostname)
        return self.addresses


def make_coordinator(
    resolver: FakeResolver,
    *,
    preparation_targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    execution_targets: tuple[str, ...] | None = None,
    preparation_ports: tuple[int, ...] = (80, 443, 8443),
    execution_ports: tuple[int, ...] | None = None,
) -> HTTPExecutionCoordinator:
    """Build preparation and execution components with explicit policies."""
    preparation_authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=preparation_targets,
    )
    execution_authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(
            preparation_targets
            if execution_targets is None
            else execution_targets
        ),
    )

    preparation_policy = TCPPortPolicy(preparation_ports)
    execution_policy = TCPPortPolicy(
        preparation_ports if execution_ports is None else execution_ports
    )

    preparer = HTTPConnectionPreparer(
        authorization=preparation_authorization,
        port_policy=preparation_policy,
        resolver=resolver,
    )

    tcp_gateway = TCPExecutionGateway(
        authorization=execution_authorization,
        port_policy=execution_policy,
    )
    http_gateway = HTTPExecutionGateway(
        authorization=execution_authorization,
        port_policy=execution_policy,
        tcp_gateway=tcp_gateway,
    )

    return HTTPExecutionCoordinator(
        preparer=preparer,
        gateway=ProvenanceHTTPGateway(gateway=http_gateway),
    )


def test_prepare_returns_validated_dns_provenance() -> None:
    """Preparation returns an authorized plan and its DNS evidence."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    result = coordinator.prepare("https://example.com/start")

    assert isinstance(result, HTTPDNSProvenance)
    assert result.plan.destination.hostname == "example.com"
    assert result.plan.binding.address == ip_address("192.0.2.10")
    assert result.resolution.addresses == (ip_address("192.0.2.10"),)
    assert resolver.calls == ["example.com"]


def test_prepare_does_not_delegate() -> None:
    """Preparation alone must never invoke the execution gateway."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        coordinator.prepare("https://example.com/")

    connect.assert_not_called()
    assert resolver.calls == ["example.com"]


def test_execute_delegates_validated_evidence_once() -> None:
    """Execution forwards the prepared plan and DNS evidence together."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute("https://example.com/start")

    connect.assert_called_once_with(
        coordinator.gateway,
        plan=result.plan,
        resolution=result.resolution,
    )
    assert resolver.calls == ["example.com"]


def test_execute_returns_same_evidence_as_delegated() -> None:
    """The returned provenance record matches the delegated evidence."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute("https://example.com/")

    delegated = connect.call_args.kwargs

    assert result.plan is delegated["plan"]
    assert result.resolution is delegated["resolution"]


@pytest.mark.parametrize(
    ("url", "expected_port"),
    [
        ("http://example.com/", 80),
        ("https://example.com/", 443),
        ("https://example.com:8443/", 8443),
    ],
)
def test_authorized_ports_delegate(
    url: str,
    expected_port: int,
) -> None:
    """Only explicitly allowed HTTP destination ports are executed."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute(url)

    assert result.plan.binding.port == expected_port
    connect.assert_called_once()
    assert resolver.calls == ["example.com"]


def test_selected_dns_address_is_preserved() -> None:
    """The selected IP remains pinned through the execution boundary."""
    resolver = FakeResolver("192.0.2.10", "192.0.2.11")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute(
            "https://example.com/",
            address_index=1,
        )

    assert result.plan.binding.address == ip_address("192.0.2.11")
    assert len(result.resolution.addresses) == 2
    connect.assert_called_once()
    assert resolver.calls == ["example.com"]


def test_ipv6_address_is_preserved() -> None:
    """An authorized IPv6 address remains pinned for execution."""
    resolver = FakeResolver("2001:db8::10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        result = coordinator.execute("https://example.com/")

    assert result.plan.binding.address == ip_address("2001:db8::10")
    connect.assert_called_once()


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "http://localhost/",
        "ftp://example.com/",
        "https://example.com:8080/",
        "https://user@example.com/",
        "https://example.com/bad path",
    ],
)
def test_unauthorized_urls_fail_before_dns_and_execution(
    url: str,
) -> None:
    """Invalid destinations cannot trigger DNS or TCP delegation."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute(url)

    assert resolver.calls == []
    connect.assert_not_called()


@pytest.mark.parametrize(
    "addresses",
    [
        ("198.51.100.10",),
        ("192.0.2.10", "198.51.100.10"),
        ("127.0.0.1",),
        ("::1",),
        (),
    ],
)
def test_invalid_dns_answers_block_execution(
    addresses: tuple[str, ...],
) -> None:
    """Invalid DNS results must fail before TCP delegation."""
    resolver = FakeResolver(*addresses)
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    assert resolver.calls == ["example.com"]
    connect.assert_not_called()


def test_duplicate_dns_answers_block_execution() -> None:
    """Duplicate DNS answers cannot authorize execution."""
    resolver = FakeResolver("192.0.2.10", "192.0.2.10")
    coordinator = make_coordinator(resolver)

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    connect.assert_not_called()


def test_hostname_only_scope_blocks_execution() -> None:
    """Hostname authorization without IP scope is insufficient."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(
        resolver,
        preparation_targets=("example.com",),
    )

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    assert resolver.calls == ["example.com"]
    connect.assert_not_called()


def test_ip_only_scope_blocks_dns_lookup() -> None:
    """DNS cannot begin for an unauthorized hostname."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(
        resolver,
        preparation_targets=("192.0.2.0/24",),
    )

    with patch.object(
        ProvenanceHTTPGateway,
        "connect",
        autospec=True,
    ) as connect:
        with pytest.raises(AuthorizationError):
            coordinator.execute("https://example.com/")

    assert resolver.calls == []
    connect.assert_not_called()


def test_conflicting_authorization_scopes_rejected() -> None:
    """Preparation and execution must have matching scope policies."""
    resolver = FakeResolver("192.0.2.10")

    with pytest.raises(AuthorizationError, match="conflicting"):
        make_coordinator(
            resolver,
            execution_targets=(
                "example.com",
                "198.51.100.0/24",
            ),
        )

    assert resolver.calls == []


def test_conflicting_port_policies_rejected() -> None:
    """Preparation and execution must use matching TCP port policies."""
    resolver = FakeResolver("192.0.2.10")

    with pytest.raises(AuthorizationError, match="conflicting"):
        make_coordinator(
            resolver,
            execution_ports=(443,),
        )

    assert resolver.calls == []


def test_equivalent_separate_policies_are_accepted() -> None:
    """Value-equivalent immutable policies can be configured separately."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    assert (
        coordinator.preparer.authorization
        == coordinator.gateway.gateway.authorization
    )
    assert (
        coordinator.preparer.port_policy
        == coordinator.gateway.gateway.port_policy
    )


def test_invalid_preparer_rejected() -> None:
    """The coordinator requires a structured HTTP preparer."""
    coordinator = make_coordinator(FakeResolver("192.0.2.10"))

    with pytest.raises(TypeError, match="preparer"):
        HTTPExecutionCoordinator(
            preparer=None,  # type: ignore[arg-type]
            gateway=coordinator.gateway,
        )


def test_invalid_gateway_rejected() -> None:
    """The coordinator requires a provenance-aware gateway."""
    coordinator = make_coordinator(FakeResolver("192.0.2.10"))

    with pytest.raises(TypeError, match="gateway"):
        HTTPExecutionCoordinator(
            preparer=coordinator.preparer,
            gateway=None,  # type: ignore[arg-type]
        )


def test_coordinator_is_immutable() -> None:
    """The configured preparation component cannot be reassigned."""
    coordinator = make_coordinator(FakeResolver("192.0.2.10"))

    with pytest.raises(FrozenInstanceError):
        coordinator.preparer = None  # type: ignore[misc]


def test_construction_does_not_resolve_or_connect() -> None:
    """Constructing the coordinator has no DNS or TCP side effects."""
    resolver = FakeResolver("192.0.2.10")

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
    ):
        make_coordinator(resolver)

    assert resolver.calls == []
    dns.assert_not_called()
    socket.assert_not_called()


def test_preparation_does_not_open_network_sockets() -> None:
    """Preparing a connection does not create a TCP socket."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
    ):
        result = coordinator.prepare("https://example.com/")

    assert isinstance(result, HTTPDNSProvenance)
    dns.assert_not_called()
    socket.assert_not_called()


def test_execute_with_mocked_gateway_has_no_network_io() -> None:
    """Mocked delegation prevents all actual network connections."""
    resolver = FakeResolver("192.0.2.10")
    coordinator = make_coordinator(resolver)

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
        patch.object(
            ProvenanceHTTPGateway,
            "connect",
            autospec=True,
        ) as connect,
    ):
        result = coordinator.execute("https://example.com/")

    assert isinstance(result, HTTPDNSProvenance)
    assert resolver.calls == ["example.com"]
    connect.assert_called_once()
    dns.assert_not_called()
    socket.assert_not_called()
