
"""Offline regression tests for authorized HTTP connection preparation.

All DNS answers are supplied by a fake resolver. No real network
operations are performed.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import Mock, patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_dns_provenance import HTTPDNSProvenance
from scopeforgex.http_preparation import HTTPConnectionPreparer
from scopeforgex.port_policy import TCPPortPolicy


class FakeResolver:
    """Return deterministic DNS answers and record lookup calls."""

    def __init__(self, *addresses: str) -> None:
        self.addresses = addresses
        self.calls: list[str] = []

    def resolve(self, hostname: str) -> tuple[str, ...]:
        self.calls.append(hostname)
        return self.addresses


def make_preparer(
    resolver: object,
    *,
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443, 8443),
    acknowledged: bool = True,
) -> HTTPConnectionPreparer:
    """Construct a preparer with explicit hostname, IP, and port scope."""
    authorization = AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )
    return HTTPConnectionPreparer(
        authorization=authorization,
        port_policy=TCPPortPolicy(ports),
        resolver=resolver,  # type: ignore[arg-type]
    )


def test_valid_preparation_preserves_dns_evidence() -> None:
    """A valid result contains matching plan and DNS evidence."""
    resolver = FakeResolver("192.0.2.10")
    preparer = make_preparer(resolver)

    result = preparer.prepare("https://example.com/start")

    assert isinstance(result, HTTPDNSProvenance)
    assert result.plan.destination.hostname == "example.com"
    assert result.plan.destination.scheme == "https"
    assert result.plan.destination.port == 443
    assert result.plan.binding.address == ip_address("192.0.2.10")
    assert result.resolution.addresses == (ip_address("192.0.2.10"),)
    assert resolver.calls == ["example.com"]


@pytest.mark.parametrize(
    ("url", "port"),
    [
        ("http://example.com/", 80),
        ("https://example.com/", 443),
        ("https://example.com:8443/", 8443),
    ],
)
def test_authorized_http_ports(
    url: str,
    port: int,
) -> None:
    """Explicitly authorized HTTP and HTTPS ports are supported."""
    resolver = FakeResolver("192.0.2.10")

    result = make_preparer(resolver).prepare(url)

    assert result.plan.binding.port == port
    assert resolver.calls == ["example.com"]


def test_multiple_dns_answers_select_first_by_default() -> None:
    """The first authorized DNS address is selected by default."""
    resolver = FakeResolver("192.0.2.10", "192.0.2.11")

    result = make_preparer(resolver).prepare(
        "https://example.com/"
    )

    assert result.plan.binding.address == ip_address("192.0.2.10")
    assert len(result.resolution.addresses) == 2
    assert resolver.calls == ["example.com"]


def test_multiple_dns_answers_select_requested_index() -> None:
    """An explicitly selected authorized DNS answer is pinned."""
    resolver = FakeResolver("192.0.2.10", "192.0.2.11")

    result = make_preparer(resolver).prepare(
        "https://example.com/",
        address_index=1,
    )

    assert result.plan.binding.address == ip_address("192.0.2.11")
    assert resolver.calls == ["example.com"]


def test_authorized_ipv6_dns_answer() -> None:
    """IPv6 addresses remain pinned without network resolution."""
    resolver = FakeResolver("2001:db8::10")

    result = make_preparer(resolver).prepare(
        "https://example.com/"
    )

    assert result.plan.binding.address == ip_address("2001:db8::10")
    assert resolver.calls == ["example.com"]


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "http://localhost/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "https://example.com:8080/",
        "https://example.com/bad path",
        "https://user@example.com/",
    ],
)
def test_invalid_url_rejected_before_dns(
    url: str,
) -> None:
    """Unsafe URL input must not trigger DNS resolution."""
    resolver = FakeResolver("192.0.2.10")

    with pytest.raises(AuthorizationError):
        make_preparer(resolver).prepare(url)

    assert resolver.calls == []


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
def test_out_of_scope_dns_answers_rejected(
    addresses: tuple[str, ...],
) -> None:
    """All returned DNS answers must be authorized."""
    resolver = FakeResolver(*addresses)

    with pytest.raises(AuthorizationError):
        make_preparer(resolver).prepare(
            "https://example.com/"
        )

    assert resolver.calls == ["example.com"]


def test_empty_dns_answers_rejected() -> None:
    """No connection plan is created for an empty DNS result."""
    resolver = FakeResolver()

    with pytest.raises(AuthorizationError):
        make_preparer(resolver).prepare(
            "https://example.com/"
        )

    assert resolver.calls == ["example.com"]


def test_duplicate_dns_answers_rejected() -> None:
    """Duplicate resolved IP addresses must fail closed."""
    resolver = FakeResolver("192.0.2.10", "192.0.2.10")

    with pytest.raises(AuthorizationError):
        make_preparer(resolver).prepare(
            "https://example.com/"
        )

    assert resolver.calls == ["example.com"]


def test_hostname_only_scope_rejected() -> None:
    """A hostname allowlist alone cannot authorize an IP."""
    resolver = FakeResolver("192.0.2.10")
    preparer = make_preparer(
        resolver,
        targets=("example.com",),
    )

    with pytest.raises(AuthorizationError):
        preparer.prepare("https://example.com/")

    assert resolver.calls == ["example.com"]


def test_ip_only_scope_rejected_before_dns() -> None:
    """An unauthorized hostname cannot trigger DNS resolution."""
    resolver = FakeResolver("192.0.2.10")
    preparer = make_preparer(
        resolver,
        targets=("192.0.2.0/24",),
    )

    with pytest.raises(AuthorizationError):
        preparer.prepare("https://example.com/")

    assert resolver.calls == []


def test_unacknowledged_scope_rejected_before_dns() -> None:
    """Missing acknowledgement must prevent DNS lookup."""
    resolver = FakeResolver("192.0.2.10")
    preparer = make_preparer(
        resolver,
        acknowledged=False,
    )

    with pytest.raises(AuthorizationError, match="acknowledgement"):
        preparer.prepare("https://example.com/")

    assert resolver.calls == []


@pytest.mark.parametrize(
    "index",
    [True, False, 1.5, "0", None],
)
def test_invalid_address_index_rejected_before_dns(
    index: object,
) -> None:
    """Address selection requires an exact integer index."""
    resolver = FakeResolver("192.0.2.10")

    with pytest.raises(TypeError, match="address_index"):
        make_preparer(resolver).prepare(
            "https://example.com/",
            address_index=index,  # type: ignore[arg-type]
        )

    assert resolver.calls == []


def test_out_of_range_address_index_rejected() -> None:
    """An unavailable DNS address index cannot be selected."""
    resolver = FakeResolver("192.0.2.10")

    with pytest.raises((IndexError, AuthorizationError, ValueError)):
        make_preparer(resolver).prepare(
            "https://example.com/",
            address_index=2,
        )

    assert resolver.calls == ["example.com"]


def test_invalid_resolver_rejected_at_construction() -> None:
    """A resolver must provide a callable resolve method."""
    with pytest.raises(TypeError, match="resolver"):
        make_preparer(object())


def test_invalid_authorization_type_rejected() -> None:
    """The preparer requires a structured authorization policy."""
    with pytest.raises(TypeError, match="authorization"):
        HTTPConnectionPreparer(
            authorization=None,  # type: ignore[arg-type]
            port_policy=TCPPortPolicy((443,)),
            resolver=FakeResolver("192.0.2.10"),
        )


def test_invalid_port_policy_type_rejected() -> None:
    """The preparer requires a TCP destination-port policy."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com", "192.0.2.0/24"),
    )

    with pytest.raises(TypeError, match="port_policy"):
        HTTPConnectionPreparer(
            authorization=authorization,
            port_policy=None,  # type: ignore[arg-type]
            resolver=FakeResolver("192.0.2.10"),
        )


def test_preparer_is_immutable() -> None:
    """The configured resolver reference cannot be reassigned."""
    preparer = make_preparer(FakeResolver("192.0.2.10"))

    with pytest.raises(FrozenInstanceError):
        preparer.resolver = None  # type: ignore[misc]


def test_preparer_construction_does_not_resolve() -> None:
    """Constructing a preparer must not call the resolver."""
    resolver = Mock()
    resolver.resolve.return_value = ("192.0.2.10",)

    make_preparer(resolver)

    resolver.resolve.assert_not_called()


def test_successful_preparation_resolves_exactly_once() -> None:
    """One preparation performs one authorized DNS lookup."""
    resolver = Mock()
    resolver.resolve.return_value = ("192.0.2.10",)

    make_preparer(resolver).prepare(
        "https://example.com/start"
    )

    resolver.resolve.assert_called_once_with("example.com")


def test_preparation_does_not_open_sockets() -> None:
    """Preparing a connection never creates a TCP socket."""
    resolver = FakeResolver("192.0.2.10")

    with (
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS"),
        ) as system_dns,
    ):
        result = make_preparer(resolver).prepare(
            "https://example.com/"
        )

    assert result.plan.binding.address == ip_address("192.0.2.10")
    assert resolver.calls == ["example.com"]
    socket.assert_not_called()
    system_dns.assert_not_called()


def test_preparation_result_is_immutable() -> None:
    """The returned provenance record cannot be reassigned."""
    result = make_preparer(
        FakeResolver("192.0.2.10")
    ).prepare("https://example.com/")

    with pytest.raises(FrozenInstanceError):
        result.plan = None  # type: ignore[misc]
