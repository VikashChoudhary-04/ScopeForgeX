
"""Offline regression tests for HTTP connection planning.

A fake DNS resolver supplies deterministic answers. No real DNS,
HTTP, or TCP connections are performed.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_connection_plan import (
    HTTPConnectionPlan,
    plan_http_connection,
)
from scopeforgex.port_policy import TCPPortPolicy


class FakeResolver:
    """Record DNS requests and return configured address literals."""

    def __init__(
        self,
        answers: tuple[str, ...] = ("192.0.2.10",),
    ) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Return deterministic DNS answers without network I/O."""
        self.calls.append(hostname)
        return self.answers


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Create explicit hostname and IP scope."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def plan(
    url: str = "https://example.com/path",
    *,
    answers: tuple[str, ...] = ("192.0.2.10",),
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443, 8443),
    address_index: int = 0,
) -> tuple[HTTPConnectionPlan, FakeResolver]:
    """Create an authorized plan using the fake resolver."""
    resolver = FakeResolver(answers)

    result = plan_http_connection(
        url=url,
        authorization=make_authorization(*targets),
        port_policy=TCPPortPolicy(ports),
        resolver=resolver,
        address_index=address_index,
    )

    return result, resolver


@pytest.mark.parametrize(
    ("url", "expected_port", "expected_path"),
    [
        ("http://example.com", 80, "/"),
        ("https://example.com", 443, "/"),
        ("https://example.com:8443/api", 8443, "/api"),
        ("https://example.com/?q=test", 443, "/?q=test"),
    ],
)
def test_authorized_http_destinations(
    url: str,
    expected_port: int,
    expected_path: str,
) -> None:
    """Authorized URL metadata is preserved in the connection plan."""
    result, resolver = plan(url)

    assert result.destination.hostname == "example.com"
    assert result.destination.port == expected_port
    assert result.destination.path_and_query == expected_path
    assert result.binding.hostname == "example.com"
    assert result.binding.address == ip_address("192.0.2.10")
    assert result.binding.port == expected_port
    assert resolver.calls == ["example.com"]


def test_ipv6_dns_destination() -> None:
    """Authorized IPv6 DNS answers produce IPv6-pinned bindings."""
    result, resolver = plan(
        answers=("2001:db8::10",),
    )

    assert result.binding.address == ip_address("2001:db8::10")
    assert result.binding.port == 443
    assert resolver.calls == ["example.com"]


def test_selected_address_index() -> None:
    """A caller can select one of several authorized DNS answers."""
    result, resolver = plan(
        answers=("192.0.2.10", "192.0.2.11"),
        address_index=1,
    )

    assert result.binding.address == ip_address("192.0.2.11")
    assert resolver.calls == ["example.com"]


@pytest.mark.parametrize(
    "answers",
    [
        ("198.51.100.10",),
        ("192.0.2.10", "198.51.100.10"),
        ("127.0.0.1",),
        ("10.0.0.1",),
        ("::1",),
        ("fe80::1",),
    ],
)
def test_out_of_scope_dns_answers_rejected(
    answers: tuple[str, ...],
) -> None:
    """Any unauthorized DNS answer invalidates the entire result."""
    with pytest.raises(AuthorizationError):
        plan(answers=answers)


@pytest.mark.parametrize(
    "answers",
    [
        (),
        ("not-an-ip",),
        ("192.0.2.10", "192.0.2.10"),
    ],
)
def test_empty_invalid_or_duplicate_dns_answers_rejected(
    answers: tuple[str, ...],
) -> None:
    """Malformed or ambiguous DNS results fail closed."""
    with pytest.raises(AuthorizationError):
        plan(answers=answers)


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "ftp://example.com/",
        "https://user@example.com/",
        "https://example.com/#fragment",
        "https://example.com:8080/",
    ],
)
def test_unauthorized_urls_rejected_before_dns(
    url: str,
) -> None:
    """Invalid URL or port scope cannot trigger DNS resolution."""
    resolver = FakeResolver()

    with pytest.raises(AuthorizationError):
        plan_http_connection(
            url,
            make_authorization(
                "example.com",
                "192.0.2.0/24",
            ),
            TCPPortPolicy((80, 443)),
            resolver,
        )

    assert resolver.calls == []


def test_hostname_only_scope_rejected_after_dns() -> None:
    """Hostname authorization alone cannot authorize a resolved IP."""
    resolver = FakeResolver()

    with pytest.raises(AuthorizationError):
        plan_http_connection(
            "https://example.com/",
            make_authorization("example.com"),
            TCPPortPolicy((443,)),
            resolver,
        )

    assert resolver.calls == ["example.com"]


def test_ip_only_scope_rejected_before_dns() -> None:
    """IP authorization alone does not authorize the URL hostname."""
    resolver = FakeResolver()

    with pytest.raises(AuthorizationError):
        plan_http_connection(
            "https://example.com/",
            make_authorization("192.0.2.0/24"),
            TCPPortPolicy((443,)),
            resolver,
        )

    assert resolver.calls == []


def test_unacknowledged_scope_rejected_before_dns() -> None:
    """DNS cannot run before explicit authorization acknowledgement."""
    resolver = FakeResolver()

    with pytest.raises(AuthorizationError, match="acknowledgement"):
        plan_http_connection(
            "https://example.com/",
            make_authorization(
                "example.com",
                "192.0.2.0/24",
                acknowledged=False,
            ),
            TCPPortPolicy((443,)),
            resolver,
        )

    assert resolver.calls == []


@pytest.mark.parametrize(
    "address_index",
    [-1, 2],
)
def test_out_of_range_address_index_rejected(
    address_index: int,
) -> None:
    """Only actual authorized DNS addresses can be selected."""
    with pytest.raises(IndexError):
        plan(
            answers=("192.0.2.10", "192.0.2.11"),
            address_index=address_index,
        )


@pytest.mark.parametrize(
    "address_index",
    [True, False, 1.5, "0", None],
)
def test_invalid_address_index_rejected_before_dns(
    address_index: object,
) -> None:
    """Boolean and noninteger address indices are invalid."""
    resolver = FakeResolver()

    with pytest.raises(TypeError, match="address_index"):
        plan_http_connection(
            "https://example.com/",
            make_authorization(
                "example.com",
                "192.0.2.0/24",
            ),
            TCPPortPolicy((443,)),
            resolver,
            address_index=address_index,  # type: ignore[arg-type]
        )

    assert resolver.calls == []


def test_invalid_resolver_rejected() -> None:
    """A resolver must provide a callable resolve method."""
    with pytest.raises(TypeError, match="resolver"):
        plan_http_connection(
            "https://example.com/",
            make_authorization(
                "example.com",
                "192.0.2.0/24",
            ),
            TCPPortPolicy((443,)),
            None,  # type: ignore[arg-type]
        )


def test_plan_is_immutable() -> None:
    """An authorized plan cannot be reassigned after construction."""
    result, _ = plan()

    with pytest.raises(FrozenInstanceError):
        result.binding = None  # type: ignore[misc]


def test_planning_never_opens_tcp_connections() -> None:
    """The connection planner must not open sockets."""
    resolver = FakeResolver()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected TCP connection"),
        ) as connect,
    ):
        result = plan_http_connection(
            "https://example.com/",
            make_authorization(
                "example.com",
                "192.0.2.0/24",
            ),
            TCPPortPolicy((443,)),
            resolver,
        )

    assert result.binding.address == ip_address("192.0.2.10")
    assert resolver.calls == ["example.com"]
    dns.assert_not_called()
    connect.assert_not_called()
