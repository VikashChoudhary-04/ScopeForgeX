
"""Offline tests for redirect-aware HTTP connection planning.

Fake DNS answers are used throughout. No real network I/O occurs.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_redirect_chain import HTTPRedirectChain
from scopeforgex.http_redirect_connection_plan import (
    HTTPRedirectConnectionPlan,
)
from scopeforgex.port_policy import TCPPortPolicy


class FakeResolver:
    """Supply deterministic DNS results and record resolver calls."""

    def __init__(
        self,
        answers: dict[str, tuple[str, ...]],
    ) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Return configured addresses without querying DNS."""
        self.calls.append(hostname)
        return self.answers.get(hostname, ())


def make_chain(
    *,
    source: str = "https://example.com/start",
    targets: tuple[str, ...] = (
        "example.com",
        "api.example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
    ports: tuple[int, ...] = (80, 443, 8443),
    max_redirects: int = 5,
) -> HTTPRedirectChain:
    """Create a redirect chain with explicit scope and port limits."""
    return HTTPRedirectChain.start(
        source_url=source,
        authorization=AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=targets,
        ),
        port_policy=TCPPortPolicy(ports),
        max_redirects=max_redirects,
    )


def make_resolver() -> FakeResolver:
    """Create an authorized resolver fixture."""
    return FakeResolver(
        {
            "example.com": ("192.0.2.10",),
            "api.example.com": ("192.0.2.20",),
        }
    )


def test_start_plans_initial_destination() -> None:
    """The first connection is pinned to an authorized DNS address."""
    resolver = make_resolver()

    result = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    assert result.chain.redirect_count == 0
    assert result.connection.destination.hostname == "example.com"
    assert result.connection.binding.address == ip_address("192.0.2.10")
    assert result.connection.binding.port == 443
    assert resolver.calls == ["example.com"]


@pytest.mark.parametrize(
    ("location", "expected_path"),
    [
        ("/next", "/next"),
        ("next", "/next"),
        ("../next", "/next"),
        ("?page=2", "/start?page=2"),
    ],
)
def test_relative_redirects_are_replanned(
    location: str,
    expected_path: str,
) -> None:
    """Relative redirects produce independently authorized plans."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    updated = initial.follow(location, resolver)

    assert updated.chain.redirect_count == 1
    assert updated.connection.destination.path_and_query == expected_path
    assert updated.connection.binding.address == ip_address("192.0.2.10")
    assert resolver.calls == ["example.com", "example.com"]


def test_cross_host_redirect_uses_new_dns_answer() -> None:
    """A cross-host redirect must resolve and pin the new hostname."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    updated = initial.follow(
        "https://api.example.com/v1",
        resolver,
    )

    assert updated.connection.destination.hostname == "api.example.com"
    assert updated.connection.binding.hostname == "api.example.com"
    assert updated.connection.binding.address == ip_address("192.0.2.20")
    assert resolver.calls == ["example.com", "api.example.com"]


def test_new_dns_answers_are_checked_for_each_hop() -> None:
    """A previously authorized hostname cannot reuse stale DNS scope."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    resolver.answers["example.com"] = ("198.51.100.10",)

    with pytest.raises(AuthorizationError):
        initial.follow("/next", resolver)

    assert initial.chain.redirect_count == 0
    assert resolver.calls == ["example.com", "example.com"]


@pytest.mark.parametrize(
    "answers",
    [
        (),
        ("not-an-ip",),
        ("198.51.100.10",),
        ("192.0.2.20", "198.51.100.10"),
        ("192.0.2.20", "192.0.2.20"),
    ],
)
def test_redirect_dns_failures_rejected(
    answers: tuple[str, ...],
) -> None:
    """Invalid or unauthorized DNS results fail the redirect plan."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    resolver.answers["api.example.com"] = answers

    with pytest.raises(AuthorizationError):
        initial.follow(
            "https://api.example.com/v1",
            resolver,
        )

    assert initial.chain.redirect_count == 0


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "https://127.0.0.1/",
        "ftp://example.com/",
        "https://example.com:8080/",
    ],
)
def test_unauthorized_redirect_rejected_before_dns(
    location: str,
) -> None:
    """Rejected URL scope must not invoke another DNS lookup."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    with pytest.raises(AuthorizationError):
        initial.follow(location, resolver)

    assert resolver.calls == ["example.com"]


def test_redirect_limit_rejected_before_dns() -> None:
    """Exceeding the redirect limit cannot trigger another DNS lookup."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(max_redirects=0),
        resolver,
    )

    with pytest.raises(AuthorizationError, match="limit"):
        initial.follow("/next", resolver)

    assert resolver.calls == ["example.com"]


def test_redirect_loop_rejected_before_dns() -> None:
    """Repeated destinations are rejected before DNS resolution."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    with pytest.raises(AuthorizationError, match="loop"):
        initial.follow("/start", resolver)

    assert resolver.calls == ["example.com"]


def test_failed_redirect_preserves_original_plan() -> None:
    """An unsuccessful redirect cannot mutate the accepted state."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    with pytest.raises(AuthorizationError):
        initial.follow("https://evil.test/", resolver)

    assert initial.chain.redirect_count == 0
    assert initial.connection.binding.address == ip_address("192.0.2.10")


def test_successful_redirect_preserves_original_plan() -> None:
    """Successful redirects also leave the previous plan immutable."""
    resolver = make_resolver()
    initial = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )
    updated = initial.follow("/next", resolver)

    assert initial.chain.redirect_count == 0
    assert initial.connection.destination.path_and_query == "/start"
    assert updated.chain.redirect_count == 1
    assert updated.connection.destination.path_and_query == "/next"


def test_redirect_connection_plan_is_immutable() -> None:
    """Accepted connection plans cannot be reassigned."""
    resolver = make_resolver()
    result = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    with pytest.raises(FrozenInstanceError):
        result.connection = None  # type: ignore[misc]


def test_selected_ipv6_address_is_pinned() -> None:
    """Authorized IPv6 DNS answers produce IPv6 connection bindings."""
    resolver = FakeResolver(
        {"example.com": ("2001:db8::10",)}
    )

    result = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
    )

    assert result.connection.binding.address == ip_address("2001:db8::10")


def test_address_index_selects_authorized_answer() -> None:
    """A selected IP must come from the fully authorized DNS result."""
    resolver = FakeResolver(
        {"example.com": ("192.0.2.10", "192.0.2.11")}
    )

    result = HTTPRedirectConnectionPlan.start(
        make_chain(),
        resolver,
        address_index=1,
    )

    assert result.connection.binding.address == ip_address("192.0.2.11")


def test_invalid_address_index_rejected() -> None:
    """Out-of-range address selection cannot create a connection plan."""
    resolver = make_resolver()

    with pytest.raises(IndexError):
        HTTPRedirectConnectionPlan.start(
            make_chain(),
            resolver,
            address_index=2,
        )


def test_invalid_chain_type_rejected() -> None:
    """Connection planning requires a redirect-chain instance."""
    with pytest.raises(TypeError, match="chain"):
        HTTPRedirectConnectionPlan.start(
            None,  # type: ignore[arg-type]
            make_resolver(),
        )


def test_redirect_planning_never_opens_network_connections() -> None:
    """Only fake DNS resolution is allowed in these tests."""
    resolver = make_resolver()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected system DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket creation"),
        ) as socket,
    ):
        initial = HTTPRedirectConnectionPlan.start(
            make_chain(),
            resolver,
        )
        updated = initial.follow("/next", resolver)

    assert updated.chain.redirect_count == 1
    dns.assert_not_called()
    socket.assert_not_called()
