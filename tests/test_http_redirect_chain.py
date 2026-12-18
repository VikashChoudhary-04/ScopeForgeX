
"""Offline regression tests for bounded HTTP redirect chains.

No DNS resolution, HTTP requests, or TCP connections are performed.
"""

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_redirect_chain import HTTPRedirectChain
from scopeforgex.port_policy import TCPPortPolicy


def make_chain(
    *,
    source: str = "https://example.com/start",
    max_redirects: int = 5,
    targets: tuple[str, ...] = ("example.com",),
    ports: tuple[int, ...] = (80, 443, 8443),
) -> HTTPRedirectChain:
    """Create an authorized chain with an explicit redirect limit."""
    return HTTPRedirectChain.start(
        source,
        AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=targets,
        ),
        TCPPortPolicy(ports),
        max_redirects=max_redirects,
    )


def test_start_creates_one_authorized_destination() -> None:
    """A new chain starts with no redirects."""
    chain = make_chain()

    assert chain.redirect_count == 0
    assert len(chain.destinations) == 1
    assert chain.current.hostname == "example.com"
    assert chain.current.path_and_query == "/start"
    assert chain.max_redirects == 5


@pytest.mark.parametrize(
    "max_redirects",
    [0, 1, 2, 5, 20],
)
def test_valid_redirect_limits(max_redirects: int) -> None:
    """Supported redirect limits are stored without alteration."""
    chain = make_chain(max_redirects=max_redirects)

    assert chain.max_redirects == max_redirects


@pytest.mark.parametrize(
    "max_redirects",
    [-1, 21, 100],
)
def test_out_of_range_redirect_limits_rejected(
    max_redirects: int,
) -> None:
    """Redirect limits must remain within a bounded range."""
    with pytest.raises(ValueError, match="max_redirects"):
        make_chain(max_redirects=max_redirects)


@pytest.mark.parametrize(
    "max_redirects",
    [True, False, 1.5, "5", None],
)
def test_noninteger_redirect_limits_rejected(
    max_redirects: object,
) -> None:
    """Boolean and noninteger limits must not be accepted."""
    with pytest.raises(TypeError, match="max_redirects"):
        make_chain(max_redirects=max_redirects)  # type: ignore[arg-type]


def test_zero_redirect_limit_rejects_first_hop() -> None:
    """A zero-hop chain cannot follow any redirect."""
    chain = make_chain(max_redirects=0)

    with pytest.raises(AuthorizationError, match="limit"):
        chain.follow("/next")


def test_single_redirect_allowed() -> None:
    """One authorized redirect creates a new chain."""
    original = make_chain(max_redirects=1)
    updated = original.follow("/next")

    assert original.redirect_count == 0
    assert updated.redirect_count == 1
    assert updated.current.path_and_query == "/next"
    assert len(updated.destinations) == 2


def test_redirect_limit_enforced_after_last_allowed_hop() -> None:
    """The next hop beyond the configured limit is rejected."""
    chain = make_chain(max_redirects=2)
    chain = chain.follow("/one")
    chain = chain.follow("/two")

    assert chain.redirect_count == 2

    with pytest.raises(AuthorizationError, match="limit"):
        chain.follow("/three")


def test_default_limit_enforced() -> None:
    """The default limit permits five redirects, not six."""
    chain = make_chain()

    for number in range(5):
        chain = chain.follow(f"/hop-{number}")

    assert chain.redirect_count == 5

    with pytest.raises(AuthorizationError, match="limit"):
        chain.follow("/hop-six")


def test_immediate_redirect_loop_rejected() -> None:
    """Redirecting back to the current URL is a loop."""
    chain = make_chain()

    with pytest.raises(AuthorizationError, match="loop"):
        chain.follow("/start")


def test_multi_hop_redirect_loop_rejected() -> None:
    """Returning to any earlier destination is rejected."""
    chain = make_chain()
    chain = chain.follow("/one")
    chain = chain.follow("/two")

    with pytest.raises(AuthorizationError, match="loop"):
        chain.follow("/one")


def test_original_chain_remains_unchanged() -> None:
    """Following a redirect must not mutate the prior chain."""
    original = make_chain()
    updated = original.follow("/next")

    assert original.redirect_count == 0
    assert original.current.path_and_query == "/start"
    assert updated.redirect_count == 1
    assert updated.current.path_and_query == "/next"
    assert original is not updated


def test_chain_is_immutable() -> None:
    """A chain's redirect limit cannot be reassigned."""
    chain = make_chain()

    with pytest.raises(FrozenInstanceError):
        chain.max_redirects = 20  # type: ignore[misc]


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "http://192.0.2.10/",
        "https://127.0.0.1/",
    ],
)
def test_out_of_scope_redirects_rejected(
    location: str,
) -> None:
    """Every hop must remain inside authorized hostname/IP scope."""
    chain = make_chain()

    with pytest.raises(AuthorizationError):
        chain.follow(location)


@pytest.mark.parametrize(
    "location",
    [
        "https://example.com:8080/",
        "https://example.com:22/",
        "http://example.com:8080/",
    ],
)
def test_unauthorized_redirect_ports_rejected(
    location: str,
) -> None:
    """Every hop must independently pass destination-port scope."""
    chain = make_chain()

    with pytest.raises(AuthorizationError, match="port"):
        chain.follow(location)


def test_authorized_cross_host_redirect() -> None:
    """A second hostname is allowed only when explicitly declared."""
    chain = make_chain(
        targets=("example.com", "api.example.com"),
    )

    updated = chain.follow("https://api.example.com/v1")

    assert updated.current.hostname == "api.example.com"
    assert updated.current.path_and_query == "/v1"


def test_authorized_ipv6_redirect() -> None:
    """IPv6 literals can be followed when explicitly authorized."""
    chain = make_chain(
        targets=("example.com", "2001:db8::10"),
    )

    updated = chain.follow("https://[2001:db8::10]/next")

    assert updated.current.hostname == "2001:db8::10"
    assert updated.current.port == 443


def test_relative_redirect_after_cross_host_hop() -> None:
    """Relative references use the most recent destination."""
    chain = make_chain(
        targets=("example.com", "api.example.com"),
    )
    chain = chain.follow("https://api.example.com/v1/start")
    chain = chain.follow("../next")

    assert chain.current.hostname == "api.example.com"
    assert chain.current.path_and_query == "/next"


def test_rejected_hop_does_not_change_chain() -> None:
    """Rejected redirects must not modify accepted destinations."""
    chain = make_chain()
    original_destinations = chain.destinations

    with pytest.raises(AuthorizationError):
        chain.follow("https://evil.test/")

    assert chain.destinations == original_destinations
    assert chain.redirect_count == 0


def test_start_rejects_unauthorized_source() -> None:
    """A redirect chain cannot start outside declared scope."""
    with pytest.raises(AuthorizationError):
        make_chain(source="https://evil.test/start")


def test_redirect_chain_never_uses_network() -> None:
    """Chain authorization is entirely offline."""
    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as resolve,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket creation"),
        ) as connect,
    ):
        chain = make_chain()
        chain = chain.follow("/one")
        chain = chain.follow("/two")

    assert chain.redirect_count == 2
    resolve.assert_not_called()
    connect.assert_not_called()
