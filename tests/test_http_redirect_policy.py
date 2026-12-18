
"""Offline regression tests for HTTP redirect authorization.

All redirect checks must complete without DNS or network I/O.
"""

from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_redirect_policy import authorize_http_redirect
from scopeforgex.port_policy import TCPPortPolicy


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Create an explicit redirect authorization scope."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def authorize(
    location: str,
    *,
    source: str = "https://example.com/start",
    targets: tuple[str, ...] = ("example.com",),
    ports: tuple[int, ...] = (80, 443, 8443),
) -> tuple[str, str, int, str]:
    """Authorize a redirect and return its parsed destination."""
    destination = authorize_http_redirect(
        source,
        location,
        make_authorization(*targets),
        TCPPortPolicy(ports),
    )

    return (
        destination.scheme,
        destination.hostname,
        destination.port,
        destination.path_and_query,
    )


@pytest.mark.parametrize(
    ("location", "expected_path"),
    [
        ("/next", "/next"),
        ("next", "/next"),
        ("../next", "/next"),
        ("./next", "/next"),
        ("?page=2", "/start?page=2"),
        ("", "/start"),
    ],
)
def test_relative_redirects(
    location: str,
    expected_path: str,
) -> None:
    """Relative redirects stay within the authorized hostname."""
    if not location:
        with pytest.raises(AuthorizationError):
            authorize(location)
        return

    assert authorize(location) == (
        "https",
        "example.com",
        443,
        expected_path,
    )


@pytest.mark.parametrize(
    ("location", "scheme", "port"),
    [
        ("https://example.com/next", "https", 443),
        ("http://example.com/next", "http", 80),
        ("https://example.com:8443/next", "https", 8443),
        ("//example.com/next", "https", 443),
    ],
)
def test_authorized_absolute_redirects(
    location: str,
    scheme: str,
    port: int,
) -> None:
    """Authorized schemes and destination ports are preserved."""
    assert authorize(location) == (
        scheme,
        "example.com",
        port,
        "/next",
    )


def test_authorized_cross_host_redirect() -> None:
    """Cross-host redirects require explicit scope for both hosts."""
    assert authorize(
        "https://api.example.com/v1",
        targets=("example.com", "api.example.com"),
    ) == (
        "https",
        "api.example.com",
        443,
        "/v1",
    )


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.test/",
        "https://sub.example.com/",
        "//evil.test/",
        "http://192.0.2.10/",
        "https://127.0.0.1/",
        "https://[::1]/",
    ],
)
def test_out_of_scope_redirects_rejected(location: str) -> None:
    """Redirects cannot escape the declared target scope."""
    with pytest.raises(AuthorizationError):
        authorize(location)


@pytest.mark.parametrize(
    "location",
    [
        "https://example.com:8080/",
        "http://example.com:8080/",
        "https://example.com:22/",
    ],
)
def test_unapproved_redirect_ports_rejected(
    location: str,
) -> None:
    """Redirects to ports outside the allowlist fail closed."""
    with pytest.raises(AuthorizationError, match="port"):
        authorize(location)


@pytest.mark.parametrize(
    "location",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/plain,hello",
    ],
)
def test_unsupported_redirect_schemes_rejected(
    location: str,
) -> None:
    """Redirects must not switch to non-HTTP protocols."""
    with pytest.raises(AuthorizationError):
        authorize(location)


@pytest.mark.parametrize(
    "location",
    [
        "https://user@example.com/",
        "https://user:password@example.com/",
        "https://example.com/#section",
        "/next#section",
    ],
)
def test_credentials_and_fragments_rejected(
    location: str,
) -> None:
    """Redirects cannot introduce credentials or fragments."""
    with pytest.raises(AuthorizationError):
        authorize(location)


@pytest.mark.parametrize(
    "location",
    [
        "",
        " ",
        " /next",
        "/next ",
        "/next path",
        "/next\npath",
        "/next\tpath",
    ],
)
def test_invalid_redirect_locations_rejected(
    location: str,
) -> None:
    """Empty, untrimmed, or whitespace-containing locations fail."""
    with pytest.raises(AuthorizationError):
        authorize(location)


@pytest.mark.parametrize(
    "source",
    [
        "https://evil.test/start",
        "ftp://example.com/start",
        "https://example.com:8080/start",
        "https://user@example.com/start",
    ],
)
def test_unauthorized_source_urls_rejected(
    source: str,
) -> None:
    """An unauthorized source cannot initiate an authorized redirect."""
    with pytest.raises(AuthorizationError):
        authorize("/next", source=source)


def test_ipv6_redirect_destination() -> None:
    """Authorized IPv6 literals retain their canonical destination."""
    assert authorize(
        "https://[2001:db8::10]/next",
        targets=("example.com", "2001:db8::10"),
    ) == (
        "https",
        "2001:db8::10",
        443,
        "/next",
    )


def test_unacknowledged_authorization_rejected() -> None:
    """Redirect authorization requires acknowledged scope."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        authorize_http_redirect(
            "https://example.com/start",
            "/next",
            make_authorization("example.com", acknowledged=False),
            TCPPortPolicy((443,)),
        )


def test_invalid_source_type_rejected() -> None:
    """Source URLs must be strings."""
    with pytest.raises(TypeError, match="source_url"):
        authorize_http_redirect(
            None,  # type: ignore[arg-type]
            "/next",
            make_authorization("example.com"),
            TCPPortPolicy((443,)),
        )


def test_invalid_location_type_rejected() -> None:
    """Redirect locations must be strings."""
    with pytest.raises(TypeError, match="location"):
        authorize_http_redirect(
            "https://example.com/start",
            None,  # type: ignore[arg-type]
            make_authorization("example.com"),
            TCPPortPolicy((443,)),
        )


def test_redirect_authorization_never_uses_network() -> None:
    """URL resolution must not perform DNS or socket operations."""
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
        result = authorize("/next")

    assert result == ("https", "example.com", 443, "/next")
    resolve.assert_not_called()
    connect.assert_not_called()
