
"""Isolated tests for HTTP destination URL authorization.

URL validation must not perform DNS resolution or network I/O.
"""

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_url_policy import HTTPDestination, authorize_http_url
from scopeforgex.port_policy import TCPPortPolicy


def make_authorization(
    *targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Create an authorization declaration for URL tests."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def make_policy(*ports: int) -> TCPPortPolicy:
    """Create an explicit TCP port allowlist."""
    return TCPPortPolicy(allowed_ports=ports)


def authorize(
    url: str,
    *,
    ports: tuple[int, ...] = (80, 443, 8443),
) -> HTTPDestination:
    """Authorize a URL using the standard test scope."""
    return authorize_http_url(
        url,
        make_authorization(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
        make_policy(*ports),
    )


@pytest.mark.parametrize(
    ("url", "scheme", "hostname", "port", "path_and_query"),
    [
        ("http://example.com", "http", "example.com", 80, "/"),
        ("https://example.com", "https", "example.com", 443, "/"),
        ("https://EXAMPLE.COM", "https", "example.com", 443, "/"),
        ("http://example.com:80/", "http", "example.com", 80, "/"),
        ("https://example.com:443/", "https", "example.com", 443, "/"),
        ("https://example.com:8443/", "https", "example.com", 8443, "/"),
        (
            "https://example.com/admin",
            "https",
            "example.com",
            443,
            "/admin",
        ),
        (
            "https://example.com/search?q=test",
            "https",
            "example.com",
            443,
            "/search?q=test",
        ),
        (
            "https://example.com/?page=2",
            "https",
            "example.com",
            443,
            "/?page=2",
        ),
        (
            "https://example.com/path/",
            "https",
            "example.com",
            443,
            "/path/",
        ),
        (
            "http://192.0.2.10/",
            "http",
            "192.0.2.10",
            80,
            "/",
        ),
        (
            "https://[2001:db8::10]/",
            "https",
            "2001:db8::10",
            443,
            "/",
        ),
    ],
)
def test_authorized_urls(
    url: str,
    scheme: str,
    hostname: str,
    port: int,
    path_and_query: str,
) -> None:
    """Valid destinations retain their parsed connection metadata."""
    destination = authorize(url)

    assert destination.scheme == scheme
    assert destination.hostname == hostname
    assert destination.port == port
    assert destination.path_and_query == path_and_query


@pytest.mark.parametrize(
    "url",
    [
        "",
        " ",
        " https://example.com",
        "https://example.com ",
        "https://example.com/path with spaces",
        "https://example.com/\tpath",
        "https://example.com/\npath",
        "https://example.com/\rpath",
        "https://example.com/\x00path",
    ],
)
def test_empty_whitespace_and_control_characters_rejected(
    url: str,
) -> None:
    """Whitespace and control characters cannot enter URL scope."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "file:///etc/passwd",
        "gopher://example.com",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "example.com/path",
        "//example.com/path",
        "/relative/path",
        "mailto:test@example.com",
    ],
)
def test_unsupported_schemes_and_relative_urls_rejected(
    url: str,
) -> None:
    """Only absolute HTTP and HTTPS destinations are accepted."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "http:///missing-host",
        "https://",
        "https://other.example.com",
        "https://sub.example.com",
        "https://example.org",
        "https://example.com.evil.test",
        "https://198.51.100.10",
        "https://[2001:db9::10]",
    ],
)
def test_missing_or_out_of_scope_hosts_rejected(
    url: str,
) -> None:
    """Hostnames and IP literals must match declared authorization."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://user@example.com/",
        "https://user:password@example.com/",
        "https://:password@example.com/",
    ],
)
def test_embedded_credentials_rejected(url: str) -> None:
    """Credentials embedded in URLs are not permitted."""
    with pytest.raises(
        AuthorizationError,
        match="credentials",
    ):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/#section",
        "https://example.com/path#fragment",
        "https://example.com/?q=test#fragment",
    ],
)
def test_fragments_rejected(url: str) -> None:
    """Fragments cannot silently alter the accepted URL form."""
    with pytest.raises(
        AuthorizationError,
        match="fragment",
    ):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:abc/",
        "https://example.com:65536/",
        "https://example.com:-1/",
        "https://[2001:db8::10",
    ],
)
def test_invalid_port_and_authority_syntax_rejected(
    url: str,
) -> None:
    """Malformed URL authorities fail with authorization errors."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    ("url", "ports"),
    [
        ("http://example.com", (443,)),
        ("https://example.com", (80,)),
        ("https://example.com:8443", (80, 443)),
        ("http://example.com:8080", (80, 443)),
    ],
)
def test_unauthorized_destination_ports_rejected(
    url: str,
    ports: tuple[int, ...],
) -> None:
    """Both implicit and explicit ports require authorization."""
    with pytest.raises(
        AuthorizationError,
        match="port",
    ):
        authorize(url, ports=ports)


def test_unacknowledged_authorization_rejected() -> None:
    """A valid hostname does not replace authorization acknowledgement."""
    authorization = make_authorization(
        "example.com",
        acknowledged=False,
    )

    with pytest.raises(
        AuthorizationError,
        match="acknowledgement",
    ):
        authorize_http_url(
            "https://example.com",
            authorization,
            make_policy(443),
        )


def test_invalid_url_type_rejected() -> None:
    """The URL must be a string."""
    with pytest.raises(TypeError, match="url"):
        authorize_http_url(
            None,  # type: ignore[arg-type]
            make_authorization("example.com"),
            make_policy(443),
        )


def test_invalid_authorization_type_rejected() -> None:
    """Authorization must be a validated declaration."""
    with pytest.raises(TypeError, match="authorization"):
        authorize_http_url(
            "https://example.com",
            None,  # type: ignore[arg-type]
            make_policy(443),
        )


def test_invalid_port_policy_type_rejected() -> None:
    """A TCP port policy is mandatory."""
    with pytest.raises(TypeError, match="port_policy"):
        authorize_http_url(
            "https://example.com",
            make_authorization("example.com"),
            None,  # type: ignore[arg-type]
        )


def test_hostname_only_scope_allows_preliminary_url_validation() -> None:
    """URL validation does not replace later resolved-IP authorization."""
    destination = authorize_http_url(
        "https://example.com",
        make_authorization("example.com"),
        make_policy(443),
    )

    assert destination.hostname == "example.com"
    assert destination.port == 443


def test_http_destination_is_immutable() -> None:
    """Validated URL metadata cannot be reassigned."""
    destination = authorize("https://example.com")

    with pytest.raises(FrozenInstanceError):
        destination.port = 80  # type: ignore[misc]


def test_validation_does_not_perform_dns_or_tcp() -> None:
    """URL policy checks must remain offline and deterministic."""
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
        destination = authorize("https://example.com/path")

    assert destination.hostname == "example.com"
    assert destination.path_and_query == "/path"
    resolve.assert_not_called()
    connect.assert_not_called()
