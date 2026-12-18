
"""Regression tests for HTTP URL parsing and scope boundaries.

These tests perform no DNS lookups or network connections.
"""

from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_url_policy import authorize_http_url
from scopeforgex.port_policy import TCPPortPolicy


def authorize(url: str) -> None:
    """Validate a URL against a deliberately narrow scope."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(
            "example.com",
            "192.0.2.10",
            "2001:db8::10",
        ),
    )
    ports = TCPPortPolicy((80, 443, 8443))

    authorize_http_url(url, authorization, ports)


@pytest.mark.parametrize(
    "url",
    [
        "https://EXAMPLE.COM/",
        "HTTPS://example.com/",
        "https://example.com:443/",
        "http://example.com:80/",
        "https://192.0.2.10/",
        "https://[2001:db8::10]/",
    ],
)
def test_equivalent_authorized_destinations(url: str) -> None:
    """Case normalization and explicit default ports retain scope."""
    authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com.evil.test/",
        "https://sub.example.com/",
        "https://192.0.2.11/",
        "https://[2001:db8::11]/",
        "https://127.0.0.1/",
        "https://[::1]/",
    ],
)
def test_similar_but_unauthorized_hosts_rejected(
    url: str,
) -> None:
    """Scope matching must not use suffix or neighboring-IP guesses."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://%65xample.com/",
        "https://example%2ecom/",
        "https://example.com%2fevil.test/",
        "https://exämple.com/",
    ],
)
def test_encoded_or_non_ascii_hosts_rejected(
    url: str,
) -> None:
    """Encoded and Unicode hostnames require explicit normalization rules."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:notaport/",
        "https://example.com:-1/",
        "https://[2001:db8::10",
    ],
)
def test_invalid_or_unapproved_authorities_rejected(
    url: str,
) -> None:
    """Invalid ports and malformed IPv6 authorities must fail closed."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://user@example.com/",
        "https://user:password@example.com/",
        "https://example.com/#fragment",
        "https://example.com/path#fragment",
    ],
)
def test_credentials_and_fragments_rejected(
    url: str,
) -> None:
    """Userinfo and fragments are not part of accepted destination syntax."""
    with pytest.raises(AuthorizationError):
        authorize(url)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com", "/"),
        ("https://example.com/", "/"),
        ("https://example.com/a/b", "/a/b"),
        ("https://example.com/?q=one", "/?q=one"),
        ("https://example.com/a?x=1&y=2", "/a?x=1&y=2"),
        ("https://example.com/a%2Fb", "/a%2Fb"),
        ("https://example.com/a;b", "/a;b"),
    ],
)
def test_path_and_query_preserved(
    url: str,
    expected: str,
) -> None:
    """Path parsing must not silently decode or discard request data."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com",),
    )

    destination = authorize_http_url(
        url,
        authorization,
        TCPPortPolicy((443,)),
    )

    assert destination.path_and_query == expected


def test_url_authorization_never_opens_network_connections() -> None:
    """Parsing and authorization must remain network-free."""
    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("DNS access"),
        ) as resolve,
        patch(
            "socket.socket",
            side_effect=AssertionError("TCP access"),
        ) as connect,
    ):
        authorize("https://example.com:8443/path")

    resolve.assert_not_called()
    connect.assert_not_called()
