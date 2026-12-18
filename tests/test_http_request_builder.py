
"""Offline regression tests for HTTP/1.1 request serialization."""

from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_builder import build_http_request
from scopeforgex.http_request_policy import HTTPRequestPolicy


def build(
    *,
    method: str = "GET",
    hostname: str = "example.com",
    port: int = 443,
    path_and_query: str = "/",
    policy: HTTPRequestPolicy | None = None,
) -> bytes:
    """Build a request with safe defaults."""
    return build_http_request(
        method=method,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
        policy=policy if policy is not None else HTTPRequestPolicy(),
    )


def test_exact_get_request() -> None:
    """Serialize the complete minimal GET request."""
    assert build() == (
        b"GET / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Connection: close\r\n"
        b"Accept-Encoding: identity\r\n"
        b"\r\n"
    )


def test_exact_head_request() -> None:
    """HEAD uses the same restricted request format."""
    assert build(method="HEAD") == (
        b"HEAD / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Connection: close\r\n"
        b"Accept-Encoding: identity\r\n"
        b"\r\n"
    )


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_allowed_methods(method: str) -> None:
    """Both supported methods serialize successfully."""
    assert build(method=method).startswith(
        f"{method} / HTTP/1.1\r\n".encode("ascii")
    )


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "get", ""],
)
def test_disallowed_methods(method: str) -> None:
    """Methods outside the policy are rejected."""
    with pytest.raises(AuthorizationError, match="method"):
        build(method=method)


def test_get_only_policy_rejects_head() -> None:
    """The builder respects a narrower method allowlist."""
    policy = HTTPRequestPolicy(allowed_methods=("GET",))

    with pytest.raises(AuthorizationError, match="method"):
        build(method="HEAD", policy=policy)


@pytest.mark.parametrize(
    ("port", "expected_host"),
    [
        (80, "example.com"),
        (443, "example.com"),
        (8080, "example.com:8080"),
        (8443, "example.com:8443"),
        (1, "example.com:1"),
        (65535, "example.com:65535"),
    ],
)
def test_host_header_port_format(
    port: int,
    expected_host: str,
) -> None:
    """Nondefault ports are included in the Host header."""
    request = build(port=port)
    assert f"Host: {expected_host}\r\n".encode("ascii") in request


def test_ipv4_host() -> None:
    """IPv4 literals are accepted as Host values."""
    assert b"Host: 192.0.2.10\r\n" in build(
        hostname="192.0.2.10"
    )


def test_ipv4_host_with_custom_port() -> None:
    """An IPv4 Host header includes a nondefault port."""
    assert b"Host: 192.0.2.10:8080\r\n" in build(
        hostname="192.0.2.10",
        port=8080,
    )


@pytest.mark.parametrize(
    ("hostname", "expected_host"),
    [
        ("2001:db8::10", "[2001:db8::10]"),
        ("2001:0db8:0:0:0:0:0:10", "[2001:db8::10]"),
        ("::1", "[::1]"),
        ("::", "[::]"),
        ("2001:db8::abcd", "[2001:db8::abcd]"),
        ("2001:db8::10:443", "[2001:db8::10:443]"),
    ],
)
def test_ipv6_host_serialization(
    hostname: str,
    expected_host: str,
) -> None:
    """Valid IPv6 literals must serialize with brackets."""
    request = build(hostname=hostname)

    assert f"Host: {expected_host}\r\n".encode("ascii") in request
    assert request.count(b"\r\n\r\n") == 1


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        (80, b"Host: [2001:db8::10]\r\n"),
        (443, b"Host: [2001:db8::10]\r\n"),
        (8080, b"Host: [2001:db8::10]:8080\r\n"),
        (8443, b"Host: [2001:db8::10]:8443\r\n"),
    ],
)
def test_ipv6_host_port_format(
    port: int,
    expected: bytes,
) -> None:
    """IPv6 literals use bracketed Host syntax with optional port."""
    assert expected in build(
        hostname="2001:db8::10",
        port=port,
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "2001:db8::gggg",
        "2001:db8:::10",
        "2001:db8::10:",
        "2001:db8::10%eth0",
        "fe80::1%1",
        "::ffff:192.0.2.999",
        "example.com:443",
        "[2001:db8::10]",
    ],
)
def test_invalid_ipv6_and_colon_hosts_rejected(
    hostname: str,
) -> None:
    """Malformed IPv6, zone IDs and non-IP host-port strings fail closed."""
    with pytest.raises(AuthorizationError):
        build(hostname=hostname)


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        " example.com",
        "example.com ",
        "example com",
        "example.com\r\nInjected: yes",
        "example.com\n",
        "example.com\t",
        "example.com\x00",
        "example.com\x7f",
        "exämple.com",
        "example.com/path",
        "example.com\\path",
        "user@example.com",
        "example.com?query",
        "example.com#fragment",
        "[::1]",
        "example.com:",
        "example..com",
        ".example.com",
        "example.com.",
        "-example.com",
        "example-.com",
        "example_com",
        "a" * 64 + ".com",
        "a" * 254,
    ],
)
def test_invalid_hostnames_rejected(hostname: str) -> None:
    """Malformed Host values cannot enter serialized headers."""
    with pytest.raises(AuthorizationError, match="Host"):
        build(hostname=hostname)


@pytest.mark.parametrize(
    "hostname",
    [None, 123, True, b"example.com"],
)
def test_invalid_hostname_types(hostname: object) -> None:
    """Hostname inputs must be strings."""
    with pytest.raises(TypeError, match="hostname"):
        build_http_request(
            method="GET",
            hostname=hostname,  # type: ignore[arg-type]
            port=443,
            path_and_query="/",
            policy=HTTPRequestPolicy(),
        )


@pytest.mark.parametrize("port", [0, -1, 65536, 100000])
def test_invalid_ports(port: int) -> None:
    """Port numbers must remain within the TCP port range."""
    with pytest.raises(AuthorizationError, match="port"):
        build(port=port)


@pytest.mark.parametrize(
    "port",
    [True, False, 443.0, "443", None],
)
def test_invalid_port_types(port: object) -> None:
    """Booleans and noninteger ports cannot bypass validation."""
    with pytest.raises(TypeError, match="port"):
        build_http_request(
            method="GET",
            hostname="example.com",
            port=port,  # type: ignore[arg-type]
            path_and_query="/",
            policy=HTTPRequestPolicy(),
        )


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/", b"GET / HTTP/1.1\r\n"),
        ("/index.html", b"GET /index.html HTTP/1.1\r\n"),
        ("/search?q=test", b"GET /search?q=test HTTP/1.1\r\n"),
        ("/a/b?x=1&y=2", b"GET /a/b?x=1&y=2 HTTP/1.1\r\n"),
        ("/%20", b"GET /%20 HTTP/1.1\r\n"),
        ("/?q=%2F", b"GET /?q=%2F HTTP/1.1\r\n"),
    ],
)
def test_valid_request_targets(
    target: str,
    expected: bytes,
) -> None:
    """Valid origin-form targets are serialized unchanged."""
    assert build(path_and_query=target).startswith(expected)


@pytest.mark.parametrize(
    "target",
    [
        "",
        "index.html",
        "https://example.com/",
        "//example.com/path",
        "/path#fragment",
        "/path with spaces",
        "/path\r\nInjected: yes",
        "/path\n",
        "/path\t",
        "/path\x00",
        "/path\x7f",
        "/café",
        "/path\\other",
    ],
)
def test_invalid_request_targets(target: str) -> None:
    """Unsafe targets cannot alter the HTTP message structure."""
    with pytest.raises(AuthorizationError):
        build(path_and_query=target)


@pytest.mark.parametrize(
    "target",
    [None, 123, True, b"/"],
)
def test_invalid_target_types(target: object) -> None:
    """Request targets must be strings."""
    with pytest.raises(TypeError, match="path_and_query"):
        build_http_request(
            method="GET",
            hostname="example.com",
            port=443,
            path_and_query=target,  # type: ignore[arg-type]
            policy=HTTPRequestPolicy(),
        )


def test_exact_request_header_limit() -> None:
    """A request within the configured limit is accepted."""
    target = "/" + "a" * 940

    request = build(
        path_and_query=target,
        policy=HTTPRequestPolicy(max_request_header_bytes=1024),
    )

    assert len(request) <= 1024


def test_request_header_limit_exceeded() -> None:
    """Oversized serialized request headers are rejected."""
    target = "/" + "a" * 2000

    with pytest.raises(AuthorizationError, match="headers"):
        build(
            path_and_query=target,
            policy=HTTPRequestPolicy(max_request_header_bytes=1024),
        )


def test_invalid_policy_type() -> None:
    """The builder requires an HTTPRequestPolicy instance."""
    with pytest.raises(TypeError, match="policy"):
        build_http_request(
            method="GET",
            hostname="example.com",
            port=443,
            path_and_query="/",
            policy=None,  # type: ignore[arg-type]
        )


def test_request_has_exactly_one_header_terminator() -> None:
    """Serialization produces one complete header section."""
    request = build(path_and_query="/test")

    assert request.endswith(b"\r\n\r\n")
    assert request.count(b"\r\n\r\n") == 1


def test_request_contains_no_body() -> None:
    """The initial builder never appends a request body."""
    request = build()
    headers, body = request.split(b"\r\n\r\n", 1)

    assert headers.startswith(b"GET / HTTP/1.1")
    assert body == b""


def test_builder_performs_no_network_operations() -> None:
    """Building request bytes never resolves DNS or opens sockets."""
    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as lookup,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as connection,
    ):
        request = build()

    assert request.startswith(b"GET / HTTP/1.1\r\n")
    lookup.assert_not_called()
    connection.assert_not_called()
