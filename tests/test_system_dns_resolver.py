
"""Offline regression tests for the bounded system DNS resolver.

Every getaddrinfo response is mocked. No actual DNS lookups,
TCP connections, or external network operations are performed.
"""

import socket
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.system_dns_resolver import SystemDNSResolver


def ipv4(address: object) -> tuple[object, ...]:
    """Create a mocked IPv4 getaddrinfo result."""
    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, 0),
    )


def ipv6(address: object) -> tuple[object, ...]:
    """Create a mocked IPv6 getaddrinfo result."""
    return (
        socket.AF_INET6,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, 0, 0, 0),
    )


def test_default_address_limit() -> None:
    """The resolver has a bounded default result count."""
    assert SystemDNSResolver().max_addresses == 32


@pytest.mark.parametrize("limit", [1, 2, 32, 256])
def test_valid_address_limits(limit: int) -> None:
    """Supported positive address limits are accepted."""
    assert SystemDNSResolver(max_addresses=limit).max_addresses == limit


@pytest.mark.parametrize("limit", [0, -1, 257, 1000])
def test_invalid_address_limits(limit: int) -> None:
    """Out-of-range address limits fail at construction."""
    with pytest.raises(ValueError, match="max_addresses"):
        SystemDNSResolver(max_addresses=limit)


@pytest.mark.parametrize("limit", [True, False, 1.5, "32", None])
def test_invalid_address_limit_types(limit: object) -> None:
    """Booleans and nonintegers cannot configure result limits."""
    with pytest.raises(TypeError, match="max_addresses"):
        SystemDNSResolver(max_addresses=limit)  # type: ignore[arg-type]


def test_resolve_ipv4() -> None:
    """IPv4 addresses are returned as canonical strings."""
    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4("192.0.2.10")],
    ) as lookup:
        result = SystemDNSResolver().resolve("example.com")

    assert result == ("192.0.2.10",)
    lookup.assert_called_once_with(
        "example.com",
        None,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )


def test_resolve_ipv6() -> None:
    """IPv6 addresses are normalized to canonical notation."""
    with patch(
        "socket.getaddrinfo",
        return_value=[ipv6("2001:0db8:0:0:0:0:0:10")],
    ):
        result = SystemDNSResolver().resolve("example.com")

    assert result == ("2001:db8::10",)


def test_mixed_ipv4_ipv6_preserves_order() -> None:
    """IPv4 and IPv6 results retain their first-seen order."""
    answers = [
        ipv6("2001:db8::10"),
        ipv4("192.0.2.10"),
        ipv6("2001:db8::11"),
    ]

    with patch("socket.getaddrinfo", return_value=answers):
        result = SystemDNSResolver().resolve("example.com")

    assert result == (
        "2001:db8::10",
        "192.0.2.10",
        "2001:db8::11",
    )


def test_duplicate_ipv4_answers_removed() -> None:
    """Repeated IPv4 addresses appear only once."""
    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("192.0.2.10"),
            ipv4("192.0.2.11"),
        ],
    ):
        result = SystemDNSResolver().resolve("example.com")

    assert result == ("192.0.2.10", "192.0.2.11")


def test_equivalent_ipv6_answers_removed() -> None:
    """Equivalent IPv6 spellings are deduplicated."""
    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv6("2001:db8::10"),
            ipv6("2001:0db8:0:0:0:0:0:10"),
        ],
    ):
        result = SystemDNSResolver().resolve("example.com")

    assert result == ("2001:db8::10",)


def test_exact_address_limit_accepted() -> None:
    """Exactly the configured number of unique IPs is valid."""
    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("192.0.2.11"),
        ],
    ):
        result = SystemDNSResolver(max_addresses=2).resolve(
            "example.com"
        )

    assert result == ("192.0.2.10", "192.0.2.11")


def test_excess_addresses_rejected() -> None:
    """More unique addresses than permitted fail closed."""
    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("192.0.2.11"),
        ],
    ):
        with pytest.raises(AuthorizationError, match="count"):
            SystemDNSResolver(max_addresses=1).resolve(
                "example.com"
            )


def test_duplicates_do_not_consume_limit() -> None:
    """Duplicate addresses do not count as unique DNS answers."""
    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("192.0.2.10"),
        ],
    ):
        result = SystemDNSResolver(max_addresses=1).resolve(
            "example.com"
        )

    assert result == ("192.0.2.10",)


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        " example.com",
        "example.com ",
        "example com",
        "example.com\n",
        "example.com\t",
        "exämple.com",
        "example.com\x00",
        "example.com\x7f",
    ],
)
def test_invalid_hostname_rejected_before_dns(
    hostname: str,
) -> None:
    """Invalid hostname inputs cannot trigger a DNS lookup."""
    with patch("socket.getaddrinfo") as lookup:
        with pytest.raises(AuthorizationError, match="hostname"):
            SystemDNSResolver().resolve(hostname)

    lookup.assert_not_called()


@pytest.mark.parametrize("hostname", [None, 123, True, b"example.com"])
def test_invalid_hostname_types_rejected(
    hostname: object,
) -> None:
    """Only strings can be supplied as resolver hostnames."""
    with patch("socket.getaddrinfo") as lookup:
        with pytest.raises(TypeError, match="hostname"):
            SystemDNSResolver().resolve(
                hostname  # type: ignore[arg-type]
            )

    lookup.assert_not_called()


@pytest.mark.parametrize(
    "failure",
    [
        socket.gaierror("lookup failed"),
        OSError("resolver unavailable"),
    ],
)
def test_dns_lookup_failures_fail_closed(
    failure: OSError,
) -> None:
    """System DNS errors are converted to authorization failures."""
    with patch(
        "socket.getaddrinfo",
        side_effect=failure,
    ):
        with pytest.raises(
            AuthorizationError,
            match="resolution failed",
        ):
            SystemDNSResolver().resolve("example.com")


def test_empty_dns_results_rejected() -> None:
    """An empty getaddrinfo result cannot authorize an address."""
    with patch("socket.getaddrinfo", return_value=[]):
        with pytest.raises(
            AuthorizationError,
            match="no supported",
        ):
            SystemDNSResolver().resolve("example.com")


def test_unsupported_address_family_ignored() -> None:
    """Non-IP address families cannot enter the returned IP list."""
    unsupported = (
        socket.AF_UNIX,
        socket.SOCK_STREAM,
        0,
        "",
        "/tmp/example.sock",
    )

    with patch(
        "socket.getaddrinfo",
        return_value=[
            unsupported,
            ipv4("192.0.2.10"),
        ],
    ):
        result = SystemDNSResolver().resolve("example.com")

    assert result == ("192.0.2.10",)


def test_only_unsupported_families_rejected() -> None:
    """No valid IP-family results must produce an error."""
    unsupported = (
        socket.AF_UNIX,
        socket.SOCK_STREAM,
        0,
        "",
        "/tmp/example.sock",
    )

    with patch(
        "socket.getaddrinfo",
        return_value=[unsupported],
    ):
        with pytest.raises(
            AuthorizationError,
            match="no supported",
        ):
            SystemDNSResolver().resolve("example.com")


@pytest.mark.parametrize("address", [123, None, True])
def test_non_string_dns_address_rejected(
    address: object,
) -> None:
    """Malformed socket addresses must fail before normalization."""
    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4(address)],
    ):
        with pytest.raises(
            AuthorizationError,
            match="non-string",
        ):
            SystemDNSResolver().resolve("example.com")


@pytest.mark.parametrize(
    "address",
    [
        "",
        "not-an-ip",
        "999.999.999.999",
        "192.0.2.10/24",
        "example.com",
    ],
)
def test_invalid_ip_literals_rejected(
    address: str,
) -> None:
    """Only valid IP literals may be returned by the resolver."""
    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4(address)],
    ):
        with pytest.raises(
            AuthorizationError,
            match="invalid IP",
        ):
            SystemDNSResolver().resolve("example.com")


def test_ipv4_family_with_ipv6_address_rejected() -> None:
    """An IPv4 result cannot contain an IPv6 literal."""
    with patch(
        "socket.getaddrinfo",
        return_value=[ipv4("2001:db8::10")],
    ):
        with pytest.raises(
            AuthorizationError,
            match="family mismatch",
        ):
            SystemDNSResolver().resolve("example.com")


def test_ipv6_family_with_ipv4_address_rejected() -> None:
    """An IPv6 result cannot contain an IPv4 literal."""
    with patch(
        "socket.getaddrinfo",
        return_value=[ipv6("192.0.2.10")],
    ):
        with pytest.raises(
            AuthorizationError,
            match="family mismatch",
        ):
            SystemDNSResolver().resolve("example.com")


def test_invalid_answer_after_valid_answer_rejected() -> None:
    """A malformed later DNS answer invalidates the whole result."""
    with patch(
        "socket.getaddrinfo",
        return_value=[
            ipv4("192.0.2.10"),
            ipv4("not-an-ip"),
        ],
    ):
        with pytest.raises(
            AuthorizationError,
            match="invalid IP",
        ):
            SystemDNSResolver().resolve("example.com")


def test_resolver_is_immutable() -> None:
    """The configured answer limit cannot be reassigned."""
    resolver = SystemDNSResolver(max_addresses=4)

    with pytest.raises(FrozenInstanceError):
        resolver.max_addresses = 8  # type: ignore[misc]


def test_construction_has_no_network_side_effects() -> None:
    """Creating a resolver must not query DNS or open sockets."""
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
        resolver = SystemDNSResolver(max_addresses=4)

    assert resolver.max_addresses == 4
    lookup.assert_not_called()
    connection.assert_not_called()


def test_resolution_never_opens_tcp_socket() -> None:
    """DNS resolution itself must not open a Python TCP socket."""
    with (
        patch(
            "socket.getaddrinfo",
            return_value=[ipv4("192.0.2.10")],
        ) as lookup,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected TCP socket"),
        ) as connection,
    ):
        result = SystemDNSResolver().resolve("example.com")

    assert result == ("192.0.2.10",)
    lookup.assert_called_once()
    connection.assert_not_called()
