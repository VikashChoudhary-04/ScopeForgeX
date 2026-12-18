
"""Offline regression tests for deterministic static DNS resolution.

All records are local fixtures. Tests must not perform real DNS
lookups, TCP connections, or other network operations.
"""

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.static_dns_resolver import (
    StaticDNSRecord,
    StaticDNSResolver,
)


def make_resolver() -> StaticDNSResolver:
    """Construct deterministic IPv4 and IPv6 DNS fixtures."""
    return StaticDNSResolver(
        records=(
            StaticDNSRecord(
                hostname="example.com",
                addresses=("192.0.2.10", "192.0.2.11"),
            ),
            StaticDNSRecord(
                hostname="ipv6.example.com",
                addresses=("2001:db8::10",),
            ),
        ),
    )


def test_resolve_known_hostname() -> None:
    """Known hostnames return exactly their configured addresses."""
    resolver = make_resolver()

    assert resolver.resolve("example.com") == (
        "192.0.2.10",
        "192.0.2.11",
    )


def test_resolve_ipv6_hostname() -> None:
    """IPv6 records are returned without modification."""
    resolver = make_resolver()

    assert resolver.resolve("ipv6.example.com") == (
        "2001:db8::10",
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "EXAMPLE.COM",
        "Example.Com",
        "example.COM",
    ],
)
def test_hostname_matching_is_case_insensitive(
    hostname: str,
) -> None:
    """DNS hostname matching is case-insensitive."""
    resolver = make_resolver()

    assert resolver.resolve(hostname) == (
        "192.0.2.10",
        "192.0.2.11",
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "unknown.example.com",
        "sub.example.com",
        "evil.test",
        "localhost",
        "",
    ],
)
def test_unknown_hostname_fails_closed(
    hostname: str,
) -> None:
    """Unknown hostnames cannot trigger fallback resolution."""
    resolver = make_resolver()

    with pytest.raises(AuthorizationError, match="absent"):
        resolver.resolve(hostname)


def test_empty_resolver_fails_closed() -> None:
    """An empty fixture collection resolves no hostnames."""
    resolver = StaticDNSResolver(records=())

    with pytest.raises(AuthorizationError, match="absent"):
        resolver.resolve("example.com")


def test_duplicate_exact_hostname_rejected() -> None:
    """The same hostname cannot have two separate records."""
    with pytest.raises(ValueError, match="duplicate"):
        StaticDNSResolver(
            records=(
                StaticDNSRecord(
                    hostname="example.com",
                    addresses=("192.0.2.10",),
                ),
                StaticDNSRecord(
                    hostname="example.com",
                    addresses=("192.0.2.11",),
                ),
            ),
        )


def test_duplicate_case_insensitive_hostname_rejected() -> None:
    """Case variations cannot create ambiguous DNS records."""
    with pytest.raises(ValueError, match="duplicate"):
        StaticDNSResolver(
            records=(
                StaticDNSRecord(
                    hostname="example.com",
                    addresses=("192.0.2.10",),
                ),
                StaticDNSRecord(
                    hostname="EXAMPLE.COM",
                    addresses=("192.0.2.11",),
                ),
            ),
        )


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        " example.com",
        "example.com ",
        "example com",
        "example.com\n",
        "example.com\t",
    ],
)
def test_invalid_hostname_rejected(
    hostname: str,
) -> None:
    """Empty or whitespace-containing hostnames are invalid."""
    with pytest.raises(ValueError, match="hostname"):
        StaticDNSRecord(
            hostname=hostname,
            addresses=("192.0.2.10",),
        )


@pytest.mark.parametrize(
    "hostname",
    [
        "exämple.com",
        "例子.example",
    ],
)
def test_non_ascii_hostname_rejected(
    hostname: str,
) -> None:
    """Static DNS fixture hostnames must be ASCII."""
    with pytest.raises(ValueError, match="ASCII"):
        StaticDNSRecord(
            hostname=hostname,
            addresses=("192.0.2.10",),
        )


def test_invalid_hostname_type_rejected() -> None:
    """Record hostnames must be strings."""
    with pytest.raises(TypeError, match="hostname"):
        StaticDNSRecord(
            hostname=None,  # type: ignore[arg-type]
            addresses=("192.0.2.10",),
        )


@pytest.mark.parametrize(
    "address",
    [
        "not-an-ip",
        "999.999.999.999",
        "192.0.2.10/24",
        "example.com",
        "",
    ],
)
def test_invalid_ip_address_rejected(
    address: str,
) -> None:
    """DNS fixture addresses must be valid IP literals."""
    with pytest.raises(ValueError, match="IP address"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=(address,),
        )


@pytest.mark.parametrize(
    "address",
    [
        " 192.0.2.10",
        "192.0.2.10 ",
        "\t192.0.2.10",
    ],
)
def test_ip_address_whitespace_rejected(
    address: str,
) -> None:
    """Surrounding whitespace is forbidden in IP literals."""
    with pytest.raises(ValueError, match="whitespace"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=(address,),
        )


def test_empty_address_tuple_rejected() -> None:
    """Each DNS record must contain at least one address."""
    with pytest.raises(ValueError, match="at least one"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=(),
        )


def test_duplicate_ipv4_address_rejected() -> None:
    """Repeated IPv4 addresses are invalid fixture evidence."""
    with pytest.raises(ValueError, match="duplicate"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=("192.0.2.10", "192.0.2.10"),
        )


def test_duplicate_equivalent_ipv6_address_rejected() -> None:
    """Different IPv6 spellings cannot duplicate one address."""
    with pytest.raises(ValueError, match="duplicate"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=(
                "2001:db8::10",
                "2001:0db8:0:0:0:0:0:10",
            ),
        )


def test_invalid_address_container_rejected() -> None:
    """DNS record addresses must use an immutable tuple."""
    with pytest.raises(TypeError, match="tuple"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=["192.0.2.10"],  # type: ignore[arg-type]
        )


def test_invalid_address_element_rejected() -> None:
    """Every DNS address must be a string."""
    with pytest.raises(TypeError, match="strings"):
        StaticDNSRecord(
            hostname="example.com",
            addresses=(123,),  # type: ignore[arg-type]
        )


def test_invalid_records_container_rejected() -> None:
    """Resolver records must use an immutable tuple."""
    with pytest.raises(TypeError, match="tuple"):
        StaticDNSResolver(
            records=[],  # type: ignore[arg-type]
        )


def test_invalid_record_element_rejected() -> None:
    """Resolver entries must be StaticDNSRecord instances."""
    with pytest.raises(TypeError, match="StaticDNSRecord"):
        StaticDNSResolver(
            records=("example.com",),  # type: ignore[arg-type]
        )


def test_invalid_lookup_hostname_type_rejected() -> None:
    """Resolver lookups require string hostnames."""
    resolver = make_resolver()

    with pytest.raises(TypeError, match="hostname"):
        resolver.resolve(None)  # type: ignore[arg-type]


def test_records_preserve_configured_address_order() -> None:
    """The resolver preserves the order of configured DNS answers."""
    resolver = StaticDNSResolver(
        records=(
            StaticDNSRecord(
                hostname="example.com",
                addresses=(
                    "2001:db8::10",
                    "192.0.2.10",
                    "2001:db8::11",
                ),
            ),
        ),
    )

    assert resolver.resolve("example.com") == (
        "2001:db8::10",
        "192.0.2.10",
        "2001:db8::11",
    )


def test_record_is_immutable() -> None:
    """Configured DNS record fields cannot be reassigned."""
    record = StaticDNSRecord(
        hostname="example.com",
        addresses=("192.0.2.10",),
    )

    with pytest.raises(FrozenInstanceError):
        record.hostname = "evil.test"  # type: ignore[misc]


def test_resolver_is_immutable() -> None:
    """The resolver's record collection cannot be reassigned."""
    resolver = make_resolver()

    with pytest.raises(FrozenInstanceError):
        resolver.records = ()  # type: ignore[misc]


def test_construction_does_not_access_network() -> None:
    """Creating static records and a resolver is entirely offline."""
    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
    ):
        resolver = make_resolver()

    assert len(resolver.records) == 2
    dns.assert_not_called()
    socket.assert_not_called()


def test_resolution_does_not_access_network() -> None:
    """Resolving a known fixture never invokes system DNS."""
    resolver = make_resolver()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
    ):
        addresses = resolver.resolve("example.com")

    assert addresses == ("192.0.2.10", "192.0.2.11")
    dns.assert_not_called()
    socket.assert_not_called()


def test_unknown_lookup_does_not_access_network() -> None:
    """Unknown fixture hostnames never fall back to live DNS."""
    resolver = make_resolver()

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as socket,
    ):
        with pytest.raises(AuthorizationError):
            resolver.resolve("unknown.example.com")

    dns.assert_not_called()
    socket.assert_not_called()
