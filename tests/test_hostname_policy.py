
"""Tests for combined hostname and IP scope authorization."""

from ipaddress import ip_address

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.hostname_policy import authorize_hostname_resolution


def make_authorization(
    *allowed_targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Build a declared authorization scope."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=allowed_targets,
    )


def test_authorized_hostname_and_ipv4() -> None:
    """An explicitly authorized hostname and IPv4 are accepted."""
    result = authorize_hostname_resolution(
        "example.com",
        ("192.0.2.10",),
        make_authorization("example.com", "192.0.2.0/24"),
    )

    assert result.hostname == "example.com"
    assert result.addresses == (ip_address("192.0.2.10"),)


def test_authorized_hostname_and_ipv6() -> None:
    """An authorized hostname and IPv6 address are accepted."""
    result = authorize_hostname_resolution(
        "example.com",
        ("2001:db8::10",),
        make_authorization("example.com", "2001:db8::/32"),
    )

    assert result.addresses == (ip_address("2001:db8::10"),)


def test_authorized_multiple_ip_families() -> None:
    """All IPv4 and IPv6 addresses must be authorized."""
    result = authorize_hostname_resolution(
        "EXAMPLE.COM",
        ("192.0.2.10", "2001:db8::10"),
        make_authorization(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
    )

    assert result.hostname == "example.com"
    assert result.addresses == (
        ip_address("192.0.2.10"),
        ip_address("2001:db8::10"),
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "other.example.com",
        "sub.example.com",
        "example.org",
        "example.com.evil.test",
    ],
)
def test_unauthorized_hostname_rejected(hostname: str) -> None:
    """Authorized IP scope never grants unrelated hostname scope."""
    with pytest.raises(AuthorizationError, match="hostname"):
        authorize_hostname_resolution(
            hostname,
            ("192.0.2.10",),
            make_authorization("example.com", "192.0.2.0/24"),
        )


def test_hostname_only_authorization_rejected() -> None:
    """A hostname declaration alone cannot authorize an IP."""
    with pytest.raises(AuthorizationError, match="out-of-scope"):
        authorize_hostname_resolution(
            "example.com",
            ("192.0.2.10",),
            make_authorization("example.com"),
        )


def test_ip_only_authorization_rejected() -> None:
    """An IP declaration alone cannot authorize a hostname."""
    with pytest.raises(AuthorizationError, match="hostname"):
        authorize_hostname_resolution(
            "example.com",
            ("192.0.2.10",),
            make_authorization("192.0.2.0/24"),
        )


def test_mixed_scope_dns_addresses_rejected() -> None:
    """One unauthorized resolved IP rejects the whole result."""
    with pytest.raises(AuthorizationError, match="out-of-scope"):
        authorize_hostname_resolution(
            "example.com",
            ("192.0.2.10", "198.51.100.10"),
            make_authorization("example.com", "192.0.2.0/24"),
        )


def test_empty_dns_result_rejected() -> None:
    """An empty DNS result cannot pass authorization."""
    with pytest.raises(AuthorizationError, match="no addresses"):
        authorize_hostname_resolution(
            "example.com",
            (),
            make_authorization("example.com", "192.0.2.0/24"),
        )


def test_duplicate_dns_addresses_rejected() -> None:
    """Duplicate resolved addresses are rejected."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        authorize_hostname_resolution(
            "example.com",
            ("192.0.2.10", "192.0.2.10"),
            make_authorization("example.com", "192.0.2.0/24"),
        )


def test_malformed_dns_address_rejected() -> None:
    """Malformed DNS addresses cannot pass authorization."""
    with pytest.raises(AuthorizationError, match="invalid IP"):
        authorize_hostname_resolution(
            "example.com",
            ("not-an-ip",),
            make_authorization("example.com", "192.0.2.0/24"),
        )


def test_missing_acknowledgement_rejected() -> None:
    """An unacknowledged declaration cannot authorize DNS."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        authorize_hostname_resolution(
            "example.com",
            ("192.0.2.10",),
            make_authorization(
                "example.com",
                "192.0.2.0/24",
                acknowledged=False,
            ),
        )


def test_invalid_authorization_type_rejected() -> None:
    """The policy requires an authorization object."""
    with pytest.raises(TypeError, match="authorization"):
        authorize_hostname_resolution(  # type: ignore[arg-type]
            "example.com",
            ("192.0.2.10",),
            None,
        )


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        " example.com",
        "example.com ",
        "example .com",
        "example..com",
    ],
)
def test_invalid_hostname_rejected(hostname: str) -> None:
    """Malformed hostnames cannot pass declared scope checks."""
    with pytest.raises(AuthorizationError, match="hostname"):
        authorize_hostname_resolution(
            hostname,
            ("192.0.2.10",),
            make_authorization("example.com", "192.0.2.0/24"),
        )
