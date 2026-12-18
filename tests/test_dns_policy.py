
"""Tests for DNS resolution authorization policy."""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.dns_policy import (
    AuthorizedResolution,
    authorize_resolution,
)
from scopeforgex.scope_guard import ScopeGuard


def make_guard(*allowed_targets: str) -> ScopeGuard:
    """Create an acknowledged IP scope guard."""
    return ScopeGuard(
        authorization=AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=allowed_targets,
        )
    )


def test_authorized_ipv4_resolution() -> None:
    """An authorized IPv4 DNS result is accepted."""
    result = authorize_resolution(
        "example.com",
        ("192.0.2.10",),
        make_guard("192.0.2.0/24"),
    )

    assert isinstance(result, AuthorizedResolution)
    assert result.hostname == "example.com"
    assert result.addresses == (ip_address("192.0.2.10"),)


def test_authorized_ipv6_resolution() -> None:
    """An authorized IPv6 DNS result is accepted."""
    result = authorize_resolution(
        "example.com",
        ("2001:db8::10",),
        make_guard("2001:db8::/32"),
    )

    assert result.addresses == (ip_address("2001:db8::10"),)


def test_authorized_multiple_addresses() -> None:
    """Every address is preserved when all are authorized."""
    result = authorize_resolution(
        "example.com",
        ("192.0.2.10", "192.0.2.11", "2001:db8::10"),
        make_guard("192.0.2.0/24", "2001:db8::/32"),
    )

    assert result.addresses == (
        ip_address("192.0.2.10"),
        ip_address("192.0.2.11"),
        ip_address("2001:db8::10"),
    )


@pytest.mark.parametrize(
    "addresses",
    [
        ("192.0.2.10", "198.51.100.10"),
        ("198.51.100.10", "192.0.2.10"),
        ("2001:db8::10", "2001:db9::10"),
        ("192.0.2.10", "2001:db9::10"),
    ],
)
def test_mixed_scope_results_rejected(
    addresses: tuple[str, ...],
) -> None:
    """One unauthorized address rejects the entire DNS result."""
    with pytest.raises(AuthorizationError, match="out-of-scope"):
        authorize_resolution(
            "example.com",
            addresses,
            make_guard("192.0.2.0/24", "2001:db8::/32"),
        )


def test_empty_dns_result_rejected() -> None:
    """An empty DNS response is not authorized."""
    with pytest.raises(AuthorizationError, match="no addresses"):
        authorize_resolution(
            "example.com",
            (),
            make_guard("192.0.2.0/24"),
        )


@pytest.mark.parametrize(
    "addresses",
    [
        ("not-an-ip",),
        ("192.0.2.999",),
        ("2001:db8::gg",),
        ("192.0.2.10", "not-an-ip"),
    ],
)
def test_malformed_dns_results_rejected(
    addresses: tuple[str, ...],
) -> None:
    """Malformed DNS address literals are rejected."""
    with pytest.raises(AuthorizationError, match="invalid IP"):
        authorize_resolution(
            "example.com",
            addresses,
            make_guard("192.0.2.0/24"),
        )


def test_duplicate_dns_addresses_rejected() -> None:
    """Repeated IP addresses are rejected."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        authorize_resolution(
            "example.com",
            ("192.0.2.10", "192.0.2.10"),
            make_guard("192.0.2.0/24"),
        )


def test_hostname_normalized_to_lowercase() -> None:
    """The returned hostname uses lowercase normalization."""
    result = authorize_resolution(
        "EXAMPLE.COM",
        ("192.0.2.10",),
        make_guard("192.0.2.0/24"),
    )

    assert result.hostname == "example.com"


@pytest.mark.parametrize(
    "hostname",
    ["", " example.com", "example.com ", "example .com"],
)
def test_invalid_hostname_rejected(hostname: str) -> None:
    """Blank, untrimmed, and whitespace-containing names fail."""
    with pytest.raises(AuthorizationError, match="hostname"):
        authorize_resolution(
            hostname,
            ("192.0.2.10",),
            make_guard("192.0.2.0/24"),
        )


def test_non_tuple_dns_results_rejected() -> None:
    """DNS results must use the expected container type."""
    with pytest.raises(TypeError, match="tuple"):
        authorize_resolution(
            "example.com",
            ["192.0.2.10"],  # type: ignore[arg-type]
            make_guard("192.0.2.0/24"),
        )


def test_non_string_dns_address_rejected() -> None:
    """Non-string DNS addresses fail closed."""
    with pytest.raises(AuthorizationError, match="non-string"):
        authorize_resolution(
            "example.com",
            (123,),  # type: ignore[arg-type]
            make_guard("192.0.2.0/24"),
        )


def test_invalid_guard_type_rejected() -> None:
    """DNS authorization requires a scope guard."""
    with pytest.raises(TypeError, match="guard"):
        authorize_resolution(
            "example.com",
            ("192.0.2.10",),
            None,  # type: ignore[arg-type]
        )


def test_resolution_result_is_immutable() -> None:
    """Authorized DNS results cannot be reassigned."""
    result = authorize_resolution(
        "example.com",
        ("192.0.2.10",),
        make_guard("192.0.2.0/24"),
    )

    with pytest.raises(FrozenInstanceError):
        result.hostname = "other.example.com"  # type: ignore[misc]


def test_hostname_only_scope_does_not_authorize_dns_ips() -> None:
    """Hostname authorization alone does not grant IP scope."""
    with pytest.raises(AuthorizationError, match="out-of-scope"):
        authorize_resolution(
            "example.com",
            ("192.0.2.10",),
            make_guard("example.com"),
        )
