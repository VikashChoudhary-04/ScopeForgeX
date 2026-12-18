
"""Tests for execution-time IP destination scope validation."""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.scope_guard import ScopeGuard


def make_guard(
    *allowed_targets: str,
    acknowledged: bool = True,
) -> ScopeGuard:
    """Create a guard with explicitly declared authorization."""
    authorization = AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=allowed_targets,
    )
    return ScopeGuard(authorization=authorization)


@pytest.mark.parametrize(
    ("allowed", "destination"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("192.0.2.0/24", "192.0.2.10"),
        ("192.0.2.0/24", "192.0.2.255"),
        ("2001:db8::10", "2001:db8::10"),
        ("2001:db8::/32", "2001:db8::10"),
        ("2001:db8::/32", "2001:db8:ffff::1"),
    ],
)
def test_permits_authorized_ip_destinations(
    allowed: str,
    destination: str,
) -> None:
    """Authorized IPv4 and IPv6 destinations are permitted."""
    guard = make_guard(allowed)

    assert guard.permits_ip(destination) is True


@pytest.mark.parametrize(
    ("allowed", "destination"),
    [
        ("192.0.2.10", "192.0.2.11"),
        ("192.0.2.0/24", "192.0.3.10"),
        ("2001:db8::10", "2001:db8::11"),
        ("2001:db8::/32", "2001:db9::10"),
        ("192.0.2.0/24", "2001:db8::10"),
        ("2001:db8::/32", "192.0.2.10"),
    ],
)
def test_rejects_out_of_scope_destinations(
    allowed: str,
    destination: str,
) -> None:
    """Out-of-scope and cross-family IPs are rejected."""
    guard = make_guard(allowed)

    assert guard.permits_ip(destination) is False

    with pytest.raises(AuthorizationError, match="outside"):
        guard.require_ip(destination)


@pytest.mark.parametrize(
    "destination",
    [
        "",
        "example.com",
        "sub.example.com",
        "192.0.2.0/24",
        "192.0.2.999",
        "2001:db8::gg",
        "192.0.2.10 ",
        " 192.0.2.10",
        "http://192.0.2.10",
    ],
)
def test_rejects_non_ip_destinations(destination: str) -> None:
    """Only concrete IP address literals are accepted."""
    guard = make_guard("192.0.2.0/24", "2001:db8::/32")

    assert guard.permits_ip(destination) is False


def test_hostname_authorization_does_not_grant_ip_scope() -> None:
    """Hostname-only scope cannot authorize an IP destination."""
    guard = make_guard("example.com")

    assert guard.permits_ip("192.0.2.10") is False
    assert guard.permits_ip("2001:db8::10") is False


def test_require_ip_returns_parsed_authorized_address() -> None:
    """Successful enforcement returns a parsed IP address."""
    guard = make_guard("192.0.2.0/24")

    result = guard.require_ip("192.0.2.10")

    assert result == ip_address("192.0.2.10")


def test_require_ip_accepts_authorized_ipv6() -> None:
    """Successful enforcement supports IPv6 addresses."""
    guard = make_guard("2001:db8::/32")

    result = guard.require_ip("2001:db8::10")

    assert result == ip_address("2001:db8::10")


def test_guard_rejects_missing_acknowledgement() -> None:
    """Acknowledgement is required to construct a scope guard."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        make_guard(
            "192.0.2.0/24",
            acknowledged=False,
        )


def test_guard_rejects_invalid_authorization_type() -> None:
    """A scope guard requires an authorization object."""
    with pytest.raises(TypeError, match="authorization"):
        ScopeGuard(authorization=None)  # type: ignore[arg-type]


def test_guard_is_immutable() -> None:
    """Scope guard authorization cannot be reassigned."""
    guard = make_guard("192.0.2.0/24")

    with pytest.raises(FrozenInstanceError):
        guard.authorization = make_guard(  # type: ignore[misc]
            "198.51.100.0/24"
        ).authorization


def test_non_string_destination_is_rejected() -> None:
    """Non-string destinations fail closed."""
    guard = make_guard("192.0.2.0/24")

    assert guard.permits_ip(None) is False  # type: ignore[arg-type]
