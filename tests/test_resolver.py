
"""Tests for the authorized DNS resolver interface."""

from dataclasses import dataclass, field
from ipaddress import ip_address

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.resolver import AuthorizedResolver


@dataclass
class FakeResolver:
    """A deterministic DNS resolver that performs no network I/O."""

    addresses: tuple[str, ...]
    calls: list[str] = field(default_factory=list)

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Return configured addresses and record the requested name."""
        self.calls.append(hostname)
        return self.addresses


def make_authorization(
    *allowed_targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Create a declared authorization object."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=allowed_targets,
    )


def test_authorized_ipv4_resolution() -> None:
    """An authorized hostname and IPv4 destination pass."""
    fake = FakeResolver(("192.0.2.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    result = resolver.resolve_authorized("example.com")

    assert result.hostname == "example.com"
    assert result.addresses == (ip_address("192.0.2.10"),)
    assert fake.calls == ["example.com"]


def test_authorized_ipv6_resolution() -> None:
    """An authorized IPv6 destination passes."""
    fake = FakeResolver(("2001:db8::10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "2001:db8::/32",
        ),
    )

    result = resolver.resolve_authorized("example.com")

    assert result.addresses == (ip_address("2001:db8::10"),)


def test_multiple_authorized_addresses() -> None:
    """Every authorized DNS address is retained."""
    fake = FakeResolver(
        ("192.0.2.10", "192.0.2.11", "2001:db8::10")
    )
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
    )

    result = resolver.resolve_authorized("example.com")

    assert result.addresses == (
        ip_address("192.0.2.10"),
        ip_address("192.0.2.11"),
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
def test_unauthorized_hostname_never_resolved(
    hostname: str,
) -> None:
    """Out-of-scope hostnames are rejected before DNS lookup."""
    fake = FakeResolver(("192.0.2.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with pytest.raises(AuthorizationError, match="hostname"):
        resolver.resolve_authorized(hostname)

    assert fake.calls == []


def test_unacknowledged_authorization_never_resolved() -> None:
    """Missing acknowledgement blocks DNS resolution."""
    fake = FakeResolver(("192.0.2.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
            acknowledged=False,
        ),
    )

    with pytest.raises(AuthorizationError, match="acknowledgement"):
        resolver.resolve_authorized("example.com")

    assert fake.calls == []


def test_unauthorized_ip_rejected_after_resolution() -> None:
    """Out-of-scope IP destinations fail authorization."""
    fake = FakeResolver(("198.51.100.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with pytest.raises(AuthorizationError, match="out-of-scope"):
        resolver.resolve_authorized("example.com")

    assert fake.calls == ["example.com"]


def test_mixed_scope_dns_result_rejected() -> None:
    """One unauthorized address rejects the complete DNS result."""
    fake = FakeResolver(("192.0.2.10", "198.51.100.10"))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with pytest.raises(AuthorizationError, match="out-of-scope"):
        resolver.resolve_authorized("example.com")


def test_empty_dns_result_rejected() -> None:
    """Empty DNS results are rejected."""
    fake = FakeResolver(())
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with pytest.raises(AuthorizationError, match="no addresses"):
        resolver.resolve_authorized("example.com")


def test_duplicate_dns_addresses_rejected() -> None:
    """Duplicate DNS addresses are rejected."""
    fake = FakeResolver(("192.0.2.10", "192.0.2.10"))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with pytest.raises(AuthorizationError, match="duplicate"):
        resolver.resolve_authorized("example.com")


def test_hostname_only_scope_rejected() -> None:
    """Hostname-only scope cannot authorize resolved IPs."""
    fake = FakeResolver(("192.0.2.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization("example.com"),
    )

    with pytest.raises(AuthorizationError, match="out-of-scope"):
        resolver.resolve_authorized("example.com")


def test_invalid_authorization_type_rejected() -> None:
    """The resolver requires a valid authorization object."""
    fake = FakeResolver(("192.0.2.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=None,  # type: ignore[arg-type]
    )

    with pytest.raises(TypeError, match="authorization"):
        resolver.resolve_authorized("example.com")

    assert fake.calls == []


def test_invalid_hostname_type_rejected() -> None:
    """Non-string hostnames never reach DNS resolution."""
    fake = FakeResolver(("192.0.2.10",))
    resolver = AuthorizedResolver(
        resolver=fake,
        authorization=make_authorization(
            "example.com",
            "192.0.2.0/24",
        ),
    )

    with pytest.raises(TypeError, match="hostname"):
        resolver.resolve_authorized(None)  # type: ignore[arg-type]

    assert fake.calls == []
