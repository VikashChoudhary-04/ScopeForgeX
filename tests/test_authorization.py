
"""Tests for explicit authorization and target-scope validation."""

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
    validate_authorization,
)
from scopeforgex.config import AssessmentConfig, AssessmentProfile


def make_config(*targets: str) -> AssessmentConfig:
    """Create a valid assessment configuration."""
    return AssessmentConfig(
        profile=AssessmentProfile.FAST,
        targets=targets,
    )


def test_authorized_exact_hostname() -> None:
    """An explicitly permitted hostname is accepted."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com",),
    )

    validate_authorization(
        make_config("example.com"),
        authorization,
    )


def test_authorized_exact_ip() -> None:
    """An explicitly permitted IP address is accepted."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("192.0.2.10",),
    )

    validate_authorization(
        make_config("192.0.2.10"),
        authorization,
    )


@pytest.mark.parametrize(
    ("allowed", "target"),
    [
        ("192.0.2.0/24", "192.0.2.10"),
        ("192.0.2.0/24", "192.0.2.255"),
        ("2001:db8::/32", "2001:db8::10"),
    ],
)
def test_authorized_cidr_targets(
    allowed: str,
    target: str,
) -> None:
    """IP addresses inside declared networks are permitted."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    validate_authorization(
        make_config(target),
        authorization,
    )


@pytest.mark.parametrize(
    ("allowed", "target"),
    [
        ("example.com", "other.example.com"),
        ("example.com", "sub.example.com"),
        ("192.0.2.0/24", "192.0.3.10"),
        ("2001:db8::/32", "2001:db9::1"),
        ("192.0.2.0/24", "example.com"),
    ],
)
def test_out_of_scope_targets_rejected(
    allowed: str,
    target: str,
) -> None:
    """Targets outside declared scope are rejected."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    with pytest.raises(AuthorizationError, match="outside"):
        validate_authorization(
            make_config(target),
            authorization,
        )


def test_missing_acknowledgement_rejected() -> None:
    """A scope declaration alone does not grant authorization."""
    authorization = AssessmentAuthorization(
        acknowledged=False,
        allowed_targets=("example.com",),
    )

    with pytest.raises(AuthorizationError, match="acknowledgement"):
        validate_authorization(
            make_config("example.com"),
            authorization,
        )


def test_multiple_targets_all_must_be_authorized() -> None:
    """Every requested target must match the allowed scope."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com", "192.0.2.0/24"),
    )

    validate_authorization(
        make_config("example.com", "192.0.2.10"),
        authorization,
    )

    with pytest.raises(AuthorizationError, match="outside"):
        validate_authorization(
            make_config("example.com", "198.51.100.10"),
            authorization,
        )


@pytest.mark.parametrize(
    "invalid_targets",
    [
        (),
        ("",),
        (" example.com",),
        ("example.com ",),
        ("example .com",),
    ],
)
def test_invalid_allowed_targets_rejected(
    invalid_targets: tuple[str, ...],
) -> None:
    """Invalid scope declarations are rejected."""
    with pytest.raises(AuthorizationError):
        AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=invalid_targets,
        )


@pytest.mark.parametrize(
    "invalid_acknowledgement",
    [None, 1, 0, "true"],
)
def test_invalid_acknowledgement_type_rejected(
    invalid_acknowledgement: object,
) -> None:
    """Acknowledgement must be an actual boolean."""
    with pytest.raises(TypeError, match="acknowledged"):
        AssessmentAuthorization(
            acknowledged=invalid_acknowledgement,  # type: ignore[arg-type]
            allowed_targets=("example.com",),
        )


def test_excessive_scope_entries_rejected() -> None:
    """The authorization model limits declared scope entries."""
    targets = tuple(f"host-{index}.example.com" for index in range(257))

    with pytest.raises(AuthorizationError, match="maximum"):
        AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=targets,
        )


def test_non_string_scope_entry_rejected() -> None:
    """Allowed scope entries must be strings."""
    with pytest.raises(TypeError, match="strings"):
        AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=(123,),  # type: ignore[arg-type]
        )


def test_non_tuple_scope_rejected() -> None:
    """Allowed targets must use the expected container type."""
    with pytest.raises(TypeError, match="tuple"):
        AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=["example.com"],  # type: ignore[arg-type]
        )


def test_invalid_validation_arguments_rejected() -> None:
    """Validation rejects incorrect object types."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com",),
    )

    with pytest.raises(TypeError, match="config"):
        validate_authorization(  # type: ignore[arg-type]
            None,
            authorization,
        )

    with pytest.raises(TypeError, match="authorization"):
        validate_authorization(  # type: ignore[arg-type]
            make_config("example.com"),
            None,
        )


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("192.0.2.0/24", "192.0.2.128/25"),
        ("192.0.2.0/24", "192.0.2.0/24"),
        ("192.0.2.0/24", "192.0.2.128/26"),
        ("2001:db8::/32", "2001:db8:1::/48"),
        ("2001:db8::/32", "2001:db8::/32"),
    ],
)
def test_authorized_network_containment(
    allowed: str,
    requested: str,
) -> None:
    """Networks entirely inside authorized scope are permitted."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    validate_authorization(
        make_config(requested),
        authorization,
    )


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("192.0.2.0/24", "192.0.2.0/23"),
        ("192.0.2.0/24", "192.0.3.0/24"),
        ("192.0.2.0/24", "0.0.0.0/0"),
        ("2001:db8::/32", "2001:db8::/31"),
        ("2001:db8::/32", "2001:db9::/32"),
        ("2001:db8::/32", "::/0"),
    ],
)
def test_out_of_scope_networks_rejected(
    allowed: str,
    requested: str,
) -> None:
    """Broader or unrelated networks must be rejected."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    with pytest.raises(AuthorizationError, match="outside"):
        validate_authorization(
            make_config(requested),
            authorization,
        )


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("192.0.2.0/24", "192.0.2.1/25"),
        ("2001:db8::/32", "2001:db8::1/48"),
    ],
)
def test_noncanonical_requested_networks_rejected(
    allowed: str,
    requested: str,
) -> None:
    """Requested CIDRs with host bits set are rejected."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    with pytest.raises(AuthorizationError, match="outside"):
        validate_authorization(
            make_config(requested),
            authorization,
        )


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("192.0.2.0/24", "2001:db8::/32"),
        ("2001:db8::/32", "192.0.2.0/24"),
    ],
)
def test_cross_family_networks_rejected(
    allowed: str,
    requested: str,
) -> None:
    """IPv4 authorization never grants IPv6 scope or vice versa."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    with pytest.raises(AuthorizationError, match="outside"):
        validate_authorization(
            make_config(requested),
            authorization,
        )


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("example.com", "EXAMPLE.COM"),
        ("EXAMPLE.COM", "example.com"),
        ("Api.Example.Com", "api.example.com"),
    ],
)
def test_hostname_case_insensitive_matching(
    allowed: str,
    requested: str,
) -> None:
    """Hostname matching is case-insensitive."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(allowed,),
    )

    validate_authorization(
        make_config(requested),
        authorization,
    )


@pytest.mark.parametrize(
    "invalid_target",
    [
        "example..com",
        ".example.com",
        "example.com.",
        "-example.com",
        "example-.com",
        "exam_ple.com",
        "example!.com",
        "a" * 64 + ".com",
        "a" * 250 + ".com",
        "2001:db8::gg",
        "192.0.2.0/33",
        "2001:db8::/129",
        "192.0.2.1/24",
        "2001:db8::1/32",
        "192.0.2.0/not-a-mask",
    ],
)
def test_invalid_authorization_target_rejected(
    invalid_target: str,
) -> None:
    """Invalid declared targets cannot enter authorized scope."""
    with pytest.raises(AuthorizationError):
        AssessmentAuthorization(
            acknowledged=True,
            allowed_targets=(invalid_target,),
        )


@pytest.mark.parametrize(
    "invalid_target",
    [
        "example..com",
        ".example.com",
        "example.com.",
        "-example.com",
        "example-.com",
        "exam_ple.com",
        "example!.com",
        "2001:db8::gg",
        "192.0.2.0/33",
        "2001:db8::/129",
        "192.0.2.1/24",
    ],
)
def test_invalid_requested_target_rejected(
    invalid_target: str,
) -> None:
    """Malformed requested targets are never permitted."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com", "192.0.2.0/24"),
    )

    assert authorization.permits(invalid_target) is False


def test_hostname_scope_does_not_include_subdomains() -> None:
    """Authorizing a hostname does not authorize its subdomains."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com",),
    )

    assert authorization.permits("sub.example.com") is False


def test_ipv4_and_ipv6_addresses_do_not_cross_match() -> None:
    """An IPv4 declaration cannot authorize an IPv6 address."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("192.0.2.10",),
    )

    assert authorization.permits("2001:db8::10") is False


def test_invalid_requested_target_type_rejected() -> None:
    """Non-string requested targets are rejected without execution."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=("example.com",),
    )

    assert authorization.permits(None) is False  # type: ignore[arg-type]
