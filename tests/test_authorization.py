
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
