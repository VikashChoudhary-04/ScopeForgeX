
"""Tests for centralized ScopeForgeX assessment preflight."""

from dataclasses import FrozenInstanceError

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.config import AssessmentConfig, AssessmentProfile
from scopeforgex.preflight import PreflightResult, run_preflight


def make_config(*targets: str) -> AssessmentConfig:
    """Build a valid assessment configuration."""
    return AssessmentConfig(
        profile=AssessmentProfile.FAST,
        targets=targets,
    )


def make_authorization(
    *allowed_targets: str,
    acknowledged: bool = True,
) -> AssessmentAuthorization:
    """Build a declared authorization object."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=allowed_targets,
    )


def test_valid_preflight_returns_result() -> None:
    """Valid configuration and authorization pass preflight."""
    config = make_config("example.com")
    authorization = make_authorization("example.com")

    result = run_preflight(config, authorization)

    assert isinstance(result, PreflightResult)
    assert result.config is config
    assert result.authorization is authorization


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("example.com", "example.com"),
        ("192.0.2.0/24", "192.0.2.10"),
        ("192.0.2.0/24", "192.0.2.128/25"),
        ("2001:db8::/32", "2001:db8::10"),
        ("2001:db8::/32", "2001:db8:1::/48"),
    ],
)
def test_preflight_accepts_in_scope_targets(
    allowed: str,
    requested: str,
) -> None:
    """Preflight accepts targets inside declared scope."""
    result = run_preflight(
        make_config(requested),
        make_authorization(allowed),
    )

    assert result.config.targets == (requested,)


@pytest.mark.parametrize(
    ("allowed", "requested"),
    [
        ("example.com", "other.example.com"),
        ("example.com", "sub.example.com"),
        ("192.0.2.0/24", "192.0.3.10"),
        ("192.0.2.0/24", "192.0.2.0/23"),
        ("2001:db8::/32", "2001:db9::1"),
    ],
)
def test_preflight_rejects_out_of_scope_targets(
    allowed: str,
    requested: str,
) -> None:
    """Preflight rejects targets outside declared scope."""
    with pytest.raises(AuthorizationError, match="outside"):
        run_preflight(
            make_config(requested),
            make_authorization(allowed),
        )


def test_preflight_rejects_missing_acknowledgement() -> None:
    """A declared scope without acknowledgement is rejected."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        run_preflight(
            make_config("example.com"),
            make_authorization(
                "example.com",
                acknowledged=False,
            ),
        )


def test_preflight_requires_all_targets_in_scope() -> None:
    """Every requested target must be authorized."""
    with pytest.raises(AuthorizationError, match="outside"):
        run_preflight(
            make_config("example.com", "198.51.100.10"),
            make_authorization("example.com"),
        )


def test_preflight_result_is_immutable() -> None:
    """The returned preflight result cannot be reassigned."""
    result = run_preflight(
        make_config("example.com"),
        make_authorization("example.com"),
    )

    with pytest.raises(FrozenInstanceError):
        result.config = make_config("other.example.com")  # type: ignore[misc]


def test_preflight_rejects_invalid_config_type() -> None:
    """Preflight rejects invalid configuration objects."""
    with pytest.raises(TypeError, match="config"):
        run_preflight(  # type: ignore[arg-type]
            None,
            make_authorization("example.com"),
        )


def test_preflight_rejects_invalid_authorization_type() -> None:
    """Preflight rejects invalid authorization objects."""
    with pytest.raises(TypeError, match="authorization"):
        run_preflight(  # type: ignore[arg-type]
            make_config("example.com"),
            None,
        )
