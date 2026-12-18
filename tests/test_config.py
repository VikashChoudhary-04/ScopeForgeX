
"""Tests for ScopeForgeX assessment configuration."""

from dataclasses import FrozenInstanceError

import pytest

from scopeforgex.config import AssessmentConfig, AssessmentProfile


@pytest.mark.parametrize(
    ("profile", "expected"),
    [
        (AssessmentProfile.FAST, "fast"),
        (AssessmentProfile.STANDARD, "standard"),
        (AssessmentProfile.FULL, "full"),
    ],
)
def test_assessment_profiles(
    profile: AssessmentProfile,
    expected: str,
) -> None:
    """Profiles expose their expected string values."""
    assert profile.value == expected


def test_valid_assessment_configuration() -> None:
    """Valid configuration preserves its profile and targets."""
    config = AssessmentConfig(
        profile=AssessmentProfile.FAST,
        targets=("example.com", "192.0.2.10"),
    )

    assert config.profile is AssessmentProfile.FAST
    assert config.targets == ("example.com", "192.0.2.10")


def test_configuration_is_immutable() -> None:
    """Assessment configuration cannot be reassigned."""
    config = AssessmentConfig(
        profile=AssessmentProfile.STANDARD,
        targets=("example.com",),
    )

    with pytest.raises(FrozenInstanceError):
        config.profile = AssessmentProfile.FULL  # type: ignore[misc]


@pytest.mark.parametrize(
    "invalid_profile",
    ["fast", "unknown", None, 123],
)
def test_invalid_profile_rejected(invalid_profile: object) -> None:
    """Unsupported profile types are rejected."""
    with pytest.raises(TypeError, match="profile"):
        AssessmentConfig(
            profile=invalid_profile,  # type: ignore[arg-type]
            targets=("example.com",),
        )


@pytest.mark.parametrize(
    "invalid_targets",
    [
        (),
        ("",),
        (" example.com",),
        ("example.com ",),
        ("example .com",),
        ("example.com\n",),
    ],
)
def test_invalid_target_values_rejected(
    invalid_targets: tuple[str, ...],
) -> None:
    """Missing, empty, or whitespace-containing targets are rejected."""
    with pytest.raises(ValueError):
        AssessmentConfig(
            profile=AssessmentProfile.FAST,
            targets=invalid_targets,
        )


@pytest.mark.parametrize(
    "invalid_targets",
    [
        ["example.com"],
        "example.com",
        None,
        123,
    ],
)
def test_invalid_target_container_rejected(
    invalid_targets: object,
) -> None:
    """Targets must be supplied as a tuple."""
    with pytest.raises(TypeError, match="targets"):
        AssessmentConfig(
            profile=AssessmentProfile.FAST,
            targets=invalid_targets,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "invalid_target",
    [
        None,
        123,
        True,
    ],
)
def test_non_string_target_rejected(invalid_target: object) -> None:
    """Individual targets must be strings."""
    with pytest.raises(TypeError, match="target"):
        AssessmentConfig(
            profile=AssessmentProfile.FULL,
            targets=(invalid_target,),  # type: ignore[arg-type]
        )
