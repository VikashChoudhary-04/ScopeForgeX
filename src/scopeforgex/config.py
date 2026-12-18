
"""Core configuration models for ScopeForgeX.

Configuration objects describe assessment intent. They do not
authorize or initiate any network activity.
"""

from dataclasses import dataclass
from enum import Enum


class AssessmentProfile(str, Enum):
    """Supported assessment execution profiles."""

    FAST = "fast"
    STANDARD = "standard"
    FULL = "full"


@dataclass(frozen=True, slots=True)
class AssessmentConfig:
    """Immutable configuration for a planned assessment.

    A configuration is not proof of authorization.
    Authorization must be validated separately before execution.
    """

    profile: AssessmentProfile
    targets: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate configuration types and basic target syntax."""
        if not isinstance(self.profile, AssessmentProfile):
            raise TypeError(
                "profile must be an AssessmentProfile instance"
            )

        if not isinstance(self.targets, tuple):
            raise TypeError("targets must be a tuple")

        if not self.targets:
            raise ValueError("at least one target is required")

        for target in self.targets:
            if not isinstance(target, str):
                raise TypeError("each target must be a string")

            if not target:
                raise ValueError("targets cannot be empty")

            if target != target.strip():
                raise ValueError(
                    "targets cannot contain surrounding whitespace"
                )

            if any(character.isspace() for character in target):
                raise ValueError(
                    "targets cannot contain whitespace"
                )
