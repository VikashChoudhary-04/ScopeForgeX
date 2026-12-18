
"""Explicit authorization and target-scope validation.

This module provides a conservative authorization boundary.
It does not execute scans or independently prove permission.
"""

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Final

from scopeforgex.config import AssessmentConfig


class AuthorizationError(ValueError):
    """An assessment lacks valid authorization or target scope."""


_MAX_TARGETS: Final[int] = 256


@dataclass(frozen=True, slots=True)
class AssessmentAuthorization:
    """Declared authorization for an assessment.

    The operator must explicitly acknowledge authorization and
    declare the exact permitted targets or IP networks.
    """

    acknowledged: bool
    allowed_targets: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate the authorization declaration."""
        if type(self.acknowledged) is not bool:
            raise TypeError("acknowledged must be a boolean")

        if not isinstance(self.allowed_targets, tuple):
            raise TypeError("allowed_targets must be a tuple")

        if not self.allowed_targets:
            raise AuthorizationError(
                "authorization must specify at least one allowed target"
            )

        if len(self.allowed_targets) > _MAX_TARGETS:
            raise AuthorizationError(
                "authorization exceeds the maximum target count"
            )

        for target in self.allowed_targets:
            if not isinstance(target, str):
                raise TypeError("allowed targets must be strings")

            if not target or target != target.strip():
                raise AuthorizationError(
                    "allowed targets must be nonempty and trimmed"
                )

            if any(character.isspace() for character in target):
                raise AuthorizationError(
                    "allowed targets cannot contain whitespace"
                )

    def permits(self, target: str) -> bool:
        """Check whether a target fits inside declared scope."""
        if not isinstance(target, str) or not target:
            return False

        if target != target.strip():
            return False

        if any(character.isspace() for character in target):
            return False

        for allowed in self.allowed_targets:
            if target == allowed:
                return True

            try:
                requested_ip = ip_address(target)
            except ValueError:
                requested_ip = None

            try:
                allowed_network = ip_network(allowed, strict=False)
            except ValueError:
                continue

            if requested_ip is not None:
                if requested_ip in allowed_network:
                    return True
                continue

            try:
                requested_network = ip_network(target, strict=True)
            except ValueError:
                continue

            if requested_network.subnet_of(allowed_network):
                return True

        return False


def validate_authorization(
    config: AssessmentConfig,
    authorization: AssessmentAuthorization,
) -> None:
    """Reject assessments without acknowledged, matching scope."""
    if not isinstance(config, AssessmentConfig):
        raise TypeError("config must be an AssessmentConfig")

    if not isinstance(authorization, AssessmentAuthorization):
        raise TypeError(
            "authorization must be an AssessmentAuthorization"
        )

    if not authorization.acknowledged:
        raise AuthorizationError(
            "explicit authorization acknowledgement is required"
        )

    if not all(
        authorization.permits(target)
        for target in config.targets
    ):
        raise AuthorizationError(
            "one or more assessment targets are outside authorized scope"
        )
