
"""Explicit authorization and target-scope validation.

This module validates declared scope without performing DNS
resolution, network connections, or assessment execution.
"""

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Final

from scopeforgex.config import AssessmentConfig


class AuthorizationError(ValueError):
    """An assessment lacks valid authorization or target scope."""


_MAX_TARGETS: Final[int] = 256


def _parse_target(target: str) -> tuple[str, object]:
    """Classify a target as an IP address, network, or hostname."""
    if not target or target != target.strip():
        raise AuthorizationError("target must be nonempty and trimmed")

    if any(character.isspace() for character in target):
        raise AuthorizationError("target cannot contain whitespace")

    try:
        return ("ip", ip_address(target))
    except ValueError:
        pass

    if "/" in target:
        try:
            return ("network", ip_network(target, strict=True))
        except ValueError as exc:
            raise AuthorizationError(
                "invalid or noncanonical IP network"
            ) from exc

    if ":" in target:
        raise AuthorizationError("invalid IP address")

    if len(target) > 253:
        raise AuthorizationError("hostname exceeds maximum length")

    labels = target.split(".")

    if not all(labels):
        raise AuthorizationError("hostname contains empty labels")

    for label in labels:
        if len(label) > 63:
            raise AuthorizationError("hostname label is too long")

        if label.startswith("-") or label.endswith("-"):
            raise AuthorizationError("invalid hostname label")

        if not all(
            character.isascii()
            and (character.isalnum() or character == "-")
            for character in label
        ):
            raise AuthorizationError("invalid hostname character")

    return ("hostname", target.lower())


@dataclass(frozen=True, slots=True)
class AssessmentAuthorization:
    """Declared authorization for an assessment."""

    acknowledged: bool
    allowed_targets: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate the declared authorization scope."""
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

            _parse_target(target)

    def permits(self, target: str) -> bool:
        """Check whether a target is inside declared scope."""
        if not isinstance(target, str):
            return False

        try:
            requested_kind, requested_value = _parse_target(target)
        except AuthorizationError:
            return False

        for allowed in self.allowed_targets:
            allowed_kind, allowed_value = _parse_target(allowed)

            if requested_kind == "hostname":
                if (
                    allowed_kind == "hostname"
                    and requested_value == allowed_value
                ):
                    return True

            elif requested_kind == "ip":
                if (
                    allowed_kind == "ip"
                    and requested_value == allowed_value
                ):
                    return True

                if allowed_kind == "network":
                    if requested_value in allowed_value:
                        return True

            elif requested_kind == "network":
                if allowed_kind == "network":
                    if requested_value.subnet_of(allowed_value):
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
