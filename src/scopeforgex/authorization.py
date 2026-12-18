
"""Explicit authorization and target-scope validation.

This module validates declared scope without performing DNS
resolution, network connections, or assessment execution.
"""

from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import Final, TypeAlias

from scopeforgex.config import AssessmentConfig


class AuthorizationError(ValueError):
    """An assessment lacks valid authorization or target scope."""


_MAX_TARGETS: Final[int] = 256

ParsedTarget: TypeAlias = (
    IPv4Address | IPv6Address | IPv4Network | IPv6Network | str
)


def _parse_target(target: str) -> ParsedTarget:
    """Parse a target as an IP address, network, or hostname."""
    if not target or target != target.strip():
        raise AuthorizationError("target must be nonempty and trimmed")

    if any(character.isspace() for character in target):
        raise AuthorizationError("target cannot contain whitespace")

    try:
        return ip_address(target)
    except ValueError:
        pass

    if "/" in target:
        try:
            return ip_network(target, strict=True)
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

    return target.lower()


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
            requested = _parse_target(target)
        except AuthorizationError:
            return False

        for allowed in self.allowed_targets:
            permitted = _parse_target(allowed)

            if isinstance(requested, str):
                if isinstance(permitted, str):
                    if requested == permitted:
                        return True

            elif isinstance(requested, IPv4Address):
                if isinstance(permitted, IPv4Address):
                    if requested == permitted:
                        return True

                elif isinstance(permitted, IPv4Network):
                    if requested in permitted:
                        return True

            elif isinstance(requested, IPv6Address):
                if isinstance(permitted, IPv6Address):
                    if requested == permitted:
                        return True

                elif isinstance(permitted, IPv6Network):
                    if requested in permitted:
                        return True

            elif isinstance(requested, IPv4Network):
                if isinstance(permitted, IPv4Network):
                    if requested.subnet_of(permitted):
                        return True

            elif isinstance(requested, IPv6Network):
                if isinstance(permitted, IPv6Network):
                    if requested.subnet_of(permitted):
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
