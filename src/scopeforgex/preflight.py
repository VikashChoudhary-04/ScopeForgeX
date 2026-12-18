
"""Preflight validation for planned ScopeForgeX assessments.

Preflight checks configuration and declared authorization.
They do not execute tools, resolve DNS, or connect to targets.
"""

from dataclasses import dataclass

from scopeforgex.authorization import (
    AssessmentAuthorization,
    validate_authorization,
)
from scopeforgex.config import AssessmentConfig


@dataclass(frozen=True, slots=True)
class PreflightResult:
    """Result of a successful declaration-level preflight."""

    config: AssessmentConfig
    authorization: AssessmentAuthorization


def run_preflight(
    config: AssessmentConfig,
    authorization: AssessmentAuthorization,
) -> PreflightResult:
    """Validate an assessment before further processing.

    Raise TypeError for incorrect input types.
    Raise AuthorizationError for missing acknowledgement
    or targets outside declared scope.

    A successful result is not permission to execute scans.
    Network destination checks are required separately.
    """
    validate_authorization(config, authorization)

    return PreflightResult(
        config=config,
        authorization=authorization,
    )
