
"""Hostname authorization and DNS result validation.

This module checks declared hostname scope before validating
resolved IP destinations. It performs no DNS or network I/O.
"""

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.dns_policy import (
    AuthorizedResolution,
    authorize_resolution,
)
from scopeforgex.scope_guard import ScopeGuard


def authorize_hostname_resolution(
    hostname: str,
    resolved_addresses: tuple[str, ...],
    authorization: AssessmentAuthorization,
) -> AuthorizedResolution:
    """Authorize a hostname and all supplied resolved IP addresses.

    Both hostname authorization and concrete IP authorization
    must succeed. A hostname-only scope declaration is insufficient
    to authorize arbitrary network destinations.
    """
    if not isinstance(authorization, AssessmentAuthorization):
        raise TypeError(
            "authorization must be an AssessmentAuthorization"
        )

    if not authorization.acknowledged:
        raise AuthorizationError(
            "explicit authorization acknowledgement is required"
        )

    if not authorization.permits(hostname):
        raise AuthorizationError(
            "hostname is outside authorized scope"
        )

    guard = ScopeGuard(authorization=authorization)

    return authorize_resolution(
        hostname=hostname,
        resolved_addresses=resolved_addresses,
        guard=guard,
    )
