
"""Validate DNS evidence associated with an HTTP connection plan.

This module checks that a connection binding selects an address
from a supplied, independently revalidated DNS result.

It performs no DNS lookups, HTTP requests, or TCP connections.

DNS provenance here means consistency with supplied resolution
evidence. It does not authenticate the resolver or its answers.
"""

from dataclasses import dataclass

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.dns_policy import (
    AuthorizedResolution,
    authorize_resolution,
)
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_url_policy import authorize_http_url
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.scope_guard import ScopeGuard


@dataclass(frozen=True, slots=True)
class HTTPDNSProvenance:
    """An HTTP plan paired with revalidated DNS resolution evidence."""

    plan: HTTPConnectionPlan
    resolution: AuthorizedResolution


def validate_http_dns_provenance(
    plan: HTTPConnectionPlan,
    resolution: AuthorizedResolution,
    authorization: AssessmentAuthorization,
    port_policy: TCPPortPolicy,
) -> HTTPDNSProvenance:
    """Validate the plan against supplied DNS evidence and scope.

    The hostname, selected IP, and port must match the authorized
    destination. Every supplied DNS address must remain in scope.
    """
    if not isinstance(plan, HTTPConnectionPlan):
        raise TypeError("plan must be an HTTPConnectionPlan")

    if not isinstance(resolution, AuthorizedResolution):
        raise TypeError(
            "resolution must be an AuthorizedResolution"
        )

    if not isinstance(
        authorization,
        AssessmentAuthorization,
    ):
        raise TypeError(
            "authorization must be an AssessmentAuthorization"
        )

    if not isinstance(port_policy, TCPPortPolicy):
        raise TypeError(
            "port_policy must be a TCPPortPolicy"
        )

    if not authorization.acknowledged:
        raise AuthorizationError(
            "explicit authorization acknowledgement is required"
        )

    destination = plan.destination
    binding = plan.binding

    hostname = destination.hostname

    if ":" in hostname:
        hostname = f"[{hostname}]"

    url = (
        f"{destination.scheme}://{hostname}:{destination.port}"
        f"{destination.path_and_query}"
    )

    validated_destination = authorize_http_url(
        url,
        authorization,
        port_policy,
    )

    if validated_destination != destination:
        raise AuthorizationError(
            "HTTP destination differs from authorized URL"
        )

    if binding.hostname != destination.hostname:
        raise AuthorizationError(
            "HTTP binding hostname does not match destination"
        )

    if binding.port != destination.port:
        raise AuthorizationError(
            "HTTP binding port does not match destination"
        )

    if resolution.hostname != destination.hostname:
        raise AuthorizationError(
            "DNS resolution hostname does not match destination"
        )

    validated_resolution = authorize_resolution(
        hostname=resolution.hostname,
        resolved_addresses=tuple(
            str(address) for address in resolution.addresses
        ),
        guard=ScopeGuard(authorization),
    )

    if validated_resolution != resolution:
        raise AuthorizationError(
            "DNS resolution differs from authorized evidence"
        )

    if binding.address not in validated_resolution.addresses:
        raise AuthorizationError(
            "HTTP binding IP is absent from authorized DNS evidence"
        )

    port_policy.require(binding.port)

    return HTTPDNSProvenance(
        plan=plan,
        resolution=validated_resolution,
    )
