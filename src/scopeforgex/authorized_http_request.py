
"""Bind HTTP request bytes to validated destination and DNS evidence.

This module constructs requests from existing authorized metadata.
It never performs DNS resolution, opens sockets, or sends requests.

The returned request is not permission to bypass execution-time
authorization, TLS verification, or resource-limit enforcement.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AssessmentAuthorization
from scopeforgex.http_dns_provenance import (
    HTTPDNSProvenance,
    validate_http_dns_provenance,
)
from scopeforgex.http_request_builder import build_http_request
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.port_policy import TCPPortPolicy


@dataclass(frozen=True, slots=True)
class AuthorizedHTTPRequest:
    """Serialized request paired with validated connection evidence."""

    method: str
    request_bytes: bytes
    provenance: HTTPDNSProvenance


def prepare_authorized_http_request(
    *,
    method: str,
    provenance: HTTPDNSProvenance,
    authorization: AssessmentAuthorization,
    port_policy: TCPPortPolicy,
    request_policy: HTTPRequestPolicy,
) -> AuthorizedHTTPRequest:
    """Build an HTTP request exclusively from validated plan metadata.

    No caller-supplied Host header, request target, or destination
    port is accepted. The connection plan provides those values.

    DNS evidence and destination authorization are revalidated
    before any request bytes are constructed.
    """
    if not isinstance(provenance, HTTPDNSProvenance):
        raise TypeError(
            "provenance must be an HTTPDNSProvenance"
        )

    if not isinstance(authorization, AssessmentAuthorization):
        raise TypeError(
            "authorization must be an AssessmentAuthorization"
        )

    if not isinstance(port_policy, TCPPortPolicy):
        raise TypeError(
            "port_policy must be a TCPPortPolicy"
        )

    if not isinstance(request_policy, HTTPRequestPolicy):
        raise TypeError(
            "request_policy must be an HTTPRequestPolicy"
        )

    request_policy.require_method(method)

    validated = validate_http_dns_provenance(
        plan=provenance.plan,
        resolution=provenance.resolution,
        authorization=authorization,
        port_policy=port_policy,
    )

    destination = validated.plan.destination

    request_bytes = build_http_request(
        method=method,
        hostname=destination.hostname,
        port=destination.port,
        path_and_query=destination.path_and_query,
        policy=request_policy,
    )

    return AuthorizedHTTPRequest(
        method=method,
        request_bytes=request_bytes,
        provenance=validated,
    )
