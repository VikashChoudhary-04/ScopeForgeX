
"""Offline preparation of authorized HTTP connection destinations.

Combines HTTP URL scope, DNS-result authorization, explicit
destination IP selection, and TCP destination-port authorization.

The supplied resolver may perform DNS I/O. This module never opens
HTTP or TCP connections. A connection plan is not permission to
bypass execution-time authorization checks.
"""

from dataclasses import dataclass

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import (
    ConnectionBinding,
    bind_authorized_connection,
)
from scopeforgex.http_url_policy import (
    HTTPDestination,
    authorize_http_url,
)
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.resolver import AuthorizedResolver, DNSResolver


@dataclass(frozen=True, slots=True)
class HTTPConnectionPlan:
    """Validated URL metadata and one pinned TCP destination."""

    destination: HTTPDestination
    binding: ConnectionBinding


def plan_http_connection(
    url: str,
    authorization: AssessmentAuthorization,
    port_policy: TCPPortPolicy,
    resolver: DNSResolver,
    address_index: int = 0,
) -> HTTPConnectionPlan:
    """Authorize a URL, all resolved IPs, and one selected TCP binding.

    URL and port scope are checked before invoking the resolver.
    Every returned DNS address must be authorized. No connection
    is opened by this function.
    """
    destination = authorize_http_url(
        url,
        authorization,
        port_policy,
    )

    if type(address_index) is not int:
        raise TypeError("address_index must be an integer")

    if not hasattr(resolver, "resolve") or not callable(
        resolver.resolve
    ):
        raise TypeError(
            "resolver must provide a callable resolve method"
        )

    authorized_resolver = AuthorizedResolver(
        resolver=resolver,
        authorization=authorization,
    )

    resolution = authorized_resolver.resolve_authorized(
        destination.hostname
    )

    binding = bind_authorized_connection(
        resolution=resolution,
        port=destination.port,
        address_index=address_index,
    )

    if binding.hostname != destination.hostname:
        raise AuthorizationError(
            "HTTP connection hostname does not match authorized resolution"
        )

    port_policy.require(binding.port)

    return HTTPConnectionPlan(
        destination=destination,
        binding=binding,
    )
