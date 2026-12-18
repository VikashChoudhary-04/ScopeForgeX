
"""Execution-time authorization boundary for HTTP connection plans.

Revalidates an HTTP connection plan against the configured
hostname, IP address, and TCP port scope before delegating to
the guarded TCP execution gateway.

This module does not send HTTP requests or implement TLS.
"""

from dataclasses import dataclass

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_url_policy import authorize_http_url
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.scope_guard import ScopeGuard
from scopeforgex.tcp_gateway import TCPExecutionGateway


@dataclass(frozen=True, slots=True)
class HTTPExecutionGateway:
    """Authorize a planned HTTP destination before TCP execution."""

    authorization: AssessmentAuthorization
    port_policy: TCPPortPolicy
    tcp_gateway: TCPExecutionGateway

    def __post_init__(self) -> None:
        """Reject missing or conflicting execution authorization."""
        if not isinstance(
            self.authorization,
            AssessmentAuthorization,
        ):
            raise TypeError(
                "authorization must be an AssessmentAuthorization"
            )

        if not isinstance(self.port_policy, TCPPortPolicy):
            raise TypeError("port_policy must be a TCPPortPolicy")

        if not isinstance(self.tcp_gateway, TCPExecutionGateway):
            raise TypeError(
                "tcp_gateway must be a TCPExecutionGateway"
            )

        if not self.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

        if self.tcp_gateway.authorization != self.authorization:
            raise AuthorizationError(
                "conflicting HTTP and TCP authorization scopes"
            )

        if self.tcp_gateway.port_policy != self.port_policy:
            raise AuthorizationError(
                "conflicting HTTP and TCP destination-port policies"
            )

    def connect(self, plan: HTTPConnectionPlan) -> None:
        """Reauthorize the planned destination before TCP execution."""
        if not isinstance(plan, HTTPConnectionPlan):
            raise TypeError("plan must be an HTTPConnectionPlan")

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
            self.authorization,
            self.port_policy,
        )

        if validated_destination != destination:
            raise AuthorizationError(
                "HTTP destination differs from authorized URL"
            )

        if binding.hostname != destination.hostname:
            raise AuthorizationError(
                "HTTP connection hostname does not match destination"
            )

        if binding.port != destination.port:
            raise AuthorizationError(
                "HTTP connection port does not match destination"
            )

        ScopeGuard(self.authorization).require_ip(
            str(binding.address)
        )

        self.port_policy.require(binding.port)

        self.tcp_gateway.connect(binding)
