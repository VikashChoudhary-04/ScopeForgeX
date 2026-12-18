
"""DNS-evidence-aware HTTP execution gateway.

This module requires a connection plan to pass DNS provenance
validation before delegation to the existing HTTP execution gateway.

It does not perform DNS lookups, issue HTTP requests, or establish
TCP connections during construction.

The supplied DNS evidence is not cryptographically authenticated.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError
from scopeforgex.dns_policy import AuthorizedResolution
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_dns_provenance import (
    HTTPDNSProvenance,
    validate_http_dns_provenance,
)
from scopeforgex.http_execution_gateway import HTTPExecutionGateway


@dataclass(frozen=True, slots=True)
class ProvenanceHTTPGateway:
    """Validate DNS evidence before HTTP-to-TCP delegation."""

    gateway: HTTPExecutionGateway

    def __post_init__(self) -> None:
        """Require a properly configured HTTP execution gateway."""
        if not isinstance(self.gateway, HTTPExecutionGateway):
            raise TypeError(
                "gateway must be an HTTPExecutionGateway"
            )

        if not self.gateway.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

    def validate(
        self,
        plan: HTTPConnectionPlan,
        resolution: AuthorizedResolution,
    ) -> HTTPDNSProvenance:
        """Revalidate the connection plan and its DNS evidence."""
        return validate_http_dns_provenance(
            plan=plan,
            resolution=resolution,
            authorization=self.gateway.authorization,
            port_policy=self.gateway.port_policy,
        )

    def connect(
        self,
        plan: HTTPConnectionPlan,
        resolution: AuthorizedResolution,
    ) -> None:
        """Require valid DNS evidence before TCP delegation."""
        validated = self.validate(
            plan=plan,
            resolution=resolution,
        )

        if validated.plan != plan:
            raise AuthorizationError(
                "HTTP plan differs from validated DNS provenance"
            )

        if validated.resolution != resolution:
            raise AuthorizationError(
                "DNS evidence differs from validated resolution"
            )

        self.gateway.connect(validated.plan)
