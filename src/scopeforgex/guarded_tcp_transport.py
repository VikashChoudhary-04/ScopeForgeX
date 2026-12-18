
"""Authorization-enforcing wrapper for pinned TCP connections.

This module checks the declared authorization scope immediately
before delegating to a destination-pinned TCP transport.

Importing or constructing this wrapper performs no network I/O.
"""

from dataclasses import dataclass, field

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.scope_guard import ScopeGuard
from scopeforgex.tcp_transport import PinnedTCPTransport


@dataclass(frozen=True, slots=True)
class GuardedTCPTransport:
    """Enforce declared hostname and IP scope before TCP execution."""

    authorization: AssessmentAuthorization
    transport: PinnedTCPTransport = field(
        default_factory=PinnedTCPTransport
    )

    def __post_init__(self) -> None:
        """Reject invalid transport and authorization configuration."""
        if not isinstance(
            self.authorization,
            AssessmentAuthorization,
        ):
            raise TypeError(
                "authorization must be an AssessmentAuthorization"
            )

        if not isinstance(self.transport, PinnedTCPTransport):
            raise TypeError(
                "transport must be a PinnedTCPTransport"
            )

        if not self.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

    def connect(self, binding: ConnectionBinding) -> None:
        """Authorize the destination before delegating TCP execution."""
        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        if not self.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

        if not self.authorization.permits(binding.hostname):
            raise AuthorizationError(
                "connection hostname is outside authorized scope"
            )

        guard = ScopeGuard(self.authorization)
        guard.require_ip(str(binding.address))

        self.transport.connect(binding)
