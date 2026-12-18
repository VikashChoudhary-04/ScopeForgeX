
"""Authorization-aware TCP execution gateway.

All TCP connections require acknowledged hostname/IP scope and
an explicit destination-port allowlist.

A gateway without a port policy may be constructed for backwards
compatibility, but its connect() method fails closed.

Importing or constructing this module performs no network I/O.
"""

from dataclasses import dataclass, field

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.guarded_tcp_transport import GuardedTCPTransport
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.tcp_transport import PinnedTCPTransport


@dataclass(frozen=True, slots=True)
class TCPExecutionGateway:
    """Enforce hostname, IP, and destination-port authorization."""

    authorization: AssessmentAuthorization
    timeout: float = 5.0
    port_policy: TCPPortPolicy | None = None
    _guarded_transport: GuardedTCPTransport = field(
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        """Validate authorization, policy, and transport configuration."""
        if not isinstance(
            self.authorization,
            AssessmentAuthorization,
        ):
            raise TypeError(
                "authorization must be an AssessmentAuthorization"
            )

        if not self.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

        if (
            self.port_policy is not None
            and not isinstance(self.port_policy, TCPPortPolicy)
        ):
            raise TypeError(
                "port_policy must be a TCPPortPolicy"
            )

        transport = PinnedTCPTransport(timeout=self.timeout)

        guarded_transport = GuardedTCPTransport(
            authorization=self.authorization,
            transport=transport,
        )

        object.__setattr__(
            self,
            "_guarded_transport",
            guarded_transport,
        )

    def connect(self, binding: ConnectionBinding) -> None:
        """Enforce port scope before guarded TCP execution."""
        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        if self.port_policy is None:
            raise AuthorizationError(
                "explicit TCP destination-port authorization is required"
            )

        self.port_policy.require(binding.port)

        self._guarded_transport.connect(binding)
