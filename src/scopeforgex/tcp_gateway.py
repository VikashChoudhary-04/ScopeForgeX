
"""Authorization-aware TCP execution gateway.

Assessment code should use this gateway rather than constructing
or invoking raw TCP transports directly.

The gateway validates the declared authorization and delegates
connection requests through GuardedTCPTransport.

Importing or constructing this module performs no network I/O.
"""

from dataclasses import dataclass, field

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.guarded_tcp_transport import GuardedTCPTransport
from scopeforgex.tcp_transport import PinnedTCPTransport


@dataclass(frozen=True, slots=True)
class TCPExecutionGateway:
    """Route TCP operations through an authorization-aware boundary."""

    authorization: AssessmentAuthorization
    timeout: float = 5.0
    _guarded_transport: GuardedTCPTransport = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Construct the guarded transport after authorization checks."""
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
        """Execute TCP connectivity through the guarded transport."""
        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        self._guarded_transport.connect(binding)
