
"""Port-restricted TCP execution gateway.

Combines explicit TCP destination-port authorization with the
existing hostname/IP-aware TCP execution gateway.

Construction performs no network I/O. Calling connect() may open
a TCP connection after all configured authorization checks pass.
"""

from dataclasses import dataclass, replace

from scopeforgex.authorization import AuthorizationError
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.port_policy import TCPPortPolicy
from scopeforgex.tcp_gateway import TCPExecutionGateway


@dataclass(frozen=True, slots=True)
class PortRestrictedTCPGateway:
    """Require explicit destination-port authorization before TCP."""

    gateway: TCPExecutionGateway
    port_policy: TCPPortPolicy

    def __post_init__(self) -> None:
        """Validate and synchronize execution authorization policies."""
        if not isinstance(self.gateway, TCPExecutionGateway):
            raise TypeError(
                "gateway must be a TCPExecutionGateway"
            )

        if not isinstance(self.port_policy, TCPPortPolicy):
            raise TypeError(
                "port_policy must be a TCPPortPolicy"
            )

        if not self.gateway.authorization.acknowledged:
            raise AuthorizationError(
                "explicit authorization acknowledgement is required"
            )

        existing_policy = self.gateway.port_policy

        if (
            existing_policy is not None
            and existing_policy != self.port_policy
        ):
            raise AuthorizationError(
                "conflicting TCP destination-port policies"
            )

        if existing_policy is None:
            configured_gateway = replace(
                self.gateway,
                port_policy=self.port_policy,
            )

            object.__setattr__(
                self,
                "gateway",
                configured_gateway,
            )

    def connect(self, binding: ConnectionBinding) -> None:
        """Enforce port scope before guarded TCP execution."""
        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        self.port_policy.require(binding.port)

        self.gateway.connect(binding)
