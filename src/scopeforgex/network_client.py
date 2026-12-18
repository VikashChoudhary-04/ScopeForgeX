
"""Network client boundary for authorized connection bindings.

This module defines a contract for clients that consume an already
authorized destination IP. It performs no network I/O.
"""

from dataclasses import dataclass
from typing import Protocol

from scopeforgex.connection_binding import ConnectionBinding


class BoundNetworkTransport(Protocol):
    """Transport contract requiring a preselected IP destination."""

    def connect(self, binding: ConnectionBinding) -> None:
        """Connect using the binding's IP and port, without DNS lookup."""
        ...


@dataclass(frozen=True, slots=True)
class AuthorizedNetworkClient:
    """A network client that accepts explicit destination bindings."""

    transport: BoundNetworkTransport

    def connect(self, binding: ConnectionBinding) -> None:
        """Delegate a validated binding to the configured transport."""
        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        self.transport.connect(binding)
